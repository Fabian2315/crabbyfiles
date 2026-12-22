//! Leap-12 Markdown depth: a bounded, safe Markdown subset
//! converter (Markdown -> HTML, Markdown -> plain text,
//! HTML -> Markdown), heading outline / table-of-contents
//! extraction with deduplicated slugs, and a link audit.
//!
//! The crate already sanitises HTML (`rich`), converts
//! tables (`structured`/`grid`) and negotiates payloads
//! (`share`), but nothing turned a copied Markdown note
//! into HTML/plain text or a copied web fragment back
//! into Markdown. That is the gap filled here.
//!
//! Safety stance: raw HTML in Markdown input is escaped,
//! Privacy: sensitive entries/inputs are refused or
//! excluded-and-uncounted in every path here.
//! Hostile-input caps + checked arithmetic; no panics.

use crate::model::{looks_sensitive, Entry, History};
use std::collections::HashMap;

/// Input cap for any conversion.
pub const MAX_MARKDOWN_INPUT_BYTES: usize = 512 * 1024;
/// Output cap; expanding conversions refuse past this.
pub const MAX_MARKDOWN_OUTPUT_BYTES: usize = 2 * 1024 * 1024;
/// Lines examined per conversion.
pub const MAX_MARKDOWN_LINES: usize = 20_000;
/// Blocks (paragraphs/headings/lists/...) produced.
pub const MAX_MARKDOWN_BLOCKS: usize = 4_096;
/// Links/images audited or rendered per conversion.
pub const MAX_MARKDOWN_LINKS: usize = 1_024;
/// Headings in an outline.
pub const MAX_OUTLINE_HEADINGS: usize = 512;
/// Entries scanned by history aggregation.
pub const MAX_MARKDOWN_ENTRIES: usize = 5_000;
/// Deepest blockquote/list nesting honoured.
pub const MAX_MARKDOWN_DEPTH: usize = 8;

fn guard_input(text: &str) -> Result<(), String> {
    if text.len() > MAX_MARKDOWN_INPUT_BYTES {
        return Err(format!(
            "input is {} bytes; the limit is {MAX_MARKDOWN_INPUT_BYTES}",
            text.len()
        ));
    }
    if looks_sensitive(text) {
        return Err("sensitive-looking input refused".into());
    }
    Ok(())
}

fn guard_entry(entry: &Entry) -> Result<(), String> {
    if entry.is_sensitive() {
        return Err("sensitive entry refused".into());
    }
    guard_input(&entry.text)
}

fn check_output(out: &str) -> Result<(), String> {
    if out.len() > MAX_MARKDOWN_OUTPUT_BYTES {
        return Err("converted output exceeds the size limit".into());
    }
    Ok(())
}

/// Strip control / bidi-format characters (tab/newline kept
/// by callers that split lines first).
fn clean_char(c: char) -> Option<char> {
    if c == '\t' {
        return Some(' ');
    }
    if c.is_control()
        || matches!(c, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{61c}' | '\u{feff}' | '\u{200b}'..='\u{200d}')
    {
        return None;
    }
    Some(c)
}

fn clean(text: &str) -> String {
    text.chars().filter_map(clean_char).collect()
}

fn escape_html(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => {
                if let Some(c) = clean_char(c) {
                    out.push(c);
                }
            }
        }
    }
    out
}

/// Escape Markdown-significant characters in label/alt/
/// text so content cannot break out of link syntax or
/// inject a link of its own (`[x](javascript:…)` as plain
/// text stays plain text).
fn escape_md_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        // `<` only needs escaping when tag-like
        // (`<img`, `</p>`, `<!--`); `<3` is plain text.
        let tag_like = c == '<'
            && chars
                .peek()
                .is_some_and(|n| n.is_ascii_alphabetic() || matches!(n, '/' | '!' | '?'));
        if matches!(c, '\\' | '`' | '*' | '_' | '[' | ']' | '>') || tag_like {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// Percent-encode characters that would break out of a
/// `(destination)` or change its meaning.
fn encode_md_destination(dest: &str) -> String {
    let mut out = String::with_capacity(dest.len());
    for c in dest.chars() {
        match c {
            '(' => out.push_str("%28"),
            ')' => out.push_str("%29"),
            '[' => out.push_str("%5B"),
            ']' => out.push_str("%5D"),
            '<' => out.push_str("%3C"),
            '>' => out.push_str("%3E"),
            ' ' => out.push_str("%20"),
            '"' => out.push_str("%22"),
            '\\' => out.push_str("%5C"),
            _ => out.push(c),
        }
    }
    out
}

/// Find a real close tag `</name` (boundary-checked, so
/// `</scriptx>` does not end a script drop) without
/// lowercasing the whole remaining input per tag.
fn find_close_tag(input: &str, name: &str) -> Option<usize> {
    let bytes = input.as_bytes();
    let name = name.as_bytes();
    let mut i = 0usize;
    while i + 2 + name.len() <= bytes.len() {
        if bytes[i] == b'<'
            && bytes[i + 1] == b'/'
            && bytes[i + 2..i + 2 + name.len()].eq_ignore_ascii_case(name)
            && bytes
                .get(i + 2 + name.len())
                .is_none_or(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0c | b'/' | b'>'))
        {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Is a link destination safe to emit as an href/src?
/// Relative paths, fragments and a small scheme allowlist;
/// anything with whitespace/control, a backslash scheme
/// trick, or another scheme is unsafe.
/// Decode HTML entities in a destination for the safety
/// check: CommonMark entity-decodes destinations, so
/// `javascript&#58;alert(1)` is a `javascript:` URL even
/// though it contains no literal colon.
fn decode_destination_entities(dest: &str) -> String {
    let mut out = String::with_capacity(dest.len());
    let mut rest = dest;
    while let Some(pos) = rest.find('&') {
        out.push_str(&rest[..pos]);
        let tail = &rest[pos..];
        let decoded = tail.find(';').filter(|semi| *semi <= 10).and_then(|semi| {
            let body = &tail[1..semi];
            let ch = if let Some(num) = body.strip_prefix('#') {
                let value = if let Some(hex) = num.strip_prefix(['x', 'X']) {
                    u32::from_str_radix(hex, 16).ok()?
                } else {
                    num.parse::<u32>().ok()?
                };
                char::from_u32(value)?
            } else {
                match body {
                    "colon" => ':',
                    "Tab" => '\t',
                    "NewLine" => '\n',
                    "sol" => '/',
                    "bsol" => '\\',
                    "amp" => '&',
                    "lt" => '<',
                    "gt" => '>',
                    "quot" => '"',
                    "apos" => '\'',
                    "nbsp" => ' ',
                    "lpar" => '(',
                    "rpar" => ')',
                    "lsqb" => '[',
                    "rsqb" => ']',
                    _ => return None,
                }
            };
            Some((ch, semi + 1))
        });
        match decoded {
            Some((ch, consumed)) => {
                out.push(ch);
                rest = &tail[consumed..];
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

pub fn is_safe_destination(dest: &str) -> bool {
    let decoded = decode_destination_entities(dest.trim());
    let d = decoded.trim();
    if d.is_empty() || d.len() > 4096 {
        return false;
    }
    if d.chars()
        .any(|c| c.is_control() || c == ' ' || c == '\\' || c == '"' || c == '<' || c == '>')
    {
        return false;
    }
    if d.starts_with('#') || d.starts_with('/') || d.starts_with("./") || d.starts_with("../") {
        // Protocol-relative //host inherits the page scheme;
        // treat as external and require an explicit scheme.
        return !d.starts_with("//");
    }
    match d.split_once(':') {
        Some((scheme, rest)) => {
            let scheme = scheme.to_ascii_lowercase();
            match scheme.as_str() {
                // http(s) destinations need an authority:
                // `https://` and `https:example.com` name
                // no host a browser would visit as written.
                "http" | "https" => rest
                    .strip_prefix("//")
                    .is_some_and(|host| !host.is_empty() && !host.starts_with(['/', '?', '#'])),
                "mailto" => rest.contains('@'),
                "tel" => rest.bytes().any(|b| b.is_ascii_digit()),
                _ => false,
            }
        }
        // No scheme and no leading slash: a relative path,
        // unless it looks like a Windows drive or contains
        // a colon later (handled above by split_once).
        None => true,
    }
}

/// One audited link/image destination. Carries the
/// destination (caller-supplied, non-sensitive by the
/// input guard) and its safety verdict.
/// Hand-written `Debug`: payload text must never ride a
/// `{:?}` into logs (proof rounds 10-12). Counts only.
impl std::fmt::Debug for LinkAudit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinkAudit")
            .field("label_bytes", &self.label.len())
            .field("destination_bytes", &self.destination.len())
            .field("is_image", &self.is_image)
            .field("safe", &self.safe)
            .field("line", &self.line)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct LinkAudit {
    pub label: String,
    pub destination: String,
    pub is_image: bool,
    pub safe: bool,
    /// 1-based source line.
    pub line: usize,
}

/// Summary of every link/image in a Markdown document.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LinkReport {
    pub links: Vec<LinkAudit>,
    pub safe: usize,
    pub unsafe_count: usize,
    pub images: usize,
    /// True when the link cap truncated the audit.
    pub truncated: bool,
}

impl LinkReport {
    pub fn summary(&self) -> String {
        format!(
            "{} link(s), {} image(s), {} unsafe destination(s){}",
            self.links.len().saturating_sub(self.images),
            self.images,
            self.unsafe_count,
            if self.truncated { " (truncated)" } else { "" }
        )
    }
}

/// First unescaped occurrence of `target` at/after `from`.
/// A backslash escapes the following byte (CommonMark
/// backslash escapes apply to ASCII punctuation; treating
/// any escaped byte as literal here only affects where a
/// label/destination ends, never safety classification).
fn find_unescaped(bytes: &[u8], from: usize, target: u8) -> Option<usize> {
    let mut i = from;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if bytes[i] == target {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Reference labels match case-insensitively with internal
/// whitespace collapsed (CommonMark link reference
/// definitions).
fn normalize_ref(label: &str) -> String {
    label
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

/// Destination from the inside of `(...)` or a reference
/// definition: an optional angle-bracket wrapping and an
/// optional `"title"` after it are not part of the URL.
fn destination_token(raw: &str) -> String {
    let raw = raw.trim();
    if let Some(stripped) = raw.strip_prefix('<') {
        if let Some(end) = stripped.find('>') {
            return stripped[..end].to_string();
        }
    }
    raw.split_whitespace()
        .next()
        .unwrap_or("")
        .trim_start_matches('<')
        .trim_end_matches('>')
        .to_string()
}

/// Parse a link reference definition line
/// (`[label]: dest "optional title"`, optionally inside a
/// blockquote). Footnote definitions (`[^label]: ...`)
/// are not link destinations and return `None`.
fn parse_link_definition(line: &str) -> Option<(String, String)> {
    if line.len() - line.trim_start_matches(' ').len() > 3 {
        return None; // indented code block, not a definition
    }
    let mut rest = line.trim_start();
    while let Some(r) = rest.strip_prefix('>') {
        rest = r.trim_start_matches(' ');
    }
    if !rest.starts_with('[') {
        return None;
    }
    let close = find_unescaped(rest.as_bytes(), 1, b']')?;
    if rest.as_bytes().get(close + 1) != Some(&b':') {
        return None;
    }
    let label = &rest[1..close];
    if label.trim().is_empty() || label.starts_with('^') {
        return None;
    }
    let after = rest[close + 2..].trim();
    if after.is_empty() {
        return None;
    }
    let (dest, remainder) = if let Some(stripped) = after.strip_prefix('<') {
        let end = stripped.find('>')?;
        (stripped[..end].to_string(), stripped[end + 1..].trim())
    } else {
        match after.split_once(|c: char| c.is_whitespace()) {
            Some((d, r)) => (d.to_string(), r.trim()),
            None => (after.to_string(), ""),
        }
    };
    if dest.is_empty() {
        return None;
    }
    // Anything after the destination must be a quoted /
    // parenthesised title, or this line is ordinary text
    // that happens to start with a bracket.
    if !remainder.is_empty() {
        let titled = remainder.len() >= 2
            && ((remainder.starts_with('"') && remainder.ends_with('"'))
                || (remainder.starts_with('\'') && remainder.ends_with('\''))
                || (remainder.starts_with('(') && remainder.ends_with(')')));
        if !titled {
            return None;
        }
    }
    Some((normalize_ref(label), dest))
}

/// Extract links/images from a line, returning
/// (label, dest, is_image, byte_range). Inline
/// `[label](dest)`, full/collapsed/shortcut reference
/// links resolved through `defs`, and `<scheme:...>` /
/// `<email>` autolinks all count; link-shaped text inside
/// code spans or after a backslash escape does not.
fn scan_links(
    line: &str,
    defs: &HashMap<String, String>,
) -> Vec<(String, String, bool, usize, usize)> {
    let bytes = line.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() && out.len() < MAX_MARKDOWN_LINKS {
        // Backslash-escaped punctuation is literal text:
        // `\[a](url)` is not a link.
        if bytes[i] == b'\\' && bytes.get(i + 1).is_some_and(|b| b.is_ascii_punctuation()) {
            i += 2;
            continue;
        }
        // Code span: contents are literal, never links.
        if bytes[i] == b'`' {
            let run = bytes[i..].iter().take_while(|&&b| b == b'`').count();
            let mut j = i + run;
            let mut closed = None;
            while j < bytes.len() {
                if bytes[j] == b'`' {
                    let r = bytes[j..].iter().take_while(|&&b| b == b'`').count();
                    if r == run {
                        closed = Some(j + r);
                        break;
                    }
                    j += r;
                } else {
                    j += 1;
                }
            }
            i = closed.unwrap_or(i + run);
            continue;
        }
        // Autolink <scheme:rest> or <email>. The '>' search
        // is windowed so a '<' flood stays linear-ish.
        if bytes[i] == b'<' {
            let window_end = (i + 4098).min(bytes.len());
            let end = bytes[i + 1..window_end]
                .iter()
                .position(|&b| b == b'>')
                .map(|p| i + 1 + p);
            if let Some(end) = end {
                let inner = &line[i + 1..end];
                if !inner.is_empty()
                    && !inner
                        .chars()
                        .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '<' | '\\'))
                {
                    let autolink = match inner.split_once(':') {
                        Some((scheme, rest)) => ((2..=32).contains(&scheme.len())
                            && scheme
                                .bytes()
                                .next()
                                .is_some_and(|b| b.is_ascii_alphabetic())
                            && scheme.bytes().all(|b| {
                                b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')
                            })
                            && !rest.is_empty())
                        .then(|| inner.to_string()),
                        None => {
                            // Email autolink.
                            let emailish = inner.split_once('@').is_some_and(|(local, domain)| {
                                !local.is_empty()
                                    && local.bytes().all(|b| {
                                        b.is_ascii_alphanumeric()
                                            || matches!(
                                                b,
                                                b'.' | b'!'
                                                    | b'#'
                                                    | b'$'
                                                    | b'%'
                                                    | b'&'
                                                    | b'\''
                                                    | b'*'
                                                    | b'+'
                                                    | b'/'
                                                    | b'='
                                                    | b'?'
                                                    | b'^'
                                                    | b'_'
                                                    | b'`'
                                                    | b'{'
                                                    | b'|'
                                                    | b'}'
                                                    | b'~'
                                                    | b'-'
                                            )
                                    })
                                    && domain.contains('.')
                                    && domain.bytes().all(|b| {
                                        b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-')
                                    })
                                    && !domain.starts_with(['.', '-'])
                                    && !domain.ends_with(['.', '-'])
                            });
                            emailish.then(|| format!("mailto:{inner}"))
                        }
                    };
                    if let Some(dest) = autolink {
                        out.push((inner.to_string(), dest, false, i, end + 1));
                        i = end + 1;
                        continue;
                    }
                }
            }
            i += 1;
            continue;
        }
        let is_image = bytes[i] == b'!' && bytes.get(i + 1) == Some(&b'[');
        let bracket = if is_image { i + 1 } else { i };
        if bytes[bracket] != b'[' {
            i += 1;
            continue;
        }
        // Find matching ] (no nesting support; first
        // unescaped wins).
        let Some(close) = find_unescaped(bytes, bracket + 1, b']') else {
            break;
        };
        let label = line[bracket + 1..close].to_string();
        match bytes.get(close + 1) {
            Some(b'(') => {
                let Some(paren) = find_unescaped(bytes, close + 2, b')') else {
                    break;
                };
                let dest = destination_token(&line[close + 2..paren]);
                out.push((label, dest, is_image, i, paren + 1));
                i = paren + 1;
            }
            Some(b'[') => {
                // Full `[label][ref]` or collapsed
                // `[label][]` reference link.
                match find_unescaped(bytes, close + 2, b']') {
                    Some(ref_close) => {
                        let ref_label = &line[close + 2..ref_close];
                        let key = normalize_ref(if ref_label.trim().is_empty() {
                            &label
                        } else {
                            ref_label
                        });
                        if let Some(dest) = defs.get(&key) {
                            out.push((label, dest.clone(), is_image, i, ref_close + 1));
                        }
                        i = ref_close + 1;
                    }
                    None => i = close + 1,
                }
            }
            _ => {
                // Shortcut reference link `[label]`, only
                // when a definition actually exists.
                if !label.trim().is_empty() {
                    if let Some(dest) = defs.get(&normalize_ref(&label)) {
                        out.push((label, dest.clone(), is_image, i, close + 1));
                    }
                }
                i = close + 1;
            }
        }
    }
    out
}

enum LinkParse {
    Link(String, String, bool, usize),
    /// This bracket is not a link, but a later one may be.
    NotLink,
    /// No complete link exists in the remaining text:
    /// rescanning at every later `[` would be quadratic
    /// on a bracket flood.
    NoMoreLinks,
}

/// Parse a link/image at the very start of `rest`.
fn parse_link_at(rest: &str) -> LinkParse {
    let is_image = rest.starts_with("![");
    let bracket = if is_image { 1 } else { 0 };
    let Some(close) = find_unescaped(rest.as_bytes(), bracket + 1, b']') else {
        return LinkParse::NoMoreLinks;
    };
    if rest.as_bytes().get(close + 1) != Some(&b'(') {
        return LinkParse::NotLink;
    }
    let Some(paren) = find_unescaped(rest.as_bytes(), close + 2, b')') else {
        return LinkParse::NoMoreLinks;
    };
    let label = rest[bracket + 1..close].to_string();
    let dest = destination_token(&rest[close + 2..paren]);
    LinkParse::Link(label, dest, is_image, paren + 1)
}

/// Audit every link/image destination in Markdown text.
pub fn audit_links(markdown: &str) -> Result<LinkReport, String> {
    guard_input(markdown)?;
    let mut report = LinkReport::default();
    // First pass: link reference definitions (first
    // definition of a label wins, as in CommonMark), so
    // reference links can be resolved wherever they appear
    // relative to their definition. Fenced code defines
    // nothing.
    let mut defs: HashMap<String, String> = HashMap::new();
    let mut in_fence = false;
    for (idx, line) in markdown.lines().enumerate() {
        if idx >= MAX_MARKDOWN_LINES {
            break;
        }
        if line.trim_start().starts_with("```") || line.trim_start().starts_with("~~~") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence {
            continue;
        }
        if let Some((label, dest)) = parse_link_definition(line) {
            if defs.len() < 8_192 {
                defs.entry(label).or_insert(dest);
            } else if !defs.contains_key(&label) {
                report.truncated = true;
            }
        }
    }
    let mut in_fence = false;
    for (idx, line) in markdown.lines().enumerate() {
        if idx >= MAX_MARKDOWN_LINES {
            report.truncated = true;
            break;
        }
        if line.trim_start().starts_with("```") || line.trim_start().starts_with("~~~") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence {
            continue;
        }
        // A definition line is not itself a link use; its
        // destination is audited at each reference to it.
        if parse_link_definition(line).is_some() {
            continue;
        }
        for (label, destination, is_image, _, _) in scan_links(line, &defs) {
            if report.links.len() >= MAX_MARKDOWN_LINKS {
                report.truncated = true;
                break;
            }
            let safe = is_safe_destination(&destination);
            if safe {
                report.safe += 1;
            } else {
                report.unsafe_count += 1;
            }
            if is_image {
                report.images += 1;
            }
            report.links.push(LinkAudit {
                label: clean(&label),
                destination,
                is_image,
                safe,
                line: idx + 1,
            });
        }
    }
    Ok(report)
}

/// The literal character of a backslash escape at the
/// start of `rest` (`\[` -> `[`), when present. Only
/// ASCII punctuation can be escaped; `\a` is a backslash
/// followed by `a`.
fn escaped_punct(rest: &str) -> Option<char> {
    let mut chars = rest.chars();
    if chars.next() != Some('\\') {
        return None;
    }
    chars.next().filter(|c| c.is_ascii_punctuation())
}

/// A code span at the start of `rest`: a run of
/// backticks closed by a run of exactly the same
/// length (`` ``code`` ``). Returns (content, bytes
/// consumed). Agrees with `scan_links`, so a link
/// inside a double-backtick span is literal in the
/// audit and in both renderers.
fn code_span(rest: &str) -> Option<(&str, usize)> {
    let bytes = rest.as_bytes();
    if bytes.first() != Some(&b'`') {
        return None;
    }
    let run = bytes.iter().take_while(|&&b| b == b'`').count();
    let mut j = run;
    while j < bytes.len() {
        if bytes[j] == b'`' {
            let r = bytes[j..].iter().take_while(|&&b| b == b'`').count();
            if r == run {
                return Some((&rest[run..j], j + r));
            }
            j += r;
        } else {
            j += 1;
        }
    }
    None
}

/// Render inline Markdown (code spans, strong, emphasis,
/// strikethrough, links, images, autolinks) to HTML.
/// Everything else is escaped.
fn inline_html(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    let mut guard = 0usize;
    let mut links_possible = true;
    let mut gt_possible = true;
    while !rest.is_empty() {
        guard += 1;
        if guard > MAX_MARKDOWN_INPUT_BYTES {
            break;
        }
        // Backslash escape: the punctuation is literal
        // text, so `\[a](url)` never becomes a link.
        if let Some(c) = escaped_punct(rest) {
            out.push_str(&escape_html(&c.to_string()));
            rest = &rest[2..];
            continue;
        }
        // Code span first: contents are literal.
        if let Some((content, consumed)) = code_span(rest) {
            out.push_str("<code>");
            out.push_str(&escape_html(content));
            out.push_str("</code>");
            rest = &rest[consumed..];
            continue;
        }
        // Image / link.
        if links_possible && (rest.starts_with("![") || rest.starts_with('[')) {
            match parse_link_at(rest) {
                LinkParse::Link(label, dest, img, end) => {
                    if is_safe_destination(&dest) {
                        if img {
                            out.push_str(&format!(
                                "<img src=\"{}\" alt=\"{}\">",
                                escape_html(&dest),
                                escape_html(&label)
                            ));
                        } else {
                            out.push_str(&format!(
                                "<a href=\"{}\">{}</a>",
                                escape_html(&dest),
                                inline_html(&label)
                            ));
                        }
                    } else {
                        // Unsafe destination: label only.
                        out.push_str(&inline_html(&label));
                    }
                    rest = &rest[end..];
                    continue;
                }
                LinkParse::NoMoreLinks => links_possible = false,
                LinkParse::NotLink => {}
            }
        }
        // Autolink <https://...>.
        if gt_possible && rest.starts_with('<') {
            if rest.find('>').is_none() {
                gt_possible = false;
            } else if let Some(end) = rest.find('>') {
                let inner = &rest[1..end];
                if is_safe_destination(inner) && inner.contains(':') {
                    out.push_str(&format!(
                        "<a href=\"{}\">{}</a>",
                        escape_html(inner),
                        escape_html(inner)
                    ));
                    rest = &rest[end + 1..];
                    continue;
                }
            }
        }
        // Strong / emphasis / strikethrough.
        let mut matched = false;
        for (marker, tag) in [
            ("**", "strong"),
            ("__", "strong"),
            ("~~", "del"),
            ("*", "em"),
            ("_", "em"),
        ] {
            if let Some(after) = rest.strip_prefix(marker) {
                if let Some(end) = after.find(marker) {
                    if end > 0 {
                        out.push_str(&format!("<{tag}>"));
                        out.push_str(&inline_html(&after[..end]));
                        out.push_str(&format!("</{tag}>"));
                        rest = &after[end + marker.len()..];
                        matched = true;
                        break;
                    }
                }
            }
        }
        if matched {
            continue;
        }
        // Plain run up to the next special character.
        let mut end = rest.len();
        for (i, c) in rest.char_indices().skip(1) {
            if matches!(c, '`' | '[' | '!' | '<' | '*' | '_' | '~' | '\\') {
                end = i;
                break;
            }
        }
        // A lone special char at position 0 with no match
        // is consumed as one char to guarantee progress.
        if end == rest.len() && rest.len() > 1 {
            // Whole remainder is plain (first char special
            // but unmatched is included verbatim, escaped).
        }
        let take = if end == 0 {
            rest.chars().next().map(|c| c.len_utf8()).unwrap_or(0)
        } else {
            end
        };
        out.push_str(&escape_html(&rest[..take]));
        rest = &rest[take..];
    }
    out
}

/// Strip inline Markdown to plain text.
fn inline_plain(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    let mut guard = 0usize;
    let mut links_possible = true;
    while !rest.is_empty() {
        guard += 1;
        if guard > MAX_MARKDOWN_INPUT_BYTES {
            break;
        }
        if let Some(c) = escaped_punct(rest) {
            if let Some(c) = clean_char(c) {
                out.push(c);
            }
            rest = &rest[2..];
            continue;
        }
        if let Some((content, consumed)) = code_span(rest) {
            out.push_str(&clean(content));
            rest = &rest[consumed..];
            continue;
        }
        if links_possible && (rest.starts_with("![") || rest.starts_with('[')) {
            match parse_link_at(rest) {
                LinkParse::Link(label, dest, img, end) => {
                    out.push_str(&inline_plain(&label));
                    if !img && is_safe_destination(&dest) && dest != label {
                        out.push_str(&format!(" ({})", clean(&dest)));
                    }
                    rest = &rest[end..];
                    continue;
                }
                LinkParse::NoMoreLinks => links_possible = false,
                LinkParse::NotLink => {}
            }
        }
        let mut matched = false;
        for marker in ["**", "__", "~~", "*", "_"] {
            if let Some(after) = rest.strip_prefix(marker) {
                if let Some(end) = after.find(marker) {
                    if end > 0 {
                        out.push_str(&inline_plain(&after[..end]));
                        rest = &after[end + marker.len()..];
                        matched = true;
                        break;
                    }
                }
            }
        }
        if matched {
            continue;
        }
        let c = rest.chars().next().unwrap_or(' ');
        if let Some(c) = clean_char(c) {
            out.push(c);
        }
        rest = &rest[c.len_utf8()..];
    }
    out
}

fn heading_level(line: &str) -> Option<(usize, &str)> {
    let trimmed = line.trim_start();
    if line.len() - trimmed.len() > 3 {
        return None;
    }
    let hashes = trimmed.chars().take_while(|c| *c == '#').count();
    if hashes == 0 || hashes > 6 {
        return None;
    }
    let rest = &trimmed[hashes..];
    if !rest.starts_with(' ') && !rest.is_empty() {
        return None;
    }
    Some((hashes, rest.trim().trim_end_matches('#').trim()))
}

fn is_hr(line: &str) -> bool {
    let t: String = line.chars().filter(|c| !c.is_whitespace()).collect();
    t.len() >= 3
        && (t.chars().all(|c| c == '-')
            || t.chars().all(|c| c == '*')
            || t.chars().all(|c| c == '_'))
}

/// List item: (indent_depth, ordered, task_state, text).
/// task_state: Some(true)=done, Some(false)=open.
fn list_item(line: &str) -> Option<(usize, bool, Option<bool>, &str)> {
    let indent = line.len() - line.trim_start().len();
    if indent > MAX_MARKDOWN_DEPTH * 4 {
        return None;
    }
    let t = line.trim_start();
    let (ordered, rest) = if let Some(r) = t
        .strip_prefix("- ")
        .or_else(|| t.strip_prefix("* "))
        .or_else(|| t.strip_prefix("+ "))
    {
        (false, r)
    } else {
        let digits: usize = t.chars().take_while(|c| c.is_ascii_digit()).count();
        if digits == 0 || digits > 9 {
            return None;
        }
        let after = &t[digits..];
        if let Some(r) = after
            .strip_prefix(". ")
            .or_else(|| after.strip_prefix(") "))
        {
            (true, r)
        } else {
            return None;
        }
    };
    let (task, text) = if let Some(r) = rest.strip_prefix("[ ] ") {
        (Some(false), r)
    } else if let Some(r) = rest
        .strip_prefix("[x] ")
        .or_else(|| rest.strip_prefix("[X] "))
    {
        (Some(true), r)
    } else {
        (None, rest)
    };
    Some((indent / 2, ordered, task, text))
}

/// Convert the supported Markdown subset to HTML.
/// Raw HTML is escaped; unsafe link destinations drop
/// their anchor. See module docs for the subset.
pub fn markdown_to_html(markdown: &str) -> Result<String, String> {
    guard_input(markdown)?;
    let mut out = String::new();
    let mut blocks = 0usize;
    let mut lines = markdown.lines().peekable();
    let mut seen = 0usize;
    while let Some(line) = lines.next() {
        seen += 1;
        if seen > MAX_MARKDOWN_LINES || blocks > MAX_MARKDOWN_BLOCKS {
            return Err("document exceeds the block/line limit".into());
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        blocks += 1;
        // Fenced code.
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            let fence = &trimmed[..3];
            let mut code = String::new();
            for inner in lines.by_ref() {
                seen += 1;
                if seen > MAX_MARKDOWN_LINES {
                    return Err("document exceeds the line limit".into());
                }
                if inner.trim_start().starts_with(fence) {
                    break;
                }
                code.push_str(inner);
                code.push('\n');
                if code.len() > MAX_MARKDOWN_OUTPUT_BYTES {
                    return Err("code block exceeds the size limit".into());
                }
            }
            out.push_str("<pre><code>");
            out.push_str(&escape_html(code.trim_end_matches('\n')));
            out.push_str("</code></pre>\n");
            continue;
        }
        if let Some((level, text)) = heading_level(line) {
            out.push_str(&format!("<h{level}>{}</h{level}>\n", inline_html(text)));
            continue;
        }
        if is_hr(line) {
            out.push_str("<hr>\n");
            continue;
        }
        // Blockquote: consecutive > lines, depth-capped.
        if trimmed.starts_with('>') {
            let mut quote = vec![trimmed.trim_start_matches('>').trim().to_string()];
            while let Some(next) = lines.peek() {
                let nt = next.trim();
                if nt.starts_with('>') {
                    quote.push(nt.trim_start_matches('>').trim().to_string());
                    lines.next();
                    seen += 1;
                } else {
                    break;
                }
            }
            out.push_str(&format!(
                "<blockquote><p>{}</p></blockquote>\n",
                inline_html(&quote.join(" "))
            ));
            continue;
        }
        // List: consecutive items (flat rendering with
        // depth classes; nesting beyond the cap flattens).
        if let Some((_, ordered, _, _)) = list_item(line) {
            let tag = if ordered { "ol" } else { "ul" };
            out.push_str(&format!("<{tag}>\n"));
            let mut current = Some(line);
            while let Some(item_line) = current {
                let Some((depth, _, task, text)) = list_item(item_line) else {
                    break;
                };
                let depth = depth.min(MAX_MARKDOWN_DEPTH);
                let checkbox = match task {
                    Some(true) => "<input type=\"checkbox\" disabled checked> ",
                    Some(false) => "<input type=\"checkbox\" disabled> ",
                    None => "",
                };
                out.push_str(&format!(
                    "<li data-depth=\"{depth}\">{checkbox}{}</li>\n",
                    inline_html(text)
                ));
                current = match lines.peek() {
                    Some(next) if list_item(next).is_some() => {
                        seen += 1;
                        lines.next()
                    }
                    _ => None,
                };
                if seen > MAX_MARKDOWN_LINES {
                    return Err("document exceeds the line limit".into());
                }
            }
            out.push_str(&format!("</{tag}>\n"));
            continue;
        }
        // Paragraph: gather until a blank line or block start.
        let mut para = vec![trimmed.to_string()];
        while let Some(next) = lines.peek() {
            let nt = next.trim();
            if nt.is_empty()
                || heading_level(next).is_some()
                || is_hr(next)
                || nt.starts_with('>')
                || nt.starts_with("```")
                || list_item(next).is_some()
            {
                break;
            }
            para.push(nt.to_string());
            lines.next();
            seen += 1;
            if seen > MAX_MARKDOWN_LINES {
                return Err("document exceeds the line limit".into());
            }
        }
        out.push_str(&format!("<p>{}</p>\n", inline_html(&para.join(" "))));
        check_output(&out)?;
    }
    check_output(&out)?;
    Ok(out)
}

/// Convert Markdown to plain text: headings and list
/// markers become readable text, links keep a safe
/// destination in parentheses, code fences keep content.
pub fn markdown_to_plain(markdown: &str) -> Result<String, String> {
    guard_input(markdown)?;
    let mut out: Vec<String> = Vec::new();
    let mut in_fence = false;
    for (idx, line) in markdown.lines().enumerate() {
        if idx >= MAX_MARKDOWN_LINES {
            return Err("document exceeds the line limit".into());
        }
        let trimmed = line.trim();
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence {
            out.push(clean(line));
            continue;
        }
        if trimmed.is_empty() {
            out.push(String::new());
            continue;
        }
        if is_hr(line) {
            out.push("---".into());
            continue;
        }
        if let Some((_, text)) = heading_level(line) {
            out.push(inline_plain(text));
            continue;
        }
        if let Some(stripped) = trimmed.strip_prefix('>') {
            out.push(format!("> {}", inline_plain(stripped.trim())));
            continue;
        }
        if let Some((depth, ordered, task, text)) = list_item(line) {
            let indent = "  ".repeat(depth.min(MAX_MARKDOWN_DEPTH));
            let marker = match task {
                Some(true) => "[x] ",
                Some(false) => "[ ] ",
                None if ordered => "1. ",
                None => "- ",
            };
            out.push(format!("{indent}{marker}{}", inline_plain(text)));
            continue;
        }
        out.push(inline_plain(trimmed));
    }
    // Collapse 3+ blank lines to one blank line.
    let mut result = String::new();
    let mut blanks = 0usize;
    for line in out {
        if line.is_empty() {
            blanks += 1;
            if blanks > 1 {
                continue;
            }
        } else {
            blanks = 0;
        }
        result.push_str(&line);
        result.push('\n');
    }
    let result = result.trim().to_string();
    check_output(&result)?;
    Ok(result)
}

/// Single-pass entity decode: `&amp;lt;` is the literal
/// text `&lt;`, never a live `<`. Chained `replace` calls
/// decoded twice and could resurrect markup the author
/// had escaped.
fn decode_entities(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(pos) = rest.find('&') {
        out.push_str(&rest[..pos]);
        let tail = &rest[pos..];
        let decoded = [
            ("&amp;", "&"),
            ("&lt;", "<"),
            ("&gt;", ">"),
            ("&quot;", "\""),
            ("&#39;", "'"),
            ("&apos;", "'"),
            ("&nbsp;", " "),
        ]
        .iter()
        .find(|(entity, _)| tail.starts_with(entity));
        match decoded {
            Some((entity, replacement)) => {
                out.push_str(replacement);
                rest = &tail[entity.len()..];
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

/// Index of the `>` ending the tag at the start of
/// `rest`, respecting quoted attribute values: a `>`
/// inside `title="a>b"` does not end the tag (and must
/// not hide a following `href`).
fn find_tag_end(rest: &str) -> Option<usize> {
    let mut quote: Option<u8> = None;
    for (i, b) in rest.bytes().enumerate() {
        match quote {
            Some(q) if b == q => quote = None,
            Some(_) => {}
            None if b == b'"' || b == b'\'' => quote = Some(b),
            None if b == b'>' => return Some(i),
            None => {}
        }
    }
    None
}

/// Convert a safe HTML subset back to Markdown. Script/
/// style content is dropped entirely; unsafe hrefs keep
/// only their label. Unknown tags are unwrapped.
pub fn html_to_markdown(html: &str) -> Result<String, String> {
    guard_input(html)?;
    let mut out = String::new();
    let mut rest = html;
    let mut list_depth = 0usize;
    let mut ordered_stack: Vec<usize> = Vec::new();
    let mut code_depth = 0usize;
    let mut guard = 0usize;
    while !rest.is_empty() {
        guard += 1;
        if guard > MAX_MARKDOWN_INPUT_BYTES {
            return Err("document exceeds the complexity limit".into());
        }
        if !rest.starts_with('<') {
            let end = rest.find('<').unwrap_or(rest.len());
            let text = clean(&decode_entities(&rest[..end]));
            // Collapse whitespace runs outside code.
            let mut last_space = out.ends_with(' ') || out.ends_with('\n');
            let text_chars: Vec<char> = text.chars().collect();
            for (idx, c) in text_chars.iter().copied().enumerate() {
                if c.is_whitespace() && code_depth == 0 {
                    if !last_space {
                        out.push(' ');
                        last_space = true;
                    }
                } else {
                    // Escape Markdown-significant characters
                    // in text (outside code) so plain text
                    // cannot inject a link.
                    // Tag-like `<` and `>` too:
                    // entity-escaped markup
                    // (`&lt;img onerror&gt;`) is inert
                    // text and must not be resurrected as
                    // raw HTML; `<3` stays plain.
                    let tag_like = c == '<'
                        && text_chars.get(idx + 1).is_some_and(|n| {
                            n.is_ascii_alphabetic() || matches!(n, '/' | '!' | '?')
                        });
                    if code_depth == 0 && (matches!(c, '\\' | '`' | '[' | ']' | '>') || tag_like) {
                        out.push('\\');
                    }
                    out.push(c);
                    last_space = false;
                }
            }
            rest = &rest[end..];
            continue;
        }
        let Some(close) = find_tag_end(rest) else {
            // Unterminated tag: emit as literal text.
            out.push_str(&escape_md_text(&clean(&decode_entities(rest))));
            break;
        };
        let tag_inner = rest[1..close].trim();
        let closing = tag_inner.starts_with('/');
        let name: String = tag_inner
            .trim_start_matches('/')
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric())
            .collect::<String>()
            .to_ascii_lowercase();
        let after = &rest[close + 1..];
        match name.as_str() {
            "script" | "style" | "iframe" | "object" if !closing => {
                // Drop through the matching close tag
                // (boundary-checked, linear scan).
                match find_close_tag(after, &name) {
                    Some(pos) => {
                        let tail = &after[pos..];
                        rest = match find_tag_end(tail) {
                            Some(gt) => &tail[gt + 1..],
                            None => "",
                        };
                    }
                    None => rest = "",
                }
            }
            "br" => {
                out.push('\n');
                rest = after;
            }
            "p" | "div" | "section" | "article" | "blockquote" => {
                if closing {
                    out.push_str("\n\n");
                } else if name == "blockquote" {
                    out.push_str("\n> ");
                }
                rest = after;
            }
            "h1" | "h2" | "h3" | "h4" | "h5" | "h6" => {
                if closing {
                    out.push_str("\n\n");
                } else {
                    let level = name[1..].parse::<usize>().unwrap_or(1).clamp(1, 6);
                    if !out.is_empty() && !out.ends_with("\n\n") {
                        out.push_str("\n\n");
                    }
                    out.push_str(&"#".repeat(level));
                    out.push(' ');
                }
                rest = after;
            }
            "strong" | "b" => {
                out.push_str("**");
                rest = after;
            }
            "em" | "i" => {
                out.push('*');
                rest = after;
            }
            "del" | "s" => {
                out.push_str("~~");
                rest = after;
            }
            "code" => {
                out.push('`');
                if closing {
                    code_depth = code_depth.saturating_sub(1);
                } else {
                    code_depth += 1;
                }
                rest = after;
            }
            "pre" => {
                out.push_str(if closing { "\n```\n\n" } else { "\n```\n" });
                if closing {
                    code_depth = code_depth.saturating_sub(1);
                } else {
                    code_depth += 1;
                }
                rest = after;
            }
            "ul" | "ol" => {
                if closing {
                    list_depth = list_depth.saturating_sub(1);
                    ordered_stack.pop();
                    out.push('\n');
                } else {
                    list_depth = (list_depth + 1).min(MAX_MARKDOWN_DEPTH);
                    ordered_stack.push(0);
                    out.push('\n');
                }
                rest = after;
            }
            "li" => {
                if !closing {
                    let indent = "  ".repeat(list_depth.saturating_sub(1));
                    if let Some(counter) = ordered_stack.last_mut() {
                        *counter += 1;
                    }
                    out.push_str(&format!("\n{indent}- "));
                }
                rest = after;
            }
            "hr" => {
                out.push_str("\n\n---\n\n");
                rest = after;
            }
            "a" if !closing => {
                // Capture href and label up to </a>.
                let href = extract_attr(tag_inner, "href").unwrap_or_default();
                if let Some(pos) = find_close_tag(after, "a") {
                    let label = strip_tags(&after[..pos]);
                    let label = clean(&decode_entities(label.trim()));
                    if is_safe_destination(&href) && !label.is_empty() {
                        out.push_str(&format!(
                            "[{}]({})",
                            escape_md_text(&label),
                            encode_md_destination(&href)
                        ));
                    } else {
                        out.push_str(&escape_md_text(&label));
                    }
                    let tail = &after[pos..];
                    rest = match find_tag_end(tail) {
                        Some(gt) => &tail[gt + 1..],
                        None => "",
                    };
                } else {
                    rest = after;
                }
            }
            "img" if !closing => {
                let src = extract_attr(tag_inner, "src").unwrap_or_default();
                let alt = extract_attr(tag_inner, "alt").unwrap_or_default();
                if is_safe_destination(&src) {
                    out.push_str(&format!(
                        "![{}]({})",
                        escape_md_text(&clean(&alt)),
                        encode_md_destination(&src)
                    ));
                } else if !alt.is_empty() {
                    out.push_str(&escape_md_text(&clean(&alt)));
                }
                rest = after;
            }
            _ => {
                rest = after;
            }
        }
        check_output(&out)?;
    }
    // Normalise blank-line runs.
    let mut lines: Vec<String> = Vec::new();
    let mut blanks = 0usize;
    for line in out.lines() {
        let line = line.trim_end().to_string();
        if line.trim().is_empty() {
            blanks += 1;
            if blanks > 1 {
                continue;
            }
            lines.push(String::new());
        } else {
            blanks = 0;
            lines.push(line);
        }
    }
    let result = lines.join("\n").trim().to_string();
    check_output(&result)?;
    Ok(result)
}

/// Value of attribute `attr` in a tag body, parsed as
/// attributes (not substring search): `title="href=x"`
/// or `data-href=` must not answer for `href`, and a
/// quoted value may contain `>`/`=`/spaces.
fn extract_attr(tag_inner: &str, attr: &str) -> Option<String> {
    let bytes = tag_inner.as_bytes();
    let mut i = 0usize;
    // Skip the tag name (and a closing slash).
    while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'/') {
        i += 1;
    }
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b'/') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let name_start = i;
        while i < bytes.len() && !bytes[i].is_ascii_whitespace() && !matches!(bytes[i], b'=' | b'/')
        {
            i += 1;
        }
        if i == name_start {
            i += 1;
            continue;
        }
        let name = &tag_inner[name_start..i];
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let mut value = "";
        if i < bytes.len() && bytes[i] == b'=' {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < bytes.len() && matches!(bytes[i], b'"' | b'\'') {
                let quote = bytes[i];
                i += 1;
                let start = i;
                while i < bytes.len() && bytes[i] != quote {
                    i += 1;
                }
                value = &tag_inner[start..i];
                i = (i + 1).min(bytes.len());
            } else {
                let start = i;
                while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                value = tag_inner[start..i].trim_end_matches('/');
            }
        }
        if name.eq_ignore_ascii_case(attr) {
            return Some(decode_entities(value));
        }
    }
    None
}

fn strip_tags(html: &str) -> String {
    let mut out = String::new();
    let mut in_tag = false;
    let mut quote: Option<char> = None;
    for c in html.chars() {
        match (in_tag, quote, c) {
            (false, _, '<') => in_tag = true,
            (true, Some(q), c) if c == q => quote = None,
            (true, None, '"' | '\'') => quote = Some(c),
            (true, None, '>') => in_tag = false,
            (false, _, c) => out.push(c),
            _ => {}
        }
    }
    out
}

/// Slugify a heading the way common Markdown renderers
/// do: lowercase, drop punctuation, spaces to hyphens.
pub fn heading_slug(text: &str) -> String {
    let mut slug = String::new();
    let mut last_hyphen = true; // suppress leading hyphen
    for c in clean(text).chars() {
        if c.is_alphanumeric() {
            slug.extend(c.to_lowercase());
            last_hyphen = false;
        } else if (c.is_whitespace() || c == '-' || c == '_') && !last_hyphen {
            slug.push('-');
            last_hyphen = true;
        }
        if slug.len() > 128 {
            break;
        }
    }
    slug.trim_matches('-').to_string()
}

/// One heading in an outline.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutlineHeading {
    pub level: usize,
    pub text: String,
    /// Deduplicated slug (`intro`, `intro-1`, ...).
    pub slug: String,
    /// 1-based source line.
    pub line: usize,
}

/// Heading outline of a Markdown document.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Outline {
    pub headings: Vec<OutlineHeading>,
    pub truncated: bool,
    /// Deepest heading level seen (0 when none).
    pub max_level: usize,
    /// True when a heading skips a level (h1 -> h3).
    pub has_level_skip: bool,
}

impl Outline {
    /// Render as a Markdown table of contents linking to
    /// the deduplicated slugs.
    pub fn to_toc_markdown(&self) -> String {
        let mut out = String::new();
        for h in &self.headings {
            let indent = "  ".repeat(h.level.saturating_sub(1));
            out.push_str(&format!("{indent}- [{}](#{})\n", h.text, h.slug));
        }
        out.trim_end().to_string()
    }
    pub fn summary(&self) -> String {
        format!(
            "{} heading(s), deepest h{}{}{}",
            self.headings.len(),
            self.max_level,
            if self.has_level_skip {
                ", level skip present"
            } else {
                ""
            },
            if self.truncated { ", truncated" } else { "" }
        )
    }
}

/// Extract the heading outline (ATX and setext headings,
/// fenced code ignored).
pub fn markdown_outline(markdown: &str) -> Result<Outline, String> {
    guard_input(markdown)?;
    let mut outline = Outline::default();
    let mut slug_counts: HashMap<String, usize> = HashMap::new();
    let mut in_fence = false;
    let mut prev_level = 0usize;
    let mut prev_text: Option<(usize, String)> = None;
    let mut push = |outline: &mut Outline,
                    slug_counts: &mut HashMap<String, usize>,
                    level: usize,
                    text: &str,
                    line: usize,
                    prev_level: &mut usize| {
        if outline.headings.len() >= MAX_OUTLINE_HEADINGS {
            outline.truncated = true;
            return;
        }
        let text = inline_plain(text);
        if text.is_empty() {
            return;
        }
        let base = heading_slug(&text);
        let base = if base.is_empty() {
            "heading".to_string()
        } else {
            base
        };
        // Uniqueness is against every slug already
        // emitted, generated or literal: `Intro`, `Intro`,
        // `Intro-1` must not yield `intro-1` twice.
        let count = slug_counts.entry(base.clone()).or_insert(0);
        let mut slug = if *count == 0 {
            base.clone()
        } else {
            format!("{base}-{count}")
        };
        *count += 1;
        while outline.headings.iter().any(|h| h.slug == slug) {
            slug = format!("{base}-{}", *count);
            *count += 1;
        }
        if *prev_level > 0 && level > prev_level.saturating_add(1) {
            outline.has_level_skip = true;
        }
        *prev_level = level;
        outline.max_level = outline.max_level.max(level);
        outline.headings.push(OutlineHeading {
            level,
            text,
            slug,
            line,
        });
    };
    for (idx, line) in markdown.lines().enumerate() {
        if idx >= MAX_MARKDOWN_LINES {
            outline.truncated = true;
            break;
        }
        let trimmed = line.trim();
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            in_fence = !in_fence;
            prev_text = None;
            continue;
        }
        if in_fence {
            continue;
        }
        if let Some((level, text)) = heading_level(line) {
            push(
                &mut outline,
                &mut slug_counts,
                level,
                text,
                idx + 1,
                &mut prev_level,
            );
            prev_text = None;
            continue;
        }
        // Setext: text line followed by === or ---.
        if (trimmed.chars().all(|c| c == '=') && !trimmed.is_empty())
            || (trimmed.chars().all(|c| c == '-') && trimmed.len() >= 2)
        {
            if let Some((line_no, text)) = prev_text.take() {
                let level = if trimmed.starts_with('=') { 1 } else { 2 };
                push(
                    &mut outline,
                    &mut slug_counts,
                    level,
                    &text,
                    line_no,
                    &mut prev_level,
                );
                continue;
            }
        }
        prev_text = if trimmed.is_empty() {
            None
        } else {
            Some((idx + 1, trimmed.to_string()))
        };
    }
    Ok(outline)
}

/// Which conversion an entry-level call performs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MarkdownConversion {
    ToHtml,
    ToPlain,
    HtmlToMarkdown,
}

impl MarkdownConversion {
    pub fn token(self) -> &'static str {
        match self {
            MarkdownConversion::ToHtml => "to-html",
            MarkdownConversion::ToPlain => "to-plain",
            MarkdownConversion::HtmlToMarkdown => "html-to-markdown",
        }
    }
    pub fn from_token(token: &str) -> Option<MarkdownConversion> {
        match token {
            "to-html" => Some(MarkdownConversion::ToHtml),
            "to-plain" => Some(MarkdownConversion::ToPlain),
            "html-to-markdown" => Some(MarkdownConversion::HtmlToMarkdown),
            _ => None,
        }
    }
}

/// Convert one entry; sensitive entries refused. Output
/// is re-checked for sensitive-looking content so a
/// conversion cannot assemble a secret from parts.
pub fn convert_entry_markdown(
    entry: &Entry,
    conversion: MarkdownConversion,
) -> Result<String, String> {
    guard_entry(entry)?;
    let out = match conversion {
        MarkdownConversion::ToHtml => markdown_to_html(&entry.text)?,
        MarkdownConversion::ToPlain => markdown_to_plain(&entry.text)?,
        MarkdownConversion::HtmlToMarkdown => html_to_markdown(&entry.text)?,
    };
    if looks_sensitive(&out) {
        return Err("converted output looks sensitive; refused".into());
    }
    Ok(out)
}

/// Outline of one entry; sensitive entries refused.
pub fn outline_for_entry(entry: &Entry) -> Result<Outline, String> {
    guard_entry(entry)?;
    markdown_outline(&entry.text)
}

/// Link audit of one entry; sensitive entries refused.
pub fn audit_links_for_entry(entry: &Entry) -> Result<LinkReport, String> {
    guard_entry(entry)?;
    audit_links(&entry.text)
}

/// History-wide heading census over non-sensitive
/// entries: total headings, entries with headings, and
/// the most common heading level. Sensitive entries are
/// excluded and not counted.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HeadingCensus {
    pub entries_scanned: usize,
    pub entries_with_headings: usize,
    pub total_headings: usize,
    pub unsafe_links: usize,
    /// Index 1..=6 counts by level (index 0 unused).
    pub by_level: [usize; 7],
    pub truncated: bool,
}

pub fn heading_census(history: &History) -> HeadingCensus {
    let mut census = HeadingCensus::default();
    for entry in history.entries.iter().take(MAX_MARKDOWN_ENTRIES) {
        if entry.is_sensitive() {
            continue;
        }
        census.entries_scanned += 1;
        if let Ok(outline) = markdown_outline(&entry.text) {
            if !outline.headings.is_empty() {
                census.entries_with_headings += 1;
            }
            census.total_headings = census.total_headings.saturating_add(outline.headings.len());
            for h in &outline.headings {
                if h.level >= 1 && h.level <= 6 {
                    census.by_level[h.level] = census.by_level[h.level].saturating_add(1);
                }
            }
            census.truncated |= outline.truncated;
        }
        if let Ok(report) = audit_links(&entry.text) {
            census.unsafe_links = census.unsafe_links.saturating_add(report.unsafe_count);
        }
    }
    if history.entries.len() > MAX_MARKDOWN_ENTRIES {
        census.truncated = true;
    }
    census
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{EntryKind, Source};

    fn entry(text: &str, sensitive: bool) -> Entry {
        Entry {
            id: 1,
            text: text.into(),
            kind: EntryKind::Text,
            pinned: false,
            created_unix: 100,
            source: Source::Manual,
            sensitive,
            copy_count: 1,
        }
    }

    #[test]
    fn headings_paragraphs_and_inline() {
        let html = markdown_to_html("# Title\n\nHello **bold** and *em* and `code<x>`.\n").unwrap();
        assert!(html.contains("<h1>Title</h1>"), "{html}");
        assert!(html.contains("<strong>bold</strong>"));
        assert!(html.contains("<em>em</em>"));
        assert!(html.contains("<code>code&lt;x&gt;</code>"));
    }

    #[test]
    fn raw_html_is_escaped_never_passed_through() {
        let html = markdown_to_html("hi <script>alert(1)</script> there").unwrap();
        assert!(!html.contains("<script>"), "{html}");
        assert!(html.contains("&lt;script&gt;"));
    }

    #[test]
    fn unsafe_link_destinations_drop_the_anchor() {
        let html = markdown_to_html(
            "[ok](https://example.com) [bad](javascript:alert(1)) [rel](/docs) [pr](//evil.example)",
        )
        .unwrap();
        assert!(
            html.contains("<a href=\"https://example.com\">ok</a>"),
            "{html}"
        );
        assert!(!html.contains("javascript:"), "{html}");
        assert!(html.contains("bad"));
        assert!(html.contains("<a href=\"/docs\">rel</a>"));
        assert!(!html.contains("evil.example"), "{html}");
    }

    #[test]
    fn lists_tasks_quotes_fences_and_rules() {
        let md = "- one\n- [x] done\n- [ ] open\n\n1. first\n2. second\n\n> quoted **text**\n\n```\nlet x = 1 < 2;\n```\n\n---\n";
        let html = markdown_to_html(md).unwrap();
        assert!(html.contains("<li data-depth=\"0\">one</li>"), "{html}");
        assert!(html.contains("checked"));
        assert!(html.contains("<ol>"));
        assert!(html.contains("<blockquote><p>quoted <strong>text</strong></p></blockquote>"));
        assert!(html.contains("let x = 1 &lt; 2;"));
        assert!(html.contains("<hr>"));
    }

    #[test]
    fn plain_conversion_keeps_safe_destinations() {
        let plain = markdown_to_plain(
            "# Notes\n\nSee [docs](https://example.com/d) and [x](javascript:bad).\n\n- item **one**\n",
        )
        .unwrap();
        assert!(plain.contains("Notes"), "{plain}");
        assert!(plain.contains("docs (https://example.com/d)"));
        assert!(!plain.contains("javascript:"));
        assert!(plain.contains("- item one"));
    }

    #[test]
    fn html_to_markdown_drops_scripts_and_unsafe_hrefs() {
        let md = html_to_markdown(
            "<h2>Head</h2><p>Hi <strong>there</strong> <a href=\"https://example.com\">link</a> <a href=\"javascript:x\">bad</a></p><script>evil()</script><ul><li>one</li><li>two</li></ul>",
        )
        .unwrap();
        assert!(md.contains("## Head"), "{md}");
        assert!(md.contains("**there**"));
        assert!(md.contains("[link](https://example.com)"));
        assert!(!md.contains("javascript:"));
        assert!(!md.contains("evil"));
        assert!(md.contains("- one"));
    }

    #[test]
    fn outline_slugs_dedupe_and_skip_detection() {
        let outline = markdown_outline(
            "# Intro\n\n### Deep\n\n## Intro\n\n```\n# not a heading\n```\n\nSetext\n======\n",
        )
        .unwrap();
        let slugs: Vec<&str> = outline.headings.iter().map(|h| h.slug.as_str()).collect();
        assert_eq!(slugs, vec!["intro", "deep", "intro-1", "setext"]);
        assert!(outline.has_level_skip);
        assert_eq!(outline.max_level, 3);
        assert!(outline.to_toc_markdown().contains("[Intro](#intro-1)"));
    }

    #[test]
    fn link_audit_counts_and_lines() {
        let report = audit_links("[a](https://example.com)\n![img](/x.png)\n[b](data:text/html,hi)\n```\n[c](https://ignored.example)\n```\n").unwrap();
        assert_eq!(report.links.len(), 3);
        assert_eq!(report.images, 1);
        assert_eq!(report.unsafe_count, 1);
        assert_eq!(report.links[2].line, 3);
        assert!(report.summary().contains("1 unsafe"));
    }

    #[test]
    fn destination_safety_matrix() {
        assert!(is_safe_destination("https://example.com/x?y=1"));
        assert!(is_safe_destination("mailto:a@example.com"));
        assert!(is_safe_destination("#frag"));
        assert!(is_safe_destination("docs/page.md"));
        assert!(!is_safe_destination("javascript:alert(1)"));
        assert!(!is_safe_destination("data:text/html;base64,xx"));
        assert!(!is_safe_destination("//evil.example"));
        assert!(!is_safe_destination("https://exa mple.com"));
        assert!(!is_safe_destination(""));
        assert!(!is_safe_destination("file:///etc/passwd"));
    }

    #[test]
    fn sensitive_entries_and_inputs_refused_everywhere() {
        let secret = entry("password: hunter2secret", false);
        assert!(convert_entry_markdown(&secret, MarkdownConversion::ToHtml).is_err());
        assert!(outline_for_entry(&secret).is_err());
        assert!(audit_links_for_entry(&secret).is_err());
        let flagged = entry("# innocent heading", true);
        assert!(convert_entry_markdown(&flagged, MarkdownConversion::ToPlain).is_err());
        assert!(markdown_to_html("# password: hunter2secret").is_err());
        assert!(html_to_markdown("<p>password: hunter2secret</p>").is_err());
        // Census excludes sensitive entries entirely.
        let mut history = History::new(10);
        history
            .entries
            .push(entry("# Visible\n\n[a](javascript:x)", false));
        let mut hidden = entry("# Hidden", true);
        hidden.id = 2;
        history.entries.push(hidden);
        let census = heading_census(&history);
        assert_eq!(census.entries_scanned, 1);
        assert_eq!(census.total_headings, 1);
        assert_eq!(census.unsafe_links, 1);
    }

    #[test]
    fn hostile_inputs_are_bounded_not_panicking() {
        let big = "x".repeat(MAX_MARKDOWN_INPUT_BYTES + 1);
        assert!(markdown_to_html(&big).is_err());
        // Unclosed markers, brackets, tags, fences.
        for input in [
            "**unclosed",
            "[label](no-close",
            "<a href=\"x\"",
            "```\nnever closed",
            ">>>>>>> deep",
            "- [ ] ",
            "#",
            "![",
            "<script>never closed",
            "\u{202e}bidi \u{1b}[31mred",
        ] {
            let _ = markdown_to_html(input).unwrap();
            let _ = markdown_to_plain(input).unwrap();
            let _ = html_to_markdown(input).unwrap();
            let _ = markdown_outline(input).unwrap();
        }
        let html = markdown_to_html("\u{202e}bidi \u{1b}[31mred").unwrap();
        assert!(!html.contains('\u{202e}'));
        assert!(!html.contains('\u{1b}'));
    }

    #[test]
    fn slug_rules() {
        assert_eq!(heading_slug("Hello, World!"), "hello-world");
        assert_eq!(heading_slug("  Multiple   Spaces  "), "multiple-spaces");
        assert_eq!(heading_slug("Café Über"), "café-über");
        assert_eq!(heading_slug("!!!"), "");
    }

    #[test]
    fn conversion_tokens_round_trip() {
        for c in [
            MarkdownConversion::ToHtml,
            MarkdownConversion::ToPlain,
            MarkdownConversion::HtmlToMarkdown,
        ] {
            assert_eq!(MarkdownConversion::from_token(c.token()), Some(c));
        }
        assert_eq!(MarkdownConversion::from_token("explode"), None);
    }
}
