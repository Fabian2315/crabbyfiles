//! Markdown heading operations (Leap-10): the document-
//! structure counterpart to the code-symbol `outline` and
//! `folding` modules. Those know functions and fold ranges;
//! this module knows prose structure — ATX (`#`) and setext
//! (`===`/`---` underlined) headings outside fenced code
//! blocks — and operates on it:
//!
//! - parse headings with GitHub-style anchor slugs
//!   (duplicates suffixed `-1`, `-2`, ...),
//! - build the heading tree and generate a table of
//!   contents (bulleted or ordered, level-filtered),
//! - insert/refresh a TOC between `<!-- toc -->` markers,
//! - section surgery: extract, move a section up/down past
//!   its sibling, promote/demote a whole section subtree,
//! - renumber headings (`1.`, `1.2`, ...) or strip existing
//!   numbering,
//! - structural diagnostics: skipped levels, multiple H1s,
//!   empty and duplicate headings.
//!
//! Honesty notes: this is a line scanner, not a CommonMark
//! parser. Indented code blocks (4+ spaces) are not treated
//! as fences, setext detection needs a non-blank text line
//! directly above the underline, and inline markup in titles
//! is stripped only for slugs (links/images/code spans keep
//! their text). Line endings normalise to `\n` in returned
//! text, matching the document model.
//!
//! Hostile-input rules: input bytes, lines and heading count
//! are capped; operations that would push a heading past
//! level 1..=6 refuse whole instead of clamping half a
//! subtree; nothing panics on unicode titles.

/// Most bytes one heading scan examines.
pub const MAX_HEADING_BYTES: usize = 1024 * 1024;
/// Most headings kept.
pub const MAX_HEADINGS: usize = 4_096;
/// Most chars kept from one heading title.
pub const MAX_TITLE_CHARS: usize = 512;
/// Marker lines delimiting a generated TOC.
pub const TOC_START: &str = "<!-- toc -->";
pub const TOC_END: &str = "<!-- /toc -->";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Heading {
    /// 0-based line of the heading (for setext, the title
    /// line; the underline is `line + 1`).
    pub line: usize,
    /// 1..=6.
    pub level: usize,
    pub title: String,
    /// GitHub-style anchor slug, deduplicated within the
    /// document.
    pub slug: String,
    /// True for setext (`===`/`---` underlined) headings.
    pub setext: bool,
}

fn split_lines(text: &str) -> (Vec<String>, bool) {
    if text.is_empty() {
        return (Vec::new(), false);
    }
    let trailing = text.ends_with('\n');
    let body = if trailing {
        &text[..text.len() - 1]
    } else {
        text
    };
    let lines = body
        .split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l).to_string())
        .collect();
    (lines, trailing)
}

fn join_lines(lines: &[String], trailing: bool) -> String {
    let mut text = lines.join("\n");
    if trailing && !text.is_empty() {
        text.push('\n');
    }
    text
}

/// Strip inline markup for display/slug purposes: code spans
/// keep their content, links/images keep their text,
/// emphasis markers and HTML tags drop.
pub fn plain_title(title: &str) -> String {
    let chars: Vec<char> = title.chars().collect();
    // Precompute bracket matches in one stack pass and the
    // last '>' position: rescanning from every '[' / '<'
    // is quadratic on bracket/angle floods with no closer.
    let mut bracket_match: Vec<Option<usize>> = vec![None; chars.len()];
    let mut stack: Vec<usize> = Vec::new();
    for (idx, &ch) in chars.iter().enumerate() {
        match ch {
            '[' => stack.push(idx),
            ']' => {
                if let Some(open) = stack.pop() {
                    bracket_match[open] = Some(idx);
                }
            }
            _ => {}
        }
    }
    let last_gt = chars.iter().rposition(|&c| c == '>');
    let mut out = String::new();
    let mut i = 0usize;
    while i < chars.len() {
        let c = chars[i];
        match c {
            '`' => {
                // Skip the backtick run, keep content until
                // the matching run (or end).
                let mut run = 0usize;
                while i < chars.len() && chars[i] == '`' {
                    run += 1;
                    i += 1;
                }
                let start = i;
                let mut end = chars.len();
                let mut j = i;
                while j < chars.len() {
                    if chars[j] == '`' {
                        let mut r = 0usize;
                        while j + r < chars.len() && chars[j + r] == '`' {
                            r += 1;
                        }
                        if r == run {
                            end = j;
                            j += r;
                            break;
                        }
                        j += r;
                    } else {
                        j += 1;
                    }
                }
                out.extend(&chars[start..end]);
                i = j;
            }
            '!' if chars.get(i + 1) == Some(&'[') => {
                i += 1; // fall through to link handling next
            }
            '[' => {
                // [text](url) or [text][ref]: keep text.
                let start = i + 1;
                let close = bracket_match[i];
                match close {
                    Some(close) => {
                        out.extend(&chars[start..close]);
                        i = close + 1;
                        // Skip (url) / [ref] tail.
                        if matches!(chars.get(i), Some('(') | Some('[')) {
                            let open = chars[i];
                            let shut = if open == '(' { ')' } else { ']' };
                            let mut d = 0usize;
                            while i < chars.len() {
                                if chars[i] == open {
                                    d += 1;
                                } else if chars[i] == shut {
                                    d -= 1;
                                    if d == 0 {
                                        i += 1;
                                        break;
                                    }
                                }
                                i += 1;
                            }
                        }
                    }
                    None => {
                        out.push(c);
                        i += 1;
                    }
                }
            }
            '<' => {
                // Drop an HTML tag; a lone '<' stays. The
                // last_gt guard keeps a '<' flood with no
                // '>' anywhere after it linear.
                // Only a tag-like opener drops: `< b >` and
                // `<3 ... >` are prose, not HTML.
                let tag_like = chars
                    .get(i + 1)
                    .is_some_and(|c| c.is_ascii_alphabetic() || matches!(c, '/' | '!' | '?'));
                match if tag_like && last_gt.is_some_and(|gt| gt > i) {
                    chars[i..].iter().position(|&c| c == '>')
                } else {
                    None
                } {
                    Some(rel) if rel > 1 => {
                        i += rel + 1;
                    }
                    _ => {
                        out.push(c);
                        i += 1;
                    }
                }
            }
            '*' | '_' | '~' => {
                i += 1; // emphasis markers
            }
            '\\' if i + 1 < chars.len() => {
                out.push(chars[i + 1]);
                i += 2;
            }
            _ => {
                out.push(c);
                i += 1;
            }
        }
    }
    out.trim().to_string()
}

/// GitHub-style anchor slug for one title (before dedupe):
/// lowercase, drop punctuation except `-`/`_`, spaces to
/// hyphens.
pub fn slugify(title: &str) -> String {
    let plain = plain_title(title);
    let mut slug = String::new();
    for c in plain.chars() {
        if c.is_alphanumeric() || c == '-' || c == '_' {
            slug.extend(c.to_lowercase());
        } else if c.is_whitespace() {
            slug.push('-');
        }
    }
    slug
}

/// Parse an ATX heading line: up to 3 leading spaces, 1-6
/// `#`, then space/end, title, optional closing hashes.
fn parse_atx(line: &str) -> Option<(usize, String)> {
    let (level, title) = parse_atx_full(line)?;
    Some((level, title.chars().take(MAX_TITLE_CHARS).collect()))
}

/// ATX parse without the stored-title cap. Rewrite operations
/// must rebuild lines from the full title: rebuilding from
/// the capped `Heading::title` silently dropped characters
/// past 512 (proof14).
fn parse_atx_full(line: &str) -> Option<(usize, String)> {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() && bytes[i] == b' ' && i < 4 {
        i += 1;
    }
    if i > 3 {
        return None; // indented code block territory
    }
    let start = i;
    while i < bytes.len() && bytes[i] == b'#' {
        i += 1;
    }
    let level = i - start;
    if level == 0 || level > 6 {
        return None;
    }
    if i < bytes.len() && bytes[i] != b' ' && bytes[i] != b'\t' {
        return None; // `#hashtag` is not a heading
    }
    let mut title = line[i..].trim().to_string();
    // Closing sequence: trailing hashes preceded by space.
    if title.ends_with('#') {
        let trimmed = title.trim_end_matches('#');
        if trimmed.ends_with(' ') || trimmed.is_empty() {
            title = trimmed.trim_end().to_string();
        }
    }
    Some((level, title))
}

/// Full (uncapped) title of heading `h` from its source line.
fn full_title(lines: &[String], h: &Heading) -> String {
    let Some(line) = lines.get(h.line) else {
        return h.title.clone();
    };
    if h.setext {
        line.trim().to_string()
    } else {
        parse_atx_full(line).map_or_else(|| h.title.clone(), |(_, t)| t)
    }
}

/// Fence marker at line start: returns (fence char, run len).
fn fence_marker(line: &str) -> Option<(char, usize)> {
    let trimmed = line.trim_start_matches(' ');
    if line.len() - trimmed.len() > 3 {
        return None;
    }
    let first = trimmed.chars().next()?;
    if first != '`' && first != '~' {
        return None;
    }
    let run = trimmed.chars().take_while(|&c| c == first).count();
    if run >= 3 {
        Some((first, run))
    } else {
        None
    }
}

/// All headings in `text`, in document order, slugs
/// deduplicated GitHub-style. Headings inside fenced code
/// blocks are not headings.
pub fn parse_headings(text: &str) -> Vec<Heading> {
    let mut text = text;
    if text.len() > MAX_HEADING_BYTES {
        let mut cut = MAX_HEADING_BYTES;
        while cut > 0 && !text.is_char_boundary(cut) {
            cut -= 1;
        }
        text = &text[..cut];
    }
    let (lines, _) = split_lines(text);
    let mut headings: Vec<Heading> = Vec::new();
    let mut fence: Option<(char, usize)> = None;
    let mut prev_was_text = false;
    for (idx, line) in lines.iter().enumerate() {
        if headings.len() >= MAX_HEADINGS {
            break;
        }
        if let Some((fc, run)) = fence {
            if let Some((c, r)) = fence_marker(line) {
                if c == fc && r >= run {
                    fence = None;
                }
            }
            prev_was_text = false;
            continue;
        }
        if let Some(marker) = fence_marker(line) {
            fence = Some(marker);
            prev_was_text = false;
            continue;
        }
        if let Some((level, title)) = parse_atx(line) {
            headings.push(Heading {
                line: idx,
                level,
                title,
                slug: String::new(),
                setext: false,
            });
            prev_was_text = false;
            continue;
        }
        // Setext underline: === (H1) or --- (H2) directly
        // under a plain text line. A `---` after a blank line
        // is a thematic break, not a heading.
        let trimmed = line.trim();
        let setext_level = if !trimmed.is_empty() && trimmed.chars().all(|c| c == '=') {
            Some(1)
        } else if !trimmed.is_empty() && trimmed.chars().all(|c| c == '-') {
            // A single `-` is a setext underline too
            // (proof21; outline already treated it so).
            Some(2)
        } else {
            None
        };
        if let Some(level) = setext_level {
            if prev_was_text && idx > 0 {
                let title = lines[idx - 1].trim().to_string();
                // The title line was provisionally plain text;
                // it cannot also be an ATX heading (handled
                // above) — record it now.
                headings.push(Heading {
                    line: idx - 1,
                    level,
                    title: title.chars().take(MAX_TITLE_CHARS).collect(),
                    slug: String::new(),
                    setext: true,
                });
                prev_was_text = false;
                continue;
            }
        }
        // List items, quotes, tables and indented code are
        // not setext titles (proof21: "- item" over "---"
        // became a heading; outline already guarded this).
        let list_item = ["- ", "* ", "+ "]
            .iter()
            .any(|marker| trimmed.starts_with(marker))
            || {
                let digits = trimmed.chars().take_while(|c| c.is_ascii_digit()).count();
                digits > 0
                    && matches!(trimmed[digits..].chars().next(), Some('.' | ')'))
                    && trimmed[digits + 1..].starts_with([' ', '\t'])
            };
        prev_was_text = !trimmed.is_empty()
            && line.len() - line.trim_start_matches(' ').len() <= 3
            && !list_item
            && !trimmed.starts_with(['>', '|']);
    }
    // Deduplicate slugs in document order. Hash-based: a
    // linear scan per candidate is cubic on a document of
    // thousands of identically-titled headings.
    let mut used: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut next_suffix: std::collections::HashMap<String, usize> =
        std::collections::HashMap::new();
    for h in &mut headings {
        // Slug from the full title (proof21: the stored
        // title is capped at 512 chars, so long headings
        // differing past the cap got anchors matching
        // neither GitHub anchor).
        let base = slugify(&full_title(&lines, h));
        if used.insert(base.clone()) {
            h.slug = base;
        } else {
            let mut n = next_suffix.get(&base).copied().unwrap_or(1);
            loop {
                let candidate = format!("{base}-{n}");
                n += 1;
                if used.insert(candidate.clone()) {
                    h.slug = candidate;
                    break;
                }
            }
            next_suffix.insert(base, n);
        }
    }
    headings
}

/// One node of the heading tree.
pub struct HeadingNode {
    /// Index into the headings slice.
    pub heading: usize,
    pub children: Vec<HeadingNode>,
}

// Manual Clone/PartialEq/Debug/Drop: derived impls and the
// implicit drop recursed per nesting level; forged headings
// with ever-increasing levels build arbitrarily deep trees.
// Clone/equality are exact and iterative; Debug keeps the
// derived format but truncates past a depth cap.
impl Clone for HeadingNode {
    fn clone(&self) -> HeadingNode {
        let mut stack: Vec<(&HeadingNode, bool)> = vec![(self, false)];
        let mut done: Vec<HeadingNode> = Vec::new();
        while let Some((node, visited)) = stack.pop() {
            if visited {
                let children = done.split_off(done.len() - node.children.len());
                done.push(HeadingNode {
                    heading: node.heading,
                    children,
                });
            } else {
                stack.push((node, true));
                for child in node.children.iter().rev() {
                    stack.push((child, false));
                }
            }
        }
        done.pop().unwrap_or(HeadingNode {
            heading: 0,
            children: Vec::new(),
        })
    }
}

impl PartialEq for HeadingNode {
    fn eq(&self, other: &HeadingNode) -> bool {
        let mut stack: Vec<(&HeadingNode, &HeadingNode)> = vec![(self, other)];
        while let Some((a, b)) = stack.pop() {
            if a.heading != b.heading || a.children.len() != b.children.len() {
                return false;
            }
            stack.extend(a.children.iter().zip(b.children.iter()));
        }
        true
    }
}
impl Eq for HeadingNode {}

impl std::fmt::Debug for HeadingNode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        thread_local! {
            static DEPTH: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
        }
        struct Guard;
        impl Drop for Guard {
            fn drop(&mut self) {
                DEPTH.with(|d| d.set(d.get().saturating_sub(1)));
            }
        }
        let depth = DEPTH.with(|d| {
            let depth = d.get();
            d.set(depth + 1);
            depth
        });
        let _guard = Guard;
        if depth >= 64 {
            return f.write_str("HeadingNode { … }");
        }
        f.debug_struct("HeadingNode")
            .field("heading", &self.heading)
            .field("children", &self.children)
            .finish()
    }
}

impl Drop for HeadingNode {
    fn drop(&mut self) {
        let mut stack: Vec<HeadingNode> = std::mem::take(&mut self.children);
        while let Some(mut node) = stack.pop() {
            stack.append(&mut node.children);
        }
    }
}

/// Nest headings by level. A heading becomes a child of the
/// nearest preceding heading with a smaller level; skipped
/// levels nest directly (diagnostics flag them separately).
pub fn heading_tree(headings: &[Heading]) -> Vec<HeadingNode> {
    // Iterative with an explicit frame stack: forged levels
    // increasing without bound made the recursive build (and
    // the resulting tree's drop) overflow the call stack.
    struct Frame {
        level: usize,
        nodes: Vec<HeadingNode>,
    }
    let mut stack: Vec<Frame> = vec![Frame {
        level: 0,
        nodes: Vec::new(),
    }];
    for (idx, h) in headings.iter().enumerate() {
        if h.level == 0 {
            // The recursive build stopped at a level-0 heading
            // (levels are 1..=6; 0 is forged input).
            break;
        }
        // Close every frame whose parent level is >= this
        // heading's level, attaching each as the last node's
        // children in its parent frame.
        while stack.len() > 1 && h.level <= stack.last().unwrap().level {
            let frame = stack.pop().unwrap();
            if let Some(parent) = stack.last_mut().unwrap().nodes.last_mut() {
                parent.children = frame.nodes;
            }
        }
        stack.last_mut().unwrap().nodes.push(HeadingNode {
            heading: idx,
            children: Vec::new(),
        });
        stack.push(Frame {
            level: h.level,
            nodes: Vec::new(),
        });
    }
    while stack.len() > 1 {
        let frame = stack.pop().unwrap();
        if let Some(parent) = stack.last_mut().unwrap().nodes.last_mut() {
            parent.children = frame.nodes;
        }
    }
    stack.pop().unwrap().nodes
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TocOptions {
    pub min_level: usize,
    pub max_level: usize,
    pub ordered: bool,
}

impl Default for TocOptions {
    fn default() -> Self {
        Self {
            min_level: 1,
            max_level: 6,
            ordered: false,
        }
    }
}

/// Generate a Markdown table of contents linking to heading
/// anchors. Indentation is relative to the shallowest
/// included heading, so a document whose top level is H2
/// still starts flush left.
pub fn generate_toc(text: &str, options: &TocOptions) -> String {
    let headings = parse_headings(text);
    let min_level = options.min_level.clamp(1, 6);
    let max_level = options.max_level.clamp(min_level, 6);
    let included: Vec<&Heading> = headings
        .iter()
        .filter(|h| h.level >= min_level && h.level <= max_level)
        .collect();
    let base = included.iter().map(|h| h.level).min().unwrap_or(1);
    let mut counters: Vec<usize> = Vec::new();
    let mut lines: Vec<String> = Vec::new();
    for h in included {
        let depth = h.level - base;
        let indent = "  ".repeat(depth);
        let title = plain_title(&h.title);
        let title = if title.is_empty() {
            "(untitled)".to_string()
        } else {
            title
        };
        if options.ordered {
            counters.resize(depth + 1, 0);
            counters[depth] += 1;
            let number = counters[depth];
            lines.push(format!("{indent}{number}. [{title}](#{})", h.slug));
        } else {
            lines.push(format!("{indent}- [{title}](#{})", h.slug));
        }
    }
    lines.join("\n")
}

/// Insert or refresh the TOC between `<!-- toc -->` and
/// `<!-- /toc -->` markers. Without markers, a marked TOC
/// is inserted after the first heading (or at the top when
/// there is none). Returns the new text; running it twice
/// is idempotent.
pub fn update_toc(text: &str, options: &TocOptions) -> String {
    let toc = generate_toc(text, options);
    let (lines, trailing) = split_lines(text);
    // Markers inside fenced code are code, not markers
    // (proof25: fenced content was replaced by a TOC), and
    // the end marker must follow the start marker (a stray
    // reversed end marker made update non-idempotent).
    let mut fence: Option<(char, usize)> = None;
    let mut start = None;
    let mut end = None;
    for (idx, line) in lines.iter().enumerate() {
        if let Some((fc, run)) = fence {
            if let Some((c, r)) = fence_marker(line) {
                if c == fc && r >= run {
                    fence = None;
                }
            }
            continue;
        }
        if let Some(marker) = fence_marker(line) {
            fence = Some(marker);
            continue;
        }
        if start.is_none() && line.trim() == TOC_START {
            start = Some(idx);
        } else if start.is_some() && end.is_none() && line.trim() == TOC_END {
            end = Some(idx);
        }
    }
    let mut out: Vec<String> = Vec::new();
    match (start, end) {
        (Some(s), Some(e)) if e > s => {
            out.extend(lines[..=s].iter().cloned());
            if !toc.is_empty() {
                out.extend(toc.lines().map(|l| l.to_string()));
            }
            out.extend(lines[e..].iter().cloned());
        }
        _ => {
            let headings = parse_headings(text);
            let insert_at = headings
                .first()
                .map(|h| if h.setext { h.line + 2 } else { h.line + 1 })
                .unwrap_or(0);
            out.extend(lines[..insert_at].iter().cloned());
            out.push(String::new());
            out.push(TOC_START.to_string());
            if !toc.is_empty() {
                out.extend(toc.lines().map(|l| l.to_string()));
            }
            out.push(TOC_END.to_string());
            out.extend(lines[insert_at..].iter().cloned());
        }
    }
    join_lines(&out, trailing)
}

/// Line range `[start, end)` of the section headed at
/// `heading_line`: from the heading to just before the next
/// heading of the same or shallower level (or EOF).
pub fn section_range(text: &str, heading_line: usize) -> Option<(usize, usize)> {
    let headings = parse_headings(text);
    let idx = headings.iter().position(|h| h.line == heading_line)?;
    let level = headings[idx].level;
    let (lines, _) = split_lines(text);
    let end = headings[idx + 1..]
        .iter()
        .find(|h| h.level <= level)
        .map(|h| h.line)
        .unwrap_or(lines.len());
    Some((heading_line, end))
}

/// The section text headed at `heading_line`, heading
/// included.
pub fn extract_section(text: &str, heading_line: usize) -> Option<String> {
    let (start, end) = section_range(text, heading_line)?;
    let (lines, _) = split_lines(text);
    Some(lines[start..end].join("\n"))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MoveDirection {
    Up,
    Down,
}

/// Move the section headed at `heading_line` past its
/// previous/next sibling section (same level, same parent).
/// Returns `None` when there is no such sibling — sections
/// never jump across a shallower heading.
pub fn move_section(text: &str, heading_line: usize, dir: MoveDirection) -> Option<String> {
    let headings = parse_headings(text);
    let idx = headings.iter().position(|h| h.line == heading_line)?;
    let level = headings[idx].level;
    let (lines, trailing) = split_lines(text);
    let (start, end) = section_range(text, heading_line)?;
    // Sibling search: same level before any shallower one.
    let sibling = match dir {
        MoveDirection::Down => {
            let mut found = None;
            for h in &headings[idx + 1..] {
                if h.level < level {
                    break;
                }
                if h.level == level {
                    found = Some(h.line);
                    break;
                }
            }
            found?
        }
        MoveDirection::Up => {
            let mut found = None;
            for h in headings[..idx].iter().rev() {
                if h.level < level {
                    break;
                }
                if h.level == level {
                    found = Some(h.line);
                    break;
                }
            }
            found?
        }
    };
    let (sib_start, sib_end) = section_range(text, sibling)?;
    let mut out: Vec<String> = Vec::new();
    match dir {
        MoveDirection::Down => {
            out.extend(lines[..start].iter().cloned());
            out.extend(lines[sib_start..sib_end].iter().cloned());
            out.extend(lines[start..end].iter().cloned());
            out.extend(lines[sib_end..].iter().cloned());
        }
        MoveDirection::Up => {
            out.extend(lines[..sib_start].iter().cloned());
            out.extend(lines[start..end].iter().cloned());
            out.extend(lines[sib_start..sib_end].iter().cloned());
            out.extend(lines[end..].iter().cloned());
        }
    }
    Some(join_lines(&out, trailing))
}

/// Promote (`delta = -1`) or demote (`delta = +1`) every
/// heading in the section headed at `heading_line`, subtree
/// included. Refuses whole (`None`) if any heading would
/// leave levels 1..=6 or a setext heading would need a level
/// setext cannot express (only 1/2) — setext headings are
/// rewritten as ATX when their level changes. Returns the
/// new text and how many headings changed.
pub fn shift_section_level(
    text: &str,
    heading_line: usize,
    delta: isize,
) -> Option<(String, usize)> {
    if delta == 0 {
        return Some((text.to_string(), 0));
    }
    let (start, end) = section_range(text, heading_line)?;
    let headings = parse_headings(text);
    let in_section: Vec<&Heading> = headings
        .iter()
        .filter(|h| h.line >= start && h.line < end)
        .collect();
    for h in &in_section {
        // Checked: a forged isize::MAX delta overflowed.
        let new_level = (h.level as isize).checked_add(delta)?;
        if !(1..=6).contains(&new_level) {
            return None;
        }
    }
    let (mut lines, trailing) = split_lines(text);
    // Rewrite from the bottom up so setext underline removal
    // cannot shift the lines of headings yet to process.
    let mut changed = 0usize;
    for h in in_section.iter().rev() {
        let new_level = (h.level as isize + delta) as usize;
        let hashes = "#".repeat(new_level);
        let title = full_title(&lines, h);
        if title.is_empty() {
            lines[h.line] = hashes;
        } else {
            lines[h.line] = format!("{hashes} {title}");
        }
        if h.setext && h.line + 1 < lines.len() {
            lines.remove(h.line + 1);
        }
        changed += 1;
    }
    Some((join_lines(&lines, trailing), changed))
}

/// Strip an existing numeric prefix (`1.`, `1.2`, `1.2.3)`)
/// from a title, returning the bare title.
fn strip_numbering(title: &str) -> &str {
    // A numbering prefix is digits joined by dots, with an
    // optional trailing dot or closing paren, then a space:
    // `1.`, `1.2`, `1.2.3.`, `1)`. A bare number (`2026
    // report`) is a title, not numbering, and stays.
    let rest = title.trim_start();
    let bytes = rest.as_bytes();
    let mut i = 0usize;
    let mut saw_dot = false;
    loop {
        let digits_start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == digits_start {
            return rest;
        }
        if i < bytes.len() && bytes[i] == b'.' {
            saw_dot = true;
            i += 1;
            // Another digit group follows, or the dot was the
            // terminator (`1. Title`).
            if i < bytes.len() && bytes[i].is_ascii_digit() {
                continue;
            }
            break;
        }
        break;
    }
    if i < bytes.len() && bytes[i] == b')' {
        saw_dot = true; // `1)` counts as marked numbering
        i += 1;
    }
    if !saw_dot {
        return rest;
    }
    if i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t') {
        rest[i..].trim_start()
    } else if i == bytes.len() {
        ""
    } else {
        rest
    }
}

/// Renumber headings with dotted counters relative to the
/// shallowest heading (`1`, `1.1`, `1.2`, `2`, ...),
/// replacing any existing numbering. Setext headings become
/// ATX so the number has somewhere to live. Headings deeper
/// than `max_level` are left alone.
pub fn renumber_headings(text: &str, max_level: usize) -> String {
    let max_level = max_level.clamp(1, 6);
    let headings = parse_headings(text);
    let base = headings.iter().map(|h| h.level).min().unwrap_or(1);
    let (mut lines, trailing) = split_lines(text);
    let mut counters: Vec<usize> = Vec::new();
    // Collect rewrites first (setext underline removal shifts
    // lines, so apply bottom-up afterwards).
    let mut rewrites: Vec<(usize, String, bool)> = Vec::new();
    for h in &headings {
        if h.level > max_level {
            continue;
        }
        let depth = h.level - base;
        counters.resize(depth + 1, 0);
        // Missing ancestors (doc starts at H2, or H1 -> H3)
        // count as the first of their level, not 0: the old
        // numbering emitted 0.1 / 1.0.1.
        for ancestor in counters[..depth].iter_mut() {
            if *ancestor == 0 {
                *ancestor = 1;
            }
        }
        counters[depth] += 1;
        let number = counters
            .iter()
            .map(|n| n.to_string())
            .collect::<Vec<_>>()
            .join(".");
        let title = full_title(&lines, h);
        let bare = strip_numbering(&title);
        let hashes = "#".repeat(h.level);
        // Top level gets a trailing dot (`1. Title`), deeper
        // levels are already dotted (`1.1 Alpha`); both forms
        // are recognised by `strip_numbering`.
        let label = if depth == 0 {
            format!("{number}.")
        } else {
            number
        };
        let line = if bare.is_empty() {
            format!("{hashes} {label}")
        } else {
            format!("{hashes} {label} {bare}")
        };
        rewrites.push((h.line, line, h.setext));
    }
    for (line, replacement, setext) in rewrites.into_iter().rev() {
        lines[line] = replacement;
        if setext && line + 1 < lines.len() {
            lines.remove(line + 1);
        }
    }
    join_lines(&lines, trailing)
}

/// Remove numeric prefixes from all headings.
pub fn strip_heading_numbering(text: &str) -> String {
    let headings = parse_headings(text);
    let (mut lines, trailing) = split_lines(text);
    for h in headings.iter().rev() {
        let title = full_title(&lines, h);
        let bare = strip_numbering(&title);
        if bare == title.trim() {
            continue;
        }
        let hashes = "#".repeat(h.level);
        lines[h.line] = if bare.is_empty() {
            hashes
        } else {
            format!("{hashes} {bare}")
        };
        if h.setext && h.line + 1 < lines.len() {
            lines.remove(h.line + 1);
        }
    }
    join_lines(&lines, trailing)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeadingDiagKind {
    SkippedLevel,
    MultipleH1,
    EmptyTitle,
    DuplicateTitle,
    NoH1,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeadingDiagnostic {
    pub kind: HeadingDiagKind,
    pub line: usize,
    pub message: String,
}

/// Structural diagnostics for a document's headings.
pub fn heading_diagnostics(text: &str) -> Vec<HeadingDiagnostic> {
    let headings = parse_headings(text);
    let mut out: Vec<HeadingDiagnostic> = Vec::new();
    if !headings.is_empty() && !headings.iter().any(|h| h.level == 1) {
        out.push(HeadingDiagnostic {
            kind: HeadingDiagKind::NoH1,
            line: headings[0].line,
            message: "document has headings but no H1".to_string(),
        });
    }
    let mut h1_seen = false;
    let mut titles: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut prev_level = 0usize;
    for h in &headings {
        if prev_level > 0 && h.level > prev_level + 1 {
            out.push(HeadingDiagnostic {
                kind: HeadingDiagKind::SkippedLevel,
                line: h.line,
                message: format!("heading level jumps from H{prev_level} to H{}", h.level),
            });
        }
        if h.level == 1 {
            if h1_seen {
                out.push(HeadingDiagnostic {
                    kind: HeadingDiagKind::MultipleH1,
                    line: h.line,
                    message: "more than one H1 heading".to_string(),
                });
            }
            h1_seen = true;
        }
        let plain = plain_title(&h.title);
        if !plain.chars().any(|c| c.is_alphanumeric()) {
            // Punctuation-only titles have no plain title;
            // keying duplicates on "" flagged !!! vs ??? as
            // duplicates of each other.
            out.push(HeadingDiagnostic {
                kind: HeadingDiagKind::EmptyTitle,
                line: h.line,
                message: "heading has no title".to_string(),
            });
        } else {
            let key = plain.to_lowercase();
            if titles.contains(&key) {
                out.push(HeadingDiagnostic {
                    kind: HeadingDiagKind::DuplicateTitle,
                    line: h.line,
                    message: format!("duplicate heading title {:?}", h.title),
                });
            } else {
                titles.insert(key);
            }
        }
        prev_level = h.level;
    }
    out
}

/// Counts-only summary for agent/status reporting.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HeadingReport {
    pub headings: usize,
    pub h1_count: usize,
    pub max_level: usize,
    pub diagnostics: usize,
}

pub fn heading_report(text: &str) -> HeadingReport {
    let headings = parse_headings(text);
    HeadingReport {
        headings: headings.len(),
        h1_count: headings.iter().filter(|h| h.level == 1).count(),
        max_level: headings.iter().map(|h| h.level).max().unwrap_or(0),
        diagnostics: heading_diagnostics(text).len(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DOC: &str = "# Title\n\nintro\n\n## Alpha\n\na body\n\n### Alpha Detail\n\ndetail\n\n## Beta\n\nb body\n";

    #[test]
    fn parses_atx_and_setext_skipping_fences() {
        let text = "# One\n\n```\n# not a heading\n```\n\nTwo\n---\n\n#hashtag\n\n####### seven\n";
        let hs = parse_headings(text);
        assert_eq!(hs.len(), 2);
        assert_eq!((hs[0].level, hs[0].title.as_str()), (1, "One"));
        assert_eq!(
            (hs[1].level, hs[1].title.as_str(), hs[1].setext),
            (2, "Two", true)
        );
    }

    #[test]
    fn closing_hashes_and_empty_heading() {
        let hs = parse_headings("## Closed ##\n\n##\n\n## C# notes\n");
        assert_eq!(hs[0].title, "Closed");
        assert_eq!(hs[1].title, "");
        assert_eq!(hs[2].title, "C# notes");
    }

    #[test]
    fn slugs_github_style_with_dedupe() {
        let hs =
            parse_headings("# Hello, World!\n\n## Hello World\n\n## `code` & [link](http://x)\n");
        assert_eq!(hs[0].slug, "hello-world");
        assert_eq!(hs[1].slug, "hello-world-1");
        assert_eq!(hs[2].slug, "code--link");
        assert_eq!(slugify("Ünïcode Tïtle"), "ünïcode-tïtle");
    }

    #[test]
    fn plain_title_strips_markup() {
        assert_eq!(plain_title("**Bold** and `code`"), "Bold and code");
        assert_eq!(plain_title("[text](url) ![alt](img)"), "text alt");
        assert_eq!(plain_title("a <b>b</b> c"), "a b c");
    }

    #[test]
    fn tree_nests_by_level() {
        let hs = parse_headings(DOC);
        let tree = heading_tree(&hs);
        assert_eq!(tree.len(), 1);
        assert_eq!(tree[0].children.len(), 2);
        assert_eq!(tree[0].children[0].children.len(), 1);
    }

    #[test]
    fn toc_generation_and_filtering() {
        let toc = generate_toc(DOC, &TocOptions::default());
        assert_eq!(
            toc,
            "- [Title](#title)\n  - [Alpha](#alpha)\n    - [Alpha Detail](#alpha-detail)\n  - [Beta](#beta)"
        );
        let toc = generate_toc(
            DOC,
            &TocOptions {
                min_level: 2,
                max_level: 2,
                ordered: true,
            },
        );
        assert_eq!(toc, "1. [Alpha](#alpha)\n2. [Beta](#beta)");
    }

    #[test]
    fn update_toc_inserts_then_refreshes_idempotently() {
        let once = update_toc(DOC, &TocOptions::default());
        assert!(once.contains("<!-- toc -->\n- [Title](#title)"));
        let twice = update_toc(&once, &TocOptions::default());
        assert_eq!(once, twice);
        // Refresh picks up a renamed heading.
        let renamed = once.replace("## Beta", "## Gamma");
        let refreshed = update_toc(&renamed, &TocOptions::default());
        assert!(refreshed.contains("[Gamma](#gamma)"));
        assert!(!refreshed.contains("[Beta]"));
    }

    #[test]
    fn section_range_and_extract() {
        let (start, end) = section_range(DOC, 4).unwrap();
        assert_eq!((start, end), (4, 12));
        let section = extract_section(DOC, 4).unwrap();
        assert!(section.starts_with("## Alpha"));
        assert!(section.contains("### Alpha Detail"));
        assert!(!section.contains("## Beta"));
        assert!(section_range(DOC, 5).is_none(), "not a heading line");
    }

    #[test]
    fn move_section_swaps_siblings_only() {
        let moved = move_section(DOC, 4, MoveDirection::Down).unwrap();
        assert!(moved.find("## Beta").unwrap() < moved.find("## Alpha").unwrap());
        let back = move_section(
            &moved,
            moved.lines().position(|l| l == "## Alpha").unwrap(),
            MoveDirection::Up,
        )
        .unwrap();
        assert_eq!(back, DOC);
        // First H2 cannot move up past the H1; H1 has no sibling.
        assert!(move_section(DOC, 4, MoveDirection::Up).is_none());
        assert!(move_section(DOC, 0, MoveDirection::Down).is_none());
    }

    #[test]
    fn shift_section_level_promotes_subtree() {
        let (out, changed) = shift_section_level(DOC, 4, 1).unwrap();
        assert_eq!(changed, 2);
        assert!(out.contains("### Alpha\n"));
        assert!(out.contains("#### Alpha Detail"));
        // Promoting the H1 (whole doc) would break level 1.
        assert!(shift_section_level(DOC, 0, -1).is_none());
        // Demoting past H6 refuses whole.
        let deep = "# A\n\n###### Deep\n";
        assert!(shift_section_level(deep, 0, 1).is_none());
    }

    #[test]
    fn shift_rewrites_setext_as_atx() {
        let text = "Title\n=====\n\nBody\n";
        let (out, changed) = shift_section_level(text, 0, 1).unwrap();
        assert_eq!(changed, 1);
        assert_eq!(out, "## Title\n\nBody\n");
    }

    #[test]
    fn renumber_and_strip() {
        let out = renumber_headings(DOC, 6);
        assert!(out.contains("# 1. Title"));
        assert!(out.contains("## 1.1 Alpha"));
        assert!(out.contains("### 1.1.1 Alpha Detail"));
        assert!(out.contains("## 1.2 Beta"));
        // Renumbering again replaces, not stacks.
        assert_eq!(renumber_headings(&out, 6), out);
        let stripped = strip_heading_numbering(&out);
        assert_eq!(stripped, DOC);
    }

    #[test]
    fn diagnostics_flag_structure_problems() {
        let text = "## Start\n\n#### Skipped\n\n# One\n\n# Two\n\n## Start\n\n##\n";
        let diags = heading_diagnostics(text);
        let kinds: Vec<HeadingDiagKind> = diags.iter().map(|d| d.kind).collect();
        assert!(kinds.contains(&HeadingDiagKind::SkippedLevel));
        assert!(kinds.contains(&HeadingDiagKind::MultipleH1));
        assert!(kinds.contains(&HeadingDiagKind::DuplicateTitle));
        assert!(kinds.contains(&HeadingDiagKind::EmptyTitle));
        assert!(!kinds.contains(&HeadingDiagKind::NoH1));
        let diags = heading_diagnostics("## Only H2\n");
        assert_eq!(diags[0].kind, HeadingDiagKind::NoH1);
        assert!(heading_diagnostics(DOC).is_empty());
    }

    #[test]
    fn thematic_break_is_not_setext() {
        let hs = parse_headings("para\n\n---\n\nmore\n");
        assert!(hs.is_empty());
    }

    #[test]
    fn report_counts() {
        let r = heading_report(DOC);
        assert_eq!(r.headings, 4);
        assert_eq!(r.h1_count, 1);
        assert_eq!(r.max_level, 3);
        assert_eq!(r.diagnostics, 0);
    }

    #[test]
    fn hostile_inputs_do_not_panic() {
        let big = "# x\n".repeat(100_000);
        assert!(parse_headings(&big).len() <= MAX_HEADINGS);
        let _ = update_toc("", &TocOptions::default());
        let _ = renumber_headings("no headings\n", 6);
        assert!(move_section("", 0, MoveDirection::Down).is_none());
        assert_eq!(generate_toc("", &TocOptions::default()), "");
    }

    #[test]
    fn proof5_plain_title_bracket_flood_is_linear() {
        // Each '[' rescanned for its matching ']' and each '<'
        // rescanned for '>', both quadratic on floods.
        let brackets = "[".repeat(100_000);
        assert_eq!(plain_title(&brackets).len(), 100_000);
        let angles = "<".repeat(100_000);
        assert_eq!(plain_title(&angles).len(), 100_000);
        let ticks = "`a".repeat(50_000);
        let _ = plain_title(&ticks);
    }
    #[test]
    fn proof7_heading_tree_forged_depth_and_duplicate_titles() {
        // Forged pub-field headings with ever-increasing levels
        // recursed heading_tree (and derived Clone/Debug/Eq/Drop
        // of HeadingNode) to stack overflow.
        let headings: Vec<Heading> = (1..=50_000usize)
            .map(|level| Heading {
                line: level,
                level,
                title: format!("h{level}"),
                slug: String::new(),
                setext: false,
            })
            .collect();
        let tree = heading_tree(&headings);
        let mut depth = 0usize;
        let mut node = &tree[0];
        loop {
            depth += 1;
            match node.children.first() {
                Some(child) => node = child,
                None => break,
            }
        }
        assert_eq!(depth, 50_000);
        let cloned = tree.clone();
        assert!(cloned == tree);
        assert!(format!("{tree:?}").len() < 100_000);
        drop(cloned);
        drop(tree);
        // Duplicate-title check was a linear scan per heading.
        let mut text = String::new();
        for i in 0..4_096 {
            text.push_str(&format!("# {} {i}\n", "t".repeat(200)));
        }
        let diags = heading_diagnostics(&text);
        assert!(diags
            .iter()
            .all(|d| d.kind != HeadingDiagKind::DuplicateTitle));
    }
    #[test]
    fn proof12_shift_level_extreme_delta_no_overflow() {
        assert!(shift_section_level("# A\n", 0, isize::MAX).is_none());
        assert!(shift_section_level("# A\n", 0, isize::MIN).is_none());
    }
    #[test]
    fn proof12_renumber_missing_ancestors_not_zero() {
        let out = renumber_headings("## Sub\n# Top\n## Sub2\n", 6);
        assert_eq!(out, "## 1.1 Sub\n# 2. Top\n## 2.1 Sub2\n");
        let out = renumber_headings("# A\n### Deep\n", 6);
        assert_eq!(out, "# 1. A\n### 1.1.1 Deep\n");
    }
    #[test]
    fn proof12_plain_title_angle_brackets_not_always_tags() {
        assert_eq!(plain_title("a < b > c"), "a < b > c");
        assert_eq!(plain_title("x <3 and y > z"), "x <3 and y > z");
        assert_eq!(plain_title("x <b>bold</b>"), "x bold");
    }
    #[test]
    fn proof12_punctuation_only_titles_not_duplicates() {
        let diags = heading_diagnostics("# !!!\n# ???\n");
        assert!(
            diags
                .iter()
                .all(|d| d.kind != HeadingDiagKind::DuplicateTitle),
            "{diags:?}"
        );
        assert_eq!(
            diags
                .iter()
                .filter(|d| d.kind == HeadingDiagKind::EmptyTitle)
                .count(),
            2
        );
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    #[test]
    fn proof14_rewrites_keep_titles_over_cap() {
        let title = "a".repeat(600);
        let text = format!("# {title}\n");
        assert!(renumber_headings(&text, 6).contains(&title));
        let (shifted, _) = shift_section_level(&text, 0, 1).unwrap();
        assert!(shifted.contains(&title), "shifted title truncated");
        let numbered = format!("# 1. {title}\n");
        assert!(strip_heading_numbering(&numbered).contains(&title));
    }
}
