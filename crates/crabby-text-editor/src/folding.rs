//! Code folding model + minimap viewport mapping.
//!
//! Fold ranges are computed lexically (honest scope, same spirit as
//! the outline): bracket blocks (`{}`, `[]`, `()`) with strings and
//! comments skipped, comment blocks (consecutive line comments,
//! `/* … */`, `<!-- … -->`, Python docstrings), HTML/XML tag
//! blocks, indentation blocks for Python/YAML/plain text,
//! Markdown heading sections (fenced code excluded), explicit
//! region markers
//! (`#region`, `// region`, `<!-- #region -->`, `-- region`, …) and
//! vim `{{{` / `}}}` fold markers. This is not a parser — a bracket
//! inside a raw string, a regex literal or a macro can still fool
//! it — but ranges are always well-nested after normalisation,
//! which is the invariant the view depends on.
//!
//! Collapsed state is keyed by start line *plus* a fingerprint of
//! the start line's trimmed text, so inserting lines above a folded
//! block re-anchors the collapse to the same block on the next
//! [`FoldState::prune`] instead of silently folding a neighbour.
//! The same `(line, fingerprint)` pairs are what the session file
//! persists per file (see `session.rs`).

use std::collections::BTreeMap;

use crate::{Document, Language};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FoldKind {
    /// `{ … }` block.
    Brace,
    /// `[ … ]` or `( … )` block spanning lines.
    Bracket,
    Indent,
    Heading,
    Region,
    /// Consecutive line comments, a block comment, an HTML
    /// comment, or a Python docstring.
    Comment,
    /// HTML/XML element (`<div> … </div>`).
    Tag,
    /// Vim-style `{{{` … `}}}` marker pair.
    Marker,
}

/// Cap on persisted collapsed-fold entries accepted.
pub const MAX_COLLAPSED_FOLDS: usize = 200_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FoldRange {
    /// First line of the block (stays visible when folded).
    pub start_line: usize,
    /// Last line hidden when folded (inclusive).
    pub end_line: usize,
    /// Nesting depth, 0 = outermost.
    pub level: usize,
    pub kind: FoldKind,
    /// Fingerprint of the trimmed start-line text (FNV-1a; 0 only
    /// for a blank start line, which ranges never have).
    pub fingerprint: u64,
}

impl FoldRange {
    pub fn hidden_lines(&self) -> usize {
        self.end_line.saturating_sub(self.start_line)
    }
    pub fn contains(&self, line: usize) -> bool {
        line > self.start_line && line <= self.end_line
    }
}

/// FNV-1a over the trimmed line. Stable across runs (unlike
/// `DefaultHasher`), which persistence requires.
pub fn line_fingerprint(line: &str) -> u64 {
    let t = line.trim();
    if t.is_empty() {
        return 0;
    }
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in t.bytes() {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    // Keep 0 reserved for "unknown" (legacy persisted entries).
    if hash == 0 {
        1
    } else {
        hash
    }
}

/// Compute all fold ranges for a document, sorted by start line
/// (outer before inner on ties), levels assigned by nesting.
pub fn compute_folds(doc: &Document) -> Vec<FoldRange> {
    let lines: Vec<&str> = doc.text.lines().collect();
    let lang = doc.language();
    let mut raw: Vec<(usize, usize, FoldKind)> = Vec::new();
    raw.extend(bracket_folds(&lines, lang));
    raw.extend(comment_folds(&lines, lang));
    if lang == Language::Html {
        raw.extend(tag_folds(&lines));
    }
    raw.extend(region_folds(&lines));
    raw.extend(marker_folds(&lines));
    if matches!(lang, Language::Python | Language::Yaml | Language::Plain) {
        raw.extend(indent_folds(&lines));
    }
    if lang == Language::Markdown {
        raw.extend(heading_folds(&lines));
    }
    normalize(raw, &lines)
}

/// Bracket blocks: an opening `{`/`[`/`(` folds to the line before
/// its matching closer's line. Strings, char literals and comments
/// are skipped (line + block comments, block state carried across
/// lines). A mismatched closer recovers by popping through its
/// matching opener if one is on the stack, else it is ignored —
/// ranges stay well-nested either way.
fn bracket_folds(lines: &[&str], lang: Language) -> Vec<(usize, usize, FoldKind)> {
    if matches!(lang, Language::Markdown | Language::Plain | Language::Html) {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut stack: Vec<(u8, usize)> = Vec::new(); // (opener, line)
                                                  // Per-opener counts: a mismatched closer whose opener is
                                                  // absent must not rescan the whole stack (quadratic on a
                                                  // flood of one opener + another closer). A found match
                                                  // pops everything above it, so the search is amortised.
    let mut open_counts = [0usize; 3];
    let count_idx = |b: u8| match b {
        b'{' => 0,
        b'[' => 1,
        _ => 2,
    };
    let mut in_block_comment = false;
    for (idx, line) in lines.iter().enumerate() {
        for ev in bracket_events(line, lang, &mut in_block_comment) {
            match ev {
                BracketEvent::Open(b) => {
                    open_counts[count_idx(b)] += 1;
                    stack.push((b, idx));
                }
                BracketEvent::Close(b) => {
                    let want = match b {
                        b'}' => b'{',
                        b']' => b'[',
                        _ => b'(',
                    };
                    let found = if open_counts[count_idx(want)] > 0 {
                        stack.iter().rposition(|&(o, _)| o == want)
                    } else {
                        None
                    };
                    if let Some(pos) = found {
                        let (_, start) = stack[pos];
                        for &(o, _) in &stack[pos..] {
                            open_counts[count_idx(o)] -= 1;
                        }
                        stack.truncate(pos);
                        if idx > start {
                            let kind = if want == b'{' {
                                FoldKind::Brace
                            } else {
                                FoldKind::Bracket
                            };
                            out.push((start, idx - 1, kind));
                        }
                    }
                }
            }
        }
    }
    out
}

enum BracketEvent {
    Open(u8),
    Close(u8),
}

/// Bracket events on one line outside strings/comments, in order.
/// Comment syntax follows the language: `#` only where it really
/// comments (so Rust `#[derive(…)]` and C `#include` lines keep
/// their brackets), `//` + `/* */` only in slash-comment languages.
fn bracket_events(line: &str, lang: Language, in_block_comment: &mut bool) -> Vec<BracketEvent> {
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
            | Language::Json
    );
    let b = line.as_bytes();
    let mut events = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if *in_block_comment {
            if b[i] == b'*' && b.get(i + 1) == Some(&b'/') {
                *in_block_comment = false;
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        match b[i] {
            b'/' if slash_comments && b.get(i + 1) == Some(&b'/') => break,
            b'/' if slash_comments && b.get(i + 1) == Some(&b'*') => {
                *in_block_comment = true;
                i += 2;
            }
            b'#' if hash_comments => break,
            b'"' | b'`' => {
                let quote = b[i];
                i += 1;
                while i < b.len() && b[i] != quote {
                    if b[i] == b'\\' && quote != b'`' {
                        i += 1;
                    }
                    i += 1;
                }
                i += 1; // closing quote (or past EOL)
            }
            b'\'' if is_char_literal(b, i, lang) => {
                // 'x' or '\n' — skip whole literal. A Rust lifetime
                // ('a, 'static) is not a literal and falls through.
                i += 1;
                while i < b.len() && b[i] != b'\'' {
                    if b[i] == b'\\' {
                        i += 1;
                    }
                    i += 1;
                }
                i += 1;
            }
            b'{' | b'[' | b'(' => {
                events.push(BracketEvent::Open(b[i]));
                i += 1;
            }
            b'}' | b']' | b')' => {
                events.push(BracketEvent::Close(b[i]));
                i += 1;
            }
            _ => i += 1,
        }
    }
    events
}

/// Does the `'` at `i` open a char/string literal (vs a Rust
/// lifetime or an apostrophe in prose)? In Python/shell-like
/// languages `'…'` is a string; in brace languages only a short
/// `'x'` / `'\n'` shape counts.
fn is_char_literal(b: &[u8], i: usize, lang: Language) -> bool {
    if matches!(
        lang,
        Language::Python | Language::Shell | Language::Yaml | Language::Toml
    ) {
        return true;
    }
    match (b.get(i + 1), b.get(i + 2), b.get(i + 3)) {
        (Some(b'\\'), Some(_), Some(b'\'')) => true,
        (Some(&c), Some(b'\''), _) => c != b'\'' && c != b' ',
        _ => false,
    }
}

/// Comment blocks: runs of >= 3 full-line comments, multi-line
/// `/* … */` / `<!-- … -->` block comments whose opener starts the
/// (trimmed) line, and Python triple-quoted docstrings. Region
/// marker lines are excluded from line-comment runs (they open
/// their own fold), as is a `#!` shebang. The first line stays
/// visible, so a run must hide at least two lines to be worth a
/// chevron.
fn comment_folds(lines: &[&str], lang: Language) -> Vec<(usize, usize, FoldKind)> {
    let line_prefix: Option<&str> = match lang {
        Language::Rust
        | Language::JavaScript
        | Language::TypeScript
        | Language::C
        | Language::Cpp
        | Language::Go => Some("//"),
        Language::Python | Language::Shell | Language::Toml | Language::Yaml => Some("#"),
        _ => None,
    };
    let block: Option<(&str, &str)> = match lang {
        Language::Rust
        | Language::JavaScript
        | Language::TypeScript
        | Language::C
        | Language::Cpp
        | Language::Go
        | Language::Css => Some(("/*", "*/")),
        Language::Html | Language::Markdown => Some(("<!--", "-->")),
        _ => None,
    };
    let mut out = Vec::new();
    let mut i = 0;
    // Last line containing each closer, computed lazily on
    // first need: an unterminated opener otherwise rescans
    // to EOF, and a flood of unterminated openers rescans
    // per opener (quadratic).
    let mut last_closer: std::collections::HashMap<&str, Option<usize>> =
        std::collections::HashMap::new();
    while i < lines.len() {
        let t = lines[i].trim_start();
        let opener: Option<(&str, &str)> = match block {
            Some((open, close)) if t.starts_with(open) => Some((open, close)),
            _ if lang == Language::Python && (t.starts_with("\"\"\"") || t.starts_with("'''")) => {
                Some((&t[..3], &t[..3]))
            }
            _ => None,
        };
        if let Some((open, close)) = opener {
            let rest = &t[open.len()..];
            let closer_may_exist = last_closer
                .entry(close)
                .or_insert_with(|| lines.iter().rposition(|l| l.contains(close)))
                .map_or(false, |last| last > i);
            if !rest.contains(close) && closer_may_exist {
                let mut j = i + 1;
                let mut found = None;
                while j < lines.len() {
                    if lines[j].contains(close) {
                        found = Some(j);
                        break;
                    }
                    j += 1;
                }
                if let Some(close_line) = found {
                    // Code after the closer on its line stays
                    // visible: hide only up to the line before.
                    let after = lines[close_line].split(close).nth(1).unwrap_or("").trim();
                    let end = if after.is_empty() {
                        close_line
                    } else {
                        close_line.saturating_sub(1)
                    };
                    if end > i + 1 {
                        out.push((i, end, FoldKind::Comment));
                    }
                    i = close_line + 1;
                    continue;
                }
            }
        }
        if let Some(prefix) = line_prefix {
            let is_comment = |idx: usize| -> bool {
                let t = lines[idx].trim_start();
                t.starts_with(prefix)
                    && !(idx == 0 && t.starts_with("#!"))
                    && region_keyword(lines[idx]).is_none()
            };
            if is_comment(i) {
                let mut j = i;
                while j + 1 < lines.len() && is_comment(j + 1) {
                    j += 1;
                }
                if j >= i + 2 {
                    out.push((i, j, FoldKind::Comment));
                }
                i = j + 1;
                continue;
            }
        }
        i += 1;
    }
    out
}

/// HTML/XML element blocks. Lexical tag scan: quoted attribute
/// values may contain `>`, void elements and self-closing tags
/// never open, comments/doctype are skipped, and a mismatched
/// closer recovers by popping through its matching opener (same
/// rule as brackets). Tags inside `<script>`/`<style>` strings
/// can still fool it — honest lexical scope. An element needs at
/// least two content lines to fold (the closing line itself is
/// never hidden).
fn tag_folds(lines: &[&str]) -> Vec<(usize, usize, FoldKind)> {
    const VOID: &[&str] = &[
        "area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param",
        "source", "track", "wbr",
    ];
    let mut out = Vec::new();
    let mut stack: Vec<(String, usize)> = Vec::new();
    // Open-tag counts per name, as in bracket_folds: a closer
    // with no matching opener must not rescan the stack.
    let mut open_counts: std::collections::HashMap<String, usize> =
        std::collections::HashMap::new();
    let mut in_comment = false;
    for (idx, line) in lines.iter().enumerate() {
        let b = line.as_bytes();
        let mut i = 0;
        while i < b.len() {
            if in_comment {
                // Byte compare: i advances bytewise through
                // multibyte comment text; line[i..] panics
                // mid-char.
                if b[i..].starts_with(b"-->") {
                    in_comment = false;
                    i += 3;
                } else {
                    i += 1;
                }
                continue;
            }
            if b[i] != b'<' {
                i += 1;
                continue;
            }
            if line[i..].starts_with("<!--") {
                in_comment = true;
                i += 4;
                continue;
            }
            let mut j = i + 1;
            let mut quote: Option<u8> = None;
            while j < b.len() {
                match quote {
                    Some(q) if b[j] == q => quote = None,
                    Some(_) => {}
                    None if b[j] == b'"' || b[j] == b'\'' => quote = Some(b[j]),
                    None if b[j] == b'>' => break,
                    None => {}
                }
                j += 1;
            }
            if j >= b.len() {
                break;
            }
            let inner = line[i + 1..j].trim();
            i = j + 1;
            if inner.starts_with('!') || inner.starts_with('?') {
                continue;
            }
            let (closing, rest) = match inner.strip_prefix('/') {
                Some(rest) => (true, rest.trim_start()),
                None => (false, inner),
            };
            let name: String = rest
                .chars()
                .take_while(|c| c.is_alphanumeric() || matches!(c, '-' | '_' | ':' | '.'))
                .collect::<String>()
                .to_ascii_lowercase();
            if name.is_empty() {
                continue;
            }
            if closing {
                let found = if open_counts.get(&name).copied().unwrap_or(0) > 0 {
                    stack.iter().rposition(|(n, _)| *n == name)
                } else {
                    None
                };
                if let Some(pos) = found {
                    let start = stack[pos].1;
                    for (n, _) in &stack[pos..] {
                        if let Some(c) = open_counts.get_mut(n) {
                            *c -= 1;
                        }
                    }
                    stack.truncate(pos);
                    if idx > start + 1 {
                        out.push((start, idx - 1, FoldKind::Tag));
                    }
                }
            } else if !inner.ends_with('/') && !VOID.contains(&name.as_str()) {
                *open_counts.entry(name.clone()).or_insert(0) += 1;
                stack.push((name, idx));
            }
        }
    }
    out
}

/// Indentation blocks: a non-blank line followed by a more-indented
/// non-blank line folds until indentation returns to its level.
fn indent_folds(lines: &[&str]) -> Vec<(usize, usize, FoldKind)> {
    // Indents computed once (proof23: the per-line extension
    // scan recomputed indent() — itself O(line) — for every
    // visit, cubic on a monotonically indented file), then
    // a single stack pass: a start line's fold ends at the
    // last non-blank line before the first line at or
    // below its indent.
    let indent = |l: &str| -> Option<usize> {
        if l.trim().is_empty() {
            None
        } else {
            // Visual columns (tab = 4) so tab- and space-indented
            // siblings compare equal instead of tab counting as 1.
            Some(
                l.chars()
                    .take_while(|c| *c == ' ' || *c == '\t')
                    .map(|c| if c == '\t' { 4 } else { 1 })
                    .sum(),
            )
        }
    };
    let indents: Vec<Option<usize>> = lines.iter().map(|l| indent(l)).collect();
    let mut out = Vec::new();
    // Stack of (indent, start_line) with strictly
    // increasing indents; `prev_nonblank` is the last
    // non-blank line seen, which is every popped entry's
    // fold end (all non-blank lines since its start were
    // deeper, or it would have been popped earlier). An
    // entry whose next non-blank line was not deeper pops
    // with end == start and emits nothing.
    let mut stack: Vec<(usize, usize)> = Vec::new();
    let mut prev_nonblank: Option<usize> = None;
    for (i, ind) in indents.iter().enumerate() {
        let Some(ind) = *ind else { continue };
        while stack.last().is_some_and(|&(base, _)| base >= ind) {
            let (_, start) = stack.pop().expect("checked above");
            if let Some(end) = prev_nonblank {
                if end > start {
                    out.push((start, end, FoldKind::Indent));
                }
            }
        }
        stack.push((ind, i));
        prev_nonblank = Some(i);
    }
    while let Some((_, start)) = stack.pop() {
        if let Some(end) = prev_nonblank {
            if end > start {
                out.push((start, end, FoldKind::Indent));
            }
        }
    }
    out.sort_by_key(|&(start, _, _)| start);
    out
}

/// Markdown: a heading folds until the next heading of the same or
/// higher level (or EOF).
fn heading_folds(lines: &[&str]) -> Vec<(usize, usize, FoldKind)> {
    let level = |l: &str| -> Option<usize> {
        let t = l.trim_start();
        let n = t.bytes().take_while(|&c| c == b'#').count();
        if (1..=6).contains(&n) && t[n..].starts_with(' ') {
            Some(n)
        } else {
            None
        }
    };
    // Headings inside fenced code blocks are code, not sections.
    let mut fenced = vec![false; lines.len()];
    let mut fence: Option<&str> = None;
    for (i, line) in lines.iter().enumerate() {
        let t = line.trim_start();
        match fence {
            Some(f) => {
                fenced[i] = true;
                if t.starts_with(f) {
                    fence = None;
                }
            }
            None => {
                for f in ["```", "~~~"] {
                    if t.starts_with(f) {
                        fence = Some(f);
                        fenced[i] = true;
                        break;
                    }
                }
            }
        }
    }
    let mut out = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        if fenced[i] {
            continue;
        }
        let Some(lv) = level(line) else { continue };
        let mut end = lines.len().saturating_sub(1);
        for (j, other) in lines.iter().enumerate().skip(i + 1) {
            if !fenced[j] && level(other).is_some_and(|o| o <= lv) {
                end = j - 1;
                break;
            }
        }
        // Trim trailing blank lines out of the fold body.
        while end > i && lines[end].trim().is_empty() {
            end -= 1;
        }
        if end > i {
            out.push((i, end, FoldKind::Heading));
        }
    }
    out
}

/// Explicit regions in the spellings editors use: `#region`,
/// `// region`, `/* #region */`, `<!-- #region -->`, `-- region`
/// (Lua/SQL), `; region`, `% region` … matching `endregion`.
/// The keyword must be a whole word, so `// regional settings`
/// does not open a region.
fn region_folds(lines: &[&str]) -> Vec<(usize, usize, FoldKind)> {
    let mut out = Vec::new();
    let mut stack: Vec<usize> = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        let Some(word) = region_keyword(line) else {
            continue;
        };
        if word == "endregion" {
            if let Some(start) = stack.pop() {
                if i > start + 1 {
                    out.push((start, i - 1, FoldKind::Region));
                }
            }
        } else {
            stack.push(i);
        }
    }
    out
}

fn region_keyword(line: &str) -> Option<&'static str> {
    let mut body = line.trim();
    // Strip stacked comment openers: `<!--`, `/*`, `//`, `--`,
    // `#`, `;`, `%`, `*` (block-comment continuation). At
    // least one opener is required (proof25): a bare
    // `region:` YAML key or `region = ...` assignment is
    // ordinary code, not a region marker.
    let mut saw_opener = false;
    loop {
        let stripped = ["<!--", "/*", "//", "--", "#", ";", "%", "*"]
            .iter()
            .find_map(|p| body.strip_prefix(p));
        match stripped {
            Some(rest) => {
                saw_opener = true;
                body = rest.trim_start()
            }
            None => break,
        }
    }
    if !saw_opener {
        return None;
    }
    for word in ["endregion", "region"] {
        if let Some(rest) = body.strip_prefix(word) {
            // Whole word: next char is not part of an identifier.
            if rest
                .chars()
                .next()
                .is_none_or(|c| !(c.is_alphanumeric() || c == '_'))
            {
                return Some(word);
            }
        }
    }
    None
}

/// Vim fold markers: a line carrying `{{{` opens, `}}}` closes
/// (an optional level digit after the marker is ignored). The
/// marker must stand alone-ish — preceded by whitespace/comment
/// punctuation or at line start — so `format!("{{{x}}}")`-style
/// text does not open a fold.
fn marker_folds(lines: &[&str]) -> Vec<(usize, usize, FoldKind)> {
    let has_marker = |line: &str, marker: &str| -> bool {
        let mut from = 0;
        while let Some(pos) = line[from..].find(marker) {
            let at = from + pos;
            let before_ok = at == 0
                || line[..at]
                    .chars()
                    .next_back()
                    .is_some_and(|c| c.is_whitespace() || "/#*-;%<(!".contains(c));
            if before_ok {
                return true;
            }
            from = at + marker.len();
        }
        false
    };
    let mut out = Vec::new();
    let mut stack: Vec<usize> = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        if has_marker(line, "}}}") {
            if let Some(start) = stack.pop() {
                if i > start + 1 {
                    out.push((start, i - 1, FoldKind::Marker));
                }
            }
        } else if has_marker(line, "{{{") {
            stack.push(i);
        }
    }
    out
}

/// Dedupe same-start ranges (keep the widest), drop ranges that
/// cross (partially overlap) an earlier wider one, assign levels
/// and start-line fingerprints.
fn normalize(mut raw: Vec<(usize, usize, FoldKind)>, lines: &[&str]) -> Vec<FoldRange> {
    raw.retain(|(s, e, _)| e > s);
    raw.sort_by(|a, b| a.0.cmp(&b.0).then(b.1.cmp(&a.1)));
    // Kept ranges are laminar (nested or disjoint), so a
    // stack of open ancestors decides crossing/level in
    // amortised O(1) per candidate. Scanning all kept folds
    // per candidate (and again per fold for its level) was
    // quadratic on fold-dense files.
    let mut kept: Vec<(usize, usize, FoldKind, usize)> = Vec::new();
    let mut stack: Vec<(usize, usize)> = Vec::new(); // (start, end) of open kept folds
    for cand in raw {
        if kept.last().is_some_and(|k| k.0 == cand.0) {
            continue; // widest for this start already kept
        }
        while stack.last().is_some_and(|&(_, end)| end < cand.0) {
            stack.pop();
        }
        // Crossing the innermost open ancestor (starts inside
        // it, ends past it) breaks hidden-line math; the
        // earlier/wider range wins.
        if stack
            .last()
            .is_some_and(|&(start, end)| start < cand.0 && cand.0 <= end && cand.1 > end)
        {
            continue;
        }
        let level = stack.len();
        stack.push((cand.0, cand.1));
        kept.push((cand.0, cand.1, cand.2, level));
    }
    kept.iter()
        .map(|&(start_line, end_line, kind, level)| FoldRange {
            start_line,
            end_line,
            level,
            kind,
            fingerprint: lines
                .get(start_line)
                .map(|l| line_fingerprint(l))
                .unwrap_or(0),
        })
        .collect()
}

/// Which folds are currently collapsed, by start line with the
/// start line's fingerprint (0 = unknown, e.g. legacy entries).
#[derive(Clone, Debug, Default)]
pub struct FoldState {
    collapsed: BTreeMap<usize, u64>,
}

impl FoldState {
    pub fn new() -> FoldState {
        FoldState::default()
    }

    pub fn is_collapsed(&self, start_line: usize) -> bool {
        self.collapsed.contains_key(&start_line)
    }

    pub fn collapsed_count(&self) -> usize {
        self.collapsed.len()
    }

    /// Collapsed `(start_line, fingerprint)` pairs, sorted by line.
    /// This is the persisted form (session file, per file).
    pub fn collapsed_entries(&self) -> Vec<(usize, u64)> {
        self.collapsed.iter().map(|(&l, &f)| (l, f)).collect()
    }

    /// Replace the collapsed set from persisted entries. Call
    /// [`FoldState::prune`] against fresh ranges afterwards so
    /// entries whose block moved re-anchor and dead ones drop.
    pub fn set_collapsed(&mut self, entries: impl IntoIterator<Item = (usize, u64)>) {
        // Persisted state is hostile-sized until capped.
        self.collapsed = entries.into_iter().take(MAX_COLLAPSED_FOLDS).collect();
    }

    /// Toggle the fold starting at `line` (or the innermost fold
    /// containing it). Returns the new collapsed state, if any fold
    /// was affected.
    pub fn toggle_at(&mut self, folds: &[FoldRange], line: usize) -> Option<bool> {
        let target = folds
            .iter()
            .filter(|f| f.start_line == line || f.contains(line))
            .max_by_key(|f| f.level)?;
        Some(self.toggle_range(target))
    }

    pub fn toggle_range(&mut self, fold: &FoldRange) -> bool {
        if self.collapsed.remove(&fold.start_line).is_some() {
            false
        } else {
            self.collapsed.insert(fold.start_line, fold.fingerprint);
            true
        }
    }

    /// Toggle by bare start line (fingerprint unknown until the
    /// next prune fills it in).
    pub fn toggle(&mut self, start_line: usize) -> bool {
        if self.collapsed.remove(&start_line).is_some() {
            false
        } else {
            self.collapsed.insert(start_line, 0);
            true
        }
    }

    pub fn fold_all(&mut self, folds: &[FoldRange]) {
        self.collapsed = folds
            .iter()
            .map(|f| (f.start_line, f.fingerprint))
            .collect();
    }

    pub fn unfold_all(&mut self) {
        self.collapsed.clear();
    }

    /// Fold every range at `level` or deeper (Ctrl+K Ctrl+1..).
    pub fn fold_level(&mut self, folds: &[FoldRange], level: usize) {
        for f in folds.iter().filter(|f| f.level >= level) {
            self.collapsed.insert(f.start_line, f.fingerprint);
        }
    }

    /// Unfold every range at `level` or deeper.
    pub fn unfold_level(&mut self, folds: &[FoldRange], level: usize) {
        for f in folds.iter().filter(|f| f.level >= level) {
            self.collapsed.remove(&f.start_line);
        }
    }

    /// Fold the innermost fold at/containing `line` and everything
    /// nested inside it (Ctrl+K Ctrl+[). Returns folds collapsed.
    pub fn fold_recursive_at(&mut self, folds: &[FoldRange], line: usize) -> usize {
        let Some(root) = innermost_at(folds, line) else {
            return 0;
        };
        let mut n = 0;
        for f in folds
            .iter()
            .filter(|f| f.start_line >= root.start_line && f.end_line <= root.end_line)
        {
            if self.collapsed.insert(f.start_line, f.fingerprint).is_none() {
                n += 1;
            }
        }
        n
    }

    /// Unfold the innermost fold at/containing `line` and everything
    /// nested inside it (Ctrl+K Ctrl+]). Returns folds opened.
    pub fn unfold_recursive_at(&mut self, folds: &[FoldRange], line: usize) -> usize {
        let Some(root) = innermost_at(folds, line) else {
            return 0;
        };
        let mut n = 0;
        for f in folds
            .iter()
            .filter(|f| f.start_line >= root.start_line && f.end_line <= root.end_line)
        {
            if self.collapsed.remove(&f.start_line).is_some() {
                n += 1;
            }
        }
        n
    }

    /// Unfold ancestors so `line` becomes visible (go-to-line,
    /// find jump into a folded block). Returns folds opened.
    pub fn reveal(&mut self, folds: &[FoldRange], line: usize) -> usize {
        let before = self.collapsed.len();
        for f in folds.iter().filter(|f| f.contains(line)) {
            self.collapsed.remove(&f.start_line);
        }
        before - self.collapsed.len()
    }

    pub fn is_hidden(&self, folds: &[FoldRange], line: usize) -> bool {
        folds
            .iter()
            .any(|f| self.collapsed.contains_key(&f.start_line) && f.contains(line))
    }

    /// Start line of the outermost collapsed fold hiding `line`
    /// (where the caret lands when its block is folded under it).
    pub fn outermost_collapsed_ancestor(&self, folds: &[FoldRange], line: usize) -> Option<usize> {
        folds
            .iter()
            .filter(|f| self.collapsed.contains_key(&f.start_line) && f.contains(line))
            .min_by_key(|f| f.level)
            .map(|f| f.start_line)
    }

    /// Merged hidden intervals `(first_hidden, last_hidden)`
    /// from collapsed folds, sorted. One sweep replaces the
    /// per-line full fold scan (quadratic on fold-dense
    /// files, paid on every paint/step/report).
    fn hidden_intervals(&self, folds: &[FoldRange]) -> Vec<(usize, usize)> {
        let mut intervals: Vec<(usize, usize)> = folds
            .iter()
            .filter(|f| self.collapsed.contains_key(&f.start_line) && f.end_line > f.start_line)
            .map(|f| (f.start_line + 1, f.end_line))
            .collect();
        intervals.sort_unstable();
        let mut merged: Vec<(usize, usize)> = Vec::with_capacity(intervals.len());
        for (start, end) in intervals {
            match merged.last_mut() {
                Some(last) if start <= last.1.saturating_add(1) => {
                    last.1 = last.1.max(end);
                }
                _ => merged.push((start, end)),
            }
        }
        merged
    }

    /// Lines the view should paint, in order.
    pub fn visible_lines(&self, folds: &[FoldRange], total_lines: usize) -> Vec<usize> {
        let hidden = self.hidden_intervals(folds);
        // Clamp the reservation: a forged total_lines of
        // usize::MAX panicked on capacity overflow before
        // any line was produced.
        let mut out = Vec::with_capacity(total_lines.min(1 << 20));
        let mut idx = 0usize;
        for line in 0..total_lines {
            while idx < hidden.len() && hidden[idx].1 < line {
                idx += 1;
            }
            if idx < hidden.len() && hidden[idx].0 <= line && line <= hidden[idx].1 {
                continue;
            }
            out.push(line);
        }
        out
    }

    /// Total lines currently hidden by collapsed folds (nested
    /// collapses counted once).
    pub fn hidden_line_count(&self, folds: &[FoldRange], total_lines: usize) -> usize {
        // Arithmetic over merged intervals: materialising
        // every visible line to count the hidden ones made
        // a forged huge total_lines allocate/panic.
        if total_lines == 0 {
            return 0;
        }
        self.hidden_intervals(folds)
            .iter()
            .map(|&(start, end)| {
                let end = end.min(total_lines - 1);
                if start > end {
                    0
                } else {
                    end - start + 1
                }
            })
            .fold(0usize, usize::saturating_add)
            .min(total_lines)
    }

    /// Line reached by stepping `delta` *visible* lines from
    /// `from` (clamped). Vertical caret movement uses this so the
    /// caret never lands inside a folded block; a selection
    /// extended this way still spans the hidden text between.
    pub fn visible_step(
        &self,
        folds: &[FoldRange],
        total_lines: usize,
        from: usize,
        delta: isize,
    ) -> usize {
        if total_lines == 0 {
            return 0;
        }
        // Arithmetic over hidden intervals instead of
        // materialising every visible line (a forged huge
        // total_lines allocated/panicked per caret step).
        let hidden = self.hidden_intervals(folds);
        let hidden_count = self.hidden_line_count(folds, total_lines);
        let vis_len = total_lines - hidden_count;
        if vis_len == 0 {
            return 0;
        }
        // Visible index of `from`; if `from` itself is
        // hidden, anchor at the visible line above it:
        // subtracting hidden lines up to and including
        // `from` gives exactly that anchor's index.
        let from = from.min(total_lines - 1);
        let hidden_up_to = hidden
            .iter()
            .map(|&(start, end)| {
                let end = end.min(from);
                if start > end {
                    0
                } else {
                    end - start + 1
                }
            })
            .fold(0usize, usize::saturating_add);
        let idx = from.saturating_sub(hidden_up_to);
        let target = (idx as i128 + delta as i128).clamp(0, vis_len as i128 - 1) as usize;
        // Line at visible index `target`: shift past each
        // hidden interval the running line reaches.
        let mut line = target;
        for &(start, end) in &hidden {
            if line >= start {
                line = line.saturating_add(end - start + 1);
            } else {
                break;
            }
        }
        line.min(total_lines - 1)
    }

    /// How many of `match_lines` (start line per find match) sit
    /// inside collapsed folds. Find/replace report this so hidden
    /// matches are never silently acted on.
    pub fn hidden_match_count(
        &self,
        folds: &[FoldRange],
        match_lines: impl IntoIterator<Item = usize>,
    ) -> usize {
        let hidden = self.hidden_intervals(folds);
        match_lines
            .into_iter()
            .filter(|&l| {
                hidden
                    .binary_search_by(|&(start, end)| {
                        if l < start {
                            std::cmp::Ordering::Greater
                        } else if l > end {
                            std::cmp::Ordering::Less
                        } else {
                            std::cmp::Ordering::Equal
                        }
                    })
                    .is_ok()
            })
            .count()
    }

    /// Hidden-line count to show as the `⋯ N lines` placeholder on
    /// a collapsed fold's start line.
    pub fn placeholder(&self, folds: &[FoldRange], line: usize) -> Option<usize> {
        if !self.collapsed.contains_key(&line) {
            return None;
        }
        folds
            .iter()
            .find(|f| f.start_line == line)
            .map(|f| f.hidden_lines())
    }

    /// Re-anchor collapsed entries against fresh ranges after an
    /// edit (or on restore): an entry whose start line still opens
    /// a fold stays (fingerprint refreshed, so editing the start
    /// line itself keeps the fold); an entry whose block moved —
    /// lines inserted/deleted above it — follows the fold with the
    /// same start-line fingerprint nearest its old line; entries
    /// with no surviving block drop instead of hiding lines that
    /// have no fold. Honest limit: two identical start lines (two
    /// `}`-only or repeated `fn` signatures) can swap anchors.
    pub fn prune(&mut self, folds: &[FoldRange]) {
        let by_start: BTreeMap<usize, &FoldRange> =
            folds.iter().map(|f| (f.start_line, f)).collect();
        // Index folds by fingerprint once; scanning every
        // fold per moved entry was quadratic after big edits.
        let mut by_fingerprint: BTreeMap<u64, Vec<&FoldRange>> = BTreeMap::new();
        for f in folds {
            by_fingerprint.entry(f.fingerprint).or_default().push(f);
        }
        let mut next: BTreeMap<usize, u64> = BTreeMap::new();
        let mut moved: Vec<(usize, u64)> = Vec::new();
        for (&line, &fp) in &self.collapsed {
            match by_start.get(&line) {
                // The block at the old line is a different
                // block (fingerprint differs) and the
                // collapsed block survives uniquely
                // elsewhere (proof23: keeping the line
                // silently folded the neighbour). Follow
                // the fingerprint. With no unique match the
                // start line was probably just edited, so
                // the fold stays (below).
                Some(f)
                    if fp != 0
                        && f.fingerprint != fp
                        && by_fingerprint
                            .get(&fp)
                            .is_some_and(|c| c.len() == 1 && c[0].start_line != line) =>
                {
                    moved.push((line, fp));
                }
                Some(f) => {
                    next.insert(line, f.fingerprint);
                }
                None if fp != 0 => {
                    moved.push((line, fp));
                }
                // fp == 0 with no fold at the line: dead.
                None => {}
            }
        }
        for (line, fp) in moved {
            let candidate = by_fingerprint
                .get(&fp)
                .into_iter()
                .flatten()
                .copied()
                .filter(|f| !next.contains_key(&f.start_line))
                .min_by_key(|f| f.start_line.abs_diff(line));
            if let Some(f) = candidate {
                next.insert(f.start_line, f.fingerprint);
            }
        }
        self.collapsed = next;
    }
}

fn innermost_at(folds: &[FoldRange], line: usize) -> Option<&FoldRange> {
    folds
        .iter()
        .filter(|f| f.start_line == line || f.contains(line))
        .max_by_key(|f| f.level)
}

// ------------------------------------------------------------------
// Minimap viewport mapping (pure fractions; the view scales them)
// ------------------------------------------------------------------

/// (top, height) of the minimap viewport box as fractions of the
/// strip height, for `visible` lines starting at `first` of
/// `total`. Height is floored so the box stays grabbable.
pub fn minimap_viewport(total: usize, first: usize, visible: usize) -> (f32, f32) {
    if total == 0 {
        return (0.0, 1.0);
    }
    let h = (visible as f32 / total as f32).clamp(0.02, 1.0);
    let max_first = total.saturating_sub(visible).max(1) as f32;
    let top = (1.0 - h) * (first as f32 / max_first).min(1.0);
    (top, h)
}

/// Line a minimap click/drag at vertical fraction `frac` (0..=1)
/// should centre on.
pub fn minimap_line_at(frac: f32, total: usize) -> usize {
    if total == 0 {
        return 0;
    }
    ((frac.clamp(0.0, 1.0) * total as f32) as usize).min(total - 1)
}

/// First scroll line so `line` sits centred in a `visible`-row view.
pub fn scroll_to_centre(line: usize, total: usize, visible: usize) -> usize {
    let half = visible / 2;
    line.saturating_sub(half)
        .min(total.saturating_sub(visible.max(1)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn doc(path: &str, text: &str) -> Document {
        Document::from_path(PathBuf::from(path), text.to_string())
    }

    #[test]
    fn brace_folds_nest_and_skip_strings_comments() {
        let d = doc(
            "a.rs",
            "fn main() {\n    let s = \"}\";\n    if x { // {\n        go();\n    }\n}\n",
        );
        let folds = compute_folds(&d);
        assert_eq!(folds.len(), 2);
        assert_eq!(
            (folds[0].start_line, folds[0].end_line, folds[0].level),
            (0, 4, 0)
        );
        assert_eq!(
            (folds[1].start_line, folds[1].end_line, folds[1].level),
            (2, 3, 1)
        );
    }

    #[test]
    fn block_comment_braces_ignored() {
        let d = doc("a.rs", "fn f() {\n/* } \n } */\n    x();\n}\n");
        let folds = compute_folds(&d);
        assert_eq!(folds.len(), 1);
        assert_eq!(folds[0].end_line, 3);
    }

    #[test]
    fn bracket_folds_json_and_calls() {
        let d = doc(
            "a.json",
            "{\n  \"items\": [\n    1,\n    2\n  ],\n  \"name\": \"x]y\"\n}\n",
        );
        let folds = compute_folds(&d);
        assert!(folds
            .iter()
            .any(|f| f.kind == FoldKind::Bracket && f.start_line == 1 && f.end_line == 3));
        assert!(folds
            .iter()
            .any(|f| f.kind == FoldKind::Brace && f.start_line == 0 && f.end_line == 5));

        let d = doc(
            "a.rs",
            "fn f() {\n    compute(\n        alpha,\n        beta,\n    );\n}\n",
        );
        let folds = compute_folds(&d);
        assert!(folds.iter().any(|f| f.kind == FoldKind::Bracket
            && f.start_line == 1
            && f.end_line == 3
            && f.level == 1));
    }

    #[test]
    fn python_brackets_and_hash_comments() {
        let d = doc(
            "a.py",
            "data = {  # comment with ] bracket\n    \"k\": [1,\n          2],\n}\n",
        );
        let folds = compute_folds(&d);
        assert!(folds.iter().any(|f| f.start_line == 0 && f.end_line == 2));
    }

    #[test]
    fn rust_attribute_and_lifetime_do_not_fool_scanner() {
        let d = doc(
            "a.rs",
            "#[derive(Debug)]\nfn f<'a>(x: &'a str) -> char {\n    let c = '}';\n    c\n}\n",
        );
        let folds = compute_folds(&d);
        assert_eq!(folds.len(), 1, "{folds:?}");
        assert_eq!((folds[0].start_line, folds[0].end_line), (1, 3));
    }

    #[test]
    fn mismatched_closer_recovers() {
        // Stray `]` inside a brace block must not kill the block.
        let d = doc("a.rs", "fn f() {\n    a();\n    ]\n    b();\n}\n");
        let folds = compute_folds(&d);
        assert!(folds.iter().any(|f| f.start_line == 0 && f.end_line == 3));
    }

    #[test]
    fn python_indent_folds() {
        let d = doc(
            "a.py",
            "def f():\n    if x:\n        return 1\n    return 0\n\ndef g():\n    pass\n",
        );
        let folds = compute_folds(&d);
        assert!(folds.iter().any(|f| f.start_line == 0 && f.end_line == 3));
        assert!(folds.iter().any(|f| f.start_line == 1 && f.end_line == 2));
        assert!(folds.iter().any(|f| f.start_line == 5 && f.end_line == 6));
    }

    #[test]
    fn plain_text_indent_folds() {
        let d = doc(
            "a.txt",
            "shopping\n  eggs\n  coffee\nerrands\n  post office\n",
        );
        let folds = compute_folds(&d);
        assert!(folds
            .iter()
            .any(|f| f.kind == FoldKind::Indent && f.start_line == 0 && f.end_line == 2));
    }

    #[test]
    fn markdown_heading_folds() {
        let d = doc(
            "a.md",
            "# Title\nintro\n## Part\nbody\nmore\n## Next\ntail\n",
        );
        let folds = compute_folds(&d);
        let title = folds.iter().find(|f| f.start_line == 0).unwrap();
        assert_eq!(title.end_line, 6);
        let part = folds.iter().find(|f| f.start_line == 2).unwrap();
        assert_eq!(part.end_line, 4);
        assert_eq!(part.level, 1);
    }

    #[test]
    fn region_folds_all_spellings() {
        let d = doc(
            "a.rs",
            "// region setup\nlet a = 1;\nlet b = 2;\n// endregion\n",
        );
        let folds = compute_folds(&d);
        assert!(folds
            .iter()
            .any(|f| f.kind == FoldKind::Region && f.start_line == 0 && f.end_line == 2));

        let d = doc(
            "a.html",
            "<!-- #region nav -->\n<p>a</p>\n<p>b</p>\n<!-- #endregion -->\n",
        );
        let folds = compute_folds(&d);
        assert!(folds
            .iter()
            .any(|f| f.kind == FoldKind::Region && f.start_line == 0 && f.end_line == 2));

        let d = doc("a.py", "#region helpers\nx = 1\ny = 2\n#endregion\n");
        let folds = compute_folds(&d);
        assert!(folds
            .iter()
            .any(|f| f.kind == FoldKind::Region && f.start_line == 0));

        // Whole word only: "regional" opens nothing.
        let d = doc("a.rs", "// regional settings\nlet a = 1;\nlet b = 2;\n");
        assert!(compute_folds(&d).iter().all(|f| f.kind != FoldKind::Region));
    }

    #[test]
    fn vim_marker_folds() {
        let d = doc(
            "a.rs",
            "// setup {{{\nlet a = 1;\nlet b = 2;\n// }}}\nlet s = \"{{{x}}}\";\n",
        );
        let folds = compute_folds(&d);
        assert!(folds
            .iter()
            .any(|f| f.kind == FoldKind::Marker && f.start_line == 0 && f.end_line == 2));
        assert_eq!(
            folds.iter().filter(|f| f.kind == FoldKind::Marker).count(),
            1
        );
    }

    #[test]
    fn fold_state_visibility_and_reveal() {
        let d = doc("a.rs", "fn f() {\n    a();\n    b();\n}\nfn g() {}\n");
        let folds = compute_folds(&d);
        let mut st = FoldState::new();
        assert_eq!(st.toggle_at(&folds, 0), Some(true));
        assert_eq!(st.visible_lines(&folds, 5), vec![0, 3, 4]);
        assert_eq!(st.placeholder(&folds, 0), Some(2));
        assert!(st.is_hidden(&folds, 2));
        assert_eq!(st.hidden_line_count(&folds, 5), 2);
        assert_eq!(st.outermost_collapsed_ancestor(&folds, 2), Some(0));
        // Reveal opens ancestors of a hidden line.
        assert_eq!(st.reveal(&folds, 2), 1);
        assert_eq!(st.visible_lines(&folds, 5), vec![0, 1, 2, 3, 4]);
        st.fold_all(&folds);
        assert_eq!(st.collapsed_count(), folds.len());
        st.unfold_all();
        assert_eq!(st.collapsed_count(), 0);
        // Prune drops stale starts.
        st.toggle(99);
        st.prune(&folds);
        assert_eq!(st.collapsed_count(), 0);
    }

    #[test]
    fn prune_reanchors_after_lines_inserted_above() {
        let before = doc("a.rs", "fn f() {\n    a();\n}\nfn g() {\n    b();\n}\n");
        let folds = compute_folds(&before);
        let mut st = FoldState::new();
        st.toggle_at(&folds, 3); // fold g
        assert!(st.is_collapsed(3));
        // Two lines inserted above: g's block moves to line 5.
        let after = doc(
            "a.rs",
            "// one\n// two\nfn f() {\n    a();\n}\nfn g() {\n    b();\n}\n",
        );
        let folds = compute_folds(&after);
        st.prune(&folds);
        assert!(st.is_collapsed(5), "{:?}", st.collapsed_entries());
        assert!(!st.is_collapsed(3));
        // Persisted entries round-trip through set_collapsed+prune
        // even against a shifted document (session restore).
        let entries = st.collapsed_entries();
        let mut restored = FoldState::new();
        restored.set_collapsed(entries);
        restored.prune(&compute_folds(&before));
        assert!(restored.is_collapsed(3));
    }

    #[test]
    fn recursive_and_level_folds() {
        let d = doc(
            "a.rs",
            "fn f() {\n    if x {\n        a();\n    }\n}\nfn g() {\n    b();\n}\n",
        );
        let folds = compute_folds(&d);
        let mut st = FoldState::new();
        // Recursive on f folds f + inner if, not g. (From inside
        // the inner block it would fold just that block.)
        assert_eq!(st.fold_recursive_at(&folds, 0), 2);
        assert!(st.is_collapsed(0) && st.is_collapsed(1) && !st.is_collapsed(5));
        assert_eq!(st.unfold_recursive_at(&folds, 0), 2);
        assert_eq!(st.collapsed_count(), 0);
        // Level fold: only the inner block (level >= 1).
        st.fold_level(&folds, 1);
        assert!(st.is_collapsed(1) && !st.is_collapsed(0));
        st.unfold_level(&folds, 1);
        assert_eq!(st.collapsed_count(), 0);
    }

    #[test]
    fn visible_step_skips_folded_lines() {
        let d = doc("a.rs", "fn f() {\n    a();\n    b();\n}\nfn g() {}\n");
        let folds = compute_folds(&d);
        let mut st = FoldState::new();
        st.toggle_at(&folds, 0);
        assert_eq!(st.visible_step(&folds, 5, 0, 1), 3);
        assert_eq!(st.visible_step(&folds, 5, 3, -1), 0);
        assert_eq!(st.visible_step(&folds, 5, 0, 99), 4);
        assert_eq!(st.visible_step(&folds, 5, 4, -99), 0);
        // Hidden matches are countable for find/replace reporting.
        assert_eq!(st.hidden_match_count(&folds, [0, 1, 2, 4]), 2);
    }

    #[test]
    fn comment_block_folds() {
        // Run of >=3 line comments; a 2-run and a trailing comment
        // do not fold; region markers stay region folds.
        let d = doc(
            "a.rs",
            "// one\n// two\n// three\nfn f() {} // tail\n// short\n// pair\nlet x = 1;\n",
        );
        let folds = compute_folds(&d);
        assert!(folds
            .iter()
            .any(|f| f.kind == FoldKind::Comment && f.start_line == 0 && f.end_line == 2));
        assert_eq!(
            folds.iter().filter(|f| f.kind == FoldKind::Comment).count(),
            1
        );
        // Block comment, code after the closer stays visible.
        let d = doc(
            "a.rs",
            "/* header\n   more\n   end */\nfn f() {\n    /* inner\n       note\n       more\n    */ let x = 1;\n    x\n}\n",
        );
        let folds = compute_folds(&d);
        assert!(folds
            .iter()
            .any(|f| f.kind == FoldKind::Comment && f.start_line == 0 && f.end_line == 2));
        assert!(folds
            .iter()
            .any(|f| f.kind == FoldKind::Comment && f.start_line == 4 && f.end_line == 6));
        // Python docstring + hash run; shebang excluded.
        let d = doc(
            "a.py",
            "#!/usr/bin/env python3\n\"\"\"Module.\n\nDetails.\n\"\"\"\n# a\n# b\n# c\nx = 1\n",
        );
        let folds = compute_folds(&d);
        assert!(folds
            .iter()
            .any(|f| f.kind == FoldKind::Comment && f.start_line == 1 && f.end_line == 4));
        assert!(folds
            .iter()
            .any(|f| f.kind == FoldKind::Comment && f.start_line == 5 && f.end_line == 7));
        // HTML comment.
        let d = doc("a.html", "<!-- nav\n  links\n-->\n<p>x</p>\n");
        assert!(compute_folds(&d)
            .iter()
            .any(|f| f.kind == FoldKind::Comment && f.start_line == 0 && f.end_line == 2));
    }

    #[test]
    fn html_tag_folds_nest_and_skip_void() {
        let d = doc(
            "a.html",
            "<!DOCTYPE html>\n<html>\n<body>\n<div class=\"a>b\">\n<p>one</p>\n<img src=\"x.png\">\n<span>\ntext\nmore\n</span>\n</div>\n</body>\n</html>\n",
        );
        let folds = compute_folds(&d);
        let tag = |start: usize| {
            folds
                .iter()
                .find(|f| f.kind == FoldKind::Tag && f.start_line == start)
        };
        assert_eq!(tag(1).map(|f| f.end_line), Some(11)); // html
        assert_eq!(tag(3).map(|f| f.end_line), Some(9)); // div (quoted > ok)
        assert_eq!(tag(6).map(|f| f.end_line), Some(8)); // span
        assert!(tag(4).is_none() && tag(5).is_none()); // one-line p, void img
        assert_eq!(tag(6).map(|f| f.level), Some(3));
    }

    #[test]
    fn markdown_fenced_headings_do_not_fold() {
        let d = doc(
            "a.md",
            "# Real\n```\n# not a heading\ncode\n```\nbody\n# Next\ntail\n",
        );
        let folds = compute_folds(&d);
        assert!(folds.iter().all(|f| f.start_line != 2));
        let real = folds.iter().find(|f| f.start_line == 0).unwrap();
        assert_eq!(real.end_line, 5);
    }

    #[test]
    fn indent_folds_tab_space_siblings() {
        // Tab-indented and 4-space lines are the same depth.
        let d = doc("a.txt", "root\n\tchild\n    sibling\nnext\n");
        let folds = compute_folds(&d);
        assert!(folds
            .iter()
            .any(|f| f.kind == FoldKind::Indent && f.start_line == 0 && f.end_line == 2));
    }

    #[test]
    fn minimap_mapping() {
        let (top, h) = minimap_viewport(1000, 0, 50);
        assert_eq!(top, 0.0);
        assert!((h - 0.05).abs() < 0.001);
        let (top, _) = minimap_viewport(1000, 950, 50);
        assert!((top - 0.95).abs() < 0.001);
        assert_eq!(minimap_line_at(0.0, 100), 0);
        assert_eq!(minimap_line_at(0.5, 100), 50);
        assert_eq!(minimap_line_at(1.0, 100), 99);
        assert_eq!(scroll_to_centre(500, 1000, 50), 475);
        assert_eq!(scroll_to_centre(999, 1000, 50), 950);
        assert_eq!(scroll_to_centre(0, 10, 50), 0);
    }
}

// ------------------------------------------------------------------
// Fold reporting + navigation (Leap-8)
// ------------------------------------------------------------------
//
// `compute_folds`/`FoldState` above own range computation
// and collapsed state. This layer adds what a status bar,
// an agent verb and keyboard navigation need on top: a
// summary report, the visible-line projection as an
// invertible mapping, fold breadcrumb paths, next/previous
// fold jumps, and exact-level fold/unfold (VS Code's
// Ctrl+K Ctrl+1 folds *that* level, where `fold_level`
// above folds that level and deeper).

impl FoldKind {
    pub fn label(self) -> &'static str {
        match self {
            FoldKind::Brace => "brace",
            FoldKind::Bracket => "bracket",
            FoldKind::Indent => "indent",
            FoldKind::Heading => "heading",
            FoldKind::Region => "region",
            FoldKind::Comment => "comment",
            FoldKind::Tag => "tag",
            FoldKind::Marker => "marker",
        }
    }
}

/// Summary of a document's folds and collapsed state.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FoldReport {
    pub total_folds: usize,
    pub collapsed: usize,
    pub max_level: usize,
    pub hidden_lines: usize,
    pub visible_lines: usize,
    pub total_lines: usize,
    /// `(kind label, count)` for kinds present, in a fixed
    /// order so reports are deterministic.
    pub by_kind: Vec<(&'static str, usize)>,
}

pub fn fold_report(folds: &[FoldRange], state: &FoldState, total_lines: usize) -> FoldReport {
    const KINDS: [FoldKind; 8] = [
        FoldKind::Brace,
        FoldKind::Bracket,
        FoldKind::Indent,
        FoldKind::Heading,
        FoldKind::Region,
        FoldKind::Comment,
        FoldKind::Tag,
        FoldKind::Marker,
    ];
    // Arithmetic, not materialised (proof9): a forged
    // total_lines of usize::MAX made the report allocate
    // until OOM even though hidden_line_count was already
    // interval arithmetic.
    let visible = total_lines.saturating_sub(state.hidden_line_count(folds, total_lines));
    FoldReport {
        total_folds: folds.len(),
        collapsed: folds
            .iter()
            .filter(|f| state.is_collapsed(f.start_line))
            .count(),
        max_level: folds.iter().map(|f| f.level).max().unwrap_or(0),
        hidden_lines: total_lines.saturating_sub(visible),
        visible_lines: visible,
        total_lines,
        by_kind: KINDS
            .iter()
            .filter_map(|kind| {
                let n = folds.iter().filter(|f| f.kind == *kind).count();
                (n > 0).then_some((kind.label(), n))
            })
            .collect(),
    }
}

impl FoldState {
    /// Index of `line` in the visible projection, or `None`
    /// when the line is hidden inside a collapsed fold.
    /// Inverse of [`FoldState::line_at_visible_index`].
    pub fn visible_index_of_line(
        &self,
        folds: &[FoldRange],
        total_lines: usize,
        line: usize,
    ) -> Option<usize> {
        if line >= total_lines || self.is_hidden(folds, line) {
            return None;
        }
        // Line minus hidden lines before it, over intervals —
        // materialising the projection was O(total_lines)
        // allocation for one index (proof9).
        let hidden_before: usize = self
            .hidden_intervals(folds)
            .iter()
            .map(|&(start, end)| {
                let end = end.min(line.saturating_sub(1));
                if start > end {
                    0
                } else {
                    end - start + 1
                }
            })
            .fold(0usize, usize::saturating_add);
        Some(line - hidden_before.min(line))
    }

    /// Document line at visible-projection `index`
    /// (clamped to the last visible line).
    pub fn line_at_visible_index(
        &self,
        folds: &[FoldRange],
        total_lines: usize,
        index: usize,
    ) -> Option<usize> {
        if total_lines == 0 {
            return None;
        }
        // Interval arithmetic inverse of visible_index_of_line
        // (proof9); over-large indices clamp to the last
        // visible line as before.
        let visible_count = total_lines.saturating_sub(self.hidden_line_count(folds, total_lines));
        if visible_count == 0 {
            return None;
        }
        let mut line = index.min(visible_count - 1);
        for (start, end) in self.hidden_intervals(folds) {
            if line < start {
                break;
            }
            line = line.saturating_add(end.saturating_sub(start).saturating_add(1));
        }
        Some(line.min(total_lines - 1))
    }

    /// Collapse exactly the folds at `level`, leaving other
    /// levels as they are. Returns folds newly collapsed.
    pub fn fold_exactly_level(&mut self, folds: &[FoldRange], level: usize) -> usize {
        let mut n = 0;
        for f in folds.iter().filter(|f| f.level == level) {
            if self.collapsed.insert(f.start_line, f.fingerprint).is_none() {
                n += 1;
            }
        }
        n
    }

    /// Unfold exactly the folds at `level`. Returns folds
    /// newly opened.
    pub fn unfold_exactly_level(&mut self, folds: &[FoldRange], level: usize) -> usize {
        let mut n = 0;
        for f in folds.iter().filter(|f| f.level == level) {
            if self.collapsed.remove(&f.start_line).is_some() {
                n += 1;
            }
        }
        n
    }

    /// Show structure down to `level`: unfold everything
    /// shallower than `level`, collapse everything at
    /// `level` (deeper state is preserved but hidden).
    /// This is the "fold to level N" outline view.
    pub fn fold_to_level(&mut self, folds: &[FoldRange], level: usize) {
        for f in folds {
            if f.level < level {
                self.collapsed.remove(&f.start_line);
            } else if f.level == level {
                self.collapsed.insert(f.start_line, f.fingerprint);
            }
        }
    }
}

/// Fold breadcrumb path for `line`: every fold containing
/// it (or starting at it), outermost first.
pub fn fold_path_at(folds: &[FoldRange], line: usize) -> Vec<FoldRange> {
    let mut path: Vec<FoldRange> = folds
        .iter()
        .filter(|f| f.start_line == line || f.contains(line))
        .copied()
        .collect();
    path.sort_by_key(|f| f.level);
    path
}

/// Start line of the next fold strictly after `line`
/// (wrapping to the first when `wrap`).
pub fn next_fold_start(folds: &[FoldRange], line: usize, wrap: bool) -> Option<usize> {
    let mut starts: Vec<usize> = folds.iter().map(|f| f.start_line).collect();
    starts.sort_unstable();
    starts.dedup();
    starts.iter().find(|&&s| s > line).copied().or_else(|| {
        if wrap {
            starts.first().copied()
        } else {
            None
        }
    })
}

/// Start line of the previous fold strictly before `line`
/// (wrapping to the last when `wrap`).
pub fn prev_fold_start(folds: &[FoldRange], line: usize, wrap: bool) -> Option<usize> {
    let mut starts: Vec<usize> = folds.iter().map(|f| f.start_line).collect();
    starts.sort_unstable();
    starts.dedup();
    starts
        .iter()
        .rev()
        .find(|&&s| s < line)
        .copied()
        .or_else(|| if wrap { starts.last().copied() } else { None })
}

#[cfg(test)]
mod leap8_tests {
    use super::*;
    use crate::Document;
    use std::path::PathBuf;

    fn nested_doc() -> Document {
        Document::from_path(
            PathBuf::from("/tmp/x.rs"),
            "fn outer() {\n    if true {\n        work();\n    }\n}\nfn second() {\n    go();\n}\n"
                .to_string(),
        )
    }

    #[test]
    fn fold_report_and_projection_inverse() {
        let doc = nested_doc();
        let folds = compute_folds(&doc);
        assert!(folds.len() >= 3, "{folds:?}");
        let mut state = FoldState::new();
        let report = fold_report(&folds, &state, doc.line_count());
        assert_eq!(report.total_folds, folds.len());
        assert_eq!(report.collapsed, 0);
        assert_eq!(report.hidden_lines, 0);
        assert!(!report.by_kind.is_empty());

        state.fold_exactly_level(&folds, 0);
        let report = fold_report(&folds, &state, doc.line_count());
        assert!(report.collapsed >= 2);
        assert!(report.hidden_lines > 0);
        assert_eq!(
            report.visible_lines + report.hidden_lines,
            report.total_lines
        );
        // Projection inverse on every visible line.
        for line in state.visible_lines(&folds, doc.line_count()) {
            let idx = state
                .visible_index_of_line(&folds, doc.line_count(), line)
                .unwrap();
            assert_eq!(
                state.line_at_visible_index(&folds, doc.line_count(), idx),
                Some(line)
            );
        }
        // A hidden line has no visible index.
        assert_eq!(
            state.visible_index_of_line(&folds, doc.line_count(), 2),
            None
        );
    }

    #[test]
    fn fold_to_level_and_exact_level() {
        let doc = nested_doc();
        let folds = compute_folds(&doc);
        let mut state = FoldState::new();
        state.fold_all(&folds);
        state.fold_to_level(&folds, 1);
        for f in &folds {
            if f.level == 0 {
                assert!(!state.is_collapsed(f.start_line));
            }
            if f.level == 1 {
                assert!(state.is_collapsed(f.start_line));
            }
        }
        let opened = state.unfold_exactly_level(&folds, 1);
        assert!(opened >= 1);
        assert_eq!(state.unfold_exactly_level(&folds, 1), 0);
    }

    #[test]
    fn fold_path_and_navigation() {
        let doc = nested_doc();
        let folds = compute_folds(&doc);
        let path = fold_path_at(&folds, 2);
        assert!(path.len() >= 2);
        assert!(path[0].level < path[path.len() - 1].level);
        assert_eq!(next_fold_start(&folds, 0, false), Some(1));
        assert_eq!(prev_fold_start(&folds, 5, false), Some(1));
        assert_eq!(next_fold_start(&folds, 99, true), Some(0));
        assert_eq!(next_fold_start(&folds, 99, false), None);
        assert_eq!(prev_fold_start(&[], 0, true), None);
        assert_eq!(FoldKind::Brace.label(), "brace");
    }
    #[test]
    fn proof4_visible_step_extreme_delta_and_many_folds() {
        let state = FoldState::new();
        assert_eq!(state.visible_step(&[], 10, 5, isize::MAX), 9);
        assert_eq!(state.visible_step(&[], 10, 5, isize::MIN), 0);
        // Many disjoint folds: normalize/visible must stay near-linear.
        let text = "{\n x\n}\n".repeat(20_000);
        let doc = Document::from_path(std::path::PathBuf::from("x.rs"), text);
        let folds = compute_folds(&doc);
        assert_eq!(folds.len(), 20_000);
        assert_eq!(state.visible_lines(&folds, 60_000).len(), 60_000);
    }
    #[test]
    fn proof7_html_comment_multibyte_and_mismatched_floods() {
        // tag_folds advanced byte-by-byte inside <!-- --> and
        // sliced line[i..]: panic on multibyte comment text.
        let doc = Document::from_path(
            std::path::PathBuf::from("a.html"),
            "<!-- café 🦀 -->\n<div>\n<p>x</p>\n</div>\n".to_string(),
        );
        let _ = compute_folds(&doc);
        // Mismatched closers rescanned the whole opener stack
        // per closer (bracket and tag folds): quadratic floods.
        let text = "(\n".repeat(60_000) + &"]\n".repeat(60_000);
        let doc = Document::from_path(std::path::PathBuf::from("x.rs"), text);
        assert!(compute_folds(&doc).is_empty());
        let text = "<div>\n".repeat(60_000) + &"</span>\n".repeat(60_000);
        let doc = Document::from_path(std::path::PathBuf::from("a.html"), text);
        assert!(compute_folds(&doc).is_empty());
    }
    #[test]
    fn proof8_unterminated_comment_flood_and_forged_totals() {
        // Every unterminated /* opener rescanned all following
        // lines for the closer: O(lines^2) contains() checks.
        let doc = Document::from_path(std::path::PathBuf::from("x.rs"), "/* x\n".repeat(60_000));
        assert!(compute_folds(&doc).is_empty());
        let doc = Document::from_path(
            std::path::PathBuf::from("x.html"),
            "<!-- x\n".repeat(60_000),
        );
        assert!(compute_folds(&doc).is_empty());
        // Forged total_lines: capacity overflow panic /
        // materialising every line to count hidden ones.
        let state = FoldState::new();
        assert_eq!(state.hidden_line_count(&[], usize::MAX), 0);
        assert_eq!(state.visible_step(&[], usize::MAX, 5, 1), 6);
        assert_eq!(state.visible_lines(&[], 3), vec![0, 1, 2]);
    }
    #[test]
    fn proof9_fold_report_and_projection_arithmetic_at_huge_total() {
        let folds = vec![FoldRange {
            start_line: 0,
            end_line: 2,
            level: 0,
            kind: FoldKind::Brace,
            fingerprint: 7,
        }];
        let mut state = FoldState::new();
        state.set_collapsed([(0, 7)]);
        let report = fold_report(&folds, &state, usize::MAX);
        assert_eq!(report.hidden_lines, 2);
        assert_eq!(report.visible_lines, usize::MAX - 2);
        assert_eq!(
            state.visible_index_of_line(&folds, usize::MAX, usize::MAX - 1),
            Some(usize::MAX - 3)
        );
        assert_eq!(
            state.line_at_visible_index(&folds, usize::MAX, usize::MAX - 3),
            Some(usize::MAX - 1)
        );
        assert_eq!(state.visible_index_of_line(&folds, usize::MAX, 1), None);
    }
}
