//! Snippets: VS Code-compatible body syntax, built-in library,
//! expansion with tabstops.
//!
//! Supported body syntax (the subset VS Code documents):
//! - `$1`, `${1}` tabstops; `$0` is the final stop (visited last)
//! - `${1:placeholder}` defaults, including nested placeholders
//!   (`${1:${2:inner}}` visits both stops); a bare repeat of an
//!   index mirrors the placeholder's initial value
//! - `${1|one,two|}` choices (first choice is inserted; the view
//!   may offer the list — the model records all options;
//!   `\,`, `\|` and `\\` escape inside a choice)
//! - `$VAR`, `${VAR}`, `${VAR:default}` variables from a context
//!   (TM_FILENAME, TM_SELECTED_TEXT, CURRENT_YEAR, …)
//! - transforms `${VAR/regex/format/flags}` and
//!   `${1/regex/format/flags}` (TextMate/VS Code style): the
//!   regex is applied to the variable's value, or to the
//!   tabstop's initial placeholder/choice value, with capture
//!   references (`$1`, `${1}`), case modifiers
//!   (`${1:/upcase}`, `/downcase`, `/capitalize`, `/camelcase`,
//!   `/pascalcase`, `/snakecase`, `/kebabcase`) and conditionals
//!   (`${1:+if}`, `${1:?if:else}`, `${1:else}`) in the format.
//!   The regex engine is our own bounded Pike VM — see
//!   [`crate::snippet_regex`] for the supported subset and its
//!   honest limits (no lookahead/backreferences, size/step caps).
//! - `\$`, `\\`, `\}` escapes
//!
//! Honest scope: expansion is one-shot, so a tabstop transform
//! and a mirror are evaluated once against the placeholder's
//! initial value; neither is re-evaluated live as the user types
//! over the placeholder. A malformed or unsupported
//! construct — including a transform whose regex/format/flags do
//! not parse — is inserted literally rather than silently
//! mangled, and [`expand`] reports it in `warnings`. Body size,
//! expanded size, tabstop count, tabstop index and warning
//! count are capped (see the `MAX_*` constants) so a hostile
//! snippet pack cannot hang or flood the editor; hitting a cap
//! truncates with a warning instead of failing.

use crate::snippet_regex::apply_transform;
use crate::{Document, Language};

/// Cap on nested `${…}` expansion (placeholder defaults inside
/// defaults …). Past it the construct is kept literal with a
/// warning instead of recursing without bound on a hostile body.
const MAX_EXPAND_DEPTH: usize = 32;
/// Cap on snippet body size; past it only the prefix expands.
pub const MAX_BODY_BYTES: usize = 262_144;
/// Cap on expanded text size (a variable or mirror repeated
/// thousands of times truncates here, with a warning).
pub const MAX_EXPANDED_BYTES: usize = 1_048_576;
/// Cap on recorded tabstop occurrences.
pub const MAX_TABSTOPS: usize = 4096;
/// Largest accepted tabstop index; larger (including digit
/// strings that would overflow `usize`) is kept literal.
pub const MAX_TABSTOP_INDEX: usize = 10_000;
/// Aggregate transform work one expansion may do, charged
/// as source + pattern bytes + a fixed compile cost per
/// transform (proof25: 400 transforms over a 64 KiB variable
/// had no aggregate budget). Past it transforms are kept
/// literal with a warning, like a transform error.
const MAX_TRANSFORM_WORK: usize = 131_072;
thread_local! {
    static TRANSFORM_WORK: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Cap on recorded warnings; further ones are suppressed.
pub const MAX_WARNINGS: usize = 32;

/// Record a warning, bounded in count and length so a body full
/// of malformed constructs cannot amplify into megabytes of
/// warning text quoting the constructs back.
fn push_warning(warnings: &mut Vec<String>, message: String) {
    if warnings.len() + 1 >= MAX_WARNINGS {
        if warnings.len() + 1 == MAX_WARNINGS {
            warnings.push("further snippet warnings suppressed".to_string());
        }
        return;
    }
    let message = if message.chars().count() > 240 {
        let head: String = message.chars().take(237).collect();
        format!("{head}...")
    } else {
        message
    };
    warnings.push(message);
}

fn extend_warnings(warnings: &mut Vec<String>, more: Vec<String>) {
    for warning in more {
        push_warning(warnings, warning);
    }
}

/// Truncate `text` to at most `max` bytes on a char boundary.
fn truncate_bytes(text: &str, max: usize) -> &str {
    if text.len() <= max {
        return text;
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snippet {
    pub name: &'static str,
    pub prefix: &'static str,
    pub body: &'static str,
    pub description: &'static str,
}

/// One tabstop occurrence in expanded text (byte range).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TabStop {
    pub index: usize,
    pub start: usize,
    pub end: usize,
    pub choices: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Expanded {
    pub text: String,
    /// Tabstops in visit order: 1, 2, …, then 0 last. Mirrored
    /// occurrences share an index and appear consecutively.
    pub tabstops: Vec<TabStop>,
    pub warnings: Vec<String>,
}

/// Variable lookup for expansion; unknown variables expand to
/// their default or empty (VS Code behaviour), never an error.
pub struct SnippetContext {
    pub vars: Vec<(String, String)>,
}

impl SnippetContext {
    pub fn new() -> SnippetContext {
        SnippetContext { vars: Vec::new() }
    }

    pub fn set(&mut self, name: &str, value: impl Into<String>) {
        self.vars.push((name.to_string(), value.into()));
    }

    pub fn get(&self, name: &str) -> Option<&str> {
        self.vars
            .iter()
            .rev()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }

    /// Context derived from a document: file name/base/path,
    /// selected text, current line/word, line index/number, and
    /// the language's comment tokens. Date, random, clipboard
    /// and workspace variables are the caller's to set (the
    /// library stays clock-free and deterministic in tests, and
    /// has no workspace or clipboard to read).
    pub fn for_doc(doc: &Document) -> SnippetContext {
        let mut ctx = SnippetContext::new();
        let title = doc.title();
        ctx.set("TM_FILENAME", title.clone());
        // A leading dot is part of the name, not an extension:
        // ".gitignore" has base ".gitignore", not "".
        let base = match title.rsplit_once('.') {
            Some((b, _)) if !b.is_empty() => b,
            _ => &title,
        };
        ctx.set("TM_FILENAME_BASE", base.to_string());
        if let Some(path) = &doc.path {
            ctx.set("TM_FILEPATH", path.to_string_lossy().into_owned());
            if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
                ctx.set("TM_DIRECTORY", dir.to_string_lossy().into_owned());
            }
        }
        ctx.set("TM_SELECTED_TEXT", doc.selected_text().to_string());
        let (line, _) = doc.line_col(doc.cursor);
        ctx.set("TM_LINE_INDEX", line.to_string());
        ctx.set("TM_LINE_NUMBER", (line + 1).to_string());
        ctx.set("TM_CURRENT_LINE", doc.line_text(line).to_string());
        ctx.set("TM_CURRENT_WORD", current_word(doc));
        // Single-caret expansion: VS Code's multi-cursor indices.
        ctx.set("CURSOR_INDEX", "0");
        ctx.set("CURSOR_NUMBER", "1");
        let lang = doc.language();
        if let Some(comment) = lang.line_comment() {
            ctx.set("LINE_COMMENT", comment);
        }
        let block = match lang {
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
        if let Some((start, end)) = block {
            ctx.set("BLOCK_COMMENT_START", start);
            ctx.set("BLOCK_COMMENT_END", end);
        }
        ctx
    }
}

impl Default for SnippetContext {
    fn default() -> Self {
        Self::new()
    }
}

/// Word at the caret for `TM_CURRENT_WORD`: the alphanumeric/`_`
/// run touching the cursor on either side (empty between
/// punctuation/whitespace).
fn current_word(doc: &Document) -> String {
    let mut cursor = doc.cursor.min(doc.text.len());
    while !doc.text.is_char_boundary(cursor) {
        cursor -= 1;
    }
    let is_word = |c: char| c.is_alphanumeric() || c == '_';
    let start = doc.text[..cursor]
        .char_indices()
        .rev()
        .take_while(|(_, c)| is_word(*c))
        .last()
        .map(|(i, _)| i)
        .unwrap_or(cursor);
    let end = doc.text[cursor..]
        .char_indices()
        .take_while(|(_, c)| is_word(*c))
        .last()
        .map(|(i, c)| cursor + i + c.len_utf8())
        .unwrap_or(cursor);
    doc.text[start..end].to_string()
}

/// Expand a snippet body. Never fails; malformed constructs are
/// kept literal and noted in `warnings`.
pub fn expand(body: &str, ctx: &SnippetContext) -> Expanded {
    let mut warnings = Vec::new();
    let body = if body.len() > MAX_BODY_BYTES {
        push_warning(
            &mut warnings,
            format!("snippet body over {MAX_BODY_BYTES} bytes; truncated"),
        );
        truncate_bytes(body, MAX_BODY_BYTES)
    } else {
        body
    };
    // A tabstop transform or mirror may precede the placeholder
    // that gives it a value (`set${1/(.*)/${1:/capitalize}/}`
    // before `${1:count}`), so initial placeholder values are
    // collected from the whole body first.
    let mut values: Vec<(usize, String)> = Vec::new();
    // Reset the aggregate transform budget for this
    // expansion (restored after, for re-entrant callers).
    let saved_work = TRANSFORM_WORK.with(|w| w.replace(0));
    collect_placeholder_values(body, ctx, &mut values, 0);
    let mut expanded = expand_inner(body, ctx, &values, 0);
    TRANSFORM_WORK.with(|w| w.set(saved_work));
    extend_warnings(&mut warnings, expanded.warnings);
    expanded.warnings = warnings;
    expanded
}

fn expand_inner(
    body: &str,
    ctx: &SnippetContext,
    values: &[(usize, String)],
    depth: usize,
) -> Expanded {
    let mut text = String::new();
    let mut stops: Vec<TabStop> = Vec::new();
    let mut warnings = Vec::new();
    let chars: Vec<char> = body.chars().collect();
    let mut i = 0;
    let mut warned_tabstop_cap = false;
    // Append one piece, enforcing the expanded-size and tabstop
    // caps. Returns false when the size cap truncated the piece
    // and expansion should stop.
    macro_rules! append {
        ($insert:expr, $piece_stops:expr) => {{
            let insert: &str = $insert;
            let room = MAX_EXPANDED_BYTES.saturating_sub(text.len());
            let kept = truncate_bytes(insert, room);
            let piece_stops: Vec<TabStop> = $piece_stops;
            for mut stop in piece_stops {
                if stops.len() >= MAX_TABSTOPS {
                    if !warned_tabstop_cap {
                        warned_tabstop_cap = true;
                        push_warning(
                            &mut warnings,
                            format!("snippet has over {MAX_TABSTOPS} tabstops; extras dropped"),
                        );
                    }
                    break;
                }
                if stop.start > kept.len() {
                    continue;
                }
                stop.start += text.len();
                stop.end = text.len() + stop.end.min(kept.len());
                stops.push(stop);
            }
            text.push_str(kept);
            if kept.len() < insert.len() {
                push_warning(
                    &mut warnings,
                    format!("expanded snippet over {MAX_EXPANDED_BYTES} bytes; truncated"),
                );
                false
            } else {
                true
            }
        }};
    }
    while i < chars.len() {
        let keep_going = match chars[i] {
            '\\' if matches!(chars.get(i + 1), Some('$' | '\\' | '}')) => {
                let piece = chars[i + 1].to_string();
                i += 2;
                append!(&piece, Vec::new())
            }
            '$' => match parse_dollar(&chars, i, ctx, values, depth, &mut warnings) {
                Some((insert, piece_stops, next)) => {
                    i = next;
                    append!(&insert, piece_stops)
                }
                None => {
                    i += 1;
                    append!("$", Vec::new())
                }
            },
            c => {
                let piece = c.to_string();
                i += 1;
                append!(&piece, Vec::new())
            }
        };
        if !keep_going {
            break;
        }
    }
    // Visit order: ascending index, 0 last; stable within an index
    // so mirrors stay in document order.
    stops.sort_by_key(|s| if s.index == 0 { usize::MAX } else { s.index });
    Expanded {
        text,
        tabstops: stops,
        warnings,
    }
}

/// One stop covering a whole inserted piece.
fn whole_stop(index: usize, insert: &str, choices: Vec<String>) -> Vec<TabStop> {
    vec![TabStop {
        index,
        start: 0,
        end: insert.len(),
        choices,
    }]
}

/// Initial value recorded for `index`, if any (mirror/transform
/// source), truncated to the expansion cap before cloning so a
/// huge placeholder value is never copied whole per mirror.
fn initial_value(values: &[(usize, String)], index: usize) -> String {
    values
        .iter()
        .find(|(n, _)| *n == index)
        .map(|(_, v)| truncate_bytes(v, MAX_EXPANDED_BYTES).to_string())
        .unwrap_or_default()
}

/// Parse a choice list body (between the `|`s): commas separate
/// choices unless escaped; `\,`, `\|`, `\\`, `\$` and `\}` are
/// the literal character, any other backslash stays literal.
fn parse_choices(body: &str) -> Vec<String> {
    let mut choices = Vec::new();
    let mut current = String::new();
    let mut chars = body.chars();
    while let Some(c) = chars.next() {
        match c {
            ',' => choices.push(std::mem::take(&mut current)),
            '\\' => match chars.next() {
                Some(e @ (',' | '|' | '\\' | '$' | '}')) => current.push(e),
                Some(other) => {
                    current.push('\\');
                    current.push(other);
                }
                None => current.push('\\'),
            },
            _ => current.push(c),
        }
    }
    choices.push(current);
    choices
}

/// Parse a `$…` construct at `chars[i] == '$'`. Returns
/// (inserted text, tabstops relative to the inserted text,
/// next i); `None` means a literal `$`.
fn parse_dollar(
    chars: &[char],
    i: usize,
    ctx: &SnippetContext,
    values: &[(usize, String)],
    depth: usize,
    warnings: &mut Vec<String>,
) -> Option<(String, Vec<TabStop>, usize)> {
    let next = *chars.get(i + 1)?;
    if next.is_ascii_digit() {
        let mut j = i + 1;
        let mut n = 0usize;
        while let Some(c) = chars.get(j).filter(|c| c.is_ascii_digit()) {
            n = n
                .saturating_mul(10)
                .saturating_add(*c as usize - '0' as usize);
            j += 1;
        }
        if n > MAX_TABSTOP_INDEX {
            let literal: String = chars[i..j].iter().collect();
            push_warning(
                warnings,
                format!("tabstop index over {MAX_TABSTOP_INDEX} kept literal: {literal}"),
            );
            return Some((literal, Vec::new(), j));
        }
        // A bare repeat mirrors the placeholder's initial value.
        let insert = initial_value(values, n);
        let stops = whole_stop(n, &insert, Vec::new());
        return Some((insert, stops, j));
    }
    if next.is_ascii_alphabetic() || next == '_' {
        let mut j = i + 1;
        while chars
            .get(j)
            .is_some_and(|c| c.is_ascii_alphanumeric() || *c == '_')
        {
            j += 1;
        }
        let name: String = chars[i + 1..j].iter().collect();
        let value = ctx.get(&name).unwrap_or("");
        return Some((
            truncate_bytes(value, MAX_EXPANDED_BYTES).to_string(),
            Vec::new(),
            j,
        ));
    }
    if next != '{' {
        return None;
    }
    // ${…}: find the matching close, honouring nested ${} in
    // defaults/transform formats and \} escapes. An unclosed
    // construct keeps the whole remainder literal in one step
    // (rescanning for a close at every `$` would be quadratic
    // on a body full of `${`).
    let Some(j) = find_construct_end(chars, i) else {
        push_warning(warnings, "unclosed ${ in snippet body".to_string());
        let literal: String = chars[i..].iter().collect();
        return Some((literal, Vec::new(), chars.len()));
    };
    let inner: String = chars[i + 2..j].iter().collect();
    let after = j + 1;
    let literal = |warnings: &mut Vec<String>, why: &str| {
        push_warning(warnings, format!("{why} ${{{inner}}}"));
        (format!("${{{inner}}}"), Vec::new(), after)
    };
    // ${1}, ${1:default}, ${1|a,b|}, ${1/regex/format/flags}
    let digit_len = inner.bytes().take_while(|b| b.is_ascii_digit()).count();
    if digit_len > 0 {
        let mut index = 0usize;
        for b in inner[..digit_len].bytes() {
            index = index.saturating_mul(10).saturating_add((b - b'0') as usize);
        }
        if index > MAX_TABSTOP_INDEX {
            return Some(literal(warnings, "tabstop index too large in"));
        }
        let rest = &inner[digit_len..];
        if rest.is_empty() {
            let insert = initial_value(values, index);
            let stops = whole_stop(index, &insert, Vec::new());
            return Some((insert, stops, after));
        }
        if let Some(default) = rest.strip_prefix(':') {
            // Defaults may themselves contain tabstops/variables;
            // expand recursively and keep the inner stops (the
            // outer stop covers the whole default and is visited
            // in index order alongside them).
            if depth >= MAX_EXPAND_DEPTH {
                return Some(literal(warnings, "snippet construct nested too deeply"));
            }
            let sub = expand_inner(default, ctx, values, depth + 1);
            extend_warnings(warnings, sub.warnings);
            let mut stops = whole_stop(index, &sub.text, Vec::new());
            stops.extend(sub.tabstops);
            return Some((sub.text, stops, after));
        }
        if rest.starts_with('/') {
            // ${1/regex/format/flags}: transform of the tabstop's
            // initial placeholder/choice value (empty if none).
            let source = values
                .iter()
                .find(|(n, _)| *n == index)
                .map(|(_, v)| v.as_str())
                .unwrap_or("");
            return Some(transform_result(&inner, rest, source, after, warnings));
        }
        if rest.starts_with('|') && rest.ends_with('|') && rest.len() >= 2 {
            let choices = parse_choices(&rest[1..rest.len() - 1]);
            let first = choices.first().cloned().unwrap_or_default();
            let stops = whole_stop(index, &first, choices);
            return Some((first, stops, after));
        }
        return Some(literal(warnings, "unsupported snippet construct"));
    }
    // ${VAR}, ${VAR:default}, ${VAR/regex/format/flags}
    let name_len = inner
        .bytes()
        .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
        .count();
    if name_len > 0 && !inner[..name_len].starts_with(|c: char| c.is_ascii_digit()) {
        let name = &inner[..name_len];
        let rest = &inner[name_len..];
        if rest.is_empty() {
            let value = ctx.get(name).unwrap_or("");
            return Some((
                truncate_bytes(value, MAX_EXPANDED_BYTES).to_string(),
                Vec::new(),
                after,
            ));
        }
        if let Some(default) = rest.strip_prefix(':') {
            // An unset *or empty* variable takes the default, so
            // ${TM_SELECTED_TEXT:fallback} works with no
            // selection (the context sets it to "").
            match ctx.get(name) {
                Some(value) if !value.is_empty() => {
                    return Some((
                        truncate_bytes(value, MAX_EXPANDED_BYTES).to_string(),
                        Vec::new(),
                        after,
                    ));
                }
                _ => {
                    if depth >= MAX_EXPAND_DEPTH {
                        return Some(literal(warnings, "snippet construct nested too deeply"));
                    }
                    let sub = expand_inner(default, ctx, values, depth + 1);
                    extend_warnings(warnings, sub.warnings);
                    return Some((sub.text, sub.tabstops, after));
                }
            }
        }
        if rest.starts_with('/') {
            // Transform of the variable's value (empty for an
            // unknown variable, matching plain ${VAR}).
            let source = ctx.get(name).unwrap_or("");
            return Some(transform_result(&inner, rest, source, after, warnings));
        }
        return Some(literal(warnings, "unsupported snippet construct"));
    }
    Some(literal(warnings, "unsupported snippet construct"))
}

/// Index of the `}` closing the `${` at `chars[i]`, honouring
/// nested `${…}` and `\}`-style escapes. `None` if unclosed.
fn find_construct_end(chars: &[char], i: usize) -> Option<usize> {
    let mut depth = 1usize;
    // Regex brace quantifiers (`{2,4}`, `{3}`, `{2,}`) inside
    // a transform — or the same shape in a placeholder
    // default — carry their own `}` (proof23: it closed the
    // construct early and the transform was inserted
    // literally). A `{` only opens a quantifier when the
    // full `{digits(,digits?)?}` shape follows.
    let mut quantifier_depth = 0usize;
    let is_quantifier = |at: usize| -> bool {
        let mut k = at + 1;
        let digits = |k: &mut usize| {
            let start = *k;
            while chars.get(*k).is_some_and(|c| c.is_ascii_digit()) {
                *k += 1;
            }
            *k > start
        };
        if !digits(&mut k) {
            return false;
        }
        if chars.get(k) == Some(&',') {
            k += 1;
            digits(&mut k);
        }
        chars.get(k) == Some(&'}')
    };
    let mut j = i + 2;
    while j < chars.len() {
        match chars[j] {
            '\\' => j += 1,
            '$' if chars.get(j + 1) == Some(&'{') => {
                depth += 1;
                j += 1;
            }
            '{' if is_quantifier(j) => {
                quantifier_depth += 1;
            }
            '}' if quantifier_depth > 0 => {
                quantifier_depth -= 1;
            }
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(j);
                }
            }
            _ => {}
        }
        j += 1;
    }
    None
}

/// Collect each tabstop's initial value — its first
/// `${n:placeholder}` default (expanded) or `${n|choice,…|}`
/// first choice — from a body, recursing into placeholder
/// defaults. Transform formats are not scanned: their `${1…}`
/// are capture references, not placeholders. Placeholders inside
/// a variable default are not collected (whether that default is
/// used depends on the variable), so a transform or mirror of
/// such a tabstop sees an empty initial value. The collected
/// values are themselves capped in count and total bytes.
fn collect_placeholder_values(
    body: &str,
    ctx: &SnippetContext,
    values: &mut Vec<(usize, String)>,
    depth: usize,
) {
    if depth == 0 {
        // Two-phase (proof25): collect raw defaults first,
        // then expand them to a fixpoint, so a default that
        // references a later placeholder (`${1:$2} ${2:foo}`)
        // mirrors the same value the placeholder inserts.
        // Cycles (`${1:$1}`) stay at their first-pass value
        // because passes are bounded and only changes count.
        let mut raw: Vec<(usize, String, bool)> = Vec::new();
        collect_placeholder_raw(body, &mut raw, 0);
        for (index, _, _) in &raw {
            values.push((*index, String::new()));
        }
        // Bounded passes: total re-expansion work stays
        // proportional to the tabstop cap, and the collected
        // values keep the old total-bytes room rule.
        let max_passes = (8192 / raw.len().max(1)).clamp(1, 64);
        for _ in 0..max_passes {
            if values.iter().map(|(_, v)| v.len()).sum::<usize>() >= MAX_EXPANDED_BYTES {
                break;
            }
            let mut changed = false;
            for (index, default, is_choice) in &raw {
                let value = if *is_choice {
                    default.clone()
                } else {
                    expand_inner(default, ctx, values, 1).text
                };
                if let Some(slot) = values.iter_mut().find(|(n, _)| n == index) {
                    if slot.1 != value {
                        slot.1 = value;
                        changed = true;
                    }
                }
            }
            if !changed {
                break;
            }
        }
        return;
    }
    collect_placeholder_raw_values(body, ctx, values, depth);
}

fn collect_placeholder_raw_values(
    body: &str,
    ctx: &SnippetContext,
    values: &mut Vec<(usize, String)>,
    depth: usize,
) {
    if depth > MAX_EXPAND_DEPTH {
        return;
    }
    let chars: Vec<char> = body.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '\\' => i += 2,
            '$' if chars.get(i + 1) == Some(&'{') => {
                let Some(end) = find_construct_end(&chars, i) else {
                    return;
                };
                let inner: String = chars[i + 2..end].iter().collect();
                let digit_len = inner.bytes().take_while(|b| b.is_ascii_digit()).count();
                if digit_len > 0 {
                    let mut index = 0usize;
                    for b in inner[..digit_len].bytes() {
                        index = index.saturating_mul(10).saturating_add((b - b'0') as usize);
                    }
                    let rest = &inner[digit_len..];
                    // Bounded collection: many placeholders each
                    // expanding a huge variable must not retain
                    // gigabytes of initial values.
                    let room = values.len() < MAX_TABSTOPS
                        && values.iter().map(|(_, v)| v.len()).sum::<usize>() < MAX_EXPANDED_BYTES;
                    if index <= MAX_TABSTOP_INDEX {
                        if let Some(default) = rest.strip_prefix(':') {
                            collect_placeholder_raw_values(default, ctx, values, depth + 1);
                            if room && !values.iter().any(|(n, _)| *n == index) {
                                let value = expand_inner(default, ctx, values, depth + 1).text;
                                values.push((index, value));
                            }
                        } else if rest.starts_with('|')
                            && rest.ends_with('|')
                            && rest.len() >= 2
                            && room
                            && !values.iter().any(|(n, _)| *n == index)
                        {
                            let first = parse_choices(&rest[1..rest.len() - 1])
                                .into_iter()
                                .next()
                                .unwrap_or_default();
                            values.push((index, first));
                        }
                    }
                }
                i = end + 1;
            }
            _ => i += 1,
        }
    }
}

/// Collect `(index, raw default or first choice, is_choice)`
/// for each placeholder, first definition wins, recursing
/// into defaults. Bounded like the value collection it
/// feeds.
fn collect_placeholder_raw(body: &str, raw: &mut Vec<(usize, String, bool)>, depth: usize) {
    if depth > MAX_EXPAND_DEPTH {
        return;
    }
    let chars: Vec<char> = body.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '\\' => i += 2,
            '$' if chars.get(i + 1) == Some(&'{') => {
                let Some(end) = find_construct_end(&chars, i) else {
                    return;
                };
                let inner: String = chars[i + 2..end].iter().collect();
                let digit_len = inner.bytes().take_while(|b| b.is_ascii_digit()).count();
                if digit_len > 0 {
                    let mut index = 0usize;
                    for b in inner[..digit_len].bytes() {
                        index = index.saturating_mul(10).saturating_add((b - b'0') as usize);
                    }
                    let rest = &inner[digit_len..];
                    let room = raw.len() < MAX_TABSTOPS
                        && raw.iter().map(|(_, v, _)| v.len()).sum::<usize>() < MAX_EXPANDED_BYTES;
                    if index <= MAX_TABSTOP_INDEX {
                        if let Some(default) = rest.strip_prefix(':') {
                            collect_placeholder_raw(default, raw, depth + 1);
                            if room && !raw.iter().any(|(n, _, _)| *n == index) {
                                raw.push((index, default.to_string(), false));
                            }
                        } else if rest.starts_with('|')
                            && rest.ends_with('|')
                            && rest.len() >= 2
                            && room
                            && !raw.iter().any(|(n, _, _)| *n == index)
                        {
                            let first = parse_choices(&rest[1..rest.len() - 1])
                                .into_iter()
                                .next()
                                .unwrap_or_default();
                            raw.push((index, first, true));
                        }
                    }
                }
                i = end + 1;
            }
            _ => i += 1,
        }
    }
}

/// Evaluate a transform whose `rest` is `/regex/format/flags`
/// against `source`. On any error the whole construct is kept
/// literal and a warning names the problem — never a mangled
/// half-transform.
fn transform_result(
    inner: &str,
    rest: &str,
    source: &str,
    after: usize,
    warnings: &mut Vec<String>,
) -> (String, Vec<TabStop>, usize) {
    let charge = source.len().saturating_add(rest.len()).saturating_add(1024);
    let over_budget = TRANSFORM_WORK.with(|w| {
        let used = w.get().saturating_add(charge);
        w.set(used);
        used > MAX_TRANSFORM_WORK
    });
    if over_budget {
        push_warning(
            warnings,
            format!("snippet transform ${{{inner}}} not applied: transform work budget exceeded"),
        );
        return (format!("${{{inner}}}"), Vec::new(), after);
    }
    match eval_transform(rest, source) {
        Ok(text) => (text, Vec::new(), after),
        Err(e) => {
            push_warning(
                warnings,
                format!("snippet transform ${{{inner}}} not applied: {e}"),
            );
            (format!("${{{inner}}}"), Vec::new(), after)
        }
    }
}

/// Split `/regex/format/flags` and apply it. The regex segment
/// ends at the first unescaped `/` outside a character class
/// (so `[/]` works, `\/` is a literal slash); the format segment
/// ends at the first unescaped `/` outside a nested `${…}`
/// reference (so `${1:/upcase}` and `${1:+a/b}` work, and a
/// literal slash in format text is written `\/`). The trailing
/// slash before the flags is required, as in VS Code.
fn eval_transform(rest: &str, source: &str) -> Result<String, String> {
    let chars: Vec<char> = rest.chars().collect();
    // rest[0] is the opening '/'.
    let mut segments: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut i = 1;
    let mut in_class = false;
    let mut brace_depth = 0usize;
    while i < chars.len() {
        let c = chars[i];
        match c {
            '\\' if i + 1 < chars.len() => {
                current.push(c);
                current.push(chars[i + 1]);
                i += 2;
            }
            '[' if segments.is_empty() => {
                in_class = true;
                current.push(c);
                i += 1;
            }
            ']' if segments.is_empty() => {
                in_class = false;
                current.push(c);
                i += 1;
            }
            '$' if segments.len() == 1 && chars.get(i + 1) == Some(&'{') => {
                brace_depth += 1;
                current.push('$');
                current.push('{');
                i += 2;
            }
            '}' if segments.len() == 1 && brace_depth > 0 => {
                brace_depth -= 1;
                current.push(c);
                i += 1;
            }
            '/' if !in_class && brace_depth == 0 => {
                segments.push(std::mem::take(&mut current));
                i += 1;
            }
            _ => {
                current.push(c);
                i += 1;
            }
        }
    }
    segments.push(current);
    if segments.len() != 3 {
        return Err("malformed transform, expected ${name/regex/format/flags}".to_string());
    }
    let (regex, format, flags) = (&segments[0], &segments[1], &segments[2]);
    apply_transform(regex, format, flags, source).map_err(|e| e.to_string())
}

/// A live tabstop session after expansion into a document: Tab
/// walks the stops, selecting each. Mirrored occurrences of one
/// index are a single stop (the first occurrence is selected),
/// as in VS Code. Ranges are as-inserted; if the user types
/// over a stop the later ranges can drift — selection clamps to
/// the document and to char boundaries, so it is always safe
/// (documented limitation, same class as fold line keys).
#[derive(Clone, Debug)]
pub struct TabStopSession {
    stops: Vec<TabStop>,
    current: usize,
}

impl TabStopSession {
    pub fn new(expanded: &Expanded, insert_offset: usize) -> TabStopSession {
        let mut stops: Vec<TabStop> = Vec::new();
        for s in &expanded.tabstops {
            if stops.iter().any(|kept| kept.index == s.index) {
                continue; // mirror occurrence: same stop
            }
            stops.push(TabStop {
                index: s.index,
                start: s.start.saturating_add(insert_offset),
                end: s.end.saturating_add(insert_offset),
                choices: s.choices.clone(),
            });
        }
        TabStopSession { stops, current: 0 }
    }

    pub fn is_empty(&self) -> bool {
        self.stops.is_empty()
    }

    pub fn remaining(&self) -> usize {
        self.stops.len().saturating_sub(self.current)
    }

    /// Select the current stop in the doc; returns its index.
    /// Offsets clamp into the document and down to char
    /// boundaries, so a drifted range after edits can never
    /// leave the caret mid-character.
    pub fn select_current(&self, doc: &mut Document) -> Option<usize> {
        let stop = self.stops.get(self.current)?;
        let floor_boundary = |offset: usize| {
            let mut offset = offset.min(doc.text.len());
            while !doc.text.is_char_boundary(offset) {
                offset -= 1;
            }
            offset
        };
        doc.anchor = floor_boundary(stop.start);
        doc.cursor = floor_boundary(stop.end).max(doc.anchor);
        Some(stop.index)
    }

    /// Advance (Tab). Returns false when the session is finished
    /// (past the final $0, or no stops at all).
    pub fn advance(&mut self, doc: &mut Document) -> bool {
        if self.current + 1 >= self.stops.len() {
            self.current = self.stops.len();
            return false;
        }
        self.current += 1;
        self.select_current(doc);
        true
    }

    pub fn retreat(&mut self, doc: &mut Document) -> bool {
        if self.current == 0 {
            return false;
        }
        self.current -= 1;
        self.select_current(doc);
        true
    }
}

/// Prefix every non-empty line after the first with `indent`,
/// shifting tabstop offsets by the inserted amounts.
fn reindent_expanded(mut expanded: Expanded, indent: &str) -> Expanded {
    // Cap the indent and the total growth: a caret line
    // indented 100k spaces times a 100k-line body multiplied
    // into gigabytes, far past MAX_EXPANDED_BYTES.
    let indent = &indent[..indent.len().min(256)];
    if indent.is_empty() || !expanded.text.contains('\n') {
        return expanded;
    }
    let mut insert_points: Vec<usize> = Vec::new();
    let bytes = expanded.text.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'\n' && i + 1 < bytes.len() && bytes[i + 1] != b'\n' {
            insert_points.push(i + 1);
        }
    }
    if insert_points.is_empty() {
        return expanded;
    }
    if expanded
        .text
        .len()
        .saturating_add(indent.len().saturating_mul(insert_points.len()))
        > MAX_EXPANDED_BYTES
    {
        // Re-indenting would breach the expansion cap; insert
        // as authored rather than amplifying or truncating.
        return expanded;
    }
    let shift = |offset: usize| -> usize {
        offset + indent.len() * insert_points.partition_point(|&p| p <= offset)
    };
    for stop in &mut expanded.tabstops {
        stop.start = shift(stop.start);
        stop.end = shift(stop.end);
    }
    let mut text = String::with_capacity(expanded.text.len() + indent.len() * insert_points.len());
    let mut last = 0;
    for &point in &insert_points {
        text.push_str(&expanded.text[last..point]);
        text.push_str(indent);
        last = point;
    }
    text.push_str(&expanded.text[last..]);
    expanded.text = text;
    expanded
}

impl Document {
    /// Expand `snippet` at the cursor (replacing any selection),
    /// select the first tabstop, and return the session for Tab
    /// navigation. One undo step (via `insert`).
    pub fn expand_snippet(&mut self, snippet: &Snippet) -> TabStopSession {
        let ctx = SnippetContext::for_doc(self);
        let expanded = expand(snippet.body, &ctx);
        let (insert_at, _) = self.selection();
        // Multi-line bodies re-indent to the caret line: every
        // non-empty line after the first gains the caret line's
        // indent, tabstops shifted to match (VS Code behaviour;
        // previously bodies inserted exactly as authored, so a
        // snippet expanded inside a block landed at column 0).
        let (line, _) = self.line_col(insert_at);
        let indent: String = self
            .line_text(line)
            .chars()
            .take_while(|c| *c == ' ' || *c == '\t')
            .take(256)
            .collect();
        let expanded = reindent_expanded(expanded, &indent);
        self.insert(&expanded.text);
        let session = TabStopSession::new(&expanded, insert_at);
        if session.is_empty() {
            // No stops: caret stays after the inserted text.
        } else {
            session.select_current(self);
        }
        session
    }
}

/// Built-in snippets for a language (prefix = typed trigger).
pub fn builtin_snippets(lang: Language) -> Vec<Snippet> {
    let common = [Snippet {
        name: "TODO comment",
        prefix: "todo",
        body: "TODO: $0",
        description: "TODO marker",
    }];
    let specific: &[Snippet] = match lang {
        Language::Rust => &[
            Snippet {
                name: "Function",
                prefix: "fn",
                body: "fn ${1:name}(${2}) -> ${3:()} {\n    $0\n}",
                description: "fn with return type",
            },
            Snippet {
                name: "Impl block",
                prefix: "impl",
                body: "impl ${1:Type} {\n    $0\n}",
                description: "impl block",
            },
            Snippet {
                name: "Struct",
                prefix: "struct",
                body: "struct ${1:Name} {\n    ${2:field}: ${3:Type},\n}",
                description: "struct definition",
            },
            Snippet {
                name: "Enum",
                prefix: "enum",
                body: "enum ${1:Name} {\n    ${2:Variant},\n}",
                description: "enum definition",
            },
            Snippet {
                name: "Match",
                prefix: "match",
                body: "match ${1:value} {\n    ${2:pattern} => $0,\n    _ => {}\n}",
                description: "match expression",
            },
            Snippet {
                name: "For loop",
                prefix: "for",
                body: "for ${1:item} in ${2:iter} {\n    $0\n}",
                description: "for loop",
            },
            Snippet {
                name: "Test",
                prefix: "test",
                body: "#[test]\nfn ${1:name}() {\n    $0\n}",
                description: "unit test",
            },
            Snippet {
                name: "println!",
                prefix: "println",
                body: "println!(\"${1:{:?}}\", $0);",
                description: "println! macro",
            },
            Snippet {
                name: "Main",
                prefix: "main",
                body: "fn main() {\n    $0\n}",
                description: "fn main",
            },
            Snippet {
                name: "Derive",
                prefix: "derive",
                body: "#[derive(${1|Debug,Clone,Debug, Clone,PartialEq|})]",
                description: "derive attribute",
            },
        ],
        Language::Python => &[
            Snippet {
                name: "Function",
                prefix: "def",
                body: "def ${1:name}(${2:args}):\n    $0",
                description: "function definition",
            },
            Snippet {
                name: "Class",
                prefix: "class",
                body: "class ${1:Name}:\n    def __init__(self${2}):\n        $0",
                description: "class with __init__",
            },
            Snippet {
                name: "Main guard",
                prefix: "ifmain",
                body: "if __name__ == \"__main__\":\n    $0",
                description: "__main__ guard",
            },
            Snippet {
                name: "For loop",
                prefix: "for",
                body: "for ${1:item} in ${2:iterable}:\n    $0",
                description: "for loop",
            },
            Snippet {
                name: "With",
                prefix: "with",
                body: "with open(${1:path}) as ${2:f}:\n    $0",
                description: "with open",
            },
        ],
        Language::JavaScript | Language::TypeScript => &[
            Snippet {
                name: "Function",
                prefix: "function",
                body: "function ${1:name}(${2}) {\n    $0\n}",
                description: "function declaration",
            },
            Snippet {
                name: "Arrow function",
                prefix: "arrow",
                body: "const ${1:name} = (${2}) => {\n    $0\n};",
                description: "const arrow function",
            },
            Snippet {
                name: "console.log",
                prefix: "log",
                body: "console.log($0);",
                description: "console.log",
            },
            Snippet {
                name: "React useState",
                prefix: "usestate",
                body:
                    "const [${1:value}, set${1/(.*)/${1:/capitalize}/}] = useState(${2:initial});$0",
                description: "useState, setter name derived by transform",
            },
            Snippet {
                name: "For of",
                prefix: "forof",
                body: "for (const ${1:item} of ${2:items}) {\n    $0\n}",
                description: "for…of loop",
            },
        ],
        Language::Markdown => &[
            Snippet {
                name: "Link",
                prefix: "link",
                body: "[${1:text}](${2:https://})$0",
                description: "Markdown link",
            },
            Snippet {
                name: "Code fence",
                prefix: "code",
                body: "```${1:rust}\n$0\n```",
                description: "fenced code block",
            },
            Snippet {
                name: "Table",
                prefix: "table",
                body: "| ${1:Column} | ${2:Column} |\n| --- | --- |\n| $0 |  |",
                description: "table skeleton",
            },
        ],
        Language::Shell => &[
            Snippet {
                name: "If",
                prefix: "if",
                body: "if [ ${1:condition} ]; then\n    $0\nfi",
                description: "if statement",
            },
            Snippet {
                name: "For",
                prefix: "for",
                body: "for ${1:item} in ${2:\"$@\"}; do\n    $0\ndone",
                description: "for loop",
            },
            Snippet {
                name: "Function",
                prefix: "func",
                body: "${1:name}() {\n    $0\n}",
                description: "shell function",
            },
        ],
        Language::Go => &[
            Snippet {
                name: "Function",
                prefix: "func",
                body: "func ${1:name}(${2}) ${3:error} {\n    $0\n}",
                description: "function",
            },
            Snippet {
                name: "If err",
                prefix: "iferr",
                body: "if err != nil {\n    return $0\n}",
                description: "error check",
            },
            Snippet {
                name: "Main",
                prefix: "main",
                body: "func main() {\n    $0\n}",
                description: "func main",
            },
        ],
        _ => &[],
    };
    let mut out: Vec<Snippet> = specific.to_vec();
    out.extend(common);
    out
}

/// Snippets whose prefix starts with `typed` (completion list),
/// exact prefix first.
pub fn completions(lang: Language, typed: &str) -> Vec<Snippet> {
    let mut out: Vec<Snippet> = builtin_snippets(lang)
        .into_iter()
        .filter(|s| s.prefix.starts_with(typed))
        .collect();
    out.sort_by_key(|s| s.prefix != typed);
    out
}

/// Exact-prefix snippet, if any.
pub fn by_prefix(lang: Language, prefix: &str) -> Option<Snippet> {
    builtin_snippets(lang)
        .into_iter()
        .find(|s| s.prefix == prefix)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn tabstops_defaults_and_final() {
        let e = expand("fn ${1:name}($2) {\n    $0\n}", &SnippetContext::new());
        assert_eq!(e.text, "fn name() {\n    \n}");
        let idx: Vec<usize> = e.tabstops.iter().map(|s| s.index).collect();
        assert_eq!(idx, vec![1, 2, 0]);
        assert_eq!(&e.text[e.tabstops[0].start..e.tabstops[0].end], "name");
        assert!(e.warnings.is_empty());
    }

    #[test]
    fn mirrors_choices_variables_escapes() {
        let mut ctx = SnippetContext::new();
        ctx.set("TM_FILENAME_BASE", "editor");
        let e = expand(
            "struct ${1:Name}; impl $1 {} // $TM_FILENAME_BASE \\$1",
            &ctx,
        );
        assert_eq!(e.text, "struct Name; impl Name {} // editor $1");
        assert_eq!(e.tabstops.len(), 2);
        assert!(e.tabstops.iter().all(|s| s.index == 1));

        let e = expand("${1|red,green,blue|}", &SnippetContext::new());
        assert_eq!(e.text, "red");
        assert_eq!(e.tabstops[0].choices, vec!["red", "green", "blue"]);

        let e = expand(
            "${MISSING:fallback} ${ALSO_MISSING}",
            &SnippetContext::new(),
        );
        assert_eq!(e.text, "fallback ");
    }

    #[test]
    fn unsupported_constructs_kept_literal_with_warning() {
        // Lookahead is outside the regex subset: literal + warning.
        let e = expand("${TM_FILENAME/(?=x).*/$0/}", &SnippetContext::new());
        assert_eq!(e.text, "${TM_FILENAME/(?=x).*/$0/}");
        assert_eq!(e.warnings.len(), 1);
        assert!(e.warnings[0].contains("lookahead"), "{}", e.warnings[0]);
        let e = expand("open ${1:never closed", &SnippetContext::new());
        assert!(e.text.contains("${"));
        assert!(!e.warnings.is_empty());
    }

    #[test]
    fn variable_transforms() {
        let mut ctx = SnippetContext::new();
        ctx.set("TM_FILENAME", "example-123.456-TEST.js");
        // VS Code documentation examples.
        let e = expand("${TM_FILENAME/[\\.-]/_/g}", &ctx);
        assert_eq!(e.text, "example_123_456_TEST_js");
        let e = expand("${TM_FILENAME/(.*)/${1:/upcase}/}", &ctx);
        assert_eq!(e.text, "EXAMPLE-123.456-TEST.JS");
        let e = expand("${TM_FILENAME/(.*)\\..+$/$1/}", &ctx);
        assert_eq!(e.text, "example-123.456-TEST");
        assert!(e.warnings.is_empty(), "{:?}", e.warnings);
        // Capture refs reorder, case modifiers apply per group.
        ctx.set("TM_FILENAME_BASE", "myComponent");
        let e = expand(
            "${TM_FILENAME_BASE/(.*)/${1:/pascalcase}/} ${TM_FILENAME_BASE/(.*)/${1:/snakecase}/}",
            &ctx,
        );
        assert_eq!(e.text, "MyComponent my_component");
        // Unknown variable transforms the empty string; no match
        // leaves the value unchanged (replace semantics).
        let e = expand("${MISSING/(.*)/[${1:/capitalize}]/}", &ctx);
        assert_eq!(e.text, "[]");
        ctx.set("TM_FILENAME", "Makefile");
        let e = expand("${TM_FILENAME/(.*)\\..+$/$1/}", &ctx);
        assert_eq!(e.text, "Makefile");
        // Escaped slash in regex and format; slash in a class.
        ctx.set("TM_DIRECTORY", "src/components");
        let e = expand(r"${TM_DIRECTORY/\//::/g}", &ctx);
        assert_eq!(e.text, "src::components");
        let e = expand("${TM_DIRECTORY/[/]/_/g}", &ctx);
        assert_eq!(e.text, "src_components");
        let e = expand(r"${TM_DIRECTORY/(.*)/a\/b/}", &ctx);
        assert_eq!(e.text, "a/b");
    }

    #[test]
    fn tabstop_transforms_use_initial_value() {
        // Transform after and before its placeholder definition.
        let e = expand(
            "const [${1:count}, set${1/(.*)/${1:/capitalize}/}] = useState(0);",
            &SnippetContext::new(),
        );
        assert_eq!(e.text, "const [count, setCount] = useState(0);");
        assert_eq!(e.tabstops.len(), 1);
        assert_eq!(e.tabstops[0].index, 1);
        let e = expand("${1/(.*)/${1:/upcase}/} ${1:foo}", &SnippetContext::new());
        assert_eq!(e.text, "FOO foo");
        // Choice first value feeds the transform.
        let e = expand(
            "${1|red,green|} ${1/(.*)/${1:/upcase}/}",
            &SnippetContext::new(),
        );
        assert_eq!(e.text, "red RED");
        // No placeholder anywhere: initial value is empty.
        let e = expand("set${1/(.*)/${1:/capitalize}/}", &SnippetContext::new());
        assert_eq!(e.text, "set");
        assert!(e.warnings.is_empty(), "{:?}", e.warnings);
        // Nested placeholder default.
        let e = expand(
            "${1:${2:inner}} ${2/(.*)/${1:/upcase}/}",
            &SnippetContext::new(),
        );
        assert_eq!(e.text, "inner INNER");
    }

    #[test]
    fn transform_errors_kept_literal_with_warning() {
        for (body, needle) in [
            // Missing trailing slash/flags segment.
            ("${TM_FILENAME/(.*)/$1}", "malformed transform"),
            ("${TM_FILENAME/(.*)}", "malformed transform"),
            // Extra segment.
            ("${TM_FILENAME/a/b/c/d}", "malformed transform"),
            // Unknown flag, bad regex, bad case modifier.
            ("${TM_FILENAME/a/b/y}", "flag 'y'"),
            ("${TM_FILENAME/(a/$1/}", "unclosed group"),
            ("${TM_FILENAME/(.*)/${1:/shout}/}", "case modifier"),
            ("${1/(a\\1)/$1/}", "backreference"),
        ] {
            let e = expand(body, &SnippetContext::new());
            assert_eq!(e.text, body, "{body}");
            assert_eq!(e.warnings.len(), 1, "{body}: {:?}", e.warnings);
            assert!(e.warnings[0].contains(needle), "{body}: {}", e.warnings[0]);
        }
    }

    #[test]
    fn deeply_nested_defaults_do_not_overflow() {
        let mut body = String::from("x");
        for _ in 0..200 {
            body = format!("${{1:{body}}}");
        }
        let e = expand(&body, &SnippetContext::new());
        assert!(!e.warnings.is_empty());
    }

    #[test]
    fn expand_into_document_and_tab_through() {
        let mut d = Document::from_path(PathBuf::from("main.rs"), "fn main() {\n    \n}\n".into());
        let at = d.offset_of(1, 4);
        d.move_to(at, false);
        let snip = by_prefix(Language::Rust, "for").unwrap();
        let mut session = d.expand_snippet(&snip);
        assert!(d.text.contains("for item in iter {"));
        assert_eq!(d.selected_text(), "item");
        assert!(session.advance(&mut d));
        assert_eq!(d.selected_text(), "iter");
        assert!(session.advance(&mut d)); // $0
        assert_eq!(d.selected_text(), "");
        assert!(!session.advance(&mut d)); // finished
        assert!(session.retreat(&mut d));
        // One undo removes the whole expansion.
        assert!(d.undo());
        assert_eq!(d.text, "fn main() {\n    \n}\n");
    }

    #[test]
    fn nested_placeholders_and_mirrors() {
        // Inner stops are kept and visited in index order; the
        // outer stop covers the whole default.
        let e = expand("${1:${2:inner}} $2 $1", &SnippetContext::new());
        assert_eq!(e.text, "inner inner inner");
        let idx: Vec<usize> = e.tabstops.iter().map(|s| s.index).collect();
        assert_eq!(idx, vec![1, 1, 2, 2]);
        assert_eq!(&e.text[e.tabstops[0].start..e.tabstops[0].end], "inner");
        // Mirror before its placeholder definition, and a choice
        // mirror, both pre-fill with the initial value.
        let e = expand("$1 ${1:foo} ${2|red,green|} $2", &SnippetContext::new());
        assert_eq!(e.text, "foo foo red red");
        // Tabstops inside a used variable default are kept; an
        // empty variable also takes its default.
        let mut ctx = SnippetContext::new();
        ctx.set("TM_SELECTED_TEXT", "");
        let e = expand("${TM_SELECTED_TEXT:${1:fallback}}", &ctx);
        assert_eq!(e.text, "fallback");
        assert_eq!(e.tabstops.len(), 1);
        ctx.set("TM_SELECTED_TEXT", "chosen");
        let e = expand("${TM_SELECTED_TEXT:${1:fallback}}", &ctx);
        assert_eq!(e.text, "chosen");
        assert!(e.tabstops.is_empty());
    }

    #[test]
    fn choice_escapes() {
        let e = expand(r"${1|a\,b,c\|d,e\\f,g\$h|}", &SnippetContext::new());
        assert_eq!(e.text, "a,b");
        assert_eq!(e.tabstops[0].choices, vec!["a,b", "c|d", "e\\f", "g$h"]);
        // First choice feeds mirrors/transforms unescaped.
        let e = expand(r"${1|x\,y,z|} $1", &SnippetContext::new());
        assert_eq!(e.text, "x,y x,y");
    }

    #[test]
    fn hostile_bodies_are_capped_not_fatal() {
        // Tabstop index overflow: literal + warning, no panic.
        let e = expand(
            "$99999999999999999999999 ${99999999999999999999:x}",
            &SnippetContext::new(),
        );
        assert!(e.text.contains("$99999999999999999999999"));
        assert_eq!(e.warnings.len(), 2);
        assert!(e.tabstops.is_empty());
        // A body full of unclosed constructs: one warning, the
        // remainder literal, linear time.
        let body = "${".repeat(50_000);
        let e = expand(&body, &SnippetContext::new());
        assert_eq!(e.text, body);
        assert_eq!(e.warnings.len(), 1);
        // Warning count is capped.
        let body = "${1!}".repeat(500);
        let e = expand(&body, &SnippetContext::new());
        assert!(e.warnings.len() <= MAX_WARNINGS, "{}", e.warnings.len());
        // Expanded size is capped even when a huge variable is
        // repeated.
        let mut ctx = SnippetContext::new();
        ctx.set("BIG", "x".repeat(100_000));
        let e = expand(&"$BIG".repeat(100), &ctx);
        assert_eq!(e.text.len(), MAX_EXPANDED_BYTES);
        assert!(!e.warnings.is_empty());
        // Tabstop count is capped.
        let e = expand(&"$1 ".repeat(MAX_TABSTOPS + 100), &SnippetContext::new());
        assert_eq!(e.tabstops.len(), MAX_TABSTOPS);
        assert!(!e.warnings.is_empty());
        // Body size is capped.
        let e = expand(&"a".repeat(MAX_BODY_BYTES + 10), &SnippetContext::new());
        assert_eq!(e.text.len(), MAX_BODY_BYTES);
        assert!(!e.warnings.is_empty());
    }

    #[test]
    fn doc_context_variables() {
        let mut d = Document::from_path(
            PathBuf::from("src/.gitignore"),
            "hello world\nsecond line\n".into(),
        );
        d.move_to(8, false); // inside "world"
        let ctx = SnippetContext::for_doc(&d);
        assert_eq!(ctx.get("TM_FILENAME"), Some(".gitignore"));
        assert_eq!(ctx.get("TM_FILENAME_BASE"), Some(".gitignore"));
        assert_eq!(ctx.get("TM_DIRECTORY"), Some("src"));
        assert_eq!(ctx.get("TM_CURRENT_WORD"), Some("world"));
        assert_eq!(ctx.get("TM_LINE_INDEX"), Some("0"));
        assert_eq!(ctx.get("TM_LINE_NUMBER"), Some("1"));
        assert_eq!(ctx.get("CURSOR_NUMBER"), Some("1"));

        let mut d = Document::from_path(PathBuf::from("main.rs"), "fn main() {}\n".into());
        d.move_to(4, false);
        let ctx = SnippetContext::for_doc(&d);
        assert_eq!(ctx.get("TM_FILENAME_BASE"), Some("main"));
        assert_eq!(ctx.get("TM_CURRENT_WORD"), Some("main"));
        assert_eq!(ctx.get("LINE_COMMENT"), Some("//"));
        assert_eq!(ctx.get("BLOCK_COMMENT_START"), Some("/*"));
        assert_eq!(ctx.get("BLOCK_COMMENT_END"), Some("*/"));
        // No directory component: unset, so a default applies.
        assert_eq!(ctx.get("TM_DIRECTORY"), None);
        let e = expand("${TM_DIRECTORY:.}", &ctx);
        assert_eq!(e.text, ".");
    }

    #[test]
    fn session_visits_mirrors_once_and_clamps() {
        let mut d = Document::untitled(1);
        let snip = Snippet {
            name: "t",
            prefix: "t",
            body: "struct ${1:Name}; impl $1 { $0 }",
            description: "",
        };
        let mut session = d.expand_snippet(&snip);
        assert_eq!(d.text, "struct Name; impl Name {  }");
        assert_eq!(d.selected_text(), "Name");
        // Next Tab is $0, not the mirror occurrence.
        assert!(session.advance(&mut d));
        assert_eq!(d.selected_text(), "");
        assert!(!session.advance(&mut d));
        // Drifted ranges clamp to char boundaries: replace the
        // document with multibyte text under the session.
        let e = expand("${1:ab}", &SnippetContext::new());
        let session = TabStopSession::new(&e, 1);
        let mut d = Document::from_path(PathBuf::from("x.txt"), "\u{e9}\u{e9}".into());
        assert_eq!(session.select_current(&mut d), Some(1));
        assert!(d.text.is_char_boundary(d.anchor));
        assert!(d.text.is_char_boundary(d.cursor));
        assert!(d.anchor <= d.cursor);
    }

    #[test]
    fn builtin_library_and_completion() {
        assert!(by_prefix(Language::Rust, "impl").is_some());
        assert!(by_prefix(Language::Python, "ifmain").is_some());
        assert!(by_prefix(Language::Plain, "todo").is_some());
        let c = completions(Language::Rust, "f");
        assert!(c.iter().any(|s| s.prefix == "fn"));
        assert!(c.iter().any(|s| s.prefix == "for"));
        // Every builtin body expands without warnings.
        for lang in [
            Language::Rust,
            Language::Python,
            Language::JavaScript,
            Language::Markdown,
            Language::Shell,
            Language::Go,
        ] {
            for s in builtin_snippets(lang) {
                let e = expand(s.body, &SnippetContext::new());
                assert!(
                    e.warnings.is_empty(),
                    "{} {}: {:?}",
                    lang.name(),
                    s.prefix,
                    e.warnings
                );
            }
        }
    }

    #[test]
    fn expansion_reindents_to_caret_line() {
        let mut doc =
            Document::from_path(PathBuf::from("a.rs"), "fn outer() {\n        \n}\n".into());
        doc.cursor = doc.offset_of(1, 8);
        doc.anchor = doc.cursor;
        let snippet = Snippet {
            name: "If",
            prefix: "if",
            body: "if $1 {\n    $0\n}",
            description: "if block",
        };
        let session = doc.expand_snippet(&snippet);
        assert_eq!(
            doc.text,
            "fn outer() {\n        if  {\n            \n        }\n}\n"
        );
        assert!(!session.is_empty());
        // First tabstop selected at the re-indented position.
        assert_eq!(doc.selection().0, doc.offset_of(1, 11));
    }
    #[test]
    fn proof4_reindent_amplification_capped() {
        // Caret line indented 100k spaces + 100k-line body must not
        // multiply into gigabytes; expansion stays within the cap.
        let mut doc = Document::untitled(1);
        doc.text = " ".repeat(100_000);
        doc.cursor = doc.text.len();
        doc.anchor = doc.cursor;
        let body: &'static str = Box::leak("a\n".repeat(100_000).into_boxed_str());
        let snippet = Snippet {
            name: "x",
            prefix: "x",
            body,
            description: "",
        };
        let _session = doc.expand_snippet(&snippet);
        assert!(
            doc.text.len() <= 100_000 + MAX_EXPANDED_BYTES + 1024,
            "doc grew to {}",
            doc.text.len()
        );
    }
}
