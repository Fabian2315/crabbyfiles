//! Local completion + signature-help models (Leap-14): the
//! offline intelligence an editor can offer with no language
//! server — harvest identifiers from the document (frequency +
//! recency weighted), merge caller-supplied keyword/snippet
//! candidates, rank by prefix / camelCase-initials /
//! subsequence fuzzy score, and compute the edit that accepts a
//! candidate. Plus signature help: find the enclosing call at
//! the caret, the active parameter index, and render a
//! signature with the active parameter highlighted. `lsp`
//! parses server responses; this module is the local engine
//! behind the same UI when no server is attached.
//!
//! Hostile-input rules: caps on harvested identifiers, document
//! scan, candidates, and label length; caret offsets snapped to
//! char boundaries (never panics on stale offsets); scoring is
//! integer-only (no float NaN paths); deterministic ordering
//! (score, then label) so tests and UI are stable.

use std::collections::HashMap;

/// Cap on document bytes scanned for identifiers.
pub const MAX_SCAN_BYTES: usize = 2_000_000;
/// Cap on distinct harvested identifiers.
pub const MAX_IDENTIFIERS: usize = 20_000;
/// Cap on candidates considered / returned.
pub const MAX_CANDIDATES: usize = 512;
/// Cap on one candidate label (chars).
pub const MAX_LABEL_CHARS: usize = 128;
/// Cap on parameters in one signature.
pub const MAX_PARAMS: usize = 64;

/// Where a candidate came from (affects ranking tie-breaks and
/// the icon a UI would show).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum CandidateKind {
    Snippet,
    Keyword,
    Function,
    Variable,
    Word,
}

impl CandidateKind {
    pub fn name(self) -> &'static str {
        match self {
            CandidateKind::Snippet => "snippet",
            CandidateKind::Keyword => "keyword",
            CandidateKind::Function => "function",
            CandidateKind::Variable => "variable",
            CandidateKind::Word => "word",
        }
    }
}

/// A candidate supplied by the caller (keywords, snippets) or
/// harvested internally.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Candidate {
    pub label: String,
    pub kind: CandidateKind,
    /// Text inserted on accept (defaults to label when empty).
    pub insert_text: String,
    /// Short detail (type/signature), display only.
    pub detail: String,
}

impl Candidate {
    pub fn new(label: &str, kind: CandidateKind) -> Self {
        Candidate {
            label: label.chars().take(MAX_LABEL_CHARS).collect(),
            kind,
            insert_text: String::new(),
            detail: String::new(),
        }
    }
}

/// A ranked completion item with its accept edit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompletionItem {
    pub label: String,
    pub kind: CandidateKind,
    pub detail: String,
    pub score: i64,
    /// Byte range in the document replaced on accept (the
    /// current partial word).
    pub replace_start: usize,
    pub replace_end: usize,
    pub insert_text: String,
    /// The partial word this item was computed for: the
    /// exact text `replace_start..replace_end` held then.
    /// `apply_completion` refuses when the slice no longer
    /// equals it (proof24: bounds-only validation applied
    /// a stale item over unrelated text).
    pub expected_prefix: String,
}

/// Cap on one candidate's insert text (bytes). A candidate
/// over it is skipped whole in [`complete`], never
/// truncated into different code (proof24).
pub const MAX_INSERT_TEXT_BYTES: usize = 4096;

/// Counts-only summary.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CompletionReport {
    pub harvested: usize,
    pub considered: usize,
    pub returned: usize,
    pub prefix_len: usize,
}

impl CompletionReport {
    pub fn summary(&self) -> String {
        format!(
            "{} harvested, {} considered, {} returned, prefix {}",
            self.harvested, self.considered, self.returned, self.prefix_len
        )
    }
}

fn is_ident_start(c: char) -> bool {
    c.is_alphabetic() || c == '_'
}
fn is_ident_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// Snap `offset` down to a char boundary within `text`.
fn snap(text: &str, offset: usize) -> usize {
    let mut o = offset.min(text.len());
    while o > 0 && !text.is_char_boundary(o) {
        o -= 1;
    }
    o
}

/// The partial identifier immediately left of the caret:
/// `(start, prefix)`. Empty prefix at a non-identifier caret.
pub fn word_prefix_at(text: &str, caret: usize) -> (usize, &str) {
    let caret = snap(text, caret);
    let mut start = caret;
    for (i, c) in text[..caret].char_indices().rev() {
        if is_ident_char(c) {
            start = i;
        } else {
            break;
        }
    }
    // A prefix starting with a digit is a number, not an ident.
    if text[start..caret]
        .chars()
        .next()
        .is_some_and(|c| c.is_numeric())
    {
        return (caret, "");
    }
    (start, &text[start..caret])
}

/// Harvest identifiers from a document: label → (frequency,
/// last byte offset). Identifiers followed by `(` are marked
/// function-ish by the caller via [`harvest`] kind detection.
pub fn harvest(text: &str) -> Vec<Candidate> {
    let scan = &text[..snap(text, MAX_SCAN_BYTES)];
    let mut map: HashMap<String, (usize, usize, bool)> = HashMap::new();
    let mut chars = scan.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        if !is_ident_start(c) {
            continue;
        }
        let start = i;
        let mut end = i + c.len_utf8();
        while let Some(&(j, d)) = chars.peek() {
            if is_ident_char(d) {
                end = j + d.len_utf8();
                chars.next();
            } else {
                break;
            }
        }
        if end - start < 2 {
            continue; // single letters are noise
        }
        let label = &scan[start..end];
        if label.chars().count() > MAX_LABEL_CHARS {
            continue;
        }
        // Function-ish if the next non-space char is '('.
        let is_fn = scan[end..].trim_start_matches([' ', '\t']).starts_with('(');
        match map.get_mut(label) {
            Some(entry) => {
                entry.0 = entry.0.saturating_add(1);
                entry.1 = start;
                entry.2 = entry.2 || is_fn;
            }
            None => {
                if map.len() >= MAX_IDENTIFIERS {
                    break;
                }
                map.insert(label.to_string(), (1, start, is_fn));
            }
        }
    }
    let mut out: Vec<Candidate> = map
        .into_iter()
        .map(|(label, (_freq, _last, is_fn))| Candidate {
            kind: if is_fn {
                CandidateKind::Function
            } else {
                CandidateKind::Variable
            },
            label,
            insert_text: String::new(),
            detail: String::new(),
        })
        .collect();
    out.sort_by(|a, b| a.label.cmp(&b.label));
    out
}

/// Frequency/recency table used for scoring harvested words.
fn harvest_weights(text: &str) -> HashMap<String, (usize, usize)> {
    let scan = &text[..snap(text, MAX_SCAN_BYTES)];
    let mut map: HashMap<String, (usize, usize)> = HashMap::new();
    let mut chars = scan.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        if !is_ident_start(c) {
            continue;
        }
        let start = i;
        let mut end = i + c.len_utf8();
        while let Some(&(j, d)) = chars.peek() {
            if is_ident_char(d) {
                end = j + d.len_utf8();
                chars.next();
            } else {
                break;
            }
        }
        if end - start < 2 || end - start > MAX_LABEL_CHARS * 4 {
            continue;
        }
        let label = &scan[start..end];
        match map.get_mut(label) {
            Some(e) => {
                e.0 = e.0.saturating_add(1);
                e.1 = start;
            }
            None => {
                if map.len() < MAX_IDENTIFIERS {
                    map.insert(label.to_string(), (1, start));
                }
            }
        }
    }
    map
}

/// Score `label` against typed `prefix`; `None` = no match.
/// Tiers: exact-case prefix > case-insensitive prefix >
/// camelCase initials > subsequence. Within a tier, shorter
/// labels and earlier match positions win. Integer scores.
pub fn score_match(prefix: &str, label: &str) -> Option<i64> {
    if prefix.is_empty() {
        return Some(0);
    }
    if label == prefix {
        return Some(1_000_000);
    }
    // Bounded work: candidate labels are capped at
    // MAX_LABEL_CHARS, so a prefix far longer than any label
    // can only exact/prefix-match. Collecting a hostile
    // 1M-char prefix per candidate was quadratic allocation.
    if prefix.chars().take(513).count() > 512 {
        return if label.starts_with(prefix) {
            Some(900_000 - 200)
        } else {
            None
        };
    }
    if label.chars().take(513).count() > 512 {
        return if label.starts_with(prefix) {
            Some(900_000 - 200)
        } else {
            None
        };
    }
    let label_chars: Vec<char> = label.chars().collect();
    let prefix_chars: Vec<char> = prefix.chars().collect();
    if prefix_chars.len() > label_chars.len() * 2 {
        return None;
    }
    let len_penalty = (label_chars.len() as i64).min(200);
    // Exact-case prefix.
    if label.starts_with(prefix) {
        return Some(900_000 - len_penalty);
    }
    // Case-insensitive prefix.
    let lower_label: String = label.chars().flat_map(|c| c.to_lowercase()).collect();
    let lower_prefix: String = prefix.chars().flat_map(|c| c.to_lowercase()).collect();
    if lower_label.starts_with(&lower_prefix) {
        return Some(800_000 - len_penalty);
    }
    // CamelCase / snake_case initials: prefix chars match the
    // initial letters of humps/segments in order.
    let mut initials: Vec<char> = Vec::new();
    for (i, &c) in label_chars.iter().enumerate() {
        if i == 0 || c.is_uppercase() || label_chars[i - 1] == '_' {
            if c != '_' {
                initials.push(c.to_ascii_lowercase());
            }
        }
    }
    let prefix_lower: Vec<char> = prefix_chars
        .iter()
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if initials.len() >= prefix_lower.len() && initials[..prefix_lower.len()] == prefix_lower[..] {
        return Some(700_000 - len_penalty);
    }
    // Subsequence (fuzzy): all prefix chars in order; bonus for
    // consecutive runs and word-boundary hits.
    let mut score: i64 = 100_000;
    let mut li = 0usize;
    let mut prev_matched: Option<usize> = None;
    for &pc in &prefix_lower {
        let mut found = None;
        while li < label_chars.len() {
            if label_chars[li].to_ascii_lowercase() == pc {
                found = Some(li);
                li += 1;
                break;
            }
            li += 1;
        }
        let at = found?;
        if prev_matched == Some(at.wrapping_sub(1)) && at > 0 {
            score += 500; // consecutive
        }
        if at == 0 || label_chars[at].is_uppercase() || label_chars[at - 1] == '_' {
            score += 300; // boundary
        }
        score -= (at as i64).min(100);
        prev_matched = Some(at);
    }
    Some(score - len_penalty)
}

/// Complete at `caret` in `text`: harvested identifiers merged
/// with `extra` candidates (keywords/snippets; extras win on
/// duplicate label), ranked, capped at `limit`. The word being
/// typed is excluded from its own suggestions.
pub fn complete(
    text: &str,
    caret: usize,
    extra: &[Candidate],
    limit: usize,
) -> (Vec<CompletionItem>, CompletionReport) {
    let caret = snap(text, caret);
    let (replace_start, prefix) = word_prefix_at(text, caret);
    let weights = harvest_weights(text);
    let harvested = harvest(text);
    let mut report = CompletionReport {
        harvested: harvested.len(),
        prefix_len: prefix.chars().count(),
        ..Default::default()
    };
    let mut by_label: HashMap<String, Candidate> = HashMap::new();
    for cand in harvested {
        by_label.insert(cand.label.clone(), cand);
    }
    for cand in extra.iter().take(MAX_CANDIDATES) {
        if !cand.label.is_empty() {
            // An oversized insert text skips the candidate
            // whole (proof24): truncating it silently
            // inserted different code than the candidate
            // promised. (A harvested candidate with the
            // same label, if any, still stands.)
            if cand.insert_text.len() > MAX_INSERT_TEXT_BYTES {
                continue;
            }
            // Caller-supplied display fields are hostile-sized
            // until capped: label/detail bounds match what
            // Candidate::new and the UI can display.
            let cap_bytes = |text: &str, cap: usize| -> String {
                if text.len() <= cap {
                    return text.to_string();
                }
                let mut end = cap;
                while end > 0 && !text.is_char_boundary(end) {
                    end -= 1;
                }
                text[..end].to_string()
            };
            let capped = Candidate {
                label: cand.label.chars().take(MAX_LABEL_CHARS).collect(),
                kind: cand.kind,
                insert_text: cand.insert_text.clone(),
                detail: cap_bytes(&cand.detail, 512),
            };
            by_label.insert(capped.label.clone(), capped);
        }
    }
    report.considered = by_label.len();
    // Every label in play is at most MAX_LABEL_CHARS, so a
    // longer typed prefix matches nothing (the exact word is
    // excluded anyway); skip scoring entirely instead of
    // rescanning the prefix per candidate.
    if report.prefix_len > MAX_LABEL_CHARS {
        return (Vec::new(), report);
    }
    let mut items: Vec<CompletionItem> = Vec::new();
    for cand in by_label.into_values() {
        if cand.label == prefix {
            continue;
        }
        let Some(mut score) = score_match(prefix, &cand.label) else {
            continue;
        };
        // Frequency + recency bonuses for harvested words.
        if let Some(&(freq, last)) = weights.get(&cand.label) {
            score += (freq.min(50) as i64) * 10;
            let distance = caret.abs_diff(last);
            if distance < 2_000 {
                score += 200;
            } else if distance < 20_000 {
                score += 50;
            }
        }
        // Kind prior: snippets/keywords slightly ahead of words.
        score += match cand.kind {
            CandidateKind::Snippet => 30,
            CandidateKind::Keyword => 20,
            CandidateKind::Function => 10,
            CandidateKind::Variable => 5,
            CandidateKind::Word => 0,
        };
        items.push(CompletionItem {
            insert_text: if cand.insert_text.is_empty() {
                cand.label.clone()
            } else {
                cand.insert_text.clone()
            },
            label: cand.label,
            kind: cand.kind,
            detail: cand.detail,
            score,
            replace_start,
            replace_end: caret,
            expected_prefix: prefix.to_string(),
        });
    }
    items.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then(a.label.len().cmp(&b.label.len()))
            .then(a.label.cmp(&b.label))
    });
    items.truncate(limit.min(MAX_CANDIDATES));
    report.returned = items.len();
    (items, report)
}

/// Apply an accepted item: returns the new text and caret.
/// Validates the replace range against `text` (stale items are
/// refused whole, never spliced blindly).
pub fn apply_completion(text: &str, item: &CompletionItem) -> Option<(String, usize)> {
    if item.replace_start > item.replace_end
        || item.replace_end > text.len()
        || !text.is_char_boundary(item.replace_start)
        || !text.is_char_boundary(item.replace_end)
        // The replaced slice must still be the partial word
        // the item was computed for (proof24).
        || text[item.replace_start..item.replace_end] != item.expected_prefix
    {
        return None;
    }
    let mut out = String::with_capacity(
        text.len() - (item.replace_end - item.replace_start) + item.insert_text.len(),
    );
    out.push_str(&text[..item.replace_start]);
    out.push_str(&item.insert_text);
    out.push_str(&text[item.replace_end..]);
    let caret = item.replace_start + item.insert_text.len();
    Some((out, caret))
}

// --- Signature help -------------------------------------------

/// One parameter of a signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Param {
    pub label: String,
    pub documentation: String,
}

/// A callable signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signature {
    pub label: String,
    pub params: Vec<Param>,
    pub documentation: String,
}

/// End (exclusive) of a Rust raw string starting at byte
/// `i` (`r#"…"#`, `br#"…"#`, `cr#"…"#`), or `None` when no
/// raw string starts there. Caller checks the token boundary
/// (previous char is not an identifier char), so a variable
/// named `r` followed by `#` is not a string. Unterminated
/// raw strings run to the end of `text`.
fn raw_string_end(text: &str, i: usize) -> Option<usize> {
    let rest = &text[i..];
    let rest = rest
        .strip_prefix("br")
        .or_else(|| rest.strip_prefix("cr"))
        .or_else(|| rest.strip_prefix('r'))?;
    let hashes = rest.bytes().take_while(|&b| b == b'#').count();
    let body = rest[hashes..].strip_prefix('"')?;
    let closer = format!("\"{}", "#".repeat(hashes));
    let body_start = text.len() - body.len();
    Some(match body.find(&closer) {
        Some(end) => body_start + end + closer.len(),
        None => text.len(),
    })
}

impl Signature {
    /// Parse `name(a: T, b: U) -> R` into a signature; params
    /// split on top-level commas (nested `()<>[]` respected).
    /// `None` if there's no parenthesised parameter list.
    pub fn parse(label: &str) -> Option<Signature> {
        // Bracket-kind stack with string awareness: a `)`
        // inside a string default or a mismatched `]` used to
        // close the list early and silently drop the remaining
        // params. Param collection stops at MAX_PARAMS (the
        // parts Vec was materialised whole first) and param
        // labels are capped like the signature label.
        fn scan(text: &str, from: usize) -> Option<(usize, Vec<(usize, usize)>)> {
            // Returns (close byte idx, top-level comma spans
            // of the inner text) for the '(' at `from`.
            let mut stack: Vec<char> = Vec::new();
            let mut spans: Vec<(usize, usize)> = Vec::new();
            let mut part_start = from + 1;
            let mut in_str: Option<char> = None;
            let mut escaped = false;
            let mut prev = '\0';
            let mut raw_end = 0usize;
            for (i, c) in text.char_indices().skip_while(|(i, _)| *i < from) {
                if i < raw_end {
                    prev = c;
                    continue;
                }
                // Raw strings are lexically inert (proof15: a
                // `)"` inside r#"…"# closed the param list and
                // silently dropped the remaining params).
                if in_str.is_none()
                    && matches!(c, 'r' | 'b' | 'c')
                    && !(prev.is_alphanumeric() || prev == '_')
                {
                    if let Some(end) = raw_string_end(text, i) {
                        raw_end = end;
                        prev = c;
                        continue;
                    }
                }
                if let Some(q) = in_str {
                    if escaped {
                        escaped = false;
                    } else if c == '\\' {
                        escaped = true;
                    } else if c == q {
                        in_str = None;
                    }
                    prev = c;
                    continue;
                }
                if c == '"' || c == '\'' {
                    // A lone apostrophe in a lifetime (`&'a T`)
                    // is not a string opener: only treat ' as a
                    // quote when a closing ' exists on the line
                    // before any comma/bracket at this level.
                    if c == '"' {
                        in_str = Some(c);
                    } else {
                        let rest = &text[i + 1..];
                        // A char literal may itself be a bracket
                        // (')' / '('): the closes-before-bracket
                        // heuristic dropped the rest of the
                        // parameter list (proof13).
                        let mut it = rest.chars();
                        let char_literal = match it.next() {
                            Some('\\') => it.next().is_some() && it.next() == Some('\''),
                            Some(first) if first != '\'' => it.next() == Some('\''),
                            _ => false,
                        };
                        let closes = char_literal
                            || rest
                                .chars()
                                .take_while(|&ch| {
                                    !matches!(ch, ',' | '(' | ')' | '[' | ']' | '<' | '>')
                                })
                                .any(|ch| ch == '\'');
                        if closes {
                            in_str = Some(c);
                        }
                    }
                    prev = c;
                    continue;
                }
                if c == '>' && prev == '-' {
                    prev = c;
                    continue; // arrow, not a generic close
                }
                prev = c;
                match c {
                    '(' | '[' | '<' | '{' => {
                        if stack.len() >= 256 {
                            return None;
                        }
                        stack.push(match c {
                            '(' => ')',
                            '[' => ']',
                            '<' => '>',
                            _ => '}',
                        });
                    }
                    ')' | ']' | '>' | '}' => {
                        if stack.last() != Some(&c) {
                            return None;
                        }
                        stack.pop();
                        if stack.is_empty() {
                            if c != ')' {
                                return None;
                            }
                            spans.push((part_start, i));
                            return Some((i, spans));
                        }
                    }
                    ',' if stack.len() == 1 => {
                        if spans.len() < MAX_PARAMS {
                            spans.push((part_start, i));
                        }
                        part_start = i + 1;
                    }
                    _ => {}
                }
            }
            None
        }
        let open = label.find('(')?;
        let (close, spans) = scan(label, open)?;
        let inner = &label[open + 1..close];
        let mut params = Vec::new();
        if !inner.trim().is_empty() {
            for (a, b) in spans.into_iter().take(MAX_PARAMS) {
                let part = label[a..b].trim();
                if !part.is_empty() {
                    params.push(Param {
                        label: part.chars().take(512).collect(),
                        documentation: String::new(),
                    });
                }
            }
        }
        Some(Signature {
            label: label.chars().take(512).collect(),
            params,
            documentation: String::new(),
        })
    }

    /// Render with the active parameter wrapped in `[...]`
    /// markers for a plain-text popup (byte-range highlight is
    /// also returned by [`SignatureHelp::active_range`]).
    pub fn render(&self, active: usize) -> String {
        let Some(open) = self.label.find('(') else {
            return self.label.clone();
        };
        let mut out = String::new();
        out.push_str(&self.label[..=open]);
        for (i, param) in self.params.iter().enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            if i == active {
                out.push('[');
                out.push_str(&param.label);
                out.push(']');
            } else {
                out.push_str(&param.label);
            }
        }
        if let Some(close) = self.label.rfind(')') {
            out.push_str(&self.label[close..]);
        } else {
            out.push(')');
        }
        out
    }
}

/// Signature-help state at a caret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignatureHelp {
    /// Callee identifier text.
    pub callee: String,
    /// Byte offset of the opening paren.
    pub open_paren: usize,
    /// Active parameter index (top-level commas since `(`).
    pub active_param: usize,
    /// Nesting depth of the call (1 = outermost at caret).
    pub depth: usize,
}

/// Find the enclosing call at `caret` by scanning forward
/// over the capped window with a bracket stack, skipping
/// strings and comments lexically: commas/parens inside
/// `"x, y"` or `/* ), */` do not count, and `depth` is the
/// real call nesting (the old backward scan counted string
/// contents and hardcoded depth 1, proof14). `None` when not
/// inside a call's parens. The scan is capped to the last
/// [`MAX_SCAN_BYTES`] before the caret (same cap as the
/// completion scan): a call whose opening paren lies further
/// back reports `None` instead of scanning unbounded text.
pub fn signature_help_at(text: &str, caret: usize) -> Option<SignatureHelp> {
    let caret = snap(text, caret);
    let window_start = snap(text, caret.saturating_sub(MAX_SCAN_BYTES));
    let before = &text[window_start..caret];
    // (bracket, callee, open offset, top-level commas)
    let mut stack: Vec<(char, String, usize, usize)> = Vec::new();
    let bytes = before.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let c = bytes[i] as char;
        // Comments.
        if before[i..].starts_with("//") {
            i = before[i..].find('\n').map_or(bytes.len(), |e| i + e);
            continue;
        }
        if before[i..].starts_with("/*") {
            i = before[i + 2..]
                .find("*/")
                .map_or(bytes.len(), |e| i + 2 + e + 2);
            continue;
        }
        // Raw strings: contents (quotes, parens, commas) are
        // inert (proof15).
        if matches!(c, 'r' | 'b' | 'c')
            && (i == 0
                || !(before.as_bytes()[i - 1].is_ascii_alphanumeric()
                    || before.as_bytes()[i - 1] == b'_'))
        {
            if let Some(end) = raw_string_end(before, i) {
                i = end;
                continue;
            }
        }
        // Strings / char literals. A single quote only opens
        // a literal when a closing quote follows on the line
        // (lifetimes and apostrophes are not strings).
        if matches!(c, '"' | '`')
            || (c == '\'' && {
                let rest = &before[i + 1..];
                rest.find('\'')
                    .is_some_and(|e| e <= 10 && !rest[..e].contains('\n'))
            })
        {
            let quote = bytes[i];
            i += 1;
            while i < bytes.len() {
                match bytes[i] {
                    b'\\' => i = (i + 2).min(bytes.len()),
                    b if b == quote => {
                        i += 1;
                        break;
                    }
                    b'\n' if quote != b'`' => break,
                    _ => i += 1,
                }
            }
            continue;
        }
        match c {
            '(' | '[' | '{' => {
                if stack.len() >= 512 {
                    return None;
                }
                let callee = if c == '(' {
                    let head = before[..i].trim_end();
                    word_prefix_at(head, head.len()).1.to_string()
                } else {
                    String::new()
                };
                stack.push((c, callee, window_start + i, 0));
            }
            ')' | ']' | '}' => {
                let want = match c {
                    ')' => '(',
                    ']' => '[',
                    _ => '{',
                };
                if stack.last().is_some_and(|(open, ..)| *open == want) {
                    stack.pop();
                } else if c == ')' {
                    // Unmatched close: any enclosing call the
                    // window knows about has ended.
                    stack.retain(|(open, ..)| *open != '(');
                }
            }
            ',' => {
                if let Some(top) = stack.last_mut() {
                    if top.0 == '(' {
                        top.3 = (top.3 + 1).min(MAX_PARAMS);
                    }
                }
            }
            ';' => {
                // Statement ended outside any bracket: a call
                // opened before it is not enclosing the caret
                // unless brackets are still open.
                if stack.is_empty() {
                    // keep scanning; a later call may open
                }
            }
            _ => {}
        }
        // Advance one whole char.
        i += before[i..].chars().next().map_or(1, |ch| ch.len_utf8());
    }
    let (open, callee, open_paren, commas) = stack.last()?;
    if *open != '(' || callee.is_empty() {
        return None;
    }
    let depth = stack.iter().filter(|(o, ..)| *o == '(').count();
    Some(SignatureHelp {
        callee: callee.clone(),
        open_paren: *open_paren,
        active_param: *commas,
        depth,
    })
}

/// Counts-only completion report for the agent facade.
pub fn completion_report(text: &str, caret: usize) -> CompletionReport {
    complete(text, caret, &[], 50).1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefix_and_harvest() {
        let text = "let counter = compute_total(counter);\ncoun";
        let (start, prefix) = word_prefix_at(text, text.len());
        assert_eq!(prefix, "coun");
        assert_eq!(&text[start..], "coun");
        // Stale/non-boundary caret snaps, never panics.
        let _ = word_prefix_at("héllo", 2);
        let _ = word_prefix_at("héllo", 999);
        assert_eq!(word_prefix_at("x = 42", 6).1, "");
        let harvested = harvest(text);
        let labels: Vec<&str> = harvested.iter().map(|c| c.label.as_str()).collect();
        assert!(labels.contains(&"counter"));
        assert!(labels.contains(&"compute_total"));
        let f = harvested
            .iter()
            .find(|c| c.label == "compute_total")
            .unwrap();
        assert_eq!(f.kind, CandidateKind::Function);
    }

    #[test]
    fn scoring_tiers() {
        assert!(score_match("cou", "counter") > score_match("cou", "Counter"));
        assert!(score_match("Counter", "counter").is_some());
        // Camel initials.
        assert!(score_match("gfb", "getFooBar").is_some());
        assert!(score_match("gfb", "getFooBar") > score_match("gfb", "gxxfxxbxx"));
        // Subsequence.
        assert!(score_match("ctr", "counter").is_some());
        assert!(score_match("xyz", "counter").is_none());
        assert_eq!(score_match("", "anything"), Some(0));
    }

    #[test]
    fn complete_ranks_and_applies() {
        let text = "let counter = 0;\nlet count = counter;\ncoun";
        let (items, report) = complete(text, text.len(), &[], 10);
        assert!(report.returned >= 2);
        assert_eq!(items[0].label, "counter"); // freq/recency wins
        let (new_text, caret) = apply_completion(text, &items[0]).unwrap();
        assert!(new_text.ends_with("counter"));
        assert_eq!(caret, new_text.len());
        // Extra candidates (keywords) merge and win duplicates.
        let extra = vec![Candidate::new("continue", CandidateKind::Keyword)];
        let text2 = "cont";
        let (items2, _) = complete(text2, text2.len(), &extra, 10);
        assert_eq!(items2[0].label, "continue");
        assert_eq!(items2[0].kind, CandidateKind::Keyword);
        // Stale item refused.
        let mut stale = items[0].clone();
        stale.replace_end = 999_999;
        assert!(apply_completion(text, &stale).is_none());
    }

    #[test]
    fn signature_parse_and_render() {
        let sig = Signature::parse("fn insert(&mut self, at: usize, text: &str) -> bool").unwrap();
        assert_eq!(sig.params.len(), 3);
        assert_eq!(sig.params[1].label, "at: usize");
        assert!(sig.render(1).contains("[at: usize]"));
        let sig = Signature::parse("map(f: Fn(A, B) -> C, xs: Vec<T>)").unwrap();
        assert_eq!(sig.params.len(), 2);
        assert!(Signature::parse("no parens").is_none());
        assert_eq!(Signature::parse("f()").unwrap().params.len(), 0);
    }

    #[test]
    fn signature_help_context() {
        let text = "let x = compute(alpha, beta, ";
        let help = signature_help_at(text, text.len()).unwrap();
        assert_eq!(help.callee, "compute");
        assert_eq!(help.active_param, 2);
        // Nested call: innermost wins, commas scoped.
        let text = "outer(inner(a, b), c";
        let help = signature_help_at(text, text.len()).unwrap();
        assert_eq!(help.callee, "outer");
        assert_eq!(help.active_param, 1);
        let text = "outer(inner(a, ";
        let help = signature_help_at(text, text.len()).unwrap();
        assert_eq!(help.callee, "inner");
        assert_eq!(help.active_param, 1);
        // Not in a call.
        assert!(signature_help_at("let x = 1;", 10).is_none());
        assert!(signature_help_at("arr[0", 5).is_none());
        assert!(signature_help_at("", 0).is_none());
        // Hostile offsets.
        assert!(signature_help_at("f(é", 999).is_some());
    }

    #[test]
    fn signature_help_scan_is_capped() {
        // A call inside the scan window is found with absolute
        // offsets even when megabytes of text precede it.
        let prefix = "x".repeat(MAX_SCAN_BYTES + 100_000);
        let text = format!("{prefix} compute(alpha, ");
        let help = signature_help_at(&text, text.len()).unwrap();
        assert_eq!(help.callee, "compute");
        assert_eq!(help.active_param, 1);
        assert_eq!(&text[help.open_paren..help.open_paren + 1], "(");
        // A call opened beyond the window reports None rather
        // than scanning unbounded text.
        let text = format!("compute({}", "a".repeat(MAX_SCAN_BYTES + 100_000));
        assert!(signature_help_at(&text, text.len()).is_none());
    }

    #[test]
    fn hostile_sizes_capped() {
        let text = "word ".repeat(100_000);
        let (items, report) = complete(&text, text.len(), &[], 10);
        assert!(report.harvested <= MAX_IDENTIFIERS);
        assert!(items.len() <= 10);
        let long_label = "x".repeat(10_000);
        assert!(score_match("x", &long_label).is_some());
    }
    #[test]
    fn proof4_huge_prefix_and_hostile_extra_candidates() {
        let prefix = "a".repeat(100_000);
        assert_eq!(score_match(&prefix, "apple"), None);
        let text = format!("apple apply {}", "a".repeat(100_000));
        let (items, report) = complete(&text, text.len(), &[], 10);
        assert!(items.is_empty());
        assert_eq!(report.prefix_len, 100_000);
        // Caller-supplied candidate with an unbounded insert
        // text is skipped whole (proof24), never truncated;
        // an unbounded detail (display only) is still capped.
        let hostile = Candidate {
            label: "zebra".into(),
            kind: CandidateKind::Word,
            insert_text: "x".repeat(1_000_000),
            detail: "y".repeat(1_000_000),
        };
        let (items, _) = complete("zeb", 3, &[hostile], 10);
        assert!(items.is_empty(), "oversized insert kept: {items:?}");
        let hostile_detail = Candidate {
            label: "zebra".into(),
            kind: CandidateKind::Word,
            insert_text: String::new(),
            detail: "y".repeat(1_000_000),
        };
        let (items, _) = complete("zeb", 3, &[hostile_detail], 10);
        assert_eq!(items.len(), 1);
        assert!(items[0].detail.len() <= 512);
    }

    #[test]
    fn proof10_signature_parse_caps_and_bracket_honesty() {
        // Param labels were cloned uncapped; a ')' inside a
        // string closed the list early, silently dropping the
        // remaining params; mismatched ']' closed it too.
        let sig = Signature::parse(&format!("f({})", "a".repeat(100_000))).unwrap();
        assert!(sig.params[0].label.chars().count() <= 512);
        let sig = Signature::parse("f(a=\")\", b)").unwrap();
        assert_eq!(sig.params.len(), 2, "{sig:?}");
        assert!(Signature::parse("f(a], b)").is_none());
        let many = format!("f({}a)", "a,".repeat(100_000));
        let sig = Signature::parse(&many).unwrap();
        assert!(sig.params.len() <= MAX_PARAMS);
    }
}

#[cfg(test)]
mod proof13_tests {
    use super::*;
    #[test]
    fn proof13_signature_char_literal_brackets() {
        let sig = Signature::parse("f(c: char = ')', x: i32)").expect("signature");
        assert_eq!(sig.params.len(), 2, "{sig:?}");
        let sig = Signature::parse("f(c: char = '(', x: i32)").expect("signature");
        assert_eq!(sig.params.len(), 2, "{sig:?}");
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    #[test]
    fn proof14_signature_help_strings_and_depth() {
        let text = "f(\"x, y\", ";
        let help = signature_help_at(text, text.len()).unwrap();
        assert_eq!(help.callee, "f");
        assert_eq!(help.active_param, 1);
        assert_eq!(help.depth, 1);
        let text = "f(g(";
        let help = signature_help_at(text, text.len()).unwrap();
        assert_eq!(help.callee, "g");
        assert_eq!(help.depth, 2);
        // Commas/parens in comments do not count either.
        let text = "f(a, /* ), */ ";
        let help = signature_help_at(text, text.len()).unwrap();
        assert_eq!(help.active_param, 1);
    }
}
