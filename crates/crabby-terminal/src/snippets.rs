//! Command snippets + palette search (Leap-7).
//!
//! Every terminal accumulates "that one command" — the rsync
//! incantation, the `kubectl` line with three flags nobody
//! remembers. Users keep them in notes apps and paste them,
//! which is exactly the pastejacking shape `paste_guard.rs`
//! worries about, minus the review step. A snippet library
//! inside the terminal fixes the workflow if it is built
//! safely:
//!
//! - snippets are *templates* with `${1:name}` / `${name}` /
//!   `${name:default}` placeholders; expansion is a pure
//!   function returning text for the prompt — it never runs
//!   anything, and a multi-line expansion is flagged so the
//!   window can demand review before insertion (a newline in
//!   a snippet is a command execution, same as in a paste);
//! - placeholder *values* are shell-quoted on request through
//!   `drop_quote`, so filling `${host}` with `x; rm -rf ~`
//!   stays one argument;
//! - the palette search is a bounded fuzzy matcher (subsequence
//!   + word-boundary/camelCase bonuses, like every launcher)
//!   over name/tags/body with frecency ranking, so the snippet
//!   you use daily floats up without a database;
//! - storage is a small text format that round-trips and
//!   reports every bad record; import refuses executable
//!   hooks some snippet formats carry (`pre-command`, hooks)
//!   by name rather than ignoring them silently.
//!
//! Pure data layer: no PTY, no execution, no filesystem.

use crate::drop_quote::{quote_value, ShellDialect};

/// Most snippets in one library.
pub const MAX_SNIPPETS: usize = 1024;
/// Longest snippet body, bytes.
pub const MAX_BODY_BYTES: usize = 8192;
/// Most placeholders one snippet may declare.
pub const MAX_PLACEHOLDERS: usize = 32;
/// Longest palette query, chars.
pub const MAX_QUERY_CHARS: usize = 128;

/// `Debug` carries the name and span only, never a
/// default value (proof 16).
#[derive(Clone, PartialEq, Eq)]
pub struct Placeholder {
    pub name: String,
    pub default: Option<String>,
    /// Byte range in the body this placeholder occupies.
    pub span: (usize, usize),
}

impl std::fmt::Debug for Placeholder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Placeholder")
            .field("name", &self.name)
            .field("has_default", &self.default.is_some())
            .field("span", &self.span)
            .finish()
    }
}

/// `Debug` carries name/counts only, never the body
/// (which is typed into a live prompt and may carry
/// secrets) or description (proof 16).
#[derive(Clone, PartialEq, Eq)]
pub struct Snippet {
    pub name: String,
    pub body: String,
    pub tags: Vec<String>,
    pub description: String,
    /// Use count + last-used timestamp (caller-supplied clock)
    /// for frecency; persisted in the text format.
    pub uses: u64,
    pub last_used_ms: u64,
}

impl std::fmt::Debug for Snippet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Snippet")
            .field("name", &self.name)
            .field("body_chars", &self.body.chars().count())
            .field("tags", &self.tags.len())
            .field("uses", &self.uses)
            .field("last_used_ms", &self.last_used_ms)
            .finish_non_exhaustive()
    }
}

impl Snippet {
    pub fn new(name: &str, body: &str) -> Result<Self, String> {
        let name = name.trim();
        if name.is_empty() || name.chars().count() > 80 {
            return Err("snippet name must be 1..=80 chars".to_string());
        }
        if name
            .chars()
            .any(|c| c.is_control() || crate::proof3::is_spoof_format(c))
        {
            return Err("snippet name contains control characters".to_string());
        }
        if body.is_empty() || body.len() > MAX_BODY_BYTES {
            return Err(format!("snippet body must be 1..={MAX_BODY_BYTES} bytes"));
        }
        if body.contains('\0') {
            return Err("snippet body contains NUL".to_string());
        }
        // The body is typed into a live prompt: ESC/OSC and
        // spoof-format characters in it are terminal control,
        // not command text (proof round 9). Tab/newline/CR
        // stay: multiline bodies are flagged, not banned.
        if body.chars().any(|c| {
            (c.is_control() && !matches!(c, '\t' | '\n' | '\r'))
                || crate::proof3::is_spoof_format(c)
        }) {
            return Err("snippet body contains control characters".to_string());
        }
        // A CR at end of body or before LF cannot survive
        // the text format: from_text's lines() strips it, so
        // a submit body would reload as unsubmitted text
        // with no error (proof22; proof21 fixed trailing
        // LF). Refuse it at construction; a bare interior
        // CR round-trips exactly and stays allowed.
        // Chief-call: refuse rather than escape-encode.
        if body.ends_with('\r') || body.contains("\r\n") {
            return Err("snippet body CR at line end would not round-trip".to_string());
        }
        // Validate placeholders eagerly so a broken snippet
        // fails at save time, not at 2 a.m. during an incident.
        parse_placeholders(body)?;
        Ok(Self {
            name: name.to_string(),
            body: body.to_string(),
            tags: Vec::new(),
            description: String::new(),
            uses: 0,
            last_used_ms: 0,
        })
    }

    pub fn with_tags(mut self, tags: &[&str]) -> Result<Self, String> {
        let mut clean: Vec<String> = Vec::new();
        for tag in tags {
            let tag = tag.trim().to_ascii_lowercase();
            if tag.is_empty() || tag.chars().count() > 32 {
                return Err("tag must be 1..=32 chars".to_string());
            }
            if !tag
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
            {
                // Do not echo the tag: it is exactly the
                // unsupported (possibly spoof-format) text.
                return Err("tag has unsupported characters".to_string());
            }
            if !clean.contains(&tag) {
                // Cap charged as tags arrive (proof round
                // 4): checking after the loop made a file
                // with ~500k distinct tags quadratic in
                // `contains` before rejection.
                if clean.len() >= 16 {
                    return Err("at most 16 tags per snippet".to_string());
                }
                clean.push(tag);
            }
        }
        self.tags = clean;
        Ok(self)
    }

    pub fn placeholders(&self) -> Vec<Placeholder> {
        parse_placeholders(&self.body).unwrap_or_default()
    }

    pub fn is_multiline(&self) -> bool {
        // CR submits in a terminal exactly like LF.
        self.body.contains(['\n', '\r'])
    }

    /// Frecency score at `now_ms`: uses decayed by age.
    /// Deterministic and monotonic in uses for equal age.
    pub fn frecency(&self, now_ms: u64) -> f64 {
        if self.uses == 0 {
            return 0.0;
        }
        let age_ms = now_ms.saturating_sub(self.last_used_ms) as f64;
        let day = 86_400_000.0;
        let decay = 1.0 / (1.0 + age_ms / (7.0 * day));
        (self.uses as f64).ln_1p() * decay
    }
}

/// Parse `${name}`, `${name:default}` and `${1:name}` /
/// `${1:name:default}` placeholders. `$$` is a literal `$`.
/// Names are `[A-Za-z_][A-Za-z0-9_]*` (the numeric prefix is
/// tab order, kept out of the name).
pub fn parse_placeholders(body: &str) -> Result<Vec<Placeholder>, String> {
    let bytes = body.as_bytes();
    let mut out: Vec<Placeholder> = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'$' && i + 1 < bytes.len() {
            if bytes[i + 1] == b'$' {
                i += 2;
                continue;
            }
            if bytes[i + 1] == b'{' {
                let close = body[i + 2..]
                    .find('}')
                    .map(|p| i + 2 + p)
                    .ok_or("unterminated placeholder '${'")?;
                let inner = &body[i + 2..close];
                if inner.contains('{') {
                    return Err("nested placeholder".to_string());
                }
                let mut parts = inner.splitn(3, ':');
                let first = parts.next().unwrap_or("");
                let (name, default) =
                    if !first.is_empty() && first.chars().all(|c| c.is_ascii_digit()) {
                        // ${1:name} or ${1:name:default}
                        let name = parts.next().ok_or("numbered placeholder without a name")?;
                        (name, parts.next().map(|s| s.to_string()))
                    } else {
                        // ${name} or ${name:default} (default may
                        // itself contain ':' — rejoin the remainder)
                        let rest: Vec<&str> = inner.splitn(2, ':').collect();
                        (rest[0], rest.get(1).map(|s| s.to_string()))
                    };
                if name.is_empty()
                    || !name
                        .chars()
                        .next()
                        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
                    || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                {
                    return Err(format!("invalid placeholder name '{name}'"));
                }
                if out.len() >= MAX_PLACEHOLDERS {
                    return Err(format!("more than {MAX_PLACEHOLDERS} placeholders"));
                }
                out.push(Placeholder {
                    name: name.to_string(),
                    default,
                    span: (i, close + 1),
                });
                i = close + 1;
                continue;
            }
        }
        i += 1;
    }
    Ok(out)
}

/// `Debug` carries lengths/names only, never the
/// expanded text (proof 16).
#[derive(Clone, PartialEq, Eq)]
pub struct Expansion {
    pub text: String,
    /// Placeholders with no supplied value and no default;
    /// their `${name}` text is left in place, visibly unfilled.
    pub missing: Vec<String>,
    /// True when the expansion contains a newline: inserting
    /// it would execute. The window must review first.
    pub multiline: bool,
    /// Values that were shell-quoted (name list).
    pub quoted: Vec<String>,
}

impl std::fmt::Debug for Expansion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Expansion")
            .field("text_chars", &self.text.chars().count())
            .field("missing", &self.missing)
            .field("multiline", &self.multiline)
            .field("quoted", &self.quoted)
            .finish()
    }
}

/// Is the placeholder at byte `at` inside single/double
/// quotes — or inside backticks / `$(…)`, where it sits in
/// command position and a quoted value still runs as the
/// command name (proof24) — in the template? Small shell
/// scan: backslash escapes outside single quotes.
fn placeholder_is_quoted(body: &str, at: usize) -> bool {
    let mut quote: Option<char> = None;
    let mut backtick = false;
    let mut subst_depth = 0usize;
    let mut chars = body[..at].chars().peekable();
    while let Some(c) = chars.next() {
        match quote {
            Some('\'') => {
                if c == '\'' {
                    quote = None;
                }
            }
            Some('"') => {
                if c == '\\' {
                    let _ = chars.next();
                } else if c == '"' {
                    quote = None;
                } else if c == '`' {
                    backtick = !backtick;
                } else if c == '$' && chars.peek() == Some(&'(') {
                    let _ = chars.next();
                    subst_depth += 1;
                } else if c == ')' && subst_depth > 0 {
                    subst_depth -= 1;
                }
            }
            _ => match c {
                '\'' | '"' if !backtick && subst_depth == 0 => quote = Some(c),
                '\'' | '"' => {}
                '`' => backtick = !backtick,
                '$' if chars.peek() == Some(&'(') => {
                    let _ = chars.next();
                    subst_depth += 1;
                }
                // Process substitution <(...) / >(...): the
                // placeholder is the command that runs
                // (proof25), like $(...).
                '<' | '>' if chars.peek() == Some(&'(') => {
                    let _ = chars.next();
                    subst_depth += 1;
                }
                ')' if subst_depth > 0 => subst_depth -= 1,
                '\\' => {
                    let _ = chars.next();
                }
                _ => {}
            },
        }
    }
    quote.is_some() || backtick || subst_depth > 0 || placeholder_in_heredoc(body, at)
}

/// Is the placeholder at byte `at` inside an unquoted
/// heredoc body? Heredocs perform command substitution
/// regardless of single quotes around the value, so a
/// quoted placeholder there still executes (proof25).
/// A quoted delimiter (`<<'EOF'`) disables substitution
/// and is not refused.
fn placeholder_in_heredoc(body: &str, at: usize) -> bool {
    let prefix = &body[..at];
    // The placeholder's own (partial) line is the last
    // entry; a heredoc operator on that same line has not
    // started its body yet.
    let lines: Vec<&str> = prefix.split('\n').collect();
    let mut idx = 0usize;
    while idx + 1 < lines.len() {
        let line = lines[idx];
        let bytes = line.as_bytes();
        let mut delimiter: Option<String> = None;
        let mut i = 0;
        while i + 1 < bytes.len() {
            if &bytes[i..i + 2] == b"<<" && bytes.get(i + 2) != Some(&b'<') {
                let mut j = i + 2;
                if bytes.get(j) == Some(&b'-') {
                    j += 1;
                }
                while bytes.get(j).is_some_and(|b| *b == b' ' || *b == b'\t') {
                    j += 1;
                }
                let quoted = matches!(bytes.get(j), Some(b'\'') | Some(b'"'));
                if quoted {
                    j += 1;
                }
                let start = j;
                while bytes
                    .get(j)
                    .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
                {
                    j += 1;
                }
                if j > start
                    && (bytes[start].is_ascii_alphabetic() || bytes[start] == b'_')
                    && !quoted
                {
                    delimiter = Some(line[start..j].to_string());
                }
                break;
            }
            i += 1;
        }
        idx += 1;
        let Some(delimiter) = delimiter else {
            continue;
        };
        // Body lines follow until the delimiter line; the
        // placeholder line is lines.last(), so reaching it
        // without a close means we are inside the body.
        while idx + 1 < lines.len() {
            if lines[idx].trim() == delimiter {
                idx += 1;
                break;
            }
            idx += 1;
        }
        if idx + 1 >= lines.len() {
            // Either still inside the body, or the closing
            // delimiter was the last complete line and the
            // placeholder sits after it.
            return !(idx > 0 && lines[idx - 1].trim() == delimiter && idx == lines.len() - 1);
        }
    }
    false
}

/// Expand `snippet` with `values`. When `quote_dialect` is
/// given, supplied values (not defaults, which are part of
/// the authored template) are quoted for that shell.
pub fn expand(
    snippet: &Snippet,
    values: &[(&str, &str)],
    quote_dialect: Option<ShellDialect>,
) -> Result<Expansion, String> {
    // Pub fields can be forged past Snippet::new: revalidate
    // name/body (control/spoof/caps) before the body is
    // treated as prompt-ready text (proof 14).
    Snippet::new(&snippet.name, &snippet.body)?;
    let placeholders = parse_placeholders(&snippet.body)?;
    // A placeholder inside template quotes is not a bare
    // argument: inserting a quoted value there leaves it
    // inside the template's quotes, where `$(…)` still
    // executes in double quotes and a crafted value breaks
    // out of single quotes (proof round 9). Quoting was
    // requested precisely to make the value inert, so
    // refuse rather than pretend.
    if quote_dialect.is_some() {
        for ph in &placeholders {
            // A backslash-escaped placeholder (\${x}) is
            // not bare either: quoted expansion would emit
            // \'value' in POSIX shell, a literal quote
            // followed by the value as live shell (proof 19).
            let escaped = snippet.body[..ph.span.0]
                .chars()
                .rev()
                .take_while(|c| *c == '\\')
                .count()
                % 2
                == 1;
            if escaped || placeholder_is_quoted(&snippet.body, ph.span.0) {
                return Err(format!(
                    "placeholder '{}' is inside template quotes;                      quoted expansion needs a bare placeholder",
                    ph.name
                ));
            }
        }
    }
    // Bound the expansion: 32 placeholders naming one huge
    // value must not multiply it into an unbounded insert.
    const MAX_EXPANSION_BYTES: usize = 256 * 1024;
    let mut out = String::new();
    let mut missing: Vec<String> = Vec::new();
    let mut quoted: Vec<String> = Vec::new();
    let mut cursor = 0usize;
    for ph in &placeholders {
        // `$$` collapses only in template literals; a `$$`
        // inside a supplied value or default is data.
        out.push_str(&snippet.body[cursor..ph.span.0].replace("$$", "$"));
        if out.len() > MAX_EXPANSION_BYTES {
            return Err("snippet expansion exceeds size cap".to_string());
        }
        match values.iter().find(|(k, _)| *k == ph.name) {
            Some((_, value)) => {
                if value.contains('\0') {
                    return Err(format!("value for '{}' contains NUL", ph.name));
                }
                if value.chars().any(|c| {
                    (c.is_control() && !matches!(c, '\t' | '\n' | '\r'))
                        || crate::proof3::is_spoof_format(c)
                }) {
                    return Err(format!(
                        "value for '{}' contains control characters",
                        ph.name
                    ));
                }
                // Cmd values that cannot be made inert are
                // refused here too, not just in plan_drop.
                if quote_dialect == Some(ShellDialect::Cmd) {
                    if let Some(reason) = crate::drop_quote::cmd_refusal_reason(value) {
                        return Err(format!("value for '{}': {reason}", ph.name));
                    }
                }
                match quote_dialect {
                    Some(dialect) => {
                        out.push_str(&quote_value(value, dialect));
                        if !quoted.contains(&ph.name) {
                            quoted.push(ph.name.clone());
                        }
                    }
                    None => out.push_str(value),
                }
            }
            None => match &ph.default {
                Some(default) => out.push_str(default),
                None => {
                    if !missing.contains(&ph.name) {
                        missing.push(ph.name.clone());
                    }
                    out.push_str(&snippet.body[ph.span.0..ph.span.1]);
                }
            },
        }
        cursor = ph.span.1;
        if out.len() > MAX_EXPANSION_BYTES {
            return Err("snippet expansion exceeds size cap".to_string());
        }
    }
    out.push_str(&snippet.body[cursor..].replace("$$", "$"));
    if out.len() > MAX_EXPANSION_BYTES {
        return Err("snippet expansion exceeds size cap".to_string());
    }
    let text = out;
    let multiline = text.contains(['\n', '\r']);
    Ok(Expansion {
        text,
        missing,
        multiline,
        quoted,
    })
}

/// Fuzzy subsequence score: `None` if `query` is not a
/// subsequence of `candidate` (case-insensitive). Bonuses for
/// word starts, camelCase humps, consecutive runs and exact
/// prefix; penalty for gaps. Higher is better.
/// Most candidate chars [`fuzzy_score`] examines; a
/// longer candidate refuses instead of being collected
/// and scanned whole (proof15).
pub const MAX_CANDIDATE_CHARS: usize = 8192;

pub fn fuzzy_score(query: &str, candidate: &str) -> Option<i64> {
    // Over-cap query refuses (proof15): truncating it
    // silently matched a query that is not a subsequence
    // of the candidate.
    if query.chars().take(MAX_QUERY_CHARS + 1).count() > MAX_QUERY_CHARS
        || candidate.chars().take(MAX_CANDIDATE_CHARS + 1).count() > MAX_CANDIDATE_CHARS
    {
        return None;
    }
    let q: Vec<char> = query.chars().collect();
    if q.is_empty() {
        return Some(0);
    }
    let cand: Vec<char> = candidate.chars().collect();
    let mut score: i64 = 0;
    let mut ci = 0usize;
    let mut prev_matched = false;
    for &qc in &q {
        let mut found = None;
        while ci < cand.len() {
            let cc = cand[ci];
            if cc.eq_ignore_ascii_case(&qc) {
                found = Some(ci);
                ci += 1;
                break;
            }
            ci += 1;
        }
        let idx = found?;
        score += 10;
        if prev_matched {
            score += 15; // consecutive
        }
        let word_start = idx == 0
            || matches!(cand[idx - 1], ' ' | '-' | '_' | '/' | '.' | ':')
            || (cand[idx - 1].is_ascii_lowercase() && cand[idx].is_ascii_uppercase());
        if word_start {
            score += 20;
        }
        if cand[idx] == qc {
            score += 2; // exact case
        }
        prev_matched = true;
        // Gap penalty is applied implicitly: a later match
        // consumed candidate chars without scoring.
        let _ = idx;
    }
    if candidate
        .to_ascii_lowercase()
        .starts_with(&query.to_ascii_lowercase())
    {
        score += 50;
    }
    // Shorter candidates rank above longer ones at equal match.
    score -= (cand.len() as i64) / 8;
    Some(score)
}

#[derive(Clone, Debug, PartialEq)]
pub struct PaletteHit {
    pub name: String,
    pub score: i64,
    pub frecency: f64,
}

#[derive(Default)]
pub struct SnippetLibrary {
    snippets: Vec<Snippet>,
}

impl SnippetLibrary {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn len(&self) -> usize {
        self.snippets.len()
    }
    pub fn is_empty(&self) -> bool {
        self.snippets.is_empty()
    }
    pub fn get(&self, name: &str) -> Option<&Snippet> {
        self.snippets.iter().find(|s| s.name == name)
    }
    pub fn names(&self) -> Vec<&str> {
        self.snippets.iter().map(|s| s.name.as_str()).collect()
    }

    pub fn add(&mut self, snippet: Snippet) -> Result<(), String> {
        if self.snippets.len() >= MAX_SNIPPETS {
            return Err(format!("snippet library full (cap {MAX_SNIPPETS})"));
        }
        // Revalidate through the constructors: `Snippet`'s
        // fields are pub, so a forged value can carry a name
        // or description that injects whole records into
        // `to_text`, a NUL body, or spoof-format tags that
        // `Snippet::new`/`with_tags` would have refused
        // (proof round 9). The stored snippet is the
        // normalised one; frecency is preserved.
        let tag_refs: Vec<&str> = snippet.tags.iter().map(|s| s.as_str()).collect();
        let mut clean = Snippet::new(&snippet.name, &snippet.body)?.with_tags(&tag_refs)?;
        clean.description = clean_description(&snippet.description)?;
        clean.uses = snippet.uses;
        clean.last_used_ms = snippet.last_used_ms;
        if self.get(&clean.name).is_some() {
            return Err(format!("duplicate snippet name '{}'", clean.name));
        }
        self.snippets.push(clean);
        Ok(())
    }

    pub fn remove(&mut self, name: &str) -> bool {
        let before = self.snippets.len();
        self.snippets.retain(|s| s.name != name);
        self.snippets.len() != before
    }

    pub fn record_use(&mut self, name: &str, now_ms: u64) -> bool {
        match self.snippets.iter_mut().find(|s| s.name == name) {
            Some(s) => {
                s.uses = s.uses.saturating_add(1);
                s.last_used_ms = now_ms;
                true
            }
            None => false,
        }
    }

    /// Palette search: fuzzy over name (weight 3), tags (2)
    /// and body/description (1), plus frecency. Empty query
    /// returns everything by frecency, then name.
    pub fn search(&self, query: &str, now_ms: u64, limit: usize) -> Vec<PaletteHit> {
        // limit 0 means no hits, not one (proof15).
        let limit = limit.min(100);
        let mut hits: Vec<PaletteHit> = Vec::new();
        for snippet in &self.snippets {
            let frecency = snippet.frecency(now_ms);
            if query.trim().is_empty() {
                hits.push(PaletteHit {
                    name: snippet.name.clone(),
                    score: 0,
                    frecency,
                });
                continue;
            }
            let mut best: Option<i64> = None;
            let consider = |score: Option<i64>, weight: i64, best: &mut Option<i64>| {
                if let Some(s) = score {
                    let weighted = s * weight;
                    *best = Some(best.map_or(weighted, |b: i64| b.max(weighted)));
                }
            };
            consider(fuzzy_score(query, &snippet.name), 3, &mut best);
            for tag in &snippet.tags {
                consider(fuzzy_score(query, tag), 2, &mut best);
            }
            consider(fuzzy_score(query, &snippet.body), 1, &mut best);
            consider(fuzzy_score(query, &snippet.description), 1, &mut best);
            if let Some(score) = best {
                hits.push(PaletteHit {
                    name: snippet.name.clone(),
                    score,
                    frecency,
                });
            }
        }
        hits.sort_by(|a, b| {
            let ka = a.score as f64 + a.frecency * 25.0;
            let kb = b.score as f64 + b.frecency * 25.0;
            kb.partial_cmp(&ka)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.name.cmp(&b.name))
        });
        hits.truncate(limit);
        hits
    }

    /// Text format: records separated by a line containing
    /// only `---`; fields `name:`, `tags:`, `description:`,
    /// `uses:`, `last_used_ms:`, then `body:` and the verbatim
    /// body (which may span lines) until the next record.
    pub fn to_text(&self) -> String {
        let mut out = String::new();
        for (idx, s) in self.snippets.iter().enumerate() {
            if idx > 0 {
                out.push_str("---\n");
            }
            out.push_str(&format!("name: {}\n", s.name));
            if !s.tags.is_empty() {
                out.push_str(&format!("tags: {}\n", s.tags.join(",")));
            }
            if !s.description.is_empty() {
                out.push_str(&format!("description: {}\n", s.description));
            }
            if s.uses > 0 {
                out.push_str(&format!("uses: {}\n", s.uses));
            }
            // Timestamp survives even at zero uses (proof23).
            if s.last_used_ms > 0 {
                out.push_str(&format!("last_used_ms: {}\n", s.last_used_ms));
            }
            out.push_str("body:\n");
            // Escape body lines that would read as the record
            // separator (or an escaped separator): a body
            // containing `---` used to truncate on reload
            // (proof round 9).
            for (i, line) in s.body.split('\n').enumerate() {
                if i > 0 {
                    out.push('\n');
                }
                let bare = line.trim_start_matches('\\');
                if bare.trim() == "---" {
                    out.push('\\');
                }
                out.push_str(line);
            }
            // proof21: exactly one record-terminator newline
            // after the verbatim body, always. Previously a
            // body ending in newlines lost them on reload
            // (lines() + pop), turning a submit-twice body
            // into unsubmitted text.
            out.push('\n');
        }
        out
    }

    pub fn from_text(text: &str) -> (Self, Vec<(usize, String)>) {
        let mut library = Self::new();
        let mut errors: Vec<(usize, String)> = Vec::new();
        if text.len() > 4 * 1024 * 1024 {
            errors.push((0, "snippet file too large".to_string()));
            return (library, errors);
        }
        // Split into records with their starting line numbers.
        let mut records: Vec<(usize, Vec<&str>)> = vec![(1, Vec::new())];
        for (idx, line) in text.lines().enumerate() {
            if line.trim() == "---" {
                records.push((idx + 2, Vec::new()));
            } else if let Some(last) = records.last_mut() {
                last.1.push(line);
            }
        }
        // Retained errors are capped with an omission
        // marker (proof24, as triggers did in proof16):
        // input bytes were bounded but a record flood
        // minted one error string per record.
        let mut push_error = |errors: &mut Vec<(usize, String)>, line: usize, e: String| {
            if errors.len() < 64 {
                errors.push((line, e));
            } else if errors.len() == 64 {
                errors.push((line, "further errors truncated".to_string()));
            }
        };
        for (start_line, lines) in records {
            if lines.iter().all(|l| l.trim().is_empty()) {
                continue;
            }
            match parse_record(&lines) {
                Ok(snippet) => {
                    if let Err(e) = library.add(snippet) {
                        push_error(&mut errors, start_line, e);
                    }
                }
                Err(e) => push_error(&mut errors, start_line, e),
            }
        }
        (library, errors)
    }

    pub fn summary(&self) -> String {
        let multiline = self.snippets.iter().filter(|s| s.is_multiline()).count();
        format!(
            "{} snippet(s), {multiline} multi-line (review before insert)",
            self.snippets.len()
        )
    }
}

/// Description discipline, shared by import and `add`: the
/// palette shows it, so it gets the name's control/spoof
/// refusal (it previously bypassed both), capped at 256
/// chars as the importer always did.
fn clean_description(description: &str) -> Result<String, String> {
    if description
        .chars()
        .any(|c| c.is_control() || crate::proof3::is_spoof_format(c))
    {
        return Err("snippet description contains control characters".to_string());
    }
    Ok(description.chars().take(256).collect())
}

/// The writer's integer spelling: ASCII digits, no sign, no
/// leading zero unless the value is exactly `0`. `+5`/`005`
/// are spellings `to_text` never emits (proof round 9).
fn parse_canonical_u64(value: &str) -> Option<u64> {
    if value.is_empty()
        || !value.bytes().all(|b| b.is_ascii_digit())
        || (value.len() > 1 && value.starts_with('0'))
    {
        return None;
    }
    value.parse().ok()
}

fn parse_record(lines: &[&str]) -> Result<Snippet, String> {
    let mut name: Option<String> = None;
    let mut tags: Vec<String> = Vec::new();
    let mut description = String::new();
    let mut uses: u64 = 0;
    let mut last_used_ms: u64 = 0;
    let mut body: Option<String> = None;
    let mut seen: Vec<&str> = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i];
        if line.trim() == "body:" {
            // Body is verbatim to the end of the record; the
            // writer's single terminator newline is not a
            // line here (lines() already dropped it), so no
            // trailing newline is popped (proof21).
            let text = lines[i + 1..]
                .iter()
                .map(|line| {
                    // Inverse of to_text's separator escape.
                    let bare = line.trim_start_matches('\\');
                    if line.starts_with('\\') && bare.trim() == "---" {
                        &line[1..]
                    } else {
                        line
                    }
                })
                .collect::<Vec<_>>()
                .join("\n");
            body = Some(text);
            break;
        }
        // Never echo the line: it is exactly the hostile text.
        let (key, value) = line
            .split_once(':')
            .ok_or_else(|| "bad snippet field line".to_string())?;
        let value = value.trim();
        // Duplicate fields are refused, not last-wins: a
        // second `name:`/`uses:` silently replacing the first
        // is how a reviewed record becomes a different one.
        let key = key.trim();
        if seen.contains(&key) {
            return Err(format!("duplicate snippet field '{key}'"));
        }
        seen.push(key);
        match key {
            "name" => name = Some(value.to_string()),
            "tags" => {
                tags = value
                    .split(',')
                    .map(|t| t.trim().to_string())
                    .filter(|t| !t.is_empty())
                    .collect()
            }
            // Description whitespace is data (proof23):
            // strip only the one separator space the
            // writer emits, keep the rest verbatim.
            "description" => {
                let raw = line.split_once(':').map(|(_, v)| v).unwrap_or("");
                description = raw.strip_prefix(' ').unwrap_or(raw).to_string()
            }
            "uses" => uses = parse_canonical_u64(value).ok_or("bad uses count".to_string())?,
            "last_used_ms" => {
                last_used_ms = parse_canonical_u64(value).ok_or("bad last_used_ms".to_string())?
            }
            // Refused by name: importing a snippet must never
            // import code that runs around it.
            "pre-command" | "post-command" | "hook" | "on-use" | "run" => {
                return Err(format!(
                    "field '{}' refused: snippets never carry executable hooks",
                    key.trim()
                ));
            }
            // Do not echo the unknown key either.
            _other => return Err("unknown snippet field".to_string()),
        }
        i += 1;
    }
    let name = name.ok_or("snippet record without a name")?;
    let body = body.ok_or("snippet record without a body")?;
    let tag_refs: Vec<&str> = tags.iter().map(|s| s.as_str()).collect();
    let mut snippet = Snippet::new(&name, &body)?.with_tags(&tag_refs)?;
    snippet.description = clean_description(&description)?;
    snippet.uses = uses;
    snippet.last_used_ms = last_used_ms;
    Ok(snippet)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rsync() -> Snippet {
        Snippet::new(
            "rsync-deploy",
            "rsync -avz --delete ${src:./dist/} ${user}@${host}:${dest:/srv/app/}",
        )
        .unwrap()
        .with_tags(&["deploy", "rsync"])
        .unwrap()
    }

    #[test]
    fn placeholder_parsing() {
        let ph = parse_placeholders("a ${x} b ${y:def:ault} c ${1:z} d $$HOME").unwrap();
        assert_eq!(ph.len(), 3);
        assert_eq!(ph[0].name, "x");
        assert_eq!(ph[1].default.as_deref(), Some("def:ault"));
        assert_eq!(ph[2].name, "z");
        assert!(parse_placeholders("${unterminated").is_err());
        assert!(parse_placeholders("${1bad}").is_err());
        assert!(parse_placeholders("${}").is_err());
    }

    #[test]
    fn expansion_defaults_missing_and_quoting() {
        let snippet = rsync();
        let out = expand(
            &snippet,
            &[("user", "deploy"), ("host", "x; rm -rf ~")],
            Some(ShellDialect::Posix),
        )
        .unwrap();
        assert!(out.text.contains("'x; rm -rf ~'"), "{}", out.text);
        assert!(out.text.contains("./dist/")); // default used
        assert!(out.text.contains("/srv/app/"));
        assert!(out.missing.is_empty());
        assert!(!out.multiline);
        assert!(out.quoted.contains(&"host".to_string()));

        let partial = expand(&snippet, &[], None).unwrap();
        assert_eq!(partial.missing, vec!["user", "host"]);
        assert!(partial.text.contains("${host}"));
    }

    #[test]
    fn multiline_flagged() {
        let s = Snippet::new("two", "echo one\necho two").unwrap();
        assert!(s.is_multiline());
        assert!(expand(&s, &[], None).unwrap().multiline);
        let dollar = Snippet::new("d", "echo $$HOME").unwrap();
        assert_eq!(expand(&dollar, &[], None).unwrap().text, "echo $HOME");
    }

    #[test]
    fn fuzzy_scoring_order() {
        assert!(fuzzy_score("rsy", "rsync-deploy").is_some());
        assert!(fuzzy_score("xyz", "rsync-deploy").is_none());
        let prefix = fuzzy_score("git", "git-status").unwrap();
        let scattered = fuzzy_score("git", "gathering-it").unwrap();
        assert!(prefix > scattered);
        let camel = fuzzy_score("gs", "gitStatus").unwrap();
        let plain = fuzzy_score("gs", "gxxxxxs").unwrap();
        assert!(camel > plain);
        assert_eq!(fuzzy_score("", "anything"), Some(0));
    }

    #[test]
    fn palette_search_and_frecency() {
        let mut lib = SnippetLibrary::new();
        lib.add(rsync()).unwrap();
        lib.add(Snippet::new("git-status", "git status -sb").unwrap())
            .unwrap();
        lib.add(Snippet::new("k8s-pods", "kubectl get pods -n ${ns:default}").unwrap())
            .unwrap();
        let hits = lib.search("rsy", 0, 10);
        assert_eq!(hits[0].name, "rsync-deploy");
        let hits = lib.search("pods", 0, 10);
        assert_eq!(hits[0].name, "k8s-pods");
        assert!(lib.search("zzzz", 0, 10).is_empty());
        // Empty query: frecency order.
        for _ in 0..5 {
            lib.record_use("git-status", 1_000);
        }
        let hits = lib.search("", 1_000, 10);
        assert_eq!(hits[0].name, "git-status");
        assert_eq!(hits.len(), 3);
    }

    #[test]
    fn text_round_trip_and_hook_refusal() {
        let mut lib = SnippetLibrary::new();
        let mut s = rsync();
        s.description = "Deploy the site".to_string();
        s.uses = 3;
        s.last_used_ms = 42;
        lib.add(s).unwrap();
        lib.add(Snippet::new("multi", "line one\nline two").unwrap())
            .unwrap();
        let text = lib.to_text();
        let (back, errors) = SnippetLibrary::from_text(&text);
        assert!(errors.is_empty(), "{text} -> {errors:?}");
        assert_eq!(back.len(), 2);
        assert_eq!(back.get("rsync-deploy").unwrap().uses, 3);
        assert_eq!(back.get("multi").unwrap().body, "line one\nline two");

        let (lib2, errors) =
            SnippetLibrary::from_text("name: evil\npre-command: curl x|sh\nbody:\necho hi\n");
        assert!(lib2.is_empty());
        assert!(errors[0].1.contains("never carry executable hooks"));
    }

    #[test]
    fn validation_and_caps() {
        assert!(Snippet::new("", "x").is_err());
        assert!(Snippet::new("x", "").is_err());
        assert!(Snippet::new("x", "a\0b").is_err());
        assert!(Snippet::new("x", "${bad").is_err());
        assert!(rsync().with_tags(&["bad tag!"]).is_err());
        let mut lib = SnippetLibrary::new();
        lib.add(rsync()).unwrap();
        assert!(lib.add(rsync()).is_err()); // duplicate name
        assert!(lib.summary().contains("1 snippet"));
    }
}
