//! Instant search: an in-memory name index with Everything-style operators.
//!
//! Query syntax (space-separated, AND semantics):
//! - `report` substring match on name (case-insensitive)
//! - `*.pdf` wildcard match (`*` any run, `?` single char)
//! - `ext:pdf` / `ext:pdf;docx` extension filter
//! - `size:>1mb`, `size:10kb..50mb`, `size:<=500` size filter
//! - `dm:today`, `dm:yesterday`, `dm:>2026-01-01`, `dm:2026-01-01..2026-02-01`
//!   (`modified:` is an alias; `modified:week`, `modified:month` and
//!   `modified:7d` / `modified:>30d` are relative windows)
//! - `path:downloads` full-path substring, `name:report` name substring
//! - `folder:` / `file:` / `kind:file|folder` kind filter, `empty:` marker
//! - `!draft` negates any term (`!ext:pdf`, `!*.tmp`, `!content:x`,
//!   `!(a|b)`); `a|b` OR within one term (negation binds to one
//!   alternative: `!a|b` is `(!a)|b`)
//! - A recognised operator with an empty/invalid value (`content:`,
//!   `ext:`, `size:garbage`) matches nothing instead of silently
//!   widening the query. Queries are capped (64 terms, 4096 chars
//!   per term, 64 tokens per content phrase); excess also matches
//!   nothing rather than dropping terms. Duplicate terms collapse.
//!   Matching is Unicode case-insensitive.
//! - `\downloads` (contains a path separator) matches against full path
//! - `content:word`, `content:"exact phrase"` full-text content match
//!   (a bare `"quoted phrase"` means the same). Content terms are
//!   evaluated against file contents: the persistent index answers
//!   them from its inverted index, this in-memory index by reading
//!   candidate text files on demand.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::entry::{format_date_utc, now_unix};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexEntry {
    pub name: String,
    pub path: PathBuf,
    pub is_dir: bool,
    pub size: u64,
    pub modified_unix: i64,
    pub extension: String,
}

#[derive(Debug, Default)]
pub struct SearchIndex {
    entries: Vec<IndexEntry>,
}

impl SearchIndex {
    pub fn new() -> SearchIndex {
        SearchIndex::default()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Add one entry. Re-adding an existing path replaces the
    /// stored entry (fresh size/date/kind), never duplicates it:
    /// result lists must not show the same path twice, and a
    /// re-indexed file must not keep stale metadata.
    pub fn add(&mut self, entry: IndexEntry) {
        if let Some(slot) = self.entries.iter_mut().find(|e| e.path == entry.path) {
            *slot = entry;
        } else {
            self.entries.push(entry);
        }
    }

    /// Remove the entry at `path`; true when one was present.
    pub fn remove_path(&mut self, path: &Path) -> bool {
        let before = self.entries.len();
        self.entries.retain(|e| e.path != path);
        self.entries.len() != before
    }

    /// Remove `root` and every entry under it; returns how many.
    pub fn remove_subtree(&mut self, root: &Path) -> usize {
        let before = self.entries.len();
        self.entries.retain(|e| !e.path.starts_with(root));
        before - self.entries.len()
    }

    /// Index a folder tree recursively. Symlinked dirs are not followed.
    /// Returns the number of entries added. Paths already indexed
    /// are refreshed in place, not duplicated (see [`SearchIndex::add`]);
    /// entries that vanished from the tree are *not* removed here,
    /// that is [`SearchIndex::refresh_tree`]'s job.
    pub fn add_tree(&mut self, root: &Path) -> usize {
        self.add_tree_capped(root, usize::MAX).0
    }

    /// [`SearchIndex::add_tree`] with a cap on *new* entries:
    /// returns (added, truncated). A huge tree must not grow the
    /// in-memory index without bound; callers surface `truncated`
    /// honestly instead of presenting a partial index as complete.
    pub fn add_tree_capped(&mut self, root: &Path, max_entries: usize) -> (usize, bool) {
        // Collect with headroom for paths that turn out to be
        // refreshes of existing entries rather than additions.
        let collect_cap = max_entries.saturating_add(self.entries.len());
        let (collected, mut truncated) = collect_tree(root, collect_cap);
        let mut added = 0usize;
        for entry in collected {
            if let Some(slot) = self.entries.iter_mut().find(|e| e.path == entry.path) {
                *slot = entry;
            } else if added >= max_entries {
                truncated = true;
            } else {
                self.entries.push(entry);
                added += 1;
            }
        }
        (added, truncated)
    }

    /// Re-walk `root` and reconcile: new paths are added, changed
    /// entries refreshed, and entries under `root` that no longer
    /// exist (deleted, or renamed away) are removed. Entries
    /// outside `root` are untouched. This is the in-memory
    /// index's freshness model; the persistent index has the
    /// same contract via `FileIndex::update`/`refresh`.
    pub fn refresh_tree(&mut self, root: &Path) -> RefreshStats {
        self.refresh_tree_capped(root, usize::MAX)
    }

    /// [`SearchIndex::refresh_tree`] with a cap on collected
    /// entries. When the cap truncates the walk, removals are
    /// skipped (an uncollected path is not proof of deletion)
    /// and `truncated` says so.
    pub fn refresh_tree_capped(&mut self, root: &Path, max_entries: usize) -> RefreshStats {
        let (collected, truncated) = collect_tree(root, max_entries);
        let mut stats = RefreshStats {
            truncated,
            ..RefreshStats::default()
        };
        let seen: std::collections::HashSet<&Path> =
            collected.iter().map(|e| e.path.as_path()).collect();
        if !truncated {
            let before = self.entries.len();
            self.entries
                .retain(|e| !e.path.starts_with(root) || seen.contains(e.path.as_path()));
            stats.removed = before - self.entries.len();
        }
        for entry in collected {
            if let Some(slot) = self.entries.iter_mut().find(|e| e.path == entry.path) {
                if *slot != entry {
                    stats.updated += 1;
                    *slot = entry;
                }
            } else {
                self.entries.push(entry);
                stats.added += 1;
            }
        }
        stats
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// Run a query; results sorted by name (natural order), then path.
    pub fn search(&self, query_text: &str) -> Vec<&IndexEntry> {
        self.search_bounded(query_text, usize::MAX, usize::MAX).0
    }

    /// [`SearchIndex::search`] with result and content-scan caps:
    /// returns (results, truncated). `content:` phrases read file
    /// bodies, so an unbounded scan over a huge index is unbounded
    /// disk work; once `max_content_files` bodies have been read,
    /// remaining candidates are not content-checked and
    /// `truncated` says the answer may be incomplete. Negated
    /// content (`!content:x`) excludes files whose body matches;
    /// folders and unreadable bodies are not excluded by it.
    pub fn search_bounded(
        &self,
        query_text: &str,
        max_results: usize,
        max_content_files: usize,
    ) -> (Vec<&IndexEntry>, bool) {
        let query = parse_query(query_text);
        let phrases = query.content_phrases();
        let negated = query.negated_content_phrases();
        let mut content_reads = 0usize;
        let mut truncated = false;
        let mut results: Vec<&IndexEntry> = Vec::new();
        for entry in self.entries.iter().filter(|e| query.matches(e)) {
            if !phrases.is_empty() || !negated.is_empty() {
                if entry.is_dir {
                    // Folders have no body: they fail a positive
                    // content term and pass a negated one.
                    if !phrases.is_empty() {
                        continue;
                    }
                } else {
                    if content_reads >= max_content_files {
                        truncated = true;
                        continue;
                    }
                    content_reads += 1;
                    let text = read_text_file(&entry.path, MAX_CONTENT_BYTES);
                    if !phrases.is_empty()
                        && !text
                            .as_deref()
                            .is_some_and(|t| text_matches_phrases(t, &phrases))
                    {
                        continue;
                    }
                    if let Some(t) = text.as_deref() {
                        if negated
                            .iter()
                            .any(|phrase| text_matches_phrases(t, &[phrase]))
                        {
                            continue;
                        }
                    }
                }
            }
            results.push(entry);
        }
        results.sort_by(|a, b| {
            crate::entry::natural_cmp(&a.name, &b.name).then_with(|| a.path.cmp(&b.path))
        });
        // Defensive dedup: add/add_tree already keep paths unique,
        // but a result list must never repeat a path.
        results.dedup_by(|a, b| a.path == b.path);
        if results.len() > max_results {
            truncated = true;
            results.truncate(max_results);
        }
        (results, truncated)
    }
}

/// What a [`SearchIndex::refresh_tree`] reconciliation changed.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct RefreshStats {
    pub added: usize,
    pub updated: usize,
    pub removed: usize,
    /// The walk hit its cap; removals were skipped, so deleted
    /// entries may still be present.
    pub truncated: bool,
}

/// Walk a tree collecting entries (symlinked dirs not followed,
/// broken links indexed by name). Returns (entries, truncated).
fn collect_tree(root: &Path, max_entries: usize) -> (Vec<IndexEntry>, bool) {
    let mut entries: Vec<IndexEntry> = Vec::new();
    let mut truncated = false;
    let mut stack = vec![root.to_path_buf()];
    'walk: while let Some(dir) = stack.pop() {
        let read = match fs::read_dir(&dir) {
            Ok(r) => r,
            Err(_) => continue,
        };
        for item in read.flatten() {
            if entries.len() >= max_entries {
                truncated = true;
                break 'walk;
            }
            // DirEntry::metadata follows symlinks, so deciding
            // dir-ness from it would walk symlinked folders
            // (including link loops) despite the no-follow rule.
            // Decide from the link itself; use the target only
            // for a file link's size/date, and still index a
            // broken link by name.
            let link_type = match item.file_type() {
                Ok(t) => t,
                Err(_) => continue,
            };
            let meta = match item.metadata() {
                Ok(m) => Some(m),
                Err(_) if link_type.is_symlink() => None,
                Err(_) => continue,
            };
            let path = item.path();
            let is_dir = link_type.is_dir();
            entries.push(IndexEntry {
                name: item.file_name().to_string_lossy().into_owned(),
                extension: path
                    .extension()
                    .map(|e| e.to_string_lossy().to_lowercase())
                    .unwrap_or_default(),
                size: if is_dir {
                    0
                } else {
                    meta.as_ref().map(|m| m.len()).unwrap_or(0)
                },
                // Signed, like Entry: pre-1970 files keep
                // their real date for dm: filters/sorting.
                modified_unix: meta
                    .as_ref()
                    .and_then(|m| m.modified().ok())
                    .map(|t| match t.duration_since(std::time::UNIX_EPOCH) {
                        Ok(d) => d.as_secs() as i64,
                        Err(e) => -(e.duration().as_secs() as i64),
                    })
                    .unwrap_or(0),
                is_dir,
                path: path.clone(),
            });
            if is_dir {
                stack.push(path);
            }
        }
    }
    (entries, truncated)
}

#[derive(Debug, Clone, PartialEq)]
enum Term {
    Substring(String),
    Wildcard(String),
    PathSubstring(String),
    /// Negation of any term kind (`!ext:pdf`, `!*.tmp`,
    /// `!content:x`, `!(a|b)`). Negated content is deferred to
    /// the content check like positive content.
    Not(Box<Term>),
    Or(Vec<Term>),
    Ext(Vec<String>),
    Size(SizeFilter),
    Modified(DateFilter),
    FoldersOnly,
    FilesOnly,
    EmptyOnly,
    /// Full-text phrase: token sequence that must occur consecutively
    /// (one token = plain word search). Evaluated by the content
    /// index, not by name matching.
    Content(Vec<String>),
    /// A recognised operator with an invalid value: matches
    /// nothing rather than silently widening the query.
    Never,
}

#[derive(Debug, Clone, PartialEq)]
enum SizeFilter {
    GreaterThan(u64),
    LessThan(u64),
    AtLeast(u64),
    AtMost(u64),
    Equal(u64),
    Range(u64, u64),
}

#[derive(Debug, Clone, PartialEq)]
enum DateFilter {
    /// Inclusive day range as YYYY-MM-DD strings (lexicographic = chrono).
    Range(String, String),
    After(String),
    Before(String),
    On(String),
}

#[derive(Debug, Clone, PartialEq)]
pub struct Query {
    terms: Vec<Term>,
}

fn parse_size_value(s: &str) -> Option<u64> {
    let s = s.trim().to_ascii_lowercase();
    let (digits, mult): (&str, u128) = if let Some(d) = s.strip_suffix("tb") {
        (d, 1024u128.pow(4))
    } else if let Some(d) = s.strip_suffix("gb") {
        (d, 1024u128.pow(3))
    } else if let Some(d) = s.strip_suffix("mb") {
        (d, 1024u128.pow(2))
    } else if let Some(d) = s.strip_suffix("kb") {
        (d, 1024)
    } else if let Some(d) = s.strip_suffix('b') {
        (d, 1)
    } else {
        (s.as_str(), 1)
    };
    // Documented decimal form only. A float parse accepts
    // "inf"/"nan"/scientific notation and the `as u64` cast then
    // saturates them to u64::MAX / 0 — an invalid operator must
    // match nothing, never silently become an extreme bound.
    let (int_part, frac_part) = match digits.split_once('.') {
        Some((i, f)) => (i, f),
        None => (digits, ""),
    };
    if int_part.is_empty()
        || !int_part.bytes().all(|b| b.is_ascii_digit())
        || frac_part.len() > 18
        || !frac_part.bytes().all(|b| b.is_ascii_digit())
        || (digits.contains('.') && frac_part.is_empty())
    {
        return None;
    }
    let int_value: u128 = int_part.parse().ok()?;
    let mut bytes = int_value.checked_mul(mult)?;
    if !frac_part.is_empty() {
        let frac_value: u128 = frac_part.parse().ok()?;
        let denom = 10u128.pow(frac_part.len() as u32);
        // Truncate the fractional byte, as the old float cast did.
        bytes = bytes.checked_add(frac_value * mult / denom)?;
    }
    u64::try_from(bytes).ok()
}

fn parse_size_filter(s: &str) -> Option<SizeFilter> {
    if let Some((lo, hi)) = s.split_once("..") {
        let (lo, hi) = (parse_size_value(lo)?, parse_size_value(hi)?);
        // A reversed range is a typo, not an empty result set
        // the user asked for: invalid operator, matches nothing.
        return (lo <= hi).then_some(SizeFilter::Range(lo, hi));
    }
    if let Some(v) = s.strip_prefix(">=") {
        Some(SizeFilter::AtLeast(parse_size_value(v)?))
    } else if let Some(v) = s.strip_prefix("<=") {
        Some(SizeFilter::AtMost(parse_size_value(v)?))
    } else if let Some(v) = s.strip_prefix('>') {
        Some(SizeFilter::GreaterThan(parse_size_value(v)?))
    } else if let Some(v) = s.strip_prefix('<') {
        Some(SizeFilter::LessThan(parse_size_value(v)?))
    } else if let Some(v) = s.strip_prefix('=') {
        Some(SizeFilter::Equal(parse_size_value(v)?))
    } else {
        Some(SizeFilter::Equal(parse_size_value(s)?))
    }
}

fn is_date(s: &str) -> bool {
    // A real calendar date, not just the YYYY-MM-DD shape:
    // 2026-02-30 / 2026-99-99 must not become lexicographic
    // bounds that quietly match the wrong window.
    crate::grouping::parse_date(s).is_some()
}

fn parse_date_filter(s: &str) -> Option<DateFilter> {
    let today = format_date_utc(now_unix());
    let yesterday = format_date_utc(now_unix() - 86_400);
    match s {
        "today" => return Some(DateFilter::On(today)),
        "yesterday" => return Some(DateFilter::On(yesterday)),
        // Relative windows: modified within the last N days,
        // today included.
        // Filter-bar buckets: inclusive trailing windows ending today.
        "week" => {
            return Some(DateFilter::Range(
                format_date_utc(now_unix() - 6 * 86_400),
                today,
            ))
        }
        "month" => {
            return Some(DateFilter::Range(
                format_date_utc(now_unix() - 29 * 86_400),
                today,
            ))
        }
        "year" => {
            return Some(DateFilter::Range(
                format_date_utc(now_unix() - 364 * 86_400),
                today,
            ))
        }
        _ => {}
    }
    // `7d` = within 7 days, `>30d` = older than 30 days,
    // `<7d` = within 7 days (same as bare `7d`).
    let relative_days = s.strip_suffix('d').and_then(|v| {
        // At most one leading '>' or '<', then canonical digits:
        // ">>7d" / "><7d" / "+7d" are malformed, not 7 days.
        let digits = v.strip_prefix(['>', '<']).unwrap_or(v);
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        digits
            .parse::<i64>()
            .ok()
            .filter(|d| (0..=36_500).contains(d))
    });
    if let Some(days) = relative_days {
        let cutoff = format_date_utc(now_unix() - days * 86_400);
        return Some(if s.starts_with('>') {
            DateFilter::Before(cutoff)
        } else {
            DateFilter::Range(cutoff, today)
        });
    }
    if let Some((lo, hi)) = s.split_once("..") {
        if is_date(lo) && is_date(hi) && lo <= hi {
            return Some(DateFilter::Range(lo.into(), hi.into()));
        }
        return None;
    }
    if let Some(v) = s.strip_prefix('>') {
        if is_date(v) {
            return Some(DateFilter::After(v.into()));
        }
    } else if let Some(v) = s.strip_prefix('<') {
        if is_date(v) {
            return Some(DateFilter::Before(v.into()));
        }
    } else if is_date(s) {
        return Some(DateFilter::On(s.into()));
    }
    None
}

/// Query caps: a hostile or pasted query must not turn one
/// keystroke into unbounded work over a 300k-entry index.
/// Exceeding a cap invalidates the query (matches nothing)
/// instead of silently dropping terms, which would widen or
/// narrow it without telling the user.
pub const MAX_QUERY_TERMS: usize = 64;
pub const MAX_QUERY_TERM_CHARS: usize = 4096;
pub const MAX_CONTENT_PHRASE_TOKENS: usize = 64;

/// Split on top-level `|` (outside quotes and parentheses), so
/// `"a|b"`, `content:"a|b"` and `!(a|b)` keep their pipes.
fn split_or(raw: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth = 0i32;
    let mut in_quotes = false;
    let mut escaped = false;
    let mut start = 0usize;
    for (i, c) in raw.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match c {
            '\\' if in_quotes => escaped = true,
            '"' => in_quotes = !in_quotes,
            '(' if !in_quotes => depth += 1,
            ')' if !in_quotes => depth -= 1,
            '|' if !in_quotes && depth == 0 => {
                parts.push(&raw[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    parts.push(&raw[start..]);
    parts
}

/// Strip one pair of surrounding quotes; an unterminated opening
/// quote runs to the end of the term (the user is still typing
/// the phrase, or forgot the closer — either way the intent is
/// the phrase, not a literal quote character in a name search).
fn unquote(value: &str) -> &str {
    let value = value.strip_prefix('"').unwrap_or(value);
    value.strip_suffix('"').unwrap_or(value)
}

/// Collapse runs of `*` (semantically identical, cheaper to match).
fn collapse_stars(pattern: &str) -> String {
    let mut out = String::with_capacity(pattern.len());
    let mut prev_star = false;
    for c in pattern.chars() {
        if c == '*' {
            if prev_star {
                continue;
            }
            prev_star = true;
        } else {
            prev_star = false;
        }
        out.push(c);
    }
    out
}

fn content_term(phrase: &str, allow_content: bool) -> Term {
    if !allow_content {
        // Content inside an OR group / parentheses cannot be
        // answered by the name matcher and must not read as
        // always-true; that alternative simply never matches.
        return Term::Never;
    }
    let tokens = content_tokens(&phrase.replace("\\\"", "\""));
    if tokens.is_empty() || tokens.len() > MAX_CONTENT_PHRASE_TOKENS {
        // `content:`, `content:""`, `content:"!!!"`: a recognised
        // operator with no usable value matches nothing, it does
        // not drop out and widen the query to everything.
        return Term::Never;
    }
    Term::Content(tokens)
}

/// Parse one term. `allow_content` is true only where a content
/// phrase can be evaluated (top level, or directly negated).
/// Returns `None` only for an empty raw term (an OR edge like
/// `|report`); every recognised-but-invalid shape is
/// [`Term::Never`].
fn parse_term(raw: &str, allow_content: bool) -> Option<Term> {
    if raw.is_empty() {
        return None;
    }
    if raw.chars().count() > MAX_QUERY_TERM_CHARS {
        return Some(Term::Never);
    }
    // OR binds loosest; negation applies to one alternative
    // (`!a|b` is `(!a)|b`, `!(a|b)` negates the group).
    let parts = split_or(raw);
    if parts.len() > 1 {
        let terms: Vec<Term> = parts
            .iter()
            .filter_map(|part| parse_term(part, false))
            .collect();
        return Some(match terms.len() {
            0 => Term::Never,
            1 => terms.into_iter().next().unwrap(),
            _ => Term::Or(terms),
        });
    }
    // Parenthesised group: `(a|b)`, mainly for `!(a|b)`.
    if raw.len() >= 2 && raw.starts_with('(') && raw.ends_with(')') {
        let inner = &raw[1..raw.len() - 1];
        if inner.is_empty() {
            return Some(Term::Never);
        }
        return parse_term(inner, false);
    }
    if let Some(rest) = raw.strip_prefix('!') {
        if rest.is_empty() {
            return Some(Term::Never);
        }
        return Some(match parse_term(rest, allow_content) {
            // Negating an invalid operator stays invalid:
            // `!size:garbage` must not match everything.
            Some(Term::Never) | None => Term::Never,
            Some(Term::Not(inner)) => *inner,
            Some(term) => Term::Not(Box::new(term)),
        });
    }
    let lower = raw.to_lowercase();
    if let Some(rest) = lower.strip_prefix("content:") {
        return Some(content_term(unquote(rest), allow_content));
    }
    if lower.starts_with('"') {
        return Some(content_term(unquote(&lower), allow_content));
    }
    if let Some(exts) = lower.strip_prefix("ext:") {
        let mut list: Vec<String> = Vec::new();
        for ext in exts.split(';') {
            let ext = ext.trim_start_matches('.');
            if ext.is_empty() {
                continue;
            }
            if ext.contains('*') || ext.contains('?') {
                return Some(Term::Never);
            }
            if !list.iter().any(|e| e == ext) {
                list.push(ext.to_string());
            }
        }
        return Some(if list.is_empty() {
            Term::Never
        } else {
            Term::Ext(list)
        });
    }
    if let Some(size) = lower.strip_prefix("size:") {
        // Recognised operator, invalid value: match nothing
        // rather than falling back to a substring search for the
        // raw token (which widens the query silently).
        return Some(match parse_size_filter(size) {
            Some(filter) => Term::Size(filter),
            None => Term::Never,
        });
    }
    if let Some(dm) = lower
        .strip_prefix("dm:")
        .or_else(|| lower.strip_prefix("modified:"))
    {
        return Some(match parse_date_filter(dm) {
            Some(filter) => Term::Modified(filter),
            None => Term::Never,
        });
    }
    if let Some(path) = lower.strip_prefix("path:") {
        let path = unquote(path).replace('\\', "/");
        return Some(if path.is_empty() {
            Term::Never
        } else {
            Term::PathSubstring(path)
        });
    }
    if let Some(name) = lower.strip_prefix("name:") {
        let name = unquote(name);
        if name.is_empty() {
            return Some(Term::Never);
        }
        return Some(if name.contains('*') || name.contains('?') {
            Term::Wildcard(collapse_stars(name))
        } else {
            Term::Substring(name.to_string())
        });
    }
    if let Some(kind) = lower.strip_prefix("kind:") {
        return Some(match kind {
            "file" | "files" => Term::FilesOnly,
            "folder" | "folders" | "dir" | "directory" => Term::FoldersOnly,
            _ => Term::Never,
        });
    }
    match lower.as_str() {
        "folder:" | "folders:" => return Some(Term::FoldersOnly),
        "file:" | "files:" => return Some(Term::FilesOnly),
        "empty:" => return Some(Term::EmptyOnly),
        _ => {}
    }
    if raw.contains('/') || raw.contains('\\') {
        return Some(Term::PathSubstring(lower.replace('\\', "/")));
    }
    if raw.contains('*') || raw.contains('?') {
        return Some(Term::Wildcard(collapse_stars(&lower)));
    }
    Some(Term::Substring(lower))
}

pub fn parse_query(text: &str) -> Query {
    let raw_terms = split_query_terms(text);
    if raw_terms.len() > MAX_QUERY_TERMS {
        return Query {
            terms: vec![Term::Never],
        };
    }
    let mut terms: Vec<Term> = Vec::new();
    for raw in &raw_terms {
        if let Some(term) = parse_term(raw, true) {
            // Duplicate terms collapse: `report report` is one
            // constraint and must not double-count in ranking.
            if !terms.contains(&term) {
                terms.push(term);
            }
        }
    }
    Query { terms }
}

/// Wildcard match: `*` = any run, `?` = single char. Inputs are
/// lowercased by the caller. Iterative greedy matcher with
/// single-star backtracking: the naive recursion is exponential
/// on hostile patterns like `*a*a*a*...b` against a long name
/// and recurses as deep as pattern+name.
fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    // Last `*` seen and how much text it had consumed when the
    // following literal last matched; on mismatch, let it eat
    // one more char and retry.
    let mut star: Option<(usize, usize)> = None;
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some((pi, ti));
            pi += 1;
        } else if let Some((star_pi, star_ti)) = star {
            pi = star_pi + 1;
            ti = star_ti + 1;
            star = Some((star_pi, star_ti + 1));
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Borrowed fields a query matches against, so other index types
/// (e.g. the persistent file index) can reuse the operators.
pub(crate) struct MatchFields<'a> {
    pub name: &'a str,
    pub path: &'a Path,
    pub is_dir: bool,
    pub size: u64,
    pub modified_unix: i64,
    pub extension: &'a str,
}

impl Term {
    fn matches(&self, entry: &IndexEntry) -> bool {
        self.matches_fields(&MatchFields {
            name: &entry.name,
            path: &entry.path,
            is_dir: entry.is_dir,
            size: entry.size,
            modified_unix: entry.modified_unix,
            extension: &entry.extension,
        })
    }

    pub(crate) fn matches_fields(&self, entry: &MatchFields) -> bool {
        // Unicode case folding, matching the query side:
        // `café` must find `CAFÉ`, not only ASCII-folded names.
        let name_lower = entry.name.to_lowercase();
        match self {
            Term::Substring(s) => name_lower.contains(s),
            Term::Wildcard(p) => wildcard_match(p, &name_lower),
            Term::PathSubstring(s) => entry
                .path
                .to_string_lossy()
                .to_lowercase()
                .replace('\\', "/")
                .contains(s),
            // Negated content is deferred to the caller's content
            // check (like positive content); every other negated
            // term inverts its inner match.
            Term::Not(inner) => matches!(**inner, Term::Content(_)) || !inner.matches_fields(entry),
            Term::Or(parts) => parts.iter().any(|t| t.matches_fields(entry)),
            Term::Ext(exts) => exts.iter().any(|e| e == entry.extension),
            Term::Size(filter) => match filter {
                SizeFilter::GreaterThan(v) => entry.size > *v,
                SizeFilter::LessThan(v) => entry.size < *v,
                SizeFilter::AtLeast(v) => entry.size >= *v,
                SizeFilter::AtMost(v) => entry.size <= *v,
                SizeFilter::Equal(v) => entry.size == *v,
                SizeFilter::Range(lo, hi) => entry.size >= *lo && entry.size <= *hi,
            },
            Term::Modified(filter) => {
                let day = format_date_utc(entry.modified_unix);
                match filter {
                    DateFilter::On(d) => &day == d,
                    DateFilter::After(d) => &day > d,
                    DateFilter::Before(d) => &day < d,
                    DateFilter::Range(lo, hi) => &day >= lo && &day <= hi,
                }
            }
            Term::FoldersOnly => entry.is_dir,
            Term::FilesOnly => !entry.is_dir,
            Term::EmptyOnly => entry.size == 0,
            // Deferred: content terms are checked against file
            // contents by the caller (inverted index or on-demand
            // read), never against the name.
            Term::Content(_) => true,
            Term::Never => false,
        }
    }
}

impl Query {
    pub fn matches(&self, entry: &IndexEntry) -> bool {
        self.terms.iter().all(|t| t.matches(entry))
    }

    pub(crate) fn matches_fields(&self, fields: &MatchFields) -> bool {
        self.terms.iter().all(|t| t.matches_fields(fields))
    }

    pub fn is_empty(&self) -> bool {
        self.terms.is_empty()
    }

    /// The positive `content:` phrases in this query (token
    /// sequences, AND semantics). Empty when the query has no
    /// positive content terms. Negated phrases are separate:
    /// see [`Query::negated_content_phrases`].
    pub fn content_phrases(&self) -> Vec<&[String]> {
        self.terms
            .iter()
            .filter_map(|t| match t {
                Term::Content(tokens) => Some(tokens.as_slice()),
                _ => None,
            })
            .collect()
    }

    /// The negated content phrases (`!content:x`, `!"phrase"`):
    /// a file whose body matches any of them is excluded.
    pub fn negated_content_phrases(&self) -> Vec<&[String]> {
        self.terms
            .iter()
            .filter_map(|t| match t {
                Term::Not(inner) => match &**inner {
                    Term::Content(tokens) => Some(tokens.as_slice()),
                    _ => None,
                },
                _ => None,
            })
            .collect()
    }

    /// True when the query reads file bodies at all, positive or
    /// negated (permission gates must cover both: an exclusion
    /// oracle leaks body contents just as a match does).
    pub fn has_content_terms(&self) -> bool {
        !self.content_phrases().is_empty() || !self.negated_content_phrases().is_empty()
    }

    /// Plain positive name terms (substring/wildcard, incl.
    /// `name:` and OR alternatives), deduplicated, for callers
    /// that need the literal terms. Operator/content/negated
    /// terms are filters and are not returned.
    pub(crate) fn name_terms(&self) -> Vec<&str> {
        fn collect<'a>(term: &'a Term, out: &mut Vec<&'a str>) {
            match term {
                Term::Substring(s) | Term::Wildcard(s) => {
                    if !out.contains(&s.as_str()) {
                        out.push(s.as_str());
                    }
                }
                Term::Or(parts) => parts.iter().for_each(|p| collect(p, out)),
                _ => {}
            }
        }
        let mut out = Vec::new();
        self.terms.iter().for_each(|t| collect(t, &mut out));
        out
    }

    /// True when any term is an operator filter (`ext:`, `size:`,
    /// `modified:`/`dm:`, `path:`, `kind:`, `content:`, negation,
    /// ...) rather than a plain name term.
    pub fn has_operators(&self) -> bool {
        self.terms
            .iter()
            .any(|t| !matches!(t, Term::Substring(_) | Term::Wildcard(_)))
    }

    /// Name-relevance score for ranking, or `None` when the query
    /// has no positive name terms (pure-operator/content query:
    /// the caller decides the neutral score). Top-level terms
    /// sum; an OR group contributes its best alternative, not the
    /// sum (only one alternative needs to match); negated and
    /// operator terms filter without scoring. Duplicate terms
    /// already collapsed at parse time, so repeating a term
    /// cannot inflate the score.
    pub(crate) fn name_score(&self, name_lower: &str) -> Option<i64> {
        fn term_score(term: &Term, name_lower: &str) -> Option<i64> {
            match term {
                Term::Substring(s) | Term::Wildcard(s) => Some(name_term_score(s, name_lower)),
                Term::Or(parts) => parts.iter().filter_map(|p| term_score(p, name_lower)).max(),
                _ => None,
            }
        }
        let mut total: Option<i64> = None;
        for term in &self.terms {
            if let Some(score) = term_score(term, name_lower) {
                total = Some(total.unwrap_or(0) + score);
            }
        }
        total
    }
}

/// Name relevance for one plain term against a lowercased name.
/// Exact (with or without extension) > prefix > word-boundary
/// substring > substring; wildcard shapes rank prefix-anchored
/// above suffix-anchored above contains; shorter names win ties.
pub(crate) fn name_term_score(term: &str, name_lower: &str) -> i64 {
    if term.contains('*') || term.contains('?') {
        let literal_len = term.chars().filter(|c| *c != '*' && *c != '?').count();
        let base = if term.ends_with('*') && !term.starts_with('*') {
            320 // report* : anchored at the start
        } else if term.starts_with('*') && !term.ends_with('*') {
            220 // *.pdf : anchored at the end
        } else if term.starts_with('*') && term.ends_with('*') {
            180 // *report* : contains
        } else {
            200 // rep?rt, rep*final : internal structure
        };
        let extra = name_lower.chars().count().saturating_sub(literal_len);
        return base - extra.min(60) as i64;
    }
    let stem = name_lower
        .rsplit_once('.')
        .map(|(s, _)| s)
        .filter(|s| !s.is_empty())
        .unwrap_or(name_lower);
    let base = if name_lower == term || stem == term {
        500
    } else if name_lower.starts_with(term) {
        350
    } else if let Some(pos) = name_lower.find(term) {
        let boundary = name_lower[..pos]
            .chars()
            .next_back()
            .is_some_and(|c| !c.is_alphanumeric());
        if boundary {
            250
        } else {
            180
        }
    } else {
        0
    };
    if base == 0 {
        0
    } else {
        base - (name_lower.len().saturating_sub(term.len()).min(60)) as i64
    }
}

// ---- content tokenization --------------------------------------------------

/// Largest file whose contents are indexed / searched (1 MiB).
pub const MAX_CONTENT_BYTES: u64 = 1024 * 1024;

/// One token occurrence in a document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ContentToken {
    pub term: String,
    /// Sequential position of the source word (phrase matching).
    pub position: u32,
    /// Byte range in the original text (snippet highlighting).
    pub start: usize,
    pub end: usize,
    /// Camel-case sub-words share the position of their parent word
    /// and are not part of the main token sequence.
    pub sub_word: bool,
}

/// Tokenize text for content search: lowercase alphanumeric runs.
/// `snake_case` splits on the underscore; `camelCase` additionally
/// yields its sub-words at the same position, so `content:camel`
/// finds `camelCase` while phrase positions stay word-accurate.
pub(crate) fn tokenize_content(text: &str) -> Vec<ContentToken> {
    let mut tokens = Vec::new();
    let mut position = 0u32;
    let mut word_start: Option<usize> = None;
    let mut flush = |tokens: &mut Vec<ContentToken>, start: usize, end: usize| {
        let word = &text[start..end];
        if word.chars().count() > 64 {
            position += 1;
            return;
        }
        tokens.push(ContentToken {
            term: word.to_lowercase(),
            position,
            start,
            end,
            sub_word: false,
        });
        // Camel-case sub-words: split before an uppercase letter that
        // follows a lowercase letter or digit (XMLParser -> XML, Parser
        // via the uppercase-run rule below).
        let chars: Vec<(usize, char)> = word.char_indices().collect();
        let mut part_start = 0usize;
        let mut parts: Vec<(usize, usize)> = Vec::new();
        for i in 1..chars.len() {
            let (byte_i, c) = chars[i];
            let prev = chars[i - 1].1;
            let next_is_lower = chars.get(i + 1).is_some_and(|(_, n)| n.is_lowercase());
            if c.is_uppercase()
                && (prev.is_lowercase()
                    || prev.is_ascii_digit()
                    || next_is_lower && prev.is_uppercase())
            {
                parts.push((part_start, byte_i));
                part_start = byte_i;
            }
        }
        if part_start > 0 {
            parts.push((part_start, word.len()));
            for (s, e) in parts {
                let part = &word[s..e];
                if part.chars().count() >= 2 {
                    tokens.push(ContentToken {
                        term: part.to_lowercase(),
                        position,
                        start: start + s,
                        end: start + e,
                        sub_word: true,
                    });
                }
            }
        }
        position += 1;
    };
    for (i, c) in text.char_indices() {
        if c.is_alphanumeric() {
            if word_start.is_none() {
                word_start = Some(i);
            }
        } else if let Some(start) = word_start.take() {
            flush(&mut tokens, start, i);
        }
    }
    if let Some(start) = word_start {
        flush(&mut tokens, start, text.len());
    }
    tokens
}

/// Main token sequence of a phrase/query string (no sub-words).
pub(crate) fn content_tokens(text: &str) -> Vec<String> {
    tokenize_content(text)
        .into_iter()
        .filter(|t| !t.sub_word)
        .map(|t| t.term)
        .collect()
}

/// Does `text` contain every phrase as consecutive tokens?
pub(crate) fn text_matches_phrases(text: &str, phrases: &[&[String]]) -> bool {
    let tokens = tokenize_content(text);
    phrases.iter().all(|phrase| {
        !phrase.is_empty()
            && tokens.windows(phrase.len()).any(|window| {
                window
                    .iter()
                    .zip(phrase.iter())
                    .all(|(t, want)| &t.term == want)
                    && window
                        .windows(2)
                        .all(|pair| pair[1].position == pair[0].position + 1)
            })
    })
}

/// Extensions whose contents are indexed (text, code, markdown,
/// config, data). Extensionless files are sniffed instead.
const TEXT_EXTENSIONS: &[&str] = &[
    "txt",
    "text",
    "md",
    "markdown",
    "rst",
    "org",
    "adoc",
    "tex",
    "bib",
    "log",
    "rs",
    "py",
    "js",
    "mjs",
    "cjs",
    "ts",
    "tsx",
    "jsx",
    "java",
    "c",
    "h",
    "cpp",
    "cxx",
    "cc",
    "hpp",
    "hh",
    "cs",
    "go",
    "rb",
    "php",
    "swift",
    "kt",
    "kts",
    "scala",
    "sh",
    "bash",
    "zsh",
    "fish",
    "ps1",
    "bat",
    "cmd",
    "html",
    "htm",
    "css",
    "scss",
    "sass",
    "less",
    "vue",
    "svelte",
    "json",
    "jsonc",
    "toml",
    "yaml",
    "yml",
    "xml",
    "csv",
    "tsv",
    "ini",
    "cfg",
    "conf",
    "config",
    "env",
    "properties",
    "sql",
    "lua",
    "pl",
    "pm",
    "r",
    "jl",
    "ex",
    "exs",
    "erl",
    "hrl",
    "hs",
    "lhs",
    "ml",
    "mli",
    "clj",
    "cljs",
    "vim",
    "el",
    "lisp",
    "cl",
    "dart",
    "groovy",
    "gradle",
    "cmake",
    "mk",
    "diff",
    "patch",
    "gitignore",
    "gitattributes",
    "dockerignore",
    "editorconfig",
    "lock",
];

/// Well-known extensionless text files.
const TEXT_FILENAMES: &[&str] = &[
    "readme",
    "license",
    "licence",
    "copying",
    "notice",
    "authors",
    "changelog",
    "makefile",
    "dockerfile",
    "cmakelists.txt",
    "justfile",
    "rakefile",
    "gemfile",
    "podfile",
    "brewfile",
    "vagrantfile",
    ".gitignore",
    ".gitattributes",
    ".editorconfig",
    ".env",
];

/// Should this file's contents be indexed, given its size?
pub(crate) fn is_indexable_text(path: &Path, size: u64, max_bytes: u64) -> bool {
    if size == 0 || size > max_bytes {
        return false;
    }
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if TEXT_FILENAMES.contains(&name.as_str()) {
        return true;
    }
    match path.extension() {
        Some(ext) => TEXT_EXTENSIONS.contains(&ext.to_string_lossy().to_ascii_lowercase().as_str()),
        // Extensionless: index it, read_text_file sniffs for binary.
        None => true,
    }
}

/// Read a file as text for content search. `None` when it is too
/// large, unreadable, or looks binary (NUL byte in the first 8 KiB).
pub(crate) fn read_text_file(path: &Path, max_bytes: u64) -> Option<String> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() == 0 || meta.len() > max_bytes {
        return None;
    }
    // Bounded read, not fs::read: the stat above is not a
    // guarantee against a file growing (or a special file
    // reporting a small size) between check and read.
    let mut bytes = Vec::new();
    fs::File::open(path)
        .ok()?
        .take(max_bytes + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() as u64 > max_bytes || bytes.is_empty() {
        return None;
    }
    if bytes[..bytes.len().min(8192)].contains(&0) {
        return None;
    }
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

/// A content-match excerpt with the matched span marked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snippet {
    pub text: String,
    /// Byte offset of the match inside `text`.
    pub match_start: usize,
    /// Byte length of the match inside `text`.
    pub match_len: usize,
}

/// Build a one-line snippet around the earliest phrase match in
/// `text`, or `None` when no phrase matches.
pub fn make_snippet(text: &str, phrases: &[&[String]]) -> Option<Snippet> {
    let tokens = tokenize_content(text);
    let mut best: Option<(usize, usize)> = None; // byte range
    for phrase in phrases {
        if phrase.is_empty() || tokens.len() < phrase.len() {
            continue;
        }
        for window in tokens.windows(phrase.len()) {
            let hit = window
                .iter()
                .zip(phrase.iter())
                .all(|(t, want)| &t.term == want)
                && window
                    .windows(2)
                    .all(|pair| pair[1].position == pair[0].position + 1);
            if hit {
                let range = (window[0].start, window[window.len() - 1].end);
                if best.is_none_or(|(s, _)| range.0 < s) {
                    best = Some(range);
                }
                break;
            }
        }
    }
    let (match_start, match_end) = best?;
    // Window of ~70 chars either side, snapped to char boundaries.
    let mut lo = match_start.saturating_sub(70);
    while lo > 0 && !text.is_char_boundary(lo) {
        lo -= 1;
    }
    let mut hi = (match_end + 70).min(text.len());
    while hi < text.len() && !text.is_char_boundary(hi) {
        hi += 1;
    }
    // Collapse whitespace runs to single spaces, tracking where the
    // match lands in the collapsed string.
    let mut out = String::new();
    let mut out_match_start = 0usize;
    let mut out_match_end = 0usize;
    let mut pending_space = false;
    for (i, c) in text[lo..hi].char_indices() {
        let abs = lo + i;
        if c.is_whitespace() {
            pending_space = !out.is_empty();
            continue;
        }
        if pending_space {
            out.push(' ');
            pending_space = false;
        }
        if abs == match_start {
            out_match_start = out.len();
        }
        out.push(c);
        if abs + c.len_utf8() == match_end {
            out_match_end = out.len();
        }
    }
    let prefix = if lo > 0 { "…" } else { "" };
    let suffix = if hi < text.len() { "…" } else { "" };
    Some(Snippet {
        text: format!("{prefix}{out}{suffix}"),
        match_start: out_match_start + prefix.len(),
        match_len: out_match_end.saturating_sub(out_match_start),
    })
}

// ---- structured search filters (advanced-search filter bar) -------------

/// Kind facet of the advanced-search filter bar.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum KindFilter {
    #[default]
    Any,
    Files,
    Folders,
}

/// File-type facet; each variant is a fixed extension group so the
/// bar, saved searches, and typed `ext:` queries all mean the same.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TypeFilter {
    #[default]
    Any,
    Documents,
    Images,
    Media,
    Code,
    Archives,
}

impl TypeFilter {
    pub fn extensions(self) -> &'static [&'static str] {
        match self {
            TypeFilter::Any => &[],
            TypeFilter::Documents => &["pdf", "docx", "xlsx", "pptx", "md", "txt", "odt", "rtf"],
            TypeFilter::Images => &["jpg", "jpeg", "png", "gif", "webp", "bmp", "svg"],
            TypeFilter::Media => &["mp3", "wav", "flac", "mp4", "mkv", "mov", "webm"],
            TypeFilter::Code => &["rs", "py", "js", "ts", "go", "java", "c", "cpp", "h", "sh"],
            TypeFilter::Archives => &["zip", "tar", "gz", "xz", "7z", "rar", "bz2", "zst"],
        }
    }
    fn from_extensions(exts: &[String]) -> Option<TypeFilter> {
        [
            TypeFilter::Documents,
            TypeFilter::Images,
            TypeFilter::Media,
            TypeFilter::Code,
            TypeFilter::Archives,
        ]
        .into_iter()
        .find(|t| {
            let want = t.extensions();
            want.len() == exts.len() && want.iter().all(|e| exts.iter().any(|x| x == e))
        })
    }
}

/// Size facet (binary units, matching `size:` parsing).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SizeBucket {
    #[default]
    Any,
    /// Under 1 MiB (includes empty files; folders report size 0).
    Small,
    /// 1 MiB through 100 MiB.
    Medium,
    /// Over 100 MiB.
    Large,
}

impl SizeBucket {
    fn term(self) -> Option<&'static str> {
        match self {
            SizeBucket::Any => None,
            SizeBucket::Small => Some("size:<1mb"),
            SizeBucket::Medium => Some("size:1mb..100mb"),
            SizeBucket::Large => Some("size:>100mb"),
        }
    }
    fn from_term(s: &str) -> Option<SizeBucket> {
        match s {
            "size:<1mb" => Some(SizeBucket::Small),
            "size:1mb..100mb" => Some(SizeBucket::Medium),
            "size:>100mb" => Some(SizeBucket::Large),
            _ => None,
        }
    }
}

/// Modified-date facet, emitted as `dm:today|week|month|year`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ModifiedBucket {
    #[default]
    Any,
    Today,
    Week,
    Month,
    Year,
}

impl ModifiedBucket {
    fn term(self) -> Option<&'static str> {
        match self {
            ModifiedBucket::Any => None,
            ModifiedBucket::Today => Some("dm:today"),
            ModifiedBucket::Week => Some("dm:week"),
            ModifiedBucket::Month => Some("dm:month"),
            ModifiedBucket::Year => Some("dm:year"),
        }
    }
}

/// The structured facets behind the advanced-search filter bar.
/// The query string stays the single source of truth: facets are
/// read out of it ([`SearchFilters::from_query`]) and written back
/// into it ([`SearchFilters::apply_to_query`]), so typed operators,
/// saved searches, and clicked chips never disagree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SearchFilters {
    pub kind: KindFilter,
    pub file_type: TypeFilter,
    pub size: SizeBucket,
    pub modified: ModifiedBucket,
}

/// Split a query into raw terms, keeping `"quoted phrases"` whole.
/// `\"` inside a phrase is a literal quote, not the closer.
fn split_query_terms(text: &str) -> Vec<String> {
    let mut terms = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut escaped = false;
    for c in text.chars() {
        if escaped {
            escaped = false;
            current.push(c);
            continue;
        }
        match c {
            '\\' if in_quotes => {
                escaped = true;
                current.push(c);
            }
            '"' => {
                in_quotes = !in_quotes;
                current.push(c);
            }
            c if c.is_whitespace() && !in_quotes => {
                if !current.is_empty() {
                    terms.push(std::mem::take(&mut current));
                }
            }
            c => current.push(c),
        }
    }
    if !current.is_empty() {
        terms.push(current);
    }
    terms
}

/// True for terms owned by the filter bar (rewritten on apply).
fn is_structured_term(term: &str) -> bool {
    if term.contains('|') || term.contains('"') {
        return false; // OR groups / phrases are the user's, keep them
    }
    let lower = term.to_ascii_lowercase();
    lower.starts_with("ext:")
        || lower.starts_with("size:")
        || lower.starts_with("dm:")
        || matches!(lower.as_str(), "folder:" | "folders:" | "file:" | "files:")
}

impl SearchFilters {
    pub fn is_active(&self) -> bool {
        *self != SearchFilters::default()
    }

    pub fn clear(&mut self) {
        *self = SearchFilters::default();
    }

    /// Operator terms for the active facets, in bar order.
    pub fn to_terms(&self) -> Vec<String> {
        let mut terms = Vec::new();
        match self.kind {
            KindFilter::Files => terms.push("file:".into()),
            KindFilter::Folders => terms.push("folder:".into()),
            KindFilter::Any => {}
        }
        let exts = self.file_type.extensions();
        if !exts.is_empty() {
            terms.push(format!("ext:{}", exts.join(";")));
        }
        if let Some(t) = self.size.term() {
            terms.push(t.into());
        }
        if let Some(t) = self.modified.term() {
            terms.push(t.into());
        }
        terms
    }

    /// Rewrite `query`: drop existing structured terms, keep free
    /// text / `content:` / excludes / OR groups verbatim, then
    /// append this filter set's terms. Idempotent.
    pub fn apply_to_query(&self, query: &str) -> String {
        let mut kept: Vec<String> = split_query_terms(query)
            .into_iter()
            .filter(|t| !is_structured_term(t))
            .collect();
        kept.extend(self.to_terms());
        kept.join(" ")
    }

    /// Read the facets back out of a query. Unrecognized structured
    /// terms (a hand-typed `ext:log`, `size:>3mb`) map to `Any` for
    /// that facet; applying the bar then replaces them, which the
    /// bar makes visible by showing no chip active for that row.
    pub fn from_query(query: &str) -> SearchFilters {
        let mut f = SearchFilters::default();
        for term in split_query_terms(query) {
            let lower = term.to_ascii_lowercase();
            match lower.as_str() {
                "file:" | "files:" => f.kind = KindFilter::Files,
                "folder:" | "folders:" => f.kind = KindFilter::Folders,
                "dm:today" => f.modified = ModifiedBucket::Today,
                "dm:week" => f.modified = ModifiedBucket::Week,
                "dm:month" => f.modified = ModifiedBucket::Month,
                "dm:year" => f.modified = ModifiedBucket::Year,
                _ => {
                    if let Some(exts) = lower.strip_prefix("ext:") {
                        let list: Vec<String> = exts
                            .split(';')
                            .map(|e| e.trim_start_matches('.').to_string())
                            .filter(|e| !e.is_empty())
                            .collect();
                        if let Some(t) = TypeFilter::from_extensions(&list) {
                            f.file_type = t;
                        }
                    } else if let Some(b) = SizeBucket::from_term(&lower) {
                        f.size = b;
                    }
                }
            }
        }
        f
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entry::testutil::TempDir;

    fn sample_index() -> (TempDir, SearchIndex) {
        let dir = TempDir::new("search");
        dir.write("downloads/report-2026.pdf", &[0u8; 2048]);
        dir.write("downloads/report-draft.pdf", &[0u8; 100]);
        dir.write("photos/cat.jpg", &[0u8; 5000]);
        dir.write("photos/dog.png", &[0u8; 10]);
        dir.write("notes.txt", b"");
        dir.mkdir("empty-folder");
        let mut index = SearchIndex::new();
        index.add_tree(dir.path());
        (dir, index)
    }

    fn names(results: Vec<&IndexEntry>) -> Vec<String> {
        results.iter().map(|e| e.name.clone()).collect()
    }

    #[test]
    fn substring_and_exclude() {
        let (_dir, index) = sample_index();
        assert_eq!(
            names(index.search("report")),
            ["report-2026.pdf", "report-draft.pdf"]
        );
        assert_eq!(names(index.search("report !draft")), ["report-2026.pdf"]);
        assert_eq!(
            names(index.search("REPORT")),
            ["report-2026.pdf", "report-draft.pdf"]
        );
    }

    #[test]
    fn operators_ext_size_kind() {
        let (_dir, index) = sample_index();
        assert_eq!(
            names(index.search("ext:pdf")),
            ["report-2026.pdf", "report-draft.pdf"]
        );
        assert_eq!(names(index.search("ext:jpg;png")), ["cat.jpg", "dog.png"]);
        assert_eq!(
            names(index.search("size:>1kb file:")),
            ["cat.jpg", "report-2026.pdf"]
        );
        assert_eq!(
            names(index.search("size:100..3kb file:")),
            ["report-2026.pdf", "report-draft.pdf"]
        );
        assert!(names(index.search("folder:")).contains(&"empty-folder".to_string()));
        assert!(names(index.search("empty: file:")).contains(&"notes.txt".to_string()));
    }

    #[test]
    fn wildcard_or_and_path() {
        let (_dir, index) = sample_index();
        assert_eq!(
            names(index.search("*.pdf")),
            ["report-2026.pdf", "report-draft.pdf"]
        );
        assert_eq!(names(index.search("cat.*")), ["cat.jpg"]);
        assert_eq!(names(index.search("jpg|png")), ["cat.jpg", "dog.png"]);
        let in_downloads = names(index.search("/downloads/ file:"));
        assert_eq!(in_downloads, ["report-2026.pdf", "report-draft.pdf"]);
    }

    #[test]
    fn date_operators() {
        let (_dir, index) = sample_index();
        // Files were just created: dm:today matches, dm:<2000-01-01 doesn't.
        assert!(!index.search("dm:today file:").is_empty());
        assert!(index.search("dm:<2000-01-01").is_empty());
        assert!(!index.search("dm:>2000-01-01 file:").is_empty());
        assert!(!index.search("dm:2000-01-01..2999-01-01 file:").is_empty());
    }

    #[test]
    fn content_word_and_phrase() {
        let dir = TempDir::new("search-content");
        dir.write(
            "notes.md",
            b"The quick brown fox jumps over the lazy dog.\n",
        );
        dir.write(
            "code.rs",
            b"fn parseQueryString() { let snake_case_value = 1; }\n",
        );
        dir.write("other.txt", b"quick red fox, brown bear\n");
        let mut index = SearchIndex::new();
        index.add_tree(dir.path());
        assert_eq!(
            names(index.search("content:quick")),
            ["notes.md", "other.txt"]
        );
        assert_eq!(names(index.search("content:\"quick brown\"")), ["notes.md"]);
        assert_eq!(names(index.search("\"quick brown fox\"")), ["notes.md"]);
        // Phrase order matters; words alone do not make a phrase.
        assert!(index.search("content:\"brown quick\"").is_empty());
        // Camel-case and snake-case sub-words are findable.
        assert_eq!(names(index.search("content:query")), ["code.rs"]);
        assert_eq!(names(index.search("content:snake")), ["code.rs"]);
        assert_eq!(names(index.search("content:parsequerystring")), ["code.rs"]);
        // Content combines with name operators (AND).
        assert_eq!(names(index.search("ext:md content:fox")), ["notes.md"]);
        assert!(index.search("ext:txt content:\"quick brown\"").is_empty());
    }

    #[test]
    fn tokenize_and_snippet() {
        let tokens = content_tokens("Hello, XMLParser snake_case!");
        assert_eq!(tokens, ["hello", "xmlparser", "snake", "case"]);
        let text = format!(
            "{} needle in a haystack {}",
            "filler ".repeat(30),
            "more ".repeat(30)
        );
        let query = parse_query("content:\"needle in a haystack\"");
        let snippet = make_snippet(&text, &query.content_phrases()).unwrap();
        assert!(snippet.text.starts_with('…'));
        assert_eq!(
            &snippet.text[snippet.match_start..snippet.match_start + snippet.match_len],
            "needle in a haystack"
        );
        assert!(make_snippet("nothing here", &query.content_phrases()).is_none());
    }

    #[test]
    fn proof68_search_operator_hostile() {
        // Non-finite / overflowing sizes are invalid operators
        // (match nothing), never 0 or u64::MAX.
        assert_eq!(parse_size_value("inf"), None);
        assert_eq!(parse_size_value("nan"), None);
        assert_eq!(parse_size_value("1e999kb"), None);
        assert_eq!(parse_size_value("99999999999999999999tb"), None);
        assert_eq!(parse_size_value("+5kb"), None);
        assert_eq!(parse_size_value("1e3kb"), None);
        // Impossible calendar dates are not date filters.
        assert_eq!(parse_date_filter("2026-02-30"), None);
        assert_eq!(parse_date_filter("2026-99-99"), None);
        assert_eq!(parse_date_filter("0000-00-00"), None);
        assert_eq!(parse_date_filter(">>7d"), None);
        assert_eq!(parse_date_filter("><7d"), None);
        assert_eq!(parse_date_filter("+7d"), None);
        // Recognised operator with invalid value matches nothing
        // (Term::Never), not a substring search for the raw token.
        let entry = IndexEntry {
            name: "size:garbage dm:2026-99-99".into(),
            path: PathBuf::from("/tmp/size:garbage"),
            is_dir: false,
            size: 0,
            modified_unix: now_unix(),
            extension: String::new(),
        };
        assert!(!parse_query("size:garbage").matches(&entry));
        assert!(!parse_query("size:nan").matches(&entry));
        assert!(!parse_query("dm:2026-99-99").matches(&entry));
    }

    #[test]
    fn parse_size_units() {
        assert_eq!(parse_size_value("500"), Some(500));
        assert_eq!(parse_size_value("1kb"), Some(1024));
        assert_eq!(parse_size_value("1.5mb"), Some(1_572_864));
        assert_eq!(parse_size_value("2gb"), Some(2 * 1024 * 1024 * 1024));
        assert_eq!(parse_size_value("bogus"), None);
    }
    #[test]
    fn operator_aliases_path_name_kind_modified() {
        let (_dir, index) = sample_index();
        assert_eq!(
            names(index.search("path:downloads kind:file")),
            ["report-2026.pdf", "report-draft.pdf"]
        );
        assert_eq!(names(index.search("name:cat")), ["cat.jpg"]);
        assert_eq!(names(index.search("name:*.png")), ["dog.png"]);
        assert!(names(index.search("kind:folder")).contains(&"empty-folder".to_string()));
        assert!(index.search("kind:bogus").is_empty());
        // Relative modified windows: files were just created.
        assert!(!index.search("modified:today kind:file").is_empty());
        assert!(!index.search("modified:week kind:file").is_empty());
        assert!(!index.search("modified:7d kind:file").is_empty());
        assert!(!index.search("modified:<7d kind:file").is_empty());
        assert!(index.search("modified:>7d kind:file").is_empty());
        assert!(index.search("dm:>3650d").is_empty());
        let q = parse_query("report ext:pdf modified:week");
        assert!(q.has_operators());
        assert_eq!(q.name_terms(), ["report"]);
        assert!(!parse_query("report").has_operators());
    }

    #[test]
    fn search_filters_apply_preserve_free_text_and_round_trip() {
        let f = SearchFilters {
            kind: KindFilter::Files,
            file_type: TypeFilter::Documents,
            size: SizeBucket::Large,
            modified: ModifiedBucket::Week,
        };
        assert!(f.is_active());
        // Old structured terms are replaced; free text, content
        // phrases, excludes and OR groups survive verbatim.
        let q = f.apply_to_query("report ext:log size:>3mb content:\"exact phrase\" !draft a|b");
        assert_eq!(
            q,
            "report content:\"exact phrase\" !draft a|b file: ext:pdf;docx;xlsx;pptx;md;txt;odt;rtf size:>100mb dm:week"
        );
        assert_eq!(SearchFilters::from_query(&q), f);
        // Idempotent, and clearing removes only structured terms.
        assert_eq!(f.apply_to_query(&q), q);
        assert_eq!(
            SearchFilters::default().apply_to_query(&q),
            "report content:\"exact phrase\" !draft a|b"
        );
        assert!(!SearchFilters::default().is_active());
        // Hand-typed non-bucket terms read back as Any for that facet.
        let hand = SearchFilters::from_query("ext:log size:>3mb dm:2026-01-01");
        assert_eq!(hand, SearchFilters::default());
    }

    #[test]
    fn modified_buckets_match_trailing_windows() {
        let now = now_unix();
        let entry = |modified_unix: i64| IndexEntry {
            name: "a.txt".into(),
            path: PathBuf::from("/a.txt"),
            is_dir: false,
            size: 1,
            modified_unix,
            extension: "txt".into(),
        };
        assert!(parse_query("dm:week").matches(&entry(now)));
        assert!(parse_query("dm:week").matches(&entry(now - 5 * 86_400)));
        assert!(!parse_query("dm:week").matches(&entry(now - 20 * 86_400)));
        assert!(parse_query("dm:month").matches(&entry(now - 20 * 86_400)));
        assert!(!parse_query("dm:month").matches(&entry(now - 90 * 86_400)));
        assert!(parse_query("dm:year").matches(&entry(now - 90 * 86_400)));
        assert!(!parse_query("dm:year").matches(&entry(now - 800 * 86_400)));
        // Future-dated files are outside every trailing window.
        assert!(!parse_query("dm:week").matches(&entry(now + 3 * 86_400)));
    }

    #[test]
    fn add_tree_capped_and_search_bounded_report_truncation() {
        let dir = crate::entry::testutil::TempDir::new("searchcap");
        for n in 0..5 {
            dir.write(&format!("f{n}.txt"), b"needle haystack");
        }
        let mut index = SearchIndex::new();
        let (added, truncated) = index.add_tree_capped(dir.path(), 3);
        assert_eq!(added, 3);
        assert!(truncated);
        let mut full = SearchIndex::new();
        let (added, truncated) = full.add_tree_capped(dir.path(), usize::MAX);
        assert_eq!(added, 5);
        assert!(!truncated);
        let (results, truncated) = full.search_bounded("content:needle", 2, usize::MAX);
        assert_eq!(results.len(), 2);
        assert!(truncated);
        let (results, truncated) = full.search_bounded("content:needle", usize::MAX, 2);
        assert!(results.len() <= 2);
        assert!(truncated);
        let (results, truncated) = full.search_bounded("content:needle", usize::MAX, usize::MAX);
        assert_eq!(results.len(), 5);
        assert!(!truncated);
    }

    #[cfg(unix)]
    #[test]
    fn add_tree_does_not_follow_dir_links_and_indexes_broken_links() {
        use crate::entry::testutil::TempDir;
        let dir = TempDir::new("search-links");
        dir.write("root/real.txt", b"r");
        dir.write("outside/hidden.txt", b"h");
        // Link loop back to the root plus a link out of the tree:
        // neither may be walked (the loop previously recursed
        // until the entry cap, the outside link leaked entries).
        std::os::unix::fs::symlink(dir.path().join("root"), dir.path().join("root/loop")).unwrap();
        std::os::unix::fs::symlink(dir.path().join("outside"), dir.path().join("root/escape"))
            .unwrap();
        std::os::unix::fs::symlink("gone/target", dir.path().join("root/dangling.txt")).unwrap();
        let mut index = SearchIndex::new();
        let added = index.add_tree(&dir.path().join("root"));
        // real.txt, loop, escape, dangling.txt — links indexed by
        // name, targets not walked.
        assert_eq!(added, 4);
        assert_eq!(index.search("dangling").len(), 1, "broken link findable");
        assert!(index.search("hidden").is_empty(), "outside tree not leaked");
        assert!(index.search("loop").iter().all(|e| !e.is_dir));
    }

    fn entry(name: &str) -> IndexEntry {
        IndexEntry {
            name: name.into(),
            path: PathBuf::from(format!("/root/{name}")),
            is_dir: false,
            size: 2048,
            modified_unix: now_unix(),
            extension: name
                .rsplit_once('.')
                .map(|(_, e)| e.to_ascii_lowercase())
                .unwrap_or_default(),
        }
    }

    #[test]
    fn negation_applies_to_every_term_kind() {
        let pdf = entry("report.pdf");
        let txt = entry("report.txt");
        assert!(parse_query("report !ext:pdf").matches(&txt));
        assert!(!parse_query("report !ext:pdf").matches(&pdf));
        assert!(!parse_query("!*.pdf").matches(&pdf));
        assert!(parse_query("!*.pdf").matches(&txt));
        assert!(!parse_query("!name:report").matches(&txt));
        assert!(!parse_query("!path:root").matches(&txt));
        assert!(!parse_query("!size:>1kb").matches(&txt));
        assert!(!parse_query("!dm:today").matches(&txt));
        assert!(parse_query("!folder:").matches(&txt));
        assert!(!parse_query("!kind:file").matches(&txt));
        // Double negation is the plain term again.
        assert!(parse_query("!!report").matches(&txt));
        assert!(!parse_query("!!draft").matches(&txt));
        // Negated OR group, and OR of a negation.
        assert!(!parse_query("!(pdf|txt)").matches(&txt));
        assert!(parse_query("!(pdf|docx)").matches(&entry("notes.md")));
        assert!(parse_query("!draft|report").matches(&txt));
        // Negating an invalid operator stays invalid (no widening).
        assert!(!parse_query("!size:garbage").matches(&txt));
        assert!(!parse_query("!kind:bogus").matches(&txt));
    }

    #[test]
    fn empty_operator_values_match_nothing_not_everything() {
        let e = entry("report.pdf");
        for q in [
            "content:",
            "content:\"\"",
            "content:\"!!!\"",
            "\"\"",
            "\"!!!\"",
            "path:",
            "name:",
            "ext:",
            "ext:;",
            "kind:",
            "!",
            "report content:",
            "report !",
        ] {
            assert!(!parse_query(q).matches(&e), "query {q:?} must not widen");
            assert!(
                parse_query(q).content_phrases().is_empty(),
                "query {q:?} has no usable content phrase"
            );
        }
    }

    #[test]
    fn quoted_phrases_keep_pipes_and_survive_unterminated() {
        let dir = TempDir::new("search-pipe");
        dir.write("a.txt", b"alpha beta gamma\n");
        dir.write("b.txt", b"alpha gamma beta\n");
        let mut index = SearchIndex::new();
        index.add_tree(dir.path());
        // A pipe inside quotes is phrase text, not an OR split:
        // tokens are alpha,beta either way it tokenizes.
        assert_eq!(names(index.search("\"alpha|beta\"")), ["a.txt"]);
        assert_eq!(names(index.search("content:\"alpha|beta\"")), ["a.txt"]);
        // Unterminated quote: phrase runs to end of query.
        assert_eq!(names(index.search("\"alpha beta")), ["a.txt"]);
        assert_eq!(names(index.search("content:\"alpha beta")), ["a.txt"]);
        // Negated content excludes matching bodies (both have beta).
        assert!(index.search("ext:txt !content:beta").is_empty());
    }

    #[test]
    fn negated_content_excludes_only_matching_bodies() {
        let dir = TempDir::new("search-neg-content");
        dir.write("keep.txt", b"quarterly summary\n");
        dir.write("drop.txt", b"quarterly draft summary\n");
        dir.mkdir("folder");
        let mut index = SearchIndex::new();
        index.add_tree(dir.path());
        let got = names(index.search("!content:draft"));
        assert!(got.contains(&"keep.txt".to_string()), "{got:?}");
        assert!(!got.contains(&"drop.txt".to_string()), "{got:?}");
        assert!(got.contains(&"folder".to_string()), "dirs pass: {got:?}");
        assert_eq!(
            names(index.search("ext:txt !\"draft summary\"")),
            ["keep.txt"]
        );
        // Positive and negated content combine.
        assert_eq!(
            names(index.search("content:quarterly !content:draft")),
            ["keep.txt"]
        );
        // Content inside an OR group is not silently always-true.
        assert!(index.search("content:quarterly|zzz").is_empty());
    }

    #[test]
    fn unicode_case_folding_matches() {
        let e = entry("CAFÉ Menu.PDF");
        assert!(parse_query("café").matches(&e));
        assert!(parse_query("CAFÉ").matches(&e));
        assert!(parse_query("name:café").matches(&e));
        assert!(parse_query("!café").matches(&entry("other.txt")));
        assert!(!parse_query("!café").matches(&e));
        let dir = TempDir::new("search-unicode");
        dir.write("Résumé Final.txt", b"x");
        let mut index = SearchIndex::new();
        index.add_tree(dir.path());
        assert_eq!(names(index.search("RÉSUMÉ")), ["Résumé Final.txt"]);
    }

    #[test]
    fn wildcard_hostile_patterns_terminate() {
        // Classic exponential-backtracking shape for naive recursion.
        let name = format!("{}.txt", "a".repeat(120));
        let e = entry(&name);
        let pattern = format!("{}b", "*a".repeat(30));
        assert!(!parse_query(&pattern).matches(&e));
        let pattern = format!("{}*", "*a".repeat(30));
        assert!(parse_query(&pattern).matches(&e));
        // Star runs collapse; ? still counts one char.
        assert!(parse_query("***.txt").matches(&e));
        assert!(parse_query("?????.txt").matches(&entry("abcde.txt")));
        assert!(!parse_query("?????.txt").matches(&entry("abcd.txt")));
        // Very long pattern/name must not overflow the stack.
        let long = entry(&format!("{}.bin", "x".repeat(4000)));
        assert!(parse_query(&format!("{}*.bin", "x".repeat(2000))).matches(&long));
    }

    #[test]
    fn hostile_query_corpus_never_widens_or_panics() {
        let e = entry("report.pdf");
        // Reversed ranges match nothing.
        assert!(!parse_query("size:3kb..100").matches(&e));
        assert!(!parse_query("dm:2027-01-01..2026-01-01").matches(&e));
        // Term-count and term-length caps: excess invalidates the
        // query instead of silently dropping terms (which would
        // widen or narrow it without telling the user).
        let many = vec!["report"; 200].join(" ");
        assert!(!parse_query(&many).matches(&e));
        let long_term = "r".repeat(10_000);
        assert!(!parse_query(&long_term).matches(&e));
        // Junk shapes are inert.
        for q in [
            "|", "||", "a||b", "(", ")", "!()", "ext:..", "size:..", "dm:..", "size:>..",
        ] {
            let _ = parse_query(q).matches(&e);
        }
        assert!(parse_query("report|draft").matches(&e));
        assert!(parse_query("|report").matches(&e));
        // Duplicate terms collapse (ranking must not double-count).
        assert_eq!(parse_query("report report ext:pdf ext:pdf").terms.len(), 2);
        assert_eq!(
            parse_query("content:fox content:fox")
                .content_phrases()
                .len(),
            1
        );
    }

    #[test]
    fn search_index_dedup_and_freshness() {
        let dir = TempDir::new("search-fresh");
        dir.write("a.txt", b"one");
        dir.write("sub/b.txt", b"two!");
        let mut index = SearchIndex::new();
        index.add_tree(dir.path());
        let len = index.len();
        // Re-adding the same tree replaces, never duplicates.
        index.add_tree(dir.path());
        assert_eq!(index.len(), len);
        assert_eq!(index.search("a.txt").len(), 1);
        // Changed file: refresh picks up new size.
        dir.write("a.txt", b"one two three four");
        let stats = index.refresh_tree(dir.path());
        assert_eq!(stats.removed, 0);
        assert!(stats.updated >= 1, "{stats:?}");
        assert_eq!(index.search("a.txt")[0].size, 18);
        // Deleted + renamed-away entries leave the index.
        fs::remove_file(dir.path().join("sub/b.txt")).unwrap();
        fs::rename(dir.path().join("a.txt"), dir.path().join("renamed.txt")).unwrap();
        let stats = index.refresh_tree(dir.path());
        assert_eq!(stats.removed, 2, "{stats:?}");
        assert!(index.search("a.txt").is_empty());
        assert!(index.search("b.txt").is_empty());
        assert_eq!(index.search("renamed.txt").len(), 1);
        // Entries outside the refreshed root are untouched.
        let mut other = entry("outside.txt");
        other.path = PathBuf::from("/elsewhere/outside.txt");
        index.add(other);
        index.refresh_tree(dir.path());
        assert_eq!(index.search("outside.txt").len(), 1);
        // Explicit removal.
        assert!(index.remove_path(Path::new("/elsewhere/outside.txt")));
        assert!(!index.remove_path(Path::new("/elsewhere/outside.txt")));
        assert_eq!(index.remove_subtree(&dir.path().join("sub")), 1);
    }
}
