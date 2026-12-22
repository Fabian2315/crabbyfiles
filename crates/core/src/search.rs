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
//! - `!draft` exclude term, `a|b` OR within one term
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

    pub fn add(&mut self, entry: IndexEntry) {
        self.entries.push(entry);
    }

    /// Index a folder tree recursively. Symlinked dirs are not followed.
    /// Returns the number of entries added.
    pub fn add_tree(&mut self, root: &Path) -> usize {
        self.add_tree_capped(root, usize::MAX).0
    }

    /// [`SearchIndex::add_tree`] with an entry cap: returns
    /// (added, truncated). A huge tree must not grow the in-memory
    /// index without bound; callers surface `truncated` honestly
    /// instead of presenting a partial index as complete.
    pub fn add_tree_capped(&mut self, root: &Path, max_entries: usize) -> (usize, bool) {
        let before = self.entries.len();
        let mut truncated = false;
        let mut stack = vec![root.to_path_buf()];
        'walk: while let Some(dir) = stack.pop() {
            let read = match fs::read_dir(&dir) {
                Ok(r) => r,
                Err(_) => continue,
            };
            for item in read.flatten() {
                if self.entries.len() - before >= max_entries {
                    truncated = true;
                    break 'walk;
                }
                // DirEntry::metadata follows symlinks, so the
                // old is_symlink check could never fire and a
                // symlinked folder (including a link loop) was
                // walked despite the documented no-follow rule.
                // Decide dir-ness from the link itself; use the
                // target only for a file link's size/date, and
                // still index a broken link by name.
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
                self.entries.push(IndexEntry {
                    name: item.file_name().to_string_lossy().into_owned(),
                    extension: path
                        .extension()
                        .map(|e| e.to_string_lossy().to_ascii_lowercase())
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
        (self.entries.len() - before, truncated)
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// Run a query; results sorted by name (natural order).
    pub fn search(&self, query_text: &str) -> Vec<&IndexEntry> {
        self.search_bounded(query_text, usize::MAX, usize::MAX).0
    }

    /// [`SearchIndex::search`] with result and content-scan caps:
    /// returns (results, truncated). `content:` phrases read file
    /// bodies, so an unbounded scan over a huge index is unbounded
    /// disk work; once `max_content_files` bodies have been read,
    /// remaining candidates are not content-checked and
    /// `truncated` says the answer may be incomplete.
    pub fn search_bounded(
        &self,
        query_text: &str,
        max_results: usize,
        max_content_files: usize,
    ) -> (Vec<&IndexEntry>, bool) {
        let query = parse_query(query_text);
        let phrases = query.content_phrases();
        let mut content_reads = 0usize;
        let mut truncated = false;
        let mut results: Vec<&IndexEntry> = Vec::new();
        for entry in self.entries.iter().filter(|e| query.matches(e)) {
            if !phrases.is_empty() {
                if entry.is_dir {
                    continue;
                }
                if content_reads >= max_content_files {
                    truncated = true;
                    continue;
                }
                content_reads += 1;
                if !read_text_file(&entry.path, MAX_CONTENT_BYTES)
                    .is_some_and(|text| text_matches_phrases(&text, &phrases))
                {
                    continue;
                }
            }
            results.push(entry);
        }
        results.sort_by(|a, b| crate::entry::natural_cmp(&a.name, &b.name));
        if results.len() > max_results {
            truncated = true;
            results.truncate(max_results);
        }
        (results, truncated)
    }
}

#[derive(Debug, Clone, PartialEq)]
enum Term {
    Substring(String),
    Wildcard(String),
    PathSubstring(String),
    Exclude(String),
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
        return Some(SizeFilter::Range(
            parse_size_value(lo)?,
            parse_size_value(hi)?,
        ));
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
        if is_date(lo) && is_date(hi) {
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

fn parse_term(raw: &str) -> Option<Term> {
    if raw.is_empty() {
        return None;
    }
    if let Some(rest) = raw.strip_prefix('!') {
        if !rest.is_empty() {
            return Some(Term::Exclude(rest.to_ascii_lowercase()));
        }
        return None;
    }
    if raw.contains('|') {
        let parts: Vec<Term> = raw.split('|').filter_map(parse_term).collect();
        if parts.len() > 1 {
            return Some(Term::Or(parts));
        }
        return parts.into_iter().next();
    }
    let lower = raw.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix("content:") {
        let phrase = rest.trim_matches('"');
        let tokens = content_tokens(phrase);
        if !tokens.is_empty() {
            return Some(Term::Content(tokens));
        }
        return None;
    }
    if lower.len() >= 2 && lower.starts_with('"') && lower.ends_with('"') {
        let tokens = content_tokens(&lower[1..lower.len() - 1]);
        if !tokens.is_empty() {
            return Some(Term::Content(tokens));
        }
        return None;
    }
    if let Some(exts) = lower.strip_prefix("ext:") {
        return Some(Term::Ext(
            exts.split(';')
                .map(|e| e.trim_start_matches('.').to_string())
                .filter(|e| !e.is_empty())
                .collect(),
        ));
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
        let path = path.trim_matches('"').replace('\\', "/");
        if !path.is_empty() {
            return Some(Term::PathSubstring(path));
        }
        return None;
    }
    if let Some(name) = lower.strip_prefix("name:") {
        let name = name.trim_matches('"');
        if name.is_empty() {
            return None;
        }
        return Some(if name.contains('*') || name.contains('?') {
            Term::Wildcard(name.to_string())
        } else {
            Term::Substring(name.to_string())
        });
    }
    if let Some(kind) = lower.strip_prefix("kind:") {
        return match kind {
            "file" | "files" => Some(Term::FilesOnly),
            "folder" | "folders" | "dir" | "directory" => Some(Term::FoldersOnly),
            _ => Some(Term::Never),
        };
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
        return Some(Term::Wildcard(lower));
    }
    Some(Term::Substring(lower))
}

pub fn parse_query(text: &str) -> Query {
    // Split on whitespace, keeping "quoted phrases" (possibly after
    // an operator prefix like content:) in one token.
    let mut raw_terms: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    for c in text.chars() {
        match c {
            '"' => {
                in_quotes = !in_quotes;
                current.push(c);
            }
            c if c.is_whitespace() && !in_quotes => {
                if !current.is_empty() {
                    raw_terms.push(std::mem::take(&mut current));
                }
            }
            c => current.push(c),
        }
    }
    if !current.is_empty() {
        raw_terms.push(current);
    }
    Query {
        terms: raw_terms.iter().filter_map(|t| parse_term(t)).collect(),
    }
}

/// Wildcard match: `*` = any run, `?` = single char. Case-insensitive
/// (inputs are lowercased by the caller).
fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    wildcard_match_inner(&p, &t)
}

fn wildcard_match_inner(p: &[char], t: &[char]) -> bool {
    if p.is_empty() {
        return t.is_empty();
    }
    match p[0] {
        '*' => {
            for skip in 0..=t.len() {
                if wildcard_match_inner(&p[1..], &t[skip..]) {
                    return true;
                }
            }
            false
        }
        '?' => !t.is_empty() && wildcard_match_inner(&p[1..], &t[1..]),
        c => !t.is_empty() && t[0] == c && wildcard_match_inner(&p[1..], &t[1..]),
    }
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
        let name_lower = entry.name.to_ascii_lowercase();
        match self {
            Term::Substring(s) => name_lower.contains(s),
            Term::Wildcard(p) => wildcard_match(p, &name_lower),
            Term::PathSubstring(s) => entry
                .path
                .to_string_lossy()
                .to_ascii_lowercase()
                .replace('\\', "/")
                .contains(s),
            Term::Exclude(s) => !name_lower.contains(s),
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

    /// The `content:` phrases in this query (token sequences, AND
    /// semantics). Empty when the query has no content terms.
    /// Plain name terms (substring/wildcard, incl. `name:`), for
    /// relevance ranking. Operator/content terms are filters and
    /// are not returned.
    pub(crate) fn name_terms(&self) -> Vec<&str> {
        self.terms
            .iter()
            .filter_map(|t| match t {
                Term::Substring(s) | Term::Wildcard(s) => Some(s.as_str()),
                _ => None,
            })
            .collect()
    }

    /// True when any term is an operator filter (`ext:`, `size:`,
    /// `modified:`/`dm:`, `path:`, `kind:`, `content:`, ...)
    /// rather than a plain name term.
    pub fn has_operators(&self) -> bool {
        self.terms
            .iter()
            .any(|t| !matches!(t, Term::Substring(_) | Term::Wildcard(_)))
    }

    pub fn content_phrases(&self) -> Vec<&[String]> {
        self.terms
            .iter()
            .filter_map(|t| match t {
                Term::Content(tokens) => Some(tokens.as_slice()),
                _ => None,
            })
            .collect()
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
fn split_query_terms(text: &str) -> Vec<String> {
    let mut terms = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    for c in text.chars() {
        match c {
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
}
