//! Browser Leap-12: history/bookmarks import-export planner.
//!
//! The library already stores history/bookmarks and reads and
//! writes the Netscape bookmark format (`library`). This module
//! is the planning layer above it, mirroring the session
//! snapshot (`restore`) and tab-lifecycle (`memory_saver`)
//! planners: a dry-run plan is computed first -- format
//! detection, per-item add/update/merge/skip/reject actions,
//! folder-tree merge, conflict resolution, bounded counts and
//! a report -- and only then applied, with every URL
//! re-validated at apply time so a hand-built or tampered plan
//! cannot smuggle anything past the store gates.
//!
//! Formats understood on import:
//! - Netscape bookmark HTML (Chrome/Firefox/Safari exports),
//!   via the same hostile-input-safe parser as live import.
//! - JSON: the Crabby library export written here, Chrome's
//!   `Bookmarks` file (`roots.bookmark_bar/other/synced`),
//!   Firefox JSON bookmark backups
//!   (`text/x-moz-place-container` trees), and generic
//!   `[{url,title,folder,...}]` / `{bookmarks:[...],
//!   history:[...]}` shapes. The JSON reader is an own bounded
//!   recursive-descent parser (depth/node caps, no deps).
//!
//! URL sanitisation is enforced here, not left to callers:
//! - `javascript:`/`data:`/`vbscript:` and other non-storable
//!   schemes are rejected. A `javascript:` bookmarklet is
//!   planned only as a gated, never-applied item when the
//!   policy explicitly opts in (`allow_bookmarklets`); the
//!   bookmark store itself still refuses script URLs, so a
//!   gated bookmarklet can be shown to the user but never
//!   planted as a click-to-run bookmark by this layer.
//! - Credentials in a URL authority are stripped by the URL
//!   parser and counted in the report; they never reach the
//!   plan's stored URL.
//! - Differing duplicate JSON keys refuse the whole file
//!   (readers disagree first- vs last-wins); strict JSON
//!   number grammar; fractional dates/counts never truncate.
//! - Control and bidi-format characters anywhere in a URL
//!   (other than the tab/newline the WHATWG preprocessor
//!   removes) reject the item: a URL that needs invisible
//!   characters to spell its scheme or host is hostile.
//! - Titles and folder segments go through the display-text
//!   cleaner (control/bidi stripped, length capped); folder
//!   depth, segment length and total path length are bounded.
//!
//! Plan rows are capped, but actionable add/update rows are
//! never evicted by reject/skip rows, so the report's counts
//! are what apply can actually do; apply likewise counts
//! only rows it verifiably stored. Folder paths are capped
//! at the bookmark store's joined-folder limit.
//!
//! Dedupe is by canonical URL: scheme/host lowercased, default
//! ports and host trailing dots removed, dot segments
//! resolved, percent-encoding case-normalized (unreserved
//! bytes decoded), query parameters sorted for the dedupe key
//! and the fragment excluded from the key (kept in the stored
//! URL). `www.` is *not* stripped: it is a different origin.
//!
//! Honest limits: this is the planner + apply + render layer.
//! The GUI still has to pick files, show the dry-run report,
//! and ask before applying. IDNA/punycode conversion is not
//! done (unicode hosts stay as typed, as elsewhere in the
//! crate). No telemetry: plans and reports never leave the
//! device, and report rows for rejected items carry a reason
//! code, never the hostile URL text.

use crate::library::{
    clean_display_text, html_escape, parse_netscape_links, storable_url, Bookmark, Bookmarks,
    History, HistoryEntry, MAX_BOOKMARKS, MAX_IMPORT_BYTES, MAX_TITLE_CHARS, MAX_URL_BYTES,
};
use std::collections::BTreeMap;

/// Hard cap on planned add/update/merge actions in one import,
/// whatever the policy asks for.
pub const MAX_IMPORT_PLAN_ITEMS: usize = 10_000;
/// Hard cap on folders one import may create.
pub const MAX_IMPORT_FOLDERS: usize = 2_000;
/// Deepest folder path an import/export keeps; deeper paths
/// are truncated to this depth and counted.
pub const MAX_FOLDER_DEPTH: usize = 16;
/// Per-segment folder name cap, in chars.
pub const MAX_FOLDER_SEGMENT_CHARS: usize = 128;
/// Whole joined folder path cap, in chars. Matches the
/// bookmark store's folder cap (`library` cleans the joined
/// folder to 128 chars): a longer planned path would be
/// stored silently truncated to a different folder than the
/// dry-run report showed.
pub const MAX_FOLDER_PATH_CHARS: usize = 128;
/// JSON nesting cap for the import reader.
pub const MAX_JSON_DEPTH: usize = 64;
/// JSON value-node cap for the import reader.
pub const MAX_JSON_NODES: usize = 250_000;
/// Default export byte budget (the rendered file).
pub const MAX_EXPORT_BYTES: usize = 16 * 1024 * 1024;
/// 2100-01-01: imported dates past this are corrupt, not dates.
const MAX_IMPORT_DATE: u64 = 4_102_444_800;
/// Visit counts from an import file are clamped to this.
const MAX_VISIT_COUNT: u32 = 1_000_000;

/// A library import/export file format.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImportFormat {
    NetscapeHtml,
    Json,
    Unknown,
}

impl ImportFormat {
    pub fn name(self) -> &'static str {
        match self {
            ImportFormat::NetscapeHtml => "netscape_html",
            ImportFormat::Json => "json",
            ImportFormat::Unknown => "unknown",
        }
    }
}

/// Format detection result: the format plus a stable reason
/// code for the dry-run report ("netscape_doctype",
/// "json_bracket", "filename_hint", ...).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FormatDetection {
    pub format: ImportFormat,
    pub reason: &'static str,
}

fn contains_ci(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack.len() >= needle.len()
        && (0..=haystack.len() - needle.len())
            .any(|i| haystack[i..i + needle.len()].eq_ignore_ascii_case(needle))
}

/// Detect an import file's format from its contents, with an
/// optional filename hint used only when the contents are
/// inconclusive. Content always beats the filename: a `.json`
/// file full of Netscape HTML is planned as Netscape HTML.
pub fn detect_import_format(text: &str, filename_hint: Option<&str>) -> FormatDetection {
    let body = text.strip_prefix('\u{feff}').unwrap_or(text);
    let trimmed = body.trim_start();
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        return FormatDetection {
            format: ImportFormat::Json,
            reason: "json_bracket",
        };
    }
    let head = &body.as_bytes()[..body.len().min(8192)];
    if contains_ci(head, b"NETSCAPE-Bookmark-file") {
        return FormatDetection {
            format: ImportFormat::NetscapeHtml,
            reason: "netscape_doctype",
        };
    }
    if contains_ci(head, b"<dl")
        && (contains_ci(head, b"<dt><a")
            || contains_ci(head, b"<h3")
            || contains_ci(head, b"href="))
    {
        return FormatDetection {
            format: ImportFormat::NetscapeHtml,
            reason: "netscape_dl",
        };
    }
    if let Some(name) = filename_hint {
        let lower = name.to_ascii_lowercase();
        if lower.ends_with(".json") {
            return FormatDetection {
                format: ImportFormat::Json,
                reason: "filename_hint",
            };
        }
        if lower.ends_with(".html") || lower.ends_with(".htm") {
            return FormatDetection {
                format: ImportFormat::NetscapeHtml,
                reason: "filename_hint",
            };
        }
    }
    FormatDetection {
        format: ImportFormat::Unknown,
        reason: "unrecognized",
    }
}

/// Which library an import candidate belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum LibraryItemKind {
    Bookmark,
    History,
}

impl LibraryItemKind {
    pub fn name(self) -> &'static str {
        match self {
            LibraryItemKind::Bookmark => "bookmark",
            LibraryItemKind::History => "history",
        }
    }
}

/// Which libraries an import may touch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImportTarget {
    Bookmarks,
    History,
    Both,
}

impl ImportTarget {
    fn allows(self, kind: LibraryItemKind) -> bool {
        match self {
            ImportTarget::Both => true,
            ImportTarget::Bookmarks => kind == LibraryItemKind::Bookmark,
            ImportTarget::History => kind == LibraryItemKind::History,
        }
    }
}

/// What to do when an imported URL already exists in the
/// library (same canonical URL).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConflictPolicy {
    /// Keep the existing entry untouched.
    SkipExisting,
    /// Incoming title/folder (bookmarks) or visit data
    /// (history) replaces the existing entry's. An ungrouped
    /// incoming bookmark still never wipes an existing folder.
    Update,
    /// Merge metadata: bookmarks fill only empty title/folder,
    /// history sums visit counts and keeps the newest visit.
    /// The default; re-importing the same file is a no-op.
    MergeMetadata,
}

/// How imported folder paths merge into the existing tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FolderMergePolicy {
    /// Merge by canonical path, case-insensitively, keeping
    /// the existing tree's casing for folders that exist.
    MergeByPath,
    /// Drop all folders; everything lands at the root.
    Flatten,
    /// Nest the whole import under one root folder.
    PrefixRoot(String),
}

/// Which of several in-file duplicates of one canonical URL
/// wins.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IntraDedupe {
    First,
    /// The candidate with the most metadata (real title,
    /// deeper folder, more visits, newer date) wins; ties
    /// keep the earlier one. Deterministic.
    Richest,
}

/// Import planning policy. Every bound is clamped to the hard
/// caps above; a policy cannot widen them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportPolicy {
    pub target: ImportTarget,
    pub conflict: ConflictPolicy,
    pub folder_merge: FolderMergePolicy,
    pub dedupe: IntraDedupe,
    /// Cap on planned add/update/merge actions.
    pub max_items: usize,
    /// Cap on folders created.
    pub max_folders: usize,
    /// Folder depth kept (clamped to [`MAX_FOLDER_DEPTH`]).
    pub max_depth: usize,
    pub allow_file_urls: bool,
    /// `crabby://` internal pages (bookmarks only).
    pub allow_internal_urls: bool,
    /// Explicit gate for `javascript:` bookmarklets. Even
    /// gated, they are planned as never-applied items; see the
    /// module docs. `data:` is never gated in.
    pub allow_bookmarklets: bool,
    /// Drop candidates dated before this Unix time.
    pub since_unix: Option<u64>,
}

impl Default for ImportPolicy {
    fn default() -> Self {
        Self {
            target: ImportTarget::Both,
            conflict: ConflictPolicy::MergeMetadata,
            folder_merge: FolderMergePolicy::MergeByPath,
            dedupe: IntraDedupe::Richest,
            max_items: MAX_IMPORT_PLAN_ITEMS,
            max_folders: MAX_IMPORT_FOLDERS,
            max_depth: MAX_FOLDER_DEPTH,
            allow_file_urls: true,
            allow_internal_urls: true,
            allow_bookmarklets: false,
            since_unix: None,
        }
    }
}

impl ImportPolicy {
    fn clamped(&self) -> Self {
        let mut policy = self.clone();
        policy.max_items = policy.max_items.clamp(1, MAX_IMPORT_PLAN_ITEMS);
        policy.max_folders = policy.max_folders.min(MAX_IMPORT_FOLDERS);
        policy.max_depth = policy.max_depth.clamp(1, MAX_FOLDER_DEPTH);
        policy
    }
}

/// Why a candidate URL was refused. Stable codes for reports;
/// the hostile URL text itself is never carried in a plan row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UrlReject {
    Empty,
    TooLong,
    ControlOrBidi,
    UnsafeScheme,
    Malformed,
    FileNotAllowed,
    InternalNotAllowed,
}

impl UrlReject {
    pub fn name(self) -> &'static str {
        match self {
            UrlReject::Empty => "empty",
            UrlReject::TooLong => "too_long",
            UrlReject::ControlOrBidi => "control_or_bidi",
            UrlReject::UnsafeScheme => "unsafe_scheme",
            UrlReject::Malformed => "malformed",
            UrlReject::FileNotAllowed => "file_not_allowed",
            UrlReject::InternalNotAllowed => "internal_not_allowed",
        }
    }
}

/// A sanitized import URL: the stored form plus the canonical
/// dedupe key (fragment excluded, query sorted).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CanonicalUrl {
    pub url: String,
    pub dedupe_key: String,
    pub scheme: String,
    pub credentials_stripped: bool,
    pub is_bookmarklet: bool,
}

fn is_bidi_format(c: char) -> bool {
    // Same invisible-format set the display-text cleaner
    // strips (`library::clean_display_text`): a URL needing
    // any of these to spell itself is hostile, not storable.
    matches!(
        c,
        '\u{00ad}'
            | '\u{061c}'
            | '\u{180e}'
            | '\u{200b}'
            | '\u{200e}'
            | '\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{2069}'
            | '\u{feff}'
    )
}

/// Percent-encoding normalization for dedupe keys: hex digits
/// uppercased, percent-encoded unreserved bytes decoded
/// (`%7e` -> `~`). Reserved bytes stay encoded, so `%2f` never
/// becomes a path separator in the key.
fn normalize_percent(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && bytes[i + 1].is_ascii_hexdigit()
            && bytes[i + 2].is_ascii_hexdigit()
        {
            let hex = &text[i + 1..i + 3];
            if let Ok(byte) = u8::from_str_radix(hex, 16) {
                let c = byte as char;
                if c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_' | '~') {
                    out.push(c);
                } else {
                    out.push('%');
                    out.push_str(&hex.to_ascii_uppercase());
                }
                i += 3;
                continue;
            }
        }
        // Copy one UTF-8 char.
        let ch_len = text[i..].chars().next().map(char::len_utf8).unwrap_or(1);
        out.push_str(&text[i..i + ch_len]);
        i += ch_len;
    }
    out
}

/// Canonicalize and sanitize one import URL. See the module
/// docs for the rules; `kind` gates `crabby://` to bookmarks.
pub fn canonical_import_url(
    raw: &str,
    kind: LibraryItemKind,
    policy: &ImportPolicy,
) -> Result<CanonicalUrl, UrlReject> {
    if raw.len() > MAX_URL_BYTES {
        return Err(UrlReject::TooLong);
    }
    // Tab/newline/CR are removed by the WHATWG preprocessor
    // (so `java\tscript:` is seen as the scheme it is); every
    // other control or bidi-format character rejects outright.
    if raw
        .chars()
        .any(|c| (c.is_control() && !matches!(c, '\t' | '\n' | '\r')) || is_bidi_format(c))
    {
        return Err(UrlReject::ControlOrBidi);
    }
    let cleaned = crate::url::preprocess_url_input(raw);
    if cleaned.is_empty() {
        return Err(UrlReject::Empty);
    }
    let scheme = cleaned
        .split(':')
        .next()
        .filter(|s| {
            !s.is_empty()
                && s.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
                && s.chars()
                    .all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c))
        })
        .map(str::to_ascii_lowercase);
    let Some(scheme) = scheme else {
        return Err(UrlReject::Malformed);
    };
    if scheme == "javascript" {
        if policy.allow_bookmarklets && kind == LibraryItemKind::Bookmark {
            return Ok(CanonicalUrl {
                dedupe_key: format!("javascript:{}", &cleaned[scheme.len() + 1..]),
                url: cleaned,
                scheme,
                credentials_stripped: false,
                is_bookmarklet: true,
            });
        }
        return Err(UrlReject::UnsafeScheme);
    }
    if scheme == "crabby" {
        if kind != LibraryItemKind::Bookmark || !policy.allow_internal_urls {
            return Err(UrlReject::InternalNotAllowed);
        }
        return match storable_url(&cleaned, true) {
            Some(url) => Ok(CanonicalUrl {
                dedupe_key: url.clone(),
                url,
                scheme,
                credentials_stripped: false,
                is_bookmarklet: false,
            }),
            None => Err(UrlReject::Malformed),
        };
    }
    if !matches!(scheme.as_str(), "http" | "https" | "file") {
        return Err(UrlReject::UnsafeScheme);
    }
    if scheme == "file" && !policy.allow_file_urls {
        return Err(UrlReject::FileNotAllowed);
    }
    let parsed = crate::url::parse_absolute(&cleaned).ok_or(UrlReject::Malformed)?;
    // Credentials live in the authority, before the first
    // path/query/fragment delimiter after `://`.
    // Backslash spellings (`https:\\user@host`) parse with
    // the same authority (WHATWG), so detect credentials in
    // the normalized spelling too.
    let normalized = cleaned.replace('\\', "/");
    let authority = normalized
        .split_once("://")
        .map(|(_, rest)| rest.split(['/', '?', '#']).next().unwrap_or(""))
        .unwrap_or("");
    let credentials_stripped = authority.contains('@');
    let url = parsed.display();
    let mut dedupe_key = format!("{}{}", parsed.origin(), normalize_percent(&parsed.path));
    if let Some(query) = &parsed.query {
        let mut params: Vec<String> = query.split('&').map(normalize_percent).collect();
        params.sort();
        dedupe_key.push('?');
        dedupe_key.push_str(&params.join("&"));
    }
    Ok(CanonicalUrl {
        url,
        dedupe_key,
        scheme,
        credentials_stripped,
        is_bookmarklet: false,
    })
}

/// Canonicalize a folder path: each segment display-cleaned
/// (control/bidi stripped, whitespace collapsed, `.`/`..` and
/// empty segments dropped), depth and total length bounded.
/// Returns the path plus whether anything was truncated.
pub fn canonical_folder_path(segments: &[String], max_depth: usize) -> (Vec<String>, bool) {
    let max_depth = max_depth.clamp(1, MAX_FOLDER_DEPTH);
    let mut out: Vec<String> = Vec::new();
    let mut truncated = false;
    for segment in segments {
        let cleaned =
            clean_display_text(&segment.replace(['/', '\\'], " "), MAX_FOLDER_SEGMENT_CHARS);
        let collapsed = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
        if collapsed.is_empty() || collapsed.chars().all(|c| c == '.') {
            continue;
        }
        if out.len() >= max_depth {
            truncated = true;
            break;
        }
        out.push(collapsed);
    }
    while out.join("/").chars().count() > MAX_FOLDER_PATH_CHARS && out.len() > 1 {
        out.pop();
        truncated = true;
    }
    (out, truncated)
}

// ---------------- bounded JSON reader ----------------

#[derive(Clone, Debug, PartialEq)]
enum Json {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    fn get(&self, key: &str) -> Option<&Json> {
        match self {
            // Last duplicate key wins, like every JSON reader.
            Json::Obj(fields) => fields.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    fn as_str(&self) -> Option<&str> {
        match self {
            Json::Str(s) => Some(s),
            _ => None,
        }
    }
    fn as_arr(&self) -> Option<&[Json]> {
        match self {
            Json::Arr(items) => Some(items),
            _ => None,
        }
    }
    fn as_u64(&self) -> Option<u64> {
        match self {
            // Whole numbers only: a fractional date/count is
            // corrupt, never truncated into a plausible one.
            Json::Num(n)
                if n.is_finite() && *n >= 0.0 && n.fract() == 0.0 && *n <= u64::MAX as f64 =>
            {
                Some(*n as u64)
            }
            // Plain digit spellings only (Chrome string dates);
            // signed/padded forms are not epoch spellings.
            Json::Str(s) => {
                let t = s.trim();
                (!t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()))
                    .then(|| t.parse::<u64>().ok())
                    .flatten()
            }
            _ => None,
        }
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    nodes: usize,
}

impl<'a> JsonParser<'a> {
    fn parse(text: &'a str) -> Result<Json, String> {
        let mut parser = JsonParser {
            bytes: text.as_bytes(),
            pos: 0,
            nodes: 0,
        };
        let value = parser.value(0)?;
        parser.ws();
        if parser.pos != parser.bytes.len() {
            return Err("trailing data after JSON value".into());
        }
        Ok(value)
    }

    fn ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\n' | b'\r')
        {
            self.pos += 1;
        }
    }

    fn value(&mut self, depth: usize) -> Result<Json, String> {
        if depth > MAX_JSON_DEPTH {
            return Err("JSON nesting exceeds depth bound".into());
        }
        self.nodes += 1;
        if self.nodes > MAX_JSON_NODES {
            return Err("JSON node count exceeds bound".into());
        }
        self.ws();
        match self.bytes.get(self.pos) {
            Some(b'{') => {
                self.pos += 1;
                let mut fields = Vec::new();
                self.ws();
                if self.bytes.get(self.pos) == Some(&b'}') {
                    self.pos += 1;
                    return Ok(Json::Obj(fields));
                }
                loop {
                    self.ws();
                    let key = self.string()?;
                    self.ws();
                    if self.bytes.get(self.pos) != Some(&b':') {
                        return Err("expected ':' in JSON object".into());
                    }
                    self.pos += 1;
                    let value = self.value(depth + 1)?;
                    // A differing duplicate key is ambiguous
                    // (readers disagree first- vs last-wins, so
                    // a hostile file could show one URL and
                    // plant another): refuse the whole file.
                    // Same-value duplicates are harmless.
                    if let Some((_, prior)) = fields.iter().find(|(k, _)| *k == key) {
                        if *prior != value {
                            return Err("duplicate JSON key with differing values".into());
                        }
                    } else {
                        fields.push((key, value));
                    }
                    self.ws();
                    match self.bytes.get(self.pos) {
                        Some(b',') => self.pos += 1,
                        Some(b'}') => {
                            self.pos += 1;
                            return Ok(Json::Obj(fields));
                        }
                        _ => return Err("expected ',' or '}' in JSON object".into()),
                    }
                }
            }
            Some(b'[') => {
                self.pos += 1;
                let mut items = Vec::new();
                self.ws();
                if self.bytes.get(self.pos) == Some(&b']') {
                    self.pos += 1;
                    return Ok(Json::Arr(items));
                }
                loop {
                    items.push(self.value(depth + 1)?);
                    self.ws();
                    match self.bytes.get(self.pos) {
                        Some(b',') => self.pos += 1,
                        Some(b']') => {
                            self.pos += 1;
                            return Ok(Json::Arr(items));
                        }
                        _ => return Err("expected ',' or ']' in JSON array".into()),
                    }
                }
            }
            Some(b'"') => Ok(Json::Str(self.string()?)),
            Some(b't') => self.literal("true", Json::Bool(true)),
            Some(b'f') => self.literal("false", Json::Bool(false)),
            Some(b'n') => self.literal("null", Json::Null),
            Some(b'-' | b'0'..=b'9') => self.number(),
            _ => Err("unexpected character in JSON".into()),
        }
    }

    fn literal(&mut self, word: &str, value: Json) -> Result<Json, String> {
        if self.bytes[self.pos..].starts_with(word.as_bytes()) {
            self.pos += word.len();
            Ok(value)
        } else {
            Err("bad JSON literal".into())
        }
    }

    fn number(&mut self) -> Result<Json, String> {
        // Strict JSON number grammar:
        // -?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?
        // Lenient spellings (01, 1., -.5) are refused, not
        // guessed into dates/counts.
        let start = self.pos;
        if self.bytes.get(self.pos) == Some(&b'-') {
            self.pos += 1;
        }
        match self.bytes.get(self.pos) {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                while self.bytes.get(self.pos).is_some_and(u8::is_ascii_digit) {
                    self.pos += 1;
                }
            }
            _ => return Err("bad JSON number".into()),
        }
        if self.bytes.get(self.pos) == Some(&b'.') {
            self.pos += 1;
            if !self.bytes.get(self.pos).is_some_and(u8::is_ascii_digit) {
                return Err("bad JSON number".into());
            }
            while self.bytes.get(self.pos).is_some_and(u8::is_ascii_digit) {
                self.pos += 1;
            }
        }
        if matches!(self.bytes.get(self.pos), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.bytes.get(self.pos), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !self.bytes.get(self.pos).is_some_and(u8::is_ascii_digit) {
                return Err("bad JSON number".into());
            }
            while self.bytes.get(self.pos).is_some_and(u8::is_ascii_digit) {
                self.pos += 1;
            }
        }
        let text = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "bad JSON number".to_string())?;
        text.parse::<f64>()
            .ok()
            .filter(|n| n.is_finite())
            .map(Json::Num)
            .ok_or_else(|| "bad JSON number".to_string())
    }

    fn hex4(&mut self) -> Result<u32, String> {
        if self.pos + 4 > self.bytes.len() {
            return Err("truncated \\u escape".into());
        }
        let text = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
            .map_err(|_| "bad \\u escape".to_string())?;
        let value = u32::from_str_radix(text, 16).map_err(|_| "bad \\u escape".to_string())?;
        self.pos += 4;
        Ok(value)
    }

    fn string(&mut self) -> Result<String, String> {
        if self.bytes.get(self.pos) != Some(&b'"') {
            return Err("expected JSON string".into());
        }
        self.pos += 1;
        let mut out = String::new();
        loop {
            let Some(&byte) = self.bytes.get(self.pos) else {
                return Err("unterminated JSON string".into());
            };
            match byte {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let esc = *self.bytes.get(self.pos).ok_or("unterminated escape")?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let first = self.hex4()?;
                            if (0xd800..0xdc00).contains(&first) {
                                // High surrogate: a low one must follow.
                                if self.bytes.get(self.pos) == Some(&b'\\')
                                    && self.bytes.get(self.pos + 1) == Some(&b'u')
                                {
                                    self.pos += 2;
                                    let second = self.hex4()?;
                                    if (0xdc00..0xe000).contains(&second) {
                                        let c =
                                            0x10000 + ((first - 0xd800) << 10) + (second - 0xdc00);
                                        out.push(char::from_u32(c).ok_or("bad surrogate pair")?);
                                    } else {
                                        return Err("bad surrogate pair".into());
                                    }
                                } else {
                                    return Err("lone surrogate in JSON string".into());
                                }
                            } else if (0xdc00..0xe000).contains(&first) {
                                return Err("lone surrogate in JSON string".into());
                            } else {
                                out.push(char::from_u32(first).ok_or("bad \\u escape")?);
                            }
                        }
                        _ => return Err("bad JSON escape".into()),
                    }
                }
                0x00..=0x1f => return Err("raw control character in JSON string".into()),
                _ => {
                    // Copy one UTF-8 char (input is &str, so the
                    // bytes are already valid UTF-8).
                    let rest = std::str::from_utf8(&self.bytes[self.pos..])
                        .map_err(|_| "invalid UTF-8".to_string())?;
                    let c = rest.chars().next().ok_or("unterminated JSON string")?;
                    out.push(c);
                    self.pos += c.len_utf8();
                }
            }
        }
    }
}

/// Escape a string for JSON output.
pub fn json_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

// ---------------- candidates ----------------

#[derive(Clone, Debug)]
struct Candidate {
    kind: LibraryItemKind,
    url: String,
    title: String,
    folder: Vec<String>,
    added: Option<u64>,
    last_visited: Option<u64>,
    visit_count: u32,
}

/// Normalize an imported date of unknown unit/epoch to Unix
/// seconds. `chrome_epoch` dates are microseconds since
/// 1601-01-01; others may be seconds, milliseconds or
/// microseconds since the Unix epoch.
fn import_date(value: Option<u64>, chrome_epoch: bool) -> Option<u64> {
    let mut t = value?;
    if chrome_epoch {
        const CHROME_EPOCH_OFFSET_MICROS: u64 = 11_644_473_600_000_000;
        t = t.checked_sub(CHROME_EPOCH_OFFSET_MICROS)? / 1_000_000;
    } else if t > 100_000_000_000_000 {
        t /= 1_000_000; // microseconds
    } else if t > 100_000_000_000 {
        t /= 1_000; // milliseconds
    }
    (t > 0 && t <= MAX_IMPORT_DATE).then_some(t)
}

fn folder_segments(node: &Json) -> Vec<String> {
    if let Some(path) = node.get("folder_path").and_then(Json::as_arr) {
        return path
            .iter()
            .filter_map(|s| s.as_str().map(str::to_string))
            .collect();
    }
    node.get("folder")
        .and_then(Json::as_str)
        .map(|f| f.split('/').map(str::to_string).collect())
        .unwrap_or_default()
}

fn json_item(node: &Json, kind: LibraryItemKind, folder: &[String]) -> Option<Candidate> {
    let url = node
        .get("url")
        .or_else(|| node.get("uri"))
        .or_else(|| node.get("href"))
        .and_then(Json::as_str)?;
    let title = node
        .get("title")
        .or_else(|| node.get("name"))
        .and_then(Json::as_str)
        .unwrap_or("")
        .to_string();
    let mut item_folder = folder.to_vec();
    item_folder.extend(folder_segments(node));
    let chrome_date = node.get("date_added").and_then(Json::as_u64);
    let added = import_date(chrome_date, true)
        .or_else(|| import_date(node.get("dateAdded").and_then(Json::as_u64), false))
        .or_else(|| import_date(node.get("added").and_then(Json::as_u64), false))
        .or_else(|| import_date(node.get("created").and_then(Json::as_u64), false));
    let last_visited = import_date(node.get("last_visited").and_then(Json::as_u64), false)
        .or_else(|| import_date(node.get("lastVisitTime").and_then(Json::as_u64), false))
        .or_else(|| import_date(node.get("lastModified").and_then(Json::as_u64), false));
    let visit_count = node
        .get("visit_count")
        .or_else(|| node.get("visitCount"))
        .and_then(Json::as_u64)
        .map(|n| n.min(MAX_VISIT_COUNT as u64) as u32)
        .unwrap_or(1)
        .max(1);
    // A generic item carrying visit data and no folder is a
    // history entry unless the caller pinned the kind through
    // a bookmarks/history array (folder may legitimately be
    // empty there, so only the generic path passes Both-style
    // hints via `kind` + this check on explicit fields).
    let kind = if kind == LibraryItemKind::Bookmark
        && node.get("folder").is_none()
        && node.get("folder_path").is_none()
        && (node.get("visit_count").is_some()
            || node.get("visitCount").is_some()
            || node.get("last_visited").is_some())
        && node.get("added").is_none()
        && node.get("date_added").is_none()
        && node.get("dateAdded").is_none()
    {
        LibraryItemKind::History
    } else {
        kind
    };
    Some(Candidate {
        kind,
        url: url.to_string(),
        title,
        folder: item_folder,
        added,
        last_visited,
        visit_count,
    })
}

/// Walk a Chrome/Firefox/generic folder tree node.
fn json_tree(node: &Json, folder: &[String], out: &mut Vec<Candidate>, depth: usize) {
    if depth > MAX_FOLDER_DEPTH + 8 || out.len() > MAX_JSON_NODES {
        return;
    }
    let node_type = node.get("type").and_then(Json::as_str).unwrap_or("");
    let children = node.get("children").and_then(Json::as_arr);
    let has_url = node.get("url").is_some() || node.get("uri").is_some();
    // A folder-typed node whose children are not an array is
    // not a folder; if it carries a URL it is that bookmark,
    // not silently dropped. A node with both a URL and real
    // children contributes both.
    let is_folder = children.is_some()
        && (node_type == "folder" || node_type.contains("container") || !has_url);
    if has_url && is_folder {
        if let Some(item) = json_item(node, LibraryItemKind::Bookmark, folder) {
            out.push(item);
        }
    }
    if is_folder {
        if let Some(children) = children {
            let name = node
                .get("name")
                .or_else(|| node.get("title"))
                .and_then(Json::as_str)
                .unwrap_or("");
            // Browser root containers are not user folders.
            let rootish = matches!(
                name,
                "" | "Bookmarks Bar"
                    | "Bookmarks Toolbar"
                    | "Other Bookmarks"
                    | "Mobile Bookmarks"
                    | "menu"
                    | "toolbar"
                    | "unfiled"
                    | "mobile"
            ) && (folder.is_empty() || depth == 0);
            let mut child_folder = folder.to_vec();
            if !rootish && !name.is_empty() {
                child_folder.push(name.to_string());
            }
            for child in children {
                json_tree(child, &child_folder, out, depth + 1);
            }
        }
        return;
    }
    if let Some(item) = json_item(node, LibraryItemKind::Bookmark, folder) {
        out.push(item);
    }
}

fn json_candidates(root: &Json) -> Vec<Candidate> {
    let mut out = Vec::new();
    match root {
        Json::Arr(items) => {
            for item in items {
                json_tree(item, &[], &mut out, 0);
            }
        }
        Json::Obj(_) => {
            let mut handled = false;
            if let Some(roots) = root.get("roots").filter(|r| matches!(r, Json::Obj(_))) {
                // Chrome Bookmarks file. A junk "roots" value
                // must not suppress the generic shapes below.
                handled = ["bookmark_bar", "other", "synced"]
                    .iter()
                    .any(|key| roots.get(key).is_some());
                for key in ["bookmark_bar", "other", "synced"] {
                    if let Some(node) = roots.get(key) {
                        let folder: &[String] = match key {
                            "other" => &["Other bookmarks".to_string()],
                            "synced" => &["Mobile bookmarks".to_string()],
                            _ => &[],
                        };
                        json_tree(node, folder, &mut out, 0);
                    }
                }
            }
            for (key, kind) in [
                ("bookmarks", LibraryItemKind::Bookmark),
                ("history", LibraryItemKind::History),
            ] {
                if let Some(items) = root.get(key).and_then(Json::as_arr) {
                    handled = true;
                    for item in items {
                        if kind == LibraryItemKind::History {
                            if let Some(mut candidate) = json_item(item, kind, &[]) {
                                candidate.kind = LibraryItemKind::History;
                                out.push(candidate);
                            }
                        } else {
                            json_tree(item, &[], &mut out, 0);
                        }
                    }
                }
            }
            if !handled {
                json_tree(root, &[], &mut out, 0);
            }
        }
        _ => {}
    }
    out
}

// ---------------- plan types ----------------

/// What the plan does with one candidate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImportAction {
    Add,
    /// Bookmark title/folder update or history merge/replace.
    Update,
    SkipDuplicate,
    SkipExisting,
    SkipOverLimit,
    SkipBeforeCutoff,
    SkipWrongTarget,
    /// A `javascript:` bookmarklet the policy explicitly
    /// gated in: shown in the report, never applied.
    GatedBookmarklet,
    Reject,
}

impl ImportAction {
    pub fn name(self) -> &'static str {
        match self {
            ImportAction::Add => "add",
            ImportAction::Update => "update",
            ImportAction::SkipDuplicate => "skip_duplicate",
            ImportAction::SkipExisting => "skip_existing",
            ImportAction::SkipOverLimit => "skip_over_limit",
            ImportAction::SkipBeforeCutoff => "skip_before_cutoff",
            ImportAction::SkipWrongTarget => "skip_wrong_target",
            ImportAction::GatedBookmarklet => "gated_bookmarklet",
            ImportAction::Reject => "reject",
        }
    }
}

/// One planned item. For `Reject` rows `url` is empty and
/// `reject` carries the reason code: hostile URL text never
/// enters the plan. For `Update` rows the fields are the
/// final merged values apply will write.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannedImport {
    pub kind: LibraryItemKind,
    pub action: ImportAction,
    pub title: String,
    pub url: String,
    pub folder_path: Vec<String>,
    pub added: Option<u64>,
    pub last_visited: Option<u64>,
    pub visit_count: u32,
    /// Existing bookmark id for bookmark updates.
    pub existing_id: Option<u64>,
    pub credentials_stripped: bool,
    pub reject: Option<UrlReject>,
}

impl PlannedImport {
    pub fn folder(&self) -> String {
        self.folder_path.join("/")
    }
}

/// Dry-run report: counts for every outcome, so the user can
/// approve an import knowing exactly what it will do.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImportReport {
    pub format: ImportFormat,
    pub detection_reason: &'static str,
    pub input_bytes: usize,
    pub total_candidates: usize,
    pub add_bookmarks: usize,
    pub update_bookmarks: usize,
    pub add_history: usize,
    pub update_history: usize,
    pub duplicates_in_import: usize,
    pub skipped_existing: usize,
    pub skipped_over_limit: usize,
    pub skipped_before_cutoff: usize,
    pub skipped_wrong_target: usize,
    pub rejected: usize,
    pub rejected_unsafe_scheme: usize,
    pub gated_bookmarklets: usize,
    pub credentials_stripped: usize,
    pub folders_to_create: usize,
    pub folders_merged: usize,
    pub folder_paths_truncated: usize,
    /// Plan rows were capped; counts above are still complete.
    pub rows_truncated: bool,
    pub parse_error: Option<String>,
}

impl Default for ImportFormat {
    fn default() -> Self {
        ImportFormat::Unknown
    }
}

impl ImportReport {
    /// One-line human summary for a confirmation dialog.
    pub fn summary(&self) -> String {
        if let Some(error) = &self.parse_error {
            return format!("Import not planned: {error}");
        }
        format!(
            "{} candidate(s): add {} bookmark(s) and {} history entr{}, update {} bookmark(s) and {} history entr{}, skip {} duplicate(s), {} existing, {} over limit; reject {} unsafe/invalid; create {} folder(s)",
            self.total_candidates,
            self.add_bookmarks,
            self.add_history,
            if self.add_history == 1 { "y" } else { "ies" },
            self.update_bookmarks,
            self.update_history,
            if self.update_history == 1 { "y" } else { "ies" },
            self.duplicates_in_import,
            self.skipped_existing,
            self.skipped_over_limit,
            self.rejected,
            self.folders_to_create,
        )
    }
}

/// A complete dry-run import plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportPlan {
    pub report: ImportReport,
    pub items: Vec<PlannedImport>,
    /// Folder paths (joined) the import would create, sorted.
    pub folders_to_create: Vec<String>,
}

/// Existing-folder casing map: lowercase joined prefix ->
/// existing joined prefix, for every prefix of every folder.
fn existing_folder_map(bookmarks: &Bookmarks) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for folder in bookmarks.folders() {
        let segments: Vec<&str> = folder.split('/').collect();
        for end in 1..=segments.len() {
            let prefix = segments[..end].join("/");
            map.entry(prefix.to_ascii_lowercase()).or_insert(prefix);
        }
    }
    map
}

/// Apply the folder-merge policy and existing-tree casing to
/// one candidate path. Returns the final path and whether it
/// merged into an existing folder.
fn merge_folder_path(
    candidate: &[String],
    policy: &ImportPolicy,
    existing: &BTreeMap<String, String>,
    first_seen: &mut BTreeMap<String, String>,
) -> (Vec<String>, bool) {
    let segments: Vec<String> = match &policy.folder_merge {
        FolderMergePolicy::Flatten => return (Vec::new(), false),
        FolderMergePolicy::MergeByPath => candidate.to_vec(),
        FolderMergePolicy::PrefixRoot(root) => {
            let mut with_root = vec![root.clone()];
            with_root.extend(candidate.iter().cloned());
            with_root
        }
    };
    let (path, _) = canonical_folder_path(&segments, policy.max_depth);
    if path.is_empty() {
        return (path, false);
    }
    // Re-case each prefix to the existing tree's (or the first
    // import spelling's) casing so "Work" and "work" merge.
    let mut out: Vec<String> = Vec::new();
    let mut merged = false;
    for segment in &path {
        let mut probe = out.clone();
        probe.push(segment.clone());
        let key = probe.join("/").to_ascii_lowercase();
        if let Some(existing_path) = existing.get(&key) {
            merged = true;
            out = existing_path.split('/').map(str::to_string).collect();
        } else if let Some(seen_path) = first_seen.get(&key) {
            out = seen_path.split('/').map(str::to_string).collect();
        } else {
            out = probe;
            first_seen.insert(key, out.join("/"));
        }
    }
    (out, merged)
}

fn richness(candidate: &Candidate, canonical: &CanonicalUrl) -> (usize, usize, u32, u64) {
    let title_score =
        if candidate.title.trim().is_empty() || candidate.title.trim() == canonical.url {
            0
        } else {
            candidate.title.chars().count().min(MAX_TITLE_CHARS)
        };
    (
        title_score,
        candidate.folder.len(),
        candidate.visit_count,
        candidate.last_visited.or(candidate.added).unwrap_or(0),
    )
}

/// Build a dry-run import plan. Pure: neither store is
/// mutated. `filename_hint` only breaks format-detection ties.
pub fn plan_import(
    text: &str,
    filename_hint: Option<&str>,
    bookmarks: &Bookmarks,
    history: &History,
    policy: &ImportPolicy,
    now: u64,
) -> ImportPlan {
    let policy = policy.clamped();
    let detection = detect_import_format(text, filename_hint);
    let mut report = ImportReport {
        format: detection.format,
        detection_reason: detection.reason,
        input_bytes: text.len(),
        ..ImportReport::default()
    };
    let fail = |report: ImportReport, error: String| ImportPlan {
        report: ImportReport {
            parse_error: Some(error),
            ..report
        },
        items: Vec::new(),
        folders_to_create: Vec::new(),
    };
    if text.len() > MAX_IMPORT_BYTES {
        return fail(
            report,
            format!("import file exceeds {} byte bound", MAX_IMPORT_BYTES),
        );
    }
    let candidates: Vec<Candidate> = match detection.format {
        ImportFormat::Unknown => {
            return fail(report, "unrecognized import format".into());
        }
        ImportFormat::NetscapeHtml => parse_netscape_links(text)
            .into_iter()
            .map(|link| {
                let kind = if policy.target == ImportTarget::History {
                    LibraryItemKind::History
                } else {
                    LibraryItemKind::Bookmark
                };
                Candidate {
                    kind,
                    url: link.url,
                    title: link.title,
                    folder: link
                        .folder
                        .split('/')
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                        .collect(),
                    added: link.added,
                    last_visited: link.added,
                    visit_count: 1,
                }
            })
            .collect(),
        ImportFormat::Json => {
            let body = text.strip_prefix('\u{feff}').unwrap_or(text);
            match JsonParser::parse(body) {
                Ok(root) => json_candidates(&root),
                Err(error) => return fail(report, error),
            }
        }
    };
    report.total_candidates = candidates.len();

    // Existing indexes by canonical dedupe key.
    // First stored entry wins a canonical-key collision
    // (query-order/fragment spellings of one URL can coexist
    // in the store): deterministic, never last-wins.
    let mut existing_bookmarks: BTreeMap<String, &Bookmark> = BTreeMap::new();
    for b in bookmarks.items() {
        if let Ok(c) = canonical_import_url(&b.url, LibraryItemKind::Bookmark, &policy) {
            existing_bookmarks.entry(c.dedupe_key).or_insert(b);
        }
    }
    let mut existing_history: BTreeMap<String, &HistoryEntry> = BTreeMap::new();
    for e in history.entries() {
        if let Ok(c) = canonical_import_url(&e.url, LibraryItemKind::History, &policy) {
            existing_history.entry(c.dedupe_key).or_insert(e);
        }
    }
    let existing_folders = existing_folder_map(bookmarks);
    let mut first_seen_folders: BTreeMap<String, String> = BTreeMap::new();

    let mut items: Vec<PlannedImport> = Vec::new();
    // Non-actionable rows (rejects, gated bookmarklets, skips)
    // are deferred behind actionable ones: a hostile file
    // front-loading the row cap with rejects must not evict
    // the adds/updates the report promises apply will do.
    let mut deferred: Vec<PlannedImport> = Vec::new();
    let mut push_row =
        |items: &mut Vec<PlannedImport>, deferred: &mut Vec<PlannedImport>, row: PlannedImport| {
            if matches!(row.action, ImportAction::Add | ImportAction::Update) {
                items.push(row);
            } else {
                deferred.push(row);
            }
        };

    // Pass 1: sanitize, dedupe within the file.
    struct Unique {
        candidate: Candidate,
        canonical: CanonicalUrl,
        folder_path: Vec<String>,
    }
    let mut uniques: Vec<Unique> = Vec::new();
    let mut unique_index: BTreeMap<(LibraryItemKind, String), usize> = BTreeMap::new();
    for candidate in candidates {
        if !policy.target.allows(candidate.kind) {
            report.skipped_wrong_target += 1;
            continue;
        }
        let dated = candidate.last_visited.or(candidate.added);
        if let (Some(since), Some(date)) = (policy.since_unix, dated) {
            if date < since {
                report.skipped_before_cutoff += 1;
                continue;
            }
        }
        let canonical = match canonical_import_url(&candidate.url, candidate.kind, &policy) {
            Ok(canonical) => canonical,
            Err(reject) => {
                report.rejected += 1;
                if reject == UrlReject::UnsafeScheme {
                    report.rejected_unsafe_scheme += 1;
                }
                push_row(
                    &mut items,
                    &mut deferred,
                    PlannedImport {
                        kind: candidate.kind,
                        action: ImportAction::Reject,
                        title: clean_display_text(&candidate.title, MAX_TITLE_CHARS),
                        url: String::new(),
                        folder_path: Vec::new(),
                        added: candidate.added,
                        last_visited: candidate.last_visited,
                        visit_count: candidate.visit_count,
                        existing_id: None,
                        credentials_stripped: false,
                        reject: Some(reject),
                    },
                );
                continue;
            }
        };
        if canonical.credentials_stripped {
            report.credentials_stripped += 1;
        }
        if canonical.is_bookmarklet {
            report.gated_bookmarklets += 1;
            push_row(
                &mut items,
                &mut deferred,
                PlannedImport {
                    kind: candidate.kind,
                    action: ImportAction::GatedBookmarklet,
                    title: clean_display_text(&candidate.title, MAX_TITLE_CHARS),
                    url: canonical.url.clone(),
                    folder_path: Vec::new(),
                    added: candidate.added,
                    last_visited: candidate.last_visited,
                    visit_count: candidate.visit_count,
                    existing_id: None,
                    credentials_stripped: false,
                    reject: None,
                },
            );
            continue;
        }
        let (folder_path, truncated) = canonical_folder_path(&candidate.folder, policy.max_depth);
        if truncated {
            report.folder_paths_truncated += 1;
        }
        let key = (candidate.kind, canonical.dedupe_key.clone());
        if let Some(&index) = unique_index.get(&key) {
            report.duplicates_in_import += 1;
            if policy.dedupe == IntraDedupe::Richest {
                let current = richness(&uniques[index].candidate, &uniques[index].canonical);
                if richness(&candidate, &canonical) > current {
                    uniques[index] = Unique {
                        candidate,
                        canonical,
                        folder_path,
                    };
                }
            }
            continue;
        }
        unique_index.insert(key, uniques.len());
        uniques.push(Unique {
            candidate,
            canonical,
            folder_path,
        });
    }

    // Pass 2: resolve against the existing library, folder
    // merge, and the action caps.
    let mut folders_to_create: Vec<String> = Vec::new();
    let mut planned_actions = 0usize;
    let mut planned_bookmark_adds = 0usize;
    let mut planned_history_adds = 0usize;
    let history_cap = if history.max_entries == 0 {
        5_000
    } else {
        history.max_entries
    };
    for unique in uniques {
        let Unique {
            candidate,
            canonical,
            folder_path,
        } = unique;
        let title = {
            let cleaned = clean_display_text(&candidate.title, MAX_TITLE_CHARS);
            if cleaned.is_empty() {
                canonical.url.clone()
            } else {
                cleaned
            }
        };
        let (folder_path, merged_folder) = if candidate.kind == LibraryItemKind::Bookmark {
            merge_folder_path(
                &folder_path,
                &policy,
                &existing_folders,
                &mut first_seen_folders,
            )
        } else {
            (Vec::new(), false)
        };
        if merged_folder {
            report.folders_merged += 1;
        }
        let mut row = PlannedImport {
            kind: candidate.kind,
            action: ImportAction::Add,
            title,
            url: canonical.url.clone(),
            folder_path,
            added: candidate.added.or(Some(now)),
            last_visited: candidate.last_visited.or(candidate.added).or(Some(now)),
            visit_count: candidate.visit_count.clamp(1, MAX_VISIT_COUNT),
            existing_id: None,
            credentials_stripped: canonical.credentials_stripped,
            reject: None,
        };
        match candidate.kind {
            LibraryItemKind::Bookmark => {
                if let Some(existing) = existing_bookmarks.get(&canonical.dedupe_key) {
                    row.existing_id = Some(existing.id);
                    match policy.conflict {
                        ConflictPolicy::SkipExisting => {
                            row.action = ImportAction::SkipExisting;
                            report.skipped_existing += 1;
                        }
                        ConflictPolicy::Update => {
                            if candidate.title.trim().is_empty() {
                                row.title = existing.title.clone();
                            }
                            if row.folder_path.is_empty() {
                                row.folder_path = existing
                                    .folder
                                    .split('/')
                                    .filter(|s| !s.is_empty())
                                    .map(str::to_string)
                                    .collect();
                            }
                            row.action = ImportAction::Update;
                        }
                        ConflictPolicy::MergeMetadata => {
                            let title_fills = (existing.title.is_empty()
                                || existing.title == existing.url)
                                && !candidate.title.trim().is_empty();
                            let folder_fills =
                                existing.folder.is_empty() && !row.folder_path.is_empty();
                            if !title_fills && !folder_fills {
                                row.action = ImportAction::SkipExisting;
                                report.skipped_existing += 1;
                            } else {
                                if !title_fills {
                                    row.title = existing.title.clone();
                                }
                                if !folder_fills {
                                    row.folder_path = existing
                                        .folder
                                        .split('/')
                                        .filter(|s| !s.is_empty())
                                        .map(str::to_string)
                                        .collect();
                                }
                                row.action = ImportAction::Update;
                            }
                        }
                    }
                }
            }
            LibraryItemKind::History => {
                if let Some(existing) = existing_history.get(&canonical.dedupe_key) {
                    match policy.conflict {
                        ConflictPolicy::SkipExisting => {
                            row.action = ImportAction::SkipExisting;
                            report.skipped_existing += 1;
                        }
                        ConflictPolicy::Update => {
                            row.action = ImportAction::Update;
                        }
                        ConflictPolicy::MergeMetadata => {
                            row.visit_count = existing
                                .visit_count
                                .saturating_add(row.visit_count)
                                .min(MAX_VISIT_COUNT);
                            let incoming_newer =
                                row.last_visited.unwrap_or(0) >= existing.last_visited;
                            row.last_visited =
                                Some(row.last_visited.unwrap_or(0).max(existing.last_visited));
                            if !incoming_newer || candidate.title.trim().is_empty() {
                                row.title = existing.title.clone();
                            }
                            row.action = ImportAction::Update;
                        }
                    }
                }
            }
        }
        if matches!(row.action, ImportAction::Add | ImportAction::Update) {
            let over_action_cap = planned_actions >= policy.max_items;
            let over_store_cap = match (row.kind, row.action) {
                (LibraryItemKind::Bookmark, ImportAction::Add) => {
                    bookmarks.len() + planned_bookmark_adds >= MAX_BOOKMARKS
                }
                (LibraryItemKind::History, ImportAction::Add) => {
                    history.len() + planned_history_adds >= history_cap
                }
                _ => false,
            };
            if over_action_cap || over_store_cap {
                row.action = ImportAction::SkipOverLimit;
                report.skipped_over_limit += 1;
            } else {
                planned_actions += 1;
                match (row.kind, row.action) {
                    (LibraryItemKind::Bookmark, ImportAction::Add) => {
                        planned_bookmark_adds += 1;
                        report.add_bookmarks += 1;
                    }
                    (LibraryItemKind::Bookmark, ImportAction::Update) => {
                        report.update_bookmarks += 1;
                    }
                    (LibraryItemKind::History, ImportAction::Add) => {
                        planned_history_adds += 1;
                        report.add_history += 1;
                    }
                    (LibraryItemKind::History, ImportAction::Update) => {
                        report.update_history += 1;
                    }
                    _ => {}
                }
                // Folder creation accounting, capped: a folder
                // over the cap flattens to its deepest prefix
                // that already exists or is being created.
                if row.kind == LibraryItemKind::Bookmark {
                    let mut kept: Vec<String> = Vec::new();
                    for segment in &row.folder_path {
                        let mut probe = kept.clone();
                        probe.push(segment.clone());
                        let joined = probe.join("/");
                        if existing_folders.contains_key(&joined.to_ascii_lowercase())
                            || folders_to_create.contains(&joined)
                        {
                            kept = probe;
                        } else if folders_to_create.len() < policy.max_folders {
                            folders_to_create.push(joined);
                            kept = probe;
                        } else {
                            break;
                        }
                    }
                    row.folder_path = kept;
                }
            }
        }
        push_row(&mut items, &mut deferred, row);
    }
    for row in deferred {
        if items.len() < MAX_IMPORT_PLAN_ITEMS {
            items.push(row);
        } else {
            report.rows_truncated = true;
        }
    }
    folders_to_create.sort();
    report.folders_to_create = folders_to_create.len();
    ImportPlan {
        report,
        items,
        folders_to_create,
    }
}

/// Outcome of applying a plan.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImportApplyReport {
    pub bookmarks_added: usize,
    pub bookmarks_updated: usize,
    pub history_added: usize,
    pub history_updated: usize,
    pub skipped: usize,
    /// Rows refused at apply time on re-validation (tampered
    /// plan, gated bookmarklets, store caps).
    pub rejected_on_apply: usize,
}

/// Apply a plan. Every URL is re-validated through the store
/// gate (`storable_url`) before it is written, so a tampered
/// plan cannot plant a script/data/credential URL. Gated
/// bookmarklets are counted, never stored.
pub fn apply_import_plan(
    plan: &ImportPlan,
    bookmarks: &mut Bookmarks,
    history: &mut History,
    now: u64,
) -> ImportApplyReport {
    let mut report = ImportApplyReport::default();
    // Absurd future dates in a hand-built/tampered plan are
    // refused, not stored (the planner already caps imported
    // dates; apply must not be the weaker gate).
    let date_cap = MAX_IMPORT_DATE.max(now);
    let mut history_rows: Vec<&PlannedImport> = Vec::new();
    for row in &plan.items {
        match row.action {
            ImportAction::Add | ImportAction::Update => {}
            ImportAction::GatedBookmarklet => {
                report.rejected_on_apply += 1;
                continue;
            }
            _ => {
                report.skipped += 1;
                continue;
            }
        }
        match row.kind {
            LibraryItemKind::Bookmark => {
                let Some(url) = storable_url(&row.url, true) else {
                    report.rejected_on_apply += 1;
                    continue;
                };
                if row.added.is_some_and(|added| added > date_cap) {
                    report.rejected_on_apply += 1;
                    continue;
                }
                // Re-canonicalize the folder so apply stores
                // exactly the path the plan/report named.
                let folder = canonical_folder_path(&row.folder_path, MAX_FOLDER_DEPTH)
                    .0
                    .join("/");
                if row.action == ImportAction::Add {
                    if bookmarks.add(&row.title, &url, &folder, row.added.unwrap_or(now)) {
                        report.bookmarks_added += 1;
                    } else if bookmarks.contains(&url) {
                        report.bookmarks_updated += 1;
                    } else {
                        report.rejected_on_apply += 1;
                    }
                } else {
                    let id = row
                        .existing_id
                        .filter(|id| bookmarks.items().iter().any(|b| b.id == *id))
                        .or_else(|| {
                            bookmarks
                                .items()
                                .iter()
                                .find(|b| b.url == url)
                                .map(|b| b.id)
                        });
                    match id {
                        Some(id) => {
                            // A title that cleans to nothing
                            // (format characters only) refuses
                            // the row whole: folder untouched,
                            // never counted as updated.
                            if !row.title.trim().is_empty() && !bookmarks.rename(id, &row.title) {
                                report.rejected_on_apply += 1;
                            } else if bookmarks.set_folder(id, &folder) {
                                report.bookmarks_updated += 1;
                            } else {
                                report.rejected_on_apply += 1;
                            }
                        }
                        None => report.rejected_on_apply += 1,
                    }
                }
            }
            LibraryItemKind::History => history_rows.push(row),
        }
    }
    if !history_rows.is_empty() {
        // Dedupe tampered-plan rows by stored URL (last wins)
        // and refuse absurd dates before merging.
        let mut by_url: BTreeMap<String, HistoryEntry> = BTreeMap::new();
        for row in history_rows {
            let Some(url) = storable_url(&row.url, false) else {
                report.rejected_on_apply += 1;
                continue;
            };
            if row.last_visited.is_some_and(|visited| visited > date_cap) {
                report.rejected_on_apply += 1;
                continue;
            }
            by_url.insert(
                url.clone(),
                HistoryEntry {
                    url,
                    title: clean_display_text(&row.title, MAX_TITLE_CHARS),
                    last_visited: row.last_visited.unwrap_or(now),
                    visit_count: row.visit_count.clamp(1, MAX_VISIT_COUNT),
                },
            );
        }
        let before: std::collections::BTreeSet<String> =
            history.entries().iter().map(|e| e.url.clone()).collect();
        let mut merged: Vec<HistoryEntry> = history
            .entries()
            .iter()
            .filter(|e| !by_url.contains_key(&e.url))
            .cloned()
            .collect();
        merged.extend(by_url.values().cloned());
        merged.sort_by(|a, b| b.last_visited.cmp(&a.last_visited).then(a.url.cmp(&b.url)));
        history.restore(merged);
        // Count only rows still present after the store cap:
        // a row truncated out by restore was not added.
        for url in by_url.keys() {
            if history.entries().iter().any(|e| &e.url == url) {
                if before.contains(url) {
                    report.history_updated += 1;
                } else {
                    report.history_added += 1;
                }
            } else {
                report.rejected_on_apply += 1;
            }
        }
    }
    report
}

// ---------------- export planning ----------------

/// Export file format.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExportFormat {
    NetscapeHtml,
    Json,
}

impl ExportFormat {
    pub fn name(self) -> &'static str {
        match self {
            ExportFormat::NetscapeHtml => "netscape_html",
            ExportFormat::Json => "json",
        }
    }
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "netscape_html" | "html" | "netscape" => Some(ExportFormat::NetscapeHtml),
            "json" => Some(ExportFormat::Json),
            _ => None,
        }
    }
}

/// Export planning policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportPolicy {
    pub format: ExportFormat,
    pub include_bookmarks: bool,
    pub include_history: bool,
    /// Netscape has no history concept: when true, history is
    /// written as links under a `History` folder; when false
    /// it is excluded and counted.
    pub history_as_folder: bool,
    /// Only bookmarks in this folder (or below it).
    pub folder_prefix: Option<String>,
    /// Only entries dated at/after this Unix time.
    pub since_unix: Option<u64>,
    pub max_items: usize,
    pub max_bytes: usize,
    /// Privacy: strip query strings from exported URLs.
    pub strip_query: bool,
    pub strip_fragment: bool,
}

impl Default for ExportPolicy {
    fn default() -> Self {
        Self {
            format: ExportFormat::NetscapeHtml,
            include_bookmarks: true,
            include_history: false,
            history_as_folder: false,
            folder_prefix: None,
            since_unix: None,
            max_items: MAX_IMPORT_PLAN_ITEMS + 5_000,
            max_bytes: MAX_EXPORT_BYTES,
            strip_query: false,
            strip_fragment: false,
        }
    }
}

/// Export dry-run counts.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExportReport {
    pub format: ExportFormat,
    pub bookmarks_included: usize,
    pub history_included: usize,
    pub excluded_unsafe: usize,
    pub excluded_filter: usize,
    pub excluded_over_limit: usize,
    pub duplicates_excluded: usize,
    pub credentials_stripped: usize,
    pub bytes: usize,
}

impl Default for ExportFormat {
    fn default() -> Self {
        ExportFormat::NetscapeHtml
    }
}

/// A planned export: report plus the rendered file. Rendering
/// is part of planning so the byte count is exact, and the
/// caller decides whether to write `content` anywhere.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportPlan {
    pub report: ExportReport,
    pub content: String,
}

struct ExportItem {
    kind: LibraryItemKind,
    title: String,
    url: String,
    folder_path: Vec<String>,
    date: u64,
    visit_count: u32,
}

fn export_url(
    raw: &str,
    kind: LibraryItemKind,
    policy: &ExportPolicy,
) -> Option<(String, String, bool)> {
    let import_policy = ImportPolicy::default();
    let canonical = canonical_import_url(raw, kind, &import_policy).ok()?;
    if canonical.is_bookmarklet {
        return None;
    }
    let mut url = canonical.url;
    // Split the fragment first: a '?' inside it is not a
    // query, and stripping the query must keep the fragment
    // unless that is stripped too.
    let (mut base, fragment) = match url.find('#') {
        Some(hash) => {
            let fragment = url[hash..].to_string();
            url.truncate(hash);
            (url, fragment)
        }
        None => (url, String::new()),
    };
    if policy.strip_query {
        if let Some(q) = base.find('?') {
            base.truncate(q);
        }
    }
    if !policy.strip_fragment {
        base.push_str(&fragment);
    }
    let url = base;
    // Dedupe on what will actually be written: two URLs
    // differing only by a stripped query/fragment are one
    // exported row, not duplicates in the file.
    let dedupe_key = if policy.strip_query || policy.strip_fragment {
        // Canonical key excludes the fragment; a kept fragment
        // still distinguishes exported rows.
        canonical_import_url(&url, kind, &import_policy)
            .map(|c| match url.split_once('#') {
                Some((_, fragment)) if !policy.strip_fragment => {
                    format!("{}#{fragment}", c.dedupe_key)
                }
                _ => c.dedupe_key,
            })
            .unwrap_or_else(|_| url.clone())
    } else {
        canonical.dedupe_key
    };
    Some((url, dedupe_key, canonical.credentials_stripped))
}

/// Plan (and render) an export. Stored URLs are re-sanitized:
/// a tampered store entry with a script/credential URL is
/// excluded or stripped, never written out. Ordering is
/// deterministic (folder, then title, then URL; history by
/// recency) so exports diff cleanly.
pub fn plan_export(
    bookmarks: &Bookmarks,
    history: &History,
    policy: &ExportPolicy,
    now: u64,
) -> ExportPlan {
    let mut report = ExportReport {
        format: policy.format,
        ..ExportReport::default()
    };
    let mut items: Vec<ExportItem> = Vec::new();
    let mut seen: BTreeMap<(LibraryItemKind, String), ()> = BTreeMap::new();
    let folder_prefix = policy
        .folder_prefix
        .as_ref()
        .map(|prefix| {
            canonical_folder_path(
                &prefix.split('/').map(str::to_string).collect::<Vec<_>>(),
                MAX_FOLDER_DEPTH,
            )
            .0
            .join("/")
            .to_ascii_lowercase()
        })
        // An empty prefix is no filter, not root-only.
        .filter(|prefix| !prefix.is_empty());

    if policy.include_bookmarks {
        let mut sorted: Vec<&Bookmark> = bookmarks.items().iter().collect();
        sorted.sort_by(|a, b| {
            a.folder
                .to_ascii_lowercase()
                .cmp(&b.folder.to_ascii_lowercase())
                .then(
                    a.title
                        .to_ascii_lowercase()
                        .cmp(&b.title.to_ascii_lowercase()),
                )
                .then(a.url.cmp(&b.url))
        });
        for bookmark in sorted {
            if let Some(prefix) = &folder_prefix {
                let folder = bookmark.folder.to_ascii_lowercase();
                if folder != *prefix && !folder.starts_with(&format!("{prefix}/")) {
                    report.excluded_filter += 1;
                    continue;
                }
            }
            if policy
                .since_unix
                .is_some_and(|since| bookmark.added < since)
            {
                report.excluded_filter += 1;
                continue;
            }
            let Some((url, key, stripped)) =
                export_url(&bookmark.url, LibraryItemKind::Bookmark, policy)
            else {
                report.excluded_unsafe += 1;
                continue;
            };
            if stripped {
                report.credentials_stripped += 1;
            }
            if seen.insert((LibraryItemKind::Bookmark, key), ()).is_some() {
                report.duplicates_excluded += 1;
                continue;
            }
            let (folder_path, _) = canonical_folder_path(
                &bookmark
                    .folder
                    .split('/')
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect::<Vec<_>>(),
                MAX_FOLDER_DEPTH,
            );
            items.push(ExportItem {
                kind: LibraryItemKind::Bookmark,
                title: clean_display_text(&bookmark.title, MAX_TITLE_CHARS),
                url,
                folder_path,
                date: bookmark.added,
                visit_count: 1,
            });
        }
    }
    if policy.include_history {
        if policy.format == ExportFormat::NetscapeHtml && !policy.history_as_folder {
            report.excluded_filter += history.len();
        } else {
            let mut sorted: Vec<&HistoryEntry> = history.entries().iter().collect();
            sorted.sort_by(|a, b| b.last_visited.cmp(&a.last_visited).then(a.url.cmp(&b.url)));
            for entry in sorted {
                if policy
                    .since_unix
                    .is_some_and(|since| entry.last_visited < since)
                {
                    report.excluded_filter += 1;
                    continue;
                }
                let Some((url, key, stripped)) =
                    export_url(&entry.url, LibraryItemKind::History, policy)
                else {
                    report.excluded_unsafe += 1;
                    continue;
                };
                if stripped {
                    report.credentials_stripped += 1;
                }
                if seen.insert((LibraryItemKind::History, key), ()).is_some() {
                    report.duplicates_excluded += 1;
                    continue;
                }
                items.push(ExportItem {
                    kind: LibraryItemKind::History,
                    title: clean_display_text(&entry.title, MAX_TITLE_CHARS),
                    url,
                    folder_path: if policy.format == ExportFormat::NetscapeHtml {
                        vec!["History".to_string()]
                    } else {
                        Vec::new()
                    },
                    date: entry.last_visited,
                    visit_count: entry.visit_count.max(1),
                });
            }
        }
    }

    // Item and byte budgets. The per-item estimate is an upper
    // bound on its rendered size (escaping included), so the
    // rendered file stays within max_bytes.
    let max_items = policy.max_items.min(MAX_IMPORT_PLAN_ITEMS + 5_000);
    let max_bytes = policy.max_bytes.min(MAX_EXPORT_BYTES);
    let mut kept: Vec<ExportItem> = Vec::new();
    let mut estimated = 512usize; // header/footer allowance
    for item in items {
        let estimate =
            (item.title.len() + item.url.len() + item.folder_path.join("/").len()) * 6 + 256;
        if kept.len() >= max_items || estimated + estimate > max_bytes {
            report.excluded_over_limit += 1;
            continue;
        }
        estimated += estimate;
        match item.kind {
            LibraryItemKind::Bookmark => report.bookmarks_included += 1,
            LibraryItemKind::History => report.history_included += 1,
        }
        kept.push(item);
    }

    let content = match policy.format {
        ExportFormat::NetscapeHtml => render_netscape(&kept),
        ExportFormat::Json => render_json(&kept, now),
    };
    report.bytes = content.len();
    ExportPlan { report, content }
}

#[derive(Default)]
struct FolderNode {
    children: BTreeMap<String, FolderNode>,
    items: Vec<usize>,
}

fn render_netscape(items: &[ExportItem]) -> String {
    let mut root = FolderNode::default();
    for (index, item) in items.iter().enumerate() {
        let mut node = &mut root;
        for segment in &item.folder_path {
            node = node.children.entry(segment.clone()).or_default();
        }
        node.items.push(index);
    }
    fn render_node(node: &FolderNode, items: &[ExportItem], depth: usize, out: &mut String) {
        let indent = "    ".repeat(depth + 1);
        for &index in &node.items {
            let item = &items[index];
            out.push_str(&format!(
                "{indent}<DT><A HREF=\"{}\" ADD_DATE=\"{}\">{}</A>\n",
                html_escape(&item.url),
                item.date,
                html_escape(&item.title),
            ));
        }
        for (name, child) in &node.children {
            out.push_str(&format!(
                "{indent}<DT><H3>{}</H3>\n{indent}<DL><p>\n",
                html_escape(name)
            ));
            render_node(child, items, depth + 1, out);
            out.push_str(&format!("{indent}</DL><p>\n"));
        }
    }
    let mut out = String::from(
        "<!DOCTYPE NETSCAPE-Bookmark-file-1>\n<META HTTP-EQUIV=\"Content-Type\" \
         CONTENT=\"text/html; charset=UTF-8\">\n<TITLE>Bookmarks</TITLE>\n\
         <H1>Bookmarks</H1>\n<DL><p>\n",
    );
    render_node(&root, items, 0, &mut out);
    out.push_str("</DL><p>\n");
    out
}

fn render_json(items: &[ExportItem], now: u64) -> String {
    let mut out = format!(
        "{{\n  \"format\": \"crabby-library\",\n  \"version\": 1,\n  \"exported_at\": {now},\n  \"bookmarks\": ["
    );
    let mut first = true;
    for item in items.iter().filter(|i| i.kind == LibraryItemKind::Bookmark) {
        if !first {
            out.push(',');
        }
        first = false;
        let folder: Vec<String> = item
            .folder_path
            .iter()
            .map(|s| format!("\"{}\"", json_escape(s)))
            .collect();
        out.push_str(&format!(
            "\n    {{\"title\": \"{}\", \"url\": \"{}\", \"folder_path\": [{}], \"added\": {}}}",
            json_escape(&item.title),
            json_escape(&item.url),
            folder.join(", "),
            item.date,
        ));
    }
    out.push_str("\n  ],\n  \"history\": [");
    let mut first = true;
    for item in items.iter().filter(|i| i.kind == LibraryItemKind::History) {
        if !first {
            out.push(',');
        }
        first = false;
        out.push_str(&format!(
            "\n    {{\"title\": \"{}\", \"url\": \"{}\", \"last_visited\": {}, \"visit_count\": {}}}",
            json_escape(&item.title),
            json_escape(&item.url),
            item.date,
            item.visit_count,
        ));
    }
    out.push_str("\n  ]\n}\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_700_000_000;

    fn empty() -> (Bookmarks, History) {
        (Bookmarks::new(), History::new())
    }

    #[test]
    fn format_detection_content_beats_filename() {
        assert_eq!(
            detect_import_format("<!DOCTYPE NETSCAPE-Bookmark-file-1>\n<DL>", Some("x.json"))
                .format,
            ImportFormat::NetscapeHtml
        );
        assert_eq!(
            detect_import_format("  {\"roots\":{}}", Some("x.html")).format,
            ImportFormat::Json
        );
        assert_eq!(
            detect_import_format("\u{feff}[1,2]", None).format,
            ImportFormat::Json
        );
        assert_eq!(
            detect_import_format("<DL><p><DT><A HREF=\"https://e.example\">x</A>", None).format,
            ImportFormat::NetscapeHtml
        );
        assert_eq!(
            detect_import_format("hello", Some("bookmarks.json")).reason,
            "filename_hint"
        );
        assert_eq!(
            detect_import_format("hello", None).format,
            ImportFormat::Unknown
        );
        assert_eq!(
            detect_import_format("<html><body>hi</body></html>", None).format,
            ImportFormat::Unknown
        );
    }

    #[test]
    fn canonical_url_sanitizes_and_dedupes() {
        let policy = ImportPolicy::default();
        let a = canonical_import_url(
            "HTTPS://User:Pass@Example.COM.:443/a/../b?y=2&x=1#frag",
            LibraryItemKind::Bookmark,
            &policy,
        )
        .unwrap();
        assert_eq!(a.url, "https://example.com/b?y=2&x=1#frag");
        assert!(a.credentials_stripped);
        let b = canonical_import_url(
            "https://example.com/b?x=1&y=2#other",
            LibraryItemKind::Bookmark,
            &policy,
        )
        .unwrap();
        assert_eq!(a.dedupe_key, b.dedupe_key);
        // Percent normalization: unreserved decoded, reserved kept.
        let c = canonical_import_url(
            "https://example.com/%7euser/%2f",
            LibraryItemKind::Bookmark,
            &policy,
        )
        .unwrap();
        assert!(c.dedupe_key.contains("/~user/%2F"), "{}", c.dedupe_key);
        // www is a different origin, not stripped.
        let www = canonical_import_url(
            "https://www.example.com/",
            LibraryItemKind::Bookmark,
            &policy,
        )
        .unwrap();
        let bare = canonical_import_url("https://example.com/", LibraryItemKind::Bookmark, &policy)
            .unwrap();
        assert_ne!(www.dedupe_key, bare.dedupe_key);
    }

    #[test]
    fn canonical_url_rejects_hostile_schemes_and_bidi() {
        let policy = ImportPolicy::default();
        for raw in [
            "javascript:alert(1)",
            "JaVaScRiPt:alert(1)",
            "java\tscript:alert(1)",
            "  javascript:alert(1)",
            "data:text/html,<script>1</script>",
            "vbscript:msgbox",
            "blob:https://example.com/id",
            "chrome://settings",
            "view-source:https://example.com",
            "ftp://example.com/file",
            "mailto:a@example.com",
        ] {
            assert_eq!(
                canonical_import_url(raw, LibraryItemKind::Bookmark, &policy),
                Err(UrlReject::UnsafeScheme),
                "{raw}"
            );
        }
        for raw in [
            "https://exa\u{202e}mple.com/",
            "https://example.com/\u{7}",
            "https://example.com/\u{2066}x",
        ] {
            assert_eq!(
                canonical_import_url(raw, LibraryItemKind::Bookmark, &policy),
                Err(UrlReject::ControlOrBidi),
                "{raw:?}"
            );
        }
        assert_eq!(
            canonical_import_url("", LibraryItemKind::Bookmark, &policy),
            Err(UrlReject::Empty)
        );
        assert_eq!(
            canonical_import_url("not a url", LibraryItemKind::Bookmark, &policy),
            Err(UrlReject::Malformed)
        );
        assert_eq!(
            canonical_import_url(
                &format!("https://example.com/{}", "a".repeat(MAX_URL_BYTES)),
                LibraryItemKind::Bookmark,
                &policy
            ),
            Err(UrlReject::TooLong)
        );
        // file/internal gates.
        let no_file = ImportPolicy {
            allow_file_urls: false,
            ..ImportPolicy::default()
        };
        assert_eq!(
            canonical_import_url("file:///tmp/x.html", LibraryItemKind::Bookmark, &no_file),
            Err(UrlReject::FileNotAllowed)
        );
        assert_eq!(
            canonical_import_url("crabby://settings", LibraryItemKind::History, &policy),
            Err(UrlReject::InternalNotAllowed)
        );
        assert!(
            canonical_import_url("crabby://settings", LibraryItemKind::Bookmark, &policy).is_ok()
        );
        // Bookmarklet gate: javascript only, bookmarks only.
        let gated = ImportPolicy {
            allow_bookmarklets: true,
            ..ImportPolicy::default()
        };
        let marklet =
            canonical_import_url("javascript:void(0)", LibraryItemKind::Bookmark, &gated).unwrap();
        assert!(marklet.is_bookmarklet);
        assert_eq!(
            canonical_import_url("data:text/html,hi", LibraryItemKind::Bookmark, &gated),
            Err(UrlReject::UnsafeScheme)
        );
        assert_eq!(
            canonical_import_url("javascript:void(0)", LibraryItemKind::History, &gated),
            Err(UrlReject::UnsafeScheme)
        );
    }

    #[test]
    fn netscape_plan_dry_run_counts_and_folders() {
        let (mut bookmarks, history) = empty();
        bookmarks.add("Existing", "https://example.com/a", "Work", NOW - 100);
        let html = r#"<!DOCTYPE NETSCAPE-Bookmark-file-1>
<DL><p>
    <DT><H3>work</H3>
    <DL><p>
        <DT><A HREF="https://example.com/a" ADD_DATE="1690000000">Existing New Title</A>
        <DT><A HREF="https://user:pass@news.example/story?b=2&a=1" ADD_DATE="1690000001">News</A>
        <DT><A HREF="https://news.example/story?a=1&b=2#frag">News duplicate</A>
        <DT><A HREF="javascript:alert(1)">Evil</A>
        <DT><H3>Deep</H3>
        <DL><p>
            <DT><A HREF="https://deep.example/">Deep</A>
        </DL><p>
    </DL><p>
    <DT><A HREF="data:text/html,hi">Data</A>
</DL><p>"#;
        let plan = plan_import(
            html,
            None,
            &bookmarks,
            &history,
            &ImportPolicy::default(),
            NOW,
        );
        assert_eq!(plan.report.format, ImportFormat::NetscapeHtml);
        assert_eq!(plan.report.total_candidates, 6);
        assert_eq!(plan.report.add_bookmarks, 2); // news + deep
        assert_eq!(plan.report.duplicates_in_import, 1);
        assert_eq!(plan.report.rejected, 2);
        assert_eq!(plan.report.rejected_unsafe_scheme, 2);
        assert_eq!(plan.report.credentials_stripped, 1);
        // "work" merges into existing "Work"; "Work/Deep" is new.
        assert_eq!(plan.folders_to_create, vec!["Work/Deep".to_string()]);
        assert!(plan.report.folders_merged >= 1);
        // Existing bookmark: merge policy fills nothing (title
        // and folder already set), so it is skipped.
        assert_eq!(plan.report.skipped_existing, 1);
        // Rejected rows carry no hostile URL text.
        assert!(plan
            .items
            .iter()
            .filter(|i| i.action == ImportAction::Reject)
            .all(|i| i.url.is_empty() && i.reject.is_some()));
        // Dry run mutated nothing.
        assert_eq!(bookmarks.len(), 1);
        let mut bookmarks = bookmarks;
        let mut history = history;
        let applied = apply_import_plan(&plan, &mut bookmarks, &mut history, NOW);
        assert_eq!(applied.bookmarks_added, 2);
        assert_eq!(bookmarks.len(), 3);
        // The richer duplicate (longer title) won the dedupe;
        // either way the credential spelling never stored.
        assert!(bookmarks
            .items()
            .iter()
            .any(|b| b.url.starts_with("https://news.example/story?") && b.folder == "Work"));
        assert!(bookmarks.items().iter().any(|b| b.folder == "Work/Deep"));
        assert!(!bookmarks
            .items()
            .iter()
            .any(|b| b.url.contains("pass") || b.url.starts_with("javascript:")));
    }

    #[test]
    fn conflict_policies_update_skip_merge() {
        let html = "<!DOCTYPE NETSCAPE-Bookmark-file-1><DL><p>\
            <DT><H3>New Folder</H3><DL><p>\
            <DT><A HREF=\"https://example.com/a\">New Title</A></DL><p></DL><p>";
        for (conflict, expect_title, expect_folder) in [
            (ConflictPolicy::SkipExisting, "Old", ""),
            (ConflictPolicy::Update, "New Title", "New Folder"),
            // Merge fills the empty folder but keeps the title.
            (ConflictPolicy::MergeMetadata, "Old", "New Folder"),
        ] {
            let (mut bookmarks, mut history) = empty();
            bookmarks.add("Old", "https://example.com/a", "", NOW - 10);
            let policy = ImportPolicy {
                conflict,
                ..ImportPolicy::default()
            };
            let plan = plan_import(html, None, &bookmarks, &history, &policy, NOW);
            apply_import_plan(&plan, &mut bookmarks, &mut history, NOW);
            let item = &bookmarks.items()[0];
            assert_eq!(item.title, expect_title, "{conflict:?}");
            assert_eq!(item.folder, expect_folder, "{conflict:?}");
        }
        // Re-import is a no-op under the default policy.
        let (mut bookmarks, mut history) = empty();
        let plan = plan_import(
            html,
            None,
            &bookmarks,
            &history,
            &ImportPolicy::default(),
            NOW,
        );
        apply_import_plan(&plan, &mut bookmarks, &mut history, NOW);
        let again = plan_import(
            html,
            None,
            &bookmarks,
            &history,
            &ImportPolicy::default(),
            NOW,
        );
        assert_eq!(again.report.add_bookmarks, 0);
        assert_eq!(again.report.skipped_existing, 1);
    }

    #[test]
    fn folder_merge_policies_and_depth_cap() {
        let deep = format!(
            "<!DOCTYPE NETSCAPE-Bookmark-file-1><DL><p>{}<DT><A HREF=\"https://e.example/\">x</A>{}</DL><p>",
            (0..30)
                .map(|i| format!("<DT><H3>F{i}</H3><DL><p>"))
                .collect::<String>(),
            "</DL><p>".repeat(30),
        );
        let (bookmarks, history) = empty();
        let plan = plan_import(
            &deep,
            None,
            &bookmarks,
            &history,
            &ImportPolicy::default(),
            NOW,
        );
        let row = plan
            .items
            .iter()
            .find(|i| i.action == ImportAction::Add)
            .unwrap();
        assert_eq!(row.folder_path.len(), MAX_FOLDER_DEPTH);
        assert_eq!(plan.report.folder_paths_truncated, 1);

        let html = "<!DOCTYPE NETSCAPE-Bookmark-file-1><DL><p><DT><H3>A</H3><DL><p>\
            <DT><A HREF=\"https://e.example/\">x</A></DL><p></DL><p>";
        for (merge, expect) in [
            (FolderMergePolicy::Flatten, ""),
            (
                FolderMergePolicy::PrefixRoot("Imported".into()),
                "Imported/A",
            ),
            (FolderMergePolicy::MergeByPath, "A"),
        ] {
            let policy = ImportPolicy {
                folder_merge: merge,
                ..ImportPolicy::default()
            };
            let plan = plan_import(html, None, &bookmarks, &history, &policy, NOW);
            assert_eq!(plan.items[0].folder(), expect);
        }
        // Hostile segments: dot segments and bidi are cleaned.
        let (path, _) = canonical_folder_path(
            &[
                "..".into(),
                "Wo\u{202e}rk".into(),
                "  spaced   out ".into(),
                ".".into(),
            ],
            MAX_FOLDER_DEPTH,
        );
        assert_eq!(path, vec!["Work".to_string(), "spaced out".to_string()]);
    }

    #[test]
    fn json_chrome_firefox_generic_and_crabby_shapes() {
        let (bookmarks, history) = empty();
        // Chrome: date_added is microseconds since 1601.
        let chrome = r#"{"roots":{"bookmark_bar":{"type":"folder","name":"Bookmarks Bar","children":[
            {"type":"url","name":"Bar","url":"https://bar.example/","date_added":"13350000000000000"},
            {"type":"folder","name":"Sub","children":[
                {"type":"url","name":"Sub Item","url":"https://sub.example/"}]}]},
            "other":{"type":"folder","name":"Other Bookmarks","children":[
                {"type":"url","name":"Other","url":"https://other.example/"}]}}}"#;
        let plan = plan_import(
            chrome,
            None,
            &bookmarks,
            &history,
            &ImportPolicy::default(),
            NOW,
        );
        assert_eq!(plan.report.add_bookmarks, 3, "{}", plan.report.summary());
        assert!(plan.items.iter().any(|i| i.folder() == "Other bookmarks"));
        assert!(plan.items.iter().any(|i| i.folder() == "Sub"));
        let bar = plan
            .items
            .iter()
            .find(|i| i.url == "https://bar.example/")
            .unwrap();
        assert_eq!(bar.added, Some(1_705_526_400));

        // Firefox JSON backup tree.
        let firefox = r#"{"type":"text/x-moz-place-container","title":"","children":[
            {"type":"text/x-moz-place-container","title":"toolbar","children":[
                {"type":"text/x-moz-place","title":"FF","uri":"https://ff.example/","dateAdded":1690000000000000}]},
            {"type":"text/x-moz-place","title":"Root","uri":"https://root.example/"}]}"#;
        let plan = plan_import(
            firefox,
            None,
            &bookmarks,
            &history,
            &ImportPolicy::default(),
            NOW,
        );
        assert_eq!(plan.report.add_bookmarks, 2, "{}", plan.report.summary());
        assert!(plan.items.iter().all(|i| i.folder().is_empty()));

        // Generic array: visit data means history.
        let generic = r#"[
            {"url":"https://a.example/","title":"A","folder":"F"},
            {"url":"https://b.example/","title":"B","visit_count":7,"last_visited":1699000000}
        ]"#;
        let plan = plan_import(
            generic,
            None,
            &bookmarks,
            &history,
            &ImportPolicy::default(),
            NOW,
        );
        assert_eq!(plan.report.add_bookmarks, 1);
        assert_eq!(plan.report.add_history, 1);
        // Target filter: bookmarks-only skips the history row.
        let policy = ImportPolicy {
            target: ImportTarget::Bookmarks,
            ..ImportPolicy::default()
        };
        let plan = plan_import(generic, None, &bookmarks, &history, &policy, NOW);
        assert_eq!(plan.report.add_history, 0);
        assert_eq!(plan.report.skipped_wrong_target, 1);
    }

    #[test]
    fn json_hostile_inputs_are_bounded_errors() {
        let (bookmarks, history) = empty();
        for bad in [
            "{",
            "[{\"url\":}]",
            "{\"a\":1} trailing",
            "[{\"url\":\"https://e.example/\",\"title\":\"\\ud800 lone\"}]",
            "[{\"url\":\"https://e.example/\",\"title\":\"bad\\xescape\"}]",
            "not json at all",
        ] {
            let plan = plan_import(
                bad,
                Some("x.json"),
                &bookmarks,
                &history,
                &ImportPolicy::default(),
                NOW,
            );
            assert!(plan.report.parse_error.is_some(), "{bad}");
            assert!(plan.items.is_empty());
        }
        // Depth bomb.
        let deep = format!("{}{}", "[".repeat(200), "]".repeat(200));
        let plan = plan_import(
            &deep,
            None,
            &bookmarks,
            &history,
            &ImportPolicy::default(),
            NOW,
        );
        assert!(plan.report.parse_error.is_some());
        // Surrogate pairs and escapes decode.
        let ok = r#"[{"url":"https://e.example/","title":"Crab \ud83e\udd80 \"quoted\""}]"#;
        let plan = plan_import(
            ok,
            None,
            &bookmarks,
            &history,
            &ImportPolicy::default(),
            NOW,
        );
        assert_eq!(plan.report.add_bookmarks, 1);
        assert!(plan.items[0].title.contains('\u{1f980}'));
    }

    #[test]
    fn history_import_merges_visits() {
        let (bookmarks, mut history) = empty();
        history.record("https://example.com/a", "Old", NOW - 1000);
        history.record("https://example.com/a", "Old", NOW - 900);
        let json = r#"{"history":[
            {"url":"https://example.com/a","title":"Newer","last_visited":1699999900,"visit_count":5},
            {"url":"https://example.com/b","title":"B","last_visited":1699998000,"visit_count":3},
            {"url":"javascript:alert(1)","title":"Evil","last_visited":1699998000,"visit_count":1}
        ]}"#;
        let plan = plan_import(
            json,
            None,
            &bookmarks,
            &history,
            &ImportPolicy::default(),
            NOW,
        );
        assert_eq!(plan.report.add_history, 1);
        assert_eq!(plan.report.update_history, 1);
        assert_eq!(plan.report.rejected, 1);
        let mut bookmarks = bookmarks;
        let applied = apply_import_plan(&plan, &mut bookmarks, &mut history, NOW);
        assert_eq!(applied.history_added, 1);
        assert_eq!(applied.history_updated, 1);
        let a = history
            .entries()
            .iter()
            .find(|e| e.url == "https://example.com/a")
            .unwrap();
        assert_eq!(a.visit_count, 7); // 2 existing + 5 imported
        assert_eq!(a.title, "Newer");
        assert_eq!(a.last_visited, 1_699_999_900);
    }

    #[test]
    fn import_caps_and_cutoff_and_bookmarklet_gate() {
        let (bookmarks, history) = empty();
        let many = format!(
            "[{}]",
            (0..50)
                .map(|i| format!("{{\"url\":\"https://s{i}.example/\",\"title\":\"S{i}\"}}"))
                .collect::<Vec<_>>()
                .join(",")
        );
        let policy = ImportPolicy {
            max_items: 10,
            ..ImportPolicy::default()
        };
        let plan = plan_import(&many, None, &bookmarks, &history, &policy, NOW);
        assert_eq!(plan.report.add_bookmarks, 10);
        assert_eq!(plan.report.skipped_over_limit, 40);

        let dated = r#"[{"url":"https://old.example/","title":"Old","added":1000},
                        {"url":"https://new.example/","title":"New","added":1699999000}]"#;
        let policy = ImportPolicy {
            since_unix: Some(1_600_000_000),
            ..ImportPolicy::default()
        };
        let plan = plan_import(dated, None, &bookmarks, &history, &policy, NOW);
        assert_eq!(plan.report.add_bookmarks, 1);
        assert_eq!(plan.report.skipped_before_cutoff, 1);

        // Gated bookmarklet: planned, reported, never applied.
        let html = "<!DOCTYPE NETSCAPE-Bookmark-file-1><DL><p>\
            <DT><A HREF=\"javascript:void(0)\">Marklet</A></DL><p>";
        let policy = ImportPolicy {
            allow_bookmarklets: true,
            ..ImportPolicy::default()
        };
        let plan = plan_import(html, None, &bookmarks, &history, &policy, NOW);
        assert_eq!(plan.report.gated_bookmarklets, 1);
        assert_eq!(plan.report.add_bookmarks, 0);
        let (mut bookmarks, mut history) = empty();
        let applied = apply_import_plan(&plan, &mut bookmarks, &mut history, NOW);
        assert_eq!(applied.rejected_on_apply, 1);
        assert!(bookmarks.is_empty());
    }

    #[test]
    fn tampered_plan_cannot_plant_unsafe_urls() {
        let plan = ImportPlan {
            report: ImportReport::default(),
            items: vec![
                PlannedImport {
                    kind: LibraryItemKind::Bookmark,
                    action: ImportAction::Add,
                    title: "Evil".into(),
                    url: "javascript:alert(1)".into(),
                    folder_path: vec![],
                    added: Some(NOW),
                    last_visited: None,
                    visit_count: 1,
                    existing_id: None,
                    credentials_stripped: false,
                    reject: None,
                },
                PlannedImport {
                    kind: LibraryItemKind::History,
                    action: ImportAction::Add,
                    title: "Creds".into(),
                    url: "https://user:pass@example.com/".into(),
                    folder_path: vec![],
                    added: None,
                    last_visited: Some(NOW),
                    visit_count: 1,
                    existing_id: None,
                    credentials_stripped: false,
                    reject: None,
                },
            ],
            folders_to_create: vec![],
        };
        let (mut bookmarks, mut history) = empty();
        let applied = apply_import_plan(&plan, &mut bookmarks, &mut history, NOW);
        assert_eq!(applied.rejected_on_apply, 1);
        assert!(bookmarks.is_empty());
        assert_eq!(history.entries()[0].url, "https://example.com/");
    }

    #[test]
    fn export_json_round_trips_and_netscape_nests() {
        let (mut bookmarks, mut history) = empty();
        bookmarks.add("Root", "https://root.example/", "", NOW - 10);
        bookmarks.add(
            "Nested",
            "https://nested.example/a?x=1",
            "Work/Deep",
            NOW - 5,
        );
        bookmarks.add("Work Item", "https://work.example/", "Work", NOW - 7);
        history.record("https://hist.example/", "Hist", NOW - 1);

        let policy = ExportPolicy {
            format: ExportFormat::Json,
            include_history: true,
            ..ExportPolicy::default()
        };
        let export = plan_export(&bookmarks, &history, &policy, NOW);
        assert_eq!(export.report.bookmarks_included, 3);
        assert_eq!(export.report.history_included, 1);
        assert_eq!(export.report.bytes, export.content.len());
        let (fresh_bookmarks, fresh_history) = empty();
        let plan = plan_import(
            &export.content,
            None,
            &fresh_bookmarks,
            &fresh_history,
            &ImportPolicy::default(),
            NOW,
        );
        assert_eq!(plan.report.add_bookmarks, 3, "{}", plan.report.summary());
        assert_eq!(plan.report.add_history, 1);
        assert!(plan.items.iter().any(|i| i.folder() == "Work/Deep"));

        let policy = ExportPolicy {
            format: ExportFormat::NetscapeHtml,
            include_history: true,
            history_as_folder: true,
            ..ExportPolicy::default()
        };
        let export = plan_export(&bookmarks, &history, &policy, NOW);
        assert!(export.content.contains("<H3>Work</H3>"));
        assert!(export.content.contains("<H3>Deep</H3>"));
        assert!(export.content.contains("<H3>History</H3>"));
        // Nested export re-imports with the same folder paths.
        let plan = plan_import(
            &export.content,
            None,
            &fresh_bookmarks,
            &fresh_history,
            &ImportPolicy::default(),
            NOW,
        );
        assert!(plan.items.iter().any(|i| i.folder() == "Work/Deep"));
        assert!(plan.items.iter().any(|i| i.folder() == "History"));

        // Netscape without history-as-folder excludes + counts.
        let policy = ExportPolicy {
            include_history: true,
            ..ExportPolicy::default()
        };
        let export = plan_export(&bookmarks, &history, &policy, NOW);
        assert_eq!(export.report.history_included, 0);
        assert_eq!(export.report.excluded_filter, 1);
    }

    #[test]
    fn export_filters_strip_and_budgets() {
        let (mut bookmarks, history) = empty();
        bookmarks.add("A", "https://a.example/p?token=secret#frag", "Work", NOW);
        bookmarks.add("B", "https://b.example/", "Home", NOW);
        let policy = ExportPolicy {
            format: ExportFormat::Json,
            folder_prefix: Some("work".into()),
            strip_query: true,
            strip_fragment: true,
            ..ExportPolicy::default()
        };
        let export = plan_export(&bookmarks, &history, &policy, NOW);
        assert_eq!(export.report.bookmarks_included, 1);
        assert_eq!(export.report.excluded_filter, 1);
        assert!(!export.content.contains("secret"));
        assert!(!export.content.contains("frag"));

        // Byte budget: rendered content stays within it.
        let policy = ExportPolicy {
            max_bytes: 900,
            ..ExportPolicy::default()
        };
        let export = plan_export(&bookmarks, &history, &policy, NOW);
        assert!(export.content.len() <= 900, "{}", export.content.len());
        assert!(export.report.excluded_over_limit >= 1);

        // Item budget.
        let policy = ExportPolicy {
            max_items: 1,
            ..ExportPolicy::default()
        };
        let export = plan_export(&bookmarks, &history, &policy, NOW);
        assert_eq!(export.report.bookmarks_included, 1);
        assert_eq!(export.report.excluded_over_limit, 1);
    }

    #[test]
    fn dedupe_richest_wins_and_first_policy() {
        let (bookmarks, history) = empty();
        let json = r#"[
            {"url":"https://e.example/","title":""},
            {"url":"https://e.example/#frag","title":"Rich Title","folder":"F"}
        ]"#;
        let plan = plan_import(
            json,
            None,
            &bookmarks,
            &history,
            &ImportPolicy::default(),
            NOW,
        );
        assert_eq!(plan.report.duplicates_in_import, 1);
        assert_eq!(plan.items[0].title, "Rich Title");
        assert_eq!(plan.items[0].folder(), "F");
        let policy = ImportPolicy {
            dedupe: IntraDedupe::First,
            ..ImportPolicy::default()
        };
        let plan = plan_import(json, None, &bookmarks, &history, &policy, NOW);
        assert_eq!(plan.items[0].folder(), "");
    }

    #[test]
    fn chief0741_reject_rows_do_not_evict_actionable_rows() {
        // A hostile file front-loads the row cap with rejects;
        // the one valid item the report promises to add must
        // still be in the plan apply receives.
        let mut json = String::from("[");
        for i in 0..MAX_IMPORT_PLAN_ITEMS {
            json.push_str(&format!(
                "{{\"url\":\"javascript:alert({i})\",\"title\":\"x\"}},"
            ));
        }
        json.push_str(r#"{"url":"https://good.example/","title":"Good"}]"#);
        let (mut bookmarks, mut history) = empty();
        let plan = plan_import(
            &json,
            None,
            &bookmarks,
            &history,
            &ImportPolicy::default(),
            NOW,
        );
        assert_eq!(plan.report.add_bookmarks, 1);
        assert!(plan.report.rows_truncated);
        assert!(
            plan.items
                .iter()
                .any(|i| i.action == ImportAction::Add && i.url == "https://good.example/"),
            "actionable row evicted by reject rows"
        );
        let applied = apply_import_plan(&plan, &mut bookmarks, &mut history, NOW);
        assert_eq!(applied.bookmarks_added, 1);
        assert!(bookmarks.contains("https://good.example/"));
    }

    #[test]
    fn chief0741_folder_path_fits_store_limit() {
        // The bookmark store caps the whole joined folder at
        // 128 chars; a planned path longer than that is stored
        // silently truncated to a different folder than the
        // dry-run report showed.
        let seg = "a".repeat(60);
        let (path, truncated) =
            canonical_folder_path(&[seg.clone(), seg.clone(), seg], MAX_FOLDER_DEPTH);
        assert!(truncated);
        assert!(path.join("/").chars().count() <= 128, "{path:?}");
        let json = format!(
            r#"[{{"url":"https://e.example/","title":"E","folder":"{}/{}/{}"}}]"#,
            "b".repeat(60),
            "c".repeat(60),
            "d".repeat(60)
        );
        let (mut bookmarks, mut history) = empty();
        let plan = plan_import(
            &json,
            None,
            &bookmarks,
            &history,
            &ImportPolicy::default(),
            NOW,
        );
        let planned = plan.items[0].folder();
        apply_import_plan(&plan, &mut bookmarks, &mut history, NOW);
        assert_eq!(bookmarks.items()[0].folder, planned);
    }

    #[test]
    fn chief0741_invisible_format_chars_reject_url() {
        // The display-text cleaner strips these; the import URL
        // gate must refuse them too, not store a spoofed URL.
        for c in ['\u{ad}', '\u{180e}', '\u{200b}', '\u{2060}', '\u{2064}'] {
            let raw = format!("https://example.com/a{c}b");
            assert_eq!(
                canonical_import_url(&raw, LibraryItemKind::Bookmark, &ImportPolicy::default()),
                Err(UrlReject::ControlOrBidi),
                "U+{:04X} accepted",
                c as u32
            );
        }
    }

    #[test]
    fn chief0741_duplicate_differing_json_keys_refuse_whole() {
        // Last-wins would silently pick whichever URL the file
        // puts second; a differing duplicate is ambiguous and
        // the whole import is refused. Same-value duplicates
        // stay harmless.
        let (bookmarks, history) = empty();
        let json = r#"{"bookmarks":[{"url":"https://safe.example/","url":"https://evil.example/","title":"x"}]}"#;
        let plan = plan_import(
            json,
            None,
            &bookmarks,
            &history,
            &ImportPolicy::default(),
            NOW,
        );
        assert!(plan.report.parse_error.is_some(), "{:?}", plan.report);
        assert!(plan.items.is_empty());
        let json = r#"[{"url":"https://e.example/","url":"https://e.example/","title":"E"}]"#;
        let plan = plan_import(
            json,
            None,
            &bookmarks,
            &history,
            &ImportPolicy::default(),
            NOW,
        );
        assert_eq!(plan.report.add_bookmarks, 1);
    }

    #[test]
    fn chief0741_strict_json_numbers_and_dates() {
        let (bookmarks, history) = empty();
        // Leading-zero numbers are not JSON; refuse, do not guess.
        let json = r#"[{"url":"https://e.example/","title":"E","added":01}]"#;
        let plan = plan_import(
            json,
            None,
            &bookmarks,
            &history,
            &ImportPolicy::default(),
            NOW,
        );
        assert!(plan.report.parse_error.is_some(), "{:?}", plan.report);
        // Fractional visit counts are not counts; never truncate.
        let json = r#"{"history":[{"url":"https://e.example/","title":"E","visit_count":2.9,"last_visited":1700000000}]}"#;
        let plan = plan_import(
            json,
            None,
            &bookmarks,
            &history,
            &ImportPolicy::default(),
            NOW,
        );
        assert_eq!(plan.items[0].visit_count, 1);
        // Signed string dates are not epoch spellings.
        let json = r#"[{"url":"https://e.example/","title":"E","added":"+1600000000"}]"#;
        let plan = plan_import(
            json,
            None,
            &bookmarks,
            &history,
            &ImportPolicy::default(),
            NOW,
        );
        assert_eq!(plan.items[0].added, Some(NOW));
    }

    #[test]
    fn chief0741_apply_counts_only_what_it_did() {
        // Tampered/hand-built plans: an update whose title
        // cleans to nothing is refused whole (folder untouched,
        // not counted updated); history rows the store cap
        // truncates out, duplicate rows, and absurd future
        // dates are not counted as added.
        let (mut bookmarks, mut history) = empty();
        bookmarks.add("Old", "https://e.example/", "Keep", NOW);
        let id = bookmarks.items()[0].id;
        let row = |kind, action, url: &str| PlannedImport {
            kind,
            action,
            title: "T".into(),
            url: url.into(),
            folder_path: Vec::new(),
            added: Some(NOW),
            last_visited: Some(NOW),
            visit_count: 1,
            existing_id: None,
            credentials_stripped: false,
            reject: None,
        };
        let mut update = row(
            LibraryItemKind::Bookmark,
            ImportAction::Update,
            "https://e.example/",
        );
        update.title = "\u{200b}\u{2060}".into();
        update.folder_path = vec!["New".into()];
        update.existing_id = Some(id);
        let plan = ImportPlan {
            report: ImportReport::default(),
            items: vec![update],
            folders_to_create: Vec::new(),
        };
        let applied = apply_import_plan(&plan, &mut bookmarks, &mut history, NOW);
        assert_eq!(applied.bookmarks_updated, 0);
        assert_eq!(applied.rejected_on_apply, 1);
        assert_eq!(bookmarks.items()[0].folder, "Keep");

        history.max_entries = 2;
        history.restore(vec![
            HistoryEntry {
                url: "https://a.example/".into(),
                title: "A".into(),
                last_visited: NOW,
                visit_count: 1,
            },
            HistoryEntry {
                url: "https://b.example/".into(),
                title: "B".into(),
                last_visited: NOW - 1,
                visit_count: 1,
            },
        ]);
        let mut old = row(
            LibraryItemKind::History,
            ImportAction::Add,
            "https://old.example/",
        );
        old.last_visited = Some(NOW - 100_000);
        let mut dup = row(
            LibraryItemKind::History,
            ImportAction::Add,
            "https://a.example/",
        );
        dup.last_visited = Some(NOW);
        let mut future = row(
            LibraryItemKind::History,
            ImportAction::Add,
            "https://future.example/",
        );
        future.last_visited = Some(u64::MAX);
        let plan = ImportPlan {
            report: ImportReport::default(),
            items: vec![old, dup.clone(), dup, future],
            folders_to_create: Vec::new(),
        };
        let applied = apply_import_plan(&plan, &mut bookmarks, &mut history, NOW);
        assert_eq!(applied.history_added, 0, "{applied:?}");
        assert_eq!(applied.history_updated, 1, "{applied:?}");
        assert_eq!(applied.rejected_on_apply, 2, "{applied:?}");
        assert_eq!(history.len(), 2);
    }

    #[test]
    fn chief0741_export_strip_and_prefix_edges() {
        let (mut bookmarks, history) = empty();
        bookmarks.add("A", "https://a.example/p#frag?x=1", "Work", NOW);
        bookmarks.add("B", "https://a.example/p?token=1", "Work", NOW);
        bookmarks.add("C", "https://a.example/p?token=2", "Work", NOW);
        // '?' inside the fragment is not a query: stripping the
        // query must keep the fragment. B/C differ only by the
        // stripped query, so the export must not emit both.
        let policy = ExportPolicy {
            format: ExportFormat::Json,
            strip_query: true,
            strip_fragment: false,
            ..ExportPolicy::default()
        };
        let export = plan_export(&bookmarks, &history, &policy, NOW);
        assert!(export.content.contains("#frag?x=1"), "{}", export.content);
        assert_eq!(export.report.bookmarks_included, 2, "{:?}", export.report);
        assert_eq!(export.report.duplicates_excluded, 1);
        // An empty folder prefix is no filter, not root-only.
        let policy = ExportPolicy {
            folder_prefix: Some(String::new()),
            ..ExportPolicy::default()
        };
        let export = plan_export(&bookmarks, &history, &policy, NOW);
        assert_eq!(export.report.bookmarks_included, 3, "{:?}", export.report);
    }

    #[test]
    fn chief0741_backslash_credentials_counted_stripped() {
        let canonical = canonical_import_url(
            r"https:\\user:pass@example.com/",
            LibraryItemKind::Bookmark,
            &ImportPolicy::default(),
        )
        .expect("backslash authority parses");
        assert!(canonical.credentials_stripped);
        assert!(!canonical.url.contains("pass"), "{}", canonical.url);
    }

    #[test]
    fn chief0741_malformed_tree_shapes_not_silently_empty() {
        let (bookmarks, history) = empty();
        // Folder-typed node whose children are not an array but
        // which carries a URL is still that bookmark.
        let json =
            r#"[{"type":"folder","url":"https://e.example/","title":"E","children":"nope"}]"#;
        let plan = plan_import(
            json,
            None,
            &bookmarks,
            &history,
            &ImportPolicy::default(),
            NOW,
        );
        assert_eq!(plan.report.add_bookmarks, 1, "{:?}", plan.report);
        // A non-object "roots" must not suppress the generic
        // single-item shape.
        let json = r#"{"roots":"junk","url":"https://e.example/","title":"E"}"#;
        let plan = plan_import(
            json,
            None,
            &bookmarks,
            &history,
            &ImportPolicy::default(),
            NOW,
        );
        assert_eq!(plan.report.add_bookmarks, 1, "{:?}", plan.report);
    }

    #[test]
    fn chief0741_existing_canonical_collision_first_wins() {
        // Two stored spellings share one canonical key; the
        // update target is the first stored entry, deterministically.
        let (mut bookmarks, history) = empty();
        bookmarks.add("First", "https://e.example/?b=1&c=2", "", NOW);
        bookmarks.add("Second", "https://e.example/?c=2&b=1", "", NOW);
        let first_id = bookmarks.items()[0].id;
        let json = r#"[{"url":"https://e.example/?c=2&b=1","title":"First","folder":"F"}]"#;
        let plan = plan_import(
            json,
            None,
            &bookmarks,
            &history,
            &ImportPolicy::default(),
            NOW,
        );
        let update = plan
            .items
            .iter()
            .find(|i| i.action == ImportAction::Update)
            .expect("folder fill updates");
        assert_eq!(update.existing_id, Some(first_id));
    }
}
