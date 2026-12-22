//! Saved-search and library interop: the files Windows Explorer
//! and Finder leave behind, understood instead of shown as opaque
//! blobs.
//!
//! - **Windows `.search-ms`** (persistedQuery XML): scope folders +
//!   structured conditions (`System.FileExtension`, `System.Size`,
//!   `System.DateModified`, `System.Kind`, free-text
//!   `System.Generic.String`) translated to/from the core query
//!   language ([`crate::search`]).
//! - **macOS `.savedSearch`** (XML or binary plist): `RawQuery`
//!   Spotlight predicates (`kMDItemDisplayName`, `kMDItemFSSize`,
//!   `kMDItemContentModificationDate`, `kMDItemUserTags`, …) and
//!   `SearchCriteria/FXScopeArrayOfPaths` scopes, translated the
//!   same way.
//! - **Windows `.library-ms`** (libraryDescription XML): library
//!   name, pinned state, folder-type GUID, and member locations
//!   (including known-folder GUIDs like `{7D1D3A04-…}` for
//!   Documents) read and written.
//! - **AQS text** (`kind:picture ext:jpg size:>1mb
//!   datemodified:this week`) parsed and emitted, since that is
//!   what Explorer's search box accepts and what users paste.
//!
//! Translation honesty: every clause we cannot express in the core
//! query language lands in [`SavedSearch::unsupported`] by name —
//! never silently dropped, so an imported search that would return
//! different results says so. Execution reuses
//! [`crate::library::Collection`] evaluation over a
//! [`crate::search::SearchIndex`].
//!
//! The XML/plist handling is a small bounded parser of our own (no
//! crates): element/attribute/text with entity decoding, depth and
//! node caps, no DTD/external entities ever.

use std::collections::BTreeMap;
use std::path::PathBuf;

use crate::library::Collection;
use crate::search::SearchIndex;
use crate::xattr::bplist;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SavedSearchFormat {
    WindowsSearchMs,
    MacSavedSearch,
    CrabbyCollection,
}

impl SavedSearchFormat {
    pub fn label(self) -> &'static str {
        match self {
            SavedSearchFormat::WindowsSearchMs => "Windows saved search (.search-ms)",
            SavedSearchFormat::MacSavedSearch => "macOS smart folder (.savedSearch)",
            SavedSearchFormat::CrabbyCollection => "CrabbyFiles collection",
        }
    }
}

/// A saved search in CrabbyFiles terms, whatever it arrived as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SavedSearch {
    pub name: String,
    /// Scope folders (empty = everywhere the index covers).
    pub scopes: Vec<PathBuf>,
    /// Core query-language text (see [`crate::search`]).
    pub query: String,
    /// Clauses present in the source that the core query language
    /// cannot express, named for the UI warning.
    pub unsupported: Vec<String>,
    pub format: SavedSearchFormat,
}

impl SavedSearch {
    pub fn to_collection(&self) -> Collection {
        Collection::new(self.name.clone(), self.query.clone(), self.scopes.clone())
    }
    pub fn from_collection(c: &Collection) -> SavedSearch {
        SavedSearch {
            name: c.name.clone(),
            scopes: c.roots.clone(),
            query: c.query.clone(),
            unsupported: Vec::new(),
            format: SavedSearchFormat::CrabbyCollection,
        }
    }
    /// Run against an already-built index; scope-filtered.
    pub fn execute_in(&self, index: &SearchIndex) -> Vec<PathBuf> {
        self.to_collection().evaluate_in(index)
    }
    pub fn summary(&self) -> String {
        let scope = if self.scopes.is_empty() {
            "everywhere".to_string()
        } else {
            self.scopes
                .iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        };
        format!(
            "{} — query {:?} in {}{}",
            self.name,
            self.query,
            scope,
            if self.unsupported.is_empty() {
                String::new()
            } else {
                format!(" ({} unsupported clause(s))", self.unsupported.len())
            }
        )
    }
}

/// Detect by file name, then parse. `name_hint` is the file stem
/// (saved searches carry their display name in the file name on
/// both platforms).
pub fn parse_saved_search(name_hint: &str, data: &[u8]) -> Result<SavedSearch, String> {
    let lower = name_hint.to_ascii_lowercase();
    if lower.ends_with(".search-ms") || data.windows(14).any(|w| w == b"persistedQuery") {
        parse_search_ms(strip_ext(name_hint), data)
    } else if lower.ends_with(".savedsearch") || data.starts_with(b"bplist00") {
        parse_saved_search_plist(strip_ext(name_hint), data)
    } else {
        // Sniff: plist XML mentioning RawQuery/SearchCriteria.
        let text = String::from_utf8_lossy(data);
        if text.contains("RawQuery") || text.contains("FXScopeArrayOfPaths") {
            parse_saved_search_plist(strip_ext(name_hint), data)
        } else if text.contains("persistedQuery") {
            parse_search_ms(strip_ext(name_hint), data)
        } else {
            Err("not a .search-ms or .savedSearch file".into())
        }
    }
}

fn strip_ext(name: &str) -> &str {
    name.rsplit_once('.').map(|(s, _)| s).unwrap_or(name)
}

// ---- Query translation ----------------------------------------------

/// Quote a term for the core query language when it has spaces.
fn q(term: &str) -> String {
    if term.contains(char::is_whitespace) {
        format!("\"{}\"", term.replace('"', ""))
    } else {
        term.to_string()
    }
}

/// Windows kind names (AQS `kind:` / `System.Kind` values) to core
/// terms. `None` = no faithful translation.
fn kind_to_query(kind: &str) -> Option<&'static str> {
    Some(match kind.to_ascii_lowercase().as_str() {
        "folder" | "folders" => "kind:folder",
        "file" | "files" => "kind:file",
        "picture" | "pictures" | "image" | "images" | "photo" | "photos" => {
            "ext:jpg;jpeg;png;gif;bmp;webp;tif;tiff;avif;heic;svg"
        }
        "document" | "documents" | "doc" | "docs" => "ext:doc;docx;odt;rtf;txt;md;pdf;pages",
        "music" | "audio" | "song" | "songs" => "ext:mp3;wav;flac;ogg;m4a;aac;opus;wma",
        "video" | "videos" | "movie" | "movies" => "ext:mp4;mkv;avi;mov;webm;wmv;m4v",
        "spreadsheet" | "spreadsheets" => "ext:xls;xlsx;ods;csv;tsv",
        "presentation" | "presentations" => "ext:ppt;pptx;odp",
        "email" | "emails" | "mail" => "ext:eml;msg;mbox",
        "archive" | "archives" | "compressed" => "ext:zip;7z;rar;tar;gz;bz2;xz;zst",
        _ => return None,
    })
}

/// Spotlight content-type UTIs to core terms.
fn uti_to_query(uti: &str) -> Option<&'static str> {
    Some(match uti {
        "public.folder" | "public.directory" => "kind:folder",
        "public.image" => "ext:jpg;jpeg;png;gif;bmp;webp;tif;tiff;avif;heic;svg",
        "public.movie" | "public.video" | "public.audiovisual-content" => {
            "ext:mp4;mkv;avi;mov;webm;wmv;m4v"
        }
        "public.audio" => "ext:mp3;wav;flac;ogg;m4a;aac;opus",
        "public.text" | "public.plain-text" => "ext:txt;md;rtf;log",
        "com.adobe.pdf" => "ext:pdf",
        "public.archive" => "ext:zip;7z;rar;tar;gz;bz2;xz;zst",
        "public.presentation" => "ext:ppt;pptx;odp;key",
        "public.spreadsheet" => "ext:xls;xlsx;ods;csv;tsv;numbers",
        _ => return None,
    })
}

/// Translate AQS text (Explorer search-box syntax) to a core query.
/// Returns (query, unsupported clauses).
pub fn aqs_to_query(aqs: &str) -> (String, Vec<String>) {
    let mut terms: Vec<String> = Vec::new();
    let mut unsupported = Vec::new();
    let tokens = split_aqs_tokens(aqs);
    let mut i = 0;
    while i < tokens.len() {
        let token = &tokens[i];
        i += 1;
        // AQS date values are multi-word: datemodified:this week.
        let token_owned;
        let token = if let Some((key, value)) = token.split_once(':') {
            if matches!(
                key.to_ascii_lowercase().as_str(),
                "datemodified" | "modified" | "date"
            ) && matches!(
                value.to_ascii_lowercase().as_str(),
                "this" | "last" | "past" | "earlier"
            ) && i < tokens.len()
            {
                token_owned = format!("{token} {}", tokens[i]);
                i += 1;
                &token_owned
            } else {
                token
            }
        } else {
            token
        };
        let Some((key, value)) = token.split_once(':') else {
            // Bare words / quoted phrases are name+content search in
            // Explorer; core bare terms are name substrings and
            // quoted phrases are content — close enough, stated.
            terms.push(token.clone());
            continue;
        };
        let key = key.to_ascii_lowercase();
        let value = value.trim_matches('"');
        match key.as_str() {
            "kind" | "type" => match kind_to_query(value) {
                Some(t) => terms.push(t.to_string()),
                None => unsupported.push(format!("kind:{value}")),
            },
            "ext" | "fileextension" | "extension" => {
                let exts: Vec<&str> = value
                    .split([';', ','])
                    .map(|e| e.trim().trim_start_matches('.'))
                    .filter(|e| !e.is_empty())
                    .collect();
                if exts.is_empty() {
                    unsupported.push(token.clone());
                } else {
                    terms.push(format!("ext:{}", exts.join(";")));
                }
            }
            "size" => match aqs_size_to_query(value) {
                Some(t) => terms.push(t),
                None => unsupported.push(token.clone()),
            },
            "datemodified" | "modified" | "date" => match aqs_date_to_query(value) {
                Some(t) => terms.push(t),
                None => unsupported.push(token.clone()),
            },
            "name" | "filename" => terms.push(format!("name:{}", q(value))),
            "folder" | "path" => terms.push(format!("path:{}", q(value))),
            "content" => terms.push(format!("content:{}", q(value))),
            "tag" | "tags" | "keyword" | "keywords" => {
                // Core name index has no tag operator; tag filtering
                // is a library concern. Name it, don't drop it.
                unsupported.push(format!(
                    "tag:{value} (tag filtering is not in the name index)"
                ));
            }
            "author" | "artist" | "album" | "title" | "subject" | "from" | "to" => {
                unsupported.push(format!("{key}:{value} (metadata property)"));
            }
            _ => unsupported.push(token.clone()),
        }
    }
    (terms.join(" "), unsupported)
}

/// AQS size values: `>1mb`, `tiny|small|medium|large|huge|gigantic`
/// (Explorer's buckets), or a bare byte count.
fn aqs_size_to_query(value: &str) -> Option<String> {
    let v = value.to_ascii_lowercase();
    // Explorer bucket definitions (bytes).
    let bucket = match v.as_str() {
        "empty" => Some("size:=0"),
        "tiny" => Some("size:1..10240"),
        "small" => Some("size:10241..102400"),
        "medium" => Some("size:102401..1048576"),
        "large" => Some("size:1048577..16777216"),
        "huge" => Some("size:16777217..134217728"),
        "gigantic" => Some("size:>134217728"),
        _ => None,
    };
    if let Some(b) = bucket {
        return Some(b.to_string());
    }
    // Pass through core-compatible forms (>1mb, 10kb..50mb, <=500).
    let core = v.replace(' ', "");
    if core
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '>' | '<' | '=' | '.'))
        && core.chars().any(|c| c.is_ascii_digit())
    {
        Some(format!("size:{core}"))
    } else {
        None
    }
}

/// AQS date values: `today`, `yesterday`, `this week`, `last
/// month`, `>2026-01-01`, `2026-01-01..2026-02-01`, `earlier this
/// year`, … mapped to core `dm:` windows.
fn aqs_date_to_query(value: &str) -> Option<String> {
    let v = value.trim().to_ascii_lowercase();
    let mapped = match v.as_str() {
        "today" => "dm:today",
        "yesterday" => "dm:yesterday",
        "this week" | "last week" | "past week" => "dm:week",
        "this month" | "last month" | "past month" => "dm:month",
        "this year" | "last year" | "earlier this year" | "past year" => "dm:year",
        _ => "",
    };
    if !mapped.is_empty() {
        return Some(mapped.to_string());
    }
    let compact = v.replace(' ', "");
    if compact
        .chars()
        .all(|c| c.is_ascii_digit() || matches!(c, '-' | '.' | '>' | '<' | '='))
        && compact.len() >= 8
    {
        Some(format!("dm:{compact}"))
    } else {
        None
    }
}

/// Split AQS into tokens, honoring `"quoted phrases"` and
/// `key:"quoted value"` / `key:(a OR b)` grouping (group contents
/// become one token; OR groups are reported unsupported upstream
/// when they reach an operator we cannot express).
fn split_aqs_tokens(aqs: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut depth = 0i32;
    for c in aqs.chars() {
        match c {
            '"' => {
                in_quotes = !in_quotes;
                cur.push(c);
            }
            '(' if !in_quotes => {
                depth += 1;
                cur.push(c);
            }
            ')' if !in_quotes => {
                depth -= 1;
                cur.push(c);
            }
            c if c.is_whitespace() && !in_quotes && depth <= 0 => {
                if !cur.is_empty() {
                    tokens.push(std::mem::take(&mut cur));
                }
            }
            _ => cur.push(c),
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}

/// Translate a core query back to AQS text for `.search-ms`
/// writing. Terms with no AQS equivalent are returned as
/// unsupported rather than mangled.
pub fn query_to_aqs(query: &str) -> (String, Vec<String>) {
    let mut out = Vec::new();
    let mut unsupported = Vec::new();
    for token in split_aqs_tokens(query) {
        if let Some(rest) = token.strip_prefix("ext:") {
            for ext in rest.split(';') {
                out.push(format!("ext:{ext}"));
            }
        } else if let Some(rest) = token.strip_prefix("size:") {
            out.push(format!("size:{rest}"));
        } else if let Some(rest) = token
            .strip_prefix("dm:")
            .or_else(|| token.strip_prefix("modified:"))
        {
            let v = match rest {
                "week" => "this week".to_string(),
                "month" => "this month".to_string(),
                "year" => "this year".to_string(),
                other => other.to_string(),
            };
            out.push(format!("datemodified:{v}"));
        } else if token == "kind:folder" {
            out.push("kind:folder".into());
        } else if token == "kind:file" {
            out.push("kind:file".into());
        } else if let Some(rest) = token.strip_prefix("name:") {
            out.push(format!("name:{rest}"));
        } else if let Some(rest) = token.strip_prefix("content:") {
            out.push(rest.to_string());
        } else if token.contains(':') || token.starts_with('!') {
            unsupported.push(token);
        } else {
            out.push(token);
        }
    }
    (out.join(" "), unsupported)
}

/// Translate a Spotlight predicate (`RawQuery`) to a core query.
/// Handles the conjunctions Finder writes:
/// `((kMDItemDisplayName == '*report*'cd) && (kMDItemFSSize > 1000))`.
pub fn spotlight_to_query(raw: &str) -> (String, Vec<String>) {
    let mut terms = Vec::new();
    let mut unsupported = Vec::new();
    for clause in split_spotlight_clauses(raw) {
        match translate_spotlight_clause(&clause) {
            Ok(Some(term)) => terms.push(term),
            Ok(None) => {}
            Err(why) => unsupported.push(why),
        }
    }
    (terms.join(" "), unsupported)
}

fn split_spotlight_clauses(raw: &str) -> Vec<String> {
    // Split on top-level && / || (|| becomes unsupported upstream by
    // keeping the marker in the clause text).
    let mut clauses = Vec::new();
    let mut cur = String::new();
    let mut in_str = false;
    let bytes: Vec<char> = raw.chars().collect();
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i];
        if c == '\'' {
            in_str = !in_str;
            cur.push(c);
            i += 1;
            continue;
        }
        if !in_str
            && i + 1 < bytes.len()
            && ((c == '&' && bytes[i + 1] == '&') || (c == '|' && bytes[i + 1] == '|'))
        {
            let is_or = c == '|';
            clauses.push(cur.trim().to_string());
            cur = if is_or {
                "|| ".to_string()
            } else {
                String::new()
            };
            i += 2;
            continue;
        }
        cur.push(c);
        i += 1;
    }
    if !cur.trim().is_empty() {
        clauses.push(cur.trim().to_string());
    }
    clauses
        .into_iter()
        .map(|c| {
            c.trim_matches(|ch| ch == '(' || ch == ')' || ch == ' ')
                .to_string()
        })
        .filter(|c| !c.is_empty())
        .collect()
}

fn translate_spotlight_clause(clause: &str) -> Result<Option<String>, String> {
    if let Some(rest) = clause.strip_prefix("||") {
        return Err(format!("OR clause not expressible: {}", rest.trim()));
    }
    // key op value[flags]
    let ops = ["==", "!=", ">=", "<=", ">", "<"];
    let mut split = None;
    for op in ops {
        if let Some(at) = clause.find(op) {
            split = Some((at, op));
            break;
        }
    }
    let Some((at, op)) = split else {
        return Err(format!("unrecognized Spotlight clause: {clause}"));
    };
    let key = clause[..at].trim();
    let raw_value = clause[at + op.len()..].trim();
    let value = raw_value
        .trim_end_matches(|c: char| "cdwt".contains(c) && !raw_value.ends_with('\''))
        .trim()
        .trim_matches('\'')
        .to_string();
    match key {
        "kMDItemDisplayName" | "kMDItemFSName" => {
            let name = value.trim_matches('*');
            if let Some(ext) = name.strip_prefix('.') {
                if !ext.is_empty() && ext.chars().all(|c| c.is_ascii_alphanumeric()) {
                    return Ok(Some(format!("ext:{}", ext.to_ascii_lowercase())));
                }
            }
            if name.is_empty() {
                Ok(None)
            } else if op == "!=" {
                Ok(Some(format!("!{}", q(name))))
            } else {
                Ok(Some(format!("name:{}", q(name))))
            }
        }
        "kMDItemTextContent" => Ok(Some(format!("content:{}", q(value.trim_matches('*'))))),
        "kMDItemContentTypeTree" | "kMDItemContentType" => match uti_to_query(&value) {
            Some(t) => Ok(Some(t.to_string())),
            None => Err(format!("content type {value}")),
        },
        "kMDItemKind" => match kind_to_query(&value) {
            Some(t) => Ok(Some(t.to_string())),
            None => Err(format!("kind {value}")),
        },
        "kMDItemFSSize" => {
            let n: u64 = value.parse().map_err(|_| format!("size value {value:?}"))?;
            let core_op = match op {
                "==" => "=",
                "!=" => return Err(format!("size != {n}")),
                other => other,
            };
            Ok(Some(format!("size:{core_op}{n}")))
        }
        "kMDItemContentModificationDate" | "kMDItemFSCreationDate" => {
            spotlight_date_to_query(op, &value)
                .map(Some)
                .ok_or_else(|| format!("date clause {clause}"))
        }
        "kMDItemUserTags" => Err(format!(
            "tag:{value} (tag filtering is not in the name index)"
        )),
        "kMDItemAuthors" | "kMDItemTitle" | "kMDItemSubject" => {
            Err(format!("{key} metadata clause"))
        }
        _ => Err(format!("Spotlight key {key}")),
    }
}

fn spotlight_date_to_query(op: &str, value: &str) -> Option<String> {
    // $time.today(-7), $time.this_week, $time.this_month, $time.this_year
    if let Some(rest) = value.strip_prefix("$time.") {
        if let Some(days) = rest
            .strip_prefix("today(")
            .map(|s| s.trim_end_matches(')'))
            .and_then(|s| s.parse::<i64>().ok())
        {
            let days = days.unsigned_abs();
            return Some(format!("dm:{days}d"));
        }
        return match rest {
            "today" => Some("dm:today".into()),
            "yesterday" => Some("dm:yesterday".into()),
            "this_week" => Some("dm:week".into()),
            "this_month" => Some("dm:month".into()),
            "this_year" => Some("dm:year".into()),
            _ => None,
        };
    }
    // ISO date prefix YYYY-MM-DD.
    if value.len() >= 10 && value.as_bytes().get(4) == Some(&b'-') {
        let day = &value[..10];
        return Some(match op {
            ">" | ">=" => format!("dm:>{day}"),
            "<" | "<=" => format!("dm:<{day}"),
            _ => format!("dm:{day}"),
        });
    }
    None
}

// ---- Bounded mini-XML ------------------------------------------------

pub mod xml {
    use std::collections::BTreeMap;

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Element {
        pub name: String,
        pub attrs: BTreeMap<String, String>,
        pub children: Vec<Element>,
        pub text: String,
    }

    impl Element {
        pub fn child(&self, name: &str) -> Option<&Element> {
            self.children.iter().find(|c| c.name == name)
        }
        pub fn children_named<'a>(
            &'a self,
            name: &'a str,
        ) -> impl Iterator<Item = &'a Element> + 'a {
            self.children.iter().filter(move |c| c.name == name)
        }
        /// Depth-first search for the first element with this name.
        pub fn find(&self, name: &str) -> Option<&Element> {
            if self.name == name {
                return Some(self);
            }
            self.children.iter().find_map(|c| c.find(name))
        }
        pub fn find_all<'a>(&'a self, name: &'a str, out: &mut Vec<&'a Element>) {
            if self.name == name {
                out.push(self);
            }
            for c in &self.children {
                c.find_all(name, out);
            }
        }
        pub fn attr(&self, name: &str) -> Option<&str> {
            self.attrs.get(name).map(String::as_str)
        }
    }

    const MAX_DEPTH: usize = 64;
    const MAX_NODES: usize = 100_000;

    pub fn decode_entities(s: &str) -> String {
        if !s.contains('&') {
            return s.to_string();
        }
        let mut out = String::with_capacity(s.len());
        let mut rest = s;
        while let Some(at) = rest.find('&') {
            out.push_str(&rest[..at]);
            let Some(end) = rest[at..].find(';') else {
                out.push_str(&rest[at..]);
                return out;
            };
            let entity = &rest[at + 1..at + end];
            match entity {
                "amp" => out.push('&'),
                "lt" => out.push('<'),
                "gt" => out.push('>'),
                "quot" => out.push('"'),
                "apos" => out.push('\''),
                _ => {
                    let decoded = entity
                        .strip_prefix("#x")
                        .and_then(|h| u32::from_str_radix(h, 16).ok())
                        .or_else(|| entity.strip_prefix('#').and_then(|d| d.parse().ok()))
                        .and_then(char::from_u32);
                    match decoded {
                        Some(c) => out.push(c),
                        // Unknown entity: keep verbatim, never expand
                        // external entities (XXE-safe by construction).
                        None => out.push_str(&rest[at..=at + end]),
                    }
                }
            }
            rest = &rest[at + end + 1..];
        }
        out.push_str(rest);
        out
    }

    pub fn escape(s: &str) -> String {
        s.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
    }

    /// Parse one XML document. Comments, processing instructions,
    /// DOCTYPE (skipped wholesale — no entity expansion), and CDATA
    /// are handled; namespaces are kept as literal `prefix:name`.
    pub fn parse(input: &str) -> Result<Element, String> {
        let mut parser = Parser {
            s: input,
            pos: 0,
            nodes: 0,
        };
        parser.skip_misc()?;
        let root = parser.element(0)?;
        // Nothing but misc (whitespace/comments/PIs) may follow
        // the root: a second root or trailing junk is a document
        // no writer emitted, not a prefix to silently keep.
        parser.skip_misc()?;
        if !parser.rest().is_empty() {
            return Err("trailing content after root element".into());
        }
        Ok(root)
    }

    struct Parser<'a> {
        s: &'a str,
        pos: usize,
        nodes: usize,
    }

    impl<'a> Parser<'a> {
        fn rest(&self) -> &'a str {
            &self.s[self.pos..]
        }
        fn bump(&mut self, n: usize) {
            self.pos += n;
        }
        fn skip_misc(&mut self) -> Result<(), String> {
            loop {
                let rest = self.rest().trim_start();
                self.pos = self.s.len() - rest.len();
                if rest.starts_with("<?") {
                    let end = rest
                        .find("?>")
                        .ok_or("unterminated processing instruction")?;
                    self.bump(end + 2);
                } else if rest.starts_with("<!--") {
                    let end = rest.find("-->").ok_or("unterminated comment")?;
                    self.bump(end + 3);
                } else if rest.starts_with("<!DOCTYPE") || rest.starts_with("<!doctype") {
                    // Skip to '>' honoring an internal subset [ ... ].
                    let mut depth = 0i32;
                    let mut consumed = None;
                    for (i, c) in rest.char_indices() {
                        match c {
                            '[' => depth += 1,
                            ']' => depth -= 1,
                            '>' if depth <= 0 => {
                                consumed = Some(i + 1);
                                break;
                            }
                            _ => {}
                        }
                    }
                    self.bump(consumed.ok_or("unterminated DOCTYPE")?);
                } else {
                    return Ok(());
                }
            }
        }
        fn element(&mut self, depth: usize) -> Result<Element, String> {
            if depth > MAX_DEPTH {
                return Err("XML nested too deep".into());
            }
            self.nodes += 1;
            if self.nodes > MAX_NODES {
                return Err("XML has too many nodes".into());
            }
            let rest = self.rest();
            if !rest.starts_with('<') || rest.starts_with("</") {
                return Err(format!("expected element at byte {}", self.pos));
            }
            let tag_end = find_tag_end(rest).ok_or("unterminated tag")?;
            let tag = &rest[1..tag_end];
            // Exactly one self-closing slash; `//` leaves a stray
            // slash for the name/attribute grammar to refuse.
            let trimmed = tag.trim_end();
            let self_closing = trimmed.ends_with('/');
            let tag = trimmed.strip_suffix('/').unwrap_or(trimmed);
            let mut parts = tag.splitn(2, char::is_whitespace);
            let name = parts.next().unwrap_or("").to_string();
            if name.is_empty()
                || name
                    .chars()
                    .any(|c| matches!(c, '/' | '=' | '<' | '>' | '"' | '\'') || c.is_control())
            {
                return Err(format!("invalid element name {name:?}"));
            }
            let attrs = parse_attrs(parts.next().unwrap_or(""))?;
            self.bump(tag_end + 1);
            let mut element = Element {
                name,
                attrs,
                children: Vec::new(),
                text: String::new(),
            };
            if self_closing {
                return Ok(element);
            }
            loop {
                let rest = self.rest();
                if rest.is_empty() {
                    return Err(format!("unterminated element <{}>", element.name));
                }
                if let Some(stripped) = rest.strip_prefix("</") {
                    let end = stripped.find('>').ok_or("unterminated closing tag")?;
                    let closing = stripped[..end].trim_end();
                    if closing != element.name {
                        return Err(format!(
                            "mismatched closing tag </{closing}> for <{}>",
                            element.name
                        ));
                    }
                    self.bump(2 + end + 1);
                    element.text = element.text.trim().to_string();
                    return Ok(element);
                }
                if rest.starts_with("<!--") || rest.starts_with("<?") {
                    self.skip_misc()?;
                    continue;
                }
                if let Some(cdata) = rest.strip_prefix("<![CDATA[") {
                    let end = cdata.find("]]>").ok_or("unterminated CDATA")?;
                    element.text.push_str(&cdata[..end]);
                    self.bump(9 + end + 3);
                    continue;
                }
                if rest.starts_with('<') {
                    let child = self.element(depth + 1)?;
                    element.children.push(child);
                    continue;
                }
                let end = rest.find('<').unwrap_or(rest.len());
                element.text.push_str(&decode_entities(&rest[..end]));
                self.bump(end);
            }
        }
    }

    fn find_tag_end(s: &str) -> Option<usize> {
        let mut in_quote = false;
        let mut quote = '"';
        for (i, c) in s.char_indices() {
            if in_quote {
                if c == quote {
                    in_quote = false;
                }
            } else if c == '"' || c == '\'' {
                in_quote = true;
                quote = c;
            } else if c == '>' {
                return Some(i);
            }
        }
        None
    }

    /// Attributes are exact grammar: whitespace-separated
    /// `name="value"` pairs. Malformed or duplicate attributes
    /// poison the document instead of being silently dropped /
    /// last-wins (a second `property=` must not rewrite the
    /// condition the first one declared).
    fn parse_attrs(s: &str) -> Result<BTreeMap<String, String>, String> {
        let mut attrs = BTreeMap::new();
        let mut rest = s;
        let mut first = true;
        loop {
            let trimmed = rest.trim_start();
            if trimmed.is_empty() {
                return Ok(attrs);
            }
            if !first && trimmed.len() == rest.len() {
                return Err("attributes must be whitespace-separated".into());
            }
            first = false;
            rest = trimmed;
            let Some(eq) = rest.find('=') else {
                return Err(format!("malformed attribute near {rest:?}"));
            };
            let name = rest[..eq].trim_end();
            if name.is_empty()
                || name
                    .chars()
                    .any(|c| c.is_whitespace() || matches!(c, '/' | '<' | '>' | '"' | '\''))
            {
                return Err(format!("invalid attribute name {name:?}"));
            }
            rest = rest[eq + 1..].trim_start();
            let Some(quote) = rest.chars().next().filter(|c| *c == '"' || *c == '\'') else {
                return Err(format!("attribute {name} value must be quoted"));
            };
            rest = &rest[1..];
            let Some(end) = rest.find(quote) else {
                return Err(format!("unterminated attribute {name}"));
            };
            if attrs
                .insert(name.to_string(), decode_entities(&rest[..end]))
                .is_some()
            {
                return Err(format!("duplicate attribute {name}"));
            }
            rest = &rest[end + 1..];
        }
    }
}

// ---- Windows .search-ms ----------------------------------------------

/// Exact `YYYY-MM-DD` naming a real calendar date.
fn valid_iso_date(value: &str) -> bool {
    let b = value.as_bytes();
    if b.len() != 10
        || b[4] != b'-'
        || b[7] != b'-'
        || !b
            .iter()
            .enumerate()
            .all(|(i, c)| i == 4 || i == 7 || c.is_ascii_digit())
    {
        return false;
    }
    let num = |range: std::ops::Range<usize>| -> Option<u32> { value[range].parse().ok() };
    let (Some(year), Some(month), Some(day)) = (num(0..4), num(5..7), num(8..10)) else {
        return false;
    };
    if !(1..=12).contains(&month) || day == 0 {
        return false;
    }
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = match month {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    day <= days
}

/// Parse a `.search-ms` persistedQuery document.
pub fn parse_search_ms(name: &str, data: &[u8]) -> Result<SavedSearch, String> {
    let text = decode_xml_text(data);
    let root = xml::parse(&text)?;
    if root.name != "persistedQuery" {
        return Err(format!(
            "root element is <{}>, not <persistedQuery>",
            root.name
        ));
    }
    let mut scopes = Vec::new();
    if let Some(scope) = root.find("scope") {
        let mut includes = Vec::new();
        scope.find_all("include", &mut includes);
        for inc in includes {
            if let Some(path) = inc.attr("path") {
                scopes.push(PathBuf::from(path));
            }
        }
    }
    let mut terms: Vec<String> = Vec::new();
    let mut unsupported = Vec::new();
    let mut conditions = Vec::new();
    root.find_all("condition", &mut conditions);
    for cond in conditions {
        // Compound conditions wrap leaf conditions; only leaves
        // carry property/operator/value.
        let Some(property) = cond.attr("property") else {
            continue;
        };
        let operator = cond.attr("operator").unwrap_or("equal");
        let value = cond
            .child("value")
            .map(|v| v.text.clone())
            .unwrap_or_default();
        match property {
            "System.Generic.String" | "System.Search.AutoSummary" => {
                if !value.is_empty() {
                    let (q, mut u) = aqs_to_query(&value);
                    if !q.is_empty() {
                        terms.push(q);
                    }
                    unsupported.append(&mut u);
                }
            }
            "System.FileExtension" => {
                // Exact Explorer form: optional single leading dot
                // over one alphanumeric extension, `equal` only.
                // `..pdf` / `*.pdf` / `.pdf.` are not repaired into
                // a ready ext: term.
                let ext = value.strip_prefix('.').unwrap_or(&value);
                if operator == "equal"
                    && !ext.is_empty()
                    && ext.bytes().all(|b| b.is_ascii_alphanumeric())
                {
                    terms.push(format!("ext:{}", ext.to_ascii_lowercase()));
                } else {
                    unsupported.push(format!("{property} {operator} {value}"));
                }
            }
            "System.Kind" | "System.KindText" => match kind_to_query(&value) {
                Some(t) => terms.push(t.to_string()),
                None => unsupported.push(format!("kind:{value}")),
            },
            "System.Size" => {
                // Unknown operators refuse (never default to
                // equal); the value must be canonical decimal.
                let core_op = match operator {
                    "equal" => Some("="),
                    "greaterThan" => Some(">"),
                    "greaterThanOrEqual" => Some(">="),
                    "lessThan" => Some("<"),
                    "lessThanOrEqual" => Some("<="),
                    _ => None,
                };
                let canonical = !value.is_empty()
                    && value.bytes().all(|b| b.is_ascii_digit())
                    && (value.len() == 1 || !value.starts_with('0'));
                match (
                    core_op,
                    canonical.then(|| value.parse::<u64>().ok()).flatten(),
                ) {
                    (Some(core_op), Some(n)) => terms.push(format!("size:{core_op}{n}")),
                    _ => unsupported.push(format!("System.Size {operator} {value}")),
                }
            }
            "System.DateModified" | "System.DateCreated" => {
                // Values arrive as exact ISO dates or relative
                // keywords. A date-shaped value must be a real
                // calendar date with nothing after it (`2024-13-01`,
                // `2024-01-01junk` refuse); unknown operators and
                // relative keywords under a comparison operator are
                // unsupported, never silently re-interpreted.
                let core_op = match operator {
                    "equal" => Some(""),
                    "greaterThan" | "greaterThanOrEqual" => Some(">"),
                    "lessThan" | "lessThanOrEqual" => Some("<"),
                    _ => None,
                };
                let date_shaped = value.as_bytes().first().is_some_and(u8::is_ascii_digit);
                if date_shaped {
                    match (core_op, valid_iso_date(&value)) {
                        (Some(core_op), true) => {
                            terms.push(format!("dm:{core_op}{value}"));
                        }
                        _ => unsupported.push(format!("{property} {operator} {value}")),
                    }
                } else if operator == "equal" {
                    match aqs_date_to_query(&value) {
                        Some(t) => terms.push(t),
                        None => unsupported.push(format!("{property} {operator} {value}")),
                    }
                } else {
                    unsupported.push(format!("{property} {operator} {value}"));
                }
            }
            "System.FileName" | "System.ItemNameDisplay" => {
                if !value.is_empty() {
                    terms.push(format!("name:{}", q(value.trim_matches('*'))));
                }
            }
            other => unsupported.push(format!("{other} {operator} {value}")),
        }
    }
    Ok(SavedSearch {
        name: name.to_string(),
        scopes,
        query: terms.join(" "),
        unsupported,
        format: SavedSearchFormat::WindowsSearchMs,
    })
}

/// Serialize as `.search-ms` Explorer can open. The core query is
/// carried as an AQS free-text condition (the form Explorer itself
/// writes for search-box searches) plus explicit scope includes.
pub fn write_search_ms(search: &SavedSearch) -> (String, Vec<String>) {
    let (aqs, unsupported) = query_to_aqs(&search.query);
    let mut out = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<persistedQuery version=\"1.0\">\n",
    );
    out.push_str("  <viewInfo iconSize=\"32\" stackIconSize=\"0\" displayName=\"\" autoListFlags=\"0\">\n    <visibleColumns>\n      <column viewField=\"System.ItemNameDisplay\"/>\n      <column viewField=\"System.DateModified\"/>\n      <column viewField=\"System.Size\"/>\n    </visibleColumns>\n    <sortList>\n      <sort viewField=\"System.DateModified\" direction=\"descending\"/>\n    </sortList>\n  </viewInfo>\n");
    out.push_str("  <query>\n    <conditions>\n");
    if !aqs.is_empty() {
        out.push_str(&format!(
            "      <condition type=\"leafCondition\" valueType=\"System.StructuredQueryType.String\" property=\"System.Generic.String\" operator=\"contains\">\n        <value type=\"xsd:string\">{}</value>\n      </condition>\n",
            xml::escape(&aqs)
        ));
    }
    out.push_str("    </conditions>\n    <kindList>\n      <kind name=\"item\"/>\n    </kindList>\n    <scope>\n");
    for scope in &search.scopes {
        out.push_str(&format!(
            "      <include path=\"{}\"/>\n",
            xml::escape(&scope.display().to_string())
        ));
    }
    out.push_str("    </scope>\n  </query>\n</persistedQuery>\n");
    (out, unsupported)
}

/// XML files from Windows are often UTF-16LE with BOM; Finder
/// plists are UTF-8. Decode both.
fn decode_xml_text(data: &[u8]) -> String {
    if data.starts_with(&[0xFF, 0xFE]) {
        let units: Vec<u16> = data[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16_lossy(&units)
    } else if data.starts_with(&[0xFE, 0xFF]) {
        let units: Vec<u16> = data[2..]
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16_lossy(&units)
    } else {
        String::from_utf8_lossy(data)
            .trim_start_matches('\u{feff}')
            .to_string()
    }
}

// ---- macOS .savedSearch (plist) --------------------------------------

/// Parse an XML plist into the shared [`bplist::Value`] model.
pub fn parse_plist_xml(text: &str) -> Result<bplist::Value, String> {
    let root = xml::parse(text)?;
    let dict = if root.name == "plist" {
        root.children.first().ok_or("empty plist")?
    } else {
        &root
    };
    plist_value(dict, 0)
}

fn plist_value(el: &xml::Element, depth: usize) -> Result<bplist::Value, String> {
    if depth > 64 {
        return Err("plist nested too deep".into());
    }
    Ok(match el.name.as_str() {
        "dict" => {
            let mut map = BTreeMap::new();
            let mut children = el.children.iter();
            while let Some(key) = children.next() {
                if key.name != "key" {
                    return Err(format!("expected <key> in dict, found <{}>", key.name));
                }
                let value = children.next().ok_or("dict key without value")?;
                // Duplicate keys poison the dict: last-wins would
                // let a second RawQuery/scope rewrite the first.
                if map
                    .insert(key.text.clone(), plist_value(value, depth + 1)?)
                    .is_some()
                {
                    return Err(format!("duplicate plist key {:?}", key.text));
                }
            }
            bplist::Value::Dict(map)
        }
        "array" => bplist::Value::Array(
            el.children
                .iter()
                .map(|c| plist_value(c, depth + 1))
                .collect::<Result<_, _>>()?,
        ),
        "string" => bplist::Value::Str(el.text.clone()),
        "integer" => bplist::Value::Int(parse_plist_integer(&el.text)?),
        "real" => bplist::Value::Real(parse_plist_real(&el.text)?),
        "true" => bplist::Value::Bool(true),
        "false" => bplist::Value::Bool(false),
        "date" => bplist::Value::Str(el.text.clone()),
        "data" => {
            let cleaned: String = el.text.chars().filter(|c| !c.is_whitespace()).collect();
            bplist::Value::Data(base64_decode(&cleaned).ok_or("bad base64 data")?)
        }
        other => return Err(format!("unknown plist element <{other}>")),
    })
}

/// Canonical plist integer: `-?(0|[1-9][0-9]*)`. Repaired forms
/// (`+5`, `05`, `-0`) are not what Finder/plutil write.
fn parse_plist_integer(text: &str) -> Result<i64, String> {
    let digits = text.strip_prefix('-').unwrap_or(text);
    if digits.is_empty()
        || !digits.bytes().all(|b| b.is_ascii_digit())
        || (digits.len() > 1 && digits.starts_with('0'))
        || text == "-0"
    {
        return Err(format!("bad plist integer {text:?}"));
    }
    text.parse()
        .map_err(|_| format!("bad plist integer {text:?}"))
}

/// Canonical plist real: a finite decimal, or Apple's exact
/// `nan` / `+infinity` / `-infinity` spellings. Rust-spelled
/// `inf`/`NaN`, `.5`, `+1.5`, and overflow-to-infinity refuse.
fn parse_plist_real(text: &str) -> Result<f64, String> {
    match text {
        "nan" => return Ok(f64::NAN),
        "+infinity" => return Ok(f64::INFINITY),
        "-infinity" => return Ok(f64::NEG_INFINITY),
        _ => {}
    }
    let body = text.strip_prefix('-').unwrap_or(text);
    let (mantissa, exponent) = match body.split_once(['e', 'E']) {
        Some((m, e)) => (m, Some(e)),
        None => (body, None),
    };
    let (int, frac) = match mantissa.split_once('.') {
        Some((i, f)) => (i, Some(f)),
        None => (mantissa, None),
    };
    let canonical = !int.is_empty()
        && int.bytes().all(|b| b.is_ascii_digit())
        && (int.len() == 1 || !int.starts_with('0'))
        && frac.is_none_or(|f| !f.is_empty() && f.bytes().all(|b| b.is_ascii_digit()))
        && exponent.is_none_or(|e| {
            let e = e.strip_prefix(['-', '+']).unwrap_or(e);
            !e.is_empty() && e.bytes().all(|b| b.is_ascii_digit())
        });
    if !canonical {
        return Err(format!("bad plist real {text:?}"));
    }
    text.parse::<f64>()
        .ok()
        .filter(|v| v.is_finite())
        .ok_or_else(|| format!("bad plist real {text:?}"))
}

fn base64_decode(s: &str) -> Option<Vec<u8>> {
    fn val(c: u8) -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some(u32::from(c - b'A')),
            b'a'..=b'z' => Some(u32::from(c - b'a') + 26),
            b'0'..=b'9' => Some(u32::from(c - b'0') + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    // Canonical padded base64 only (the writer's form): length a
    // multiple of 4, `=` padding only as the final 1-2 chars, and
    // zero pad bits. Mid-stream/unpadded forms refuse instead of
    // decoding to bytes no writer emitted.
    let bytes = s.as_bytes();
    if bytes.len() % 4 != 0 {
        return None;
    }
    let padding = bytes.iter().rev().take_while(|b| **b == b'=').count();
    if padding > 2 || bytes[..bytes.len() - padding].contains(&b'=') {
        return None;
    }
    let mut out = Vec::new();
    for (index, chunk) in bytes.chunks(4).enumerate() {
        let last = (index + 1) * 4 == bytes.len();
        let take = if last { 4 - padding } else { 4 };
        let mut acc = 0u32;
        for (i, b) in chunk.iter().take(take).enumerate() {
            acc |= val(*b)? << (18 - 6 * i);
        }
        // Pad bits must be zero in the canonical encoding.
        if last && padding == 2 && acc & 0x0000_f000 != 0 {
            return None;
        }
        if last && padding == 1 && acc & 0x0000_00c0 != 0 {
            return None;
        }
        out.push((acc >> 16) as u8);
        if take > 2 {
            out.push((acc >> 8) as u8);
        }
        if take > 3 {
            out.push(acc as u8);
        }
    }
    Some(out)
}

/// Serialize the shared value model as an XML plist (Finder form).
pub fn write_plist_xml(root: &bplist::Value) -> String {
    let mut out = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">\n",
    );
    plist_write(root, 0, &mut out);
    out.push_str("</plist>\n");
    out
}

fn plist_write(v: &bplist::Value, depth: usize, out: &mut String) {
    let pad = "\t".repeat(depth);
    match v {
        bplist::Value::Dict(map) => {
            out.push_str(&format!("{pad}<dict>\n"));
            for (k, val) in map {
                out.push_str(&format!("{pad}\t<key>{}</key>\n", xml::escape(k)));
                plist_write(val, depth + 1, out);
            }
            out.push_str(&format!("{pad}</dict>\n"));
        }
        bplist::Value::Array(items) => {
            out.push_str(&format!("{pad}<array>\n"));
            for item in items {
                plist_write(item, depth + 1, out);
            }
            out.push_str(&format!("{pad}</array>\n"));
        }
        bplist::Value::Str(s) => {
            out.push_str(&format!("{pad}<string>{}</string>\n", xml::escape(s)))
        }
        bplist::Value::Int(i) => out.push_str(&format!("{pad}<integer>{i}</integer>\n")),
        bplist::Value::Real(r) => out.push_str(&format!("{pad}<real>{r}</real>\n")),
        bplist::Value::Bool(true) => out.push_str(&format!("{pad}<true/>\n")),
        bplist::Value::Bool(false) => out.push_str(&format!("{pad}<false/>\n")),
        bplist::Value::Date(d) => out.push_str(&format!("{pad}<real>{d}</real>\n")),
        bplist::Value::Data(d) => {
            out.push_str(&format!("{pad}<data>{}</data>\n", base64_encode(d)))
        }
        bplist::Value::Null | bplist::Value::Uid(_) => {
            out.push_str(&format!("{pad}<string></string>\n"))
        }
    }
}

fn base64_encode(data: &[u8]) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        out.push(TABLE[(n >> 18) as usize & 63] as char);
        out.push(TABLE[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            TABLE[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

/// Parse a `.savedSearch` (XML plist or bplist).
pub fn parse_saved_search_plist(name: &str, data: &[u8]) -> Result<SavedSearch, String> {
    let root = if data.starts_with(b"bplist00") {
        bplist::parse(data)?
    } else {
        parse_plist_xml(&decode_xml_text(data))?
    };
    let dict = root.as_dict().ok_or("savedSearch root is not a dict")?;
    let mut scopes = Vec::new();
    if let Some(criteria) = dict.get("SearchCriteria").and_then(|v| v.as_dict()) {
        if let Some(paths) = criteria
            .get("FXScopeArrayOfPaths")
            .and_then(|v| v.as_array())
        {
            for p in paths {
                if let Some(s) = p.as_str() {
                    // Finder stores scopes with a trailing slash and
                    // sometimes as file:// URLs.
                    let cleaned = s.strip_prefix("file://").unwrap_or(s);
                    scopes.push(PathBuf::from(cleaned.trim_end_matches('/')));
                }
            }
        }
    }
    let raw_query = dict.get("RawQuery").and_then(|v| v.as_str()).unwrap_or("");
    let (query, unsupported) = if raw_query.is_empty() {
        (
            String::new(),
            vec!["no RawQuery in savedSearch".to_string()],
        )
    } else {
        spotlight_to_query(raw_query)
    };
    Ok(SavedSearch {
        name: name.to_string(),
        scopes,
        query,
        unsupported,
        format: SavedSearchFormat::MacSavedSearch,
    })
}

/// Serialize as a `.savedSearch` XML plist Finder can open. The
/// core query becomes a `RawQuery` name predicate where possible;
/// untranslatable terms are reported, and the full core query is
/// also stashed under `CrabbyQuery` so a CrabbyFiles re-import is
/// lossless (Finder ignores unknown keys).
pub fn write_saved_search(search: &SavedSearch) -> (String, Vec<String>) {
    let mut predicates: Vec<String> = Vec::new();
    let mut unsupported = Vec::new();
    for token in split_aqs_tokens(&search.query) {
        if let Some(rest) = token.strip_prefix("name:") {
            predicates.push(format!(
                "(kMDItemDisplayName == '*{}*'cd)",
                rest.trim_matches('"').replace('\'', "")
            ));
        } else if let Some(rest) = token.strip_prefix("ext:") {
            for ext in rest.split(';') {
                predicates.push(format!("(kMDItemFSName == '*.{ext}'cd)"));
            }
        } else if token == "kind:folder" {
            predicates.push("(kMDItemContentTypeTree == 'public.folder')".into());
        } else if let Some(rest) = token.strip_prefix("size:") {
            let (op, num) = split_op(rest);
            if num.chars().all(|c| c.is_ascii_digit()) && !num.is_empty() {
                predicates.push(format!("(kMDItemFSSize {op} {num})"));
            } else {
                unsupported.push(token.clone());
            }
        } else if token.contains(':') || token.starts_with('!') {
            unsupported.push(token);
        } else {
            predicates.push(format!(
                "(kMDItemDisplayName == '*{}*'cd)",
                token.trim_matches('"').replace('\'', "")
            ));
        }
    }
    let raw_query = if predicates.is_empty() {
        "((kMDItemDisplayName == '*'cd))".to_string()
    } else {
        format!("({})", predicates.join(" && "))
    };
    let mut criteria = BTreeMap::new();
    criteria.insert(
        "FXScopeArrayOfPaths".to_string(),
        bplist::Value::Array(
            search
                .scopes
                .iter()
                .map(|p| bplist::Value::Str(format!("{}/", p.display())))
                .collect(),
        ),
    );
    let mut root = BTreeMap::new();
    root.insert("CompatibleVersion".into(), bplist::Value::Int(1));
    root.insert(
        "CrabbyQuery".into(),
        bplist::Value::Str(search.query.clone()),
    );
    root.insert("RawQuery".into(), bplist::Value::Str(raw_query));
    root.insert("SearchCriteria".into(), bplist::Value::Dict(criteria));
    (write_plist_xml(&bplist::Value::Dict(root)), unsupported)
}

fn split_op(s: &str) -> (&str, &str) {
    for op in [">=", "<=", ">", "<", "="] {
        if let Some(rest) = s.strip_prefix(op) {
            return (if op == "=" { "==" } else { op }, rest);
        }
    }
    ("==", s)
}

// ---- Windows .library-ms ----------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LibraryLocation {
    /// As written: a path, a `knownfolder:{GUID}` reference, or a
    /// shell namespace path.
    pub url: String,
    /// Friendly name for known-folder GUIDs ("Documents"), when known.
    pub known_folder: Option<&'static str>,
    pub is_default_save: bool,
    pub is_supported: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsLibrary {
    pub name: String,
    pub pinned: bool,
    /// Folder-type GUID from templateInfo, when present.
    pub folder_type: Option<String>,
    pub locations: Vec<LibraryLocation>,
}

/// Known-folder GUIDs that appear in `.library-ms` files.
pub fn known_folder_name(guid: &str) -> Option<&'static str> {
    // Matched braces or none, exact 8-4-4-4-12 hex groups:
    // `{{GUID}}` / `{GUID` do not repair into a known folder.
    let inner = match (guid.strip_prefix('{'), guid.strip_suffix('}')) {
        (Some(_), Some(_)) => &guid[1..guid.len() - 1],
        (None, None) => guid,
        _ => return None,
    };
    let groups: Vec<&str> = inner.split('-').collect();
    if groups.iter().map(|g| g.len()).collect::<Vec<_>>() != [8, 4, 4, 4, 12]
        || !inner.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
    {
        return None;
    }
    Some(match inner.to_ascii_uppercase().as_str() {
        "7D1D3A04-DEBB-4115-95CF-2F29D5E6F5B0" => "Documents",
        "FDD39AD0-238F-46AF-ADB4-6C85480369C7" => "Documents (user)",
        "33E28130-4E1E-4676-835A-98395C3BC3BB" => "Pictures",
        "A990AE9F-03C9-4E5D-BC9D-0C1E5B7A1B8F" => "Pictures library",
        "2112AB0A-C86A-4FFE-A368-0DE96E47012E" => "Music library",
        "4BD8D571-6D19-48D3-BE97-422220080E43" => "Music (user)",
        "491E922F-5643-4AF4-A7EB-4E7A138D8174" => "Videos library",
        "18989B1D-99B5-455B-841C-AB7C74E4DDFC" => "Videos (user)",
        "374DE290-123F-4565-9164-39C4925E467B" => "Downloads",
        "B4BFCC3A-DB2C-424C-B029-7FE99A87C641" => "Desktop",
        _ => return None,
    })
}

pub fn parse_library_ms(name: &str, data: &[u8]) -> Result<WindowsLibrary, String> {
    let text = decode_xml_text(data);
    let root = xml::parse(&text)?;
    if root.name != "libraryDescription" {
        return Err(format!(
            "root element is <{}>, not <libraryDescription>",
            root.name
        ));
    }
    let lib_name = root
        .child("name")
        .map(|n| n.text.clone())
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| strip_ext(name).to_string());
    // Booleans are the writer's exact `true`/`false`; repaired
    // forms (`TRUE`, `yes`) and garbage never read as ready.
    let pinned = root
        .child("isLibraryPinned")
        .is_some_and(|n| n.text == "true");
    let folder_type = root
        .find("folderType")
        .map(|n| n.text.clone())
        .filter(|n| !n.is_empty());
    let mut locations = Vec::new();
    let mut descs = Vec::new();
    root.find_all("searchConnectorDescription", &mut descs);
    for desc in descs {
        let url = desc.find("url").map(|n| n.text.clone()).unwrap_or_default();
        if url.is_empty() {
            continue;
        }
        // Only the exact `knownfolder:{GUID}` form resolves; a
        // GUID embedded in other text is just a path.
        let known_folder = url
            .strip_prefix("knownfolder:")
            .filter(|rest| rest.starts_with('{') && rest.ends_with('}'))
            .and_then(known_folder_name);
        locations.push(LibraryLocation {
            url,
            known_folder,
            is_default_save: desc
                .child("isDefaultSaveLocation")
                .is_some_and(|n| n.text == "true"),
            // Present-but-not-exact-`true` is unsupported
            // (fail-closed); only absence keeps the default.
            is_supported: desc
                .child("isSupported")
                .map(|n| n.text == "true")
                .unwrap_or(true),
        });
    }
    Ok(WindowsLibrary {
        name: lib_name,
        pinned,
        folder_type,
        locations,
    })
}

pub fn write_library_ms(lib: &WindowsLibrary) -> String {
    let mut out = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<libraryDescription xmlns=\"http://schemas.microsoft.com/windows/2009/library\">\n",
    );
    out.push_str(&format!("  <name>{}</name>\n", xml::escape(&lib.name)));
    out.push_str("  <version>6</version>\n");
    out.push_str(&format!(
        "  <isLibraryPinned>{}</isLibraryPinned>\n",
        lib.pinned
    ));
    if let Some(ft) = &lib.folder_type {
        out.push_str(&format!(
            "  <templateInfo>\n    <folderType>{}</folderType>\n  </templateInfo>\n",
            xml::escape(ft)
        ));
    }
    out.push_str("  <searchConnectorDescriptionList>\n");
    for loc in &lib.locations {
        out.push_str("    <searchConnectorDescription>\n");
        out.push_str(&format!(
            "      <isDefaultSaveLocation>{}</isDefaultSaveLocation>\n",
            loc.is_default_save
        ));
        out.push_str(&format!(
            "      <isSupported>{}</isSupported>\n",
            loc.is_supported
        ));
        out.push_str(&format!(
            "      <simpleLocation>\n        <url>{}</url>\n      </simpleLocation>\n",
            xml::escape(&loc.url)
        ));
        out.push_str("    </searchConnectorDescription>\n");
    }
    out.push_str("  </searchConnectorDescriptionList>\n</libraryDescription>\n");
    out
}

/// A library as a saved search over its locations (the Explorer
/// mental model: a library is a scoped view).
pub fn library_to_saved_search(lib: &WindowsLibrary) -> SavedSearch {
    SavedSearch {
        name: lib.name.clone(),
        scopes: lib
            .locations
            .iter()
            .filter(|l| l.known_folder.is_none())
            .map(|l| PathBuf::from(&l.url))
            .collect(),
        query: String::new(),
        unsupported: lib
            .locations
            .iter()
            .filter_map(|l| {
                l.known_folder
                    .map(|k| format!("known folder {k} needs resolving on this machine"))
            })
            .collect(),
        format: SavedSearchFormat::WindowsSearchMs,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEARCH_MS: &str = r#"<?xml version="1.0"?>
<persistedQuery version="1.0">
  <viewInfo iconSize="32"><visibleColumns><column viewField="System.ItemNameDisplay"/></visibleColumns></viewInfo>
  <query>
    <conditions>
      <condition type="leafCondition" valueType="System.StructuredQueryType.String" property="System.Generic.String" operator="contains"><value type="xsd:string">report kind:document</value></condition>
      <condition type="leafCondition" property="System.FileExtension" operator="equal"><value>.pdf</value></condition>
      <condition type="leafCondition" property="System.Size" operator="greaterThan"><value>1048576</value></condition>
      <condition type="leafCondition" property="System.Author" operator="contains"><value>Roshan</value></condition>
    </conditions>
    <kindList><kind name="item"/></kindList>
    <scope>
      <include path="C:\Users\roshan\Documents"/>
      <include path="D:\Work &amp; Projects"/>
    </scope>
  </query>
</persistedQuery>"#;

    #[test]
    fn parse_search_ms_conditions_and_scope() {
        let s = parse_saved_search("Reports.search-ms", SEARCH_MS.as_bytes()).unwrap();
        assert_eq!(s.name, "Reports");
        assert_eq!(s.scopes.len(), 2);
        assert_eq!(s.scopes[1], PathBuf::from(r"D:\Work & Projects"));
        assert!(s.query.contains("report"), "{}", s.query);
        assert!(s.query.contains("ext:pdf"), "{}", s.query);
        assert!(s.query.contains("size:>1048576"), "{}", s.query);
        assert_eq!(s.unsupported.len(), 1);
        assert!(s.unsupported[0].contains("System.Author"));
    }

    #[test]
    fn search_ms_round_trip() {
        let original = SavedSearch {
            name: "Big PDFs".into(),
            scopes: vec![PathBuf::from("/home/user/docs")],
            query: "ext:pdf size:>1mb dm:week report".into(),
            unsupported: vec![],
            format: SavedSearchFormat::CrabbyCollection,
        };
        let (xml_text, unsupported) = write_search_ms(&original);
        assert!(unsupported.is_empty(), "{unsupported:?}");
        let back = parse_search_ms("Big PDFs", xml_text.as_bytes()).unwrap();
        assert_eq!(back.scopes, original.scopes);
        assert!(back.query.contains("ext:pdf"), "{}", back.query);
        assert!(back.query.contains("size:>1mb"), "{}", back.query);
        assert!(back.query.contains("dm:week"), "{}", back.query);
        assert!(back.query.contains("report"), "{}", back.query);
    }

    #[test]
    fn aqs_translation() {
        let (q, u) = aqs_to_query(
            "kind:picture size:large datemodified:this week ext:jpg;png name:beach author:me",
        );
        assert!(q.contains("ext:jpg;jpeg"), "{q}");
        assert!(q.contains("size:1048577..16777216"), "{q}");
        assert!(q.contains("dm:week"), "{q}");
        assert!(q.contains("ext:jpg;png"), "{q}");
        assert!(q.contains("name:beach"), "{q}");
        assert_eq!(u.len(), 1);
        let (aqs, u2) = query_to_aqs("ext:pdf size:>1mb dm:month report !draft");
        assert!(
            aqs.contains("ext:pdf") && aqs.contains("datemodified:this month"),
            "{aqs}"
        );
        assert_eq!(u2, ["!draft"]);
    }

    const SAVED_SEARCH: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CompatibleVersion</key>
	<integer>1</integer>
	<key>RawQuery</key>
	<string>((kMDItemDisplayName == '*report*'cd) &amp;&amp; (kMDItemContentTypeTree == 'public.image') &amp;&amp; (kMDItemFSSize &gt; 1000) &amp;&amp; (kMDItemUserTags == 'Work'))</string>
	<key>SearchCriteria</key>
	<dict>
		<key>FXScopeArrayOfPaths</key>
		<array>
			<string>/Users/roshan/Documents/</string>
		</array>
	</dict>
</dict>
</plist>"#;

    #[test]
    fn parse_saved_search_spotlight() {
        let s = parse_saved_search("Reports.savedSearch", SAVED_SEARCH.as_bytes()).unwrap();
        assert_eq!(s.name, "Reports");
        assert_eq!(s.scopes, [PathBuf::from("/Users/roshan/Documents")]);
        assert!(s.query.contains("name:report"), "{}", s.query);
        assert!(s.query.contains("ext:jpg"), "{}", s.query);
        assert!(s.query.contains("size:>1000"), "{}", s.query);
        assert_eq!(s.unsupported.len(), 1);
        assert!(s.unsupported[0].contains("tag:Work"));
    }

    #[test]
    fn saved_search_round_trip_and_bplist() {
        let original = SavedSearch {
            name: "Photos".into(),
            scopes: vec![PathBuf::from("/Users/roshan/Pictures")],
            query: "name:beach ext:jpg;png size:>1000".into(),
            unsupported: vec![],
            format: SavedSearchFormat::CrabbyCollection,
        };
        let (xml_text, unsupported) = write_saved_search(&original);
        assert!(unsupported.is_empty(), "{unsupported:?}");
        let back = parse_saved_search_plist("Photos", xml_text.as_bytes()).unwrap();
        assert_eq!(back.scopes, original.scopes);
        assert!(back.query.contains("name:beach"), "{}", back.query);
        assert!(back.query.contains("size:>1000"), "{}", back.query);
        // Binary plist form parses identically.
        let value = parse_plist_xml(&xml_text).unwrap();
        let binary = bplist::write(&value);
        let back2 = parse_saved_search_plist("Photos", &binary).unwrap();
        assert_eq!(back2.query, back.query);
    }

    #[test]
    fn spotlight_dates_and_or_clauses() {
        let (q, _u) = spotlight_to_query(
            "((kMDItemContentModificationDate > $time.today(-7)) && (kMDItemFSName == '*.pdf'cd))",
        );
        assert!(q.contains("dm:7d"), "{q}");
        assert!(q.contains("ext:pdf"), "{q}");
        let (_q, u) = spotlight_to_query(
            "((kMDItemDisplayName == '*a*'cd) || (kMDItemDisplayName == '*b*'cd))",
        );
        assert_eq!(u.len(), 1);
        assert!(u[0].contains("OR clause"));
    }

    const LIBRARY_MS: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<libraryDescription xmlns="http://schemas.microsoft.com/windows/2009/library">
  <name>Documents</name>
  <version>6</version>
  <isLibraryPinned>true</isLibraryPinned>
  <templateInfo><folderType>{7D1D3A04-DEBB-4115-95CF-2F29D5E6F5B0}</folderType></templateInfo>
  <searchConnectorDescriptionList>
    <searchConnectorDescription>
      <isDefaultSaveLocation>true</isDefaultSaveLocation>
      <isSupported>false</isSupported>
      <simpleLocation><url>knownfolder:{FDD39AD0-238F-46AF-ADB4-6C85480369C7}</url></simpleLocation>
    </searchConnectorDescription>
    <searchConnectorDescription>
      <isDefaultSaveLocation>false</isDefaultSaveLocation>
      <isSupported>true</isSupported>
      <simpleLocation><url>D:\Work\Docs</url></simpleLocation>
    </searchConnectorDescription>
  </searchConnectorDescriptionList>
</libraryDescription>"#;

    #[test]
    fn library_ms_parse_write_round_trip() {
        let lib = parse_library_ms("Documents.library-ms", LIBRARY_MS.as_bytes()).unwrap();
        assert_eq!(lib.name, "Documents");
        assert!(lib.pinned);
        assert_eq!(lib.locations.len(), 2);
        assert_eq!(lib.locations[0].known_folder, Some("Documents (user)"));
        assert!(lib.locations[0].is_default_save);
        assert!(!lib.locations[0].is_supported);
        let back = parse_library_ms("Documents", write_library_ms(&lib).as_bytes()).unwrap();
        assert_eq!(back, lib);
        let search = library_to_saved_search(&lib);
        assert_eq!(search.scopes, [PathBuf::from(r"D:\Work\Docs")]);
        assert_eq!(search.unsupported.len(), 1);
    }

    #[test]
    fn xml_parser_entities_cdata_and_hostile() {
        let doc = xml::parse(
            "<root a=\"x &amp; y\"><child><![CDATA[<not>markup</not>]]></child><empty/></root>",
        )
        .unwrap();
        assert_eq!(doc.attr("a"), Some("x & y"));
        assert_eq!(doc.child("child").unwrap().text, "<not>markup</not>");
        assert!(doc.child("empty").is_some());
        // XXE attempt: entity stays literal, never expanded.
        let doc = xml::parse(
            "<!DOCTYPE r [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]><root>&xxe;</root>",
        )
        .unwrap();
        assert_eq!(doc.text, "&xxe;");
        assert!(xml::parse("<root><unclosed></root>").is_err());
        assert!(xml::parse("<root>").is_err());
        let deep = "<a>".repeat(100) + &"</a>".repeat(100);
        assert!(xml::parse(&deep).is_err());
    }

    #[test]
    fn utf16_search_ms() {
        let mut bytes = vec![0xFF, 0xFE];
        for unit in SEARCH_MS.encode_utf16() {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        let s = parse_saved_search("Reports.search-ms", &bytes).unwrap();
        assert!(s.query.contains("ext:pdf"));
    }

    #[test]
    fn proof167_xml_trailing_content_and_duplicate_attrs_poison() {
        // A second root / trailing junk after the root element is
        // not a document Explorer/Finder wrote; accepting it
        // silently drops half the file (false-ready).
        for doc in [
            "<persistedQuery/><persistedQuery/>",
            "<persistedQuery/>junk",
            "<root></root><root/>",
            "<root/> <!-- ok --> junk",
        ] {
            assert!(xml::parse(doc).is_err(), "{doc:?}");
        }
        assert!(xml::parse("<root/> <!-- trailing comment ok -->\n").is_ok());
        // Duplicate attributes: last-wins lets a second property=
        // rewrite the condition the first one declared.
        assert!(xml::parse(r#"<root a="1" a="2"/>"#).is_err());
        // Malformed attributes were silently dropped (and the rest
        // of the tag with them), not refused.
        for doc in [
            "<root a=1/>",
            "<root a/>",
            r#"<root a="1"b="2"/>"#,
            r#"<root a = "1" b/>"#,
            "<root =\"1\"/>",
        ] {
            assert!(xml::parse(doc).is_err(), "{doc:?}");
        }
        let ok = xml::parse(r#"<root a="1" b='2' c = "3"/>"#).unwrap();
        assert_eq!(ok.attr("b"), Some("2"));
    }

    #[test]
    fn proof167_plist_duplicate_keys_and_noncanonical_scalars_poison() {
        // Duplicate dict keys: last-wins rewrites RawQuery/scopes.
        let dup = "<plist version=\"1.0\"><dict><key>RawQuery</key><string>a</string>\
                   <key>RawQuery</key><string>b</string></dict></plist>";
        assert!(parse_plist_xml(dup).is_err());
        // Writer emits canonical scalars only; repaired forms
        // (+5, 05, -0, Rust-spelled inf/NaN, .5) are not plist.
        for bad in [
            "<plist><integer>+5</integer></plist>",
            "<plist><integer>05</integer></plist>",
            "<plist><integer>-0</integer></plist>",
            "<plist><real>inf</real></plist>",
            "<plist><real>NaN</real></plist>",
            "<plist><real>.5</real></plist>",
            "<plist><real>1e999</real></plist>",
            // Base64: padding mid-stream, unpadded, lone char.
            "<plist><data>QQ==QQ==</data></plist>",
            "<plist><data>QQ</data></plist>",
            "<plist><data>Q</data></plist>",
            "<plist><data>QR==</data></plist>",
        ] {
            assert!(parse_plist_xml(bad).is_err(), "{bad:?}");
        }
        // Canonical forms (incl. Apple real spellings) still parse.
        assert_eq!(
            parse_plist_xml("<plist><integer>-5</integer></plist>").unwrap(),
            bplist::Value::Int(-5)
        );
        assert_eq!(
            parse_plist_xml("<plist><data>QQ==</data></plist>").unwrap(),
            bplist::Value::Data(vec![b'A'])
        );
        assert!(parse_plist_xml("<plist><real>+infinity</real></plist>").is_ok());
    }

    #[test]
    fn proof167_search_ms_unknown_operator_and_repaired_values_not_ready() {
        let doc = |property: &str, operator: &str, value: &str| {
            format!(
                "<persistedQuery><query><conditions>\
                 <condition property=\"{property}\" operator=\"{operator}\">\
                 <value>{value}</value></condition></conditions></query></persistedQuery>"
            )
        };
        // Unknown operators must not default to equal / bare date.
        for (property, operator, value) in [
            ("System.Size", "notEqual", "100"),
            ("System.Size", "contains", "100"),
            ("System.DateModified", "notEqual", "2024-01-01"),
            // Repaired values: doubled dots, wildcards, junk dates,
            // impossible dates, non-canonical sizes.
            ("System.FileExtension", "equal", "..pdf"),
            ("System.FileExtension", "equal", "*.pdf"),
            ("System.FileExtension", "equal", ".pdf."),
            ("System.DateModified", "equal", "2024-01-01junk"),
            ("System.DateModified", "equal", "2024-13-01"),
            ("System.DateModified", "equal", "2023-02-29"),
            ("System.Size", "equal", "+100"),
            ("System.Size", "equal", "0100"),
        ] {
            let s = parse_search_ms("x", doc(property, operator, value).as_bytes()).unwrap();
            assert!(
                s.query.is_empty(),
                "{property} {operator} {value}: {}",
                s.query
            );
            assert_eq!(s.unsupported.len(), 1, "{property} {operator} {value}");
        }
        // Canonical Explorer forms still translate.
        let s =
            parse_search_ms("x", doc("System.FileExtension", "equal", ".pdf").as_bytes()).unwrap();
        assert_eq!(s.query, "ext:pdf");
        let s = parse_search_ms(
            "x",
            doc("System.DateModified", "greaterThan", "2024-02-29").as_bytes(),
        )
        .unwrap();
        assert_eq!(s.query, "dm:>2024-02-29");
    }

    #[test]
    fn proof167_library_ms_bool_and_known_folder_exact() {
        // isSupported garbage read as supported (anything but
        // "false"); pinned "TRUE" repaired. Writer emits exact
        // true/false only.
        let doc = "<libraryDescription><name>L</name>\
                   <isLibraryPinned>TRUE</isLibraryPinned>\
                   <searchConnectorDescriptionList><searchConnectorDescription>\
                   <isDefaultSaveLocation>yes</isDefaultSaveLocation>\
                   <isSupported>garbage</isSupported>\
                   <simpleLocation><url>knownfolder:xx{FDD39AD0-238F-46AF-ADB4-6C85480369C7}yy</url></simpleLocation>\
                   </searchConnectorDescription></searchConnectorDescriptionList></libraryDescription>";
        let lib = parse_library_ms("L", doc.as_bytes()).unwrap();
        assert!(!lib.pinned);
        assert!(!lib.locations[0].is_default_save);
        assert!(!lib.locations[0].is_supported);
        assert_eq!(lib.locations[0].known_folder, None);
        // Brace repair: doubled/unmatched braces do not resolve.
        assert_eq!(
            known_folder_name("{{FDD39AD0-238F-46AF-ADB4-6C85480369C7}}"),
            None
        );
        assert_eq!(
            known_folder_name("{FDD39AD0-238F-46AF-ADB4-6C85480369C7"),
            None
        );
        assert_eq!(
            known_folder_name("{FDD39AD0-238F-46AF-ADB4-6C85480369C7}"),
            Some("Documents (user)")
        );
        assert_eq!(
            known_folder_name("FDD39AD0-238F-46AF-ADB4-6C85480369C7"),
            Some("Documents (user)")
        );
    }

    #[test]
    fn execute_against_index() {
        let mut index = SearchIndex::new();
        for (name, path) in [
            ("report.pdf", "/docs/report.pdf"),
            ("report.txt", "/docs/report.txt"),
            ("photo.jpg", "/pics/photo.jpg"),
        ] {
            index.add(crate::search::IndexEntry {
                name: name.into(),
                path: PathBuf::from(path),
                is_dir: false,
                size: 10,
                modified_unix: 0,
                extension: name.rsplit('.').next().unwrap().into(),
            });
        }
        let s = SavedSearch {
            name: "PDFs".into(),
            scopes: vec![PathBuf::from("/docs")],
            query: "ext:pdf".into(),
            unsupported: vec![],
            format: SavedSearchFormat::CrabbyCollection,
        };
        assert_eq!(s.execute_in(&index), [PathBuf::from("/docs/report.pdf")]);
    }
}
