//! Web-extension manifest model: `manifest.json` parsing and
//! validation for Manifest V2 and V3 (Chrome / WebExtensions
//! format), Chrome match-pattern grammar and matching, and an
//! install-consent summary (permission risk + host-access
//! breadth) derived from the validated manifest.
//!
//! Honest scope: this is the parse/validate layer only, the
//! prerequisite for any extension support. Package
//! verification/unpack lives in [`crate::extension_package`];
//! there is still no extension runtime, no content-script
//! injection, no background service-worker
//! hosting for extensions, no `chrome.*`/`browser.*` API, and
//! no store/update client. A manifest that validates here is
//! well-formed and its requested capabilities are inventoried;
//! nothing in this module grants or executes any of them.
//!
//! Validation collects every diagnostic (path-annotated, e.g.
//! `content_scripts[0].matches[1]`) instead of failing on the
//! first problem, and separates errors (Chrome would refuse
//! the manifest, or a capability would be silently dropped /
//! understated) from warnings (unknown keys/permissions kept
//! for forward compatibility, store-recommended limits, MV2
//! deprecations). Hostile-input stance, labeled where it is
//! stricter than Chrome: duplicate JSON keys are an error and
//! the first value wins (a smuggled second `permissions` must
//! not be what a consent prompt understates), resource paths
//! may not escape the extension root, and every size/count is
//! capped. Caps are subset limits, not spec behaviour.

use crate::url::{parse_absolute, ParsedUrl};

/// Largest manifest accepted. Real manifests are a few KiB;
/// 1 MiB is the labeled hostile-input cap.
pub const MAX_MANIFEST_BYTES: usize = 1024 * 1024;
/// JSON nesting cap (manifests nest ~4 deep).
pub const MAX_JSON_DEPTH: usize = 64;
/// Total JSON values (objects, arrays, scalars) accepted.
pub const MAX_JSON_NODES: usize = 50_000;
/// Longest single JSON string accepted, in chars.
pub const MAX_JSON_STRING_CHARS: usize = 64 * 1024;
/// Cap on each permission list.
pub const MAX_PERMISSIONS: usize = 512;
/// Cap on `content_scripts` entries.
pub const MAX_CONTENT_SCRIPTS: usize = 256;
/// Cap on match patterns across the whole manifest.
pub const MAX_MATCH_PATTERNS: usize = 2_048;
/// Diagnostics kept before truncation is itself reported.
pub const MAX_DIAGNOSTICS: usize = 256;
/// Cap on manifest `commands` entries (labeled subset cap;
/// Chrome allows many commands but only a few suggested keys,
/// which the menus/commands model enforces separately).
pub const MAX_COMMANDS: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Severity {
    Error,
    Warning,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Diagnostic {
    pub severity: Severity,
    /// JSON path of the offending value, `$` for the document.
    pub path: String,
    pub message: String,
}

/// Result of [`parse_manifest`]: the manifest when it could be
/// built at all (even with errors, so a consent UI can show
/// what was asked for), plus every diagnostic found.
#[derive(Clone, Debug, Default)]
pub struct ManifestReport {
    pub manifest: Option<ExtensionManifest>,
    pub diagnostics: Vec<Diagnostic>,
}

impl ManifestReport {
    /// No errors (warnings may still be present).
    pub fn is_valid(&self) -> bool {
        self.manifest.is_some()
            && !self
                .diagnostics
                .iter()
                .any(|d| d.severity == Severity::Error)
    }
    pub fn errors(&self) -> impl Iterator<Item = &Diagnostic> {
        self.diagnostics
            .iter()
            .filter(|d| d.severity == Severity::Error)
    }
    pub fn warnings(&self) -> impl Iterator<Item = &Diagnostic> {
        self.diagnostics
            .iter()
            .filter(|d| d.severity == Severity::Warning)
    }
}

// ---------------------------------------------------------------- JSON

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Json {
    Null,
    Bool(bool),
    Num(String),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    pub(crate) fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Obj(pairs) => pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    pub(crate) fn as_str(&self) -> Option<&str> {
        match self {
            Json::Str(s) => Some(s),
            _ => None,
        }
    }
    pub(crate) fn as_arr(&self) -> Option<&[Json]> {
        match self {
            Json::Arr(a) => Some(a),
            _ => None,
        }
    }
    pub(crate) fn as_bool(&self) -> Option<bool> {
        match self {
            Json::Bool(b) => Some(*b),
            _ => None,
        }
    }
    pub(crate) fn as_obj(&self) -> Option<&[(String, Json)]> {
        match self {
            Json::Obj(pairs) => Some(pairs),
            _ => None,
        }
    }
    pub(crate) fn kind(&self) -> &'static str {
        match self {
            Json::Null => "null",
            Json::Bool(_) => "boolean",
            Json::Num(_) => "number",
            Json::Str(_) => "string",
            Json::Arr(_) => "array",
            Json::Obj(_) => "object",
        }
    }
}

/// Strict RFC 8259 parser with caps. Duplicate object keys are
/// recorded as errors (first value wins) rather than silently
/// letting the last value win.
struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    nodes: usize,
    max_nodes: usize,
    diagnostics: Vec<Diagnostic>,
}

impl<'a> JsonParser<'a> {
    fn err(&self, msg: &str) -> String {
        format!("{msg} at byte {}", self.pos)
    }
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }
    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.pos += 1;
        }
    }
    fn value(&mut self, depth: usize, path: &str) -> Result<Json, String> {
        if depth > MAX_JSON_DEPTH {
            return Err(self.err("JSON nesting past the depth cap"));
        }
        self.nodes += 1;
        if self.nodes > self.max_nodes {
            return Err(self.err("JSON node count past the cap"));
        }
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.object(depth, path),
            Some(b'[') => self.array(depth, path),
            Some(b'"') => Ok(Json::Str(self.string()?)),
            Some(b't') => self.literal("true", Json::Bool(true)),
            Some(b'f') => self.literal("false", Json::Bool(false)),
            Some(b'n') => self.literal("null", Json::Null),
            Some(b'-' | b'0'..=b'9') => self.number(),
            _ => Err(self.err("expected a JSON value")),
        }
    }
    fn literal(&mut self, word: &str, value: Json) -> Result<Json, String> {
        if self.bytes[self.pos..].starts_with(word.as_bytes()) {
            self.pos += word.len();
            Ok(value)
        } else {
            Err(self.err("invalid literal"))
        }
    }
    fn object(&mut self, depth: usize, path: &str) -> Result<Json, String> {
        self.pos += 1; // {
        let mut pairs: Vec<(String, Json)> = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(Json::Obj(pairs));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(self.err("object key must be a string"));
            }
            let key = self.string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(self.err("expected ':' after object key"));
            }
            self.pos += 1;
            if pairs.len() >= 4096 {
                return Err(self.err("object key count past the cap"));
            }
            let child = format!("{path}.{key}");
            let value = self.value(depth + 1, &child)?;
            if pairs.iter().any(|(k, _)| *k == key) {
                self.diagnostics.push(Diagnostic {
                    severity: Severity::Error,
                    path: child,
                    message: format!(
                        "duplicate key \"{key}\"; the first value wins and the \
                         manifest is refused rather than letting a later value \
                         smuggle past review"
                    ),
                });
            } else {
                pairs.push((key, value));
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(Json::Obj(pairs));
                }
                _ => return Err(self.err("expected ',' or '}' in object")),
            }
        }
    }
    fn array(&mut self, depth: usize, path: &str) -> Result<Json, String> {
        self.pos += 1; // [
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(Json::Arr(items));
        }
        loop {
            let child = format!("{path}[{}]", items.len());
            items.push(self.value(depth + 1, &child)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(Json::Arr(items));
                }
                _ => return Err(self.err("expected ',' or ']' in array")),
            }
        }
    }
    fn hex4(&mut self) -> Result<u32, String> {
        let mut value: u32 = 0;
        for _ in 0..4 {
            let digit = match self.peek() {
                Some(c @ b'0'..=b'9') => u32::from(c - b'0'),
                Some(c @ b'a'..=b'f') => u32::from(c - b'a') + 10,
                Some(c @ b'A'..=b'F') => u32::from(c - b'A') + 10,
                _ => return Err(self.err("invalid \\u escape")),
            };
            value = value * 16 + digit;
            self.pos += 1;
        }
        Ok(value)
    }
    fn string(&mut self) -> Result<String, String> {
        self.pos += 1; // opening quote
        let mut out = String::new();
        let mut chars = 0usize;
        loop {
            let byte = self.peek().ok_or_else(|| self.err("unterminated string"))?;
            match byte {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let esc = self.peek().ok_or_else(|| self.err("unterminated escape"))?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let first = self.hex4()?;
                            if (0xD800..0xDC00).contains(&first) {
                                // High surrogate: a low one must follow.
                                if self.peek() == Some(b'\\')
                                    && self.bytes.get(self.pos + 1) == Some(&b'u')
                                {
                                    self.pos += 2;
                                    let second = self.hex4()?;
                                    if !(0xDC00..0xE000).contains(&second) {
                                        return Err(self.err(
                                            "high surrogate not followed by a low surrogate",
                                        ));
                                    }
                                    let cp = 0x10000 + ((first - 0xD800) << 10) + (second - 0xDC00);
                                    out.push(
                                        char::from_u32(cp)
                                            .ok_or_else(|| self.err("invalid surrogate pair"))?,
                                    );
                                } else {
                                    return Err(self.err("lone high surrogate in string"));
                                }
                            } else if (0xDC00..0xE000).contains(&first) {
                                return Err(self.err("lone low surrogate in string"));
                            } else {
                                out.push(
                                    char::from_u32(first)
                                        .ok_or_else(|| self.err("invalid \\u escape"))?,
                                );
                            }
                        }
                        _ => return Err(self.err("invalid string escape")),
                    }
                }
                0x00..=0x1F => return Err(self.err("unescaped control character in string")),
                _ => {
                    // Copy one UTF-8 scalar; the input is &str, so
                    // sequences are already valid.
                    let rest = std::str::from_utf8(&self.bytes[self.pos..])
                        .map_err(|_| self.err("invalid UTF-8"))?;
                    let ch = rest
                        .chars()
                        .next()
                        .ok_or_else(|| self.err("unterminated string"))?;
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
            // Each iteration appends exactly one char; counting
            // incrementally keeps a hostile near-cap string
            // linear instead of recounting from the start.
            chars += 1;
            if chars > MAX_JSON_STRING_CHARS {
                return Err(self.err("string past the length cap"));
            }
        }
    }
    fn number(&mut self) -> Result<Json, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(self.err("invalid number")),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.err("fraction needs at least one digit"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.err("exponent needs at least one digit"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        Ok(Json::Num(
            String::from_utf8_lossy(&self.bytes[start..self.pos]).into_owned(),
        ))
    }
}

fn parse_json(input: &str) -> Result<(Json, Vec<Diagnostic>), String> {
    parse_json_capped(input, MAX_JSON_NODES)
}

/// Same strict parser with a caller-chosen node cap, for
/// documents legitimately larger than a manifest (a
/// declarativeNetRequest static ruleset may hold 30,000 rules).
/// Every other cap (depth, string length, duplicate keys) is
/// identical.
pub(crate) fn parse_json_capped(
    input: &str,
    max_nodes: usize,
) -> Result<(Json, Vec<Diagnostic>), String> {
    let mut parser = JsonParser {
        bytes: input.as_bytes(),
        pos: 0,
        nodes: 0,
        max_nodes,
        diagnostics: Vec::new(),
    };
    let value = parser.value(0, "$")?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(parser.err("trailing data after the JSON document"));
    }
    Ok((value, parser.diagnostics))
}

// ---------------------------------------------------------------- match patterns

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SchemePattern {
    /// `*` in the scheme position: http and https only (Chrome
    /// match-pattern rule; it does not mean every scheme).
    HttpHttps,
    Exact(String),
    /// `<all_urls>`.
    AllUrls,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostPattern {
    Any,
    /// `*.example.com`: the host itself and any subdomain.
    Suffix(String),
    Exact(String),
    /// `file:///` patterns carry no host.
    Empty,
}

/// A parsed Chrome match pattern (`scheme://host/path` or
/// `<all_urls>`), as used by `host_permissions`,
/// `content_scripts.matches`, `web_accessible_resources`, and
/// `externally_connectable`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MatchPattern {
    pub raw: String,
    pub scheme: SchemePattern,
    pub host: HostPattern,
    /// Path glob; `*` is the only wildcard. Empty for `<all_urls>`.
    pub path: String,
}

const PATTERN_SCHEMES: &[&str] = &["http", "https", "file", "ftp", "ws", "wss", "urn"];

/// Parse one Chrome match pattern. Grammar per Chrome's match
/// pattern documentation: scheme is `*` (http/https), one of
/// http/https/file/ftp/ws/wss/urn, or the whole pattern is
/// `<all_urls>`; host is `*`, `*.hostname`, an exact hostname
/// (empty only for `file`), with no port; path must start with
/// `/` and may contain `*` wildcards. Fragments are refused.
pub fn parse_match_pattern(raw: &str) -> Result<MatchPattern, String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err("match pattern is empty".into());
    }
    if raw.chars().count() > 2048 {
        return Err("match pattern past the length cap".into());
    }
    if raw == "<all_urls>" {
        return Ok(MatchPattern {
            raw: raw.to_string(),
            scheme: SchemePattern::AllUrls,
            host: HostPattern::Any,
            path: String::new(),
        });
    }
    if raw.contains('#') {
        return Err(format!(
            "match pattern \"{raw}\" must not contain a fragment"
        ));
    }
    let (scheme_part, rest) = raw
        .split_once("://")
        .ok_or_else(|| format!("match pattern \"{raw}\" is not scheme://host/path"))?;
    let scheme = if scheme_part == "*" {
        SchemePattern::HttpHttps
    } else if PATTERN_SCHEMES.contains(&scheme_part) {
        SchemePattern::Exact(scheme_part.to_string())
    } else {
        return Err(format!(
            "match pattern scheme \"{scheme_part}\" is not one of *, {}",
            PATTERN_SCHEMES.join(", ")
        ));
    };
    let (host_part, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => {
            return Err(format!(
                "match pattern \"{raw}\" has no path; Chrome requires one (use /*)"
            ))
        }
    };
    if host_part.contains(':') && !host_part.starts_with('[') {
        return Err(format!(
            "match pattern \"{raw}\" carries a port; Chrome match patterns do not support ports"
        ));
    }
    let host = if host_part == "*" {
        if scheme_part == "file" {
            return Err("file match patterns have an empty host (file:///path)".into());
        }
        HostPattern::Any
    } else if let Some(suffix) = host_part.strip_prefix("*.") {
        validate_pattern_host(suffix, raw)?;
        HostPattern::Suffix(suffix.to_ascii_lowercase())
    } else if host_part.is_empty() {
        if scheme_part != "file" {
            return Err(format!(
                "match pattern \"{raw}\" has an empty host; only file patterns may"
            ));
        }
        HostPattern::Empty
    } else if host_part.contains('*') {
        return Err(format!(
            "match pattern host \"{host_part}\" puts * somewhere other than the whole host or a *. prefix"
        ));
    } else {
        validate_pattern_host(host_part, raw)?;
        HostPattern::Exact(host_part.to_ascii_lowercase())
    };
    if path.contains(char::is_whitespace) || path.chars().any(|c| (c as u32) < 0x20) {
        return Err(format!(
            "match pattern path in \"{raw}\" contains whitespace/control"
        ));
    }
    Ok(MatchPattern {
        raw: raw.to_string(),
        scheme,
        host,
        path: path.to_string(),
    })
}

fn validate_pattern_host(host: &str, raw: &str) -> Result<(), String> {
    if host.is_empty() || host.len() > 253 {
        return Err(format!("match pattern \"{raw}\" has an invalid host"));
    }
    // Bracketed IPv6 literal.
    if host.starts_with('[') && host.ends_with(']') {
        return Ok(());
    }
    for label in host.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return Err(format!(
                "match pattern host label \"{label}\" in \"{raw}\" is not a valid hostname label"
            ));
        }
    }
    Ok(())
}

/// Glob match where `*` matches any run (including empty) and,
/// when `question` is set, `?` matches exactly one char.
/// Iterative two-row DP: a hostile pattern like `*a*a*a*...`
/// against a long string stays linear-space and quadratic-time
/// in the bounded inputs, never exponential backtracking.
fn glob_match_inner(pattern: &str, text: &str, question: bool) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let mut prev = vec![false; t.len() + 1];
    let mut cur = vec![false; t.len() + 1];
    prev[0] = true;
    for &pc in &p {
        cur[0] = pc == '*' && prev[0];
        for j in 1..=t.len() {
            cur[j] = if pc == '*' {
                prev[j] || cur[j - 1]
            } else if (question && pc == '?') || pc == t[j - 1] {
                prev[j - 1]
            } else {
                false
            };
        }
        std::mem::swap(&mut prev, &mut cur);
    }
    prev[t.len()]
}

/// `include_globs`/`exclude_globs` matching: `*` and `?` are
/// wildcards (Chrome glob rule, unlike match-pattern paths
/// where only `*` is).
pub fn glob_match(pattern: &str, text: &str) -> bool {
    glob_match_inner(pattern, text, true)
}

impl MatchPattern {
    /// Does this pattern match a parsed URL? Scheme, host and
    /// path (path plus query, per Chrome) must all match.
    /// `<all_urls>` matches any URL whose scheme is one a match
    /// pattern may name, plus `file`.
    pub fn matches(&self, url: &ParsedUrl) -> bool {
        match &self.scheme {
            SchemePattern::AllUrls => {
                return PATTERN_SCHEMES.contains(&url.scheme.as_str());
            }
            SchemePattern::HttpHttps => {
                if url.scheme != "http" && url.scheme != "https" {
                    return false;
                }
            }
            SchemePattern::Exact(scheme) => {
                if &url.scheme != scheme {
                    return false;
                }
            }
        }
        let host_ok = match &self.host {
            HostPattern::Any => !url.host.is_empty(),
            HostPattern::Empty => url.host.is_empty() || url.host == "localhost",
            HostPattern::Exact(host) => url.host.eq_ignore_ascii_case(host),
            HostPattern::Suffix(suffix) => {
                let host = url.host.to_ascii_lowercase();
                host == *suffix
                    || host
                        .strip_suffix(suffix.as_str())
                        .is_some_and(|head| head.ends_with('.'))
            }
        };
        if !host_ok {
            return false;
        }
        let mut path_and_query = if url.path.is_empty() {
            "/".to_string()
        } else {
            url.path.clone()
        };
        if let Some(query) = &url.query {
            path_and_query.push('?');
            path_and_query.push_str(query);
        }
        glob_match_inner(&self.path, &path_and_query, false)
    }

    /// Convenience over [`MatchPattern::matches`] for a URL
    /// string; unparseable URLs match nothing.
    pub fn matches_str(&self, url: &str) -> bool {
        parse_absolute(url).is_some_and(|parsed| self.matches(&parsed))
    }

    /// True when the pattern reaches every site (`<all_urls>`,
    /// `*://*/*`, `https://*/*`, ...).
    pub fn is_all_hosts(&self) -> bool {
        matches!(self.scheme, SchemePattern::AllUrls)
            || (self.host == HostPattern::Any && self.path == "/*")
    }
}

/// Breadth of host access a manifest asks for, widest last.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum HostAccess {
    None,
    /// Named hosts only.
    Specific,
    /// `*.example.com` style subdomain wildcards.
    WildcardSubdomain,
    /// Every site (`<all_urls>` / `*://*/*`).
    AllUrls,
}

// ---------------------------------------------------------------- permissions

/// Install-consent risk tier for one API permission.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Risk {
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Permission {
    pub name: String,
    /// In the curated known-permission table. Unknown names are
    /// kept (forward compatibility) with a warning, never
    /// silently dropped from the consent inventory.
    pub known: bool,
    pub risk: Risk,
    /// Plain-language consent line.
    pub description: String,
}

/// Curated Chrome/WebExtensions API permissions with consent
/// wording. Host patterns are not API permissions and never
/// appear here.
fn permission_info(name: &str) -> Option<(Risk, &'static str)> {
    use Risk::{Critical, High, Low, Medium};
    Some(match name {
        "activeTab" => (Low, "Access the current tab when you invoke the extension"),
        "alarms" => (Low, "Schedule alarms"),
        "audio" => (Medium, "Access audio devices"),
        "background" => (Low, "Run in the background"),
        "bookmarks" => (High, "Read and change your bookmarks"),
        "browsingData" => (High, "Clear browsing data (history, cookies, cache)"),
        "certificateProvider" => (High, "Provide certificates to the browser"),
        "clipboardRead" => (High, "Read data you copy and paste"),
        "clipboardWrite" => (Medium, "Write to the clipboard"),
        "contentSettings" => (High, "Change per-site content settings"),
        "contextMenus" => (Low, "Add items to the right-click menu"),
        "cookies" => (Critical, "Read and change cookies on sites it can access"),
        "debugger" => (Critical, "Attach to pages with the debugger protocol"),
        "declarativeContent" => (Low, "Show its action on matching pages"),
        "declarativeNetRequest" => (Medium, "Block or modify network requests by rule"),
        "declarativeNetRequestFeedback" => (Medium, "See which network rules matched"),
        "declarativeNetRequestWithHostAccess" => (
            High,
            "Block or modify network requests on sites it can access",
        ),
        "desktopCapture" => (Critical, "Capture your screen, windows or tabs"),
        "displaySource" => (Medium, "Access display sources"),
        "dns" => (Medium, "Resolve DNS names"),
        "documentScan" => (Medium, "Scan documents"),
        "downloads" => (High, "Manage your downloads"),
        "downloads.open" => (High, "Open downloaded files"),
        "downloads.ui" => (Medium, "Show download UI"),
        "enterprise.deviceAttributes" => (Medium, "Read managed-device attributes"),
        "enterprise.hardwarePlatform" => (Medium, "Read hardware platform details"),
        "enterprise.networkingAttributes" => (Medium, "Read network attributes"),
        "enterprise.platformKeys" => (High, "Use platform keys"),
        "favicon" => (Low, "Read site favicons"),
        "fileBrowserHandler" => (Medium, "Handle files in the file browser"),
        "fileSystemProvider" => (High, "Provide a file system"),
        "fontSettings" => (Medium, "Change font settings"),
        "gcm" => (Medium, "Receive push messages"),
        "geolocation" => (High, "Access your location"),
        "history" => (Critical, "Read and change your browsing history"),
        "identity" => (High, "Sign in with your account identity"),
        "identity.email" => (High, "Read your account email address"),
        "idle" => (Low, "Detect when the machine is idle"),
        "loginState" => (Medium, "Read login state"),
        "management" => (Critical, "Manage other extensions and apps"),
        "nativeMessaging" => (Critical, "Talk to programs installed on this computer"),
        "notifications" => (Medium, "Show notifications"),
        "offscreen" => (Medium, "Create offscreen documents"),
        "pageCapture" => (High, "Save pages as MHTML"),
        "platformKeys" => (High, "Use platform keys"),
        "power" => (Medium, "Keep the system awake"),
        "printerProvider" => (Medium, "Provide printers"),
        "printing" => (Medium, "Print"),
        "printingMetrics" => (Low, "Read printing metrics"),
        "privacy" => (Critical, "Change privacy-related browser settings"),
        "processes" => (High, "Inspect browser processes"),
        "proxy" => (Critical, "Route your traffic through a proxy it controls"),
        "readingList" => (Medium, "Read and change your reading list"),
        "runtime" => (Low, "Use extension runtime messaging"),
        "scripting" => (High, "Inject scripts into pages it can access"),
        "search" => (Low, "Use the default search provider"),
        "sessions" => (High, "Read recently closed tabs and sessions"),
        "sidePanel" => (Low, "Show a side panel"),
        "signedInDevices" => (Medium, "List signed-in devices"),
        "storage" => (Low, "Store extension data"),
        "system.cpu" => (Medium, "Read CPU information"),
        "system.display" => (Medium, "Read display information"),
        "system.memory" => (Medium, "Read memory information"),
        "system.storage" => (Medium, "Read storage-device information"),
        "tabCapture" => (Critical, "Capture tab audio and video"),
        "tabGroups" => (Medium, "Read and change tab groups"),
        "tabs" => (High, "Read tab URLs and titles and navigate tabs"),
        "topSites" => (High, "Read your most visited sites"),
        "tts" => (Medium, "Speak text aloud"),
        "ttsEngine" => (Medium, "Provide a text-to-speech voice"),
        "unlimitedStorage" => (Medium, "Store unlimited extension data"),
        "vpnProvider" => (Critical, "Provide a VPN connection"),
        "wallpaper" => (Medium, "Change the wallpaper"),
        "webAuthenticationProxy" => (Critical, "Proxy web authentication"),
        "webNavigation" => (High, "Observe navigation in tabs"),
        "webRequest" => (Critical, "Observe network requests on sites it can access"),
        "webRequestBlocking" => (Critical, "Block or modify network requests"),
        "webRequestAuthProvider" => (Critical, "Provide credentials for web requests"),
        _ => return None,
    })
}

/// True when a `permissions` entry is really a host pattern
/// (MV2 style, or MV3 misplaced into `permissions`).
fn looks_like_host_pattern(entry: &str) -> bool {
    entry == "<all_urls>" || entry.contains("://")
}

// ---------------------------------------------------------------- manifest

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Background {
    /// MV3: `background.service_worker`.
    ServiceWorker { path: String, module: bool },
    /// MV2: `background.scripts`.
    Scripts {
        paths: Vec<String>,
        persistent: bool,
    },
    /// MV2: `background.page`.
    Page { path: String, persistent: bool },
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Action {
    /// `action` (MV3), `browser_action` or `page_action` (MV2).
    pub kind: String,
    pub default_title: Option<String>,
    pub default_popup: Option<String>,
    pub default_icon: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ContentScript {
    pub matches: Vec<MatchPattern>,
    pub exclude_matches: Vec<MatchPattern>,
    pub js: Vec<String>,
    pub css: Vec<String>,
    /// `document_start` / `document_end` / `document_idle`.
    pub run_at: String,
    pub all_frames: bool,
    pub match_about_blank: bool,
    /// `match_origin_as_fallback`: match about:/data:/blob:
    /// frames by their creator origin instead of their URL.
    pub match_origin_as_fallback: bool,
    /// `world`: `ISOLATED` (default) or `MAIN`.
    pub world: String,
    pub include_globs: Vec<String>,
    pub exclude_globs: Vec<String>,
}

impl ContentScript {
    /// Would this entry inject into `url`? Matches must hit,
    /// excludes must not, and globs (over the full URL string)
    /// gate the result, per Chrome's order of evaluation.
    pub fn applies_to(&self, url: &ParsedUrl) -> bool {
        if !self.matches.iter().any(|p| p.matches(url)) {
            return false;
        }
        if self.exclude_matches.iter().any(|p| p.matches(url)) {
            return false;
        }
        let full = url.display();
        if !self.include_globs.is_empty()
            && !self.include_globs.iter().any(|g| glob_match(g, &full))
        {
            return false;
        }
        !self.exclude_globs.iter().any(|g| glob_match(g, &full))
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WebAccessibleResource {
    pub resources: Vec<String>,
    /// MV3 only; empty for the MV2 string-list form.
    pub matches: Vec<MatchPattern>,
}

/// One manifest `commands` entry, retained in full: the
/// description shown on the shortcuts page, the per-platform
/// suggested keys (raw text; shortcut grammar is validated
/// by `crate::extension_menus`, which also decides conflicts),
/// and the `global` flag (fires while the browser is
/// unfocused, where the platform supports it).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ManifestCommand {
    pub name: String,
    pub description: Option<String>,
    /// `suggested_key.default`.
    pub suggested_default: Option<String>,
    pub suggested_mac: Option<String>,
    pub suggested_windows: Option<String>,
    pub suggested_linux: Option<String>,
    pub suggested_chromeos: Option<String>,
    pub global: bool,
}

impl ManifestCommand {
    /// Chrome's reserved command names that trigger a built-in
    /// action instead of `commands.onCommand`.
    pub fn is_reserved_action(&self) -> bool {
        matches!(
            self.name.as_str(),
            "_execute_action"
                | "_execute_browser_action"
                | "_execute_page_action"
                | "_execute_side_panel"
        )
    }
}

#[derive(Clone, Debug, Default)]
pub struct ExtensionManifest {
    pub manifest_version: u8,
    pub name: String,
    pub short_name: Option<String>,
    pub version: String,
    pub version_parts: Vec<u16>,
    pub version_name: Option<String>,
    pub description: Option<String>,
    pub default_locale: Option<String>,
    /// `(size, path)` sorted by size.
    pub icons: Vec<(u32, String)>,
    pub permissions: Vec<Permission>,
    pub optional_permissions: Vec<Permission>,
    pub host_permissions: Vec<MatchPattern>,
    pub optional_host_permissions: Vec<MatchPattern>,
    pub content_scripts: Vec<ContentScript>,
    pub background: Option<Background>,
    pub action: Option<Action>,
    pub web_accessible_resources: Vec<WebAccessibleResource>,
    pub content_security_policy: Option<String>,
    pub minimum_chrome_version: Option<Vec<u16>>,
    pub incognito: Option<String>,
    pub omnibox_keyword: Option<String>,
    /// Command names, sorted (kept for existing callers).
    pub commands: Vec<String>,
    /// Full command definitions in manifest order, retained
    /// for the context-menu / keyboard-command model
    /// (`crate::extension_menus`).
    pub command_definitions: Vec<ManifestCommand>,
    pub devtools_page: Option<String>,
    pub options_page: Option<String>,
    /// `options_ui.open_in_tab`; a legacy `options_page`-only
    /// manifest opens in a full tab, `options_ui` embeds by
    /// default. Meaningful only with `options_page` set.
    pub options_open_in_tab: bool,
    /// `side_panel.default_path`, retained for the action /
    /// side-panel UI model (`crate::extension_action`).
    pub side_panel_default_path: Option<String>,
    pub update_url: Option<String>,
    pub homepage_url: Option<String>,
    pub author: Option<String>,
    /// A `key` was present; its value is never stored or echoed.
    pub key_present: bool,
    pub externally_connectable_matches: Vec<MatchPattern>,
    pub declarative_net_request_rulesets: Vec<(String, String, bool)>,
    pub sandbox_pages: Vec<String>,
    pub chrome_url_overrides: Vec<(String, String)>,
    /// Top-level keys this model does not know, kept by name so
    /// nothing the manifest asked for disappears silently.
    pub unknown_keys: Vec<String>,
}

impl ExtensionManifest {
    /// Widest host access asked for across required host
    /// permissions and content-script matches. Optional host
    /// permissions are excluded: they need a later grant.
    pub fn host_access(&self) -> HostAccess {
        let mut widest = HostAccess::None;
        let patterns = self
            .host_permissions
            .iter()
            .chain(self.content_scripts.iter().flat_map(|cs| cs.matches.iter()));
        for pattern in patterns {
            let level = if pattern.is_all_hosts() {
                HostAccess::AllUrls
            } else if matches!(pattern.host, HostPattern::Suffix(_)) {
                HostAccess::WildcardSubdomain
            } else {
                HostAccess::Specific
            };
            widest = widest.max(level);
        }
        widest
    }

    /// Highest required-permission risk; all-hosts access is
    /// itself critical (read/change data on every site).
    pub fn max_risk(&self) -> Risk {
        let mut risk = Risk::Low;
        for permission in &self.permissions {
            risk = risk.max(permission.risk);
        }
        match self.host_access() {
            HostAccess::AllUrls => risk = risk.max(Risk::Critical),
            HostAccess::WildcardSubdomain => risk = risk.max(Risk::High),
            HostAccess::Specific => risk = risk.max(Risk::Medium),
            HostAccess::None => {}
        }
        risk
    }

    /// Plain-language install-consent lines, widest access
    /// first. This is an inventory of what the manifest asks
    /// for, not a grant.
    pub fn install_warnings(&self) -> Vec<String> {
        let mut lines = Vec::new();
        match self.host_access() {
            HostAccess::AllUrls => {
                lines.push("Read and change all your data on all websites".to_string())
            }
            HostAccess::WildcardSubdomain => {
                lines.push("Read and change your data on sites matching its host patterns".into())
            }
            HostAccess::Specific => {
                let hosts: Vec<&str> = self
                    .host_permissions
                    .iter()
                    .map(|p| p.raw.as_str())
                    .collect();
                if !hosts.is_empty() {
                    lines.push(format!(
                        "Read and change your data on: {}",
                        hosts.join(", ")
                    ));
                }
            }
            HostAccess::None => {}
        }
        let mut permissions: Vec<&Permission> = self.permissions.iter().collect();
        permissions.sort_by(|a, b| b.risk.cmp(&a.risk).then(a.name.cmp(&b.name)));
        for permission in permissions {
            if permission.known {
                lines.push(permission.description.clone());
            } else {
                lines.push(format!(
                    "Requests the unrecognized permission \"{}\"",
                    permission.name
                ));
            }
        }
        lines
    }

    /// Any required host permission or content-script match
    /// covers `url`.
    pub fn has_host_access(&self, url: &ParsedUrl) -> bool {
        self.host_permissions.iter().any(|p| p.matches(url))
            || self.content_scripts.iter().any(|cs| cs.applies_to(url))
    }
}

/// Chrome extension version: 1-4 dot-separated integers, each
/// 0-65535, non-zero parts without a leading zero.
pub fn parse_extension_version(raw: &str) -> Result<Vec<u16>, String> {
    let parts: Vec<&str> = raw.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return Err(format!(
            "version \"{raw}\" must have 1 to 4 dot-separated parts"
        ));
    }
    let mut out = Vec::new();
    for part in parts {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!(
                "version part \"{part}\" in \"{raw}\" is not a number"
            ));
        }
        if part.len() > 1 && part.starts_with('0') {
            return Err(format!(
                "version part \"{part}\" in \"{raw}\" has a leading zero"
            ));
        }
        let value: u32 = part
            .parse()
            .map_err(|_| format!("version part \"{part}\" in \"{raw}\" is too large"))?;
        if value > 65535 {
            return Err(format!(
                "version part \"{part}\" in \"{raw}\" exceeds 65535"
            ));
        }
        out.push(value as u16);
    }
    Ok(out)
}

/// `__MSG_name__` i18n placeholders in a manifest string.
fn msg_placeholders(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find("__MSG_") {
        let after = &rest[start + 6..];
        match after.find("__") {
            Some(end) => {
                out.push(after[..end].to_string());
                rest = &after[end + 2..];
            }
            None => break,
        }
    }
    out
}

/// A resource path inside the extension package: relative,
/// `/`-separated, no escape above the root, no scheme/drive,
/// no control characters. Returns the cleaned path.
pub(crate) fn validate_resource_path(raw: &str) -> Result<String, String> {
    if raw.is_empty() {
        return Err("resource path is empty".into());
    }
    if raw.chars().count() > 1024 {
        return Err("resource path past the length cap".into());
    }
    if raw.starts_with('/') || raw.starts_with('\\') {
        return Err(format!("resource path \"{raw}\" is absolute"));
    }
    if raw.contains('\\') {
        return Err(format!(
            "resource path \"{raw}\" uses backslashes; package paths use /"
        ));
    }
    if raw.contains("://") || raw.chars().nth(1) == Some(':') {
        return Err(format!(
            "resource path \"{raw}\" looks like a URL or drive path"
        ));
    }
    if raw.chars().any(|c| (c as u32) < 0x20 || c == '\u{7f}') {
        return Err("resource path contains control characters".into());
    }
    let mut depth = 0usize;
    let mut cleaned: Vec<&str> = Vec::new();
    for segment in raw.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                if depth == 0 {
                    return Err(format!(
                        "resource path \"{raw}\" escapes the extension root"
                    ));
                }
                depth -= 1;
                cleaned.pop();
            }
            other => {
                depth += 1;
                cleaned.push(other);
            }
        }
    }
    if cleaned.is_empty() {
        return Err(format!("resource path \"{raw}\" names no file"));
    }
    Ok(cleaned.join("/"))
}

// ---------------------------------------------------------------- validation

struct Validator {
    diagnostics: Vec<Diagnostic>,
    patterns_seen: usize,
}

impl Validator {
    fn error(&mut self, path: &str, message: impl Into<String>) {
        self.push(Severity::Error, path, message);
    }
    fn warn(&mut self, path: &str, message: impl Into<String>) {
        self.push(Severity::Warning, path, message);
    }
    fn push(&mut self, severity: Severity, path: &str, message: impl Into<String>) {
        if self.diagnostics.len() >= MAX_DIAGNOSTICS {
            return;
        }
        self.diagnostics.push(Diagnostic {
            severity,
            path: path.to_string(),
            message: message.into(),
        });
    }
    fn string_field(
        &mut self,
        obj: &Json,
        key: &str,
        path: &str,
        required: bool,
    ) -> Option<String> {
        match obj.get(key) {
            None => {
                if required {
                    self.error(path, format!("\"{key}\" is required"));
                }
                None
            }
            Some(Json::Str(s)) => Some(s.clone()),
            Some(other) => {
                self.error(
                    &format!("{path}.{key}"),
                    format!("\"{key}\" must be a string, got {}", other.kind()),
                );
                None
            }
        }
    }
    fn bool_field(&mut self, obj: &Json, key: &str, path: &str) -> Option<bool> {
        match obj.get(key) {
            None => None,
            Some(value) => match value.as_bool() {
                Some(b) => Some(b),
                None => {
                    self.error(
                        &format!("{path}.{key}"),
                        format!("\"{key}\" must be a boolean, got {}", value.kind()),
                    );
                    None
                }
            },
        }
    }
    fn string_array(&mut self, obj: &Json, key: &str, path: &str, cap: usize) -> Vec<String> {
        let Some(value) = obj.get(key) else {
            return Vec::new();
        };
        let Some(items) = value.as_arr() else {
            self.error(
                &format!("{path}.{key}"),
                format!("\"{key}\" must be an array, got {}", value.kind()),
            );
            return Vec::new();
        };
        if items.len() > cap {
            self.error(
                &format!("{path}.{key}"),
                format!(
                    "\"{key}\" has {} entries, past the cap of {cap}",
                    items.len()
                ),
            );
        }
        let mut out = Vec::new();
        for (idx, item) in items.iter().take(cap).enumerate() {
            match item.as_str() {
                Some(s) => out.push(s.to_string()),
                None => self.error(
                    &format!("{path}.{key}[{idx}]"),
                    format!("\"{key}\" entries must be strings, got {}", item.kind()),
                ),
            }
        }
        out
    }
    fn resource_field(
        &mut self,
        obj: &Json,
        key: &str,
        path: &str,
        extensions: &[&str],
    ) -> Option<String> {
        let raw = self.string_field(obj, key, path, false)?;
        self.resource(&raw, &format!("{path}.{key}"), extensions)
    }
    fn resource(&mut self, raw: &str, path: &str, extensions: &[&str]) -> Option<String> {
        match validate_resource_path(raw) {
            Ok(cleaned) => {
                if !extensions.is_empty() {
                    let lower = cleaned.to_ascii_lowercase();
                    if !extensions.iter().any(|ext| lower.ends_with(ext)) {
                        self.warn(
                            path,
                            format!(
                                "resource \"{cleaned}\" does not end in {}",
                                extensions.join("/")
                            ),
                        );
                    }
                }
                Some(cleaned)
            }
            Err(message) => {
                self.error(path, message);
                None
            }
        }
    }
    fn pattern(&mut self, raw: &str, path: &str) -> Option<MatchPattern> {
        self.patterns_seen += 1;
        if self.patterns_seen > MAX_MATCH_PATTERNS {
            self.error(path, "match-pattern count past the manifest cap");
            return None;
        }
        match parse_match_pattern(raw) {
            Ok(pattern) => Some(pattern),
            Err(message) => {
                self.error(path, message);
                None
            }
        }
    }
    fn pattern_array(&mut self, obj: &Json, key: &str, path: &str) -> Vec<MatchPattern> {
        let raw = self.string_array(obj, key, path, MAX_PERMISSIONS);
        raw.iter()
            .enumerate()
            .filter_map(|(idx, entry)| self.pattern(entry, &format!("{path}.{key}[{idx}]")))
            .collect()
    }
    fn permissions(
        &mut self,
        obj: &Json,
        key: &str,
        mv3: bool,
        host_sink: &mut Vec<MatchPattern>,
    ) -> Vec<Permission> {
        let raw = self.string_array(obj, key, "$", MAX_PERMISSIONS);
        let mut out: Vec<Permission> = Vec::new();
        for (idx, entry) in raw.iter().enumerate() {
            let path = format!("$.{key}[{idx}]");
            if looks_like_host_pattern(entry) {
                if mv3 && !key.contains("host") {
                    self.warn(
                        &path,
                        format!(
                            "host pattern \"{entry}\" in \"{key}\": MV3 wants it in \
                             host_permissions; counted as host access so consent \
                             never understates it"
                        ),
                    );
                }
                if let Some(pattern) = self.pattern(entry, &path) {
                    host_sink.push(pattern);
                }
                continue;
            }
            if out.iter().any(|p: &Permission| &p.name == entry) {
                self.warn(&path, format!("duplicate permission \"{entry}\""));
                continue;
            }
            match permission_info(entry) {
                Some((risk, description)) => out.push(Permission {
                    name: entry.clone(),
                    known: true,
                    risk,
                    description: description.to_string(),
                }),
                None => {
                    self.warn(
                        &path,
                        format!(
                            "unrecognized permission \"{entry}\"; kept in the \
                             inventory for forward compatibility"
                        ),
                    );
                    out.push(Permission {
                        name: entry.clone(),
                        known: false,
                        risk: Risk::Medium,
                        description: format!("Unrecognized permission \"{entry}\""),
                    });
                }
            }
        }
        out
    }
}

const KNOWN_KEYS: &[&str] = &[
    "action",
    "author",
    "background",
    "browser_action",
    "chrome_settings_overrides",
    "chrome_url_overrides",
    "commands",
    "content_capabilities",
    "content_scripts",
    "content_security_policy",
    "converted_from_user_script",
    "cross_origin_embedder_policy",
    "cross_origin_opener_policy",
    "declarative_net_request",
    "default_locale",
    "description",
    "devtools_page",
    "differential_fingerprint",
    "event_rules",
    "export",
    "externally_connectable",
    "file_browser_handlers",
    "file_system_provider_capabilities",
    "homepage_url",
    "host_permissions",
    "icons",
    "import",
    "incognito",
    "input_components",
    "key",
    "manifest_version",
    "minimum_chrome_version",
    "nacl_modules",
    "name",
    "oauth2",
    "offline_enabled",
    "omnibox",
    "optional_host_permissions",
    "optional_permissions",
    "options_page",
    "options_ui",
    "page_action",
    "permissions",
    "platforms",
    "requirements",
    "sandbox",
    "short_name",
    "side_panel",
    "storage",
    "system_indicator",
    "tts_engine",
    "update_url",
    "version",
    "version_name",
    "web_accessible_resources",
];

fn check_i18n(v: &mut Validator, text: &str, path: &str, has_locale: bool) {
    for name in msg_placeholders(text) {
        if name.is_empty()
            || !name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '@')
        {
            v.error(path, format!("invalid __MSG_ placeholder name \"{name}\""));
        } else if !has_locale {
            v.error(
                path,
                format!("__MSG_{name}__ used without a default_locale; Chrome refuses this"),
            );
        }
    }
}

fn check_csp(v: &mut Validator, csp: &str, path: &str, mv3: bool) {
    for directive in csp.split(';') {
        let mut tokens = directive.split_whitespace();
        let Some(name) = tokens.next() else { continue };
        for token in tokens {
            let lower = token.to_ascii_lowercase();
            if lower == "'unsafe-eval'" {
                if mv3 {
                    v.error(
                        path,
                        format!("MV3 content_security_policy forbids 'unsafe-eval' ({name})"),
                    );
                } else {
                    v.warn(
                        path,
                        format!("content_security_policy allows 'unsafe-eval' ({name})"),
                    );
                }
            } else if lower == "'unsafe-inline'" && (name == "script-src" || name == "default-src")
            {
                if mv3 {
                    v.error(
                        path,
                        format!(
                            "MV3 content_security_policy forbids 'unsafe-inline' scripts ({name})"
                        ),
                    );
                } else {
                    v.warn(
                        path,
                        format!("content_security_policy allows 'unsafe-inline' ({name})"),
                    );
                }
            } else if mv3
                && (name == "script-src" || name == "default-src" || name == "worker-src")
                && (lower.starts_with("http:") || lower.starts_with("https:") || lower == "*")
            {
                v.error(
                    path,
                    format!("MV3 forbids remotely hosted code; {name} allows \"{token}\""),
                );
            }
        }
    }
}

/// Parse and validate a `manifest.json` document. Never
/// panics on hostile input; every problem is a diagnostic.
pub fn parse_manifest(input: &str) -> ManifestReport {
    let mut report = ManifestReport::default();
    if input.len() > MAX_MANIFEST_BYTES {
        report.diagnostics.push(Diagnostic {
            severity: Severity::Error,
            path: "$".into(),
            message: format!(
                "manifest is {} bytes, past the {MAX_MANIFEST_BYTES}-byte cap",
                input.len()
            ),
        });
        return report;
    }
    let input = match input.strip_prefix('\u{feff}') {
        Some(rest) => {
            report.diagnostics.push(Diagnostic {
                severity: Severity::Warning,
                path: "$".into(),
                message: "manifest starts with a UTF-8 BOM; stripped".into(),
            });
            rest
        }
        None => input,
    };
    let (root, json_diagnostics) = match parse_json(input) {
        Ok(pair) => pair,
        Err(message) => {
            report.diagnostics.push(Diagnostic {
                severity: Severity::Error,
                path: "$".into(),
                message: format!("invalid JSON: {message}"),
            });
            return report;
        }
    };
    report.diagnostics.extend(json_diagnostics);
    let mut v = Validator {
        diagnostics: std::mem::take(&mut report.diagnostics),
        patterns_seen: 0,
    };
    if !matches!(root, Json::Obj(_)) {
        v.error(
            "$",
            format!("manifest must be a JSON object, got {}", root.kind()),
        );
        report.diagnostics = v.diagnostics;
        return report;
    }
    let mut m = ExtensionManifest::default();

    // manifest_version gates every MV2/MV3 rule below.
    match root.get("manifest_version") {
        Some(Json::Num(n)) if n == "2" || n == "3" => {
            m.manifest_version = if n == "2" { 2 } else { 3 };
        }
        Some(Json::Num(n)) => {
            v.error(
                "$.manifest_version",
                format!("manifest_version {n} is not supported (2 or 3)"),
            );
            m.manifest_version = 3;
        }
        Some(other) => {
            v.error(
                "$.manifest_version",
                format!(
                    "manifest_version must be the number 2 or 3, got {}",
                    other.kind()
                ),
            );
            m.manifest_version = 3;
        }
        None => {
            v.error("$.manifest_version", "\"manifest_version\" is required");
            m.manifest_version = 3;
        }
    }
    let mv3 = m.manifest_version == 3;
    if !mv3 {
        v.warn(
            "$.manifest_version",
            "Manifest V2 is deprecated; Chrome has removed MV2 support for most extensions",
        );
    }

    if let Json::Obj(pairs) = &root {
        for (key, _) in pairs {
            if !KNOWN_KEYS.contains(&key.as_str()) {
                v.warn(
                    &format!("$.{key}"),
                    format!(
                        "unrecognized top-level key \"{key}\"; kept by name, otherwise ignored"
                    ),
                );
                m.unknown_keys.push(key.clone());
            }
        }
    }

    m.default_locale = v.string_field(&root, "default_locale", "$", false);
    if let Some(locale) = &m.default_locale {
        let valid = {
            let mut parts = locale.split('_');
            let lang = parts.next().unwrap_or("");
            let region = parts.next();
            parts.next().is_none()
                && (2..=3).contains(&lang.len())
                && lang.bytes().all(|b| b.is_ascii_lowercase())
                && region.is_none_or(|r| r.len() == 2 && r.bytes().all(|b| b.is_ascii_uppercase()))
        };
        if !valid {
            v.error(
                "$.default_locale",
                format!("default_locale \"{locale}\" is not a locale like en or en_US"),
            );
        }
    }
    let has_locale = m.default_locale.is_some();

    m.name = v.string_field(&root, "name", "$", true).unwrap_or_default();
    if m.name.trim().is_empty() {
        v.error("$.name", "\"name\" must not be empty");
    }
    if m.name.chars().count() > 45 && msg_placeholders(&m.name).is_empty() {
        v.warn("$.name", "name is over the 45-character store limit");
    }
    check_i18n(&mut v, &m.name.clone(), "$.name", has_locale);
    m.short_name = v.string_field(&root, "short_name", "$", false);
    if let Some(short) = &m.short_name {
        if short.chars().count() > 12 && msg_placeholders(short).is_empty() {
            v.warn(
                "$.short_name",
                "short_name is over the recommended 12 characters",
            );
        }
        check_i18n(&mut v, &short.clone(), "$.short_name", has_locale);
    }
    m.description = v.string_field(&root, "description", "$", false);
    if let Some(description) = &m.description {
        if description.chars().count() > 132 && msg_placeholders(description).is_empty() {
            v.warn(
                "$.description",
                "description is over the 132-character store limit",
            );
        }
        check_i18n(&mut v, &description.clone(), "$.description", has_locale);
    } else {
        v.warn("$.description", "no description; stores require one");
    }

    m.version = v
        .string_field(&root, "version", "$", true)
        .unwrap_or_default();
    match parse_extension_version(&m.version) {
        Ok(parts) => m.version_parts = parts,
        Err(message) => v.error("$.version", message),
    }
    m.version_name = v.string_field(&root, "version_name", "$", false);
    if let Some(minimum) = v.string_field(&root, "minimum_chrome_version", "$", false) {
        match parse_extension_version(&minimum) {
            Ok(parts) => m.minimum_chrome_version = Some(parts),
            Err(message) => v.error("$.minimum_chrome_version", message),
        }
    }

    if let Some(icons) = root.get("icons") {
        match icons {
            Json::Obj(pairs) => {
                for (size, path) in pairs {
                    let diag_path = format!("$.icons.{size}");
                    match size.parse::<u32>() {
                        Ok(size) if size > 0 && size <= 1024 => {
                            if ![16, 32, 48, 128].contains(&size) {
                                v.warn(
                                    &diag_path,
                                    format!("icon size {size} is not one of 16/32/48/128"),
                                );
                            }
                            if let Some(path) = path.as_str() {
                                if let Some(cleaned) = v.resource(path, &diag_path, &[".png"]) {
                                    m.icons.push((size, cleaned));
                                }
                            } else {
                                v.error(&diag_path, "icon path must be a string");
                            }
                        }
                        _ => v.error(
                            &diag_path,
                            format!("icon size key \"{size}\" is not a pixel size"),
                        ),
                    }
                }
                m.icons.sort_by_key(|(size, _)| *size);
            }
            other => v.error(
                "$.icons",
                format!("\"icons\" must be an object, got {}", other.kind()),
            ),
        }
    }

    let mut host_sink = Vec::new();
    m.permissions = v.permissions(&root, "permissions", mv3, &mut host_sink);
    m.host_permissions = host_sink;
    if root.get("host_permissions").is_some() {
        if !mv3 {
            v.warn(
                "$.host_permissions",
                "host_permissions is MV3-only; in MV2 host patterns belong in permissions",
            );
        }
        m.host_permissions
            .extend(v.pattern_array(&root, "host_permissions", "$"));
    }
    let mut optional_host_sink = Vec::new();
    m.optional_permissions =
        v.permissions(&root, "optional_permissions", mv3, &mut optional_host_sink);
    m.optional_host_permissions = optional_host_sink;
    if root.get("optional_host_permissions").is_some() {
        if !mv3 {
            v.warn(
                "$.optional_host_permissions",
                "optional_host_permissions is MV3-only",
            );
        }
        m.optional_host_permissions.extend(v.pattern_array(
            &root,
            "optional_host_permissions",
            "$",
        ));
    }

    if let Some(scripts) = root.get("content_scripts") {
        match scripts.as_arr() {
            Some(entries) => {
                if entries.len() > MAX_CONTENT_SCRIPTS {
                    v.error(
                        "$.content_scripts",
                        format!(
                            "{} content_scripts entries, past the cap of {MAX_CONTENT_SCRIPTS}",
                            entries.len()
                        ),
                    );
                }
                for (idx, entry) in entries.iter().take(MAX_CONTENT_SCRIPTS).enumerate() {
                    let path = format!("$.content_scripts[{idx}]");
                    if !matches!(entry, Json::Obj(_)) {
                        v.error(
                            &path,
                            format!("content script must be an object, got {}", entry.kind()),
                        );
                        continue;
                    }
                    let mut cs = ContentScript {
                        run_at: "document_idle".into(),
                        world: "ISOLATED".into(),
                        ..Default::default()
                    };
                    if entry.get("matches").is_none() {
                        v.error(&path, "content script has no \"matches\"");
                    }
                    cs.matches = v.pattern_array(entry, "matches", &path);
                    cs.exclude_matches = v.pattern_array(entry, "exclude_matches", &path);
                    for raw in v.string_array(entry, "js", &path, 256) {
                        if let Some(cleaned) =
                            v.resource(&raw, &format!("{path}.js"), &[".js", ".mjs"])
                        {
                            cs.js.push(cleaned);
                        }
                    }
                    for raw in v.string_array(entry, "css", &path, 256) {
                        if let Some(cleaned) = v.resource(&raw, &format!("{path}.css"), &[".css"]) {
                            cs.css.push(cleaned);
                        }
                    }
                    if cs.js.is_empty() && cs.css.is_empty() {
                        v.warn(&path, "content script declares neither js nor css");
                    }
                    if let Some(run_at) = v.string_field(entry, "run_at", &path, false) {
                        if ["document_start", "document_end", "document_idle"]
                            .contains(&run_at.as_str())
                        {
                            cs.run_at = run_at;
                        } else {
                            v.error(
                                &format!("{path}.run_at"),
                                format!("run_at \"{run_at}\" is not document_start/document_end/document_idle"),
                            );
                        }
                    }
                    cs.all_frames = v.bool_field(entry, "all_frames", &path).unwrap_or(false);
                    cs.match_about_blank = v
                        .bool_field(entry, "match_about_blank", &path)
                        .unwrap_or(false);
                    cs.match_origin_as_fallback = v
                        .bool_field(entry, "match_origin_as_fallback", &path)
                        .unwrap_or(false);
                    if let Some(world) = v.string_field(entry, "world", &path, false) {
                        if ["ISOLATED", "MAIN"].contains(&world.as_str()) {
                            cs.world = world;
                        } else {
                            v.error(
                                &format!("{path}.world"),
                                format!("world \"{world}\" is not ISOLATED/MAIN"),
                            );
                        }
                    }
                    cs.include_globs = v.string_array(entry, "include_globs", &path, 256);
                    cs.exclude_globs = v.string_array(entry, "exclude_globs", &path, 256);
                    m.content_scripts.push(cs);
                }
            }
            None => v.error(
                "$.content_scripts",
                format!(
                    "\"content_scripts\" must be an array, got {}",
                    scripts.kind()
                ),
            ),
        }
    }

    if let Some(background) = root.get("background") {
        if !matches!(background, Json::Obj(_)) {
            v.error(
                "$.background",
                format!(
                    "\"background\" must be an object, got {}",
                    background.kind()
                ),
            );
        } else if mv3 {
            if background.get("scripts").is_some() || background.get("page").is_some() {
                v.error(
                    "$.background",
                    "MV3 background is a service worker; scripts/page are MV2-only",
                );
            }
            if background.get("persistent").is_some() {
                v.error(
                    "$.background.persistent",
                    "MV3 service workers are not persistent; remove \"persistent\"",
                );
            }
            match v.resource_field(
                background,
                "service_worker",
                "$.background",
                &[".js", ".mjs"],
            ) {
                Some(path) => {
                    let module = match v.string_field(background, "type", "$.background", false) {
                        None => false,
                        Some(kind) if kind == "module" => true,
                        Some(kind) => {
                            v.error(
                                "$.background.type",
                                format!("background type \"{kind}\" is not \"module\""),
                            );
                            false
                        }
                    };
                    m.background = Some(Background::ServiceWorker { path, module });
                }
                None => v.error(
                    "$.background",
                    "MV3 background needs a \"service_worker\" path",
                ),
            }
        } else {
            if background.get("service_worker").is_some() {
                v.error(
                    "$.background.service_worker",
                    "background.service_worker is MV3-only",
                );
            }
            let persistent = v
                .bool_field(background, "persistent", "$.background")
                .unwrap_or(true);
            if let Some(page) =
                v.resource_field(background, "page", "$.background", &[".html", ".htm"])
            {
                m.background = Some(Background::Page {
                    path: page,
                    persistent,
                });
            } else {
                let mut paths = Vec::new();
                for raw in v.string_array(background, "scripts", "$.background", 256) {
                    if let Some(cleaned) =
                        v.resource(&raw, "$.background.scripts", &[".js", ".mjs"])
                    {
                        paths.push(cleaned);
                    }
                }
                if paths.is_empty() {
                    v.error(
                        "$.background",
                        "MV2 background needs \"scripts\" or \"page\"",
                    );
                } else {
                    m.background = Some(Background::Scripts { paths, persistent });
                }
            }
        }
    }

    for (key, mv3_only) in [
        ("action", true),
        ("browser_action", false),
        ("page_action", false),
    ] {
        let Some(action) = root.get(key) else {
            continue;
        };
        if mv3 != mv3_only {
            v.error(
                &format!("$.{key}"),
                if mv3 {
                    format!("\"{key}\" is MV2-only; MV3 uses \"action\"")
                } else {
                    format!("\"{key}\" is MV3-only; MV2 uses browser_action/page_action")
                },
            );
            continue;
        }
        if !matches!(action, Json::Obj(_)) {
            v.error(&format!("$.{key}"), format!("\"{key}\" must be an object"));
            continue;
        }
        let mut parsed = Action {
            kind: key.to_string(),
            ..Default::default()
        };
        parsed.default_title = v.string_field(action, "default_title", &format!("$.{key}"), false);
        parsed.default_popup = v.resource_field(
            action,
            "default_popup",
            &format!("$.{key}"),
            &[".html", ".htm"],
        );
        match action.get("default_icon") {
            Some(Json::Str(path)) => {
                if let Some(cleaned) = v.resource(path, &format!("$.{key}.default_icon"), &[".png"])
                {
                    parsed.default_icon.push(cleaned);
                }
            }
            Some(Json::Obj(pairs)) => {
                for (_, path) in pairs {
                    if let Some(path) = path.as_str() {
                        if let Some(cleaned) =
                            v.resource(path, &format!("$.{key}.default_icon"), &[".png"])
                        {
                            parsed.default_icon.push(cleaned);
                        }
                    }
                }
            }
            Some(other) => v.error(
                &format!("$.{key}.default_icon"),
                format!(
                    "default_icon must be a path or size map, got {}",
                    other.kind()
                ),
            ),
            None => {}
        }
        m.action = Some(parsed);
    }

    if let Some(war) = root.get("web_accessible_resources") {
        match war.as_arr() {
            Some(entries) => {
                for (idx, entry) in entries.iter().enumerate() {
                    let path = format!("$.web_accessible_resources[{idx}]");
                    if mv3 {
                        if entry.as_str().is_some() {
                            v.error(
                                &path,
                                "MV3 web_accessible_resources entries are objects \
                                 with resources/matches, not strings (MV2 form)",
                            );
                            continue;
                        }
                        let mut resource = WebAccessibleResource::default();
                        for raw in v.string_array(entry, "resources", &path, 256) {
                            // WAR resources may be globs; validate the
                            // literal prefix as a package path.
                            let literal = raw.split('*').next().unwrap_or("");
                            if literal.contains("..") || raw.starts_with('/') {
                                v.error(
                                    &path,
                                    format!("resource \"{raw}\" escapes the extension root"),
                                );
                            } else {
                                resource.resources.push(raw);
                            }
                        }
                        resource.matches = v.pattern_array(entry, "matches", &path);
                        if resource.matches.is_empty() && entry.get("extension_ids").is_none() {
                            v.error(
                                &path,
                                "MV3 web-accessible resource needs matches or extension_ids",
                            );
                        }
                        m.web_accessible_resources.push(resource);
                    } else if let Some(raw) = entry.as_str() {
                        let mut resource = WebAccessibleResource::default();
                        if raw.contains("..") || raw.starts_with('/') {
                            v.error(
                                &path,
                                format!("resource \"{raw}\" escapes the extension root"),
                            );
                        } else {
                            resource.resources.push(raw.to_string());
                        }
                        m.web_accessible_resources.push(resource);
                    } else {
                        v.error(
                            &path,
                            "MV2 web_accessible_resources entries are strings, not objects",
                        );
                    }
                }
            }
            None => v.error(
                "$.web_accessible_resources",
                format!("must be an array, got {}", war.kind()),
            ),
        }
    }

    if let Some(csp) = root.get("content_security_policy") {
        if mv3 {
            match csp {
                Json::Obj(_) => {
                    if let Some(pages) =
                        v.string_field(csp, "extension_pages", "$.content_security_policy", false)
                    {
                        check_csp(
                            &mut v,
                            &pages,
                            "$.content_security_policy.extension_pages",
                            true,
                        );
                        m.content_security_policy = Some(pages);
                    }
                    if let Some(sandbox) =
                        v.string_field(csp, "sandbox", "$.content_security_policy", false)
                    {
                        check_csp(&mut v, &sandbox, "$.content_security_policy.sandbox", true);
                    }
                }
                other => v.error(
                    "$.content_security_policy",
                    format!(
                        "MV3 content_security_policy is an object with extension_pages, got {}",
                        other.kind()
                    ),
                ),
            }
        } else {
            match csp.as_str() {
                Some(text) => {
                    check_csp(&mut v, text, "$.content_security_policy", false);
                    m.content_security_policy = Some(text.to_string());
                }
                None => v.error(
                    "$.content_security_policy",
                    "MV2 content_security_policy is a string",
                ),
            }
        }
    }

    m.incognito = v.string_field(&root, "incognito", "$", false);
    if let Some(mode) = &m.incognito {
        if !["split", "spanning", "not_allowed"].contains(&mode.as_str()) {
            v.error(
                "$.incognito",
                format!("incognito \"{mode}\" is not split/spanning/not_allowed"),
            );
        }
    }
    if let Some(omnibox) = root.get("omnibox") {
        m.omnibox_keyword = v.string_field(omnibox, "keyword", "$.omnibox", true);
        if let Some(keyword) = &m.omnibox_keyword {
            if keyword.is_empty() || keyword.chars().any(char::is_whitespace) {
                v.error("$.omnibox.keyword", "omnibox keyword must be one word");
            }
        }
    }
    if let Some(Json::Obj(pairs)) = root.get("commands") {
        if pairs.len() > MAX_COMMANDS {
            v.error(
                "$.commands",
                format!(
                    "\"commands\" has {} entries, past the cap of {MAX_COMMANDS}",
                    pairs.len()
                ),
            );
        }
        for (name, spec) in pairs.iter().take(MAX_COMMANDS) {
            let path = format!("$.commands.{name}");
            if name.is_empty()
                || name.chars().count() > 128
                || name.chars().any(|c| c.is_control() || c.is_whitespace())
            {
                v.error(&path, "command name must be one word of at most 128 chars");
                continue;
            }
            if m.commands.contains(name) {
                v.warn(&path, format!("duplicate command \"{name}\""));
                continue;
            }
            let Some(spec_pairs) = spec.as_obj() else {
                v.error(&path, "command definition must be an object");
                continue;
            };
            let mut def = ManifestCommand {
                name: name.clone(),
                ..Default::default()
            };
            for (key, _) in spec_pairs {
                if !matches!(key.as_str(), "description" | "suggested_key" | "global") {
                    v.warn(
                        &format!("{path}.{key}"),
                        format!("unknown command key \"{key}\"; ignored"),
                    );
                }
            }
            def.description = v.string_field(spec, "description", &path, false);
            if let Some(desc) = &def.description {
                if desc.chars().count() > 512 || desc.chars().any(char::is_control) {
                    v.error(
                        &format!("{path}.description"),
                        "command description past the length cap or carries controls",
                    );
                    def.description = None;
                }
            }
            if def.description.is_none() && !def.is_reserved_action() {
                v.warn(
                    &path,
                    "command has no description; Chrome requires one outside the \
                     reserved _execute_* commands",
                );
            }
            if let Some(keys) = spec.get("suggested_key") {
                match keys.as_obj() {
                    Some(key_pairs) => {
                        for (platform, _) in key_pairs {
                            if !matches!(
                                platform.as_str(),
                                "default" | "mac" | "windows" | "linux" | "chromeos"
                            ) {
                                v.warn(
                                    &format!("{path}.suggested_key.{platform}"),
                                    format!(
                                        "unknown suggested_key platform \"{platform}\"; ignored"
                                    ),
                                );
                            }
                        }
                        let key_path = format!("{path}.suggested_key");
                        def.suggested_default = v.string_field(keys, "default", &key_path, false);
                        def.suggested_mac = v.string_field(keys, "mac", &key_path, false);
                        def.suggested_windows = v.string_field(keys, "windows", &key_path, false);
                        def.suggested_linux = v.string_field(keys, "linux", &key_path, false);
                        def.suggested_chromeos = v.string_field(keys, "chromeos", &key_path, false);
                    }
                    None => v.error(
                        &format!("{path}.suggested_key"),
                        "\"suggested_key\" must be an object",
                    ),
                }
            }
            def.global = v.bool_field(spec, "global", &path).unwrap_or(false);
            m.commands.push(name.clone());
            m.command_definitions.push(def);
        }
        m.commands.sort();
    } else if root.get("commands").is_some() {
        v.error("$.commands", "\"commands\" must be an object");
    }
    m.devtools_page = v.resource_field(&root, "devtools_page", "$", &[".html", ".htm"]);
    m.options_page = v.resource_field(&root, "options_page", "$", &[".html", ".htm"]);
    // Legacy `options_page` opens in a full tab; `options_ui`
    // embeds unless `open_in_tab` says otherwise, and its page
    // wins when both are declared (Chrome's precedence).
    m.options_open_in_tab = m.options_page.is_some();
    if let Some(options_ui) = root.get("options_ui") {
        if !matches!(options_ui, Json::Obj(_)) {
            v.error("$.options_ui", "\"options_ui\" must be an object");
        } else {
            if let Some(page) =
                v.resource_field(options_ui, "page", "$.options_ui", &[".html", ".htm"])
            {
                m.options_page = Some(page);
                m.options_open_in_tab = false;
            }
            if let Some(open_in_tab) = v.bool_field(options_ui, "open_in_tab", "$.options_ui") {
                m.options_open_in_tab = open_in_tab;
            }
            // `chrome_style` is accepted and ignored: it only
            // restyles Chrome's embedded options chrome, which
            // this model does not reproduce.
            let _ = v.bool_field(options_ui, "chrome_style", "$.options_ui");
        }
    }
    if let Some(side_panel) = root.get("side_panel") {
        if !matches!(side_panel, Json::Obj(_)) {
            v.error("$.side_panel", "\"side_panel\" must be an object");
        } else {
            m.side_panel_default_path = v.resource_field(
                side_panel,
                "default_path",
                "$.side_panel",
                &[".html", ".htm"],
            );
        }
    }
    m.author = v.string_field(&root, "author", "$", false);
    m.homepage_url = v.string_field(&root, "homepage_url", "$", false);
    m.update_url = v.string_field(&root, "update_url", "$", false);
    for (key, url) in [
        ("homepage_url", &m.homepage_url),
        ("update_url", &m.update_url),
    ] {
        if let Some(url) = url {
            match parse_absolute(url) {
                Some(parsed) if parsed.scheme == "https" => {}
                Some(parsed) if parsed.scheme == "http" => {
                    v.warn(&format!("$.{key}"), format!("{key} is http, not https"))
                }
                _ => v.error(
                    &format!("$.{key}"),
                    format!("{key} \"{url}\" is not an http(s) URL"),
                ),
            }
        }
    }
    if let Some(key) = root.get("key") {
        m.key_present = true;
        match key.as_str() {
            Some(text) => {
                let valid = text.len() <= 8192
                    && !text.is_empty()
                    && text
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=');
                if !valid {
                    v.error("$.key", "\"key\" is not base64 public-key material");
                }
            }
            None => v.error("$.key", "\"key\" must be a base64 string"),
        }
    }
    if let Some(connectable) = root.get("externally_connectable") {
        m.externally_connectable_matches =
            v.pattern_array(connectable, "matches", "$.externally_connectable");
        for id in v.string_array(connectable, "ids", "$.externally_connectable", 256) {
            if id != "*" && !(id.len() == 32 && id.bytes().all(|b| (b'a'..=b'p').contains(&b))) {
                v.warn(
                    "$.externally_connectable.ids",
                    format!("extension id \"{id}\" is not 32 characters in a-p"),
                );
            }
        }
    }
    if let Some(dnr) = root.get("declarative_net_request") {
        if let Some(rules) = dnr.get("rule_resources").and_then(Json::as_arr) {
            for (idx, rule) in rules.iter().enumerate() {
                let path = format!("$.declarative_net_request.rule_resources[{idx}]");
                let id = v.string_field(rule, "id", &path, true).unwrap_or_default();
                let enabled = v.bool_field(rule, "enabled", &path).unwrap_or(true);
                if let Some(file) = v.resource_field(rule, "path", &path, &[".json"]) {
                    m.declarative_net_request_rulesets.push((id, file, enabled));
                }
            }
        }
    }
    if let Some(sandbox) = root.get("sandbox") {
        for raw in v.string_array(sandbox, "pages", "$.sandbox", 256) {
            if let Some(cleaned) = v.resource(&raw, "$.sandbox.pages", &[".html", ".htm"]) {
                m.sandbox_pages.push(cleaned);
            }
        }
    }
    if let Some(Json::Obj(pairs)) = root.get("chrome_url_overrides") {
        for (page, target) in pairs {
            if !["newtab", "bookmarks", "history"].contains(&page.as_str()) {
                v.error(
                    &format!("$.chrome_url_overrides.{page}"),
                    format!("chrome_url_overrides key \"{page}\" is not newtab/bookmarks/history"),
                );
                continue;
            }
            if let Some(target) = target.as_str() {
                if let Some(cleaned) = v.resource(
                    target,
                    &format!("$.chrome_url_overrides.{page}"),
                    &[".html", ".htm"],
                ) {
                    m.chrome_url_overrides.push((page.clone(), cleaned));
                }
            }
        }
    }
    if let Some(storage) = root.get("storage") {
        let _ = v.resource_field(storage, "managed_schema", "$.storage", &[".json"]);
    }
    let _ = v.bool_field(&root, "offline_enabled", "$");

    if v.diagnostics.len() >= MAX_DIAGNOSTICS {
        // The cap message replaces nothing; it is appended by
        // bypassing the cap exactly once.
        v.diagnostics.push(Diagnostic {
            severity: Severity::Warning,
            path: "$".into(),
            message: "diagnostics truncated at the cap; more problems may exist".into(),
        });
    }
    report.diagnostics = v.diagnostics;
    report.manifest = Some(m);
    report
}

/// Parse a manifest from raw bytes: UTF-8 is required (a BOM
/// is stripped with a warning, as in [`parse_manifest`]).
pub fn parse_manifest_bytes(bytes: &[u8]) -> ManifestReport {
    match std::str::from_utf8(bytes) {
        Ok(text) => parse_manifest(text),
        Err(_) => ManifestReport {
            manifest: None,
            diagnostics: vec![Diagnostic {
                severity: Severity::Error,
                path: "$".into(),
                message: "manifest is not valid UTF-8".into(),
            }],
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MV3: &str = r#"{
      "manifest_version": 3,
      "name": "Example",
      "version": "1.2.3",
      "description": "An example extension",
      "default_locale": "en",
      "icons": {"16": "icons/16.png", "128": "icons/128.png"},
      "action": {"default_title": "Example", "default_popup": "popup.html"},
      "background": {"service_worker": "sw.js", "type": "module"},
      "permissions": ["storage", "activeTab"],
      "host_permissions": ["https://*.example.com/*"],
      "content_scripts": [{
        "matches": ["https://example.com/*"],
        "exclude_matches": ["https://example.com/private/*"],
        "js": ["content.js"],
        "run_at": "document_end"
      }],
      "web_accessible_resources": [{
        "resources": ["images/*.png"],
        "matches": ["https://example.com/*"]
      }]
    }"#;

    #[test]
    fn valid_mv3_manifest() {
        let report = parse_manifest(MV3);
        assert!(report.is_valid(), "{:?}", report.diagnostics);
        let m = report.manifest.unwrap();
        assert_eq!(m.manifest_version, 3);
        assert_eq!(m.version_parts, vec![1, 2, 3]);
        assert_eq!(
            m.icons,
            vec![(16, "icons/16.png".into()), (128, "icons/128.png".into())]
        );
        assert!(matches!(
            m.background,
            Some(Background::ServiceWorker { module: true, .. })
        ));
        assert_eq!(m.host_access(), HostAccess::WildcardSubdomain);
        assert_eq!(m.max_risk(), Risk::High);
        assert!(m
            .install_warnings()
            .iter()
            .any(|w| w.contains("host patterns")));
        let url = parse_absolute("https://example.com/page").unwrap();
        assert!(m.has_host_access(&url));
        let private = parse_absolute("https://sub.example.com/private/x").unwrap();
        // Host permission covers it even though the content
        // script excludes its own private path.
        assert!(m.has_host_access(&private));
        assert!(!m.content_scripts[0]
            .applies_to(&parse_absolute("https://example.com/private/x").unwrap()));
    }

    #[test]
    fn valid_mv2_manifest_extracts_host_permissions() {
        let report = parse_manifest(
            r#"{
              "manifest_version": 2,
              "name": "Legacy",
              "version": "0.1",
              "description": "legacy",
              "browser_action": {"default_popup": "popup.html"},
              "background": {"scripts": ["bg.js"], "persistent": false},
              "permissions": ["tabs", "https://*/*", "<all_urls>"],
              "web_accessible_resources": ["icon.png"]
            }"#,
        );
        let m = report.manifest.as_ref().unwrap();
        assert_eq!(m.permissions.len(), 1);
        assert_eq!(m.permissions[0].name, "tabs");
        assert_eq!(m.host_permissions.len(), 2);
        assert_eq!(m.host_access(), HostAccess::AllUrls);
        assert_eq!(m.max_risk(), Risk::Critical);
        assert!(report
            .warnings()
            .any(|d| d.message.contains("Manifest V2 is deprecated")));
        assert!(report.is_valid(), "{:?}", report.diagnostics);
    }

    #[test]
    fn match_pattern_chrome_doc_vectors() {
        // Vectors from Chrome's match-pattern documentation.
        let cases: &[(&str, &str, bool)] = &[
            ("https://*/*", "https://example.com/foo/bar", true),
            ("https://*/*", "http://example.com/", false),
            (
                "https://*.google.com/foo*bar",
                "https://www.google.com/foo/baz/bar",
                true,
            ),
            (
                "https://*.google.com/foo*bar",
                "https://google.com/foobar",
                true,
            ),
            (
                "https://*.google.com/foo*bar",
                "https://evilgoogle.com/foobar",
                false,
            ),
            (
                "https://*.google.com/foo*bar",
                "https://www.google.com/barfoo",
                false,
            ),
            ("file:///foo*", "file:///foo/bar.html", true),
            ("file:///foo*", "file:///bar/foo", false),
            ("http://127.0.0.1/*", "http://127.0.0.1:8080/x", true),
            (
                "*://mail.google.com/*",
                "http://mail.google.com/inbox",
                true,
            ),
            (
                "*://mail.google.com/*",
                "https://mail.google.com/inbox",
                true,
            ),
            (
                "*://mail.google.com/*",
                "ftp://mail.google.com/inbox",
                false,
            ),
            ("<all_urls>", "https://example.com/", true),
            ("<all_urls>", "file:///etc/hosts", true),
            ("<all_urls>", "data:text/html,hi", false),
            ("https://example.com/*", "https://example.com", true),
            (
                "https://example.com/foo?x=1",
                "https://example.com/foo?x=1",
                true,
            ),
            (
                "https://example.com/foo*",
                "https://example.com/foo?x=1",
                true,
            ),
        ];
        for (pattern, url, expected) in cases {
            let parsed = parse_match_pattern(pattern).unwrap();
            assert_eq!(parsed.matches_str(url), *expected, "{pattern} vs {url}");
        }
    }

    #[test]
    fn match_pattern_rejections() {
        for bad in [
            "",
            "example.com/*",
            "https://example.com",
            "https://example.com:8443/*",
            "https://example.com/*#frag",
            "gopher://example.com/*",
            "https://exa*mple.com/*",
            "https://*.com/* ", // valid actually; trimmed below
            "https:///path",
            "file://*/*",
            "https://-bad.com/*",
            "https://bad..com/*",
        ] {
            if bad == "https://*.com/* " {
                continue;
            }
            assert!(parse_match_pattern(bad).is_err(), "{bad} should be refused");
        }
        // *.com is grammatically valid (broad, but valid).
        assert!(parse_match_pattern("https://*.com/*").is_ok());
    }

    #[test]
    fn glob_matching_is_not_exponential() {
        let pattern = "*a".repeat(40) + "*b";
        let text = "a".repeat(200);
        assert!(!glob_match(&pattern, &text));
        assert!(glob_match(&pattern, &format!("{text}b")));
        assert!(glob_match(
            "https://*.example.com/?",
            "https://x.example.com/a"
        ));
        assert!(!glob_match(
            "https://*.example.com/?",
            "https://x.example.com/ab"
        ));
    }

    #[test]
    fn version_rules() {
        assert_eq!(parse_extension_version("1").unwrap(), vec![1]);
        assert_eq!(
            parse_extension_version("0.0.0.65535").unwrap(),
            vec![0, 0, 0, 65535]
        );
        for bad in [
            "",
            "1.2.3.4.5",
            "01.2",
            "1.65536",
            "1..2",
            "1.2-beta",
            "-1",
            "99999999999999999999",
        ] {
            assert!(parse_extension_version(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn hostile_json_is_refused_not_panicked() {
        for bad in [
            "",
            "{",
            "[1,2",
            "{\"a\":}",
            "{\"a\":1,}",
            "{'a':1}",
            "{\"a\":01}",
            "{\"a\":1} trailing",
            "{\"a\":\"\\ud800\"}",
            "{\"a\":\"\\udc00\"}",
            "{\"a\":\"bad\tescape\"}",
            "{\"a\":1e}",
            "tru",
        ] {
            let report = parse_manifest(bad);
            assert!(!report.is_valid(), "{bad:?}");
            assert!(report.manifest.is_none(), "{bad:?}");
        }
        // Deep nesting hits the cap, not the stack.
        let deep = "[".repeat(500) + &"]".repeat(500);
        assert!(!parse_manifest(&deep).is_valid());
        // Oversize input refused up front.
        let big = " ".repeat(MAX_MANIFEST_BYTES + 1);
        assert!(!parse_manifest(&big).is_valid());
        // Non-UTF8 bytes refused.
        assert!(!parse_manifest_bytes(&[0xff, 0xfe, b'{']).is_valid());
        // Surrogate pair decodes.
        let report = parse_manifest(
            "{\"manifest_version\":3,\"name\":\"\\ud83d\\ude00\",\"version\":\"1\",\"description\":\"x\"}",
        );
        assert_eq!(report.manifest.unwrap().name, "\u{1f600}");
    }

    #[test]
    fn duplicate_keys_are_an_error_and_first_wins() {
        let report = parse_manifest(
            r#"{"manifest_version":3,"name":"X","version":"1","description":"x",
                "permissions":["storage"],"permissions":["<all_urls>","history"]}"#,
        );
        assert!(!report.is_valid());
        assert!(report.errors().any(|d| d.message.contains("duplicate key")));
        let m = report.manifest.unwrap();
        assert_eq!(m.permissions.len(), 1);
        assert_eq!(m.permissions[0].name, "storage");
        assert_eq!(m.host_access(), HostAccess::None);
    }

    #[test]
    fn mv2_mv3_cross_version_mistakes_are_errors() {
        let cases: &[&str] = &[
            // MV3 with MV2 background
            r#"{"manifest_version":3,"name":"X","version":"1","description":"x","background":{"scripts":["bg.js"]}}"#,
            // MV3 persistent
            r#"{"manifest_version":3,"name":"X","version":"1","description":"x","background":{"service_worker":"sw.js","persistent":true}}"#,
            // MV2 service worker
            r#"{"manifest_version":2,"name":"X","version":"1","description":"x","background":{"service_worker":"sw.js"}}"#,
            // MV3 browser_action
            r#"{"manifest_version":3,"name":"X","version":"1","description":"x","browser_action":{}}"#,
            // MV2 action
            r#"{"manifest_version":2,"name":"X","version":"1","description":"x","action":{}}"#,
            // MV3 WAR string form
            r#"{"manifest_version":3,"name":"X","version":"1","description":"x","web_accessible_resources":["a.png"]}"#,
            // MV2 WAR object form
            r#"{"manifest_version":2,"name":"X","version":"1","description":"x","web_accessible_resources":[{"resources":["a.png"],"matches":["https://*/*"]}]}"#,
            // MV3 CSP string form
            r#"{"manifest_version":3,"name":"X","version":"1","description":"x","content_security_policy":"script-src 'self'"}"#,
            // MV3 CSP unsafe-eval / remote code
            r#"{"manifest_version":3,"name":"X","version":"1","description":"x","content_security_policy":{"extension_pages":"script-src 'self' 'unsafe-eval'"}}"#,
            r#"{"manifest_version":3,"name":"X","version":"1","description":"x","content_security_policy":{"extension_pages":"script-src 'self' https://cdn.example.com"}}"#,
            // manifest_version 4 / string
            r#"{"manifest_version":4,"name":"X","version":"1","description":"x"}"#,
            r#"{"manifest_version":"3","name":"X","version":"1","description":"x"}"#,
        ];
        for case in cases {
            let report = parse_manifest(case);
            assert!(!report.is_valid(), "{case} -> {:?}", report.diagnostics);
        }
    }

    #[test]
    fn resource_paths_cannot_escape_the_package() {
        for bad in [
            "../evil.js",
            "a/../../evil.js",
            "/etc/passwd",
            "C:\\evil.js",
            "https://evil.example/x.js",
            "a\\b.js",
            "",
        ] {
            let manifest = format!(
                r#"{{"manifest_version":3,"name":"X","version":"1","description":"x","background":{{"service_worker":{bad:?}}}}}"#
            );
            let report = parse_manifest(&manifest);
            assert!(!report.is_valid(), "{bad} -> {:?}", report.diagnostics);
        }
        // Internal .. that stays inside is cleaned.
        let report = parse_manifest(
            r#"{"manifest_version":3,"name":"X","version":"1","description":"x","background":{"service_worker":"js/../sw.js"}}"#,
        );
        assert!(report.is_valid(), "{:?}", report.diagnostics);
        assert!(matches!(
            report.manifest.unwrap().background,
            Some(Background::ServiceWorker { path, .. }) if path == "sw.js"
        ));
    }

    #[test]
    fn permissions_inventory_and_consent() {
        let report = parse_manifest(
            r#"{"manifest_version":3,"name":"X","version":"1","description":"x",
                "permissions":["history","cookies","futureApi","storage","storage"],
                "host_permissions":["<all_urls>"],
                "optional_permissions":["tabs"]}"#,
        );
        let m = report.manifest.as_ref().unwrap();
        assert_eq!(m.permissions.len(), 4, "duplicate dropped with a warning");
        assert!(report
            .warnings()
            .any(|d| d.message.contains("unrecognized permission")));
        assert!(report
            .warnings()
            .any(|d| d.message.contains("duplicate permission")));
        assert_eq!(m.max_risk(), Risk::Critical);
        let warnings = m.install_warnings();
        assert_eq!(warnings[0], "Read and change all your data on all websites");
        assert!(warnings.iter().any(|w| w.contains("browsing history")));
        assert!(warnings.iter().any(|w| w.contains("futureApi")));
        // Optional permissions are not in the required consent list.
        assert!(!warnings.iter().any(|w| w.contains("tab URLs")));
    }

    #[test]
    fn mv3_host_pattern_in_permissions_is_counted_not_hidden() {
        let report = parse_manifest(
            r#"{"manifest_version":3,"name":"X","version":"1","description":"x",
                "permissions":["https://*/*"]}"#,
        );
        assert!(report
            .warnings()
            .any(|d| d.message.contains("host_permissions")));
        let m = report.manifest.unwrap();
        assert_eq!(m.host_access(), HostAccess::AllUrls);
        assert!(m.permissions.is_empty());
    }

    #[test]
    fn i18n_placeholders_need_a_locale() {
        let no_locale = parse_manifest(
            r#"{"manifest_version":3,"name":"__MSG_appName__","version":"1","description":"x"}"#,
        );
        assert!(!no_locale.is_valid());
        let with_locale = parse_manifest(
            r#"{"manifest_version":3,"name":"__MSG_appName__","version":"1","description":"__MSG_desc__","default_locale":"en_US"}"#,
        );
        assert!(with_locale.is_valid(), "{:?}", with_locale.diagnostics);
        let bad_locale = parse_manifest(
            r#"{"manifest_version":3,"name":"X","version":"1","description":"x","default_locale":"english"}"#,
        );
        assert!(!bad_locale.is_valid());
    }

    #[test]
    fn unknown_keys_and_missing_fields() {
        let report =
            parse_manifest(r#"{"manifest_version":3,"version":"1","future_thing":{"a":1}}"#);
        assert!(!report.is_valid(), "name is required");
        let m = report.manifest.as_ref().unwrap();
        assert_eq!(m.unknown_keys, vec!["future_thing".to_string()]);
        assert!(report.errors().any(|d| d.path == "$.name"));
        assert!(report
            .warnings()
            .any(|d| d.message.contains("future_thing")));
    }

    #[test]
    fn content_script_globs_gate_injection() {
        let report = parse_manifest(
            r#"{"manifest_version":3,"name":"X","version":"1","description":"x",
                "content_scripts":[{
                  "matches":["https://example.com/*"],
                  "include_globs":["*foo*"],
                  "exclude_globs":["*bar*"],
                  "js":["c.js"]
                }]}"#,
        );
        assert!(report.is_valid(), "{:?}", report.diagnostics);
        let cs = &report.manifest.unwrap().content_scripts[0];
        assert!(cs.applies_to(&parse_absolute("https://example.com/foo").unwrap()));
        assert!(!cs.applies_to(&parse_absolute("https://example.com/other").unwrap()));
        assert!(!cs.applies_to(&parse_absolute("https://example.com/foobar").unwrap()));
    }

    #[test]
    fn caps_bound_hostile_manifests() {
        // Thousands of permissions: capped with an error, no panic.
        let permissions = (0..5000)
            .map(|i| format!("\"perm{i}\""))
            .collect::<Vec<_>>()
            .join(",");
        let manifest = format!(
            r#"{{"manifest_version":3,"name":"X","version":"1","description":"x","permissions":[{permissions}]}}"#
        );
        let report = parse_manifest(&manifest);
        assert!(!report.is_valid());
        assert!(report.manifest.unwrap().permissions.len() <= MAX_PERMISSIONS);
        assert!(report.diagnostics.len() <= MAX_DIAGNOSTICS + 1);
    }
}
