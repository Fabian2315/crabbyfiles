//! Crabby Settings: Search & Agent model.
//!
//! A pure-std, dependency-free model for the Search settings page:
//! file-index roots and exclusions, semantic / agent-assisted search,
//! web-search privacy, search and permission history, file-search
//! options, and agent actions with per-action permissions and audit
//! logging. The shell renders this generically; nothing here touches
//! the filesystem, the network, or an agent. Persisted form is plain
//! `key=value` text (see [`SearchSettings::to_text`] /
//! [`SearchSettings::parse`]); unknown keys are ignored and invalid
//! values fall back to defaults, matching `ShellConfig` conventions.
//!
//! Privacy defaults are deliberate: web search is off, semantic
//! search is on-device, snippets are never sent to an agent without
//! asking, destructive agent actions are denied or ask-first, and
//! history/audit data is local-only with bounded retention. Crabby
//! collects no telemetry, so there is deliberately no such toggle.

use std::collections::BTreeSet;

/// Hostile-input bounds for imported/hand-edited search settings.
/// A settings file is not trusted just because it is local: it can
/// arrive through a settings bundle, a synced profile, or an agent
/// write, and every root/exclusion is consulted per indexed path.
pub const MAX_INDEX_ROOTS: usize = 64;
pub const MAX_INDEX_EXCLUSIONS: usize = 256;
pub const MAX_INDEX_PATH_CHARS: usize = 1_024;
pub const MAX_INDEX_LABEL_CHARS: usize = 128;
pub const MAX_EXCLUSION_PATTERN_CHARS: usize = 512;
pub const MAX_GLOB_PATTERN_CHARS: usize = 512;
pub const MAX_GLOB_TEXT_CHARS: usize = 4_096;
const MAX_SETTINGS_TEXT_LINES: usize = 4_096;
const MAX_SETTINGS_LINE_CHARS: usize = 8_192;
const MAX_FREE_TEXT_CHARS: usize = 512;

fn bounded_text(v: &str, max_chars: usize) -> String {
    v.trim().chars().take(max_chars).collect()
}
fn has_control(v: &str) -> bool {
    v.chars().any(|c| c.is_control())
}

// ---------- shared helpers ----------

/// Lexically normalize a path for comparison: trim, `\` -> `/`,
/// collapse duplicate separators and `.` components, resolve `..`
/// where possible, and drop a trailing separator (except for `/`).
/// `~` and `~/...` are preserved verbatim (expansion is the caller's
/// job, since the model must stay pure and testable).
pub fn normalize_path(raw: &str) -> String {
    let raw = raw.trim().replace('\\', "/");
    if raw.is_empty() {
        return String::new();
    }
    let absolute = raw.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for part in raw.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                // Keep leading `..` of a relative path; `~` is a floor.
                if matches!(parts.last(), Some(&p) if p != ".." && p != "~") {
                    parts.pop();
                } else if !absolute && parts.last() != Some(&"~") {
                    parts.push("..");
                }
            }
            p => parts.push(p),
        }
    }
    let joined = parts.join("/");
    if absolute {
        format!("/{joined}")
    } else if joined.is_empty() {
        ".".to_string()
    } else {
        joined
    }
}

/// True when `path` equals `parent` or lives underneath it
/// (segment-aware: `/home/u/docs2` is not within `/home/u/docs`).
pub fn path_is_within(path: &str, parent: &str) -> bool {
    let (path, parent) = (normalize_path(path), normalize_path(parent));
    if parent == "/" {
        return path.starts_with('/');
    }
    path == parent
        || path
            .strip_prefix(&parent)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn basename(path: &str) -> &str {
    path.trim_end_matches(['/', '\\'])
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(path)
}

fn extension_of(path: &str) -> Option<String> {
    let name = basename(path);
    let (_, ext) = name.rsplit_once('.')?;
    if ext.is_empty() || name.starts_with('.') && name.matches('.').count() == 1 {
        None
    } else {
        Some(ext.to_ascii_lowercase())
    }
}

fn is_hidden_path(path: &str) -> bool {
    normalize_path(path)
        .split('/')
        .any(|c| c.len() > 1 && c.starts_with('.'))
}

/// Glob match supporting `*` (any run except `/`), `?` (one char
/// except `/`) and `**` (any run including `/`). Case-insensitive,
/// because search exclusions are user-typed conveniences.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    // Bounded, iterative dynamic programming. The previous
    // recursive matcher was exponential on patterns such as
    // `*a*a*a*a*b` against a long run of `a`s (and recursed once
    // per character), so one imported exclusion could hang every
    // index classification. Oversized inputs never match: an
    // exclusion that cannot be evaluated must not silently widen,
    // and callers that need a privacy exclusion use a bounded
    // pattern (sanitized settings enforce the same caps).
    if pattern.chars().count() > MAX_GLOB_PATTERN_CHARS
        || text.chars().count() > MAX_GLOB_TEXT_CHARS
    {
        return false;
    }
    let p: Vec<char> = pattern.to_lowercase().chars().collect();
    let t: Vec<char> = text.to_lowercase().chars().collect();
    // Tokenize the pattern so `**` / `**/` are single units.
    #[derive(Clone, Copy, PartialEq)]
    enum Tok {
        Lit(char),
        AnyOne,      // `?`, never `/`
        Star,        // `*`, never crosses `/`
        GlobStar,    // `**`, crosses `/`
        GlobStarDir, // `**/`, zero or more whole directories
    }
    let mut toks: Vec<Tok> = Vec::with_capacity(p.len());
    let mut i = 0;
    while i < p.len() {
        if p[i] == '*' && p.get(i + 1) == Some(&'*') {
            if p.get(i + 2) == Some(&'/') {
                toks.push(Tok::GlobStarDir);
                i += 3;
            } else {
                toks.push(Tok::GlobStar);
                i += 2;
            }
        } else if p[i] == '*' {
            toks.push(Tok::Star);
            i += 1;
        } else if p[i] == '?' {
            toks.push(Tok::AnyOne);
            i += 1;
        } else {
            toks.push(Tok::Lit(p[i]));
            i += 1;
        }
    }
    // dp[j] = pattern prefix consumed so far matches t[..j].
    let mut dp = vec![false; t.len() + 1];
    dp[0] = true;
    for tok in toks {
        let mut next = vec![false; t.len() + 1];
        match tok {
            Tok::Lit(c) => {
                for j in 0..t.len() {
                    next[j + 1] = dp[j] && t[j] == c;
                }
            }
            Tok::AnyOne => {
                for j in 0..t.len() {
                    next[j + 1] = dp[j] && t[j] != '/';
                }
            }
            Tok::Star => {
                // Consume any run without `/`: reachable until
                // the first separator after a reachable position.
                let mut reachable = false;
                for j in 0..=t.len() {
                    reachable = dp[j] || (reachable && t[j - 1] != '/');
                    next[j] = reachable;
                    if j < t.len() && t[j] == '/' {
                        reachable = false;
                    }
                }
            }
            Tok::GlobStar => {
                let mut reachable = false;
                for j in 0..=t.len() {
                    reachable = reachable || dp[j];
                    next[j] = reachable;
                }
            }
            Tok::GlobStarDir => {
                // Zero directories, or any run ending in `/`.
                let mut reachable = false;
                for j in 0..=t.len() {
                    reachable = reachable || dp[j];
                    next[j] = dp[j] || (reachable && j > 0 && t[j - 1] == '/');
                }
            }
        }
        dp = next;
    }
    dp[t.len()]
}

fn parse_bool(v: &str) -> Option<bool> {
    match v.trim().to_ascii_lowercase().as_str() {
        "true" | "yes" | "on" | "1" => Some(true),
        "false" | "no" | "off" | "0" => Some(false),
        _ => None,
    }
}

/// Escape a free-text value for one `key=value` line / `|`-joined
/// record. `%` first so unescaping is unambiguous.
fn esc(s: &str) -> String {
    s.replace('%', "%25")
        .replace('|', "%7C")
        .replace('=', "%3D")
        .replace('\n', "%0A")
        .replace('\r', "%0D")
}

fn unesc(s: &str) -> String {
    // Decode percent-escapes as BYTES, then interpret the whole
    // result as UTF-8. Decoding each byte as a `char` turned an
    // imported `%C3%A9` into the two-character mojibake "Ã©"
    // instead of "é", silently renaming roots/exclusions.
    // Invalid escapes stay literal; invalid UTF-8 is replaced,
    // never a panic, and control characters produced by escapes
    // are dropped by the sanitizer's field checks.
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && bytes[i + 1].is_ascii_hexdigit()
            && bytes[i + 2].is_ascii_hexdigit()
        {
            if let Ok(n) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(n);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

// ---------- validation ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Severity {
    Error,
    Warning,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidationIssue {
    /// Dotted field id, e.g. `agent.audit` or `index.roots`.
    pub field: &'static str,
    pub severity: Severity,
    pub message: String,
}

impl ValidationIssue {
    fn error(field: &'static str, message: impl Into<String>) -> Self {
        Self {
            field,
            severity: Severity::Error,
            message: message.into(),
        }
    }
    fn warning(field: &'static str, message: impl Into<String>) -> Self {
        Self {
            field,
            severity: Severity::Warning,
            message: message.into(),
        }
    }
}

// ---------- index roots & exclusions ----------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndexRoot {
    pub path: String,
    pub label: String,
    pub enabled: bool,
    pub recursive: bool,
    /// Index file contents (not just names/metadata) under this root.
    pub index_content: bool,
}

impl IndexRoot {
    pub fn new(path: &str) -> Self {
        let path = normalize_path(path);
        let label = basename(&path).to_string();
        Self {
            label: if label.is_empty() || label == "~" {
                "Home".to_string()
            } else {
                label
            },
            path,
            enabled: true,
            recursive: true,
            index_content: true,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExclusionKind {
    /// A directory (or file) path; everything under it is excluded.
    Path,
    /// Glob matched against the full path and the basename.
    Glob,
    /// File extension without the dot, e.g. `tmp`.
    Extension,
    /// Exact file/directory name anywhere in the path, e.g. `.git`.
    Name,
}

impl ExclusionKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Path => "path",
            Self::Glob => "glob",
            Self::Extension => "extension",
            Self::Name => "name",
        }
    }
    pub fn from_str(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "path" => Some(Self::Path),
            "glob" => Some(Self::Glob),
            "extension" | "ext" => Some(Self::Extension),
            "name" => Some(Self::Name),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Exclusion {
    pub kind: ExclusionKind,
    pub pattern: String,
}

impl Exclusion {
    pub fn new(kind: ExclusionKind, pattern: &str) -> Self {
        let pattern = match kind {
            ExclusionKind::Path => normalize_path(pattern),
            ExclusionKind::Extension => pattern.trim().trim_start_matches('.').to_ascii_lowercase(),
            _ => pattern.trim().to_string(),
        };
        Self { kind, pattern }
    }

    pub fn matches(&self, path: &str) -> bool {
        if self.pattern.is_empty() {
            return false;
        }
        let path = normalize_path(path);
        match self.kind {
            ExclusionKind::Path => path_is_within(&path, &self.pattern),
            ExclusionKind::Glob => {
                glob_match(&self.pattern, &path) || glob_match(&self.pattern, basename(&path))
            }
            ExclusionKind::Extension => extension_of(&path).as_deref() == Some(&self.pattern),
            ExclusionKind::Name => path
                .split('/')
                .any(|c| c.eq_ignore_ascii_case(&self.pattern)),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IndexDecision {
    Indexed,
    IndexDisabled,
    NoMatchingRoot,
    RootDisabled(String),
    Excluded(String),
    Hidden,
}

#[derive(Clone, Debug, PartialEq)]
pub struct IndexSettings {
    pub enabled: bool,
    pub roots: Vec<IndexRoot>,
    pub exclusions: Vec<Exclusion>,
    pub follow_symlinks: bool,
    pub include_hidden: bool,
    /// Honor `.gitignore` / `.ignore` files inside roots.
    pub respect_ignore_files: bool,
    pub max_file_size_mb: u32,
    /// Indexer CPU budget, percent of one core.
    pub cpu_limit_pct: u8,
    pub only_when_idle: bool,
    pub only_on_ac_power: bool,
    /// 0 = manual rebuild only.
    pub rebuild_interval_days: u16,
}

impl Default for IndexSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            roots: ["~/Documents", "~/Desktop", "~/Downloads"]
                .iter()
                .map(|p| IndexRoot::new(p))
                .collect(),
            exclusions: vec![
                Exclusion::new(ExclusionKind::Name, ".git"),
                Exclusion::new(ExclusionKind::Name, "node_modules"),
                Exclusion::new(ExclusionKind::Name, ".cache"),
                Exclusion::new(ExclusionKind::Extension, "tmp"),
                Exclusion::new(ExclusionKind::Extension, "part"),
            ],
            follow_symlinks: false,
            include_hidden: false,
            respect_ignore_files: true,
            max_file_size_mb: 64,
            cpu_limit_pct: 25,
            only_when_idle: true,
            only_on_ac_power: false,
            rebuild_interval_days: 7,
        }
    }
}

impl IndexSettings {
    /// Add a root; returns false for empty/relative/duplicate paths.
    pub fn add_root(&mut self, path: &str) -> bool {
        let root = IndexRoot::new(path);
        if root.path.is_empty()
            || root.path.chars().count() > MAX_INDEX_PATH_CHARS
            || has_control(&root.path)
            || self.roots.len() >= MAX_INDEX_ROOTS
            || !(root.path.starts_with('/') || root.path == "~" || root.path.starts_with("~/"))
            || self.roots.iter().any(|r| r.path == root.path)
        {
            return false;
        }
        self.roots.push(root);
        true
    }

    pub fn remove_root(&mut self, path: &str) -> bool {
        let path = normalize_path(path);
        let before = self.roots.len();
        self.roots.retain(|r| r.path != path);
        self.roots.len() != before
    }

    pub fn add_exclusion(&mut self, kind: ExclusionKind, pattern: &str) -> bool {
        let ex = Exclusion::new(kind, pattern);
        if ex.pattern.is_empty()
            || ex.pattern.chars().count() > MAX_EXCLUSION_PATTERN_CHARS
            || has_control(&ex.pattern)
            || self.exclusions.len() >= MAX_INDEX_EXCLUSIONS
            || self.exclusions.contains(&ex)
        {
            return false;
        }
        self.exclusions.push(ex);
        true
    }

    pub fn remove_exclusion(&mut self, kind: ExclusionKind, pattern: &str) -> bool {
        let ex = Exclusion::new(kind, pattern);
        let before = self.exclusions.len();
        self.exclusions.retain(|e| e != &ex);
        self.exclusions.len() != before
    }

    /// Why a path would (not) be indexed. Exclusions win over roots;
    /// the longest matching root decides enabled/recursive state.
    pub fn classify(&self, path: &str) -> IndexDecision {
        if !self.enabled {
            return IndexDecision::IndexDisabled;
        }
        let path = normalize_path(path);
        if let Some(ex) = self
            .exclusions
            .iter()
            .take(MAX_INDEX_EXCLUSIONS)
            .find(|e| e.matches(&path))
        {
            return IndexDecision::Excluded(ex.pattern.clone());
        }
        let root = self
            .roots
            .iter()
            .take(MAX_INDEX_ROOTS)
            .filter(|r| path_is_within(&path, &r.path))
            .max_by_key(|r| r.path.len());
        let Some(root) = root else {
            return IndexDecision::NoMatchingRoot;
        };
        if !root.enabled {
            return IndexDecision::RootDisabled(root.path.clone());
        }
        if !root.recursive && path != root.path {
            // Non-recursive root indexes only its direct children.
            let parent = path.rsplit_once('/').map(|(p, _)| p).unwrap_or("");
            if normalize_path(parent) != root.path {
                return IndexDecision::NoMatchingRoot;
            }
        }
        if !self.include_hidden && is_hidden_path(&path) {
            return IndexDecision::Hidden;
        }
        IndexDecision::Indexed
    }

    pub fn is_indexable(&self, path: &str) -> bool {
        self.classify(path) == IndexDecision::Indexed
    }
}

// ---------- semantic / agent search ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SemanticMode {
    Off,
    /// Embeddings computed and queried locally; nothing leaves.
    OnDevice,
    /// An agent may be asked to interpret/rank results.
    AgentAssisted,
}

impl SemanticMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::OnDevice => "on-device",
            Self::AgentAssisted => "agent",
        }
    }
    pub fn from_str(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "off" => Some(Self::Off),
            "on-device" | "on_device" | "local" => Some(Self::OnDevice),
            "agent" | "agent-assisted" => Some(Self::AgentAssisted),
            _ => None,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::Off => "Off",
            Self::OnDevice => "On device",
            Self::AgentAssisted => "Agent assisted",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct SemanticSettings {
    pub mode: SemanticMode,
    pub embedding_model: String,
    /// Minimum cosine similarity, per-mille (650 = 0.65).
    pub min_similarity_permille: u16,
    pub max_results: u16,
    /// Embed content snippets, not only names/metadata.
    pub index_content_snippets: bool,
    /// Allow matched snippets to be sent to the agent (agent mode).
    pub send_snippets_to_agent: bool,
    pub ask_before_agent_query: bool,
    /// Strip likely secrets (keys, tokens) from snippets first.
    pub redact_secrets: bool,
    /// OCR images so their text is searchable.
    pub include_images_ocr: bool,
}

impl Default for SemanticSettings {
    fn default() -> Self {
        Self {
            mode: SemanticMode::OnDevice,
            embedding_model: "on-device-default".into(),
            min_similarity_permille: 650,
            max_results: 50,
            index_content_snippets: true,
            send_snippets_to_agent: false,
            ask_before_agent_query: true,
            redact_secrets: true,
            include_images_ocr: false,
        }
    }
}

// ---------- web search privacy ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WebProvider {
    None,
    DuckDuckGo,
    Bing,
    Google,
    Custom,
}

impl WebProvider {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::DuckDuckGo => "duckduckgo",
            Self::Bing => "bing",
            Self::Google => "google",
            Self::Custom => "custom",
        }
    }
    pub fn from_str(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "none" => Some(Self::None),
            "duckduckgo" | "ddg" => Some(Self::DuckDuckGo),
            "bing" => Some(Self::Bing),
            "google" => Some(Self::Google),
            "custom" => Some(Self::Custom),
            _ => None,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::None => "None",
            Self::DuckDuckGo => "DuckDuckGo",
            Self::Bing => "Bing",
            Self::Google => "Google",
            Self::Custom => "Custom",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SafeSearch {
    Off,
    Moderate,
    Strict,
}

impl SafeSearch {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Moderate => "moderate",
            Self::Strict => "strict",
        }
    }
    pub fn from_str(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "off" => Some(Self::Off),
            "moderate" => Some(Self::Moderate),
            "strict" => Some(Self::Strict),
            _ => None,
        }
    }
}

/// Whether a typed query may leave the device for web results.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuerySharing {
    Never,
    AskEachTime,
    Allowed,
}

impl QuerySharing {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Never => "never",
            Self::AskEachTime => "ask",
            Self::Allowed => "allowed",
        }
    }
    pub fn from_str(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "never" => Some(Self::Never),
            "ask" | "ask-each-time" => Some(Self::AskEachTime),
            "allowed" | "always" => Some(Self::Allowed),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct WebSearchSettings {
    pub enabled: bool,
    pub provider: WebProvider,
    /// Required (https) when provider is Custom.
    pub custom_endpoint: String,
    pub safe_search: SafeSearch,
    /// e.g. `en-US`; empty = provider default. Never precise location.
    pub region: String,
    pub language: String,
    pub personalized_results: bool,
    /// Live suggestions send partial queries as you type.
    pub search_suggestions: bool,
    pub share_query: QuerySharing,
    /// Open results in Crabby Browser instead of the system browser.
    pub open_in_crabby_browser: bool,
}

impl Default for WebSearchSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            provider: WebProvider::DuckDuckGo,
            custom_endpoint: String::new(),
            safe_search: SafeSearch::Moderate,
            region: String::new(),
            language: String::new(),
            personalized_results: false,
            search_suggestions: false,
            share_query: QuerySharing::AskEachTime,
            open_in_crabby_browser: false,
        }
    }
}

// ---------- history (search + permissions) ----------

#[derive(Clone, Debug, PartialEq)]
pub struct HistorySettings {
    pub record_queries: bool,
    pub record_opened_files: bool,
    pub retention_days: u16,
    pub max_entries: u32,
    pub clear_on_exit: bool,
    /// Start every search session in private (unrecorded) mode.
    pub private_mode_by_default: bool,
}

impl Default for HistorySettings {
    fn default() -> Self {
        Self {
            record_queries: true,
            record_opened_files: true,
            retention_days: 90,
            max_entries: 1000,
            clear_on_exit: false,
            private_mode_by_default: false,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct PermissionHistorySettings {
    pub record_decisions: bool,
    pub retention_days: u16,
    pub max_entries: u32,
    pub show_in_settings: bool,
}

impl Default for PermissionHistorySettings {
    fn default() -> Self {
        Self {
            record_decisions: true,
            retention_days: 180,
            max_entries: 2000,
            show_in_settings: true,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SearchSource {
    Files,
    Semantic,
    Web,
    Agent,
}

impl SearchSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Files => "files",
            Self::Semantic => "semantic",
            Self::Web => "web",
            Self::Agent => "agent",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SearchHistoryEntry {
    pub query: String,
    pub unix_secs: i64,
    pub source: SearchSource,
    pub result_count: u32,
    pub opened_path: Option<String>,
}

/// In-memory history log honoring [`HistorySettings`]: private
/// sessions and disabled recording store nothing; retention and the
/// entry cap prune oldest-first.
#[derive(Clone, Debug, Default)]
pub struct SearchHistory {
    entries: Vec<SearchHistoryEntry>,
}

impl SearchHistory {
    pub fn record(
        &mut self,
        settings: &HistorySettings,
        private_session: bool,
        mut entry: SearchHistoryEntry,
    ) -> bool {
        // `private_mode_by_default` only seeds the session state;
        // the caller passes the session's actual private flag here,
        // so leaving private mode re-enables recording.
        if private_session {
            return false;
        }
        if !settings.record_queries {
            return false;
        }
        if !settings.record_opened_files {
            entry.opened_path = None;
        }
        entry.query = entry.query.trim().chars().take(512).collect();
        if entry.query.is_empty() {
            return false;
        }
        // Re-running a query refreshes it instead of duplicating.
        self.entries
            .retain(|e| !(e.query == entry.query && e.source == entry.source));
        self.entries.insert(0, entry);
        self.entries.truncate(settings.max_entries.max(1) as usize);
        true
    }

    /// Drop entries older than the retention window. Returns count.
    pub fn prune(&mut self, settings: &HistorySettings, now_unix: i64) -> usize {
        let before = self.entries.len();
        let cutoff = now_unix - i64::from(settings.retention_days) * 86_400;
        self.entries.retain(|e| e.unix_secs >= cutoff);
        self.entries.truncate(settings.max_entries.max(1) as usize);
        before - self.entries.len()
    }

    pub fn entries(&self) -> &[SearchHistoryEntry] {
        &self.entries
    }
    pub fn recent(&self, n: usize) -> &[SearchHistoryEntry] {
        &self.entries[..n.min(self.entries.len())]
    }
    pub fn matching(&self, query: &str) -> Vec<&SearchHistoryEntry> {
        let q = query.trim().to_lowercase();
        self.entries
            .iter()
            .filter(|e| q.is_empty() || e.query.to_lowercase().contains(&q))
            .collect()
    }
    pub fn clear(&mut self) {
        self.entries.clear();
    }
    /// Called on shell exit; honors `clear_on_exit`.
    pub fn on_exit(&mut self, settings: &HistorySettings) {
        if settings.clear_on_exit {
            self.clear();
        }
    }
}

// ---------- file search options ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SortOrder {
    Relevance,
    NameAsc,
    NameDesc,
    NewestFirst,
    OldestFirst,
    LargestFirst,
}

impl SortOrder {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Relevance => "relevance",
            Self::NameAsc => "name-asc",
            Self::NameDesc => "name-desc",
            Self::NewestFirst => "newest",
            Self::OldestFirst => "oldest",
            Self::LargestFirst => "largest",
        }
    }
    pub fn from_str(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "relevance" => Some(Self::Relevance),
            "name-asc" => Some(Self::NameAsc),
            "name-desc" => Some(Self::NameDesc),
            "newest" => Some(Self::NewestFirst),
            "oldest" => Some(Self::OldestFirst),
            "largest" => Some(Self::LargestFirst),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct FileSearchOptions {
    pub search_filenames: bool,
    pub search_content: bool,
    pub match_case: bool,
    pub whole_word: bool,
    pub use_regex: bool,
    pub fuzzy: bool,
    pub include_hidden: bool,
    pub include_system_files: bool,
    pub respect_exclusions: bool,
    pub max_results: u32,
    pub min_query_len: u8,
    pub debounce_ms: u16,
    pub sort: SortOrder,
    pub show_snippets: bool,
    pub snippet_chars: u16,
}

impl Default for FileSearchOptions {
    fn default() -> Self {
        Self {
            search_filenames: true,
            search_content: true,
            match_case: false,
            whole_word: false,
            use_regex: false,
            fuzzy: true,
            include_hidden: false,
            include_system_files: false,
            respect_exclusions: true,
            max_results: 500,
            min_query_len: 2,
            debounce_ms: 150,
            sort: SortOrder::Relevance,
            show_snippets: true,
            snippet_chars: 160,
        }
    }
}

// ---------- agent actions, permissions, audit ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum AgentAction {
    SearchFiles,
    WebSearch,
    OpenFile,
    RevealInFolder,
    CopyPath,
    SummarizeFile,
    CreateFolder,
    RenameFile,
    MoveFile,
    DeleteFile,
    RunCommand,
}

impl AgentAction {
    pub const ALL: [AgentAction; 11] = [
        Self::SearchFiles,
        Self::WebSearch,
        Self::OpenFile,
        Self::RevealInFolder,
        Self::CopyPath,
        Self::SummarizeFile,
        Self::CreateFolder,
        Self::RenameFile,
        Self::MoveFile,
        Self::DeleteFile,
        Self::RunCommand,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::SearchFiles => "search-files",
            Self::WebSearch => "web-search",
            Self::OpenFile => "open-file",
            Self::RevealInFolder => "reveal-in-folder",
            Self::CopyPath => "copy-path",
            Self::SummarizeFile => "summarize-file",
            Self::CreateFolder => "create-folder",
            Self::RenameFile => "rename-file",
            Self::MoveFile => "move-file",
            Self::DeleteFile => "delete-file",
            Self::RunCommand => "run-command",
        }
    }
    pub fn from_str(s: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|a| a.as_str() == s.trim())
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::SearchFiles => "Search files",
            Self::WebSearch => "Search the web",
            Self::OpenFile => "Open file",
            Self::RevealInFolder => "Reveal in folder",
            Self::CopyPath => "Copy path",
            Self::SummarizeFile => "Summarize file",
            Self::CreateFolder => "Create folder",
            Self::RenameFile => "Rename file",
            Self::MoveFile => "Move file",
            Self::DeleteFile => "Delete file",
            Self::RunCommand => "Run command",
        }
    }
    /// Changes state on disk / system.
    pub fn is_mutating(self) -> bool {
        matches!(
            self,
            Self::CreateFolder
                | Self::RenameFile
                | Self::MoveFile
                | Self::DeleteFile
                | Self::RunCommand
        )
    }
    /// Irreversible or arbitrary-code actions: never silently allowed.
    pub fn is_destructive(self) -> bool {
        matches!(self, Self::DeleteFile | Self::RunCommand)
    }
    pub fn default_permission(self) -> Permission {
        match self {
            Self::SearchFiles | Self::RevealInFolder | Self::CopyPath => Permission::Allow,
            Self::DeleteFile | Self::RunCommand => Permission::Deny,
            _ => Permission::Ask,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Permission {
    Deny,
    Ask,
    Allow,
}

impl Permission {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Deny => "deny",
            Self::Ask => "ask",
            Self::Allow => "allow",
        }
    }
    pub fn from_str(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "deny" => Some(Self::Deny),
            "ask" => Some(Self::Ask),
            "allow" => Some(Self::Allow),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentPermission {
    pub action: AgentAction,
    pub permission: Permission,
}

#[derive(Clone, Debug, PartialEq)]
pub struct AgentSettings {
    pub enabled: bool,
    pub permissions: Vec<AgentPermission>,
    pub require_confirmation_for_mutations: bool,
    /// Let the agent touch paths outside the enabled index roots.
    pub allow_outside_index_roots: bool,
    pub max_actions_per_session: u16,
    pub action_timeout_secs: u16,
    pub sandbox_commands: bool,
}

impl Default for AgentSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            permissions: AgentAction::ALL
                .iter()
                .map(|&action| AgentPermission {
                    action,
                    permission: action.default_permission(),
                })
                .collect(),
            require_confirmation_for_mutations: true,
            allow_outside_index_roots: false,
            max_actions_per_session: 50,
            action_timeout_secs: 60,
            sandbox_commands: true,
        }
    }
}

impl AgentSettings {
    pub fn permission_for(&self, action: AgentAction) -> Permission {
        self.permissions
            .iter()
            .find(|p| p.action == action)
            .map(|p| p.permission)
            .unwrap_or_else(|| action.default_permission())
    }

    /// Set a permission. Destructive actions are clamped to at most
    /// Ask: they can never be silently allowed, whatever the UI or a
    /// hand-edited config asks for. Returns what was stored.
    pub fn set_permission(&mut self, action: AgentAction, permission: Permission) -> Permission {
        let stored = if action.is_destructive() && permission == Permission::Allow {
            Permission::Ask
        } else {
            permission
        };
        match self.permissions.iter_mut().find(|p| p.action == action) {
            Some(p) => p.permission = stored,
            None => self.permissions.push(AgentPermission {
                action,
                permission: stored,
            }),
        }
        stored
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct AuditSettings {
    pub enabled: bool,
    pub log_queries: bool,
    pub log_file_paths: bool,
    pub log_agent_actions: bool,
    pub log_permission_decisions: bool,
    /// Store a redacted query (length + hash) instead of its text.
    pub redact_query_text: bool,
    pub retention_days: u16,
    pub max_entries: u32,
    /// Hash-chain entries so tampering is detectable.
    pub tamper_evident_hash_chain: bool,
}

impl Default for AuditSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            log_queries: false,
            log_file_paths: true,
            log_agent_actions: true,
            log_permission_decisions: true,
            redact_query_text: true,
            retention_days: 365,
            max_entries: 10_000,
            tamper_evident_hash_chain: true,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Ask,
    Deny,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PermissionDecision {
    pub decision: Decision,
    pub reason: String,
    /// Whether this decision must be written to the audit log.
    pub must_audit: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PermissionHistoryEntry {
    pub unix_secs: i64,
    pub action: AgentAction,
    pub path: Option<String>,
    pub decision: Decision,
    pub reason: String,
}

/// Record of past agent-permission decisions (the Permissions
/// history page), bounded by [`PermissionHistorySettings`].
#[derive(Clone, Debug, Default)]
pub struct PermissionHistory {
    entries: Vec<PermissionHistoryEntry>,
}

impl PermissionHistory {
    pub fn record(
        &mut self,
        settings: &PermissionHistorySettings,
        entry: PermissionHistoryEntry,
    ) -> bool {
        if !settings.record_decisions {
            return false;
        }
        self.entries.insert(0, entry);
        self.entries.truncate(settings.max_entries.max(1) as usize);
        true
    }
    pub fn prune(&mut self, settings: &PermissionHistorySettings, now_unix: i64) -> usize {
        let before = self.entries.len();
        let cutoff = now_unix - i64::from(settings.retention_days) * 86_400;
        self.entries.retain(|e| e.unix_secs >= cutoff);
        self.entries.truncate(settings.max_entries.max(1) as usize);
        before - self.entries.len()
    }
    pub fn entries(&self) -> &[PermissionHistoryEntry] {
        &self.entries
    }
    pub fn for_action(&self, action: AgentAction) -> Vec<&PermissionHistoryEntry> {
        self.entries.iter().filter(|e| e.action == action).collect()
    }
    pub fn clear(&mut self) {
        self.entries.clear();
    }
}

// ---------- aggregate ----------

#[derive(Clone, Debug, PartialEq)]
pub struct SearchSettings {
    pub version: u32,
    pub index: IndexSettings,
    pub semantic: SemanticSettings,
    pub web: WebSearchSettings,
    pub history: HistorySettings,
    pub permission_history: PermissionHistorySettings,
    pub file_search: FileSearchOptions,
    pub agent: AgentSettings,
    pub audit: AuditSettings,
}

impl Default for SearchSettings {
    fn default() -> Self {
        Self {
            version: 1,
            index: IndexSettings::default(),
            semantic: SemanticSettings::default(),
            web: WebSearchSettings::default(),
            history: HistorySettings::default(),
            permission_history: PermissionHistorySettings::default(),
            file_search: FileSearchOptions::default(),
            agent: AgentSettings::default(),
            audit: AuditSettings::default(),
        }
    }
}

/// One summary row for the settings page header / privacy card.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SummaryRow {
    pub id: &'static str,
    pub label: String,
    pub value: String,
    pub desc: String,
}

fn on_off(b: bool) -> &'static str {
    if b {
        "on"
    } else {
        "off"
    }
}

fn locale_ok(s: &str) -> bool {
    // `en`, `en-US`, `pt-BR` shapes only; empty means provider default.
    let s = s.trim();
    if s.is_empty() {
        return true;
    }
    let (lang, region) = match s.split_once('-') {
        Some((l, r)) => (l, Some(r)),
        None => (s, None),
    };
    (2..=3).contains(&lang.len())
        && lang.bytes().all(|b| b.is_ascii_lowercase())
        && region.is_none_or(|r| r.len() == 2 && r.bytes().all(|b| b.is_ascii_uppercase()))
}

impl SearchSettings {
    /// Decide whether the agent may perform `action` (optionally on
    /// `path`). Exclusions and the index-root boundary deny outright;
    /// mutations ask when confirmation is required, even if the
    /// per-action permission is Allow.
    pub fn decide_agent_action(
        &self,
        action: AgentAction,
        path: Option<&str>,
    ) -> PermissionDecision {
        let must_audit = self.audit.enabled
            && (self.audit.log_agent_actions || self.audit.log_permission_decisions);
        let deny = |reason: &str| PermissionDecision {
            decision: Decision::Deny,
            reason: reason.to_string(),
            must_audit,
        };
        if !self.agent.enabled {
            return deny("Agent actions are turned off");
        }
        if action == AgentAction::WebSearch
            && (!self.web.enabled || self.web.share_query == QuerySharing::Never)
        {
            return deny("Web search is off or queries may not be shared");
        }
        if let Some(path) = path {
            if self.file_search.respect_exclusions
                && self
                    .index
                    .exclusions
                    .iter()
                    .take(MAX_INDEX_EXCLUSIONS)
                    .any(|e| e.matches(path))
            {
                return deny("Path is in an excluded location");
            }
            if !self.agent.allow_outside_index_roots
                && !self
                    .index
                    .roots
                    .iter()
                    .take(MAX_INDEX_ROOTS)
                    .any(|r| r.enabled && path_is_within(path, &r.path))
            {
                return deny("Path is outside the indexed folders");
            }
        }
        match self.agent.permission_for(action) {
            Permission::Deny => deny("Denied by your agent permissions"),
            Permission::Ask => PermissionDecision {
                decision: Decision::Ask,
                reason: "Your settings ask before this action".into(),
                must_audit,
            },
            Permission::Allow => {
                if action.is_destructive()
                    || (action.is_mutating() && self.agent.require_confirmation_for_mutations)
                {
                    PermissionDecision {
                        decision: Decision::Ask,
                        reason: "Confirmation required for changes".into(),
                        must_audit,
                    }
                } else {
                    PermissionDecision {
                        decision: Decision::Allow,
                        reason: "Allowed by your agent permissions".into(),
                        must_audit,
                    }
                }
            }
        }
    }

    /// Cross-field validation. Errors block saving/applying;
    /// warnings are shown but allowed. Defaults produce no issues.
    pub fn validate(&self) -> Vec<ValidationIssue> {
        let mut v: Vec<ValidationIssue> = Vec::new();
        macro_rules! err {
            ($f:expr, $m:expr $(,)?) => {{
                let m: String = $m;
                v.push(ValidationIssue::error($f, m))
            }};
        }
        macro_rules! warn {
            ($f:expr, $m:expr $(,)?) => {{
                let m: String = $m;
                v.push(ValidationIssue::warning($f, m))
            }};
        }

        // Index roots / exclusions.
        if self.index.roots.len() > MAX_INDEX_ROOTS {
            err!(
                "index.roots",
                format!("At most {MAX_INDEX_ROOTS} index roots are supported"),
            );
        }
        if self.index.exclusions.len() > MAX_INDEX_EXCLUSIONS {
            err!(
                "index.exclusions",
                format!("At most {MAX_INDEX_EXCLUSIONS} exclusions are supported"),
            );
        }
        let mut seen = BTreeSet::new();
        for root in self.index.roots.iter().take(MAX_INDEX_ROOTS) {
            if root.path.is_empty()
                || !(root.path.starts_with('/') || root.path == "~" || root.path.starts_with("~/"))
            {
                err!(
                    "index.roots",
                    format!("Index root '{}' must be an absolute or ~/ path", root.path),
                );
            }
            if !seen.insert(root.path.clone()) {
                err!("index.roots", format!("Duplicate index root {}", root.path));
            }
            if root.path == "/" || root.path == "~" {
                warn!(
                    "index.roots",
                    format!(
                        "Indexing {} covers almost everything; expect a large index",
                        root.path
                    ),
                );
            }
            if root.enabled
                && self
                    .index
                    .exclusions
                    .iter()
                    .take(MAX_INDEX_EXCLUSIONS)
                    .any(|e| {
                        e.kind == ExclusionKind::Path && path_is_within(&root.path, &e.pattern)
                    })
            {
                err!(
                    "index.roots",
                    format!(
                        "Index root {} is fully excluded and will never be indexed",
                        root.path
                    ),
                );
            }
        }
        for a in self.index.roots.iter().take(MAX_INDEX_ROOTS) {
            for b in self.index.roots.iter().take(MAX_INDEX_ROOTS) {
                if a.path != b.path && a.enabled && b.enabled && path_is_within(&a.path, &b.path) {
                    warn!(
                        "index.roots",
                        format!("{} is already covered by {}", a.path, b.path),
                    );
                }
            }
        }
        if self.index.enabled && !self.index.roots.iter().any(|r| r.enabled) {
            warn!(
                "index.roots",
                "Indexing is on but no folder is enabled".into(),
            );
        }
        if !(1..=1024).contains(&self.index.max_file_size_mb) {
            err!(
                "index.max_file_size_mb",
                "Max indexed file size must be 1-1024 MB".into(),
            );
        }
        if !(5..=100).contains(&self.index.cpu_limit_pct) {
            err!(
                "index.cpu_limit_pct",
                "Indexer CPU limit must be 5-100%".into(),
            );
        }
        if self.index.rebuild_interval_days > 365 {
            err!(
                "index.rebuild_interval_days",
                "Rebuild interval must be 0-365 days".into(),
            );
        }
        if self.index.follow_symlinks {
            warn!(
                "index.follow_symlinks",
                "Following symlinks can index files outside your chosen folders".into(),
            );
        }

        // Semantic / agent search.
        if self.semantic.mode != SemanticMode::Off && !self.index.enabled {
            err!(
                "semantic.mode",
                "Semantic search needs the file index turned on".into(),
            );
        }
        if self.semantic.mode != SemanticMode::Off
            && self.semantic.embedding_model.trim().is_empty()
        {
            err!(
                "semantic.embedding_model",
                "Choose an embedding model".into(),
            );
        }
        if self.semantic.min_similarity_permille > 1000 {
            err!(
                "semantic.min_similarity",
                "Similarity threshold must be 0-1000".into(),
            );
        } else if self.semantic.mode != SemanticMode::Off
            && !(300..=950).contains(&self.semantic.min_similarity_permille)
        {
            warn!(
                "semantic.min_similarity",
                "Similarity threshold outside 0.30-0.95 usually gives poor results".into(),
            );
        }
        if !(1..=500).contains(&self.semantic.max_results) {
            err!(
                "semantic.max_results",
                "Semantic results must be 1-500".into(),
            );
        }
        if self.semantic.mode == SemanticMode::AgentAssisted {
            if self.semantic.send_snippets_to_agent && !self.semantic.redact_secrets {
                warn!(
                    "semantic.redact_secrets",
                    "Snippets sent to the agent may contain keys or tokens; enable redaction"
                        .into(),
                );
            }
            if !self.semantic.ask_before_agent_query {
                warn!(
                    "semantic.ask_before_agent_query",
                    "Queries will go to the agent without asking each time".into(),
                );
            }
            if !self.agent.enabled {
                err!(
                    "semantic.mode",
                    "Agent-assisted search needs agent actions turned on".into(),
                );
            }
        }
        if self.semantic.mode == SemanticMode::OnDevice && self.semantic.send_snippets_to_agent {
            warn!(
                "semantic.send_snippets_to_agent",
                "On-device search never sends snippets; this has no effect".into(),
            );
        }

        // Web search privacy.
        if self.web.enabled && self.web.provider == WebProvider::None {
            err!("web.provider", "Choose a web search provider".into());
        }
        if self.web.enabled && self.web.provider == WebProvider::Custom {
            if !self.web.custom_endpoint.starts_with("https://") {
                err!(
                    "web.custom_endpoint",
                    "Custom search endpoint must be an https:// URL".into(),
                );
            }
        }
        if self.web.enabled && self.web.share_query == QuerySharing::Never {
            warn!(
                "web.share_query",
                "Web search is on but queries may never be shared, so it cannot run".into(),
            );
        }
        if !self.web.enabled && self.web.share_query == QuerySharing::Allowed {
            warn!(
                "web.share_query",
                "Queries are pre-approved for sharing while web search is off".into(),
            );
        }
        if self.web.search_suggestions && self.web.share_query == QuerySharing::Never {
            err!(
                "web.search_suggestions",
                "Suggestions send partial queries as you type; allow sharing or turn them off"
                    .into(),
            );
        }
        if self.web.personalized_results && self.web.share_query == QuerySharing::Never {
            warn!(
                "web.personalized_results",
                "Personalized results need query sharing".into(),
            );
        }
        if !locale_ok(&self.web.region) {
            err!("web.region", "Region must look like en-US".into());
        }
        if !locale_ok(&self.web.language) {
            err!("web.language", "Language must look like en or en-US".into());
        }

        // History.
        if self.history.record_queries && self.history.retention_days == 0 {
            err!(
                "history.retention_days",
                "Recording history with 0-day retention keeps nothing; pick a window or stop recording".into(),
            );
        }
        if self.history.retention_days > 3650 {
            err!(
                "history.retention_days",
                "History retention must be at most 3650 days".into(),
            );
        }
        if !(10..=100_000).contains(&self.history.max_entries) {
            err!(
                "history.max_entries",
                "History size must be 10-100000 entries".into(),
            );
        }
        if self.history.private_mode_by_default && self.history.record_queries {
            warn!(
                "history.private_mode_by_default",
                "Private mode by default means recorded history stays empty unless you leave it"
                    .into(),
            );
        }
        if self.permission_history.retention_days > 3650 {
            err!(
                "permission_history.retention_days",
                "Permission history retention must be at most 3650 days".into(),
            );
        }
        if !(10..=100_000).contains(&self.permission_history.max_entries) {
            err!(
                "permission_history.max_entries",
                "Permission history size must be 10-100000 entries".into(),
            );
        }
        if self.agent.enabled && !self.permission_history.record_decisions {
            warn!(
                "permission_history.record_decisions",
                "Agent permission decisions will not be kept for review".into(),
            );
        }

        // File search options.
        let f = &self.file_search;
        if !f.search_filenames && !f.search_content {
            err!(
                "file_search.scope",
                "Search filenames, contents, or both".into(),
            );
        }
        if f.use_regex && f.fuzzy {
            warn!(
                "file_search.fuzzy",
                "Fuzzy matching is ignored while regex search is on".into(),
            );
        }
        if !(1..=10_000).contains(&f.max_results) {
            err!(
                "file_search.max_results",
                "File results must be 1-10000".into(),
            );
        }
        if !(1..=16).contains(&f.min_query_len) {
            err!(
                "file_search.min_query_len",
                "Minimum query length must be 1-16".into(),
            );
        }
        if f.debounce_ms > 2000 {
            err!(
                "file_search.debounce_ms",
                "Search delay must be at most 2000 ms".into(),
            );
        }
        if f.show_snippets && !(20..=1000).contains(&f.snippet_chars) {
            err!(
                "file_search.snippet_chars",
                "Snippet length must be 20-1000 characters".into(),
            );
        }
        if f.include_system_files && !f.respect_exclusions {
            warn!(
                "file_search.respect_exclusions",
                "System files plus ignored exclusions can surface sensitive paths".into(),
            );
        }

        // Agent actions / permissions / audit.
        for p in &self.agent.permissions {
            if p.action.is_destructive() && p.permission == Permission::Allow {
                err!(
                    "agent.permissions",
                    format!(
                        "{} can never be silently allowed; use Ask or Deny",
                        p.action.label()
                    ),
                );
            }
        }
        let mut seen_actions = BTreeSet::new();
        for p in &self.agent.permissions {
            if !seen_actions.insert(p.action) {
                err!(
                    "agent.permissions",
                    format!("Duplicate permission for {}", p.action.label()),
                );
            }
        }
        if self.agent.enabled && !self.audit.enabled {
            err!(
                "audit.enabled",
                "Agent actions require the audit log".into(),
            );
        }
        if self.agent.enabled && self.audit.enabled && !self.audit.log_agent_actions {
            err!(
                "audit.log_agent_actions",
                "Agent actions must be written to the audit log".into(),
            );
        }
        if self.agent.allow_outside_index_roots && !self.agent.sandbox_commands {
            warn!(
                "agent.sandbox_commands",
                "Agent can reach outside indexed folders without a command sandbox".into(),
            );
        }
        if !(1..=1000).contains(&self.agent.max_actions_per_session) {
            err!(
                "agent.max_actions_per_session",
                "Agent action limit must be 1-1000 per session".into(),
            );
        }
        if !(1..=600).contains(&self.agent.action_timeout_secs) {
            err!(
                "agent.action_timeout_secs",
                "Agent action timeout must be 1-600 seconds".into(),
            );
        }
        if self.audit.enabled && self.audit.retention_days == 0 {
            err!(
                "audit.retention_days",
                "Audit retention must be at least 1 day".into(),
            );
        }
        if self.audit.retention_days > 3650 {
            err!(
                "audit.retention_days",
                "Audit retention must be at most 3650 days".into(),
            );
        }
        if !(10..=1_000_000).contains(&self.audit.max_entries) {
            err!(
                "audit.max_entries",
                "Audit log size must be 10-1000000 entries".into(),
            );
        }
        if self.audit.log_queries && !self.audit.redact_query_text {
            warn!(
                "audit.redact_query_text",
                "Audit log will store full query text".into(),
            );
        }
        v
    }

    pub fn is_valid(&self) -> bool {
        !self
            .validate()
            .iter()
            .any(|i| i.severity == Severity::Error)
    }

    /// Clamp/normalize everything into a safe, valid configuration:
    /// numbers into range, roots/exclusions de-duplicated, missing
    /// agent permissions filled with defaults, destructive actions
    /// capped at Ask, and the audit log forced on with the agent.
    pub fn sanitized(mut self) -> Self {
        self.version = self.version.max(1);
        let mut roots: Vec<IndexRoot> = Vec::new();
        for mut r in self.index.roots.drain(..) {
            if roots.len() >= MAX_INDEX_ROOTS {
                break;
            }
            r.path = normalize_path(&r.path);
            if r.path.is_empty()
                || r.path.chars().count() > MAX_INDEX_PATH_CHARS
                || has_control(&r.path)
                || roots.iter().any(|x: &IndexRoot| x.path == r.path)
            {
                continue;
            }
            r.label = bounded_text(&r.label, MAX_INDEX_LABEL_CHARS);
            if r.label.is_empty() || has_control(&r.label) {
                r.label = IndexRoot::new(&r.path).label;
            }
            roots.push(r);
        }
        self.index.roots = roots;
        let mut exclusions: Vec<Exclusion> = Vec::new();
        for e in self.index.exclusions.drain(..) {
            if exclusions.len() >= MAX_INDEX_EXCLUSIONS {
                break;
            }
            let e = Exclusion::new(e.kind, &e.pattern);
            if !e.pattern.is_empty()
                && e.pattern.chars().count() <= MAX_EXCLUSION_PATTERN_CHARS
                && !has_control(&e.pattern)
                && !exclusions.contains(&e)
            {
                exclusions.push(e);
            }
        }
        self.index.exclusions = exclusions;
        self.index.max_file_size_mb = self.index.max_file_size_mb.clamp(1, 1024);
        self.index.cpu_limit_pct = self.index.cpu_limit_pct.clamp(5, 100);
        self.index.rebuild_interval_days = self.index.rebuild_interval_days.min(365);

        self.semantic.embedding_model =
            bounded_text(&self.semantic.embedding_model, MAX_FREE_TEXT_CHARS);
        if has_control(&self.semantic.embedding_model) {
            self.semantic.embedding_model.clear();
        }
        self.web.custom_endpoint = bounded_text(&self.web.custom_endpoint, MAX_FREE_TEXT_CHARS);
        if has_control(&self.web.custom_endpoint) {
            self.web.custom_endpoint.clear();
        }
        self.semantic.min_similarity_permille = self.semantic.min_similarity_permille.min(1000);
        self.semantic.max_results = self.semantic.max_results.clamp(1, 500);
        if self.semantic.embedding_model.trim().is_empty() {
            self.semantic.embedding_model = SemanticSettings::default().embedding_model;
        }
        if !self.index.enabled && self.semantic.mode == SemanticMode::OnDevice {
            self.semantic.mode = SemanticMode::Off;
        }

        if self.web.provider == WebProvider::None
            || (self.web.provider == WebProvider::Custom
                && !self.web.custom_endpoint.starts_with("https://"))
        {
            self.web.enabled = false;
        }
        if !locale_ok(&self.web.region) {
            self.web.region.clear();
        }
        if !locale_ok(&self.web.language) {
            self.web.language.clear();
        }
        if self.web.share_query == QuerySharing::Never {
            self.web.search_suggestions = false;
            self.web.personalized_results = false;
        }

        self.history.retention_days = self.history.retention_days.clamp(1, 3650);
        self.history.max_entries = self.history.max_entries.clamp(10, 100_000);
        self.permission_history.retention_days =
            self.permission_history.retention_days.clamp(1, 3650);
        self.permission_history.max_entries =
            self.permission_history.max_entries.clamp(10, 100_000);

        if !self.file_search.search_filenames && !self.file_search.search_content {
            self.file_search.search_filenames = true;
        }
        self.file_search.max_results = self.file_search.max_results.clamp(1, 10_000);
        self.file_search.min_query_len = self.file_search.min_query_len.clamp(1, 16);
        self.file_search.debounce_ms = self.file_search.debounce_ms.min(2000);
        self.file_search.snippet_chars = self.file_search.snippet_chars.clamp(20, 1000);

        // Rebuild permissions in canonical order, defaults filled.
        let old = std::mem::take(&mut self.agent.permissions);
        self.agent.permissions = AgentAction::ALL
            .iter()
            .map(|&action| {
                let permission = old
                    .iter()
                    .find(|p| p.action == action)
                    .map(|p| p.permission)
                    .unwrap_or_else(|| action.default_permission());
                AgentPermission {
                    action,
                    permission: if action.is_destructive() && permission == Permission::Allow {
                        Permission::Ask
                    } else {
                        permission
                    },
                }
            })
            .collect();
        self.agent.max_actions_per_session = self.agent.max_actions_per_session.clamp(1, 1000);
        self.agent.action_timeout_secs = self.agent.action_timeout_secs.clamp(1, 600);

        if self.agent.enabled {
            self.audit.enabled = true;
            self.audit.log_agent_actions = true;
        }
        self.audit.retention_days = self.audit.retention_days.clamp(1, 3650);
        self.audit.max_entries = self.audit.max_entries.clamp(10, 1_000_000);
        self
    }

    /// Plain-language privacy summary for the settings header.
    pub fn privacy_summary(&self) -> Vec<String> {
        let mut out = vec![
            format!(
                "File index {} ({} folder{}), stored locally",
                on_off(self.index.enabled),
                self.index.roots.iter().filter(|r| r.enabled).count(),
                if self.index.roots.iter().filter(|r| r.enabled).count() == 1 {
                    ""
                } else {
                    "s"
                }
            ),
            match self.semantic.mode {
                SemanticMode::Off => "Semantic search off".to_string(),
                SemanticMode::OnDevice => {
                    "Semantic search runs on this device; nothing is sent out".to_string()
                }
                SemanticMode::AgentAssisted => format!(
                    "Agent-assisted search; snippets {}sent, asking {}",
                    if self.semantic.send_snippets_to_agent {
                        ""
                    } else {
                        "not "
                    },
                    if self.semantic.ask_before_agent_query {
                        "first"
                    } else {
                        "not required"
                    }
                ),
            },
            if self.web.enabled {
                format!(
                    "Web search via {}; queries {}",
                    self.web.provider.label(),
                    match self.web.share_query {
                        QuerySharing::Never => "never shared",
                        QuerySharing::AskEachTime => "shared only after asking",
                        QuerySharing::Allowed => "shared without asking",
                    }
                )
            } else {
                "Web search off; queries stay on this device".to_string()
            },
            if self.history.record_queries {
                format!(
                    "Search history kept locally for {} days",
                    self.history.retention_days
                )
            } else {
                "Search history not recorded".to_string()
            },
            format!(
                "Agent actions {}; audit log {}",
                on_off(self.agent.enabled),
                on_off(self.audit.enabled)
            ),
        ];
        out.push("No telemetry is collected".to_string());
        out
    }

    pub fn summary_rows(&self) -> Vec<SummaryRow> {
        let row = |id, label: &str, value: String, desc: &str| SummaryRow {
            id,
            label: label.into(),
            value,
            desc: desc.into(),
        };
        vec![
            row(
                "search.index",
                "File index",
                format!(
                    "{} · {} folders · {} exclusions",
                    on_off(self.index.enabled),
                    self.index.roots.iter().filter(|r| r.enabled).count(),
                    self.index.exclusions.len()
                ),
                "Folders searched instantly; exclusions always win",
            ),
            row(
                "search.semantic",
                "Semantic search",
                self.semantic.mode.label().into(),
                "Find by meaning, not only by name",
            ),
            row(
                "search.web",
                "Web search",
                if self.web.enabled {
                    self.web.provider.label().into()
                } else {
                    "Off".into()
                },
                "Queries leave the device only as you allow",
            ),
            row(
                "search.history",
                "Search history",
                if self.history.record_queries {
                    format!("{} days", self.history.retention_days)
                } else {
                    "Not recorded".into()
                },
                "Local only, never uploaded",
            ),
            row(
                "search.permission_history",
                "Permission history",
                if self.permission_history.record_decisions {
                    format!("{} days", self.permission_history.retention_days)
                } else {
                    "Not recorded".into()
                },
                "Past agent permission decisions",
            ),
            row(
                "search.file_options",
                "File search",
                format!(
                    "{}{} · up to {} results",
                    if self.file_search.search_filenames {
                        "names"
                    } else {
                        ""
                    },
                    if self.file_search.search_content {
                        " + contents"
                    } else {
                        ""
                    },
                    self.file_search.max_results
                ),
                "Matching, sorting and snippet options",
            ),
            row(
                "search.agent",
                "Agent actions",
                format!(
                    "{} · {} allowed, {} ask, {} denied",
                    on_off(self.agent.enabled),
                    self.agent
                        .permissions
                        .iter()
                        .filter(|p| p.permission == Permission::Allow)
                        .count(),
                    self.agent
                        .permissions
                        .iter()
                        .filter(|p| p.permission == Permission::Ask)
                        .count(),
                    self.agent
                        .permissions
                        .iter()
                        .filter(|p| p.permission == Permission::Deny)
                        .count(),
                ),
                "What the agent may do, and when it must ask",
            ),
            row(
                "search.audit",
                "Audit log",
                format!(
                    "{} · {} days",
                    on_off(self.audit.enabled),
                    self.audit.retention_days
                ),
                "Local record of agent actions and decisions",
            ),
        ]
    }

    // ----- persistence: key=value text -----

    pub fn to_text(&self) -> String {
        let mut s = String::from("# Crabby Search settings\n");
        let mut kv = |k: &str, v: String| {
            s.push_str(k);
            s.push('=');
            s.push_str(&v);
            s.push('\n');
        };
        kv("version", self.version.to_string());
        kv("index.enabled", self.index.enabled.to_string());
        for r in self.index.roots.iter().take(MAX_INDEX_ROOTS) {
            kv(
                "index.root",
                format!(
                    "{}|{}|{}|{}|{}",
                    esc(&r.path),
                    esc(&r.label),
                    r.enabled,
                    r.recursive,
                    r.index_content
                ),
            );
        }
        for e in self.index.exclusions.iter().take(MAX_INDEX_EXCLUSIONS) {
            kv(
                "index.exclusion",
                format!("{}:{}", e.kind.as_str(), esc(&e.pattern)),
            );
        }
        kv(
            "index.follow_symlinks",
            self.index.follow_symlinks.to_string(),
        );
        kv(
            "index.include_hidden",
            self.index.include_hidden.to_string(),
        );
        kv(
            "index.respect_ignore_files",
            self.index.respect_ignore_files.to_string(),
        );
        kv(
            "index.max_file_size_mb",
            self.index.max_file_size_mb.to_string(),
        );
        kv("index.cpu_limit_pct", self.index.cpu_limit_pct.to_string());
        kv(
            "index.only_when_idle",
            self.index.only_when_idle.to_string(),
        );
        kv(
            "index.only_on_ac_power",
            self.index.only_on_ac_power.to_string(),
        );
        kv(
            "index.rebuild_interval_days",
            self.index.rebuild_interval_days.to_string(),
        );

        kv("semantic.mode", self.semantic.mode.as_str().into());
        kv(
            "semantic.embedding_model",
            esc(&self.semantic.embedding_model),
        );
        kv(
            "semantic.min_similarity_permille",
            self.semantic.min_similarity_permille.to_string(),
        );
        kv(
            "semantic.max_results",
            self.semantic.max_results.to_string(),
        );
        kv(
            "semantic.index_content_snippets",
            self.semantic.index_content_snippets.to_string(),
        );
        kv(
            "semantic.send_snippets_to_agent",
            self.semantic.send_snippets_to_agent.to_string(),
        );
        kv(
            "semantic.ask_before_agent_query",
            self.semantic.ask_before_agent_query.to_string(),
        );
        kv(
            "semantic.redact_secrets",
            self.semantic.redact_secrets.to_string(),
        );
        kv(
            "semantic.include_images_ocr",
            self.semantic.include_images_ocr.to_string(),
        );

        kv("web.enabled", self.web.enabled.to_string());
        kv("web.provider", self.web.provider.as_str().into());
        kv("web.custom_endpoint", esc(&self.web.custom_endpoint));
        kv("web.safe_search", self.web.safe_search.as_str().into());
        kv("web.region", esc(&self.web.region));
        kv("web.language", esc(&self.web.language));
        kv(
            "web.personalized_results",
            self.web.personalized_results.to_string(),
        );
        kv(
            "web.search_suggestions",
            self.web.search_suggestions.to_string(),
        );
        kv("web.share_query", self.web.share_query.as_str().into());
        kv(
            "web.open_in_crabby_browser",
            self.web.open_in_crabby_browser.to_string(),
        );

        kv(
            "history.record_queries",
            self.history.record_queries.to_string(),
        );
        kv(
            "history.record_opened_files",
            self.history.record_opened_files.to_string(),
        );
        kv(
            "history.retention_days",
            self.history.retention_days.to_string(),
        );
        kv("history.max_entries", self.history.max_entries.to_string());
        kv(
            "history.clear_on_exit",
            self.history.clear_on_exit.to_string(),
        );
        kv(
            "history.private_mode_by_default",
            self.history.private_mode_by_default.to_string(),
        );

        kv(
            "permission_history.record_decisions",
            self.permission_history.record_decisions.to_string(),
        );
        kv(
            "permission_history.retention_days",
            self.permission_history.retention_days.to_string(),
        );
        kv(
            "permission_history.max_entries",
            self.permission_history.max_entries.to_string(),
        );
        kv(
            "permission_history.show_in_settings",
            self.permission_history.show_in_settings.to_string(),
        );

        let f = &self.file_search;
        kv(
            "file_search.search_filenames",
            f.search_filenames.to_string(),
        );
        kv("file_search.search_content", f.search_content.to_string());
        kv("file_search.match_case", f.match_case.to_string());
        kv("file_search.whole_word", f.whole_word.to_string());
        kv("file_search.use_regex", f.use_regex.to_string());
        kv("file_search.fuzzy", f.fuzzy.to_string());
        kv("file_search.include_hidden", f.include_hidden.to_string());
        kv(
            "file_search.include_system_files",
            f.include_system_files.to_string(),
        );
        kv(
            "file_search.respect_exclusions",
            f.respect_exclusions.to_string(),
        );
        kv("file_search.max_results", f.max_results.to_string());
        kv("file_search.min_query_len", f.min_query_len.to_string());
        kv("file_search.debounce_ms", f.debounce_ms.to_string());
        kv("file_search.sort", f.sort.as_str().into());
        kv("file_search.show_snippets", f.show_snippets.to_string());
        kv("file_search.snippet_chars", f.snippet_chars.to_string());

        kv("agent.enabled", self.agent.enabled.to_string());
        for p in &self.agent.permissions {
            kv(
                "agent.permission",
                format!("{}:{}", p.action.as_str(), p.permission.as_str()),
            );
        }
        kv(
            "agent.require_confirmation_for_mutations",
            self.agent.require_confirmation_for_mutations.to_string(),
        );
        kv(
            "agent.allow_outside_index_roots",
            self.agent.allow_outside_index_roots.to_string(),
        );
        kv(
            "agent.max_actions_per_session",
            self.agent.max_actions_per_session.to_string(),
        );
        kv(
            "agent.action_timeout_secs",
            self.agent.action_timeout_secs.to_string(),
        );
        kv(
            "agent.sandbox_commands",
            self.agent.sandbox_commands.to_string(),
        );

        kv("audit.enabled", self.audit.enabled.to_string());
        kv("audit.log_queries", self.audit.log_queries.to_string());
        kv(
            "audit.log_file_paths",
            self.audit.log_file_paths.to_string(),
        );
        kv(
            "audit.log_agent_actions",
            self.audit.log_agent_actions.to_string(),
        );
        kv(
            "audit.log_permission_decisions",
            self.audit.log_permission_decisions.to_string(),
        );
        kv(
            "audit.redact_query_text",
            self.audit.redact_query_text.to_string(),
        );
        kv(
            "audit.retention_days",
            self.audit.retention_days.to_string(),
        );
        kv("audit.max_entries", self.audit.max_entries.to_string());
        kv(
            "audit.tamper_evident_hash_chain",
            self.audit.tamper_evident_hash_chain.to_string(),
        );
        s
    }

    /// Parse persisted text. Unknown keys and invalid values fall
    /// back to defaults; the result is sanitized, so a hand-edited
    /// file can never produce an unsafe configuration. Duplicate
    /// restrictive keys (agent permissions, secret redaction, and
    /// the agent guard booleans) only ever tighten: a repeated
    /// line appended later cannot weaken an earlier restriction.
    pub fn parse(text: &str) -> Self {
        let mut c = SearchSettings::default();
        let mut roots: Vec<IndexRoot> = Vec::new();
        let mut exclusions: Vec<Exclusion> = Vec::new();
        let mut saw_roots = false;
        let mut saw_exclusions = false;
        // Restrictive keys already set explicitly in this text;
        // repeats may only tighten them (see parse docs).
        let mut seen_permissions: Vec<AgentAction> = Vec::new();
        let mut seen_restrictive: Vec<&str> = Vec::new();
        for line in text.lines().take(MAX_SETTINGS_TEXT_LINES) {
            if line.chars().count() > MAX_SETTINGS_LINE_CHARS {
                continue;
            }
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            let (k, v) = (k.trim(), v.trim());
            let b = |slot: &mut bool| {
                if let Some(x) = parse_bool(v) {
                    *slot = x;
                }
            };
            match k {
                "version" => c.version = v.parse().unwrap_or(c.version),
                "index.enabled" => b(&mut c.index.enabled),
                "index.root" => {
                    saw_roots = true;
                    // Exactly the five serialized fields, with real
                    // booleans: a garbage boolean or a trailing
                    // field refuses the root outright instead of
                    // defaulting it to enabled/recursive/content.
                    let f: Vec<&str> = v.split('|').collect();
                    if f.len() == 5 {
                        if let (Some(enabled), Some(recursive), Some(index_content)) =
                            (parse_bool(f[2]), parse_bool(f[3]), parse_bool(f[4]))
                        {
                            let mut root = IndexRoot::new(&unesc(f[0]));
                            let label = unesc(f[1]);
                            if !label.trim().is_empty() {
                                root.label = label;
                            }
                            root.enabled = enabled;
                            root.recursive = recursive;
                            root.index_content = index_content;
                            if roots.len() < MAX_INDEX_ROOTS {
                                roots.push(root);
                            }
                        }
                    }
                }
                "index.exclusion" => {
                    saw_exclusions = true;
                    if let Some((kind, pattern)) = v.split_once(':') {
                        if let Some(kind) = ExclusionKind::from_str(kind) {
                            if exclusions.len() < MAX_INDEX_EXCLUSIONS {
                                exclusions.push(Exclusion::new(kind, &unesc(pattern)));
                            }
                        }
                    }
                }
                "index.follow_symlinks" => b(&mut c.index.follow_symlinks),
                "index.include_hidden" => b(&mut c.index.include_hidden),
                "index.respect_ignore_files" => b(&mut c.index.respect_ignore_files),
                "index.max_file_size_mb" => {
                    c.index.max_file_size_mb = v.parse().unwrap_or(c.index.max_file_size_mb)
                }
                "index.cpu_limit_pct" => {
                    c.index.cpu_limit_pct = v.parse().unwrap_or(c.index.cpu_limit_pct)
                }
                "index.only_when_idle" => b(&mut c.index.only_when_idle),
                "index.only_on_ac_power" => b(&mut c.index.only_on_ac_power),
                "index.rebuild_interval_days" => {
                    c.index.rebuild_interval_days =
                        v.parse().unwrap_or(c.index.rebuild_interval_days)
                }
                "semantic.mode" => {
                    if let Some(m) = SemanticMode::from_str(v) {
                        c.semantic.mode = m;
                    }
                }
                "semantic.embedding_model" => c.semantic.embedding_model = unesc(v),
                "semantic.min_similarity_permille" => {
                    c.semantic.min_similarity_permille =
                        v.parse().unwrap_or(c.semantic.min_similarity_permille)
                }
                "semantic.max_results" => {
                    c.semantic.max_results = v.parse().unwrap_or(c.semantic.max_results)
                }
                "semantic.index_content_snippets" => b(&mut c.semantic.index_content_snippets),
                "semantic.send_snippets_to_agent" => b(&mut c.semantic.send_snippets_to_agent),
                "semantic.ask_before_agent_query" => b(&mut c.semantic.ask_before_agent_query),
                "semantic.redact_secrets" => {
                    if let Some(x) = parse_bool(v) {
                        if seen_restrictive.contains(&k) {
                            c.semantic.redact_secrets |= x;
                        } else {
                            seen_restrictive.push(k);
                            c.semantic.redact_secrets = x;
                        }
                    }
                }
                "semantic.include_images_ocr" => b(&mut c.semantic.include_images_ocr),
                "web.enabled" => b(&mut c.web.enabled),
                "web.provider" => {
                    if let Some(p) = WebProvider::from_str(v) {
                        c.web.provider = p;
                    }
                }
                "web.custom_endpoint" => c.web.custom_endpoint = unesc(v),
                "web.safe_search" => {
                    if let Some(s) = SafeSearch::from_str(v) {
                        c.web.safe_search = s;
                    }
                }
                "web.region" => c.web.region = unesc(v),
                "web.language" => c.web.language = unesc(v),
                "web.personalized_results" => b(&mut c.web.personalized_results),
                "web.search_suggestions" => b(&mut c.web.search_suggestions),
                "web.share_query" => {
                    if let Some(q) = QuerySharing::from_str(v) {
                        c.web.share_query = q;
                    }
                }
                "web.open_in_crabby_browser" => b(&mut c.web.open_in_crabby_browser),
                "history.record_queries" => b(&mut c.history.record_queries),
                "history.record_opened_files" => b(&mut c.history.record_opened_files),
                "history.retention_days" => {
                    c.history.retention_days = v.parse().unwrap_or(c.history.retention_days)
                }
                "history.max_entries" => {
                    c.history.max_entries = v.parse().unwrap_or(c.history.max_entries)
                }
                "history.clear_on_exit" => b(&mut c.history.clear_on_exit),
                "history.private_mode_by_default" => b(&mut c.history.private_mode_by_default),
                "permission_history.record_decisions" => {
                    b(&mut c.permission_history.record_decisions)
                }
                "permission_history.retention_days" => {
                    c.permission_history.retention_days =
                        v.parse().unwrap_or(c.permission_history.retention_days)
                }
                "permission_history.max_entries" => {
                    c.permission_history.max_entries =
                        v.parse().unwrap_or(c.permission_history.max_entries)
                }
                "permission_history.show_in_settings" => {
                    b(&mut c.permission_history.show_in_settings)
                }
                "file_search.search_filenames" => b(&mut c.file_search.search_filenames),
                "file_search.search_content" => b(&mut c.file_search.search_content),
                "file_search.match_case" => b(&mut c.file_search.match_case),
                "file_search.whole_word" => b(&mut c.file_search.whole_word),
                "file_search.use_regex" => b(&mut c.file_search.use_regex),
                "file_search.fuzzy" => b(&mut c.file_search.fuzzy),
                "file_search.include_hidden" => b(&mut c.file_search.include_hidden),
                "file_search.include_system_files" => b(&mut c.file_search.include_system_files),
                "file_search.respect_exclusions" => b(&mut c.file_search.respect_exclusions),
                "file_search.max_results" => {
                    c.file_search.max_results = v.parse().unwrap_or(c.file_search.max_results)
                }
                "file_search.min_query_len" => {
                    c.file_search.min_query_len = v.parse().unwrap_or(c.file_search.min_query_len)
                }
                "file_search.debounce_ms" => {
                    c.file_search.debounce_ms = v.parse().unwrap_or(c.file_search.debounce_ms)
                }
                "file_search.sort" => {
                    if let Some(s) = SortOrder::from_str(v) {
                        c.file_search.sort = s;
                    }
                }
                "file_search.show_snippets" => b(&mut c.file_search.show_snippets),
                "file_search.snippet_chars" => {
                    c.file_search.snippet_chars = v.parse().unwrap_or(c.file_search.snippet_chars)
                }
                "agent.enabled" => b(&mut c.agent.enabled),
                "agent.permission" => {
                    if let Some((action, permission)) = v.split_once(':') {
                        if let (Some(action), Some(permission)) = (
                            AgentAction::from_str(action),
                            Permission::from_str(permission),
                        ) {
                            if seen_permissions.contains(&action) {
                                // A repeat may only tighten.
                                let rank = |p: Permission| match p {
                                    Permission::Deny => 0,
                                    Permission::Ask => 1,
                                    Permission::Allow => 2,
                                };
                                if rank(permission) < rank(c.agent.permission_for(action)) {
                                    c.agent.set_permission(action, permission);
                                }
                            } else {
                                seen_permissions.push(action);
                                c.agent.set_permission(action, permission);
                            }
                        }
                    }
                }
                "agent.require_confirmation_for_mutations" => {
                    if let Some(x) = parse_bool(v) {
                        if seen_restrictive.contains(&k) {
                            c.agent.require_confirmation_for_mutations |= x;
                        } else {
                            seen_restrictive.push(k);
                            c.agent.require_confirmation_for_mutations = x;
                        }
                    }
                }
                "agent.allow_outside_index_roots" => {
                    if let Some(x) = parse_bool(v) {
                        if seen_restrictive.contains(&k) {
                            c.agent.allow_outside_index_roots &= x;
                        } else {
                            seen_restrictive.push(k);
                            c.agent.allow_outside_index_roots = x;
                        }
                    }
                }
                "agent.max_actions_per_session" => {
                    c.agent.max_actions_per_session =
                        v.parse().unwrap_or(c.agent.max_actions_per_session)
                }
                "agent.action_timeout_secs" => {
                    c.agent.action_timeout_secs = v.parse().unwrap_or(c.agent.action_timeout_secs)
                }
                "agent.sandbox_commands" => {
                    if let Some(x) = parse_bool(v) {
                        if seen_restrictive.contains(&k) {
                            c.agent.sandbox_commands |= x;
                        } else {
                            seen_restrictive.push(k);
                            c.agent.sandbox_commands = x;
                        }
                    }
                }
                "audit.enabled" => b(&mut c.audit.enabled),
                "audit.log_queries" => b(&mut c.audit.log_queries),
                "audit.log_file_paths" => b(&mut c.audit.log_file_paths),
                "audit.log_agent_actions" => b(&mut c.audit.log_agent_actions),
                "audit.log_permission_decisions" => b(&mut c.audit.log_permission_decisions),
                "audit.redact_query_text" => b(&mut c.audit.redact_query_text),
                "audit.retention_days" => {
                    c.audit.retention_days = v.parse().unwrap_or(c.audit.retention_days)
                }
                "audit.max_entries" => {
                    c.audit.max_entries = v.parse().unwrap_or(c.audit.max_entries)
                }
                "audit.tamper_evident_hash_chain" => b(&mut c.audit.tamper_evident_hash_chain),
                _ => {}
            }
        }
        if saw_roots {
            c.index.roots = roots;
        }
        if saw_exclusions {
            c.index.exclusions = exclusions;
        }
        c.sanitized()
    }
}

// ---------- search planning ----------

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SearchRequest {
    pub query: String,
    /// User explicitly approved sending this query to the web.
    pub web_consent: bool,
    /// User explicitly approved asking the agent about this query.
    pub agent_consent: bool,
    pub private_session: bool,
}

/// Which sources a query may use under the current settings, and
/// what (if anything) leaves the device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SearchPlan {
    pub use_file_index: bool,
    pub use_semantic: bool,
    pub use_web: bool,
    pub use_agent: bool,
    pub send_snippets_to_agent: bool,
    pub record_in_history: bool,
    pub notes: Vec<String>,
}

impl SearchSettings {
    pub fn plan(&self, request: &SearchRequest) -> SearchPlan {
        let mut notes = Vec::new();
        let query = request.query.trim();
        let too_short = (query.chars().count() as u32) < u32::from(self.file_search.min_query_len);
        if query.is_empty() {
            notes.push("Empty query".into());
        } else if too_short {
            notes.push(format!(
                "Query shorter than {} characters",
                self.file_search.min_query_len
            ));
        }
        let runnable = !query.is_empty() && !too_short;

        let use_file_index = runnable && self.index.enabled;
        if runnable && !self.index.enabled {
            notes.push("File index is off; results may be slow or incomplete".into());
        }
        let use_semantic =
            runnable && self.index.enabled && self.semantic.mode != SemanticMode::Off;
        let use_agent = runnable
            && self.semantic.mode == SemanticMode::AgentAssisted
            && self.agent.enabled
            && (!self.semantic.ask_before_agent_query || request.agent_consent);
        if runnable
            && self.semantic.mode == SemanticMode::AgentAssisted
            && self.semantic.ask_before_agent_query
            && !request.agent_consent
        {
            notes.push("Agent search needs your approval for this query".into());
        }
        let use_web = runnable
            && self.web.enabled
            && self.web.provider != WebProvider::None
            && match self.web.share_query {
                QuerySharing::Never => false,
                QuerySharing::AskEachTime => request.web_consent,
                QuerySharing::Allowed => true,
            };
        if runnable
            && self.web.enabled
            && self.web.share_query == QuerySharing::AskEachTime
            && !request.web_consent
        {
            notes.push("Web results need your approval to share this query".into());
        }
        SearchPlan {
            use_file_index,
            use_semantic,
            use_web,
            use_agent,
            send_snippets_to_agent: use_agent && self.semantic.send_snippets_to_agent,
            record_in_history: runnable && self.history.record_queries && !request.private_session,
            notes,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fields(issues: &[ValidationIssue], sev: Severity) -> Vec<&'static str> {
        issues
            .iter()
            .filter(|i| i.severity == sev)
            .map(|i| i.field)
            .collect()
    }

    #[test]
    fn defaults_are_valid_and_privacy_first() {
        let s = SearchSettings::default();
        assert!(s.is_valid(), "issues: {:?}", s.validate());
        assert!(s.validate().is_empty(), "issues: {:?}", s.validate());
        assert!(!s.web.enabled);
        assert_eq!(s.semantic.mode, SemanticMode::OnDevice);
        assert!(!s.semantic.send_snippets_to_agent);
        assert_eq!(
            s.agent.permission_for(AgentAction::DeleteFile),
            Permission::Deny
        );
        assert_eq!(
            s.agent.permission_for(AgentAction::RunCommand),
            Permission::Deny
        );
        assert!(s.audit.enabled && s.audit.log_agent_actions);
        assert!(s
            .privacy_summary()
            .iter()
            .any(|l| l.contains("No telemetry")));
        assert_eq!(s.summary_rows().len(), 8);
    }

    #[test]
    fn path_normalization_and_containment() {
        assert_eq!(
            normalize_path("~/Documents//a/./b/../c/"),
            "~/Documents/a/c"
        );
        assert_eq!(normalize_path("/"), "/");
        assert_eq!(normalize_path("C:\\Users\\r\\Docs"), "C:/Users/r/Docs");
        assert!(path_is_within("~/Documents/a.txt", "~/Documents"));
        assert!(!path_is_within("~/Documents2/a.txt", "~/Documents"));
        assert!(path_is_within("/etc/hosts", "/"));
    }

    #[test]
    fn glob_and_exclusion_kinds() {
        assert!(glob_match("*.log", "app.LOG"));
        assert!(!glob_match("*.log", "dir/app.log"));
        assert!(glob_match("**/*.log", "dir/app.log"));
        assert!(glob_match("**/build/**", "a/build/x/y.o"));
        assert!(glob_match("file?.txt", "file1.txt"));
        assert!(Exclusion::new(ExclusionKind::Extension, ".TMP").matches("~/a/b.tmp"));
        assert!(!Exclusion::new(ExclusionKind::Extension, "tmp").matches("~/a/.tmp"));
        assert!(Exclusion::new(ExclusionKind::Name, "node_modules")
            .matches("~/proj/node_modules/pkg/index.js"));
        assert!(Exclusion::new(ExclusionKind::Path, "~/private").matches("~/private/notes.txt"));
        assert!(!Exclusion::new(ExclusionKind::Path, "~/private").matches("~/private2/notes.txt"));
    }

    #[test]
    fn index_classify_roots_exclusions_hidden() {
        let mut idx = IndexSettings::default();
        assert_eq!(
            idx.classify("~/Documents/report.pdf"),
            IndexDecision::Indexed
        );
        // Exclusion wins over root.
        assert!(matches!(
            idx.classify("~/Documents/proj/node_modules/x.js"),
            IndexDecision::Excluded(_)
        ));
        assert_eq!(
            idx.classify("~/elsewhere/x.txt"),
            IndexDecision::NoMatchingRoot
        );
        assert_eq!(
            idx.classify("~/Documents/.hidden.txt"),
            IndexDecision::Hidden
        );
        idx.include_hidden = true;
        assert!(idx.is_indexable("~/Documents/.hidden.txt"));
        // Add/remove roots: duplicates and relative paths rejected.
        assert!(!idx.add_root("~/Documents"));
        assert!(!idx.add_root("relative/path"));
        assert!(idx.add_root("~/Projects/"));
        assert!(idx.is_indexable("~/Projects/a.rs"));
        assert!(idx.remove_root("~/Projects"));
        assert!(!idx.is_indexable("~/Projects/a.rs"));
        // Disabled and non-recursive roots.
        idx.roots[0].enabled = false;
        assert!(matches!(
            idx.classify("~/Documents/a.txt"),
            IndexDecision::RootDisabled(_)
        ));
        idx.roots[0].enabled = true;
        idx.roots[0].recursive = false;
        assert!(idx.is_indexable("~/Documents/a.txt"));
        assert!(!idx.is_indexable("~/Documents/sub/a.txt"));
        idx.enabled = false;
        assert_eq!(
            idx.classify("~/Documents/a.txt"),
            IndexDecision::IndexDisabled
        );
    }

    #[test]
    fn validation_catches_cross_field_problems() {
        let mut s = SearchSettings::default();
        s.index.enabled = false; // semantic on-device now invalid
        s.web.enabled = true;
        s.web.provider = WebProvider::Custom;
        s.web.custom_endpoint = "http://example.com/search".into();
        s.web.share_query = QuerySharing::Never;
        s.web.search_suggestions = true;
        s.web.region = "english!".into();
        s.file_search.search_filenames = false;
        s.file_search.search_content = false;
        s.audit.enabled = false; // agent on, audit off
        s.agent.permissions.push(AgentPermission {
            action: AgentAction::DeleteFile,
            permission: Permission::Allow,
        });
        let issues = s.validate();
        let errs = fields(&issues, Severity::Error);
        for f in [
            "semantic.mode",
            "web.custom_endpoint",
            "web.search_suggestions",
            "web.region",
            "file_search.scope",
            "audit.enabled",
            "agent.permissions",
        ] {
            assert!(errs.contains(&f), "missing error {f}: {issues:?}");
        }
        assert!(!s.is_valid());

        // Fully-excluded and overlapping roots.
        let mut s = SearchSettings::default();
        s.index.add_exclusion(ExclusionKind::Path, "~/Documents");
        s.index.add_root("~/Documents/sub");
        let issues = s.validate();
        assert!(fields(&issues, Severity::Error).contains(&"index.roots"));
        assert!(fields(&issues, Severity::Warning).contains(&"index.roots"));

        // Agent-assisted search without the agent, unredacted snippets.
        let mut s = SearchSettings::default();
        s.semantic.mode = SemanticMode::AgentAssisted;
        s.semantic.send_snippets_to_agent = true;
        s.semantic.redact_secrets = false;
        s.semantic.ask_before_agent_query = false;
        s.agent.enabled = false;
        let issues = s.validate();
        assert!(fields(&issues, Severity::Error).contains(&"semantic.mode"));
        assert!(fields(&issues, Severity::Warning).contains(&"semantic.redact_secrets"));
        assert!(fields(&issues, Severity::Warning).contains(&"semantic.ask_before_agent_query"));
    }

    #[test]
    fn sanitized_clamps_and_makes_safe() {
        let mut s = SearchSettings::default();
        s.index.cpu_limit_pct = 0;
        s.index.max_file_size_mb = 99_999;
        s.index.roots.push(IndexRoot::new("~/Documents")); // duplicate
        s.semantic.min_similarity_permille = 5000;
        s.web.enabled = true;
        s.web.provider = WebProvider::None;
        s.web.region = "bogus region".into();
        s.history.retention_days = 0;
        s.file_search.search_filenames = false;
        s.file_search.search_content = false;
        s.agent
            .set_permission(AgentAction::DeleteFile, Permission::Allow);
        s.agent
            .permissions
            .retain(|p| p.action != AgentAction::MoveFile);
        s.audit.enabled = false;
        let s = s.sanitized();
        assert_eq!(s.index.cpu_limit_pct, 5);
        assert_eq!(s.index.max_file_size_mb, 1024);
        assert_eq!(
            s.index
                .roots
                .iter()
                .filter(|r| r.path == "~/Documents")
                .count(),
            1
        );
        assert_eq!(s.semantic.min_similarity_permille, 1000);
        assert!(!s.web.enabled);
        assert!(s.web.region.is_empty());
        assert_eq!(s.history.retention_days, 1);
        assert!(s.file_search.search_filenames);
        // Destructive capped at Ask; missing permission refilled.
        assert_eq!(
            s.agent.permission_for(AgentAction::DeleteFile),
            Permission::Ask
        );
        assert_eq!(
            s.agent.permission_for(AgentAction::MoveFile),
            Permission::Ask
        );
        assert_eq!(s.agent.permissions.len(), AgentAction::ALL.len());
        assert!(s.audit.enabled && s.audit.log_agent_actions);
        assert!(s.is_valid(), "issues: {:?}", s.validate());
    }

    #[test]
    fn agent_decisions_respect_permissions_and_boundaries() {
        let mut s = SearchSettings::default();
        // Allowed read-only action inside a root.
        let d = s.decide_agent_action(AgentAction::SearchFiles, Some("~/Documents"));
        assert_eq!(d.decision, Decision::Allow);
        assert!(d.must_audit);
        // Ask by default.
        assert_eq!(
            s.decide_agent_action(AgentAction::OpenFile, Some("~/Documents/a.txt"))
                .decision,
            Decision::Ask
        );
        // Denied destructive, and Allow is clamped to Ask by the setter.
        assert_eq!(
            s.decide_agent_action(AgentAction::DeleteFile, Some("~/Documents/a.txt"))
                .decision,
            Decision::Deny
        );
        assert_eq!(
            s.agent
                .set_permission(AgentAction::DeleteFile, Permission::Allow),
            Permission::Ask
        );
        assert_eq!(
            s.decide_agent_action(AgentAction::DeleteFile, Some("~/Documents/a.txt"))
                .decision,
            Decision::Ask
        );
        // Mutations ask even when allowed, while confirmation is on.
        s.agent
            .set_permission(AgentAction::RenameFile, Permission::Allow);
        assert_eq!(
            s.decide_agent_action(AgentAction::RenameFile, Some("~/Documents/a.txt"))
                .decision,
            Decision::Ask
        );
        s.agent.require_confirmation_for_mutations = false;
        assert_eq!(
            s.decide_agent_action(AgentAction::RenameFile, Some("~/Documents/a.txt"))
                .decision,
            Decision::Allow
        );
        // Excluded and outside-root paths deny outright.
        assert_eq!(
            s.decide_agent_action(
                AgentAction::OpenFile,
                Some("~/Documents/proj/node_modules/x.js")
            )
            .decision,
            Decision::Deny
        );
        assert_eq!(
            s.decide_agent_action(AgentAction::OpenFile, Some("/etc/passwd"))
                .decision,
            Decision::Deny
        );
        s.agent.allow_outside_index_roots = true;
        assert_eq!(
            s.decide_agent_action(AgentAction::OpenFile, Some("/etc/passwd"))
                .decision,
            Decision::Ask
        );
        // Web action gated by web privacy; agent off denies everything.
        assert_eq!(
            s.decide_agent_action(AgentAction::WebSearch, None).decision,
            Decision::Deny
        );
        s.agent.enabled = false;
        assert_eq!(
            s.decide_agent_action(AgentAction::SearchFiles, None)
                .decision,
            Decision::Deny
        );
    }

    #[test]
    fn plan_gates_web_and_agent_on_consent() {
        let mut s = SearchSettings::default();
        let req = SearchRequest {
            query: "quarterly report".into(),
            ..Default::default()
        };
        let plan = s.plan(&req);
        assert!(plan.use_file_index && plan.use_semantic);
        assert!(!plan.use_web && !plan.use_agent && !plan.send_snippets_to_agent);
        assert!(plan.record_in_history);

        s.web.enabled = true; // share_query = AskEachTime
        assert!(!s.plan(&req).use_web);
        let consented = SearchRequest {
            web_consent: true,
            ..req.clone()
        };
        assert!(s.plan(&consented).use_web);
        s.web.share_query = QuerySharing::Never;
        assert!(!s.plan(&consented).use_web);

        s.semantic.mode = SemanticMode::AgentAssisted;
        s.semantic.send_snippets_to_agent = true;
        assert!(!s.plan(&req).use_agent);
        let agent_ok = SearchRequest {
            agent_consent: true,
            ..req.clone()
        };
        let plan = s.plan(&agent_ok);
        assert!(plan.use_agent && plan.send_snippets_to_agent);

        // Private session and too-short queries.
        let private = SearchRequest {
            private_session: true,
            ..req.clone()
        };
        assert!(!s.plan(&private).record_in_history);
        let short = SearchRequest {
            query: "a".into(),
            ..Default::default()
        };
        let plan = s.plan(&short);
        assert!(!plan.use_file_index && !plan.notes.is_empty());
    }

    #[test]
    fn history_records_prunes_and_respects_privacy() {
        let settings = HistorySettings {
            max_entries: 2,
            retention_days: 30,
            ..Default::default()
        };
        let mut h = SearchHistory::default();
        let entry = |q: &str, t: i64| SearchHistoryEntry {
            query: q.into(),
            unix_secs: t,
            source: SearchSource::Files,
            result_count: 3,
            opened_path: Some("~/Documents/a.txt".into()),
        };
        assert!(h.record(&settings, false, entry("report", 1_000_000)));
        assert!(h.record(&settings, false, entry("budget", 1_000_100)));
        // Re-run refreshes instead of duplicating; cap drops oldest.
        assert!(h.record(&settings, false, entry("report", 1_000_200)));
        assert_eq!(h.entries().len(), 2);
        assert_eq!(h.recent(1)[0].query, "report");
        assert_eq!(h.matching("REP").len(), 1);
        // Private sessions store nothing.
        assert!(!h.record(&settings, true, entry("secret", 1_000_300)));
        assert_eq!(h.matching("secret").len(), 0);
        // Retention prune.
        let removed = h.prune(&settings, 1_000_200 + 31 * 86_400);
        assert_eq!(removed, 2);
        assert!(h.entries().is_empty());
        // Recording off / opened-files off.
        let off = HistorySettings {
            record_queries: false,
            ..settings.clone()
        };
        assert!(!h.record(&off, false, entry("x", 0)));
        let no_open = HistorySettings {
            record_opened_files: false,
            ..settings.clone()
        };
        assert!(h.record(&no_open, false, entry("y", 0)));
        assert_eq!(h.entries()[0].opened_path, None);
        let clear = HistorySettings {
            clear_on_exit: true,
            ..settings
        };
        h.on_exit(&clear);
        assert!(h.entries().is_empty());
    }

    #[test]
    fn permission_history_records_and_prunes() {
        let settings = PermissionHistorySettings {
            retention_days: 10,
            max_entries: 2,
            ..Default::default()
        };
        let mut log = PermissionHistory::default();
        let entry = |t: i64, a: AgentAction| PermissionHistoryEntry {
            unix_secs: t,
            action: a,
            path: Some("~/Documents/a.txt".into()),
            decision: Decision::Ask,
            reason: "asked".into(),
        };
        assert!(log.record(&settings, entry(100, AgentAction::OpenFile)));
        assert!(log.record(&settings, entry(200, AgentAction::MoveFile)));
        assert!(log.record(&settings, entry(300, AgentAction::OpenFile)));
        assert_eq!(log.entries().len(), 2); // capped
        assert_eq!(log.for_action(AgentAction::OpenFile).len(), 1);
        assert_eq!(log.prune(&settings, 300 + 11 * 86_400), 2);
        let off = PermissionHistorySettings {
            record_decisions: false,
            ..settings
        };
        assert!(!log.record(&off, entry(400, AgentAction::OpenFile)));
        log.clear();
        assert!(log.entries().is_empty());
    }

    #[test]
    fn text_roundtrip_and_corrupt_input() {
        let mut s = SearchSettings::default();
        s.index.add_root("~/My Projects|2026");
        s.index.add_exclusion(ExclusionKind::Glob, "**/build/**");
        s.semantic.mode = SemanticMode::AgentAssisted;
        s.web.enabled = true;
        s.web.provider = WebProvider::Custom;
        s.web.custom_endpoint = "https://search.example.com/?q=".into();
        s.web.region = "en-US".into();
        s.agent
            .set_permission(AgentAction::MoveFile, Permission::Allow);
        s.file_search.sort = SortOrder::NewestFirst;
        let back = SearchSettings::parse(&s.to_text());
        assert_eq!(back, s.sanitized());

        // Corrupt / hostile values fall back or clamp, never panic,
        // and destructive Allow in a hand-edited file becomes Ask.
        let bad = SearchSettings::parse(
            "index.cpu_limit_pct=200\nsemantic.mode=banana\nweb.enabled=true\nweb.provider=none\nagent.permission=delete-file:allow\naudit.enabled=false\nbogus=1\nno-equals-line\n",
        );
        assert_eq!(bad.index.cpu_limit_pct, 100);
        assert_eq!(bad.semantic.mode, SemanticMode::OnDevice);
        assert!(!bad.web.enabled);
        assert_eq!(
            bad.agent.permission_for(AgentAction::DeleteFile),
            Permission::Ask
        );
        assert!(bad.audit.enabled); // forced on while agent is on
        assert!(bad.is_valid(), "issues: {:?}", bad.validate());
    }
}

// ---------------------------------------------------------------------
// Backend executor: apply search/index settings to the host indexer
// ---------------------------------------------------------------------
//
// Linux: GNOME Tracker (tracker-miner-fs user service via
// `systemctl --user`, org.freedesktop.Tracker3.Miner.Files
// gsettings with read-back). Windows: the HKCU Search web-results
// switch; the Windows Search service itself is admin and refused.
// macOS: Spotlight indexing is admin (`mdutil`) and refused, with
// a real status read (`mdutil -s /`) available separately.
// Crabby's own index/semantic/history settings are applied by
// Crabby Search itself; those legs say so instead of pretending
// the host indexer honours them.

use crate::settings_backends::{valid_host_path, CommandRunner, HostApply, HostOutcome};
use crate::settings_personalization::OsKind;

/// GVariant string-array text for Tracker directory keys, or `None`
/// if any entry is unsafe (quote/control) or not absolute. `~/...`
/// roots are expanded against `home` first.
pub fn tracker_dirs_value(paths: &[String], home: &str) -> Option<String> {
    let mut out = Vec::new();
    for p in paths {
        let expanded = if let Some(rest) = p.strip_prefix("~/") {
            format!("{home}/{rest}")
        } else if p == "~" {
            home.to_string()
        } else {
            p.clone()
        };
        if !valid_host_path(&expanded) {
            return None;
        }
        out.push(format!("'{expanded}'"));
    }
    Some(format!("[{}]", out.join(", ")))
}

pub fn apply_search_with(
    runner: &dyn CommandRunner,
    os: OsKind,
    s: &SearchSettings,
    home: &str,
) -> HostOutcome {
    let mut a = HostApply::new();
    match os {
        OsKind::Linux => {
            let verb = if s.index.enabled { "enable" } else { "disable" };
            a.command_any(
                runner,
                "host indexer service",
                &[
                    &[
                        "systemctl",
                        "--user",
                        verb,
                        "--now",
                        "tracker-miner-fs-3.service",
                    ],
                    &[
                        "systemctl",
                        "--user",
                        verb,
                        "--now",
                        "tracker-miner-fs.service",
                    ],
                ],
            );
            let schema = "org.freedesktop.Tracker3.Miner.Files";
            let recursive: Vec<String> = s
                .index
                .roots
                .iter()
                .filter(|r| r.enabled && r.recursive)
                .map(|r| r.path.clone())
                .collect();
            match tracker_dirs_value(&recursive, home) {
                Some(v) => a.gsettings(
                    runner,
                    "indexed directories",
                    schema,
                    "index-recursive-directories",
                    &v,
                ),
                None => a.leg_refused(
                    "indexed directories",
                    "a root path is not absolute/safe for Tracker",
                ),
            }
            let single: Vec<String> = s
                .index
                .roots
                .iter()
                .filter(|r| r.enabled && !r.recursive)
                .map(|r| r.path.clone())
                .collect();
            if !single.is_empty() {
                match tracker_dirs_value(&single, home) {
                    Some(v) => a.gsettings(
                        runner,
                        "single indexed directories",
                        schema,
                        "index-single-directories",
                        &v,
                    ),
                    None => a.leg_refused(
                        "single indexed directories",
                        "a root path is not absolute/safe for Tracker",
                    ),
                }
            }
            let ignored_dirs: Vec<String> = s
                .index
                .exclusions
                .iter()
                .filter(|e| e.kind == ExclusionKind::Path)
                .map(|e| e.pattern.clone())
                .collect();
            if !ignored_dirs.is_empty() {
                match tracker_dirs_value(&ignored_dirs, home) {
                    Some(v) => a.gsettings(
                        runner,
                        "ignored directories",
                        schema,
                        "ignored-directories",
                        &v,
                    ),
                    None => a.leg_refused(
                        "ignored directories",
                        "an exclusion path is not absolute/safe for Tracker",
                    ),
                }
            }
            let ignored_names: Vec<String> = s
                .index
                .exclusions
                .iter()
                .filter(|e| matches!(e.kind, ExclusionKind::Name | ExclusionKind::Glob))
                .map(|e| e.pattern.clone())
                .filter(|p| {
                    !p.is_empty()
                        && p.len() <= 128
                        && !p.chars().any(|c| c.is_control() || c == '\'')
                })
                .collect();
            if !ignored_names.is_empty() {
                let v = format!(
                    "[{}]",
                    ignored_names
                        .iter()
                        .map(|p| format!("'{p}'"))
                        .collect::<Vec<_>>()
                        .join(", ")
                );
                a.gsettings(runner, "ignored file patterns", schema, "ignored-files", &v);
            }
            a.gsettings_bool(
                runner,
                "index hidden files",
                schema,
                "index-hidden-files",
                s.index.include_hidden,
            );
            a.leg_refused(
                "indexer CPU/idle/AC limits",
                "Tracker has no stock CPU-budget setting; Crabby indexer honours them",
            );
            a.leg_refused(
                "semantic / web / history search",
                "applied by Crabby Search itself; no host indexer equivalent",
            );
        }
        OsKind::Windows => {
            a.reg_dword(
                runner,
                "web results in Windows Search",
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Search",
                "BingSearchEnabled",
                u32::from(s.web.enabled),
            );
            a.reg_dword(
                runner,
                "search highlights",
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\SearchSettings",
                "IsDynamicSearchBoxEnabled",
                u32::from(s.web.search_suggestions),
            );
            a.leg_refused(
                "index enabled / roots / exclusions",
                "Windows Search service + crawl scope are administrator settings",
            );
            a.leg_refused(
                "semantic / history search",
                "applied by Crabby Search itself; no host equivalent",
            );
        }
        OsKind::MacOs => {
            a.leg_refused(
                "Spotlight indexing",
                "mdutil indexing changes need administrator",
            );
            a.leg_refused(
                "semantic / web / history search",
                "applied by Crabby Search itself; no host equivalent",
            );
        }
        OsKind::Other => {
            a.leg_refused(
                "search settings",
                "no host indexer backend known for this OS",
            );
        }
    }
    a.finish("Search")
}

/// Real host-indexer status read. `None` = the tool did not answer;
/// never a fabricated state.
pub fn read_host_indexer_status(runner: &dyn CommandRunner, os: OsKind) -> Option<String> {
    let argv: &[&str] = match os {
        OsKind::Linux => &["tracker3", "status"],
        OsKind::MacOs => &["mdutil", "-s", "/"],
        OsKind::Windows | OsKind::Other => return None,
    };
    let owned: Vec<String> = argv.iter().map(|s| s.to_string()).collect();
    match runner.run(&owned) {
        Ok(out) if out.success && !out.stdout.trim().is_empty() => Some(
            out.stdout
                .trim()
                .lines()
                .take(4)
                .collect::<Vec<_>>()
                .join("\n"),
        ),
        _ => None,
    }
}

#[cfg(test)]
mod executor_tests {
    use super::*;
    use crate::settings_backends::{CommandOutput, HostStatus, MockRunner};

    #[test]
    fn tracker_dirs_expand_and_validate() {
        assert_eq!(
            tracker_dirs_value(&["~/Documents".into(), "/srv/media".into()], "/home/ros")
                .as_deref(),
            Some("['/home/ros/Documents', '/srv/media']")
        );
        assert_eq!(tracker_dirs_value(&["relative".into()], "/home/ros"), None);
        assert_eq!(tracker_dirs_value(&["/tmp/it's".into()], "/home/ros"), None);
        assert_eq!(tracker_dirs_value(&[], "/home/ros").as_deref(), Some("[]"));
    }

    #[test]
    fn linux_search_legs() {
        let s = SearchSettings::default();
        let probe = apply_search_with(&MockRunner::new(), OsKind::Linux, &s, "/home/ros");
        assert!(probe
            .attempted
            .iter()
            .any(|a| a[0] == "systemctl" && a.contains(&"--user".to_string())));
        let mut mock = MockRunner::new().on(
            &[
                "systemctl",
                "--user",
                "enable",
                "--now",
                "tracker-miner-fs-3.service",
            ],
            CommandOutput::ok(""),
        );
        for argv in &probe.attempted {
            if argv.len() == 5 && argv[0] == "gsettings" && argv[1] == "set" {
                mock = mock
                    .on(
                        &[&argv[0], &argv[1], &argv[2], &argv[3], &argv[4]],
                        CommandOutput::ok(""),
                    )
                    .on(
                        &["gsettings", "get", &argv[2], &argv[3]],
                        CommandOutput::ok(format!("{}\n", argv[4])),
                    );
            }
        }
        let out = apply_search_with(&mock, OsKind::Linux, &s, "/home/ros");
        assert_eq!(out.status, HostStatus::Partial, "{}", out.message);
        assert!(out.applied_legs >= 4, "{}", out.message);
    }

    #[test]
    fn windows_mac_search_and_status_read() {
        let s = SearchSettings::default();
        let out = apply_search_with(&MockRunner::new(), OsKind::Windows, &s, "C:\\Users\\ros");
        assert!(out.attempted.iter().all(|a| a[0] == "reg"));
        assert!(out.message.contains("administrator"), "{}", out.message);
        let out = apply_search_with(&MockRunner::new(), OsKind::MacOs, &s, "/Users/ros");
        assert_eq!(out.status, HostStatus::Refused);
        assert!(out.attempted.is_empty());

        let mock = MockRunner::new().on(
            &["mdutil", "-s", "/"],
            CommandOutput::ok("/:\n\tIndexing enabled.\n"),
        );
        assert!(read_host_indexer_status(&mock, OsKind::MacOs)
            .unwrap()
            .contains("Indexing enabled"));
        assert_eq!(
            read_host_indexer_status(&MockRunner::new(), OsKind::Linux),
            None
        );
        assert_eq!(read_host_indexer_status(&mock, OsKind::Windows), None);
    }

    #[test]
    fn glob_is_polynomial_and_bounded_not_exponential() {
        // The classic catastrophic pattern: recursive matching
        // took exponential time here; DP returns immediately.
        assert!(!glob_match("*a*a*a*a*a*a*a*a*b", &"a".repeat(2_000)));
        assert!(glob_match("*a*a*a*b", &format!("{}b", "a".repeat(500))));
        assert!(!glob_match(&"*".repeat(MAX_GLOB_PATTERN_CHARS + 1), "x"));
        assert!(!glob_match("*", &"x".repeat(MAX_GLOB_TEXT_CHARS + 1)));
        // Semantics preserved: `*` stays in one segment, `**/`
        // may match zero directories, `?` never matches `/`.
        assert!(glob_match("**/build/**", "build/x.o"));
        assert!(glob_match("a/**/b", "a/b"));
        assert!(glob_match("a/**/b", "a/x/y/b"));
        assert!(!glob_match("a/*/b", "a/x/y/b"));
        assert!(!glob_match("a?b", "a/b"));
        assert!(glob_match("**", "a/b/c"));
    }

    #[test]
    fn parse_and_sanitize_cap_hostile_settings() {
        let mut text = String::new();
        for i in 0..500 {
            text.push_str(&format!(
                "index.root=/data/root{i}|Root {i}|true|true|true\n"
            ));
            text.push_str(&format!("index.exclusion=glob:*secret{i}*\n"));
        }
        text.push_str("semantic.embedding_model=%C3%A9mbed\n");
        let parsed = SearchSettings::parse(&text);
        assert_eq!(parsed.index.roots.len(), MAX_INDEX_ROOTS);
        assert_eq!(parsed.index.exclusions.len(), MAX_INDEX_EXCLUSIONS);
        // Percent-escaped UTF-8 decodes as UTF-8, not mojibake.
        assert_eq!(parsed.semantic.embedding_model, "\u{e9}mbed");
        // Hand-built oversized state is capped by sanitized(),
        // and over-long / control-bearing fields are dropped.
        let mut s = SearchSettings::default();
        s.index.roots = (0..500)
            .map(|i| IndexRoot::new(&format!("/r{i}")))
            .collect();
        s.index
            .roots
            .push(IndexRoot::new(&format!("/{}", "x".repeat(2_000))));
        s.index.exclusions = (0..500)
            .map(|i| Exclusion::new(ExclusionKind::Name, &format!("n{i}")))
            .collect();
        let s = s.sanitized();
        assert_eq!(s.index.roots.len(), MAX_INDEX_ROOTS);
        assert_eq!(s.index.exclusions.len(), MAX_INDEX_EXCLUSIONS);
        assert!(!s
            .validate()
            .iter()
            .any(|i| i.field == "index.roots" && i.message.contains("At most")));
        let mut idx = IndexSettings::default();
        assert!(!idx.add_exclusion(
            ExclusionKind::Glob,
            &"*".repeat(MAX_EXCLUSION_PATTERN_CHARS + 1)
        ));
    }
}

#[cfg(test)]
mod proof15_tests {
    use super::*;

    #[test]
    fn proof15_duplicate_keys_must_not_weaken_restrictions() {
        // A repeated key later in the file must not silently
        // weaken an earlier restrictive value (last-wins lets an
        // appended line undo a deliberate deny / redaction).
        let parsed = SearchSettings::parse(
            "agent.permission=delete-file:deny\n\
             agent.permission=delete-file:allow\n\
             semantic.redact_secrets=true\n\
             semantic.redact_secrets=false\n",
        );
        assert_eq!(
            parsed.agent.permission_for(AgentAction::DeleteFile),
            Permission::Deny,
            "duplicate agent.permission weakened deny"
        );
        assert!(
            parsed.semantic.redact_secrets,
            "duplicate semantic.redact_secrets weakened redaction"
        );
    }

    #[test]
    fn proof15_index_root_garbage_booleans_not_fully_enabled() {
        // Garbage booleans and a trailing extra field must not
        // default a root to enabled+recursive+index_content.
        let parsed = SearchSettings::parse(
            "index.root=/data|Data|bogus|bogus|bogus|extra\n\
             index.root=/data2|Data2|true|true|true|extra\n",
        );
        assert!(
            parsed
                .index
                .roots
                .iter()
                .all(|r| !(r.enabled && r.recursive && r.index_content)),
            "garbage index.root yielded a fully-enabled root: {:?}",
            parsed.index.roots
        );
    }
}
