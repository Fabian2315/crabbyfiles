//! Unified search model: one item type across apps, files,
//! settings, actions, calculator and clipboard; a provider
//! trait; fuzzy ranking with frecency (frequency + recency);
//! and a small persistent history. UI-free and dependency-free
//! so the GUI and the agent API share exactly one ranking.

use std::collections::HashMap;

/// Hard bounds so a hostile query, provider, or history file
/// cannot turn one keystroke into unbounded work. The agent
/// API applies tighter caps on top of these.
pub const MAX_SEARCH_QUERY_CHARS: usize = 1_024;
pub const MAX_QUERY_TOKENS: usize = 32;
pub const MAX_CANDIDATES: usize = 20_000;
pub const MAX_ITEM_ID_CHARS: usize = 2_048;
pub const MAX_ITEM_TITLE_CHARS: usize = 512;
pub const MAX_HISTORY_ENTRIES: usize = 10_000;
const MAX_FUZZY_QUERY_CHARS: usize = 512;
const MAX_FUZZY_TEXT_CHARS: usize = 8_192;
const MAX_KEYWORDS_SCORED: usize = 32;

// ---------- categories ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Category {
    App,
    File,
    Setting,
    Action,
    Calculator,
    Clipboard,
    SavedSearch,
}

impl Category {
    pub const ALL: [Category; 7] = [
        Category::App,
        Category::File,
        Category::Setting,
        Category::Action,
        Category::Calculator,
        Category::Clipboard,
        Category::SavedSearch,
    ];
    pub fn label(self) -> &'static str {
        match self {
            Category::App => "Apps",
            Category::File => "Files",
            Category::Setting => "Settings",
            Category::Action => "Actions",
            Category::Calculator => "Calculator",
            Category::Clipboard => "Clipboard",
            Category::SavedSearch => "Saved",
        }
    }
    pub fn singular(self) -> &'static str {
        match self {
            Category::App => "App",
            Category::File => "File",
            Category::Setting => "Setting",
            Category::Action => "Action",
            Category::Calculator => "Calculator",
            Category::Clipboard => "Clipboard",
            Category::SavedSearch => "Saved search",
        }
    }
    /// Query prefix that scopes search to this category.
    pub fn prefix(self) -> &'static str {
        match self {
            Category::App => "app:",
            Category::File => "file:",
            Category::Setting => "set:",
            Category::Action => "act:",
            Category::Calculator => "=",
            Category::Clipboard => "clip:",
            Category::SavedSearch => "saved:",
        }
    }
    /// Ranking prior so a strong match in the category people
    /// usually mean beats a slightly stronger literal match
    /// elsewhere (e.g. query "terminal" prefers the Terminal
    /// app over a file named "terminal-notes.txt", whose
    /// title prefix would otherwise win).
    fn weight(self) -> i32 {
        match self {
            Category::Calculator => 300,
            Category::App => 260,
            Category::Action => 210,
            Category::Setting => 160,
            Category::File => 60,
            Category::Clipboard => 20,
            // A named query the user saved on purpose, but
            // re-running it only rewrites the query: below
            // direct actions/settings, above raw files.
            Category::SavedSearch => 140,
        }
    }
}

// ---------- honest provider status ----------

/// How real a provider's data is. Shown in the UI next to
/// every result and in the provider strip, so demo/stub data
/// is never mistaken for live OS data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SourceStatus {
    /// Real data read from this machine at startup.
    Live,
    /// Seeded fixture data (demo mode / tests).
    Demo,
    /// Built-in catalog; the underlying OS/shell hookup does
    /// not exist yet, so executing explains instead of acting.
    Catalog,
    /// Provider exists but is not wired to its data source.
    NotWired,
}

impl SourceStatus {
    pub fn label(self) -> &'static str {
        match self {
            SourceStatus::Live => "Live",
            SourceStatus::Demo => "Demo data",
            SourceStatus::Catalog => "Catalog only",
            SourceStatus::NotWired => "Not wired yet",
        }
    }
    pub fn is_real(self) -> bool {
        matches!(self, SourceStatus::Live)
    }
}

// ---------- items & actions ----------

#[derive(Clone, Debug, PartialEq)]
pub enum ItemAction {
    /// Launch an app by catalog/installed id (host spawns).
    LaunchApp(String),
    /// Open a file/folder path (host xdg-open).
    OpenPath(String),
    /// Open a settings page by slug (host spawns crabby-shell).
    OpenSetting(String),
    /// Run a named action; theme/clear-recents are real inside
    /// the overlay, system actions run via the host plan.
    RunAction(String),
    /// Copy text to the clipboard (real, via the platform).
    CopyText(String),
    /// Apply a saved search by name: the overlay replaces
    /// its query with the saved one (and records the run);
    /// nothing else executes. The query text itself lives
    /// in the saved-searches store, never in the action, so
    /// a stale item cannot smuggle a different query.
    ApplySavedSearch(String),
    /// Informational row; Enter only explains.
    Info,
}

impl ItemAction {
    pub fn verb(&self) -> &'static str {
        match self {
            ItemAction::LaunchApp(_) => "Launch",
            ItemAction::OpenPath(_) => "Open",
            ItemAction::OpenSetting(_) => "Open setting",
            ItemAction::RunAction(_) => "Run",
            ItemAction::CopyText(_) => "Copy",
            ItemAction::ApplySavedSearch(_) => "Run search",
            ItemAction::Info => "Details",
        }
    }
    /// Actions that destroy state need confirmation in the
    /// agent API and a confirm step in the GUI.
    pub fn is_destructive(&self) -> bool {
        matches!(self, ItemAction::RunAction(id)
            if matches!(id.as_str(), "empty-trash" | "clear-recents" | "restart" | "shut-down"))
    }
    /// Whether executing does the thing today: in-library
    /// (copy/theme/clear-recents) or via the overlay host
    /// plan (launch/open/settings/system actions). Info rows
    /// and unknown actions are not wired.
    pub fn is_wired(&self) -> bool {
        match self {
            ItemAction::CopyText(_)
            | ItemAction::ApplySavedSearch(_)
            | ItemAction::LaunchApp(_)
            | ItemAction::OpenPath(_)
            | ItemAction::OpenSetting(_) => true,
            ItemAction::RunAction(id) => matches!(
                id.as_str(),
                "theme-light"
                    | "theme-dark"
                    | "theme-glass"
                    | "clear-recents"
                    | "lock-screen"
                    | "sleep"
                    | "restart"
                    | "shut-down"
                    | "empty-trash"
                    | "screenshot"
                    | "new-folder"
                    | "open-terminal-here"
            ),
            ItemAction::Info => false,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Preview {
    pub heading: String,
    pub body: Vec<String>,
    pub meta: Vec<(String, String)>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct SearchItem {
    /// Stable id, `provider:local-id`; history keys on this.
    pub id: String,
    pub title: String,
    pub subtitle: String,
    pub category: Category,
    pub keywords: Vec<String>,
    pub provider: String,
    pub status: SourceStatus,
    pub action: ItemAction,
    pub preview: Preview,
    /// Clipboard items can be sensitive; agent reads mask them
    /// without the clipboard permission.
    pub sensitive: bool,
    /// Provider-computed relevance for queries the generic
    /// fuzzy scorer cannot judge (file operators like
    /// `ext:pdf modified:week`, `content:fox`). When set, the
    /// engine trusts it instead of requiring every query token
    /// to fuzzy-match the title/keywords/subtitle.
    pub rank_hint: Option<i32>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ScoredItem {
    pub item: SearchItem,
    pub score: i32,
    /// Char indices into `item.title` matched by the query,
    /// for highlight rendering.
    pub matched: Vec<usize>,
    pub uses: u32,
    pub last_used_unix: i64,
}

// ---------- provider trait ----------

pub trait Provider: Send {
    fn id(&self) -> &'static str;
    fn label(&self) -> &'static str;
    fn category(&self) -> Category;
    fn status(&self) -> SourceStatus;
    /// One-line honest description for the provider strip.
    fn note(&self) -> String;
    /// Candidate items for a query. Static providers ignore
    /// the query; the calculator answers only math queries.
    fn items(&self, query: &str) -> Vec<SearchItem>;
}

// ---------- fuzzy matching ----------

/// Fold one char for matching: lowercase, strip Latin
/// diacritics and combining marks, expand ligatures/`ß`, and
/// normalise fullwidth ASCII and typographic punctuation.
/// This is deliberately a small, auditable table, not full
/// Unicode normalisation: `cafe` finds `café` (composed or
/// decomposed) and `strasse` finds `Straße`, while scripts
/// without case/diacritics pass through lowercased only.
fn fold_char(c: char, out: &mut Vec<char>) {
    match c {
        // Combining diacritical marks: dropped, so decomposed
        // and composed spellings fold identically.
        '\u{0300}'..='\u{036f}' | '\u{1ab0}'..='\u{1aff}' | '\u{20d0}'..='\u{20ff}' => {}
        'ß' | 'ẞ' => out.extend(['s', 's']),
        // Greek final sigma is the same letter as sigma.
        'ς' => out.push('σ'),
        'æ' | 'Æ' => out.extend(['a', 'e']),
        'œ' | 'Œ' => out.extend(['o', 'e']),
        'ﬀ' => out.extend(['f', 'f']),
        'ﬁ' => out.extend(['f', 'i']),
        'ﬂ' => out.extend(['f', 'l']),
        'ﬃ' => out.extend(['f', 'f', 'i']),
        'ﬄ' => out.extend(['f', 'f', 'l']),
        '‘' | '’' | 'ʼ' => out.push('\''),
        '“' | '”' => out.push('"'),
        '–' | '—' | '−' => out.push('-'),
        '\u{00a0}' | '\u{2000}'..='\u{200a}' | '\u{202f}' | '\u{205f}' | '\u{3000}' => {
            out.push(' ')
        }
        // Fullwidth ASCII.
        '\u{ff01}'..='\u{ff5e}' => {
            let ascii = char::from_u32(c as u32 - 0xfee0).unwrap_or(c);
            out.extend(ascii.to_lowercase());
        }
        _ => {
            for lower in c.to_lowercase() {
                // Lowercasing can itself produce a combining
                // mark (`İ` -> `i` + U+0307); it must fold
                // away like a decomposed mark, not survive
                // and break the contiguous match.
                if matches!(lower, '\u{0300}'..='\u{036f}' | '\u{1ab0}'..='\u{1aff}' | '\u{20d0}'..='\u{20ff}')
                {
                    continue;
                }
                out.push(strip_diacritic(lower));
            }
        }
    }
}

fn strip_diacritic(c: char) -> char {
    match c {
        'à'..='å'
        | 'ā'
        | 'ă'
        | 'ą'
        | 'ǎ'
        | 'ȁ'
        | 'ȃ'
        | 'ạ'
        | 'ả'
        | 'ấ'
        | 'ầ'
        | 'ẩ'
        | 'ẫ'
        | 'ậ'
        | 'ắ'
        | 'ằ'
        | 'ẳ'
        | 'ẵ'
        | 'ặ' => 'a',
        'ç' | 'ć' | 'ĉ' | 'ċ' | 'č' => 'c',
        'ď' | 'đ' | 'ð' => 'd',
        'è'..='ë'
        | 'ē'
        | 'ĕ'
        | 'ė'
        | 'ę'
        | 'ě'
        | 'ȅ'
        | 'ȇ'
        | 'ẹ'
        | 'ẻ'
        | 'ẽ'
        | 'ế'
        | 'ề'
        | 'ể'
        | 'ễ'
        | 'ệ' => 'e',
        'ĝ' | 'ğ' | 'ġ' | 'ģ' => 'g',
        'ĥ' | 'ħ' => 'h',
        'ì'..='ï' | 'ĩ' | 'ī' | 'ĭ' | 'į' | 'ı' | 'ǐ' | 'ȉ' | 'ȋ' | 'ị' | 'ỉ' => 'i',
        'ĵ' => 'j',
        'ķ' => 'k',
        'ĺ' | 'ļ' | 'ľ' | 'ŀ' | 'ł' => 'l',
        'ñ' | 'ń' | 'ņ' | 'ň' | 'ŋ' => 'n',
        'ò'..='ö'
        | 'ø'
        | 'ō'
        | 'ŏ'
        | 'ő'
        | 'ǒ'
        | 'ȍ'
        | 'ȏ'
        | 'ọ'
        | 'ỏ'
        | 'ố'
        | 'ồ'
        | 'ổ'
        | 'ỗ'
        | 'ộ'
        | 'ớ'
        | 'ờ'
        | 'ở'
        | 'ỡ'
        | 'ợ' => 'o',
        'ŕ' | 'ŗ' | 'ř' | 'ȑ' | 'ȓ' => 'r',
        'ś' | 'ŝ' | 'ş' | 'š' | 'ș' => 's',
        'ţ' | 'ť' | 'ŧ' | 'ț' => 't',
        'ù'..='ü'
        | 'ũ'
        | 'ū'
        | 'ŭ'
        | 'ů'
        | 'ű'
        | 'ų'
        | 'ǔ'
        | 'ȕ'
        | 'ȗ'
        | 'ụ'
        | 'ủ'
        | 'ứ'
        | 'ừ'
        | 'ử'
        | 'ữ'
        | 'ự' => 'u',
        'ý' | 'ÿ' | 'ŷ' | 'ỳ' | 'ỵ' | 'ỷ' | 'ỹ' => 'y',
        'ź' | 'ż' | 'ž' => 'z',
        'þ' => 't',
        other => other,
    }
}

/// Folded chars plus, for each folded char, the char index in
/// the original string it came from. Highlight indices must
/// address the original title even when folding expands
/// (`ß` -> `ss`) or contracts (combining marks) a char;
/// indexing the folded string directly highlighted the wrong
/// letters (and could run past the title).
fn fold_with_map(text: &str, max_chars: usize) -> (Vec<char>, Vec<usize>) {
    let mut folded = Vec::new();
    let mut map = Vec::new();
    for (idx, c) in text.chars().take(max_chars).enumerate() {
        let before = folded.len();
        fold_char(c, &mut folded);
        for _ in before..folded.len() {
            map.push(idx);
        }
    }
    (folded, map)
}

fn fold_query(query: &str) -> Vec<char> {
    fold_with_map(query, MAX_FUZZY_QUERY_CHARS).0
}

/// Score `query` against `text` (case- and diacritic-
/// insensitive; see [`fold_char`]). `None` = no match.
/// Exact > prefix > word-prefix > substring > subsequence;
/// consecutive and word-boundary hits pay extra, gaps and
/// length cost a little. Returns score + matched char
/// indices into the original `text`. Work is bounded:
/// queries over [`MAX_FUZZY_QUERY_CHARS`] chars never match
/// and only the first [`MAX_FUZZY_TEXT_CHARS`] chars of
/// `text` are considered.
pub fn fuzzy_score(query: &str, text: &str) -> Option<(i32, Vec<usize>)> {
    if query.chars().count() > MAX_FUZZY_QUERY_CHARS {
        return None;
    }
    let q = fold_query(query);
    if q.is_empty() {
        // Empty query matches everything weakly; a query of
        // only combining marks folds away and matches nothing.
        return if query.is_empty() {
            Some((0, Vec::new()))
        } else {
            None
        };
    }
    let t: Vec<char> = text.chars().take(MAX_FUZZY_TEXT_CHARS).collect();
    let (tl, map) = fold_with_map(text, MAX_FUZZY_TEXT_CHARS);
    if q.len() > tl.len() {
        return None;
    }
    let orig = |folded_idx: usize| map[folded_idx];
    // Exact / prefix / substring fast paths (contiguous).
    if let Some(start) = find_subslice(&tl, &q) {
        let mut matched: Vec<usize> = (start..start + q.len()).map(&orig).collect();
        matched.dedup();
        let mut score = 600i32;
        if start == 0 {
            score += 400;
            if q.len() == tl.len() {
                score += 400;
            }
        } else if is_boundary(&t, orig(start)) {
            score += 200;
        }
        // Length penalty is capped: an exact/prefix hit in a
        // very long field is still a strong match, never a
        // negative score ranking below scattered letters.
        score -= ((tl.len() - q.len()) as i32).saturating_mul(2).min(500);
        return Some((score.max(1), matched));
    }
    // Subsequence with bonuses.
    let mut score = 0i32;
    let mut matched = Vec::with_capacity(q.len());
    let mut ti = 0usize;
    let mut prev_folded: Option<usize> = None;
    for qc in &q {
        let mut found = None;
        while ti < tl.len() {
            if tl[ti] == *qc {
                found = Some(ti);
                ti += 1;
                break;
            }
            ti += 1;
        }
        let idx = found?;
        score += 40;
        if prev_folded == Some(idx.wrapping_sub(1)) && idx > 0 {
            score += 35; // consecutive run
        }
        if is_boundary(&t, orig(idx)) {
            score += 30;
        }
        if idx == 0 {
            score += 30;
        }
        matched.push(orig(idx));
        prev_folded = Some(idx);
    }
    // Penalize spread: tight matches beat scattered ones.
    let span = matched.last().unwrap() - matched.first().unwrap() + 1;
    score -= ((span - q.len().min(span)) as i32)
        .saturating_mul(6)
        .min(500);
    score -= (matched.first().copied().unwrap_or(0) as i32)
        .saturating_mul(4)
        .min(200);
    matched.dedup();
    // A match that exists never scores negative.
    Some((score.max(1), matched))
}

fn is_boundary(t: &[char], i: usize) -> bool {
    if i == 0 {
        return true;
    }
    let Some(&cur) = t.get(i) else {
        return false;
    };
    let prev = t[i - 1];
    if !prev.is_alphanumeric() {
        return true;
    }
    // camelCase boundary
    prev.is_lowercase() && cur.is_uppercase()
}

/// Knuth-Morris-Pratt substring search: linear even for
/// adversarial inputs (`aaaa…b` in `aaaa…`), where the naive
/// scan is quadratic.
fn find_subslice(hay: &[char], needle: &[char]) -> Option<usize> {
    if needle.is_empty() || needle.len() > hay.len() {
        return None;
    }
    let mut lps = vec![0usize; needle.len()];
    let mut len = 0usize;
    for i in 1..needle.len() {
        while len > 0 && needle[i] != needle[len] {
            len = lps[len - 1];
        }
        if needle[i] == needle[len] {
            len += 1;
        }
        lps[i] = len;
    }
    let mut j = 0usize;
    for (i, &c) in hay.iter().enumerate() {
        while j > 0 && c != needle[j] {
            j = lps[j - 1];
        }
        if c == needle[j] {
            j += 1;
            if j == needle.len() {
                return Some(i + 1 - needle.len());
            }
        }
    }
    None
}

/// One query token: a bare word, a `"quoted phrase"` (matched
/// as a unit, spaces included), or a negation (`-word`,
/// `-"phrase"`) that excludes items containing it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueryToken {
    pub text: String,
    pub negated: bool,
    pub phrase: bool,
}

/// Split a query into tokens. Double quotes group a phrase
/// (`\"` and `\\` escape inside quotes); an unterminated
/// quote treats the rest as the phrase rather than failing.
/// A leading `-` negates when followed by a word or quote,
/// so `-5` in a file query excludes `5` but a bare `-` is
/// ignored. At most [`MAX_QUERY_TOKENS`] tokens are kept;
/// extras are dropped (the engine caps query length first).
pub fn tokenize_query(query: &str) -> Vec<QueryToken> {
    let chars: Vec<char> = query.chars().take(MAX_SEARCH_QUERY_CHARS).collect();
    let mut tokens = Vec::new();
    let mut i = 0usize;
    while i < chars.len() && tokens.len() < MAX_QUERY_TOKENS {
        while i < chars.len() && chars[i].is_whitespace() {
            i += 1;
        }
        if i >= chars.len() {
            break;
        }
        let mut negated = false;
        if chars[i] == '-'
            && chars
                .get(i + 1)
                .is_some_and(|c| !c.is_whitespace() && *c != '-')
        {
            negated = true;
            i += 1;
        }
        if i < chars.len() && chars[i] == '"' {
            i += 1;
            let mut text = String::new();
            while i < chars.len() && chars[i] != '"' {
                if chars[i] == '\\' && chars.get(i + 1).is_some_and(|c| *c == '"' || *c == '\\') {
                    i += 1;
                }
                text.push(chars[i]);
                i += 1;
            }
            i = (i + 1).min(chars.len()); // closing quote, if any
            if !text.trim().is_empty() {
                tokens.push(QueryToken {
                    text,
                    negated,
                    phrase: true,
                });
            }
        } else {
            let start = i;
            while i < chars.len() && !chars[i].is_whitespace() {
                i += 1;
            }
            if start < i {
                let text: String = chars[start..i].iter().collect();
                if text != "-" {
                    tokens.push(QueryToken {
                        text,
                        negated,
                        phrase: false,
                    });
                }
            }
        }
    }
    tokens
}

/// True when the folded token appears contiguously in any of
/// the item's searchable fields. Negations use containment,
/// not fuzzy subsequence: `-cat` must not exclude every item
/// whose title merely contains c…a…t in order.
fn contained_in(token: &str, field: &str) -> bool {
    let needle = fold_query(token);
    if needle.is_empty() {
        return false;
    }
    let (folded, _) = fold_with_map(field, MAX_FUZZY_TEXT_CHARS);
    find_subslice(&folded, &needle).is_some()
}

fn token_contained(token: &str, item: &SearchItem) -> bool {
    let fields = std::iter::once(&item.title)
        .chain(std::iter::once(&item.subtitle))
        .chain(item.keywords.iter().take(MAX_KEYWORDS_SCORED));
    fields.into_iter().any(|f| contained_in(token, f))
}

/// Score one token against one field. A quoted phrase is a
/// unit: it must appear contiguously (folded) in the field —
/// scattered subsequence letters do not satisfy a phrase.
fn field_score(token: &QueryToken, field: &str) -> Option<(i32, Vec<usize>)> {
    if token.phrase && !contained_in(&token.text, field) {
        return None;
    }
    fuzzy_score(&token.text, field)
}

/// Score one item against a query. Every positive token must
/// match title, a keyword, or subtitle (AND semantics);
/// title matches count most. Negated tokens exclude the
/// item when contained in a searchable field. A query of
/// only negations scores by category weight alone.
pub fn score_item(query: &str, item: &SearchItem) -> Option<(i32, Vec<usize>)> {
    let tokens = tokenize_query(query);
    if tokens.is_empty() {
        return Some((0, Vec::new()));
    }
    let mut total = item.category.weight();
    let mut matched: Vec<usize> = Vec::new();
    for token in &tokens {
        if token.negated {
            if token_contained(&token.text, item) {
                return None;
            }
            continue;
        }
        let title = field_score(token, &item.title);
        let keyword = item
            .keywords
            .iter()
            .take(MAX_KEYWORDS_SCORED)
            .filter_map(|k| field_score(token, k))
            .map(|(s, _)| s)
            .max();
        let subtitle = field_score(token, &item.subtitle).map(|(s, _)| s);
        let best = [
            title.as_ref().map(|(s, _)| *s),
            keyword.map(|s| s.saturating_mul(3) / 4),
            subtitle.map(|s| s / 2),
        ]
        .into_iter()
        .flatten()
        .max()?;
        total = total.saturating_add(best);
        if let Some((_, idx)) = title {
            for i in idx {
                if !matched.contains(&i) {
                    matched.push(i);
                }
            }
        }
    }
    matched.sort_unstable();
    Some((total, matched))
}

// ---------- history: recents + frequents ----------

#[derive(Clone, Debug, Default, PartialEq)]
pub struct HistoryEntry {
    pub uses: u32,
    pub last_used_unix: i64,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct History {
    pub entries: HashMap<String, HistoryEntry>,
}

pub(crate) fn is_format_char(c: char) -> bool {
    (c as u32 & 0xffff) >= 0xfffe
        || matches!(c,
        '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{115f}' | '\u{1160}'
        | '\u{17b4}' | '\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
        | '\u{202a}'..='\u{202e}' | '\u{2028}' | '\u{2029}'
        | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
        | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
        | '\u{fff9}'..='\u{fffc}' | '\u{1bca0}'..='\u{1bca3}'
        | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e007f}'
        | '\u{e0100}'..='\u{e01ef}' | '\u{13430}'..='\u{1343f}' | '\u{fdd0}'..='\u{fdef}' | '\u{fff0}'..='\u{fff8}')
}

fn valid_history_id(id: &str) -> bool {
    !id.is_empty()
        && id.trim() == id
        && id.chars().count() <= MAX_ITEM_ID_CHARS
        && !id.chars().any(|c| {
            c.is_control()
                || is_format_char(c)
                // Unicode-space spoof: only a plain space may
                // appear inside an id, or identity and display
                // split (NBSP/ideographic-space lookalikes).
                || (c.is_whitespace() && c != ' ')
        })
}

pub(crate) fn canonical_i64(s: &str) -> Option<i64> {
    let digits = s.strip_prefix('-').unwrap_or(s);
    if digits.is_empty()
        || !digits.bytes().all(|b| b.is_ascii_digit())
        || (digits.len() > 1 && digits.starts_with('0'))
        || s == "-0"
    {
        return None;
    }
    s.parse().ok()
}

pub(crate) fn canonical_u64(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0'))
    {
        return None;
    }
    s.parse().ok()
}

impl History {
    /// Record a use. Ids with control characters (which would
    /// corrupt the line format or forge history lines) and
    /// over-long ids are ignored. The store is capped: a new
    /// id at capacity evicts the least-recently-used entry,
    /// so a runaway caller cannot grow it without bound.
    /// `last_used` never moves backwards (clock skew).
    pub fn record(&mut self, id: &str, now: i64) {
        if !valid_history_id(id) {
            return;
        }
        if !self.entries.contains_key(id) && self.entries.len() >= MAX_HISTORY_ENTRIES {
            if let Some(oldest) = self
                .entries
                .iter()
                .min_by(|a, b| {
                    a.1.last_used_unix
                        .cmp(&b.1.last_used_unix)
                        .then(a.1.uses.cmp(&b.1.uses))
                        .then(a.0.cmp(b.0))
                })
                .map(|(id, _)| id.clone())
            {
                self.entries.remove(&oldest);
            }
        }
        let e = self.entries.entry(id.to_string()).or_default();
        e.uses = e.uses.saturating_add(1);
        e.last_used_unix = e.last_used_unix.max(now);
    }
    pub fn get(&self, id: &str) -> Option<&HistoryEntry> {
        self.entries.get(id)
    }
    /// Frecency boost: frequent + recent wins, decays over
    /// ~30 days, capped so it reorders near-ties rather than
    /// burying an exact title match.
    pub fn boost(&self, id: &str, now: i64) -> i32 {
        let Some(e) = self.entries.get(id) else {
            return 0;
        };
        let age_days = (now.saturating_sub(e.last_used_unix).max(0) as f64) / 86_400.0;
        let recency = (1.0 / (1.0 + age_days / 7.0)) * 120.0;
        let frequency = ((e.uses as f64).ln_1p() * 60.0).min(180.0);
        (recency + frequency) as i32
    }
    /// Ids ordered most-recent first.
    pub fn recents(&self) -> Vec<String> {
        let mut v: Vec<(&String, &HistoryEntry)> = self.entries.iter().collect();
        v.sort_by(|a, b| {
            b.1.last_used_unix
                .cmp(&a.1.last_used_unix)
                .then(b.1.uses.cmp(&a.1.uses))
                .then(a.0.cmp(b.0))
        });
        v.into_iter().map(|(id, _)| id.clone()).collect()
    }
    pub fn clear(&mut self) -> usize {
        let n = self.entries.len();
        self.entries.clear();
        n
    }
    /// Line format: `id<TAB>uses<TAB>last_used_unix`.
    pub fn serialize(&self) -> String {
        let mut ids: Vec<&String> = self
            .entries
            .keys()
            .filter(|id| {
                valid_history_id(id)
                    && self.entries[*id].uses >= 1
                    && self.entries[*id].last_used_unix >= 0
            })
            .collect();
        ids.sort();
        let mut out = String::from("# crabby-search history v1\n");
        for id in ids {
            let e = &self.entries[id];
            out.push_str(&format!("{id}\t{}\t{}\n", e.uses, e.last_used_unix));
        }
        out
    }
    /// Parse the line format, tolerating corruption: bad
    /// lines, control-character ids, and entries past the
    /// cap are skipped, duplicate ids are ambiguous evidence
    /// and poison the id whole (merging max uses with max
    /// last-used would synthesise a record no line asserted),
    /// and only a bounded number of lines is scanned so a
    /// hostile history file cannot stall startup.
    pub fn deserialize(text: &str) -> History {
        let mut h = History::default();
        // split('\n'), not lines(): lines() also strips a
        // trailing '\r', repairing a CRLF foreign file into
        // the LF writer grammar.
        let mut lines = text.split('\n');
        // Exact v1 header: a foreign/legacy file's lines are
        // not history evidence, however well-formed they look.
        if lines.next() != Some("# crabby-search history v1") {
            return h;
        }
        let mut poisoned: std::collections::HashSet<String> = std::collections::HashSet::new();
        for line in lines.take(MAX_HISTORY_ENTRIES * 2) {
            if line.is_empty() {
                continue;
            }
            let parts: Vec<&str> = line.split('\t').collect();
            if let [id, uses, last] = parts.as_slice() {
                if !valid_history_id(id) {
                    continue;
                }
                // Canonical numerics only, a recorded use means
                // uses >= 1, and last-used is a real timestamp.
                let parsed = canonical_u64(uses)
                    .and_then(|u| u32::try_from(u).ok())
                    .filter(|u| *u >= 1)
                    .zip(canonical_i64(last).filter(|t| *t >= 0));
                if let Some((uses, last)) = parsed {
                    if poisoned.contains(*id) {
                        continue;
                    }
                    if h.entries.remove(*id).is_some() {
                        poisoned.insert(id.to_string());
                    } else if h.entries.len() < MAX_HISTORY_ENTRIES {
                        h.entries.insert(
                            id.to_string(),
                            HistoryEntry {
                                uses,
                                last_used_unix: last,
                            },
                        );
                    }
                }
            }
        }
        h
    }
}

// ---------- engine ----------

pub struct Engine {
    pub providers: Vec<Box<dyn Provider>>,
    pub history: History,
}

pub struct ParsedQuery {
    pub text: String,
    pub scope: Option<Category>,
}

/// Scope prefixes, longest first so `settings:` is not
/// shadowed by a shorter alias. Includes the natural plural/
/// long forms people actually type (`apps:`, `settings:`,
/// `clipboard:`, `calc:`) beside the terse canonical ones.
const SCOPE_PREFIXES: &[(&str, Category)] = &[
    ("saved-searches:", Category::SavedSearch),
    ("clipboard:", Category::Clipboard),
    ("calculator:", Category::Calculator),
    ("settings:", Category::Setting),
    ("setting:", Category::Setting),
    ("actions:", Category::Action),
    ("action:", Category::Action),
    ("files:", Category::File),
    ("file:", Category::File),
    ("apps:", Category::App),
    ("app:", Category::App),
    ("saved:", Category::SavedSearch),
    ("clip:", Category::Clipboard),
    ("calc:", Category::Calculator),
    ("convert:", Category::Calculator),
    ("units:", Category::Calculator),
    ("unit:", Category::Calculator),
    ("set:", Category::Setting),
    ("act:", Category::Action),
];

pub fn parse_query(raw: &str) -> ParsedQuery {
    // Bounded like the engine path: direct callers (explain,
    // suggestions) must not hand back unbounded text, and the
    // escape below is deliberately non-recursive — a query of
    // 100k backslashes used to recurse once per backslash and
    // overflow the stack.
    let bounded: String = raw.chars().take(MAX_SEARCH_QUERY_CHARS).collect();
    parse_query_bounded(bounded.trim())
}

fn parse_query_bounded(q: &str) -> ParsedQuery {
    // `\app:term` searches for the literal text: the escape
    // exists for files actually named like a scope prefix.
    // Exactly one backslash escapes; `\\app:term` is literal.
    if let Some(rest) = q.strip_prefix('\\') {
        if !rest.starts_with('\\') && parse_query_bounded(rest).scope.is_some() {
            return ParsedQuery {
                text: rest.to_string(),
                scope: None,
            };
        }
    }
    if let Some(rest) = q.strip_prefix('>') {
        return ParsedQuery {
            text: rest.trim().to_string(),
            scope: Some(Category::Action),
        };
    }
    if q.starts_with('=') {
        return ParsedQuery {
            text: q.to_string(),
            scope: Some(Category::Calculator),
        };
    }
    for (prefix, cat) in SCOPE_PREFIXES {
        if q.get(..prefix.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
        {
            let rest = q[prefix.len()..].trim();
            // Calculator scope keeps the `=` marker so a bare
            // `calc:12` still answers (a bare number is
            // otherwise not treated as math).
            let is_conversion_scope = matches!(*prefix, "convert:" | "units:" | "unit:");
            let text =
                if *cat == Category::Calculator && !is_conversion_scope && !rest.starts_with('=') {
                    format!("={rest}")
                } else {
                    rest.to_string()
                };
            return ParsedQuery {
                text,
                scope: Some(*cat),
            };
        }
    }
    ParsedQuery {
        text: q.to_string(),
        scope: None,
    }
}

fn status_rank(status: SourceStatus) -> u8 {
    match status {
        SourceStatus::Live => 3,
        SourceStatus::Catalog => 2,
        SourceStatus::Demo => 1,
        SourceStatus::NotWired => 0,
    }
}

impl Engine {
    pub fn new(providers: Vec<Box<dyn Provider>>) -> Self {
        Self {
            providers,
            history: History::default(),
        }
    }

    pub fn provider_notes(&self) -> Vec<(String, SourceStatus, String)> {
        self.providers
            .iter()
            .filter_map(|p| {
                // A panicking provider must not take the whole
                // overlay down with it (provider isolation).
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    (p.label().to_string(), p.status(), p.note())
                }))
                .ok()
            })
            .collect()
    }

    /// Collect candidates with provider isolation: a provider
    /// that panics is skipped for this query, items outside
    /// the requested scope or with unusable id/title are
    /// dropped, and the total is capped. Other providers'
    /// results are unaffected.
    fn candidates(&self, query: &str, scope: Option<Category>) -> Vec<SearchItem> {
        let mut out = Vec::new();
        for p in &self.providers {
            if out.len() >= MAX_CANDIDATES {
                break;
            }
            let category = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| p.category()));
            match category {
                Ok(cat) if scope.is_none_or(|s| s == cat) => {}
                _ => continue,
            }
            let items = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| p.items(query)));
            let Ok(items) = items else {
                continue;
            };
            for item in items {
                if out.len() >= MAX_CANDIDATES {
                    break;
                }
                if scope.is_some_and(|s| s != item.category)
                    || !valid_history_id(&item.id)
                    || item.title.chars().count() > MAX_ITEM_TITLE_CHARS
                    || !item
                        .title
                        .chars()
                        .any(|c| !c.is_whitespace() && !c.is_control() && !is_format_char(c))
                {
                    continue;
                }
                out.push(item);
            }
        }
        out
    }

    /// Ranked search. Empty query = recents/frequents first,
    /// then suggested catalog items. `filter` is the UI chip
    /// selection; a query prefix scope and a chip that
    /// disagree intersect to no results rather than one
    /// silently overriding the other. Duplicate ids (the
    /// same app from the catalog and the OS enumeration, a
    /// file from scan and index) collapse to the best-scored
    /// copy, preferring live data on ties. The query is
    /// truncated to [`MAX_SEARCH_QUERY_CHARS`] chars.
    pub fn search(
        &self,
        raw_query: &str,
        filter: Option<Category>,
        limit: usize,
        now: i64,
    ) -> Vec<ScoredItem> {
        if limit == 0 {
            return Vec::new();
        }
        let bounded: String = raw_query.chars().take(MAX_SEARCH_QUERY_CHARS).collect();
        let parsed = parse_query(&bounded);
        if let (Some(scope), Some(chip)) = (parsed.scope, filter) {
            if scope != chip {
                return Vec::new();
            }
        }
        let scope = parsed.scope.or(filter);
        let items = self.candidates(&parsed.text, scope);
        let mut scored: Vec<ScoredItem> = Vec::new();
        if parsed.text.is_empty() {
            // Recents first (in recency order), then the rest
            // by frecency + category weight.
            let recent_rank: HashMap<String, usize> = self
                .history
                .recents()
                .into_iter()
                .enumerate()
                .map(|(i, id)| (id, i))
                .collect();
            for item in items {
                if item.category == Category::Calculator {
                    continue;
                }
                let (uses, last) = self
                    .history
                    .get(&item.id)
                    .map(|e| (e.uses, e.last_used_unix))
                    .unwrap_or((0, 0));
                let score = match recent_rank.get(&item.id) {
                    Some(rank) => 100_000i32.saturating_sub((*rank).min(9_000) as i32 * 10),
                    None => item
                        .category
                        .weight()
                        .saturating_add(self.history.boost(&item.id, now)),
                };
                scored.push(ScoredItem {
                    item,
                    score,
                    matched: Vec::new(),
                    uses,
                    last_used_unix: last,
                });
            }
        } else {
            let query_tokens = tokenize_query(&parsed.text);
            for item in items {
                // A provider rank hint replaces positive-token
                // judging, never negation: `-draft` excludes
                // hinted items exactly like scored ones.
                if item.rank_hint.is_some()
                    && query_tokens
                        .iter()
                        .filter(|t| t.negated)
                        .any(|t| token_contained(&t.text, &item))
                {
                    continue;
                }
                let judged = match item.rank_hint {
                    Some(hint) => {
                        // Highlight plain title words when they
                        // happen to match; operator tokens won't.
                        // A provider hint is clamped so it cannot
                        // overflow the score or bury every exact
                        // match from honest providers.
                        let mut matched = query_tokens
                            .iter()
                            .filter(|t| !t.negated && !t.text.contains(':'))
                            .filter_map(|t| fuzzy_score(&t.text, &item.title))
                            .flat_map(|(_, idx)| idx)
                            .collect::<Vec<_>>();
                        matched.sort_unstable();
                        matched.dedup();
                        Some((
                            item.category
                                .weight()
                                .saturating_add(hint.clamp(-1_000, 3_000)),
                            matched,
                        ))
                    }
                    None => score_item(&parsed.text, &item),
                };
                if let Some((mut score, matched)) = judged {
                    score = score.saturating_add(self.history.boost(&item.id, now));
                    let (uses, last) = self
                        .history
                        .get(&item.id)
                        .map(|e| (e.uses, e.last_used_unix))
                        .unwrap_or((0, 0));
                    scored.push(ScoredItem {
                        item,
                        score,
                        matched,
                        uses,
                        last_used_unix: last,
                    });
                }
            }
        }
        // Dedup by id, keeping the best copy.
        let mut by_id: HashMap<String, usize> = HashMap::new();
        let mut deduped: Vec<ScoredItem> = Vec::with_capacity(scored.len());
        for candidate in scored {
            match by_id.get(&candidate.item.id) {
                Some(&idx) => {
                    let existing = &deduped[idx];
                    let better = candidate.score > existing.score
                        || (candidate.score == existing.score
                            && status_rank(candidate.item.status)
                                > status_rank(existing.item.status));
                    if better {
                        deduped[idx] = candidate;
                    }
                }
                None => {
                    by_id.insert(candidate.item.id.clone(), deduped.len());
                    deduped.push(candidate);
                }
            }
        }
        // Cache the sort key: lowercasing both titles on every
        // comparison made sorting quadratic in allocations.
        deduped.sort_by_cached_key(|s| {
            (
                std::cmp::Reverse(s.score),
                s.item.title.to_lowercase(),
                s.item.id.clone(),
            )
        });
        deduped.truncate(limit);
        deduped
    }

    /// Every candidate item in `scope` (empty query), with the
    /// same provider isolation and item validation as search.
    /// Crate-internal: the agent facade uses titles as the
    /// typo-suggestion vocabulary after its own permission
    /// filtering; raw candidates must not bypass that gate.
    pub(crate) fn candidate_items(&self, scope: Option<Category>) -> Vec<SearchItem> {
        self.candidates("", scope)
    }

    /// Typo-suggestion vocabulary for the overlay: candidate
    /// titles in `scope` with clipboard and sensitive items
    /// always excluded, so clipboard text can never leak into
    /// a "did you mean" chip. This is the only candidate-title
    /// surface outside the crate; raw candidates stay behind
    /// the agent facade's permission gate above.
    pub fn suggestion_titles(&self, scope: Option<Category>) -> Vec<String> {
        self.candidate_items(scope)
            .into_iter()
            .filter(|item| item.category != Category::Clipboard && !item.sensitive)
            .map(|item| item.title)
            .collect()
    }

    pub fn find(&self, id: &str) -> Option<SearchItem> {
        if id.is_empty() || id.chars().count() > MAX_ITEM_ID_CHARS {
            return None;
        }
        self.candidates("", None)
            .into_iter()
            .find(|i| i.id == id)
            // Calculator items are query-shaped; their id encodes
            // the expression so execute can rebuild them.
            .or_else(|| crate::providers::calculator_item_from_id(id))
            .or_else(|| crate::providers::conversion_item_from_id(id))
    }
}

pub fn relative_time(now: i64, then: i64) -> String {
    let secs = now.saturating_sub(then);
    if secs < -59 {
        // Genuinely in the future (scheduled item, clock skew
        // beyond a minute): say so instead of "just now".
        let ahead = secs.saturating_neg();
        return match ahead {
            60..=3599 => format!("in {} min", ahead / 60),
            3600..=86_399 => format!("in {} h", ahead / 3600),
            86_400..=2_591_999 => format!("in {} d", ahead / 86_400),
            2_592_000..=31_535_999 => format!("in {} mo", ahead / 2_592_000),
            _ => format!("in {} y", ahead / 31_536_000),
        };
    }
    match secs.max(0) {
        0..=59 => "just now".into(),
        60..=3599 => format!("{} min ago", secs / 60),
        3600..=86_399 => format!("{} h ago", secs / 3600),
        86_400..=2_591_999 => format!("{} d ago", secs / 86_400),
        2_592_000..=31_535_999 => format!("{} mo ago", secs / 2_592_000),
        _ => format!("{} y ago", secs / 31_536_000),
    }
}

pub fn human_size(bytes: u64) -> String {
    const UNITS: [&str; 6] = ["B", "KB", "MB", "GB", "TB", "PB"];
    let mut v = bytes as f64;
    let mut u = 0;
    // Promote at the rounding boundary too: 1023.999 KB must
    // render as 1.0 MB, never "1024.0 KB".
    while v >= 1023.95 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 {
        format!("{bytes} B")
    } else {
        format!("{v:.1} {}", UNITS[u])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fuzzy_ordering() {
        let exact = fuzzy_score("terminal", "Terminal").unwrap().0;
        let prefix = fuzzy_score("term", "Terminal").unwrap().0;
        let substr = fuzzy_score("term", "Crabby Terminal").unwrap().0;
        let subseq = fuzzy_score("trmnl", "Terminal").unwrap().0;
        assert!(exact > prefix && prefix > substr && substr > subseq);
        assert!(fuzzy_score("xyz", "Terminal").is_none());
        assert!(fuzzy_score("terminalx", "Terminal").is_none());
        // Word-boundary subsequence beats scattered.
        let boundary = fuzzy_score("cf", "Crabby Files").unwrap().0;
        let scattered = fuzzy_score("cf", "Scruffy").unwrap().0;
        assert!(boundary > scattered);
        // Matched indices point at the query letters.
        let (_, idx) = fuzzy_score("cf", "Crabby Files").unwrap();
        assert_eq!(idx, vec![0, 7]);
    }

    #[test]
    fn query_prefixes() {
        assert_eq!(parse_query("app:term").scope, Some(Category::App));
        assert_eq!(parse_query("app:term").text, "term");
        assert_eq!(parse_query("> lock").scope, Some(Category::Action));
        assert_eq!(parse_query("=2+2").scope, Some(Category::Calculator));
        assert_eq!(parse_query("file:report").scope, Some(Category::File));
        assert_eq!(parse_query("clip:hello").scope, Some(Category::Clipboard));
        assert_eq!(parse_query("plain").scope, None);
    }

    #[test]
    fn history_frecency_and_roundtrip() {
        let mut h = History::default();
        let now = 1_797_372_330;
        h.record("apps:terminal", now - 3600);
        h.record("apps:terminal", now - 1800);
        h.record("apps:files", now - 40 * 86_400);
        assert!(h.boost("apps:terminal", now) > h.boost("apps:files", now));
        assert_eq!(h.recents()[0], "apps:terminal");
        let back = History::deserialize(&h.serialize());
        assert_eq!(back, h);
        assert_eq!(h.clear(), 2);
    }
    fn bare_item(id: &str, title: &str, category: Category, status: SourceStatus) -> SearchItem {
        SearchItem {
            id: id.into(),
            title: title.into(),
            subtitle: String::new(),
            category,
            keywords: Vec::new(),
            provider: "Test".into(),
            status,
            action: ItemAction::Info,
            preview: Preview {
                heading: title.into(),
                body: Vec::new(),
                meta: Vec::new(),
            },
            sensitive: false,
            rank_hint: None,
        }
    }

    struct FixedProvider(Vec<SearchItem>);
    impl Provider for FixedProvider {
        fn id(&self) -> &'static str {
            "fixed"
        }
        fn label(&self) -> &'static str {
            "Fixed"
        }
        fn category(&self) -> Category {
            Category::App
        }
        fn status(&self) -> SourceStatus {
            SourceStatus::Live
        }
        fn note(&self) -> String {
            "fixed".into()
        }
        fn items(&self, _q: &str) -> Vec<SearchItem> {
            self.0.clone()
        }
    }

    struct PanicProvider;
    impl Provider for PanicProvider {
        fn id(&self) -> &'static str {
            "panic"
        }
        fn label(&self) -> &'static str {
            "Panic"
        }
        fn category(&self) -> Category {
            Category::App
        }
        fn status(&self) -> SourceStatus {
            SourceStatus::Live
        }
        fn note(&self) -> String {
            panic!("note boom")
        }
        fn items(&self, _q: &str) -> Vec<SearchItem> {
            panic!("items boom")
        }
    }

    #[test]
    fn diacritic_and_expansion_folding() {
        assert!(fuzzy_score("cafe", "Café").is_some());
        assert!(fuzzy_score("café", "Cafe").is_some());
        // Decomposed e + combining acute folds like composed.
        assert!(fuzzy_score("cafe", "Cafe\u{0301}").is_some());
        assert!(fuzzy_score("resume", "Résumé").is_some());
        // ß expands to ss; matched indices address the
        // original title (Straße = 6 chars), never past it.
        let (_, idx) = fuzzy_score("strasse", "Straße").unwrap();
        assert_eq!(idx, vec![0, 1, 2, 3, 4, 5]);
        let (_, idx) = fuzzy_score("ss", "Straße").unwrap();
        assert_eq!(idx, vec![4]);
        assert!(fuzzy_score("ae", "Æsop").is_some());
        assert!(fuzzy_score("terminal", "Ｔｅｒｍｉｎａｌ").is_some());
        // A query of only combining marks matches nothing.
        assert!(fuzzy_score("\u{0301}", "Cafe").is_none());
        // Hostile sizes are bounded, not quadratic.
        assert!(fuzzy_score(&"a".repeat(10_000), "Terminal").is_none());
        let hay = "a".repeat(100_000);
        assert!(fuzzy_score("aaaaab", &hay).is_none());
    }

    #[test]
    fn phrases_and_negations() {
        let item = bare_item(
            "files:q",
            "Quarterly report final.pdf",
            Category::File,
            SourceStatus::Live,
        );
        assert!(score_item("\"quarterly report\"", &item).is_some());
        assert!(score_item("\"report quarterly\"", &item).is_none());
        assert!(score_item("report -final", &item).is_none());
        assert!(score_item("report -draft", &item).is_some());
        assert!(score_item("-\"report final\"", &item).is_none());
        // Negation is containment, not subsequence: -qrt must
        // not exclude via q...r...t in order.
        assert!(score_item("report -qrt", &item).is_some());
        // Unterminated quote is a phrase, not an error.
        assert!(score_item("\"quarterly report", &item).is_some());
        let toks = tokenize_query("  report  -draft \"two words\" -\"bad phrase\" ");
        assert_eq!(toks.len(), 4);
        assert!(toks[1].negated && toks[2].phrase && toks[3].negated && toks[3].phrase);
    }

    #[test]
    fn query_aliases_and_escape() {
        assert_eq!(parse_query("apps:term").scope, Some(Category::App));
        assert_eq!(
            parse_query("settings:appearance").scope,
            Some(Category::Setting)
        );
        assert_eq!(
            parse_query("clipboard:hello").scope,
            Some(Category::Clipboard)
        );
        assert_eq!(parse_query("calc:12").scope, Some(Category::Calculator));
        assert_eq!(parse_query("calc:12").text, "=12");
        assert_eq!(parse_query("FILES:report").text, "report");
        let escaped = parse_query("\\app:term");
        assert_eq!(escaped.scope, None);
        assert_eq!(escaped.text, "app:term");
        // Multibyte query heads must not panic the prefix scan.
        assert_eq!(parse_query("€€€ report").scope, None);
        assert_eq!(parse_query("日本語").text, "日本語");
    }

    #[test]
    fn dedup_panic_isolation_and_scope_intersection() {
        let dup_demo = bare_item(
            "apps:terminal",
            "Terminal",
            Category::App,
            SourceStatus::Demo,
        );
        let dup_live = bare_item(
            "apps:terminal",
            "Terminal",
            Category::App,
            SourceStatus::Live,
        );
        let engine = Engine::new(vec![
            Box::new(PanicProvider),
            Box::new(FixedProvider(vec![dup_demo])),
            Box::new(FixedProvider(vec![dup_live])),
        ]);
        let results = engine.search("terminal", None, 10, 0);
        assert_eq!(results.len(), 1, "duplicate ids collapse");
        assert_eq!(results[0].item.status, SourceStatus::Live);
        assert_eq!(engine.provider_notes().len(), 2, "panicking note skipped");
        // Chip and prefix disagree: intersect to empty.
        assert!(engine
            .search("app:terminal", Some(Category::File), 10, 0)
            .is_empty());
        assert_eq!(
            engine
                .search("app:terminal", Some(Category::App), 10, 0)
                .len(),
            1
        );
        assert!(engine.search("terminal", None, 0, 0).is_empty());
        // Hostile rank hints are clamped, never overflow.
        let mut hostile = bare_item("apps:x", "Xray", Category::App, SourceStatus::Live);
        hostile.rank_hint = Some(i32::MAX);
        let engine = Engine::new(vec![Box::new(FixedProvider(vec![hostile]))]);
        let results = engine.search("xray", None, 10, 0);
        assert!(results[0].score < 10_000);
    }

    #[test]
    fn history_hardening() {
        let mut h = History::default();
        h.record("bad\tid", 100);
        h.record("bad\nid", 100);
        h.record("", 100);
        assert!(h.entries.is_empty());
        h.record("apps:terminal", 1_000);
        h.record("apps:terminal", 500); // clock skew: no rewind
        assert_eq!(h.get("apps:terminal").unwrap().last_used_unix, 1_000);
        // Duplicate lines poison the id (no max-merge
        // synthesis); corrupt lines skipped, valid lines kept.
        let text = "# crabby-search history v1\napps:a\t2\t100\napps:a\t5\t50\ngarbage\napps:b\tx\t1\napps:c\t3\t7\n";
        let h = History::deserialize(text);
        assert!(h.get("apps:a").is_none());
        assert!(h.get("apps:b").is_none());
        assert_eq!(h.get("apps:c").unwrap().uses, 3);
        // Cap: recording past capacity evicts the oldest.
        let mut h = History::default();
        for i in 0..MAX_HISTORY_ENTRIES {
            h.entries.insert(
                format!("id:{i}"),
                HistoryEntry {
                    uses: 1,
                    last_used_unix: i as i64,
                },
            );
        }
        h.record("id:new", 999_999);
        assert_eq!(h.entries.len(), MAX_HISTORY_ENTRIES);
        assert!(h.get("id:0").is_none());
        assert!(h.get("id:new").is_some());
    }

    #[test]
    fn relative_time_future_and_sizes() {
        assert_eq!(relative_time(1_000, 1_000 + 3_600), "in 1 h");
        assert_eq!(relative_time(1_000, 1_030), "just now");
        assert!(relative_time(i64::MIN, i64::MAX).starts_with("in "));
        assert_eq!(human_size(1_500_000_000_000_000), "1.3 PB");
    }
}

#[cfg(test)]
mod proof65_tests {
    use super::*;
    #[test]
    fn proof65_history_strict_store() {
        let text = "# crabby-search history v1\n\
            apps:ok\t1\t2\n\
            apps:extra\t1\t2\t3\n\
            apps:lead\t01\t2\n\
            apps:plus\t+1\t2\n\
            apps:zero\t0\t2\n\
            apps:negative\t1\t-2\n\
            apps:format\u{2061}\t1\t2\n";
        let h = History::deserialize(text);
        assert_eq!(
            h.entries.len(),
            1,
            "{:?}",
            h.entries.keys().collect::<Vec<_>>()
        );
        assert!(h.get("apps:ok").is_some());
        assert_eq!(History::deserialize("apps:ok\t1\t2\n").entries.len(), 0);
    }
}

#[cfg(test)]
mod proof82_tests {
    use super::*;
    #[test]
    fn proof82_parse_query_bounded_and_engine_rejects_spoof_items() {
        // Backslash-escape recursion + unbounded text: a hostile
        // query must stay bounded, never recurse per backslash.
        let q = format!("{}app:term", "\\".repeat(100_000));
        let parsed = parse_query(&q);
        assert!(parsed.text.chars().count() <= MAX_SEARCH_QUERY_CHARS);
        assert_eq!(parse_query("\\app:term").text, "app:term");
        assert_eq!(parse_query("\\app:term").scope, None);
        // Blank/format-only titles and control/format ids are not
        // usable results, however a provider labels them.
        let mk = |id: &str, title: &str| SearchItem {
            id: id.into(),
            title: title.into(),
            subtitle: String::new(),
            category: Category::App,
            keywords: Vec::new(),
            provider: "T".into(),
            status: SourceStatus::Live,
            action: ItemAction::Info,
            preview: Preview {
                heading: String::new(),
                body: Vec::new(),
                meta: Vec::new(),
            },
            sensitive: false,
            rank_hint: None,
        };
        struct P(Vec<SearchItem>);
        impl Provider for P {
            fn id(&self) -> &'static str {
                "p"
            }
            fn label(&self) -> &'static str {
                "P"
            }
            fn category(&self) -> Category {
                Category::App
            }
            fn status(&self) -> SourceStatus {
                SourceStatus::Live
            }
            fn note(&self) -> String {
                String::new()
            }
            fn items(&self, _q: &str) -> Vec<SearchItem> {
                self.0.clone()
            }
        }
        let engine = Engine::new(vec![Box::new(P(vec![
            mk("apps:ok", "Terminal"),
            mk("apps:blank", "  \u{200b} "),
            mk("apps:bad\u{202e}id", "Terminal Two"),
            mk("apps:ctl\tid", "Terminal Three"),
        ]))]);
        let ids: Vec<String> = engine
            .search("terminal", None, 10, 0)
            .into_iter()
            .map(|r| r.item.id)
            .collect();
        assert_eq!(ids, vec!["apps:ok".to_string()]);
        // History serialize must not emit entries deserialize drops.
        let mut h = History::default();
        h.entries.insert(
            "apps:zero".into(),
            HistoryEntry {
                uses: 0,
                last_used_unix: 5,
            },
        );
        h.entries.insert(
            "apps:neg".into(),
            HistoryEntry {
                uses: 1,
                last_used_unix: -5,
            },
        );
        h.entries.insert(
            "apps:ok".into(),
            HistoryEntry {
                uses: 1,
                last_used_unix: 5,
            },
        );
        assert_eq!(History::deserialize(&h.serialize()).entries.len(), 1);
        assert!(!h.serialize().contains("apps:zero"));
        assert!(!h.serialize().contains("apps:neg"));
    }

    #[test]
    fn proof97_canonical_extended_format_set() {
        for c in [
            '\u{180b}',
            '\u{180c}',
            '\u{180d}',
            '\u{180f}',
            '\u{fffc}',
            '\u{e0000}',
            '\u{e0002}',
            '\u{e001f}',
        ] {
            assert!(is_format_char(c), "{c:?}");
            assert!(!valid_history_id(&format!("apps:term{c}inal")), "{c:?}");
        }
    }
}

#[cfg(test)]
mod proof106_tests {
    use super::*;
    #[test]
    fn proof106_canonical_parity_extra_format_set() {
        // Parity with agent-types/agent-host/office canonical set:
        // Egyptian format controls, unassigned specials and plane
        // noncharacters render as nothing/replacement and must not
        // split identity/display judgement.
        for c in [
            '\u{13430}',
            '\u{1343f}',
            '\u{fdd0}',
            '\u{fdef}',
            '\u{fff0}',
            '\u{fff8}',
            '\u{fffe}',
            '\u{ffff}',
            '\u{1fffe}',
            '\u{10ffff}',
        ] {
            assert!(is_format_char(c), "{c:?} must be format-spoof");
        }
        assert!(!(is_format_char('a')));
    }
}

#[cfg(test)]
mod chief0025_lane5_tests {
    use super::*;
    #[test]
    fn chief0025_history_duplicate_synthesis_crlf_and_space_spoof() {
        // Duplicate lines must not synthesise a frecency record
        // (max uses from one line, max time from another) that
        // no single line asserted; the id is ambiguous, drop it.
        let h = History::deserialize(
            "# crabby-search history v1\napps:a\t100\t1\napps:a\t1\t999999\napps:b\t2\t3\n",
        );
        assert!(h.get("apps:a").is_none(), "{:?}", h.entries);
        assert!(h.get("apps:b").is_some());
        // CRLF is a foreign file, not the LF writer grammar.
        let h = History::deserialize("# crabby-search history v1\r\napps:a\t1\t2\r\n");
        assert_eq!(h.entries.len(), 0);
        // Unicode-space spoof inside an id splits identity from
        // display; only plain spaces may appear inside an id.
        assert!(!valid_history_id("apps:my\u{a0}app"));
        assert!(!valid_history_id("apps:my\u{3000}app"));
        assert!(valid_history_id("apps:my app"));
    }
}

#[cfg(test)]
mod chief1541_lane5_tests {
    use super::*;

    fn item(id: &str, title: &str, rank_hint: Option<i32>) -> SearchItem {
        SearchItem {
            id: id.into(),
            title: title.into(),
            subtitle: String::new(),
            category: Category::File,
            keywords: Vec::new(),
            provider: "test".into(),
            status: SourceStatus::Live,
            action: ItemAction::Info,
            preview: Preview {
                heading: title.into(),
                body: Vec::new(),
                meta: Vec::new(),
            },
            sensitive: false,
            rank_hint,
        }
    }

    struct One(SearchItem);
    impl Provider for One {
        fn id(&self) -> &'static str {
            "test"
        }
        fn label(&self) -> &'static str {
            "Test"
        }
        fn category(&self) -> Category {
            Category::File
        }
        fn status(&self) -> SourceStatus {
            SourceStatus::Live
        }
        fn note(&self) -> String {
            String::new()
        }
        fn items(&self, _q: &str) -> Vec<SearchItem> {
            vec![self.0.clone()]
        }
    }

    #[test]
    fn chief1541_phrase_is_contiguous_and_hint_honours_negation() {
        // A quoted phrase is a unit: scattered subsequence
        // letters must not satisfy it.
        let scattered = item("files:a", "q3 stuff final", None);
        assert!(score_item("\"q3 final\"", &scattered).is_none());
        let exact = item("files:b", "the q3 final report", None);
        assert!(score_item("\"q3 final\"", &exact).is_some());
        // A provider rank hint must not bypass negations.
        let engine = Engine::new(vec![Box::new(One(item(
            "files:c",
            "draft report",
            Some(2_000),
        )))]);
        assert!(engine.search("report -draft", None, 10, 0).is_empty());
        assert_eq!(engine.search("report -final", None, 10, 0).len(), 1);
    }

    #[test]
    fn chief1541_fold_turkish_i_final_sigma_and_score_floor() {
        // İ lowercases to i + combining dot; the mark must not
        // survive folding and break the contiguous match.
        assert!(fuzzy_score("istanbul", "İstanbul").is_some());
        let (score, idx) = fuzzy_score("istanbul", "İstanbul").unwrap();
        assert!(score > 600, "{score}");
        assert_eq!(idx, (0..8).collect::<Vec<_>>());
        // Greek final sigma folds to sigma.
        assert!(fuzzy_score("οδοσ", "ΟΔΟΣ").is_some());
        // A real match never scores negative, however long the
        // field or scattered the subsequence.
        let long = format!("a{}", "x".repeat(8_000));
        assert!(fuzzy_score("a", &long).unwrap().0 > 0);
        let scattered = format!("a{}z", "x".repeat(2_000));
        assert!(fuzzy_score("az", &scattered).unwrap().0 > 0);
        // Exact still beats prefix-in-long-field.
        assert!(fuzzy_score("a", "a").unwrap().0 > fuzzy_score("a", &long).unwrap().0);
    }

    #[test]
    fn chief1541_human_size_and_relative_time_boundaries() {
        // Rounding must not render 1024.0 of a unit.
        assert_eq!(human_size(1_048_575), "1.0 MB");
        assert_eq!(human_size(1_023), "1023 B");
        assert_eq!(human_size(1_024), "1.0 KB");
        // Years, not a wall of months.
        assert_eq!(relative_time(10 * 365 * 86_400, 0), "10 y ago");
        assert_eq!(relative_time(0, 2 * 365 * 86_400), "in 2 y");
        assert_eq!(relative_time(40 * 86_400, 0), "1 mo ago");
    }
}
