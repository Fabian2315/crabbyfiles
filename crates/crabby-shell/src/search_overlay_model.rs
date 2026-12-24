//! Shell Search overlay (Leap-8): the model behind
//! `Panel::Search`.
//!
//! The shell had the pieces but no surface that agreed on them:
//! Start ranked apps, `settings_registry::search` ranked
//! settings rows, shell actions lived in Settings shortcut rows,
//! and recents lived in the Start model. Typing in one search
//! box therefore had no single answer to "what matches, in what
//! order, grouped how, and what does Enter do". This module is
//! that answer: pure std, no I/O except the explicitly named
//! history persistence helpers, no process execution.
//!
//! Providers (host-supplied where the data is the host's):
//! - Apps: the suite catalog plus caller-supplied installed
//!   apps (id + display name + keywords; never exec strings, so
//!   a crafted entry cannot turn Enter into code execution).
//! - Settings: ranked by `settings_registry::search` over rows
//!   the caller gathers (registry rows via
//!   [`builtin_settings_rows`], plus core rows when the host has
//!   a snapshot), deep-linked with `settings://` links.
//! - Actions: every bindable [`ShellAction`] plus opening each
//!   shell panel, as intents the host dispatches.
//! - Recents: caller-supplied recent items with frecency; ids
//!   are opaque, the host resolves them.
//!
//! Activation returns an [`Intent`]; this module never launches
//! anything itself. Ranking is deterministic: multi-token AND
//! matching with accent/case folding, exact-title and prefix
//! bonuses, a capped frecency boost for recents, and stable
//! tie-breaks, so the same query always renders the same list
//! (screenshot and accessibility order cannot drift).
//!
//! Honest limits: file-content search is not here (that is the
//! agent `search.query` facade over granted roots); recents are
//! only as fresh as the host's last supply; history is local
//! plain text, bounded, and clearable, with no telemetry.

use std::path::{Path, PathBuf};

use crate::core::{Panel, ShellAction};
use crate::settings::{Category, Row};
use crate::settings_bundle::fold;
use crate::suite::SUITE_APPS;

pub const MAX_QUERY_CHARS: usize = 256;
pub const MAX_TOKENS: usize = 16;
pub const MAX_HISTORY: usize = 32;
pub const MAX_INSTALLED_APPS: usize = 2_048;
pub const MAX_RECENTS: usize = 512;
/// Ranked settings hits materialized as overlay rows.
pub const MAX_SETTING_HITS: usize = 512;
/// Per-group caps in the All view; a filtered tab shows more.
pub const GROUP_CAP_ALL: usize = 6;
pub const GROUP_CAP_FILTERED: usize = 24;
/// Frecency half-life for recents: an open counts half as much
/// every week (same constant as the Start model).
pub const RECENT_HALF_LIFE_SECS: f64 = 7.0 * 24.0 * 3600.0;

// ---------------------------------------------------------------- kinds

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ResultKind {
    App,
    Setting,
    Action,
    Recent,
}

impl ResultKind {
    pub const ALL: [ResultKind; 4] = [
        ResultKind::App,
        ResultKind::Setting,
        ResultKind::Action,
        ResultKind::Recent,
    ];
    pub fn id(self) -> &'static str {
        match self {
            ResultKind::App => "apps",
            ResultKind::Setting => "settings",
            ResultKind::Action => "actions",
            ResultKind::Recent => "recents",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            ResultKind::App => "Apps",
            ResultKind::Setting => "Settings",
            ResultKind::Action => "Actions",
            ResultKind::Recent => "Recent",
        }
    }
    pub fn from_id(id: &str) -> Option<ResultKind> {
        ResultKind::ALL.into_iter().find(|k| k.id() == id)
    }
}

/// Filter tab above the results. `All` is the grouped view.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum SearchFilter {
    #[default]
    All,
    Only(ResultKind),
}

impl SearchFilter {
    pub const TABS: [SearchFilter; 5] = [
        SearchFilter::All,
        SearchFilter::Only(ResultKind::App),
        SearchFilter::Only(ResultKind::Setting),
        SearchFilter::Only(ResultKind::Action),
        SearchFilter::Only(ResultKind::Recent),
    ];
    pub fn id(self) -> &'static str {
        match self {
            SearchFilter::All => "all",
            SearchFilter::Only(k) => k.id(),
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            SearchFilter::All => "All",
            SearchFilter::Only(k) => k.label(),
        }
    }
    pub fn from_id(id: &str) -> Option<SearchFilter> {
        if id == "all" {
            Some(SearchFilter::All)
        } else {
            ResultKind::from_id(id).map(SearchFilter::Only)
        }
    }
    fn accepts(self, kind: ResultKind) -> bool {
        match self {
            SearchFilter::All => true,
            SearchFilter::Only(k) => k == kind,
        }
    }
    fn cap(self) -> usize {
        match self {
            SearchFilter::All => GROUP_CAP_ALL,
            SearchFilter::Only(_) => GROUP_CAP_FILTERED,
        }
    }
}

/// What Enter / click on a result asks the host to do. The host
/// owns execution; ids are opaque to this module.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Intent {
    LaunchApp {
        id: String,
    },
    OpenSetting {
        link: String,
    },
    RunShellAction {
        action: ShellAction,
    },
    OpenPanel {
        panel: Panel,
    },
    OpenRecent {
        id: String,
    },
    /// Re-run a past search (empty-query home rows).
    RunQuery {
        query: String,
    },
    /// Undo/redo the last journaled Settings change. Only
    /// offered when the host corpus says the journal can.
    SettingsJournal {
        undo: bool,
    },
}

#[derive(Clone, Debug, PartialEq)]
pub struct SearchResult {
    pub kind: ResultKind,
    /// Stable id: app id, settings deep link, action/panel id,
    /// or the host's recent id.
    pub id: String,
    pub title: String,
    /// Secondary line: app category, settings page, action
    /// hint, or recent path label supplied by the host.
    pub subtitle: String,
    pub score: u32,
    /// Char ranges in `title` the renderer should emphasise.
    pub highlights: Vec<(usize, usize)>,
    pub intent: Intent,
}

/// One rendered group in the All view (or the single group of a
/// filtered tab). `total` counts matches before the cap, so the
/// UI can offer "show all" honestly.
#[derive(Clone, Debug, PartialEq)]
pub struct ResultGroup {
    pub kind: ResultKind,
    pub results: Vec<SearchResult>,
    pub total: usize,
}

// ---------------------------------------------------------------- inputs

/// Caller-supplied installed app. No exec string by design.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstalledApp {
    pub id: String,
    pub name: String,
    pub keywords: String,
}

/// Caller-supplied recent item (file, document, place). `opens`
/// and `last_opened_unix` drive the frecency boost; the host
/// resolves `id` on activation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecentItem {
    pub id: String,
    pub title: String,
    pub subtitle: String,
    pub opens: u32,
    pub last_opened_unix: i64,
}

/// Everything the overlay searches. Rebuilt by the host when
/// apps/settings/recents change; cheap enough per open.
#[derive(Clone, Debug, Default)]
pub struct SearchCorpus {
    pub installed_apps: Vec<InstalledApp>,
    pub settings_rows: Vec<(Category, Row)>,
    pub recents: Vec<RecentItem>,
    /// Include the built-in suite catalog (default on via
    /// [`SearchCorpus::builtin`]).
    pub include_suite_apps: bool,
    /// Include shell actions + panel openers.
    pub include_actions: bool,
    /// (can_undo, can_redo) for the Settings change journal,
    /// supplied by the host from the live journal. `None`
    /// (builtin/agent corpus) offers no journal action: a
    /// labels-only corpus must not promise a host write.
    pub settings_journal: Option<(bool, bool)>,
    /// Private session (Settings > Search history): recents
    /// are suppressed, history is neither shown nor recorded,
    /// and the federation planner gets the private policy.
    pub private_mode: bool,
    /// Pinned app ids (Start/taskbar) for the federation
    /// within-tier boost. Host-supplied, never from a store
    /// file the search layer trusts blindly.
    pub pinned_ids: Vec<String>,
}

impl SearchCorpus {
    /// Suite apps + registry settings rows + shell actions, no
    /// host data. This is what the agent verb searches: labels
    /// and links only, no values, no recents, no file names.
    pub fn builtin() -> SearchCorpus {
        SearchCorpus {
            installed_apps: Vec::new(),
            settings_rows: builtin_settings_rows(),
            recents: Vec::new(),
            include_suite_apps: true,
            include_actions: true,
            settings_journal: None,
            private_mode: false,
            pinned_ids: Vec::new(),
        }
    }
}

/// Registry settings rows for every category (pure model rows;
/// core rows need a host snapshot and are the host's to add).
/// Dispatched ext rows here intentionally show model defaults:
/// this corpus is labels/links only, no host data. Hosts that
/// display values must use `category_rows_with_snapshot`.
pub fn builtin_settings_rows() -> Vec<(Category, Row)> {
    let mut out = Vec::new();
    for cat in Category::ALL {
        for row in crate::settings_registry::category_rows(cat) {
            out.push((cat, row));
        }
    }
    out
}

// ---------------------------------------------------------------- scoring

fn tokens(query: &str) -> Vec<String> {
    fold(&query.chars().take(MAX_QUERY_CHARS).collect::<String>())
        .split_whitespace()
        .take(MAX_TOKENS)
        .map(str::to_string)
        .collect()
}

/// Score one candidate, or `None` when any token misses (AND
/// semantics). Per token: title prefix > title word prefix >
/// title substring > keyword prefix > subtitle substring.
fn score_candidate(toks: &[String], title: &str, keywords: &str, subtitle: &str) -> Option<u32> {
    // Caller-supplied keywords/subtitles are folded capped:
    // an installed-app or recent entry carrying megabytes of
    // keyword text must not be re-folded on every keystroke.
    fn fold_capped(s: &str) -> String {
        fold(&s.chars().take(1024).collect::<String>())
    }
    let title_f = fold_capped(title);
    let keywords_f = fold_capped(keywords);
    let subtitle_f = fold_capped(subtitle);
    let mut total = 0u32;
    for tok in toks {
        let s = if title_f.starts_with(tok.as_str()) {
            100
        } else if title_f
            .split(|c: char| !c.is_alphanumeric())
            .any(|w| w.starts_with(tok.as_str()))
        {
            80
        } else if title_f.contains(tok.as_str()) {
            60
        } else if keywords_f
            .split_whitespace()
            .any(|k| k.starts_with(tok.as_str()))
        {
            45
        } else if subtitle_f.contains(tok.as_str()) {
            25
        } else {
            return None;
        };
        total += s;
    }
    // Exact whole-title match beats any prefix pile-up.
    if toks.len() == 1 && title_f == toks[0] {
        total += 150;
    }
    Some(total)
}

/// Char ranges in `title` covered by any query token (folded
/// comparison, original-title indices). Overlapping ranges are
/// merged; ranges never split a char.
pub fn highlight_ranges(title: &str, query: &str) -> Vec<(usize, usize)> {
    let toks = tokens(query);
    if toks.is_empty() {
        return Vec::new();
    }
    // Bounded: titles reaching here are already cleaned to
    // <=256 chars by `search`, but this is a public helper —
    // a hostile title must not make highlighting quadratic
    // over megabytes. Ranges past the cap are simply absent.
    // Fold with a map back to original char indices: folding
    // expands (`ß` -> `ss`, `œ` -> `oe`) and contracts
    // (combining marks), so folded indices are not title
    // indices — using them directly highlighted the wrong
    // letters and could run past the end of the title.
    let title_chars: Vec<char> = title.chars().take(1024).collect();
    let mut folded: Vec<char> = Vec::new();
    let mut map: Vec<usize> = Vec::new();
    for (idx, c) in title_chars.iter().enumerate() {
        for fc in fold(&c.to_string()).chars() {
            folded.push(fc);
            map.push(idx);
        }
    }
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    for tok in &toks {
        let needle: Vec<char> = tok.chars().collect();
        if needle.is_empty() || needle.len() > folded.len() {
            continue;
        }
        for start in 0..=(folded.len() - needle.len()) {
            if folded[start..start + needle.len()] == needle[..] {
                let orig_start = map[start];
                let mut orig_end = map[start + needle.len() - 1] + 1;
                // Include combining marks on the last matched
                // letter, so the accent highlights with it.
                while title_chars.get(orig_end).is_some_and(|c| {
                    matches!(c, '\u{0300}'..='\u{036f}' | '\u{1ab0}'..='\u{1aff}' | '\u{20d0}'..='\u{20ff}')
                }) {
                    orig_end += 1;
                }
                ranges.push((orig_start, orig_end));
            }
        }
    }
    ranges.sort_unstable();
    let mut merged: Vec<(usize, usize)> = Vec::new();
    for r in ranges {
        match merged.last_mut() {
            Some(last) if r.0 <= last.1 => last.1 = last.1.max(r.1),
            _ => merged.push(r),
        }
    }
    merged
}

/// Capped frecency boost for a recent: frequent + fresh wins,
/// but never enough to bury an exact title match elsewhere.
pub fn frecency_boost(opens: u32, last_opened_unix: i64, now_unix: i64) -> u32 {
    if opens == 0 {
        return 0;
    }
    // Saturating: recents are caller-supplied, and a planted
    // i64::MIN timestamp must not overflow-panic (debug) or
    // wrap into a fresh-looking boost (release).
    let age = now_unix.saturating_sub(last_opened_unix).max(0) as f64;
    let decay = 0.5f64.powf(age / RECENT_HALF_LIFE_SECS);
    let raw = (opens as f64).ln_1p() * 18.0 * decay;
    raw.round().clamp(0.0, 60.0) as u32
}

fn clean(s: &str, max: usize) -> Option<String> {
    let s = s.trim();
    let ok = !s.is_empty() && s.chars().count() <= max && !s.chars().any(|c| c.is_control());
    ok.then(|| s.to_string())
}

// ---------------------------------------------------------------- search

/// Ranked, grouped results for `query`. Empty query returns no
/// groups (the overlay home is [`SearchOverlay::home`]).
pub fn search(
    corpus: &SearchCorpus,
    query: &str,
    filter: SearchFilter,
    now_unix: i64,
) -> Vec<ResultGroup> {
    let toks = tokens(query);
    if toks.is_empty() {
        return Vec::new();
    }
    let mut by_kind: Vec<(ResultKind, Vec<SearchResult>)> =
        ResultKind::ALL.iter().map(|k| (*k, Vec::new())).collect();
    let mut push = |r: SearchResult| {
        if let Some((_, v)) = by_kind.iter_mut().find(|(k, _)| *k == r.kind) {
            v.push(r);
        }
    };

    if filter.accepts(ResultKind::App) {
        if corpus.include_suite_apps {
            for app in SUITE_APPS {
                if let Some(score) = score_candidate(&toks, app.name, app.keywords, app.description)
                {
                    push(SearchResult {
                        kind: ResultKind::App,
                        id: app.id.to_string(),
                        title: app.name.to_string(),
                        subtitle: format!("{} · {}", app.category.label(), app.description),
                        score,
                        highlights: highlight_ranges(app.name, query),
                        intent: Intent::LaunchApp {
                            id: app.id.to_string(),
                        },
                    });
                }
            }
        }
        for app in corpus.installed_apps.iter().take(MAX_INSTALLED_APPS) {
            let (Some(id), Some(name)) = (clean(&app.id, 256), clean(&app.name, 128)) else {
                continue;
            };
            if let Some(score) = score_candidate(&toks, &name, &app.keywords, "Installed app") {
                push(SearchResult {
                    kind: ResultKind::App,
                    id: id.clone(),
                    title: name.clone(),
                    subtitle: "Installed app".to_string(),
                    score,
                    highlights: highlight_ranges(&name, query),
                    intent: Intent::LaunchApp { id },
                });
            }
        }
    }

    if filter.accepts(ResultKind::Setting) && !corpus.settings_rows.is_empty() {
        // Hits arrive ranked; cap how many become overlay
        // rows (a caller corpus at the registry scan bound
        // must not materialize thousands of highlighted
        // rows per keystroke — the group cap displays at
        // most GROUP_CAP_FILTERED, and `total` then counts
        // this capped set, an honest bound). Labels are
        // caller-supplied display text, cleaned like every
        // other title; an unusable label drops the row.
        for hit in crate::settings_registry::search(query, &corpus.settings_rows)
            .into_iter()
            .take(MAX_SETTING_HITS)
        {
            let Some(title) = clean(&hit.row.label, 256) else {
                continue;
            };
            let link = crate::settings_registry::deep_link(hit.category, &hit.row.id);
            push(SearchResult {
                kind: ResultKind::Setting,
                id: link.clone(),
                highlights: highlight_ranges(&title, query),
                title,
                subtitle: format!("Settings · {}", hit.category.label()),
                score: hit.score,
                intent: Intent::OpenSetting { link },
            });
        }
    }

    if filter.accepts(ResultKind::Action) && corpus.include_actions {
        for action in ShellAction::all() {
            let label = action.label();
            if let Some(score) = score_candidate(&toks, &label, &action.id(), "Shell action") {
                push(SearchResult {
                    kind: ResultKind::Action,
                    id: action.id(),
                    title: label.clone(),
                    subtitle: "Shell action".to_string(),
                    score,
                    highlights: highlight_ranges(&label, query),
                    intent: Intent::RunShellAction { action },
                });
            }
        }
        for panel in [
            Panel::Start,
            Panel::Search,
            Panel::QuickSettings,
            Panel::Notifications,
            Panel::Calendar,
            Panel::Widgets,
            Panel::TaskView,
            Panel::ApprovalInbox,
        ] {
            let label = format!("Open {}", panel_label(panel));
            if let Some(score) = score_candidate(&toks, &label, panel.id(), "Shell panel") {
                push(SearchResult {
                    kind: ResultKind::Action,
                    id: format!("panel:{}", panel.id()),
                    title: label.clone(),
                    subtitle: "Shell panel".to_string(),
                    score,
                    highlights: highlight_ranges(&label, query),
                    intent: Intent::OpenPanel { panel },
                });
            }
        }
    }

    if filter.accepts(ResultKind::Action) && corpus.include_actions {
        if let Some((can_undo, can_redo)) = corpus.settings_journal {
            for (undo, available, title, id) in [
                (true, can_undo, "Undo last settings change", "settings:undo"),
                (false, can_redo, "Redo settings change", "settings:redo"),
            ] {
                if !available {
                    continue;
                }
                if let Some(score) =
                    score_candidate(&toks, title, id, "Settings journal undo redo history")
                {
                    push(SearchResult {
                        kind: ResultKind::Action,
                        id: id.to_string(),
                        title: title.to_string(),
                        subtitle: "Settings journal".to_string(),
                        score,
                        highlights: highlight_ranges(title, query),
                        intent: Intent::SettingsJournal { undo },
                    });
                }
            }
        }
    }

    if filter.accepts(ResultKind::Recent) {
        for item in corpus.recents.iter().take(MAX_RECENTS) {
            let (Some(id), Some(title)) = (clean(&item.id, 512), clean(&item.title, 256)) else {
                continue;
            };
            // Subtitle is displayed verbatim, so it gets the
            // same control-char/length cleaning as the title;
            // a hostile recent must not inject terminal
            // escapes or a megabyte-long row. An unusable
            // subtitle degrades to a plain label, not a drop.
            let subtitle = clean(&item.subtitle, 256).unwrap_or_else(|| "Recent".to_string());
            if let Some(base) = score_candidate(&toks, &title, "", &subtitle) {
                let score = base + frecency_boost(item.opens, item.last_opened_unix, now_unix);
                push(SearchResult {
                    kind: ResultKind::Recent,
                    id: id.clone(),
                    title: title.clone(),
                    subtitle,
                    score,
                    highlights: highlight_ranges(&title, query),
                    intent: Intent::OpenRecent { id },
                });
            }
        }
    }

    // Federation layer (shell-next13): the Start/search
    // federation planner was agent-only while the overlay kept
    // its own ranking. The plan now orders results within
    // each group as the score-tiebreak (tier, pinned
    // within-tier boost, cross-source dedup) and enforces the privacy
    // policy; overlay-only matches the planner's matcher does
    // not rank keep their score order after planned rows, so
    // recall never shrinks. Private mode suppresses recents
    // entirely (count only, no titles leak into the plan).
    if corpus.private_mode {
        for (kind, results) in by_kind.iter_mut() {
            if *kind == ResultKind::Recent {
                results.clear();
            }
        }
    }
    let pinned_refs: Vec<&str> = corpus.pinned_ids.iter().map(String::as_str).collect();
    let candidates =
        crate::start_search_federation::candidates_from_corpus(corpus, &[], &pinned_refs);
    let policy = crate::start_search_federation::PrivacyPolicy {
        private_mode: corpus.private_mode,
        ..crate::start_search_federation::PrivacyPolicy::default()
    };
    let plan = crate::start_search_federation::plan_federation(
        query,
        &candidates,
        &policy,
        crate::start_search_federation::Caps {
            per_source: [50, 50, 50, 50, 50],
            total: 100,
        },
        now_unix,
    );
    let plan_rank = |r: &SearchResult| -> usize {
        let source = match r.kind {
            ResultKind::App => crate::start_search_federation::Source::Apps,
            ResultKind::Setting => crate::start_search_federation::Source::Settings,
            ResultKind::Action => crate::start_search_federation::Source::Commands,
            ResultKind::Recent => crate::start_search_federation::Source::Recent,
        };
        // Overlay action ids are bare; federation prefixes them.
        let fed_id = if r.kind == ResultKind::Action && !r.id.starts_with("panel:") {
            format!("action:{}", r.id)
        } else {
            r.id.clone()
        };
        plan.flat
            .iter()
            .position(|p| p.source == source && p.id == fed_id)
            .unwrap_or(usize::MAX)
    };
    // Cross-source dedup: a recent that is the same app as an
    // app result collapses into the app row (merged source),
    // instead of showing the same target twice.
    let app_ids: std::collections::BTreeSet<String> = by_kind
        .iter()
        .filter(|(k, _)| *k == ResultKind::App)
        .flat_map(|(_, rs)| rs.iter().map(|r| r.id.clone()))
        .collect();
    for (kind, results) in by_kind.iter_mut() {
        if *kind == ResultKind::Recent {
            results.retain(|r| !app_ids.contains(&r.id));
        }
    }
    let cap = filter.cap();
    let mut groups = Vec::new();
    for (kind, mut results) in by_kind {
        if results.is_empty() {
            continue;
        }
        // Overlay score (match quality + frecency) stays
        // primary so a frequent fresh recent still outranks a
        // stale prefix match; federation tier/pinned order
        // breaks score ties deterministically.
        results.sort_by(|a, b| {
            b.score
                .cmp(&a.score)
                .then_with(|| plan_rank(a).cmp(&plan_rank(b)))
                .then_with(|| a.title.cmp(&b.title))
                .then_with(|| a.id.cmp(&b.id))
        });
        // Collapse duplicate ids (a caller corpus can repeat
        // an installed app / recent / setting) keeping the
        // best-ranked copy. `dedup_by` alone would miss
        // duplicates separated by score in the sort above,
        // leaving two Enter targets with one id.
        let mut seen = std::collections::HashSet::new();
        results.retain(|r| seen.insert(r.id.clone()));
        let total = results.len();
        results.truncate(cap);
        groups.push(ResultGroup {
            kind,
            results,
            total,
        });
    }
    groups
}

fn panel_label(panel: Panel) -> &'static str {
    match panel {
        Panel::Start => "Start",
        Panel::Search => "Search",
        Panel::QuickSettings => "Quick Settings",
        Panel::Notifications => "Notifications",
        Panel::Calendar => "Calendar",
        Panel::Widgets => "Widgets",
        Panel::TaskView => "Task View",
        Panel::AltTab => "Alt-Tab",
        Panel::ContextMenu => "Context Menu",
        Panel::ConfirmDialog => "Confirmation",
        Panel::ApprovalInbox => "Agent Approvals",
    }
}

/// The single best result across groups (the big card at the
/// top of the All view), or `None`. Ties break by group order
/// (Apps before Settings before Actions before Recents), then
/// the in-group ranking, so it is stable across renders.
pub fn best_match(groups: &[ResultGroup]) -> Option<&SearchResult> {
    groups
        .iter()
        .filter_map(|g| g.results.first())
        .max_by(|a, b| {
            a.score
                .cmp(&b.score)
                .then_with(|| kind_rank(b.kind).cmp(&kind_rank(a.kind)))
        })
}

fn kind_rank(kind: ResultKind) -> usize {
    ResultKind::ALL
        .iter()
        .position(|k| *k == kind)
        .unwrap_or(99)
}

/// Match counts per filter tab, for tab badges. Counts are
/// pre-cap totals.
pub fn tab_counts(groups: &[ResultGroup]) -> Vec<(SearchFilter, usize)> {
    let total: usize = groups.iter().map(|g| g.total).sum();
    SearchFilter::TABS
        .iter()
        .map(|tab| {
            let n = match tab {
                SearchFilter::All => total,
                SearchFilter::Only(k) => groups
                    .iter()
                    .find(|g| g.kind == *k)
                    .map(|g| g.total)
                    .unwrap_or(0),
            };
            (*tab, n)
        })
        .collect()
}

// ---------------------------------------------------------------- history

fn esc(s: &str) -> String {
    // A leading '#' would be read back as a comment line and
    // silently drop the entry, so escape it too. (Safe for
    // old files: a literal "%23" query was stored "%2523".)
    let s = s
        .replace('%', "%25")
        .replace('\t', "%09")
        .replace('\n', "%0A")
        .replace('\r', "%0D");
    match s.strip_prefix('#') {
        Some(rest) => format!("%23{rest}"),
        None => s,
    }
}
fn unesc(s: &str) -> String {
    s.replace("%23", "#")
        .replace("%09", "\t")
        .replace("%0A", "\n")
        .replace("%0D", "\r")
        .replace("%25", "%")
}

/// Past searches, most recent first. Local only, bounded,
/// deduplicated case-insensitively, individually removable.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SearchHistory {
    entries: Vec<String>,
}

impl SearchHistory {
    pub fn new() -> SearchHistory {
        SearchHistory::default()
    }
    pub fn entries(&self) -> &[String] {
        &self.entries
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    /// Record a submitted query. Blank and over-long queries are
    /// refused; re-running a query moves it to the front.
    pub fn record(&mut self, query: &str) -> bool {
        let Some(q) = clean(query, MAX_QUERY_CHARS) else {
            return false;
        };
        let folded = fold(&q);
        self.entries.retain(|e| fold(e) != folded);
        self.entries.insert(0, q);
        self.entries.truncate(MAX_HISTORY);
        true
    }
    pub fn remove(&mut self, query: &str) -> bool {
        let folded = fold(query.trim());
        let before = self.entries.len();
        self.entries.retain(|e| fold(e) != folded);
        self.entries.len() != before
    }
    pub fn clear(&mut self) {
        self.entries.clear();
    }
    /// Prefix suggestions from history for a partial query
    /// (most recent first, the exact query itself excluded).
    pub fn suggestions(&self, partial: &str, limit: usize) -> Vec<String> {
        let p = fold(partial.trim());
        if p.is_empty() {
            return Vec::new();
        }
        self.entries
            .iter()
            .filter(|e| {
                let f = fold(e);
                f.starts_with(&p) && f != p
            })
            .take(limit)
            .cloned()
            .collect()
    }
    pub fn to_text(&self) -> String {
        let mut out = String::from("# crabby search history v1\n");
        for e in &self.entries {
            out.push_str(&esc(e));
            out.push('\n');
        }
        out
    }
    /// Corrupt or over-long lines are skipped, never fatal.
    /// Bounded: at most MAX_HISTORY entries can survive, so
    /// scanning stops once the file has offered far more
    /// candidate lines than that (a planted multi-megabyte
    /// history must not be folded line by line at startup).
    pub fn parse(text: &str) -> SearchHistory {
        // File order is most-recent-first, so collect forward
        // and stop at MAX_HISTORY valid distinct entries;
        // scanning is capped so a planted file with millions
        // of corrupt/duplicate lines is not folded whole.
        // The v1 header is mandatory: foreign text is not
        // search history and must not become searchable rows.
        let mut lines = text.lines();
        if lines.next() != Some("# crabby search history v1") {
            return SearchHistory::new();
        }
        let mut history = SearchHistory::new();
        let mut scanned = 0usize;
        for line in lines {
            if history.entries.len() >= MAX_HISTORY {
                break;
            }
            scanned += 1;
            if scanned > MAX_HISTORY * 16 {
                break;
            }
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some(q) = clean(&unesc(line), MAX_QUERY_CHARS) else {
                continue;
            };
            let folded = fold(&q);
            if history.entries.iter().any(|e| fold(e) == folded) {
                continue;
            }
            history.entries.push(q);
        }
        history
    }
    pub fn default_path() -> Option<PathBuf> {
        let home = std::env::var_os("HOME")?;
        Some(
            PathBuf::from(home)
                .join(".config")
                .join("crabby")
                .join("search-history.txt"),
        )
    }
    pub fn load(path: &Path) -> SearchHistory {
        // Bounded, regular files only (same rule as the
        // settings journal): MAX_HISTORY short queries fit in
        // a few KiB; a planted oversized file or FIFO at the
        // history path reads as empty instead of being
        // slurped or blocking startup.
        use std::io::Read;
        const MAX_HISTORY_BYTES: u64 = 256 * 1024;
        match std::fs::metadata(path) {
            Ok(m) if m.is_file() && m.len() <= MAX_HISTORY_BYTES => {}
            _ => return SearchHistory::default(),
        }
        let Ok(mut f) = std::fs::File::open(path) else {
            return SearchHistory::default();
        };
        let mut buf = Vec::new();
        if f.by_ref()
            .take(MAX_HISTORY_BYTES + 1)
            .read_to_end(&mut buf)
            .is_err()
            || buf.len() as u64 > MAX_HISTORY_BYTES
        {
            return SearchHistory::default();
        }
        String::from_utf8(buf)
            .map(|t| SearchHistory::parse(&t))
            .unwrap_or_default()
    }
    /// Atomic save: unique create-new temp beside the target,
    /// fsync, rename (0600 on Unix). A crash mid-save leaves the
    /// previous history intact instead of a truncated file.
    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        use std::io::Write;
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp = path.with_extension(format!("txt.tmp-{}-{nonce}", std::process::id()));
        let write_tmp = |tmp: &Path| -> std::io::Result<()> {
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts.open(tmp)?;
            f.write_all(self.to_text().as_bytes())?;
            f.sync_all()
        };
        if let Err(e) = write_tmp(&tmp) {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        match std::fs::rename(&tmp, path) {
            Ok(()) => Ok(()),
            Err(e) => {
                let _ = std::fs::remove_file(&tmp);
                Err(e)
            }
        }
    }
}

/// History file inside the shell data dir (the host owns the
/// dir choice; `default_path` stays for standalone callers).
pub fn history_path(data_dir: &Path) -> PathBuf {
    data_dir.join("search-history.txt")
}

// ---------------------------------------------------------------- overlay

/// Overlay state machine: open/close, query, filter tab,
/// flattened selection across groups, activation. The GUI
/// renders `groups()` (or `home()` for an empty query) and
/// forwards keys; selection is an index into the flattened
/// visible results so arrow keys cross group boundaries.
#[derive(Clone, Debug, Default)]
pub struct SearchOverlay {
    open: bool,
    query: String,
    filter: SearchFilter,
    selected: usize,
    pub history: SearchHistory,
}

impl SearchOverlay {
    pub fn new(history: SearchHistory) -> SearchOverlay {
        SearchOverlay {
            history,
            ..SearchOverlay::default()
        }
    }
    pub fn is_open(&self) -> bool {
        self.open
    }
    pub fn query(&self) -> &str {
        &self.query
    }
    pub fn filter(&self) -> SearchFilter {
        self.filter
    }
    pub fn selected(&self) -> usize {
        self.selected
    }

    /// Open fresh: empty query, All tab, first row selected.
    pub fn open(&mut self) {
        self.open = true;
        self.query.clear();
        self.filter = SearchFilter::All;
        self.selected = 0;
    }
    pub fn close(&mut self) {
        self.open = false;
        self.query.clear();
        self.selected = 0;
    }
    /// Replace the query (typing). Selection resets to the top
    /// so Enter always means the best visible match.
    pub fn set_query(&mut self, query: &str) {
        self.query = query.chars().take(MAX_QUERY_CHARS).collect();
        self.selected = 0;
    }
    pub fn set_filter(&mut self, filter: SearchFilter) {
        self.filter = filter;
        self.selected = 0;
    }
    /// Cycle filter tabs (Tab / Shift+Tab in the GUI).
    pub fn cycle_filter(&mut self, forward: bool) {
        let tabs = SearchFilter::TABS;
        let i = tabs.iter().position(|t| *t == self.filter).unwrap_or(0);
        let n = if forward {
            (i + 1) % tabs.len()
        } else {
            (i + tabs.len() - 1) % tabs.len()
        };
        self.set_filter(tabs[n]);
    }

    pub fn groups(&self, corpus: &SearchCorpus, now_unix: i64) -> Vec<ResultGroup> {
        if !self.open {
            return Vec::new();
        }
        search(corpus, &self.query, self.filter, now_unix)
    }

    /// Empty-query home: recent searches first, then the
    /// freshest recents. Rendered as two groups; selection and
    /// activation work exactly like search results.
    pub fn home(&self, corpus: &SearchCorpus, now_unix: i64) -> Vec<ResultGroup> {
        if !self.open || !self.query.trim().is_empty() {
            return Vec::new();
        }
        let mut groups = Vec::new();
        if !corpus.private_mode
            && self.filter.accepts(ResultKind::Action)
            && !self.history.is_empty()
        {
            let results = self
                .history
                .entries()
                .iter()
                .take(GROUP_CAP_ALL)
                .map(|q| SearchResult {
                    kind: ResultKind::Action,
                    id: format!("history:{q}"),
                    title: q.clone(),
                    subtitle: "Recent search".to_string(),
                    score: 0,
                    highlights: Vec::new(),
                    intent: Intent::RunQuery { query: q.clone() },
                })
                .collect::<Vec<_>>();
            groups.push(ResultGroup {
                kind: ResultKind::Action,
                total: self.history.entries().len(),
                results,
            });
        }
        if !corpus.private_mode
            && self.filter.accepts(ResultKind::Recent)
            && !corpus.recents.is_empty()
        {
            // Same bounds and cleaning as `search`: capped
            // scan, cleaned display fields (never the raw
            // caller strings), duplicate ids collapsed to
            // their best-ranked entry so Enter cannot be
            // ambiguous between two rows with one id.
            let mut items: Vec<&RecentItem> = corpus
                .recents
                .iter()
                .take(MAX_RECENTS)
                .filter(|r| clean(&r.id, 512).is_some() && clean(&r.title, 256).is_some())
                .collect();
            items.sort_by(|a, b| {
                frecency_boost(b.opens, b.last_opened_unix, now_unix)
                    .cmp(&frecency_boost(a.opens, a.last_opened_unix, now_unix))
                    .then_with(|| b.last_opened_unix.cmp(&a.last_opened_unix))
                    .then_with(|| a.title.cmp(&b.title))
                    .then_with(|| a.id.cmp(&b.id))
            });
            let mut seen = std::collections::HashSet::new();
            items.retain(|r| seen.insert(clean(&r.id, 512).unwrap_or_default()));
            let total = items.len();
            let results = items
                .into_iter()
                .take(GROUP_CAP_ALL)
                .map(|r| {
                    let id = clean(&r.id, 512).unwrap_or_default();
                    SearchResult {
                        kind: ResultKind::Recent,
                        title: clean(&r.title, 256).unwrap_or_default(),
                        subtitle: clean(&r.subtitle, 256).unwrap_or_else(|| "Recent".to_string()),
                        score: frecency_boost(r.opens, r.last_opened_unix, now_unix),
                        highlights: Vec::new(),
                        intent: Intent::OpenRecent { id: id.clone() },
                        id,
                    }
                })
                .collect();
            groups.push(ResultGroup {
                kind: ResultKind::Recent,
                total,
                results,
            });
        }
        groups
    }

    fn visible(&self, corpus: &SearchCorpus, now_unix: i64) -> Vec<ResultGroup> {
        if self.query.trim().is_empty() {
            self.home(corpus, now_unix)
        } else {
            self.groups(corpus, now_unix)
        }
    }

    /// Move selection by `delta` rows, wrapping at both ends.
    /// Returns the new index, or `None` when nothing is visible.
    pub fn move_selection(
        &mut self,
        corpus: &SearchCorpus,
        now_unix: i64,
        delta: isize,
    ) -> Option<usize> {
        let count: usize = self
            .visible(corpus, now_unix)
            .iter()
            .map(|g| g.results.len())
            .sum();
        if count == 0 {
            self.selected = 0;
            return None;
        }
        let cur = self.selected.min(count - 1) as isize;
        self.selected = (cur as i128 + delta as i128).rem_euclid(count as i128) as usize;
        Some(self.selected)
    }

    /// Direct selection (mouse click / wheel landing): clamped
    /// to the visible rows, `None` when nothing is visible.
    pub fn select(&mut self, corpus: &SearchCorpus, now_unix: i64, index: usize) -> Option<usize> {
        let count = self.visible_count(corpus, now_unix);
        if count == 0 {
            self.selected = 0;
            return None;
        }
        self.selected = index.min(count - 1);
        Some(self.selected)
    }

    pub fn visible_count(&self, corpus: &SearchCorpus, now_unix: i64) -> usize {
        if !self.open {
            return 0;
        }
        self.visible(corpus, now_unix)
            .iter()
            .map(|g| g.results.len())
            .sum()
    }

    pub fn selected_result(&self, corpus: &SearchCorpus, now_unix: i64) -> Option<SearchResult> {
        self.visible(corpus, now_unix)
            .into_iter()
            .flat_map(|g| g.results)
            .nth(self.selected)
    }

    /// Activate the selected row: records the query in history
    /// (except when re-running a history row), closes the
    /// overlay, and returns the intent for the host. `None`
    /// when closed or nothing is selected.
    pub fn activate(&mut self, corpus: &SearchCorpus, now_unix: i64) -> Option<Intent> {
        if !self.open {
            return None;
        }
        let result = self.selected_result(corpus, now_unix)?;
        if !corpus.private_mode && !matches!(result.intent, Intent::RunQuery { .. }) {
            self.history.record(&self.query);
        }
        let intent = result.intent;
        self.close();
        Some(intent)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn corpus() -> SearchCorpus {
        let mut c = SearchCorpus::builtin();
        c.installed_apps = vec![
            InstalledApp {
                id: "firefox".into(),
                name: "Firefox".into(),
                keywords: "browser web".into(),
            },
            InstalledApp {
                id: "bad\nid".into(),
                name: "Evil".into(),
                keywords: String::new(),
            },
        ];
        c.recents = vec![
            RecentItem {
                id: "doc:1".into(),
                title: "Quarterly Report.pdf".into(),
                subtitle: "Documents".into(),
                opens: 12,
                last_opened_unix: 1_000_000,
            },
            RecentItem {
                id: "doc:2".into(),
                title: "Report Notes.txt".into(),
                subtitle: "Documents".into(),
                opens: 1,
                last_opened_unix: 0,
            },
        ];
        c
    }

    #[test]
    fn settings_journal_actions_only_when_host_says_available() {
        let c = corpus();
        let groups = search(&c, "undo settings", SearchFilter::All, 0);
        assert!(!groups
            .iter()
            .flat_map(|g| &g.results)
            .any(|r| matches!(r.intent, Intent::SettingsJournal { .. })));
        let mut c = corpus();
        c.settings_journal = Some((true, false));
        let groups = search(&c, "undo settings", SearchFilter::All, 0);
        let hits: Vec<_> = groups
            .iter()
            .flat_map(|g| &g.results)
            .filter(|r| matches!(r.intent, Intent::SettingsJournal { .. }))
            .collect();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].intent, Intent::SettingsJournal { undo: true });
        let groups = search(&c, "redo settings", SearchFilter::All, 0);
        assert!(!groups
            .iter()
            .flat_map(|g| &g.results)
            .any(|r| matches!(r.intent, Intent::SettingsJournal { undo: false })));
    }

    #[test]
    fn empty_and_blank_queries_match_nothing() {
        let c = corpus();
        assert!(search(&c, "", SearchFilter::All, 0).is_empty());
        assert!(search(&c, "   ", SearchFilter::All, 0).is_empty());
    }

    #[test]
    fn apps_settings_actions_recents_all_grouped() {
        let c = corpus();
        // "report" hits recents; "firefox" the installed app.
        let groups = search(&c, "report", SearchFilter::All, 1_000_000);
        let recents = groups
            .iter()
            .find(|g| g.kind == ResultKind::Recent)
            .expect("recents group");
        assert_eq!(recents.total, 2);
        // Frequent + fresh outranks stale single-open.
        assert_eq!(recents.results[0].id, "doc:1");
        assert!(matches!(
            recents.results[0].intent,
            Intent::OpenRecent { .. }
        ));

        let groups = search(&c, "firefox", SearchFilter::All, 0);
        let apps = groups
            .iter()
            .find(|g| g.kind == ResultKind::App)
            .expect("apps group");
        assert_eq!(apps.results[0].title, "Firefox");
        assert_eq!(
            apps.results[0].intent,
            Intent::LaunchApp {
                id: "firefox".into()
            }
        );

        // Settings rows come from the real registry.
        let groups = search(&c, "brightness", SearchFilter::All, 0);
        let settings = groups
            .iter()
            .find(|g| g.kind == ResultKind::Setting)
            .expect("settings group");
        assert!(settings.results[0].id.starts_with("settings://"));
        assert!(matches!(
            settings.results[0].intent,
            Intent::OpenSetting { .. }
        ));

        // Shell actions and panel openers.
        let groups = search(&c, "workspace", SearchFilter::Only(ResultKind::Action), 0);
        assert!(groups[0]
            .results
            .iter()
            .any(|r| matches!(r.intent, Intent::RunShellAction { .. })));
        let groups = search(
            &c,
            "quick settings",
            SearchFilter::Only(ResultKind::Action),
            0,
        );
        assert!(groups[0].results.iter().any(|r| matches!(
            r.intent,
            Intent::OpenPanel {
                panel: Panel::QuickSettings
            }
        )));
    }

    #[test]
    fn multi_token_and_semantics_and_exact_title_bonus() {
        let c = corpus();
        // Both tokens must match somewhere.
        assert!(search(&c, "firefox report", SearchFilter::All, 0)
            .iter()
            .all(|g| g.results.iter().all(|r| r.title != "Firefox")));
        let groups = search(&c, "firefox", SearchFilter::Only(ResultKind::App), 0);
        assert!(groups[0].results[0].score >= 250, "exact title bonus");
    }

    #[test]
    fn filter_tabs_cap_and_count() {
        let c = corpus();
        let all = search(&c, "workspace", SearchFilter::All, 0);
        let actions = all
            .iter()
            .find(|g| g.kind == ResultKind::Action)
            .expect("actions");
        assert!(actions.total > GROUP_CAP_ALL);
        assert_eq!(actions.results.len(), GROUP_CAP_ALL);
        let counts = tab_counts(&all);
        assert_eq!(counts[0].0, SearchFilter::All);
        assert!(counts[0].1 >= actions.total);
        assert_eq!(
            counts
                .iter()
                .find(|(t, _)| *t == SearchFilter::Only(ResultKind::Action))
                .map(|(_, n)| *n),
            Some(actions.total)
        );
        // Filtered tab shows more rows than the All cap.
        let filtered = search(&c, "workspace", SearchFilter::Only(ResultKind::Action), 0);
        assert_eq!(filtered.len(), 1);
        assert!(filtered[0].results.len() > GROUP_CAP_ALL);
    }

    #[test]
    fn best_match_prefers_score_then_group_order() {
        let c = corpus();
        let groups = search(&c, "firefox", SearchFilter::All, 0);
        assert_eq!(
            best_match(&groups).map(|r| r.title.as_str()),
            Some("Firefox")
        );
        assert!(best_match(&[]).is_none());
    }

    #[test]
    fn highlights_merge_and_fold() {
        assert_eq!(highlight_ranges("Firefox", "fire fox"), vec![(0, 7)]);
        assert_eq!(highlight_ranges("Café Menu", "cafe"), vec![(0, 4)]);
        assert!(highlight_ranges("Firefox", "").is_empty());
        assert!(highlight_ranges("Firefox", "zzz").is_empty());
    }

    #[test]
    fn frecency_decays_and_caps() {
        let fresh = frecency_boost(20, 1_000_000, 1_000_000);
        let stale = frecency_boost(20, 0, 1_000_000 + 4 * RECENT_HALF_LIFE_SECS as i64);
        assert!(fresh > stale);
        assert!(fresh <= 60);
        assert_eq!(frecency_boost(0, 0, 0), 0);
        // Future timestamps clamp instead of boosting.
        assert_eq!(frecency_boost(5, 9_999_999, 0), frecency_boost(5, 0, 0));
    }

    #[test]
    fn crafted_entries_are_refused() {
        let c = corpus();
        // Control-char id never surfaces, even on exact name.
        let groups = search(&c, "evil", SearchFilter::All, 0);
        assert!(groups
            .iter()
            .all(|g| g.results.iter().all(|r| r.title != "Evil")));
    }

    #[test]
    fn history_records_dedups_suggests_and_persists() {
        let mut h = SearchHistory::new();
        assert!(h.record("brightness"));
        assert!(h.record("wifi"));
        assert!(h.record("Brightness")); // moves to front, no dup
        assert_eq!(h.entries(), ["Brightness", "wifi"]);
        assert!(!h.record("   "));
        assert_eq!(h.suggestions("bri", 5), ["Brightness"]);
        assert!(h.suggestions("brightness", 5).is_empty());
        let text = h.to_text();
        assert_eq!(SearchHistory::parse(&text), h);
        // Corrupt lines skipped; order preserved.
        let parsed = SearchHistory::parse("# crabby search history v1\nwifi\n\nbrightness\n");
        assert_eq!(parsed.entries(), ["wifi", "brightness"]);
        assert!(h.remove("WIFI"));
        assert_eq!(h.entries(), ["Brightness"]);
        h.clear();
        assert!(h.is_empty());
        // Bounded.
        for i in 0..(MAX_HISTORY + 10) {
            h.record(&format!("query {i}"));
        }
        assert_eq!(h.entries().len(), MAX_HISTORY);
    }

    #[test]
    fn overlay_selection_wraps_and_activation_records_history() {
        let c = corpus();
        let mut overlay = SearchOverlay::new(SearchHistory::new());
        // Closed overlay: nothing visible, activation refused.
        assert!(overlay.groups(&c, 0).is_empty());
        assert!(overlay.activate(&c, 0).is_none());

        overlay.open();
        overlay.set_query("workspace");
        overlay.set_filter(SearchFilter::Only(ResultKind::Action));
        let count: usize = overlay.groups(&c, 0).iter().map(|g| g.results.len()).sum();
        assert!(count > 1);
        assert_eq!(overlay.move_selection(&c, 0, -1), Some(count - 1));
        assert_eq!(overlay.move_selection(&c, 0, 1), Some(0));
        let intent = overlay.activate(&c, 0).expect("intent");
        assert!(matches!(intent, Intent::RunShellAction { .. }));
        assert!(!overlay.is_open());
        assert_eq!(overlay.history.entries(), ["workspace"]);

        // Typing resets selection; filter cycling wraps.
        overlay.open();
        overlay.set_query("report");
        overlay.move_selection(&c, 1_000_000, 1);
        overlay.set_query("firefox");
        assert_eq!(overlay.selected(), 0);
        overlay.cycle_filter(false);
        assert_eq!(overlay.filter(), SearchFilter::Only(ResultKind::Recent));
        overlay.cycle_filter(true);
        assert_eq!(overlay.filter(), SearchFilter::All);
    }

    #[test]
    fn home_shows_history_and_fresh_recents() {
        let c = corpus();
        let mut history = SearchHistory::new();
        history.record("brightness");
        let mut overlay = SearchOverlay::new(history);
        overlay.open();
        let home = overlay.home(&c, 1_000_000);
        assert_eq!(home.len(), 2);
        assert_eq!(home[0].results[0].title, "brightness");
        assert_eq!(
            home[0].results[0].intent,
            Intent::RunQuery {
                query: "brightness".into()
            }
        );
        assert_eq!(home[1].results[0].id, "doc:1");
        // Re-running a history row does not re-record it.
        let intent = overlay.activate(&c, 1_000_000).expect("intent");
        assert!(matches!(intent, Intent::RunQuery { .. }));
        assert_eq!(overlay.history.entries(), ["brightness"]);
        // Home hides once typing starts.
        overlay.open();
        overlay.set_query("x");
        assert!(overlay.home(&c, 0).is_empty());
    }

    #[test]
    fn builtin_corpus_has_no_host_data() {
        let c = SearchCorpus::builtin();
        assert!(c.installed_apps.is_empty());
        assert!(c.recents.is_empty());
        assert!(!c.settings_rows.is_empty());
        // Suite apps are searchable by keyword.
        let groups = search(&c, "notepad", SearchFilter::Only(ResultKind::App), 0);
        assert!(groups[0]
            .results
            .iter()
            .any(|r| r.id == "crabby-text-editor"));
    }

    #[test]
    fn filter_and_kind_ids_round_trip() {
        for tab in SearchFilter::TABS {
            assert_eq!(SearchFilter::from_id(tab.id()), Some(tab));
        }
        assert_eq!(SearchFilter::from_id("nope"), None);
        for kind in ResultKind::ALL {
            assert_eq!(ResultKind::from_id(kind.id()), Some(kind));
        }
    }

    #[test]
    fn history_save_is_atomic_and_select_clamps() {
        let dir =
            std::env::temp_dir().join(format!("crabby-search-history-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = history_path(&dir);
        let mut history = SearchHistory::new();
        history.record("brightness");
        history.save(&path).unwrap();
        assert_eq!(SearchHistory::load(&path), history);
        history.record("volume");
        history.save(&path).unwrap();
        assert_eq!(
            SearchHistory::load(&path).entries(),
            ["volume", "brightness"]
        );
        let names: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok().map(|e| e.file_name().to_string_lossy().into_owned()))
            .collect();
        assert_eq!(names, ["search-history.txt"], "{names:?}");
        let _ = std::fs::remove_dir_all(&dir);
        // Direct selection clamps to visible rows.
        let c = corpus();
        let mut overlay = SearchOverlay::new(SearchHistory::new());
        overlay.open();
        overlay.set_query("firefox");
        let count = overlay.visible_count(&c, 0);
        assert!(count > 0);
        assert_eq!(overlay.select(&c, 0, 999), Some(count - 1));
        overlay.close();
        assert_eq!(overlay.visible_count(&c, 0), 0);
        assert_eq!(overlay.select(&c, 0, 0), None);
    }

    #[test]
    fn hostile_corpus_duplicates_timestamps_and_subtitles() {
        // Extreme timestamps cannot overflow or fake freshness.
        assert_eq!(frecency_boost(5, i64::MIN, i64::MAX), 0);
        assert_eq!(
            frecency_boost(5, i64::MAX, i64::MIN),
            frecency_boost(5, 0, 0)
        );
        let mut c = SearchCorpus::default();
        c.include_suite_apps = false;
        c.include_actions = false;
        // Same id twice with different scores/titles: one row.
        c.installed_apps = vec![
            InstalledApp {
                id: "dup".into(),
                name: "Report".into(),
                keywords: String::new(),
            },
            InstalledApp {
                id: "dup".into(),
                name: "Quarterly Report Archive".into(),
                keywords: "report".into(),
            },
        ];
        c.recents = vec![RecentItem {
            id: "doc:9".into(),
            title: "Report".into(),
            subtitle: "evil\u{1b}[31m".into(),
            opens: 3,
            last_opened_unix: i64::MIN,
        }];
        let groups = search(&c, "report", SearchFilter::All, 1_000_000);
        let apps = groups.iter().find(|g| g.kind == ResultKind::App).unwrap();
        assert_eq!(apps.total, 1);
        assert_eq!(apps.results.len(), 1);
        assert_eq!(apps.results[0].title, "Report", "best copy kept");
        let recents = groups
            .iter()
            .find(|g| g.kind == ResultKind::Recent)
            .unwrap();
        assert_eq!(recents.results[0].subtitle, "Recent");
        assert!(!recents.results[0].subtitle.contains('\u{1b}'));
    }

    #[test]
    fn history_hash_query_roundtrips_and_parse_is_bounded() {
        let mut h = SearchHistory::new();
        h.record("#crabby");
        h.record("a%23b");
        assert_eq!(SearchHistory::parse(&h.to_text()), h);
        // A planted file with far more lines than the cap
        // still yields a bounded, newest-first history.
        let mut text = String::from("# crabby search history v1\n");
        for i in 0..5000 {
            text.push_str(&format!("query{i}\n"));
        }
        let parsed = SearchHistory::parse(&text);
        assert_eq!(parsed.entries().len(), MAX_HISTORY);
        // File order is most-recent-first: the head survives.
        assert_eq!(parsed.entries()[0], "query0");
    }

    #[test]
    fn settings_hits_capped_and_labels_cleaned() {
        // Caller-supplied settings rows: hits materialized
        // as overlay rows are capped, and a label carrying
        // control characters never reaches the display.
        let (cat, proto) = builtin_settings_rows().into_iter().next().unwrap();
        let mut c = SearchCorpus::default();
        c.include_suite_apps = false;
        c.include_actions = false;
        c.settings_rows = (0..(MAX_SETTING_HITS + 200))
            .map(|i| {
                let mut row = proto.clone();
                row.id = format!("ext.test.row{i}");
                row.label = format!("Brightness {i}");
                row.desc = String::new();
                (cat, row)
            })
            .collect();
        let groups = search(&c, "brightness", SearchFilter::Only(ResultKind::Setting), 0);
        assert_eq!(groups[0].total, MAX_SETTING_HITS);
        // A control-char label drops its row entirely.
        let mut evil = proto;
        evil.id = "ext.test.evil".into();
        evil.label = "Brightness\u{1b}[31m".into();
        evil.desc = String::new();
        c.settings_rows = vec![(cat, evil)];
        let groups = search(&c, "brightness", SearchFilter::Only(ResultKind::Setting), 0);
        assert!(groups.is_empty(), "evil label must not render: {groups:?}");
    }

    #[test]
    fn federation_private_mode_suppresses_recents_and_history() {
        let mut c = corpus();
        c.recents.push(RecentItem {
            id: "path:/tmp/secret-plan.txt".into(),
            title: "secret-plan".into(),
            subtitle: "Desktop".into(),
            opens: 9,
            last_opened_unix: 1_700_000_000,
        });
        let groups = search(&c, "secret", SearchFilter::All, 1_700_000_000);
        assert!(groups.iter().any(|g| g.kind == ResultKind::Recent));
        c.private_mode = true;
        let groups = search(&c, "secret", SearchFilter::All, 1_700_000_000);
        assert!(
            !groups.iter().any(|g| g.kind == ResultKind::Recent),
            "private mode must suppress recents: {groups:?}"
        );
        let mut overlay = SearchOverlay::new(SearchHistory::default());
        overlay.open();
        overlay.set_query("files");
        assert!(overlay.activate(&c, 1_700_000_000).is_some());
        assert!(overlay.history.is_empty(), "private mode records nothing");
        // Cross-source dedup: recent with same id as an app
        // result collapses.
        let mut c2 = corpus();
        c2.private_mode = false;
        if let Some(app) = SUITE_APPS.first() {
            c2.recents.push(RecentItem {
                id: app.id.to_string(),
                title: app.name.to_string(),
                subtitle: "Recently used".into(),
                opens: 3,
                last_opened_unix: 1_700_000_000,
            });
            let groups = search(&c2, app.name, SearchFilter::All, 1_700_000_000);
            let recent_dup = groups
                .iter()
                .filter(|g| g.kind == ResultKind::Recent)
                .flat_map(|g| g.results.iter())
                .any(|r| r.id == app.id);
            assert!(!recent_dup, "app/recent duplicate must collapse");
        }
    }
}

#[cfg(test)]
mod proof11_tests {
    use super::*;
    #[test]
    fn proof11_highlight_ranges_original_indices() {
        // ß folds to ss: ranges must index the original 6-char title.
        assert_eq!(highlight_ranges("Stra\u{df}e", "strasse"), vec![(0, 6)]);
        assert_eq!(highlight_ranges("Stra\u{df}e", "ss"), vec![(4, 5)]);
        assert_eq!(highlight_ranges("Hello", "ell"), vec![(1, 4)]);
    }
}

#[cfg(test)]
mod proof12_tests {
    use super::*;

    #[test]
    fn proof12_history_header_and_selection_extreme_delta() {
        assert!(
            SearchHistory::parse("password hunter2\n")
                .entries()
                .is_empty(),
            "headerless history accepted"
        );
        let c = SearchCorpus::builtin();
        let mut overlay = SearchOverlay::new(SearchHistory::new());
        overlay.open();
        overlay.set_query("workspace");
        let count: usize = overlay.groups(&c, 0).iter().map(|g| g.results.len()).sum();
        assert!(count > 1);
        assert!(
            overlay.move_selection(&c, 0, isize::MIN).is_some(),
            "extreme delta panicked/wrapped"
        );
        assert!(overlay.move_selection(&c, 0, isize::MAX).is_some());
    }
}

#[cfg(test)]
mod chief1541_lane5_tests {
    use super::*;
    #[test]
    fn chief1541_highlight_ranges_address_original_title() {
        // Fold expansions (ß -> ss) must not push highlight
        // ranges past the end of the title or onto the wrong
        // letters: ranges address the original title.
        assert_eq!(highlight_ranges("Straße", "strasse"), vec![(0, 6)]);
        assert_eq!(highlight_ranges("Straße", "sse"), vec![(4, 6)]);
        assert_eq!(highlight_ranges("Æsop", "aesop"), vec![(0, 4)]);
        assert_eq!(highlight_ranges("Œuvre", "oeuvre"), vec![(0, 5)]);
        // Decomposed accents fold like composed ones.
        assert_eq!(highlight_ranges("Cafe\u{301} Menu", "cafe"), vec![(0, 5)]);
        let corpus = SearchCorpus {
            installed_apps: vec![InstalledApp {
                id: "app:resume".into(),
                name: "Re\u{301}sume\u{301} Builder".into(),
                keywords: String::new(),
            }],
            ..SearchCorpus::default()
        };
        let groups = search(&corpus, "resume", SearchFilter::All, 0);
        assert!(
            groups.iter().any(|g| !g.results.is_empty()),
            "decomposed title must be findable: {groups:?}"
        );
    }
}
