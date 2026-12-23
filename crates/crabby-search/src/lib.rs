//! Crabby Search core: a Spotlight-like unified search model
//! over apps, files, settings, actions, calculator and
//! clipboard, with a provider trait, fuzzy ranking, frecency
//! recents/frequents, and a semantic agent API with
//! permissions, audit and undo.
//!
//! Pure Rust, no new dependencies. The GUI binary (`main.rs`)
//! renders the overlay on the shared Crabby UI engine.
//!
//! Honest limits: suite apps/settings/system-actions are
//! catalogs and OS installed apps are enumerated read-only
//! (`installed_apps`: .desktop/.app/Start Menu); executing any
//! of them returns a validated `agent::HostPlan` that the
//! overlay host spawns/opens (sibling/PATH program, gio launch,
//! xdg-open, crabby-shell settings page, loginctl/systemctl
//! system actions) and reports honestly when no program is
//! installed, files are a bounded live scan of a home subset
//! by default or the persistent CrabbyFiles index with
//! operator/content search when opted in (`file_search`,
//! `--index`/`--index-cache`; synchronous at open), index
//! maintenance executes through `index_executor::IndexHost`
//! (native watcher per platform - inotify/ReadDirectoryChangesW/FSEvents - polling fallback, + armed next-run timer, ticked by the
//! overlay loop; `--index-maintain` one-shot), clipboard
//! reads the real Crabby Clipboard store
//! (canonical default location or `--clipboard-store` /
//! `CRABBY_CLIPBOARD_STORE`, `--no-clipboard-store` opts
//! out; read-only, refreshes when the store file changes,
//! sensitive entries excluded), saved searches read/write
//! the saved-searches store (canonical default location or
//! `--saved-searches` / `CRABBY_SEARCH_SAVED_SEARCHES`,
//! `--no-saved-searches` opts out; refreshes when the store
//! file changes, foreign files never overwritten; demo
//! fixture labelled; with no usable per-user data directory
//! both stay honestly not wired; Enter applies the saved
//! query and records the run, Ctrl+S saves, Delete removes
//! with confirmation; see `store_paths`), the global-hotkey chord/overlay model
//! exists (`overlay`) but OS registration is the shell's
//! platform job, and the
//! agent API is a library facade, not a network endpoint.

pub mod agent;
pub mod calc;
pub mod explain;
pub mod federation;
pub mod file_search;
pub mod index_executor;
pub mod index_maintenance;
pub mod installed_apps;
pub mod model;
pub mod overlay;
pub mod overlay_chips;
pub use crabby_suite_ui::png;
pub mod providers;
pub mod query_recovery;
pub mod saved_searches;
pub mod settings_catalog;
pub mod smart_folder;
pub mod store_paths;
pub mod unit_convert;

pub use agent::{
    host_plan, ActionInfo, AgentApi, AgentPermissions, AuditEntry, DiagnosticView, Execution,
    ExplainView, FederationResultView, FederationView, ForgetPlanView, HostPlan,
    IndexMaintenanceView, RelaxationView, ResultView, RootPlanView, SavedSearchView,
    SavedSearchesView, SmartFolderMatchView, SmartFolderView, SuggestionView, MAX_EXPLAIN_RESULTS,
};
pub use explain::{
    explain_query, facet_counts, group_results, page_results, suggest_corrections,
    QueryExplanation, ResultGroup, ResultPage, Suggestion,
};
pub use federation::{
    candidates_from_search_items, plan_federation, plan_forget, sanitize_label, sanitize_query,
    Candidate as FederationCandidate, Caps as FederationCaps, FederationPlan, ForgetPlan,
    ForgetScope, ForgetStep, NavKey, NavState, PlannedResult, PrivacyPolicy, SanitizedQuery,
    Source as FederationSource, SourceGroup as FederationGroup, SuppressReason, Tier,
};
pub use file_search::{
    overlay_index_options, FileSearchHit, IndexOpenReport, IndexSource, IndexedFilesProvider,
    SavedSearch, SavedSearchError, SavedSearchStore,
};
pub use index_maintenance::{
    assess_index_health, exclusion_for, pattern_matches, plan_index_maintenance, HealthGrade,
    IndexHealth, MaintenanceConditions, MaintenancePlan, MaintenancePolicy, RootAction, RootKind,
    RootPlan, RootState,
};
pub use installed_apps::{
    default_app_dirs, exec_program_name, parse_desktop_entry, parse_info_plist,
    scan_installed_apps, InstalledApp, InstalledAppsProvider, InstalledAppsReport,
};
pub use model::{
    fuzzy_score, human_size, parse_query, relative_time, score_item, tokenize_query, Category,
    Engine, History, ItemAction, ParsedQuery, Preview, Provider, QueryToken, ScoredItem,
    SearchItem, SourceStatus, MAX_CANDIDATES, MAX_HISTORY_ENTRIES, MAX_ITEM_ID_CHARS,
    MAX_ITEM_TITLE_CHARS, MAX_QUERY_TOKENS, MAX_SEARCH_QUERY_CHARS,
};
pub use overlay::{
    empty_state_message, hotkey_conflict, sanitize_query_text, EscapeResult, HotkeyChord,
    OverlayState, ProviderHealth, RecentQueries, MAX_PROVIDERS, MAX_PROVIDER_LABEL_CHARS,
};
pub use overlay_chips::{
    build_overlay_chips, facet_chip_labels, ChipAction, ChipTone, OverlayChip, OverlayChips,
    MAX_DIAGNOSTIC_CHIPS, MAX_EXPLANATION_CHIPS, MAX_RECOVERY_CHIPS,
};
pub use png::{encode_png_argb, encode_png_rgba};
pub use providers::{
    conversion_item, conversion_item_from_id, demo_providers, demo_providers_with_saved,
    live_providers, live_providers_indexed, live_providers_indexed_with_clipboard,
    live_providers_indexed_with_clipboard_and_saved, live_providers_with_clipboard,
    live_providers_with_clipboard_and_saved, ClipboardProvider, FilesProvider,
    UnitConversionProvider,
};
pub use query_recovery::{
    diagnose_query, plan_relaxations, recovery_report, DiagnosticKind, QueryDiagnostic,
    RecoveryReport, Relaxation, RelaxationKind, Severity, KNOWN_OPERATORS,
};
pub use saved_searches::{saved_item_id, AppliedSavedSearch, SavedSearches, SavedSearchesProvider};
pub use settings_catalog::{
    is_openable_settings_page, settings_page, SettingsBackend, SettingsPage, LEGACY_SETTINGS_SLUGS,
    SETTINGS_PAGES,
};
pub use smart_folder::{
    evaluate_smart_folder, preset_smart_folders, smart_folder_from_text, smart_folder_to_text,
    validate_smart_folder, Criterion, FileEntry, FileKind, MatchMode, SmartFolder,
    SmartFolderResult, SmartMatch, SmartSort,
};
pub use store_paths::{
    default_clipboard_store_path, default_clipboard_store_path_from, default_saved_searches_path,
    default_saved_searches_path_from, resolve_clipboard_store_path,
    resolve_clipboard_store_path_from, resolve_saved_searches_path,
    resolve_saved_searches_path_from, CLIPBOARD_STORE_ENV, SAVED_SEARCHES_ENV,
};

/// Wall-clock Unix seconds.
pub fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Seeded history for demo/render mode so Recents/Frequents
/// are visible and labelled as demo.
pub fn demo_history(now: i64) -> History {
    let mut h = History::default();
    for (id, uses, age_secs) in [
        ("apps:terminal", 14, 1_800),
        ("apps:files", 22, 7_200),
        ("files:~/Documents/Quarterly report.pdf", 6, 86_400),
        ("settings:personalization.theme", 4, 2 * 86_400),
        ("apps:calculator", 9, 3 * 86_400),
        ("actions:theme-glass", 3, 4 * 86_400),
    ] {
        for _ in 0..uses {
            h.record(id, now - age_secs);
        }
    }
    h
}
