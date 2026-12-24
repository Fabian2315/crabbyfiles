//! Semantic agent API: a UI-free facade over the search
//! engine, following the suite pattern (crabby-clipboard /
//! crabby-services): explicit permissions, confirmation for
//! destructive actions, an audit entry for every execute
//! attempt, and undo where the action is reversible.
//!
//! Honesty rules enforced here, not just documented:
//! - Executing a catalog item (app/setting/system action/file
//!   open) returns a validated [`HostPlan`] for the overlay
//!   host to perform, with `wired: false` from the library
//!   itself; it never claims the thing happened until the
//!   host spawns/opens it and reports back.
//! - Clipboard results are excluded unless the caller holds
//!   `can_read_clipboard`; sensitive-looking entries stay
//!   masked even then unless `can_read_sensitive`.
//! - Saved searches (`list_saved_searches` /
//!   `save_saved_search` / `delete_saved_search`) operate on
//!   the shared store handle the host wired in; without one
//!   they refuse as not wired. Save/delete need
//!   `can_execute` plus confirmation, are undoable, and
//!   audit counts only — never the saved query text.
//! - Library facade only, not a network endpoint.
//! - Session bounds: a shared `SessionQuota` (request/mutation
//!   caps + grant expiry, `crabby-agent-types`) is enforced on
//!   query/execute/undo, query text and result limits are
//!   capped, and the in-memory audit ring is bounded — a
//!   runaway caller cannot loop or grow state without limit.

use crabby_agent_types::SessionQuota;

use crate::explain::{
    explain_query as explain_model_query, facet_counts, group_results, suggest_corrections,
};
use crate::federation::{
    candidates_from_search_items, plan_federation, plan_forget, sanitize_query, Caps, ForgetScope,
    PrivacyPolicy, Source,
};
use crate::index_maintenance::{
    assess_index_health, plan_index_maintenance, MaintenanceConditions, MaintenancePolicy,
    RootState,
};
use crate::model::{Category, Engine, ItemAction, ScoredItem, SourceStatus};
use crate::query_recovery::{recovery_report, Severity};
use crate::smart_folder::{
    evaluate_smart_folder, preset_smart_folders, validate_smart_folder, FileEntry, SmartFolder,
};

/// Bounds enforced regardless of host configuration.
pub const MAX_QUERY_CHARS: usize = 512;
pub const MAX_QUERY_LIMIT: usize = 100;
pub const MAX_EXECUTE_ID_CHARS: usize = 1_024;
pub const MAX_AUDIT_ENTRIES: usize = 10_000;
pub const MAX_UNDO_ENTRIES: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct AgentPermissions {
    pub can_query: bool,
    pub can_execute: bool,
    pub can_read_clipboard: bool,
    pub can_read_sensitive: bool,
    pub require_confirmation: bool,
}

impl Default for AgentPermissions {
    fn default() -> Self {
        Self {
            can_query: true,
            can_execute: false,
            can_read_clipboard: false,
            can_read_sensitive: false,
            require_confirmation: true,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct AuditEntry {
    pub at_unix: i64,
    pub action: String,
    pub detail: String,
    pub ok: bool,
    pub undo_note: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ActionInfo {
    pub name: &'static str,
    pub description: &'static str,
    pub allowed: bool,
    pub requires_confirmation: bool,
    pub reason: String,
}

/// What an agent sees of a result. Clipboard text is masked
/// unless permitted; `status` carries the honest source label.
#[derive(Clone, Debug, PartialEq)]
pub struct ResultView {
    pub id: String,
    pub title: String,
    pub subtitle: String,
    pub category: String,
    pub provider: String,
    pub status: String,
    pub score: i32,
    pub verb: String,
    pub wired: bool,
    /// Enter yields a validated host plan the host performs
    /// (launch/open/settings/system action).
    pub host_plan: bool,
    pub destructive: bool,
}

/// A host-executable plan for an action the library itself
/// must not perform (spawning apps, opening paths, system
/// actions). The overlay host executes it; a library caller
/// that ignores it has honestly done nothing (`wired: false`
/// until the host reports success).
#[derive(Clone, Debug, PartialEq)]
pub enum HostPlan {
    /// Try each argv in order until one spawns.
    SpawnChain {
        description: String,
        argv_chain: Vec<Vec<String>>,
    },
    /// Permanently delete the contents of the trash dirs
    /// (destructive; confirmation already gated upstream).
    EmptyTrash { dirs: Vec<String> },
    /// Create the first free `New Folder` name under `parent`.
    CreateFolder { parent: String },
}

impl HostPlan {
    pub fn describe(&self) -> String {
        match self {
            HostPlan::SpawnChain { description, .. } => description.clone(),
            HostPlan::EmptyTrash { .. } => "Empty the trash".into(),
            HostPlan::CreateFolder { parent } => format!("Create a new folder in {parent}"),
        }
    }
}

/// Settings pages the shell resolver accepts: every mirrored
/// core page id plus the legacy category slugs
/// (`crate::settings_catalog`); a page outside that catalog is
/// not one this overlay may ask Shell to open.
/// Suite catalog id -> installed binary. `files` is the one
/// whose binary is not `crabby-<id>`; anything outside this
/// table is not a suite app and never reaches argv.
const SUITE_PROGRAMS: &[(&str, &str)] = &[
    ("files", "crabbyfiles"),
    ("terminal", "crabby-terminal"),
    ("text-editor", "crabby-text-editor"),
    ("calculator", "crabby-calculator"),
    ("clipboard", "crabby-clipboard"),
    ("notes", "crabby-notes"),
    ("calendar", "crabby-calendar"),
    ("clock", "crabby-clock"),
    ("paint", "crabby-paint"),
    ("image-viewer", "crabby-image-viewer"),
    ("media", "crabby-media"),
    ("browser", "crabby-browser"),
    ("mail", "crabby-mail"),
    ("pdf", "crabby-pdf"),
    ("archive", "crabby-archive"),
    ("backup", "crabby-backup"),
    ("task-manager", "crabby-task-manager"),
    ("store", "crabby-store"),
    ("security", "crabby-security"),
    ("shell", "crabby-shell"),
];

/// Absolute paths only (POSIX, Windows drive, UNC): the scan/
/// index/enumeration only ever produce absolute paths, so a
/// relative or `~` path is fixture or hostile data.
fn valid_absolute_path(s: &str) -> bool {
    if s.is_empty() || s.len() > 4096 || s.chars().any(|c| c.is_control()) {
        return false;
    }
    let b = s.as_bytes();
    s.starts_with('/')
        || s.starts_with("\\\\")
        || (b.len() >= 3
            && b[0].is_ascii_alphabetic()
            && b[1] == b':'
            && (b[2] == b'\\' || b[2] == b'/'))
}

fn valid_program(s: &str) -> bool {
    // Bare program name only: no path, no flag-shaped or
    // dot-segment argv[0].
    !s.is_empty()
        && s.len() <= 128
        && !s.starts_with(['-', '.'])
        && !s.contains(['/', '\\'])
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+'))
}

fn valid_home(home: &str) -> bool {
    valid_absolute_path(home) && !home.split(['/', '\\']).any(|seg| seg == "..")
}

/// Build the host plan for an item action. `meta` is the
/// item preview metadata (installed apps carry Program/Entry).
/// `home` anchors trash/new-folder/terminal. Returns `None`
/// for actions the library handles itself or refuses.
pub fn host_plan(action: &ItemAction, meta: &[(String, String)], home: &str) -> Option<HostPlan> {
    let argv = |parts: &[&str]| parts.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let meta_get = |key: &str| meta.iter().find(|(k, _)| k == key).map(|(_, v)| v.clone());
    match action {
        ItemAction::LaunchApp(id) => {
            // Installed app: prefer its desktop entry via
            // gio/gtk-launch, else spawn the bare program.
            if let Some(entry) = meta_get("Entry") {
                if entry.ends_with(".desktop")
                    && valid_absolute_path(&entry)
                    && !entry.split(['/', '\\']).any(|seg| seg == "..")
                {
                    let mut chain = vec![vec!["gio".into(), "launch".into(), entry]];
                    if let Some(program) = meta_get("Program").filter(|p| valid_program(p)) {
                        chain.push(vec![program]);
                    }
                    return Some(HostPlan::SpawnChain {
                        description: format!("Launch {id}"),
                        argv_chain: chain,
                    });
                }
            }
            if let Some(program) = meta_get("Program").filter(|p| valid_program(p)) {
                return Some(HostPlan::SpawnChain {
                    description: format!("Launch {id} ({program})"),
                    argv_chain: vec![vec![program]],
                });
            }
            // Suite catalog id -> installed binary (allowlist;
            // `files` launches `crabbyfiles`, not `crabby-files`).
            if let Some((_, program)) = SUITE_PROGRAMS.iter().find(|(suite_id, _)| suite_id == id) {
                return Some(HostPlan::SpawnChain {
                    description: format!("Launch Crabby app {id}"),
                    argv_chain: vec![vec![program.to_string()]],
                });
            }
            None
        }
        ItemAction::OpenPath(path) => {
            if !valid_absolute_path(path) {
                return None;
            }
            // Folders open in CrabbyFiles; files open in their
            // default app, with CrabbyFiles --select as the
            // suite-native fallback.
            let is_folder = meta_get("Kind").as_deref() == Some("Folder");
            let argv_chain = if is_folder {
                vec![
                    vec!["crabbyfiles".into(), path.clone()],
                    vec!["xdg-open".into(), path.clone()],
                    vec!["gio".into(), "open".into(), path.clone()],
                    vec!["open".into(), path.clone()],
                ]
            } else {
                vec![
                    vec!["xdg-open".into(), path.clone()],
                    vec!["gio".into(), "open".into(), path.clone()],
                    vec!["open".into(), path.clone()],
                    vec!["crabbyfiles".into(), format!("--select={path}")],
                ]
            };
            Some(HostPlan::SpawnChain {
                description: format!("Open {path}"),
                argv_chain,
            })
        }
        ItemAction::OpenSetting(slug) => {
            if !crate::settings_catalog::is_openable_settings_page(slug) {
                return None;
            }
            Some(HostPlan::SpawnChain {
                description: format!("Open Settings page {slug}"),
                argv_chain: vec![vec![
                    "crabby-shell".into(),
                    format!("--open-settings=crabby-settings://{slug}"),
                ]],
            })
        }
        ItemAction::RunAction(id) => match id.as_str() {
            "lock-screen" => Some(HostPlan::SpawnChain {
                description: "Lock the screen".into(),
                argv_chain: vec![
                    argv(&["loginctl", "lock-session"]),
                    argv(&["xdg-screensaver", "lock"]),
                ],
            }),
            "sleep" => Some(HostPlan::SpawnChain {
                description: "Suspend the system".into(),
                argv_chain: vec![argv(&["systemctl", "suspend"])],
            }),
            "restart" => Some(HostPlan::SpawnChain {
                description: "Restart the system".into(),
                argv_chain: vec![argv(&["systemctl", "reboot"])],
            }),
            "shut-down" => Some(HostPlan::SpawnChain {
                description: "Shut down the system".into(),
                argv_chain: vec![argv(&["systemctl", "poweroff"])],
            }),
            "screenshot" => {
                if !valid_home(home) {
                    return None;
                }
                let shot = format!("{home}/Pictures/crabby-screenshot.png");
                Some(HostPlan::SpawnChain {
                    description: "Take a screenshot to ~/Pictures/crabby-screenshot.png".into(),
                    argv_chain: vec![
                        vec!["grim".into(), shot.clone()],
                        vec!["scrot".into(), shot.clone()],
                        vec!["import".into(), "-window".into(), "root".into(), shot],
                    ],
                })
            }
            "open-terminal-here" => Some(HostPlan::SpawnChain {
                description: "Open a terminal".into(),
                argv_chain: vec![
                    vec!["crabby-terminal".into()],
                    vec!["xterm".into()],
                    vec!["gnome-terminal".into()],
                    vec!["konsole".into()],
                    vec!["alacritty".into()],
                    vec!["kitty".into()],
                    vec!["foot".into()],
                ],
            }),
            "empty-trash" if valid_home(home) => Some(HostPlan::EmptyTrash {
                dirs: vec![
                    format!("{home}/.local/share/Trash/files"),
                    format!("{home}/.local/share/Trash/info"),
                ],
            }),
            "new-folder" if valid_home(home) => Some(HostPlan::CreateFolder {
                parent: home.to_string(),
            }),
            _ => None,
        },
        ItemAction::CopyText(_) | ItemAction::ApplySavedSearch(_) | ItemAction::Info => None,
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Execution {
    pub id: String,
    /// True only when the action really happened.
    pub wired: bool,
    pub message: String,
    /// Text the host should put on the clipboard, if any.
    pub copy_text: Option<String>,
    /// Theme the host should switch to, if any.
    pub theme: Option<String>,
    /// Query the host should put in the search field, if any
    /// (applying a saved search). Applying it executes
    /// nothing by itself; the host re-runs the search.
    pub apply_query: Option<String>,
    pub undoable: bool,
    /// Host-executable plan (launch/open/system action), if
    /// any. The library never spawns; the host does.
    pub host_plan: Option<HostPlan>,
}

/// Leap-12 federation plan as an agent may see it: ranked
/// rows the planner itself returned, suppression counts only
/// for private/opted-out candidates (never their titles), and
/// the local-only history recording decision.
#[derive(Clone, Debug, PartialEq)]
pub struct FederationResultView {
    pub source: String,
    pub id: String,
    pub title: String,
    pub subtitle: String,
    pub score: i32,
    pub tier: String,
    pub pinned: bool,
    pub merged_sources: Vec<String>,
    pub accessibility_label: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct FederationView {
    pub query: String,
    pub query_truncated: bool,
    pub query_stripped: usize,
    pub results: Vec<FederationResultView>,
    pub duplicates_removed: usize,
    pub suppressed_private: usize,
    pub suppressed_by_policy: usize,
    pub record_query: bool,
    pub record_selection: bool,
}

/// Clear/forget plan view: step labels and a history entry
/// count only; history contents are never exposed.
#[derive(Clone, Debug, PartialEq)]
pub struct ForgetPlanView {
    pub steps: Vec<String>,
    pub requires_confirmation: bool,
    pub local_only: bool,
    pub history_entries: usize,
    pub reason: String,
}

/// Leap-13 index-maintenance plan as an agent may see it:
/// per-root action/reason/estimates over caller-supplied
/// root statistics. The facade walks no filesystem, opens
/// no index, and deletes nothing; labels are the caller's
/// own root labels echoed back.
#[derive(Clone, Debug, PartialEq)]
pub struct RootPlanView {
    pub label: String,
    pub kind: String,
    pub action: String,
    pub priority: i64,
    pub estimated_files: u64,
    pub estimated_ms: u64,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct IndexMaintenanceView {
    pub roots: Vec<RootPlanView>,
    pub health_score: u32,
    pub health_grade: String,
    pub health_notes: Vec<String>,
    pub warnings: Vec<String>,
    pub planned_files: u64,
    pub planned_estimated_ms: u64,
    pub next_run_at: Option<i64>,
}

/// Leap-14 smart-folder evaluation as an agent may see it:
/// matches over caller-supplied entries with the criteria
/// each match satisfied. The facade walks no filesystem and
/// creates no folder; paths echoed are the caller's own.
#[derive(Clone, Debug, PartialEq)]
pub struct SmartFolderMatchView {
    pub path: String,
    pub name: String,
    pub kind: String,
    pub size_bytes: u64,
    pub modified_unix: i64,
    pub matched: Vec<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct SmartFolderView {
    pub valid: bool,
    pub errors: Vec<String>,
    pub matches: Vec<SmartFolderMatchView>,
    pub matched_total: usize,
    pub scanned: usize,
    pub truncated_entries: usize,
    pub invalid_entries: usize,
    pub counts_by_kind: Vec<(String, usize)>,
    pub total_size_bytes: u64,
    pub summary: String,
}

/// One query diagnostic as an agent may see it: the caller's
/// own token echoed back sanitised, plus the rewritten fix
/// when the recovery model has an obvious one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiagnosticView {
    pub kind: String,
    pub severity: String,
    pub token: String,
    pub message: String,
    pub fix: Option<String>,
}

/// One zero-result widening rewrite. Built only from the
/// caller's own tokens; running it is the caller's choice.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelaxationView {
    pub label: String,
    pub query: String,
    pub changed: Vec<String>,
}

/// One typo correction. The correction word comes only from
/// a title the caller is permitted to see (see
/// [`AgentApi::explain_query`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SuggestionView {
    pub query: String,
    pub mistyped: String,
    pub correction: String,
    pub distance: usize,
}

/// Query explanation + recovery as an agent may see it:
/// how the query parses, facet/group counts over the results
/// the caller is permitted to see, diagnostics always, and
/// relaxations + typo suggestions only on zero visible
/// results. Counts are over at most
/// [`MAX_EXPLAIN_RESULTS`] visible results;
/// `results_capped` says when that bound was hit, so a
/// capped count is never presented as a total.
#[derive(Clone, Debug, PartialEq)]
pub struct ExplainView {
    pub summary: String,
    pub scope: Option<String>,
    pub terms: Vec<String>,
    pub phrases: Vec<String>,
    pub exclusions: Vec<String>,
    pub operators: Vec<(String, String)>,
    pub is_browse: bool,
    pub conversion: Option<String>,
    pub result_count: usize,
    pub results_capped: bool,
    /// (category label, visible count), every category,
    /// zeros included. Clipboard is 0 without
    /// `can_read_clipboard`, never its real count.
    pub facets: Vec<(String, usize)>,
    /// (category label, visible count, top score) in the
    /// grouped order the overlay sections would use.
    pub groups: Vec<(String, usize, Option<i32>)>,
    pub diagnostics: Vec<DiagnosticView>,
    pub relaxations: Vec<RelaxationView>,
    pub suggestions: Vec<SuggestionView>,
    pub recovery_summary: String,
}

/// One saved search as an agent may see it. The query is
/// the user's own saved text, returned only to a caller
/// holding `can_query` (and masked by the sensitive rules
/// on the query path when it looks like a credential).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SavedSearchView {
    pub name: String,
    pub query: String,
    pub created_unix: i64,
    pub last_run_unix: i64,
    pub run_count: u32,
}

/// Saved-searches store as an agent may see it: honest
/// status/note plus the entries, most recently run first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SavedSearchesView {
    pub status: String,
    pub note: String,
    pub searches: Vec<SavedSearchView>,
}

/// Visible results the explain verb counts over. Deeper than
/// a query page so facets are meaningful, still bounded.
pub const MAX_EXPLAIN_RESULTS: usize = 1_000;

enum Undo {
    RestoreHistory(crate::model::History),
    RestoreSavedSearches(
        crate::saved_searches::SavedSearches,
        crate::file_search::SavedSearchStore,
    ),
}

pub struct AgentApi {
    pub engine: Engine,
    pub permissions: AgentPermissions,
    /// Shared saved-searches store, when the host wired one
    /// (same handle the provider renders). `None` = the
    /// saved-search verbs refuse as not wired.
    saved: Option<crate::saved_searches::SavedSearches>,
    quota: SessionQuota,
    requests_done: u64,
    mutations_done: u64,
    audit: Vec<AuditEntry>,
    undo_stack: Vec<Undo>,
}

impl AgentApi {
    pub fn new(engine: Engine, permissions: AgentPermissions) -> Self {
        Self {
            engine,
            permissions,
            saved: None,
            quota: SessionQuota::default(),
            requests_done: 0,
            mutations_done: 0,
            audit: Vec::new(),
            undo_stack: Vec::new(),
        }
    }

    /// Tighten (or, with `SessionQuota::unlimited`, explicitly
    /// lift) the session caps. Host-only: an agent argument can
    /// never reach this.
    pub fn with_quota(mut self, quota: SessionQuota) -> Self {
        self.quota = quota;
        self
    }

    pub fn quota(&self) -> SessionQuota {
        self.quota
    }

    /// Wire the shared saved-searches store (the same handle
    /// given to the provider assembly). Host-only, like
    /// `with_quota`: an agent argument can never reach this.
    pub fn with_saved_searches(mut self, saved: crate::saved_searches::SavedSearches) -> Self {
        self.saved = Some(saved);
        self
    }

    pub fn saved_searches(&self) -> Option<crate::saved_searches::SavedSearches> {
        self.saved.clone()
    }

    /// Charge one request against the quota. Refusals still
    /// charge a request (probing the cap is not free), matching
    /// the core file facade.
    fn charge(&mut self, mutating: bool, now: i64) -> Result<(), String> {
        let verdict = self
            .quota
            .check(self.requests_done, self.mutations_done, mutating, now);
        self.requests_done = self.requests_done.saturating_add(1);
        if mutating && verdict.is_ok() {
            self.mutations_done = self.mutations_done.saturating_add(1);
        }
        verdict.map_err(|e| e.to_string())
    }

    fn log(&mut self, now: i64, action: &str, detail: String, ok: bool, undo: &str) {
        // Audit details carry caller-supplied ids: strip
        // control characters so an id cannot forge log lines,
        // and bound the length.
        let detail: String = detail
            .chars()
            .map(|c| {
                if c.is_control() || crate::model::is_format_char(c) {
                    ' '
                } else {
                    c
                }
            })
            .take(512)
            .collect();
        if self.audit.len() >= MAX_AUDIT_ENTRIES {
            // Bounded ring: oldest dropped, never unbounded growth.
            self.audit.drain(..self.audit.len() - MAX_AUDIT_ENTRIES + 1);
        }
        self.audit.push(AuditEntry {
            at_unix: now,
            action: action.to_string(),
            detail,
            ok,
            undo_note: undo.to_string(),
        });
    }

    fn view(&self, scored: &ScoredItem) -> ResultView {
        let item = &scored.item;
        // Any sensitive item is masked, not only clipboard
        // ones, and the subtitle is masked with the title:
        // subtitles carry paths and previews that can leak
        // exactly what the title mask was hiding.
        let mask = item.sensitive && !self.permissions.can_read_sensitive;
        ResultView {
            // Ids can be path-bearing (files:/…/credentials.json):
            // mask them with the title, or the mask leaks.
            id: if mask {
                "sensitive:hidden".into()
            } else {
                item.id.clone()
            },
            title: if mask {
                "Sensitive entry (hidden)".into()
            } else {
                item.title.clone()
            },
            subtitle: if mask {
                "Hidden without the sensitive-content permission".into()
            } else {
                item.subtitle.clone()
            },
            category: item.category.singular().to_string(),
            provider: item.provider.clone(),
            status: item.status.label().to_string(),
            score: scored.score,
            verb: item.action.verb().to_string(),
            wired: item.action.is_wired(),
            host_plan: host_plan(
                &item.action,
                &item.preview.meta,
                &std::env::var("HOME").unwrap_or_default(),
            )
            .is_some(),
            destructive: item.action.is_destructive(),
        }
    }

    /// Ranked query. Clipboard results are withheld entirely
    /// without `can_read_clipboard`.
    pub fn query(&mut self, text: &str, limit: usize, now: i64) -> Result<Vec<ResultView>, String> {
        self.charge(false, now)?;
        if !self.permissions.can_query {
            return Err("permission denied: agent may not query search".into());
        }
        if text.chars().count() > MAX_QUERY_CHARS {
            return Err(format!(
                "invalid input: query exceeds {MAX_QUERY_CHARS} characters"
            ));
        }
        let limit = limit.clamp(1, MAX_QUERY_LIMIT);
        // Filtering clipboard out after a shallow search
        // starved non-clipboard results below a wall of
        // clipboard hits; search deeper when filtering.
        let depth = if self.permissions.can_read_clipboard {
            limit
        } else {
            1_000
        };
        Ok(self
            .engine
            .search(text, None, depth, now)
            .iter()
            .filter(|r| {
                self.permissions.can_read_clipboard || r.item.category != Category::Clipboard
            })
            .take(limit)
            .map(|r| self.view(r))
            .collect())
    }

    pub fn providers(&self) -> Vec<(String, String, String)> {
        self.engine
            .provider_notes()
            .into_iter()
            .map(|(label, status, note)| (label, status.label().to_string(), note))
            .collect()
    }

    pub fn actions(&self) -> Vec<ActionInfo> {
        let exec_reason = if !self.permissions.can_execute {
            "permission denied: agent is query-only".to_string()
        } else if self.permissions.require_confirmation {
            "allowed; destructive actions need confirmation".to_string()
        } else {
            "allowed".to_string()
        };
        vec![
            ActionInfo {
                name: "query",
                description:
                    "Ranked search across providers (clipboard withheld without permission)",
                allowed: self.permissions.can_query,
                requires_confirmation: false,
                reason: if self.permissions.can_query {
                    "allowed".into()
                } else {
                    "permission denied".into()
                },
            },
            ActionInfo {
                name: "execute",
                description: "Execute a result by id; catalog items report wired=false",
                allowed: self.permissions.can_execute,
                requires_confirmation: self.permissions.require_confirmation,
                reason: exec_reason,
            },
            ActionInfo {
                name: "undo",
                description: "Undo the last reversible execution (e.g. clear recents)",
                allowed: self.permissions.can_execute,
                requires_confirmation: false,
                reason: if self.permissions.can_execute {
                    "allowed when an undoable action exists".into()
                } else {
                    "permission denied: agent is query-only".into()
                },
            },
            ActionInfo {
                name: "explain_query",
                description: "Explain how a query parses, with facet/group counts over visible results, operator diagnostics, and zero-result relaxations + typo suggestions (clipboard withheld and sensitive titles never used as suggestion sources without permission)",
                allowed: self.permissions.can_query,
                requires_confirmation: false,
                reason: if self.permissions.can_query {
                    "allowed".into()
                } else {
                    "permission denied".into()
                },
            },
            ActionInfo {
                name: "federation_plan",
                description: "Leap-12 Start/search federation plan: tiered ranking over apps/files/settings/commands/recent with privacy gates (clipboard and private items excluded, counts only)",
                allowed: self.permissions.can_query,
                requires_confirmation: false,
                reason: if self.permissions.can_query {
                    "allowed".into()
                } else {
                    "permission denied".into()
                },
            },
            ActionInfo {
                name: "plan_history_forget",
                description: "Plan clearing/forgetting local search history (steps and counts only, deletes nothing, exposes no history contents)",
                allowed: self.permissions.can_query,
                requires_confirmation: false,
                reason: if self.permissions.can_query {
                    "allowed".into()
                } else {
                    "permission denied".into()
                },
            },
            ActionInfo {
                name: "plan_index_maintenance",
                description: "Leap-13 index maintenance plan over caller-supplied root statistics: staleness/health scoring, incremental vs full-rebuild, privacy-exclusion purge first, battery/disk/budget deferrals (plans only, walks and deletes nothing)",
                allowed: self.permissions.can_query,
                requires_confirmation: false,
                reason: if self.permissions.can_query {
                    "allowed".into()
                } else {
                    "permission denied".into()
                },
            },
            ActionInfo {
                name: "evaluate_smart_folder",
                description: "Leap-14 smart-folder evaluation over caller-supplied file entries: typed criteria (kind/extension/size/dates/path/tags/hidden/content excerpt), per-match explanation, fail-closed on an invalid folder (walks and creates nothing)",
                allowed: self.permissions.can_query,
                requires_confirmation: false,
                reason: if self.permissions.can_query {
                    "allowed".into()
                } else {
                    "permission denied".into()
                },
            },
            ActionInfo {
                name: "list_smart_folder_presets",
                description: "Leap-14 built-in smart-folder presets (names, descriptions, criteria labels)",
                allowed: self.permissions.can_query,
                requires_confirmation: false,
                reason: if self.permissions.can_query {
                    "allowed".into()
                } else {
                    "permission denied".into()
                },
            },
            ActionInfo {
                name: "validate_smart_folder",
                description: "Validate a smart-folder definition (all problems at once, changes nothing)",
                allowed: self.permissions.can_query,
                requires_confirmation: false,
                reason: if self.permissions.can_query {
                    "allowed".into()
                } else {
                    "permission denied".into()
                },
            },
            ActionInfo {
                name: "assess_index_health",
                description: "Leap-13 index health score/grade over caller-supplied root statistics (counts only)",
                allowed: self.permissions.can_query,
                requires_confirmation: false,
                reason: if self.permissions.can_query {
                    "allowed".into()
                } else {
                    "permission denied".into()
                },
            },
            ActionInfo {
                name: "list_saved_searches",
                description: "List saved searches (name, query, run history) from the wired store; refuses when no store is wired",
                allowed: self.permissions.can_query && self.saved.is_some(),
                requires_confirmation: false,
                reason: if !self.permissions.can_query {
                    "permission denied".into()
                } else if self.saved.is_none() {
                    "not wired: no saved-searches store".into()
                } else {
                    "allowed".into()
                },
            },
            ActionInfo {
                name: "save_saved_search",
                description: "Save or replace a named search query in the wired store (undoable; audit carries counts only, never the query)",
                allowed: self.permissions.can_execute && self.saved.is_some(),
                requires_confirmation: self.permissions.require_confirmation,
                reason: if !self.permissions.can_execute {
                    "permission denied: agent is query-only".into()
                } else if self.saved.is_none() {
                    "not wired: no saved-searches store".into()
                } else {
                    "allowed".into()
                },
            },
            ActionInfo {
                name: "delete_saved_search",
                description: "Delete a saved search by name from the wired store (undoable; audit carries counts only)",
                allowed: self.permissions.can_execute && self.saved.is_some(),
                requires_confirmation: self.permissions.require_confirmation,
                reason: if !self.permissions.can_execute {
                    "permission denied: agent is query-only".into()
                } else if self.saved.is_none() {
                    "not wired: no saved-searches store".into()
                } else {
                    "allowed".into()
                },
            },
        ]
    }

    /// Explain a query and, on zero visible results, plan its
    /// recovery. Read-only: runs the same ranked search as
    /// [`AgentApi::query`] for counts, records no history,
    /// executes nothing.
    ///
    /// Permission rules match `query`, with one addition for
    /// the suggestion vocabulary: a correction word is drawn
    /// only from titles the caller may already see.
    /// Clipboard titles need `can_read_clipboard`; sensitive
    /// titles need `can_read_sensitive` even then. Without
    /// those, a mistyped query near a clipboard/sensitive
    /// word simply gets no suggestion for it, and facet
    /// counts never reveal how many clipboard items matched.
    pub fn explain_query(&mut self, text: &str, now: i64) -> Result<ExplainView, String> {
        self.charge(false, now)?;
        if !self.permissions.can_query {
            return Err("permission denied: agent may not query search".into());
        }
        if text.chars().count() > MAX_QUERY_CHARS {
            return Err(format!(
                "invalid input: query exceeds {MAX_QUERY_CHARS} characters"
            ));
        }
        let explanation = explain_model_query(text);
        // Search one past the cap (or, when clipboard is
        // withheld, to the candidate cap) so `results_capped`
        // is exact and a wall of withheld clipboard hits can
        // never fake a zero-result recovery.
        let depth = if self.permissions.can_read_clipboard {
            MAX_EXPLAIN_RESULTS + 1
        } else {
            crate::model::MAX_CANDIDATES
        };
        let mut visible: Vec<ScoredItem> = self
            .engine
            .search(text, None, depth, now)
            .into_iter()
            .filter(|r| {
                self.permissions.can_read_clipboard || r.item.category != Category::Clipboard
            })
            .collect();
        let results_capped = visible.len() > MAX_EXPLAIN_RESULTS;
        visible.truncate(MAX_EXPLAIN_RESULTS);
        let result_count = visible.len();
        let facets = facet_counts(&visible)
            .into_iter()
            .map(|(cat, n)| (cat.label().to_string(), n))
            .collect();
        let groups = group_results(visible)
            .into_iter()
            .map(|g| (g.label().to_string(), g.items.len(), g.top_score()))
            .collect();
        let recovery = recovery_report(text, result_count);
        let suggestions = if result_count == 0 && !explanation.is_browse {
            let titles: Vec<String> = self
                .engine
                .candidate_items(explanation.scope)
                .into_iter()
                .filter(|item| {
                    (self.permissions.can_read_clipboard || item.category != Category::Clipboard)
                        && (self.permissions.can_read_sensitive || !item.sensitive)
                })
                .map(|item| item.title)
                .collect();
            let refs: Vec<&str> = titles.iter().map(String::as_str).collect();
            suggest_corrections(text, &refs)
                .into_iter()
                .map(|s| SuggestionView {
                    query: s.query,
                    mistyped: s.mistyped,
                    correction: s.correction,
                    distance: s.distance,
                })
                .collect()
        } else {
            Vec::new()
        };
        Ok(ExplainView {
            summary: explanation.summary(),
            scope: explanation.scope.map(|c| c.label().to_string()),
            terms: explanation.terms,
            phrases: explanation.phrases,
            exclusions: explanation.exclusions,
            operators: explanation.operators,
            is_browse: explanation.is_browse,
            conversion: explanation.conversion,
            result_count,
            results_capped,
            facets,
            groups,
            diagnostics: recovery
                .diagnostics
                .iter()
                .map(|d| DiagnosticView {
                    kind: d.kind.label().to_string(),
                    severity: match d.severity {
                        Severity::Error => "error",
                        Severity::Warning => "warning",
                        Severity::Info => "info",
                    }
                    .to_string(),
                    token: d.token.clone(),
                    message: d.message.clone(),
                    fix: d.fix.clone(),
                })
                .collect(),
            relaxations: recovery
                .relaxations
                .iter()
                .map(|r| RelaxationView {
                    label: r.label.to_string(),
                    query: r.query.clone(),
                    changed: r.changed.clone(),
                })
                .collect(),
            suggestions,
            recovery_summary: recovery.summary(),
        })
    }

    /// Leap-12 federation plan over provider items. Read-only:
    /// clipboard/calculator have no federation source, sensitive
    /// items are excluded by count only, and Recent rows are
    /// derived only from items the providers already returned
    /// (history titles are never exposed). `private_mode`
    /// suppresses Recent and all history signals/recording.
    pub fn federation_plan(
        &mut self,
        text: &str,
        limit: usize,
        private_mode: bool,
        now: i64,
    ) -> Result<FederationView, String> {
        self.charge(false, now)?;
        if !self.permissions.can_query {
            return Err("permission denied: agent may not query search".into());
        }
        if text.chars().count() > MAX_QUERY_CHARS {
            return Err(format!(
                "invalid input: query exceeds {MAX_QUERY_CHARS} characters"
            ));
        }
        let sanitized = sanitize_query(text);
        let mut items = Vec::new();
        for provider in &self.engine.providers {
            items.extend(provider.items(&sanitized.text).into_iter().take(4_096));
        }
        let mut candidates = candidates_from_search_items(&items, &self.engine.history, &[]);
        // Recent rows for already-returned items with local
        // history; dedup merges them into the canonical row.
        let recent: Vec<_> = candidates
            .iter()
            .filter(|c| c.uses > 0 && !c.private)
            .map(|c| {
                let mut r = c.clone();
                r.source = Source::Recent;
                r.id = format!("recent:{}", c.id);
                r
            })
            .collect();
        candidates.extend(recent);
        let policy = PrivacyPolicy {
            private_mode,
            ..PrivacyPolicy::default()
        };
        let caps = Caps {
            total: limit.clamp(1, MAX_QUERY_LIMIT),
            ..Caps::default()
        };
        let plan = plan_federation(text, &candidates, &policy, caps, now);
        Ok(FederationView {
            query: plan.query.text.clone(),
            query_truncated: plan.query.truncated,
            query_stripped: plan.query.stripped,
            results: plan
                .flat
                .iter()
                .map(|r| FederationResultView {
                    source: r.source.id().to_string(),
                    id: r.id.clone(),
                    title: r.title.clone(),
                    subtitle: r.subtitle.clone(),
                    score: r.score,
                    tier: r.tier.label().to_string(),
                    pinned: r.pinned,
                    merged_sources: r
                        .merged_sources
                        .iter()
                        .map(|s| s.id().to_string())
                        .collect(),
                    accessibility_label: r.accessibility_label.clone(),
                })
                .collect(),
            duplicates_removed: plan.duplicates_removed,
            suppressed_private: plan.suppressed_private,
            suppressed_by_policy: plan.suppressed_by_policy,
            record_query: plan.history.record_query,
            record_selection: plan.history.record_selection,
        })
    }

    /// Plan (never execute) clearing/forgetting local search
    /// history. `scope` is `all`, `query`, `result`, or
    /// `source` (value = source id). Counts only.
    pub fn plan_history_forget(
        &mut self,
        scope: &str,
        value: &str,
        now: i64,
    ) -> Result<ForgetPlanView, String> {
        self.charge(false, now)?;
        if !self.permissions.can_query {
            return Err("permission denied: agent may not query search".into());
        }
        if value.chars().count() > MAX_EXECUTE_ID_CHARS {
            return Err("invalid input: forget value too long".into());
        }
        let scope = match scope {
            "all" => ForgetScope::All,
            "query" => ForgetScope::Query(value.to_string()),
            "result" => ForgetScope::Result(value.to_string()),
            "source" => ForgetScope::Source(
                Source::from_id(value)
                    .ok_or_else(|| format!("invalid input: unknown source {value:?}"))?,
            ),
            _ => return Err("invalid input: unknown forget scope".into()),
        };
        let plan = plan_forget(&scope);
        Ok(ForgetPlanView {
            steps: plan.steps.iter().map(|s| s.label().to_string()).collect(),
            requires_confirmation: plan.requires_confirmation,
            local_only: plan.local_only,
            history_entries: self.engine.history.entries.len(),
            reason: plan.reason.to_string(),
        })
    }

    /// Leap-13 index maintenance plan over caller-supplied
    /// root statistics. Read-only planning: walks nothing,
    /// opens no index, deletes nothing (a planned privacy
    /// purge is a step for the host, not an executed one).
    pub fn plan_index_maintenance(
        &mut self,
        roots: &[RootState],
        conditions: &MaintenanceConditions,
        policy: &MaintenancePolicy,
        now: i64,
    ) -> Result<IndexMaintenanceView, String> {
        self.charge(false, now)?;
        if !self.permissions.can_query {
            return Err("permission denied: agent may not query search".into());
        }
        let plan = plan_index_maintenance(roots, conditions, policy);
        Ok(IndexMaintenanceView {
            roots: plan
                .roots
                .iter()
                .map(|r| RootPlanView {
                    label: r.label.clone(),
                    kind: r.kind.id().to_string(),
                    action: r.action.id().to_string(),
                    priority: r.priority,
                    estimated_files: r.estimated_files,
                    estimated_ms: r.estimated_ms,
                    reason: r.reason.clone(),
                })
                .collect(),
            health_score: plan.health.score,
            health_grade: plan.health.grade.label().to_string(),
            health_notes: plan.health.notes.clone(),
            warnings: plan.warnings.clone(),
            planned_files: plan.planned_files,
            planned_estimated_ms: plan.planned_estimated_ms,
            next_run_at: plan.next_run_at,
        })
    }

    /// Leap-13 index health only (score/grade/notes).
    pub fn assess_index_health(
        &mut self,
        roots: &[RootState],
        policy: &MaintenancePolicy,
        now: i64,
    ) -> Result<(u32, String, Vec<String>), String> {
        self.charge(false, now)?;
        if !self.permissions.can_query {
            return Err("permission denied: agent may not query search".into());
        }
        let health = assess_index_health(roots, policy, now);
        Ok((health.score, health.grade.label().to_string(), health.notes))
    }

    /// Leap-14 smart-folder evaluation over caller-supplied
    /// entries. Read-only planning: walks no filesystem,
    /// opens no index, creates no directory.
    pub fn evaluate_smart_folder(
        &mut self,
        folder: &SmartFolder,
        entries: &[FileEntry],
        now: i64,
    ) -> Result<SmartFolderView, String> {
        self.charge(false, now)?;
        if !self.permissions.can_query {
            return Err("permission denied: agent may not query search".into());
        }
        let result = evaluate_smart_folder(folder, entries, now);
        Ok(SmartFolderView {
            summary: result.summary(&folder.name),
            valid: result.valid,
            errors: result.errors,
            matches: result
                .matches
                .iter()
                .map(|m| SmartFolderMatchView {
                    path: m.path.clone(),
                    name: m.name.clone(),
                    kind: m.kind.id().to_string(),
                    size_bytes: m.size_bytes,
                    modified_unix: m.modified_unix,
                    matched: m.matched.clone(),
                })
                .collect(),
            matched_total: result.matched_total,
            scanned: result.scanned,
            truncated_entries: result.truncated_entries,
            invalid_entries: result.invalid_entries,
            counts_by_kind: result.counts_by_kind,
            total_size_bytes: result.total_size_bytes,
        })
    }

    /// Leap-14 built-in presets as (name, description,
    /// criterion labels). Definitions only; evaluating one
    /// still needs caller-supplied entries.
    pub fn list_smart_folder_presets(
        &mut self,
        now: i64,
    ) -> Result<Vec<(String, String, Vec<String>)>, String> {
        self.charge(false, now)?;
        if !self.permissions.can_query {
            return Err("permission denied: agent may not query search".into());
        }
        Ok(preset_smart_folders()
            .iter()
            .map(|f| {
                (
                    f.name.clone(),
                    f.description.clone(),
                    f.criteria.iter().map(|c| c.label()).collect(),
                )
            })
            .collect())
    }

    /// Validate a smart-folder definition. Read-only.
    pub fn validate_smart_folder(
        &mut self,
        folder: &SmartFolder,
        now: i64,
    ) -> Result<Vec<String>, String> {
        self.charge(false, now)?;
        if !self.permissions.can_query {
            return Err("permission denied: agent may not query search".into());
        }
        Ok(validate_smart_folder(folder))
    }

    /// Execute a result by id. Records history (frecency) for
    /// every successful execute, including catalog items the
    /// user/agent intended to open.
    pub fn execute(&mut self, id: &str, confirmed: bool, now: i64) -> Result<Execution, String> {
        if let Err(e) = self.charge(true, now) {
            self.log(
                now,
                "execute",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        if id.chars().count() > MAX_EXECUTE_ID_CHARS {
            self.log(
                now,
                "execute",
                "refused: id too long".into(),
                false,
                "no state changed",
            );
            return Err(format!(
                "invalid input: result id exceeds {MAX_EXECUTE_ID_CHARS} characters"
            ));
        }
        if !self.permissions.can_execute {
            self.log(
                now,
                "execute",
                format!("{id}: refused, query-only"),
                false,
                "no state changed",
            );
            return Err("permission denied: agent is query-only".into());
        }
        let Some(item) = self.engine.find(id) else {
            self.log(
                now,
                "execute",
                format!("no result {id}"),
                false,
                "no state changed",
            );
            return Err(format!("no search result with id {id}"));
        };
        if item.sensitive && !self.permissions.can_read_sensitive {
            // Executing would hand back the payload (e.g. a
            // sensitive entry's copy text) even though query
            // masked it: the mask must not be an oracle with
            // an execute-shaped hole.
            self.log(
                now,
                "execute",
                format!("{id}: sensitive permission refused"),
                false,
                "no state changed",
            );
            return Err("permission denied: sensitive results need can_read_sensitive".into());
        }
        if item.category == Category::Clipboard && !self.permissions.can_read_clipboard {
            self.log(
                now,
                "execute",
                format!("{id}: clipboard permission refused"),
                false,
                "no state changed",
            );
            return Err("permission denied: clipboard results need can_read_clipboard".into());
        }
        if item.action.is_destructive() && self.permissions.require_confirmation && !confirmed {
            self.log(
                now,
                "execute",
                format!("{id}: confirmation required"),
                false,
                "no state changed",
            );
            return Err("confirmation required for this destructive action".into());
        }

        let mut execution = Execution {
            id: id.to_string(),
            wired: false,
            message: String::new(),
            copy_text: None,
            theme: None,
            apply_query: None,
            undoable: false,
            host_plan: None,
        };
        let home = std::env::var("HOME").unwrap_or_default();
        match &item.action {
            ItemAction::CopyText(text) => {
                execution.wired = true;
                execution.copy_text = Some(text.clone());
                execution.message = format!(
                    "Ready to copy {} result; host puts it on the clipboard.",
                    item.category.singular().to_lowercase()
                );
            }
            ItemAction::RunAction(action) => match action.as_str() {
                "theme-light" | "theme-dark" | "theme-glass" => {
                    let theme = action.trim_start_matches("theme-").to_string();
                    execution.wired = true;
                    execution.message =
                        format!("Ready to switch overlay theme to {theme}; host applies it.");
                    execution.theme = Some(theme);
                }
                "clear-recents" => {
                    let snapshot = self.engine.history.clone();
                    let removed = self.engine.history.clear();
                    if self.undo_stack.len() >= MAX_UNDO_ENTRIES {
                        self.undo_stack.remove(0);
                    }
                    self.undo_stack.push(Undo::RestoreHistory(snapshot));
                    execution.wired = true;
                    execution.undoable = true;
                    execution.message =
                        format!("Cleared {removed} search recents. Undo restores them.");
                }
                other => match host_plan(&item.action, &item.preview.meta, &home) {
                    Some(plan) => {
                        execution.message = format!(
                            "Ready for host: {} (library does not spawn; overlay executes).",
                            plan.describe()
                        );
                        execution.host_plan = Some(plan);
                    }
                    None => {
                        execution.message = format!("Unknown action '{other}'; nothing was run.");
                    }
                },
            },
            ItemAction::LaunchApp(app) => {
                match host_plan(&item.action, &item.preview.meta, &home) {
                    Some(plan) => {
                        execution.message = format!(
                            "Ready for host: {} (library does not spawn; overlay executes).",
                            plan.describe()
                        );
                        execution.host_plan = Some(plan);
                    }
                    None => {
                        execution.message = format!(
                            "Cannot launch '{app}': no valid program/entry; nothing started."
                        );
                    }
                }
            }
            ItemAction::OpenPath(path) => {
                match host_plan(&item.action, &item.preview.meta, &home) {
                    Some(plan) => {
                        execution.message = format!(
                            "Ready for host: {} (overlay opens via xdg-open).",
                            plan.describe()
                        );
                        execution.host_plan = Some(plan);
                    }
                    None => {
                        execution.message =
                            format!("Cannot open '{path}': invalid path; nothing opened.");
                    }
                }
            }
            ItemAction::OpenSetting(setting) => {
                match host_plan(&item.action, &item.preview.meta, &home) {
                    Some(plan) => {
                        execution.message = format!(
                            "Ready for host: {} via crabby-settings://{setting} (overlay spawns crabby-shell).",
                            plan.describe()
                        );
                        execution.host_plan = Some(plan);
                    }
                    None => {
                        execution.message =
                            format!("Cannot open settings page '{setting}': invalid slug.");
                    }
                }
            }
            ItemAction::ApplySavedSearch(name) => {
                match &self.saved {
                    Some(saved) => match saved.apply(name, now) {
                        Ok(applied) => {
                            execution.wired = true;
                            execution.message = match &applied.warning {
                                Some(warning) => {
                                    format!("Saved search {:?} applied; {warning}.", applied.name)
                                }
                                None => format!(
                                    "Saved search {:?} applied; run recorded.",
                                    applied.name
                                ),
                            };
                            execution.apply_query = Some(applied.query);
                        }
                        Err(e) => {
                            execution.message = format!("Cannot apply saved search {name:?}: {e}.");
                        }
                    },
                    None => {
                        // Provider rendered the item but no
                        // shared handle reached this facade:
                        // apply the query the item carries,
                        // honestly without recording the run.
                        let query = item
                            .preview
                            .meta
                            .iter()
                            .find(|(k, _)| k == "Query")
                            .map(|(_, v)| v.clone());
                        match query {
                            Some(query) => {
                                execution.wired = true;
                                execution.message = format!(
                                    "Saved search {name:?} applied; run not recorded (no store handle wired)."
                                );
                                execution.apply_query = Some(query);
                            }
                            None => {
                                execution.message = format!(
                                    "Cannot apply saved search {name:?}: no query recorded."
                                );
                            }
                        }
                    }
                }
            }
            ItemAction::Info => {
                execution.message = "Informational result; nothing to execute.".into();
            }
        }
        // Frecency: record intent for real executions and
        // ready host plans, but not for clear-recents (it
        // just erased history) and not when nothing happened
        // (Info rows, unknown/invalid actions).
        let acted = execution.wired || execution.host_plan.is_some();
        if acted && id != "actions:clear-recents" {
            self.engine.history.record(id, now);
        }
        let undo_note = if execution.undoable {
            "call undo to restore"
        } else if execution.wired {
            "no undo for this action"
        } else {
            "nothing happened; nothing to undo"
        };
        self.log(
            now,
            "execute",
            format!("{id}: wired={} ({})", execution.wired, item.status.label()),
            acted,
            undo_note,
        );
        Ok(execution)
    }

    /// List saved searches from the wired store. Read-only;
    /// the store refreshes from disk first, so external
    /// edits are visible.
    pub fn list_saved_searches(&mut self, now: i64) -> Result<SavedSearchesView, String> {
        self.charge(false, now)?;
        if !self.permissions.can_query {
            return Err("permission denied: agent may not query search".into());
        }
        let Some(saved) = &self.saved else {
            return Err(
                "saved searches are not wired: no store handle (host must wire \
                 the canonical default or --saved-searches PATH)"
                    .into(),
            );
        };
        Ok(SavedSearchesView {
            status: saved.status().label().to_string(),
            note: saved.note(),
            searches: saved
                .list()
                .into_iter()
                .map(|s| SavedSearchView {
                    name: s.name,
                    query: s.query,
                    created_unix: s.created_unix,
                    last_run_unix: s.last_run_unix,
                    run_count: s.run_count,
                })
                .collect(),
        })
    }

    /// Save or replace a named search. Needs `can_execute`
    /// and, when the host requires it, explicit confirmation.
    /// Undoable; the audit entry carries counts only, never
    /// the name or query text.
    pub fn save_saved_search(
        &mut self,
        name: &str,
        query: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<String, String> {
        if let Err(e) = self.charge(true, now) {
            self.log(
                now,
                "save_saved_search",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        if !self.permissions.can_execute {
            self.log(
                now,
                "save_saved_search",
                "refused: query-only".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent is query-only".into());
        }
        if self.permissions.require_confirmation && !confirmed {
            self.log(
                now,
                "save_saved_search",
                "confirmation required".into(),
                false,
                "no state changed",
            );
            return Err("confirmation required to save a search".into());
        }
        let Some(saved) = self.saved.clone() else {
            self.log(
                now,
                "save_saved_search",
                "refused: not wired".into(),
                false,
                "no state changed",
            );
            return Err(
                "saved searches are not wired: no store handle (host must wire \
                 the canonical default or --saved-searches PATH)"
                    .into(),
            );
        };
        let snapshot = saved.snapshot();
        match saved.save(name, query, now) {
            Ok((entry, replaced)) => {
                if self.undo_stack.len() >= MAX_UNDO_ENTRIES {
                    self.undo_stack.remove(0);
                }
                self.undo_stack
                    .push(Undo::RestoreSavedSearches(saved.clone(), snapshot));
                let total = saved.len();
                self.log(
                    now,
                    "save_saved_search",
                    format!("saved search stored ({total} total, replaced={replaced})"),
                    true,
                    "call undo to restore",
                );
                Ok(if replaced {
                    format!("Saved search {:?} updated ({total} total).", entry.name)
                } else {
                    format!("Saved search {:?} stored ({total} total).", entry.name)
                })
            }
            Err(e) => {
                self.log(
                    now,
                    "save_saved_search",
                    format!("refused: {e}"),
                    false,
                    "no state changed",
                );
                Err(e)
            }
        }
    }

    /// Delete a saved search by name. Same gates as
    /// [`AgentApi::save_saved_search`]; undoable.
    pub fn delete_saved_search(
        &mut self,
        name: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<String, String> {
        if let Err(e) = self.charge(true, now) {
            self.log(
                now,
                "delete_saved_search",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        if !self.permissions.can_execute {
            self.log(
                now,
                "delete_saved_search",
                "refused: query-only".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent is query-only".into());
        }
        if self.permissions.require_confirmation && !confirmed {
            self.log(
                now,
                "delete_saved_search",
                "confirmation required".into(),
                false,
                "no state changed",
            );
            return Err("confirmation required to delete a saved search".into());
        }
        let Some(saved) = self.saved.clone() else {
            self.log(
                now,
                "delete_saved_search",
                "refused: not wired".into(),
                false,
                "no state changed",
            );
            return Err(
                "saved searches are not wired: no store handle (host must wire \
                 the canonical default or --saved-searches PATH)"
                    .into(),
            );
        };
        let snapshot = saved.snapshot();
        match saved.delete(name) {
            Ok(true) => {
                if self.undo_stack.len() >= MAX_UNDO_ENTRIES {
                    self.undo_stack.remove(0);
                }
                self.undo_stack
                    .push(Undo::RestoreSavedSearches(saved.clone(), snapshot));
                let total = saved.len();
                self.log(
                    now,
                    "delete_saved_search",
                    format!("saved search deleted ({total} remain)"),
                    true,
                    "call undo to restore",
                );
                Ok(format!("Saved search {name:?} deleted ({total} remain)."))
            }
            Ok(false) => {
                self.log(
                    now,
                    "delete_saved_search",
                    "no such saved search".into(),
                    false,
                    "no state changed",
                );
                Err(format!("no saved search named {name:?}"))
            }
            Err(e) => {
                self.log(
                    now,
                    "delete_saved_search",
                    format!("refused: {e}"),
                    false,
                    "no state changed",
                );
                Err(e)
            }
        }
    }

    pub fn undo(&mut self, now: i64) -> Result<String, String> {
        if let Err(e) = self.charge(true, now) {
            self.log(
                now,
                "undo",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        if !self.permissions.can_execute {
            self.log(
                now,
                "undo",
                "refused: query-only".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent is query-only".into());
        }
        match self.undo_stack.pop() {
            Some(Undo::RestoreHistory(history)) => {
                let n = history.entries.len();
                self.engine.history = history;
                self.log(
                    now,
                    "undo",
                    format!("restored {n} recents"),
                    true,
                    "redo by clearing again",
                );
                Ok(format!("Restored {n} search recents."))
            }
            Some(Undo::RestoreSavedSearches(saved, snapshot)) => {
                let n = snapshot.len();
                match saved.restore(snapshot) {
                    Ok(()) => {
                        self.log(
                            now,
                            "undo",
                            format!("restored saved searches ({n} entries)"),
                            true,
                            "redo by saving/deleting again",
                        );
                        Ok(format!("Restored saved searches ({n} entries)."))
                    }
                    Err(e) => {
                        self.log(
                            now,
                            "undo",
                            format!("refused: {e}"),
                            false,
                            "no state changed",
                        );
                        Err(e)
                    }
                }
            }
            None => {
                self.log(
                    now,
                    "undo",
                    "nothing to undo".into(),
                    false,
                    "no state changed",
                );
                Err("nothing to undo".into())
            }
        }
    }

    pub fn audit(&self) -> &[AuditEntry] {
        &self.audit
    }
}

/// Convenience: status label for docs/tests.
pub fn status_label(status: SourceStatus) -> &'static str {
    status.label()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Engine;
    use crate::providers::demo_providers;

    const NOW: i64 = 1_797_372_330;

    fn api(perms: AgentPermissions) -> AgentApi {
        AgentApi::new(Engine::new(demo_providers(NOW)), perms)
    }

    // -- explain_query verb -----------------------------------

    struct ExplainFixture(Category);

    fn fixture_item(
        id: &str,
        title: &str,
        category: Category,
        sensitive: bool,
    ) -> crate::model::SearchItem {
        crate::model::SearchItem {
            id: id.into(),
            title: title.into(),
            subtitle: String::new(),
            category,
            keywords: Vec::new(),
            provider: "fixture".into(),
            status: SourceStatus::Demo,
            action: ItemAction::Info,
            preview: crate::model::Preview {
                heading: title.into(),
                body: Vec::new(),
                meta: Vec::new(),
            },
            sensitive,
            rank_hint: None,
        }
    }

    impl crate::model::Provider for ExplainFixture {
        fn id(&self) -> &'static str {
            "explain-fixture"
        }
        fn label(&self) -> &'static str {
            "Fixture"
        }
        fn category(&self) -> Category {
            self.0
        }
        fn status(&self) -> SourceStatus {
            SourceStatus::Demo
        }
        fn note(&self) -> String {
            "fixture".into()
        }
        fn items(&self, _query: &str) -> Vec<crate::model::SearchItem> {
            vec![
                fixture_item("apps:report", "Quarterly report", Category::App, false),
                fixture_item(
                    "clip:secret",
                    "zebraunicorn secretphrase",
                    Category::Clipboard,
                    true,
                ),
                fixture_item("clip:plain", "melonharbor note", Category::Clipboard, false),
                fixture_item(
                    "files:vault",
                    "vaultcombination ledger",
                    Category::File,
                    true,
                ),
            ]
            .into_iter()
            .filter(|item| item.category == self.0)
            .collect()
        }
    }

    fn explain_api(perms: AgentPermissions) -> AgentApi {
        AgentApi::new(
            Engine::new(
                [Category::App, Category::File, Category::Clipboard]
                    .into_iter()
                    .map(|c| Box::new(ExplainFixture(c)) as Box<dyn crate::model::Provider>)
                    .collect(),
            ),
            perms,
        )
    }

    #[test]
    fn explain_query_reports_parse_facets_and_groups() {
        let mut facade = explain_api(AgentPermissions::default());
        let view = facade
            .explain_query("file:report ext:pdf -draft", NOW)
            .unwrap();
        assert_eq!(view.scope.as_deref(), Some("Files"));
        assert_eq!(view.terms, ["report"]);
        assert_eq!(view.exclusions, ["draft"]);
        assert_eq!(view.operators, [("ext".into(), "pdf".into())]);
        assert!(!view.is_browse);
        assert!(view.summary.contains("Files"), "{}", view.summary);
        // Facets cover every category; groups only non-empty.
        assert_eq!(view.facets.len(), Category::ALL.len());
        assert!(view
            .groups
            .iter()
            .all(|(_, n, top)| *n > 0 && top.is_some()));
        assert_eq!(
            view.facets.iter().map(|(_, n)| n).sum::<usize>(),
            view.result_count
        );
        assert!(facade
            .actions()
            .iter()
            .any(|a| a.name == "explain_query" && a.allowed));
    }

    #[test]
    fn explain_query_diagnostics_and_zero_result_recovery() {
        let mut facade = explain_api(AgentPermissions::default());
        // Near-miss operator: diagnostic with a rewritten fix,
        // and (zero visible results) relaxations.
        let view = facade.explain_query("report exts:pdf", NOW).unwrap();
        assert_eq!(view.result_count, 0);
        assert!(
            view.diagnostics.iter().any(|d| {
                d.kind == "misspelled operator"
                    && d.severity == "error"
                    && d.fix.as_deref() == Some("report ext:pdf")
            }),
            "{:?}",
            view.diagnostics
        );
        assert!(!view.relaxations.is_empty());
        assert!(!view.recovery_summary.is_empty());
        // A matching query is never second-guessed.
        let view = facade.explain_query("report", NOW).unwrap();
        assert!(view.result_count > 0);
        assert!(view.relaxations.is_empty());
        assert!(view.suggestions.is_empty());
    }

    #[test]
    fn explain_query_suggestions_never_leak_withheld_titles() {
        // Visible typo: corrected from the app title.
        let mut facade = explain_api(AgentPermissions::default());
        let view = facade.explain_query("reprot", NOW).unwrap();
        assert_eq!(view.result_count, 0);
        assert!(
            view.suggestions
                .iter()
                .any(|s| s.correction == "report" && s.query == "report"),
            "{:?}",
            view.suggestions
        );
        // Clipboard + sensitive words are not suggestion
        // sources without their permissions: no correction,
        // and the withheld words appear nowhere in the view.
        for typo in ["zebraunicornn", "melonharborr", "vaultcombinationn"] {
            let view = facade.explain_query(typo, NOW).unwrap();
            assert_eq!(view.result_count, 0, "{typo}");
            // The typo itself echoes the caller's own text;
            // what must never appear is a correction drawn
            // from a withheld title.
            for secret in ["zebraunicorn", "melonharbor", "vaultcombination"] {
                assert!(
                    view.suggestions.iter().all(|s| s.correction != secret),
                    "{typo} leaked {secret}: {:?}",
                    view.suggestions
                );
            }
        }
        // Clipboard permission alone still withholds the
        // sensitive clipboard word, but allows the plain one.
        let mut clip = explain_api(AgentPermissions {
            can_read_clipboard: true,
            ..AgentPermissions::default()
        });
        let view = clip.explain_query("melonharborr", NOW).unwrap();
        assert!(
            view.suggestions
                .iter()
                .any(|s| s.correction == "melonharbor"),
            "{:?}",
            view.suggestions
        );
        let view = clip.explain_query("zebraunicornn", NOW).unwrap();
        assert!(view
            .suggestions
            .iter()
            .all(|s| s.correction != "zebraunicorn"));
        // Both permissions: the sensitive word may be offered.
        let mut full = explain_api(AgentPermissions {
            can_read_clipboard: true,
            can_read_sensitive: true,
            ..AgentPermissions::default()
        });
        let view = full.explain_query("zebraunicornn", NOW).unwrap();
        assert!(
            view.suggestions
                .iter()
                .any(|s| s.correction == "zebraunicorn"),
            "{:?}",
            view.suggestions
        );
    }

    #[test]
    fn explain_query_counts_never_reveal_withheld_clipboard() {
        // Exact clipboard text matches a withheld item; the
        // view must read as zero results, clipboard facet 0.
        let mut facade = explain_api(AgentPermissions::default());
        let view = facade.explain_query("zebraunicorn", NOW).unwrap();
        assert_eq!(view.result_count, 0);
        assert!(view
            .facets
            .iter()
            .any(|(label, n)| label == "Clipboard" && *n == 0));
        assert!(view.groups.iter().all(|(label, _, _)| label != "Clipboard"));
        // Scoped to clipboard without permission: still zero,
        // no suggestions harvested from the scope.
        let view = facade.explain_query("clip:melonharborr", NOW).unwrap();
        assert_eq!(view.result_count, 0);
        assert!(view.suggestions.is_empty());
        // With permission the same query counts honestly.
        let mut clip = explain_api(AgentPermissions {
            can_read_clipboard: true,
            ..AgentPermissions::default()
        });
        let view = clip.explain_query("zebraunicorn", NOW).unwrap();
        assert_eq!(view.result_count, 1);
        assert!(view
            .facets
            .iter()
            .any(|(label, n)| label == "Clipboard" && *n == 1));
    }

    struct FloodFixture(Category, usize);

    impl crate::model::Provider for FloodFixture {
        fn id(&self) -> &'static str {
            "flood-fixture"
        }
        fn label(&self) -> &'static str {
            "Flood"
        }
        fn category(&self) -> Category {
            self.0
        }
        fn status(&self) -> SourceStatus {
            SourceStatus::Demo
        }
        fn note(&self) -> String {
            "fixture".into()
        }
        fn items(&self, _query: &str) -> Vec<crate::model::SearchItem> {
            (0..self.1)
                .map(|i| {
                    fixture_item(
                        &format!("flood:{i}"),
                        &format!("report flood {i}"),
                        self.0,
                        false,
                    )
                })
                .collect()
        }
    }

    #[test]
    fn explain_query_capped_counts_and_clipboard_wall() {
        // Over the cap: count is the cap, flagged capped.
        let mut facade = AgentApi::new(
            Engine::new(vec![Box::new(FloodFixture(
                Category::File,
                MAX_EXPLAIN_RESULTS + 5,
            ))]),
            AgentPermissions::default(),
        );
        let view = facade.explain_query("report", NOW).unwrap();
        assert_eq!(view.result_count, MAX_EXPLAIN_RESULTS);
        assert!(view.results_capped);
        assert!(view.relaxations.is_empty());
        // A wall of withheld clipboard hits must not fake
        // zero visible results when a file also matches.
        let mut facade = AgentApi::new(
            Engine::new(vec![
                Box::new(FloodFixture(Category::Clipboard, MAX_EXPLAIN_RESULTS + 5)),
                Box::new(ExplainFixture(Category::App)),
            ]),
            AgentPermissions::default(),
        );
        let view = facade.explain_query("report", NOW).unwrap();
        assert_eq!(view.result_count, 1);
        assert!(!view.results_capped);
        assert!(view.relaxations.is_empty());
        assert!(view.suggestions.is_empty());
    }

    #[test]
    fn explain_query_gates_permission_cap_and_quota() {
        let mut denied = explain_api(AgentPermissions {
            can_query: false,
            ..AgentPermissions::default()
        });
        assert!(denied.explain_query("report", NOW).is_err());
        assert!(denied
            .actions()
            .iter()
            .any(|a| a.name == "explain_query" && !a.allowed));
        let mut facade = explain_api(AgentPermissions::default());
        let long = "x".repeat(MAX_QUERY_CHARS + 1);
        assert!(facade.explain_query(&long, NOW).is_err());
        // Hostile control/format characters in the query are
        // stripped from the rendered summary.
        let view = facade
            .explain_query("report\u{202e}\u{0007} ext:pdf", NOW)
            .unwrap();
        assert!(!view.summary.contains('\u{202e}'));
        assert!(!view.summary.contains('\u{0007}'));
        // Quota: one request, then refused.
        let mut limited = explain_api(AgentPermissions::default()).with_quota(SessionQuota {
            max_requests: 1,
            max_mutations: 0,
            expires_at_unix: None,
        });
        assert!(limited.explain_query("report", NOW).is_ok());
        let err = limited.explain_query("report", NOW).unwrap_err();
        assert!(err.contains("quota"), "{err}");
        // Browse query: no suggestions, no relaxations storm.
        let view = facade.explain_query("", NOW).unwrap();
        assert!(view.is_browse);
        assert!(view.suggestions.is_empty());
    }

    #[test]
    fn index_maintenance_verbs_are_read_gated_plans() {
        use crate::index_maintenance::RootKind;
        let mut root = RootState::new("Documents", RootKind::Documents);
        root.indexed_files = 1000;
        root.changed_files = 10;
        root.excluded_indexed_files = 2;
        root.last_indexed_at = Some(NOW - 60);
        root.schema_version = 1;
        let conditions = MaintenanceConditions {
            now: NOW,
            ..MaintenanceConditions::default()
        };
        let policy = MaintenancePolicy::default();
        let mut facade = api(AgentPermissions::default());
        let view = facade
            .plan_index_maintenance(&[root.clone()], &conditions, &policy, NOW)
            .unwrap();
        assert_eq!(view.roots[0].action, "purge-excluded");
        assert!(view.health_score < 100);
        let (score, grade, _) = facade.assess_index_health(&[root], &policy, NOW).unwrap();
        assert_eq!(score, view.health_score);
        assert!(!grade.is_empty());
        assert!(facade
            .actions()
            .iter()
            .any(|a| a.name == "plan_index_maintenance" && a.allowed));
        // No query permission: refused.
        let mut denied = api(AgentPermissions {
            can_query: false,
            ..AgentPermissions::default()
        });
        assert!(denied
            .plan_index_maintenance(&[], &conditions, &policy, NOW)
            .is_err());
    }

    #[test]
    fn smart_folder_verbs_are_read_gated_plans() {
        use crate::smart_folder::Criterion;
        let folder = SmartFolder::new(
            "Big PDFs",
            vec![
                Criterion::ExtensionIn(vec!["pdf".into()]),
                Criterion::SizeAtLeast(1_000),
            ],
        );
        let entries = vec![
            FileEntry::new("/d/a.pdf", 2_000, NOW - 60),
            FileEntry::new("/d/b.txt", 2_000, NOW - 60),
        ];
        let mut facade = api(AgentPermissions::default());
        assert!(facade
            .validate_smart_folder(&folder, NOW)
            .unwrap()
            .is_empty());
        let view = facade
            .evaluate_smart_folder(&folder, &entries, NOW)
            .unwrap();
        assert!(view.valid);
        assert_eq!(view.matched_total, 1);
        assert_eq!(view.matches[0].kind, "pdf");
        assert_eq!(view.matches[0].matched.len(), 2);
        let presets = facade.list_smart_folder_presets(NOW).unwrap();
        assert_eq!(presets.len(), 5);
        assert!(presets
            .iter()
            .all(|(_, d, c)| !d.is_empty() && !c.is_empty()));
        assert!(facade
            .actions()
            .iter()
            .any(|a| a.name == "evaluate_smart_folder" && a.allowed));
        // Invalid folder through the facade: fail-closed, no matches.
        let bad = SmartFolder::new("", vec![]);
        let view = facade.evaluate_smart_folder(&bad, &entries, NOW).unwrap();
        assert!(!view.valid && view.matches.is_empty());
        // No query permission: refused.
        let mut denied = api(AgentPermissions {
            can_query: false,
            ..AgentPermissions::default()
        });
        assert!(denied
            .evaluate_smart_folder(&folder, &entries, NOW)
            .is_err());
        assert!(denied.list_smart_folder_presets(NOW).is_err());
    }

    #[test]
    fn query_only_by_default_and_clipboard_withheld() {
        let mut api = api(AgentPermissions::default());
        let results = api.query("crabbyfiles.com", 10, NOW).unwrap();
        assert!(results.iter().all(|r| r.category != "Clipboard"));
        assert!(api.execute("apps:terminal", true, NOW).is_err());
        assert_eq!(api.audit().len(), 1);
        // Honest statuses ride along.
        let results = api.query("terminal", 5, NOW).unwrap();
        assert_eq!(results[0].status, "Catalog only");
        assert!(results[0].wired, "host executes catalog launches");
    }

    #[test]
    fn execute_catalog_is_honest_and_calc_copies() {
        let perms = AgentPermissions {
            can_execute: true,
            ..AgentPermissions::default()
        };
        let mut api = api(perms);
        let exec = api.execute("apps:terminal", false, NOW).unwrap();
        assert!(!exec.wired, "library itself never spawns");
        assert!(exec.message.contains("Ready for host"), "{}", exec.message);
        match &exec.host_plan {
            Some(HostPlan::SpawnChain { argv_chain, .. }) => {
                assert_eq!(argv_chain[0][0], "crabby-terminal");
            }
            other => panic!("expected spawn plan, got {other:?}"),
        }
        let exec = api.execute("calculator:128*46", false, NOW).unwrap();
        assert!(exec.wired);
        assert_eq!(exec.copy_text.as_deref(), Some("5888"));
        // Destructive needs confirmation.
        assert!(api.execute("actions:empty-trash", false, NOW).is_err());
        let exec = api.execute("actions:empty-trash", true, NOW).unwrap();
        assert!(!exec.wired, "library itself never deletes");
        assert!(matches!(exec.host_plan, Some(HostPlan::EmptyTrash { .. })));
    }

    #[test]
    fn quota_expiry_and_caps_are_enforced() {
        let quota = SessionQuota {
            max_requests: 3,
            max_mutations: 1,
            expires_at_unix: None,
        };
        let mut limited = api(AgentPermissions {
            can_execute: true,
            ..AgentPermissions::default()
        })
        .with_quota(quota);
        assert!(limited.query("terminal", 5, NOW).is_ok());
        assert!(limited.execute("apps:terminal", false, NOW).is_ok());
        // Mutation cap: second execute refused and audited.
        let err = limited.execute("apps:terminal", false, NOW).unwrap_err();
        assert!(err.contains("quota"), "{err}");
        // Request cap: 3 charged, the next query refuses.
        let err = limited.query("terminal", 5, NOW).unwrap_err();
        assert!(err.contains("quota"), "{err}");

        let mut expired = api(AgentPermissions::default()).with_quota(SessionQuota {
            expires_at_unix: Some(NOW),
            ..SessionQuota::default()
        });
        let err = expired.query("terminal", 5, NOW).unwrap_err();
        assert!(err.contains("expired"), "{err}");

        let mut capped = api(AgentPermissions::default());
        let long = "x".repeat(MAX_QUERY_CHARS + 1);
        assert!(capped.query(&long, 5, NOW).is_err());
        // Limit is clamped, not an error and not unbounded.
        let results = capped.query("", usize::MAX, NOW).unwrap();
        assert!(results.len() <= MAX_QUERY_LIMIT);
    }

    #[test]
    fn clear_recents_undo_roundtrip() {
        let perms = AgentPermissions {
            can_execute: true,
            ..AgentPermissions::default()
        };
        let mut api = api(perms);
        api.engine.history.record("apps:terminal", NOW);
        assert!(api.execute("actions:clear-recents", false, NOW).is_err());
        let exec = api.execute("actions:clear-recents", true, NOW).unwrap();
        assert!(exec.wired && exec.undoable);
        assert!(api.engine.history.entries.is_empty());
        api.undo(NOW + 1).unwrap();
        assert_eq!(api.engine.history.entries.len(), 1);
        assert!(api.undo(NOW + 2).is_err());
    }
    #[test]
    fn sensitive_items_masked_and_not_executable() {
        // A sensitive non-clipboard item from some provider:
        // title AND subtitle masked, execute refused without
        // the sensitive permission even though execute is on.
        struct SensitiveProvider;
        impl crate::model::Provider for SensitiveProvider {
            fn id(&self) -> &'static str {
                "vault"
            }
            fn label(&self) -> &'static str {
                "Vault"
            }
            fn category(&self) -> Category {
                Category::Clipboard
            }
            fn status(&self) -> SourceStatus {
                SourceStatus::Live
            }
            fn note(&self) -> String {
                "vault".into()
            }
            fn items(&self, _q: &str) -> Vec<crate::model::SearchItem> {
                vec![crate::model::SearchItem {
                    id: "vault:1".into(),
                    title: "hunter2-secret-value".into(),
                    subtitle: "the secret is hunter2".into(),
                    category: Category::Clipboard,
                    keywords: vec!["vault".into()],
                    provider: "Vault".into(),
                    status: SourceStatus::Live,
                    action: crate::model::ItemAction::CopyText("hunter2-secret-value".into()),
                    preview: crate::model::Preview {
                        heading: "x".into(),
                        body: Vec::new(),
                        meta: Vec::new(),
                    },
                    sensitive: true,
                    rank_hint: None,
                }]
            }
        }
        let perms = AgentPermissions {
            can_execute: true,
            can_read_clipboard: true,
            can_read_sensitive: false,
            ..AgentPermissions::default()
        };
        let mut api = AgentApi::new(Engine::new(vec![Box::new(SensitiveProvider)]), perms);
        let results = api.query("vault", 5, NOW).unwrap();
        assert_eq!(results.len(), 1);
        assert!(!results[0].title.contains("hunter2"));
        assert!(!results[0].subtitle.contains("hunter2"));
        let err = api.execute("vault:1", true, NOW).unwrap_err();
        assert!(err.contains("sensitive"), "{err}");
        // With the permission, both read and execute work.
        api.permissions.can_read_sensitive = true;
        let exec = api.execute("vault:1", true, NOW).unwrap();
        assert_eq!(exec.copy_text.as_deref(), Some("hunter2-secret-value"));
        // Audit details cannot forge lines via control chars.
        let _ = api.execute("vault:1\nforged", true, NOW);
        assert!(api.audit().iter().all(|e| !e.detail.contains('\n')));
    }
    #[test]
    fn federation_plan_verb_is_read_gated_and_private_safe() {
        let mut api = api(AgentPermissions::default());
        api.engine.history.record("apps:terminal", NOW);
        let view = api.federation_plan("terminal", 10, false, NOW).unwrap();
        assert!(!view.results.is_empty());
        assert!(view.results.iter().all(|r| r.source != "clipboard"));
        assert!(view.record_query);
        // Private mode: no recording, recent suppressed by count.
        let view = api.federation_plan("terminal", 10, true, NOW).unwrap();
        assert!(!view.record_query && !view.record_selection);
        assert!(view.results.iter().all(|r| r.source != "recent"));
        // Hostile query is sanitised, not an error.
        let view = api
            .federation_plan("ter\u{202e}minal\u{200b}", 10, false, NOW)
            .unwrap();
        assert_eq!(view.query, "terminal");
        assert!(view.query_stripped >= 2);
        // Forget planning exposes counts, not contents.
        let forget = api.plan_history_forget("all", "", NOW).unwrap();
        assert_eq!(forget.history_entries, 1);
        assert!(forget.local_only && forget.requires_confirmation);
        assert!(!format!("{forget:?}").contains("apps:terminal"));
        assert!(api.plan_history_forget("bogus", "", NOW).is_err());
        // Read gate.
        let mut denied = AgentApi::new(
            Engine::new(demo_providers(NOW)),
            AgentPermissions {
                can_query: false,
                ..AgentPermissions::default()
            },
        );
        assert!(denied.federation_plan("terminal", 10, false, NOW).is_err());
        assert!(denied.plan_history_forget("all", "", NOW).is_err());
        let names: Vec<&str> = api.actions().iter().map(|a| a.name).collect();
        assert!(names.contains(&"federation_plan"));
        assert!(names.contains(&"plan_history_forget"));
    }

    #[test]
    fn host_plans_validate_and_chain() {
        let home = "/home/tester";
        // Installed app prefers gio launch of its desktop entry.
        let meta = vec![
            (
                "Entry".into(),
                "/usr/share/applications/firefox.desktop".into(),
            ),
            ("Program".into(), "firefox".into()),
        ];
        match host_plan(&ItemAction::LaunchApp("firefox".into()), &meta, home) {
            Some(HostPlan::SpawnChain { argv_chain, .. }) => {
                assert_eq!(argv_chain[0][0], "gio");
                assert_eq!(argv_chain[1][0], "firefox");
            }
            other => panic!("{other:?}"),
        }
        // Crafted ids/programs never reach argv.
        assert!(host_plan(&ItemAction::LaunchApp("../../bin/sh".into()), &[], home).is_none());
        assert!(host_plan(&ItemAction::OpenSetting("../etc".into()), &[], home).is_none());
        assert!(host_plan(&ItemAction::OpenPath("/tmp/a\nb".into()), &[], home).is_none());
        // Relative/~ paths and unknown suite/settings ids refuse.
        assert!(host_plan(&ItemAction::OpenPath("~/a.txt".into()), &[], home).is_none());
        assert!(host_plan(&ItemAction::OpenPath("relative/a.txt".into()), &[], home).is_none());
        assert!(host_plan(&ItemAction::LaunchApp("not-a-suite-app".into()), &[], home).is_none());
        assert!(host_plan(&ItemAction::OpenSetting("not-a-page".into()), &[], home).is_none());
        assert!(host_plan(&ItemAction::OpenSetting("system.unknown".into()), &[], home).is_none());
        assert!(host_plan(
            &ItemAction::OpenSetting("system.display/../etc".into()),
            &[],
            home
        )
        .is_none());
        // Suite binary map: files -> crabbyfiles.
        match host_plan(&ItemAction::LaunchApp("files".into()), &[], home) {
            Some(HostPlan::SpawnChain { argv_chain, .. }) => {
                assert_eq!(argv_chain, vec![vec!["crabbyfiles".to_string()]]);
            }
            other => panic!("{other:?}"),
        }
        // Settings deep link (core page id; legacy slug above
        // stays openable too); folder opens in CrabbyFiles first.
        match host_plan(
            &ItemAction::OpenSetting("system.group-policy".into()),
            &[],
            home,
        ) {
            Some(HostPlan::SpawnChain { argv_chain, .. }) => assert_eq!(
                argv_chain,
                vec![vec![
                    "crabby-shell".to_string(),
                    "--open-settings=crabby-settings://system.group-policy".to_string()
                ]]
            ),
            other => panic!("{other:?}"),
        }
        match host_plan(&ItemAction::OpenSetting("network".into()), &[], home) {
            Some(HostPlan::SpawnChain { argv_chain, .. }) => assert_eq!(
                argv_chain,
                vec![vec![
                    "crabby-shell".to_string(),
                    "--open-settings=crabby-settings://network".to_string()
                ]]
            ),
            other => panic!("{other:?}"),
        }
        let folder_meta = vec![("Kind".into(), "Folder".into())];
        match host_plan(
            &ItemAction::OpenPath("/home/tester/Documents".into()),
            &folder_meta,
            home,
        ) {
            Some(HostPlan::SpawnChain { argv_chain, .. }) => {
                assert_eq!(argv_chain[0][0], "crabbyfiles");
            }
            other => panic!("{other:?}"),
        }
        // System actions chain fallbacks.
        match host_plan(&ItemAction::RunAction("lock-screen".into()), &[], home) {
            Some(HostPlan::SpawnChain { argv_chain, .. }) => {
                assert_eq!(argv_chain[0], vec!["loginctl", "lock-session"]);
                assert_eq!(argv_chain.len(), 2);
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            host_plan(&ItemAction::RunAction("new-folder".into()), &[], home),
            Some(HostPlan::CreateFolder { .. })
        ));
        assert!(host_plan(&ItemAction::RunAction("theme-dark".into()), &[], home).is_none());
    }
    // -- saved searches verbs --------------------------------

    fn saved_api(perms: AgentPermissions) -> (AgentApi, crate::saved_searches::SavedSearches) {
        let saved = crate::saved_searches::SavedSearches::demo(NOW);
        let engine = Engine::new(crate::providers::demo_providers_with_saved(
            NOW,
            saved.clone(),
        ));
        (
            AgentApi::new(engine, perms).with_saved_searches(saved.clone()),
            saved,
        )
    }

    #[test]
    fn saved_search_verbs_are_gated_audited_and_undoable() {
        // No handle wired: verbs refuse, actions say so.
        let mut unwired = api(AgentPermissions {
            can_execute: true,
            ..AgentPermissions::default()
        });
        assert!(unwired.list_saved_searches(NOW).is_err());
        assert!(unwired.save_saved_search("X", "file:x", true, NOW).is_err());
        assert!(unwired
            .actions()
            .iter()
            .any(|a| a.name == "save_saved_search" && !a.allowed));

        // Query-only: list works, mutations refuse.
        let (mut readonly, _saved) = saved_api(AgentPermissions::default());
        let view = readonly.list_saved_searches(NOW).unwrap();
        assert_eq!(view.searches.len(), 3);
        assert_eq!(view.status, "Demo data");
        assert!(readonly
            .save_saved_search("X", "file:x", true, NOW)
            .is_err());
        assert!(readonly
            .delete_saved_search("Recent PDFs", true, NOW)
            .is_err());

        // Execute permission without confirmation: refused.
        let (mut facade, saved) = saved_api(AgentPermissions {
            can_execute: true,
            ..AgentPermissions::default()
        });
        assert!(facade
            .save_saved_search("Mine", "file:mine", false, NOW)
            .is_err());
        assert_eq!(saved.len(), 3);

        // Confirmed save lands in the shared store; audit
        // carries counts only, never the query text.
        let msg = facade
            .save_saved_search("Mine", "file:mine-secret-query", true, NOW)
            .unwrap();
        assert!(msg.contains("Mine"));
        assert_eq!(saved.len(), 4);
        let audit = facade.audit().last().unwrap();
        assert_eq!(audit.action, "save_saved_search");
        assert!(audit.ok);
        assert!(!audit.detail.contains("mine-secret-query"));
        assert!(!audit.detail.contains("Mine"));

        // Undo restores the pre-save store.
        facade.undo(NOW).unwrap();
        assert_eq!(saved.len(), 3);

        // Delete + undo round-trips too; missing name errors.
        facade
            .delete_saved_search("Recent PDFs", true, NOW)
            .unwrap();
        assert_eq!(saved.len(), 2);
        assert!(facade
            .delete_saved_search("Recent PDFs", true, NOW)
            .is_err());
        facade.undo(NOW).unwrap();
        assert_eq!(saved.len(), 3);
    }

    #[test]
    fn execute_saved_search_applies_query_and_records_run() {
        let (mut facade, saved) = saved_api(AgentPermissions {
            can_execute: true,
            can_read_clipboard: true,
            ..AgentPermissions::default()
        });
        let views = facade.query("saved:recent", 10, NOW).unwrap();
        assert_eq!(views[0].id, "saved:Recent PDFs");
        assert_eq!(views[0].category, "Saved search");
        assert_eq!(views[0].verb, "Run search");
        assert!(views[0].wired);
        assert!(!views[0].host_plan);

        let before = saved.list()[0].run_count;
        let exec = facade
            .execute("saved:Recent PDFs", false, NOW + 60)
            .unwrap();
        assert!(exec.wired);
        assert_eq!(exec.apply_query.as_deref(), Some("ext:pdf modified:week"));
        assert!(exec.host_plan.is_none());
        let entry = saved
            .list()
            .into_iter()
            .find(|s| s.name == "Recent PDFs")
            .unwrap();
        assert_eq!(entry.run_count, before + 1);
        assert_eq!(entry.last_run_unix, NOW + 60);
    }

    #[test]
    fn sensitive_saved_search_is_masked_and_execute_refused() {
        let saved = crate::saved_searches::SavedSearches::demo(NOW);
        saved
            .save("Token hunt", "password=hunter2hunter2", NOW)
            .unwrap();
        let engine = Engine::new(crate::providers::demo_providers_with_saved(
            NOW,
            saved.clone(),
        ));
        let mut facade = AgentApi::new(
            engine,
            AgentPermissions {
                can_execute: true,
                can_read_clipboard: true,
                ..AgentPermissions::default()
            },
        )
        .with_saved_searches(saved);
        let views = facade.query("saved:token", 10, NOW).unwrap();
        assert_eq!(views[0].title, "Sensitive entry (hidden)");
        assert!(facade.execute("saved:Token hunt", true, NOW).is_err());
    }
}

#[cfg(test)]
mod proof82_tests {
    use super::*;
    use crate::model::{Preview, Provider};
    #[test]
    fn proof82_host_plan_home_program_and_entry_validation() {
        // Home-anchored plans need a real absolute home; an
        // unset/relative HOME must not aim trash/new-folder/
        // screenshot at filesystem-root or cwd paths.
        for home in ["", "relative/home", "/home/u\u{7}"] {
            assert!(
                host_plan(&ItemAction::RunAction("empty-trash".into()), &[], home).is_none(),
                "{home:?}"
            );
            assert!(
                host_plan(&ItemAction::RunAction("new-folder".into()), &[], home).is_none(),
                "{home:?}"
            );
            assert!(
                host_plan(&ItemAction::RunAction("screenshot".into()), &[], home).is_none(),
                "{home:?}"
            );
        }
        assert!(host_plan(&ItemAction::RunAction("empty-trash".into()), &[], "/home/u").is_some());
        // Program meta that is really a path/flag/dot-segment
        // never reaches argv[0].
        for prog in ["..", ".", "-rf", "--help"] {
            let meta = vec![("Program".to_string(), prog.to_string())];
            assert!(
                host_plan(&ItemAction::LaunchApp("x".into()), &meta, "/home/u").is_none(),
                "{prog}"
            );
        }
        // Windows-spelled traversal in a desktop entry path.
        let meta = vec![(
            "Entry".to_string(),
            "C:\\apps\\..\\..\\evil.desktop".to_string(),
        )];
        assert!(host_plan(&ItemAction::LaunchApp("x".into()), &meta, "/home/u").is_none());
    }

    struct Fixed(Vec<crate::model::SearchItem>);
    impl Provider for Fixed {
        fn id(&self) -> &'static str {
            "fixed"
        }
        fn label(&self) -> &'static str {
            "Fixed"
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
        fn items(&self, _q: &str) -> Vec<crate::model::SearchItem> {
            self.0.clone()
        }
    }
    fn item(id: &str, title: &str, cat: Category, sensitive: bool) -> crate::model::SearchItem {
        crate::model::SearchItem {
            id: id.into(),
            title: title.into(),
            subtitle: "sub".into(),
            category: cat,
            keywords: Vec::new(),
            provider: "Fixed".into(),
            status: SourceStatus::Live,
            action: ItemAction::Info,
            preview: Preview {
                heading: title.into(),
                body: Vec::new(),
                meta: Vec::new(),
            },
            sensitive,
            rank_hint: Some(2_000),
        }
    }
    #[test]
    fn proof82_sensitive_id_masked_and_clipboard_filter_complete() {
        // Masking title/subtitle while echoing a path-bearing
        // id leaks exactly what was masked.
        let secret = item(
            "files:/home/u/credentials.json",
            "credentials.json",
            Category::File,
            true,
        );
        let mut api = AgentApi::new(
            Engine::new(vec![Box::new(Fixed(vec![secret]))]),
            AgentPermissions::default(),
        );
        let views = api.query("credentials", 10, 1_700_000_000).unwrap();
        assert_eq!(views.len(), 1);
        assert!(!views[0].id.contains("credentials"), "{}", views[0].id);
        // Clipboard filtering must not starve non-clipboard
        // results ranked below a wall of clipboard hits.
        let mut items: Vec<_> = (0..250)
            .map(|i| {
                item(
                    &format!("clipboard:{i}"),
                    "report clip",
                    Category::Clipboard,
                    false,
                )
            })
            .collect();
        let mut file = item("files:report", "report file", Category::File, false);
        file.rank_hint = Some(0);
        items.push(file);
        let mut api = AgentApi::new(
            Engine::new(vec![Box::new(Fixed(items))]),
            AgentPermissions::default(),
        );
        let views = api.query("report", 10, 1_700_000_000).unwrap();
        assert!(
            views.iter().any(|v| v.id == "files:report"),
            "{:?}",
            views.iter().map(|v| &v.id).collect::<Vec<_>>()
        );
        // Executing an Info row records no frecency and does
        // not audit as a success.
        let info = item("files:info", "info", Category::File, false);
        let mut api = AgentApi::new(
            Engine::new(vec![Box::new(Fixed(vec![info]))]),
            AgentPermissions {
                can_execute: true,
                ..AgentPermissions::default()
            },
        );
        let exec = api.execute("files:info", false, 1_700_000_000).unwrap();
        assert!(!exec.wired);
        assert!(api.engine.history.entries.is_empty());
        assert!(!api.audit().last().unwrap().ok);
    }
}
