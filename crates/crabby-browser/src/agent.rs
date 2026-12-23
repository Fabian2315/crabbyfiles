//! Semantic agent API: a UI-free facade over tabs, history,
//! bookmarks, reading list, downloads and privacy settings for
//! agents and
//! automation, following the suite pattern (crabby-clock /
//! crabby-clipboard): explicit permissions, confirmation for
//! state-changing control actions, and an audit entry for every
//! control attempt and every sensitive read, allowed or refused.
//!
//! Privacy: browsing history is the sensitive surface here.
//! Reading it (search, top sites) needs the separate
//! `can_read_history` permission and is always audited; the
//! default grant cannot see history at all. Erasing history or
//! browsing data always requires explicit confirmation, even
//! when the host disabled confirmation for ordinary control
//! actions. Site permissions (Leap-9) follow the same rule:
//! reads are ordinary, writes are tightening-only (Block/Ask,
//! or a reset that cannot expose an Allow default), and
//! granting Allow is never delegable. Privacy settings are
//! read-only through this API:
//! weakening tracking protection or HTTPS-only mode is a
//! permission-changing act and is never delegable to an agent.
//!
//! Honest limits: opening or navigating a tab records the
//! address in the session; rendering happens in the GUI (the
//! facade does not fetch or render pages). `start_download`
//! is real: it fetches through the engine (32 MiB cap) and
//! saves atomically to the Downloads folder, always with
//! explicit confirmation. Agent downloads are public
//! http/https only: `file:`/`data:` and loopback/private/
//! link-local hosts are refused even with confirmation, so
//! an agent call can never copy a local file (e.g. a private
//! key) into Downloads or reach an internal service; the
//! GUI's user-initiated file downloads are unaffected. There is no bookmark import apply
//! (bulk state replacement); Leap-12 adds read-gated dry-run
//! planning verbs only (`plan_bookmark_import`,
//! `plan_history_import`, `plan_library_export`,
//! `plan_site_permission`): counts/outcomes only, never URLs
//! or titles, applying an import stays a user/GUI act.
//! Reading-list import/export exists
//! (Leap-6) because the list is user-saved like bookmarks,
//! with import always confirmation-gated and export audited
//! as a bulk read. There is no way to read cookie/cache/storage
//! contents (counts only; values are never exposed).
//! Memory saver (Leap-11): status and discard planning are
//! counts/estimates only; discarding or restoring a tab is an
//! ordinary confirmed control action (reversible, unlike
//! snapshot erasure). Policy changes through this facade are
//! tightening-only, mirroring site permissions: an agent may
//! protect a site from discarding, raise the idle threshold,
//! or disable the saver, but enabling it, lowering the
//! threshold, removing a protection, or weakening a
//! protection toggle is never delegable. The facade has no
//! audible/form-dirty/capture signals, so its evaluations use
//! session state only (active/pinned/internal/exceptions and
//! tracked activity); the GUI host supplies richer signals
//! through `memory_saver` directly.
//! Session snapshots (Leap-10): listing is counts/metadata
//! only (snapshot URLs are history); capturing the current
//! session is an ordinary control action; restoring or
//! discarding a snapshot always requires explicit
//! confirmation. Agent restore merges tabs into the live
//! session, dedupes against already-open tabs, and never
//! restores private, `file:`/`data:`/script, or form state.
//! Service workers (Leap-18): registration listing is behind
//! the history grant (scopes/script URLs are browsing-history
//! adjacent) and audited; script source and cache contents
//! are never exposed, only state/counts. Unregistering one
//! registration is a confirmed destructive control action,
//! audited like `clear_data`; page script can never act with
//! agent permissions through a worker.
//! Library facade only, not a network service or MCP endpoint;
//! see README.

use crate::download_queue::{plan_download_queue, QueueCandidate, QueuePolicy, QueuePriority};
use crate::import_export::{
    plan_export, plan_import, ExportFormat, ExportPolicy, ImportPolicy, ImportTarget,
};
use crate::library::{Bookmark, Bookmarks, Download, Downloads, History, HistoryEntry};
use crate::memory_saver::{ExceptionKind, MemorySaver};
use crate::permission_planner::SessionPermissionPlanner;
use crate::permissions::{Decision, PermissionKind, SitePermissions};
use crate::reading_list::{ReadingItem, ReadingList};
use crate::restore::{
    capture_snapshot, DedupeMode, RestoreSelection, RetentionPolicy, SnapshotStore,
    SnapshotTrigger, WindowCapture,
};
use crate::session::{GroupColor, LoadState, NavEntry, Session};
use crate::site_data::{
    plan_cleanup, plan_write, usage_report, BucketKind, CleanupTrigger, SiteDataEntry,
    SiteDataPolicy, WriteDecision, WriteRequest,
};
use crate::tools::{
    apply_clear, suggestions_with_reading, ClearReport, ClearSelection, DataStores,
    PrivacySettings, Suggestion,
};
use crate::url::{parse_address, Address};

/// Cap on rows returned by one read, so a single call cannot
/// dump an entire history/bookmark/download list.
pub const MAX_RESULTS: usize = 200;
/// Audit ring bound: oldest entries drop (counted in health)
/// rather than growing without limit in a long-lived host.
pub const MAX_AUDIT_ENTRIES: usize = 1_000;

/// URL form safe for audit logs: scheme, host and path only.
/// Query/fragment (tokens, search terms) and userinfo never
/// enter the audit trail, and length is capped.
pub fn redact_url_for_audit(url: &str) -> String {
    let cleaned = crate::url::preprocess_url_input(url);
    let redacted = match crate::url::parse_absolute(&cleaned) {
        Some(parsed) => format!("{}{}", parsed.origin(), parsed.path),
        None if cleaned.to_ascii_lowercase().starts_with("crabby://") => cleaned
            .split(['?', '#'])
            .next()
            .unwrap_or("crabby://")
            .to_string(),
        None => {
            let scheme = cleaned.split(':').next().unwrap_or("");
            if !scheme.is_empty()
                && scheme
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c))
            {
                format!("{scheme}: (redacted)")
            } else {
                "(redacted)".to_string()
            }
        }
    };
    crate::library::clean_display_text(&redacted, 256)
}

/// Counts-only health snapshot: no URLs, titles, paths or
/// history contents. `history_entries` is None without the
/// history grant (even the count is history-derived).
#[derive(Clone, Debug, PartialEq)]
pub struct BrowserHealth {
    pub tabs: usize,
    pub pinned_tabs: usize,
    pub tab_groups: usize,
    pub grouped_tabs: usize,
    pub active_index: usize,
    pub recently_closed: usize,
    pub bookmarks: usize,
    pub reading_items: usize,
    pub reading_unread: usize,
    /// Offline reading snapshots + captured favicons
    /// (Leap-18/19), counts only.
    pub reading_snapshots: usize,
    pub reading_favicons: usize,
    pub session_snapshots: usize,
    pub snapshot_tabs: usize,
    /// Memory saver (Leap-11), counts/estimates only.
    pub discarded_tabs: usize,
    pub discard_exceptions: usize,
    pub memory_saver_enabled: bool,
    pub permission_sites: usize,
    pub permission_entries: usize,
    pub downloads_total: usize,
    pub downloads_active: usize,
    pub downloads_complete: usize,
    pub downloads_failed: usize,
    /// Service workers (Leap-18), counts only.
    pub service_worker_registrations: usize,
    pub cache_storage_entries: usize,
    pub service_worker_clients: usize,
    pub service_worker_sync_tags: usize,
    /// Retained worker realms on the calling thread (killable).
    pub service_worker_retained_realms: usize,
    /// Messaging (Leap-19), counts only, calling thread.
    pub message_ports_open: usize,
    pub broadcast_channels_open: usize,
    pub message_tasks_queued: usize,
    pub history_entries: Option<usize>,
    pub audit_entries: usize,
    pub audit_dropped: usize,
    pub https_only: bool,
    pub block_third_party_cookies: bool,
    pub clear_on_exit: bool,
    pub can_read: bool,
    pub can_read_history: bool,
    pub can_control: bool,
    pub require_confirmation: bool,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct AgentPermissions {
    /// Tabs, bookmarks, downloads, privacy settings.
    pub can_read: bool,
    /// Browsing history. Separate from `can_read` on purpose;
    /// every history read is audited.
    pub can_read_history: bool,
    pub can_control: bool,
    pub require_confirmation: bool,
}

impl Default for AgentPermissions {
    fn default() -> Self {
        Self {
            can_read: true,
            can_read_history: false,
            can_control: false,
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

/// What an agent sees of a tab. `load_state` is `"ready"`
/// (internal page or loaded), `"no_engine"` (external URL
/// recorded in the session; the GUI renders it) or `"blocked"`
/// (address refused).
#[derive(Clone, Debug, PartialEq)]
pub struct TabView {
    pub index: usize,
    pub id: u64,
    pub url: String,
    pub title: String,
    pub pinned: bool,
    pub active: bool,
    pub load_state: &'static str,
    /// Tab group membership (Leap-8); name is the group's
    /// display label (color name when unnamed).
    pub group_id: Option<u64>,
    pub group_name: Option<String>,
    /// Discarded by the memory saver (Leap-11): still in the
    /// strip with its URL/stacks, engine state dropped by the
    /// host until restored.
    pub discarded: bool,
}

/// What an agent sees of one site-permission decision
/// (Leap-9). `source` is "site", "default" or
/// "insecure_context"; defaults rows carry origin "*".
#[derive(Clone, Debug, PartialEq)]
pub struct SitePermissionView {
    pub origin: String,
    pub kind: &'static str,
    pub decision: &'static str,
    pub source: &'static str,
    pub expires_unix: Option<u64>,
}

/// What an agent sees of a tab group (Leap-8).
#[derive(Clone, Debug, PartialEq)]
pub struct TabGroupView {
    pub id: u64,
    pub name: String,
    pub color: &'static str,
    pub collapsed: bool,
    pub member_indices: Vec<usize>,
}

/// What an agent sees of one session snapshot (Leap-10):
/// counts and metadata only. Snapshot URLs/titles are
/// browsing history and are never listed here.
#[derive(Clone, Debug, PartialEq)]
pub struct SnapshotView {
    pub id: u64,
    pub created_unix: i64,
    pub trigger: &'static str,
    pub clean_shutdown: bool,
    pub windows: usize,
    pub tabs: usize,
    pub tab_groups: usize,
}

/// What an agent sees of one offline reading snapshot
/// (Leap-19): the captured reader paragraphs are user-saved
/// page content, so reads are read-gated and audited by
/// counts only (never paragraph text in the audit).
#[derive(Clone, Debug, PartialEq)]
pub struct ReadingSnapshotView {
    pub id: u64,
    pub title: String,
    pub url: String,
    pub captured_unix: u64,
    pub word_count: usize,
    pub reading_minutes: usize,
    pub sha256: String,
    pub has_favicon: bool,
    pub paragraphs: Vec<String>,
}

/// Outcome of an agent session restore: counts only, with
/// every skipped tab accounted for by reason.
#[derive(Clone, Debug, PartialEq)]
pub struct RestoreSummaryView {
    pub snapshot_id: u64,
    pub windows: usize,
    pub tabs_opened: usize,
    pub groups_created: usize,
    pub skipped_duplicate: usize,
    pub skipped_already_open: usize,
    pub skipped_unsafe_url: usize,
    pub skipped_private: usize,
    pub skipped_other: usize,
}

/// Memory-saver status (Leap-11): policy and counts/estimates
/// only, no URLs or hostnames. Byte figures are planning
/// estimates, not measured memory.
#[derive(Clone, Debug, PartialEq)]
pub struct MemorySaverStatusView {
    pub mode: &'static str,
    pub idle_threshold_secs: i64,
    pub effective_idle_threshold_secs: i64,
    pub memory_budget_bytes: Option<u64>,
    pub tracked_tabs: usize,
    pub discarded_tabs: usize,
    pub est_saved_bytes_now: u64,
    pub site_exceptions: usize,
    pub discards_total: u64,
    pub restores_total: u64,
}

/// Outcome of a discard plan / idle sweep (Leap-11): tab
/// indices and counts, estimates labelled as estimates.
#[derive(Clone, Debug, PartialEq)]
pub struct DiscardPlanView {
    pub discard_indices: Vec<usize>,
    pub discarded: usize,
    pub est_saved_bytes: u64,
    pub projected_est_bytes: u64,
    pub shortfall_bytes: u64,
    pub protected_tabs: usize,
    pub not_idle_tabs: usize,
}

/// One per-site discard exception as an agent sees it.
#[derive(Clone, Debug, PartialEq)]
pub struct DiscardExceptionView {
    pub pattern: String,
    pub kind: &'static str,
    pub custom_idle_secs: Option<i64>,
}

/// Dry-run import plan as an agent sees it (Leap-12): counts
/// only. Planned URLs/titles/folders are user content and are
/// never returned; applying an import is not delegable.
#[derive(Clone, Debug, PartialEq)]
pub struct ImportPlanView {
    pub format: &'static str,
    pub total_candidates: usize,
    pub add_bookmarks: usize,
    pub update_bookmarks: usize,
    pub add_history: usize,
    pub update_history: usize,
    pub duplicates_in_import: usize,
    pub skipped_existing: usize,
    pub skipped_over_limit: usize,
    pub rejected: usize,
    pub gated_bookmarklets: usize,
    pub credentials_stripped: usize,
    pub folders_to_create: usize,
    pub parse_error: bool,
}

/// Dry-run export plan as an agent sees it (Leap-12): counts
/// and byte size only, never the exported contents.
#[derive(Clone, Debug, PartialEq)]
pub struct ExportPlanView {
    pub format: &'static str,
    pub bookmarks_included: usize,
    pub history_included: usize,
    pub excluded: usize,
    pub bytes: usize,
}

/// Permission resolution plan as an agent sees it (Leap-12):
/// outcome and source for one origin/kind, peeked without
/// consuming a one-time decision.
#[derive(Clone, Debug, PartialEq)]
pub struct PermissionPlanView {
    pub origin: Option<String>,
    pub kind: String,
    pub outcome: &'static str,
    pub source: &'static str,
    pub matched_origin: Option<String>,
    pub expires_unix: Option<u64>,
    pub would_consume_one_time: bool,
    pub default_prompt_option: Option<&'static str>,
}

/// Download-queue plan as an agent sees it (Leap-13):
/// counts, slots and budgets only. URLs/filenames of planned
/// downloads are never returned, and planning starts nothing;
/// starting a download stays the confirmed `start_download`
/// act (executables therefore plan as held here).
#[derive(Clone, Debug, PartialEq)]
pub struct DownloadQueuePlanView {
    pub candidates: usize,
    pub start_now: usize,
    pub keep_active: usize,
    pub restart_stalled: usize,
    pub waiting: usize,
    pub held: usize,
    pub terminal: usize,
    pub duplicates_held: usize,
    pub executables_held: usize,
    pub renamed_targets: usize,
    pub slots_used: usize,
    pub slots_total: usize,
    pub hosts_running: usize,
    pub remaining_known_bytes: u64,
    pub unknown_size: usize,
    pub disk_committed_bytes: u64,
    pub bandwidth_allocated_bps: u64,
    pub bandwidth_cap_bps: Option<u64>,
    pub next_retry_at: Option<i64>,
    pub running_eta_secs: Option<u64>,
}

/// Site-data usage as an agent sees it (Leap-14): totals and
/// counts only. Which origins hold data is browsing-history
/// adjacent, so per-origin rows are never returned here;
/// the GUI site-data settings show those to the user.
#[derive(Clone, Debug, PartialEq)]
pub struct SiteDataUsageView {
    pub origins: usize,
    pub sites: usize,
    pub total_bytes: u64,
    pub first_party_bytes: u64,
    pub partitioned_bytes: u64,
    pub global_budget_bytes: u64,
    pub over_global_budget: bool,
    pub origins_over_quota: usize,
    pub refused_entries: usize,
}

/// Site-data cleanup plan as an agent sees it (Leap-14):
/// counts and bytes only, nothing deleted. Executing a
/// clear stays with the confirmed `clear_data` verb / GUI.
#[derive(Clone, Debug, PartialEq)]
pub struct SiteDataCleanupView {
    pub entries_deleted: usize,
    pub entries_kept: usize,
    pub bytes_to_free: u64,
    pub bytes_kept: u64,
    pub shortfall_bytes: u64,
    pub refused_entries: usize,
}

/// Site-data write verdict as an agent sees it (Leap-14).
#[derive(Clone, Debug, PartialEq)]
pub struct SiteDataWriteView {
    pub decision: &'static str,
    pub denial: Option<&'static str>,
    pub evictions: usize,
    pub bytes_to_evict: u64,
}

/// One service-worker registration as an agent sees it
/// (Leap-18): scope/script URL (query stripped), worker
/// states, and counts. Script source and cache contents are
/// never exposed. Listing needs the history grant.
#[derive(Clone, Debug, PartialEq)]
pub struct ServiceWorkerView {
    pub scope: String,
    pub script_url: String,
    pub installing_state: Option<&'static str>,
    pub waiting_state: Option<&'static str>,
    pub active_state: Option<&'static str>,
    pub claimed: bool,
    pub live_clients: usize,
    pub cache_names: Vec<String>,
    pub cache_entries: usize,
    pub cache_bytes: usize,
    pub sync_tags: Vec<String>,
    pub navigation_preload_enabled: bool,
}

pub struct AgentApi {
    pub session: Session,
    pub history: History,
    pub bookmarks: Bookmarks,
    /// Save-for-later list. Hosts assign the profile's list
    /// here; `new` starts empty so existing hosts keep working.
    pub reading_list: ReadingList,
    /// Site-permission decisions (Leap-9). Hosts assign the
    /// profile's store here; `new` starts at defaults.
    pub site_permissions: SitePermissions,
    /// Session snapshots (Leap-10). Hosts assign the profile's
    /// store here; `new` starts empty so existing hosts keep
    /// working.
    pub restore_store: SnapshotStore,
    /// Tab lifecycle / memory saver (Leap-11). Hosts assign
    /// the profile's saver here; `new` starts at the balanced
    /// default so existing hosts keep working.
    pub memory_saver: MemorySaver,
    /// Per-site permission planner (Leap-12): one-time
    /// decisions and planner audit. Hosts assign the profile's
    /// planner here; `new` starts empty.
    pub permission_planner: SessionPermissionPlanner,
    /// Measured site-data inventory (Leap-14): counts/bytes
    /// per origin bucket, assigned by the host from the real
    /// stores; `new` starts empty. Values are never held.
    pub site_data_entries: Vec<SiteDataEntry>,
    /// Site-data quota/cleanup policy (Leap-14). Read-only
    /// through this facade: weakening a quota or the
    /// inactivity purge is user-only, like privacy settings.
    pub site_data_policy: SiteDataPolicy,
    pub downloads: Downloads,
    pub privacy: PrivacySettings,
    pub stores: DataStores,
    pub permissions: AgentPermissions,
    audit: Vec<AuditEntry>,
    audit_dropped: usize,
}

impl AgentApi {
    pub fn new(
        session: Session,
        history: History,
        bookmarks: Bookmarks,
        downloads: Downloads,
        privacy: PrivacySettings,
        permissions: AgentPermissions,
    ) -> Self {
        Self {
            session,
            history,
            bookmarks,
            reading_list: ReadingList::new(),
            site_permissions: SitePermissions::new(),
            restore_store: SnapshotStore::new(),
            memory_saver: MemorySaver::new(),
            permission_planner: SessionPermissionPlanner::new(),
            site_data_entries: Vec::new(),
            site_data_policy: SiteDataPolicy::default(),
            downloads,
            privacy,
            stores: DataStores::default(),
            permissions,
            audit: Vec::new(),
            audit_dropped: 0,
        }
    }

    fn log(&mut self, now: i64, action: &str, detail: String, ok: bool, undo: &str) {
        if self.audit.len() >= MAX_AUDIT_ENTRIES {
            self.audit.remove(0);
            self.audit_dropped = self.audit_dropped.saturating_add(1);
        }
        self.audit.push(AuditEntry {
            at_unix: now,
            action: action.to_string(),
            detail: crate::library::clean_display_text(&detail, 512),
            ok,
            undo_note: undo.to_string(),
        });
    }

    pub fn audit_dropped(&self) -> usize {
        self.audit_dropped
    }

    /// Counts-only health; read-gated, no sensitive contents.
    pub fn health(&self) -> Result<BrowserHealth, String> {
        self.read_gate()?;
        use crate::library::DownloadState;
        let count = |state: DownloadState| {
            self.downloads
                .items()
                .iter()
                .filter(|d| d.state == state)
                .count()
        };
        Ok(BrowserHealth {
            tabs: self.session.tabs().len(),
            pinned_tabs: self.session.tabs().iter().filter(|t| t.pinned).count(),
            tab_groups: self.session.groups().len(),
            grouped_tabs: self
                .session
                .tabs()
                .iter()
                .filter(|t| t.group_id.is_some())
                .count(),
            active_index: self.session.active_index(),
            recently_closed: self.session.recently_closed().len(),
            bookmarks: self.bookmarks.len(),
            reading_items: self.reading_list.len(),
            reading_unread: self.reading_list.unread_count(),
            reading_snapshots: self.reading_list.snapshot_count(),
            reading_favicons: self.reading_list.favicon_count(),
            discarded_tabs: self.memory_saver.discarded_tab_ids().len(),
            discard_exceptions: self.memory_saver.exceptions().len(),
            memory_saver_enabled: self.memory_saver.policy.enabled(),
            session_snapshots: self.restore_store.snapshots().len(),
            snapshot_tabs: self
                .restore_store
                .snapshots()
                .iter()
                .map(|s| s.tab_count())
                .sum(),
            permission_sites: self.site_permissions.origin_count(),
            permission_entries: self.site_permissions.len(),
            downloads_total: self.downloads.len(),
            downloads_active: count(DownloadState::Active),
            downloads_complete: count(DownloadState::Complete),
            downloads_failed: count(DownloadState::Failed),
            service_worker_registrations: crate::service_worker::sw_counts().0,
            cache_storage_entries: crate::service_worker::sw_counts().2,
            service_worker_clients: crate::service_worker::sw_live_counts().0,
            service_worker_sync_tags: crate::service_worker::sw_live_counts().2,
            service_worker_retained_realms: crate::js::sw_retained_realm_count(),
            message_ports_open: crate::js::messaging_counts().0,
            broadcast_channels_open: crate::js::messaging_counts().1,
            message_tasks_queued: crate::js::messaging_counts().2,
            history_entries: self
                .permissions
                .can_read_history
                .then(|| self.history.len()),
            audit_entries: self.audit.len(),
            audit_dropped: self.audit_dropped,
            https_only: self.privacy.https_only,
            block_third_party_cookies: self.privacy.block_third_party_cookies,
            clear_on_exit: self.privacy.clear_on_exit,
            can_read: self.permissions.can_read,
            can_read_history: self.permissions.can_read_history,
            can_control: self.permissions.can_control,
            require_confirmation: self.permissions.require_confirmation,
        })
    }

    fn read_gate(&self) -> Result<(), String> {
        if self.permissions.can_read {
            Ok(())
        } else {
            Err("permission denied: agent may not read the browser".into())
        }
    }

    fn tab_view(&self, index: usize) -> TabView {
        let tab = &self.session.tabs()[index];
        TabView {
            index,
            id: tab.id,
            url: tab.current.url.clone(),
            title: tab.title().to_string(),
            pinned: tab.pinned,
            active: index == self.session.active_index(),
            load_state: match tab.load_state {
                LoadState::Ready => "ready",
                LoadState::NoEngine => "no_engine",
                LoadState::Blocked => "blocked",
            },
            group_id: tab.group_id,
            group_name: tab
                .group_id
                .and_then(|id| self.session.group(id))
                .map(|g| g.label()),
            discarded: self.memory_saver.is_discarded(tab.id),
        }
    }

    fn group_view(&self, id: u64) -> Option<TabGroupView> {
        let g = self.session.group(id)?;
        Some(TabGroupView {
            id: g.id,
            name: g.name.clone(),
            color: g.color.name(),
            collapsed: g.collapsed,
            member_indices: self.session.group_members(id),
        })
    }

    /// Tab groups with member indices (Leap-8, read grant).
    pub fn list_tab_groups(&self) -> Result<Vec<TabGroupView>, String> {
        self.read_gate()?;
        Ok(self
            .session
            .groups()
            .iter()
            .filter_map(|g| self.group_view(g.id))
            .collect())
    }

    pub fn list_tabs(&self) -> Result<Vec<TabView>, String> {
        self.read_gate()?;
        Ok((0..self.session.tabs().len().min(MAX_RESULTS))
            .map(|i| self.tab_view(i))
            .collect())
    }

    pub fn list_bookmarks(&self, query: &str) -> Result<Vec<Bookmark>, String> {
        self.read_gate()?;
        Ok(self
            .bookmarks
            .search(query)
            .into_iter()
            .take(MAX_RESULTS)
            .cloned()
            .collect())
    }

    /// Reading list is user-saved like bookmarks, so it sits
    /// behind the ordinary read grant, not the history grant.
    pub fn list_reading_list(&self, query: &str) -> Result<Vec<ReadingItem>, String> {
        self.read_gate()?;
        Ok(self
            .reading_list
            .search(query)
            .into_iter()
            .take(MAX_RESULTS)
            .cloned()
            .collect())
    }

    pub fn list_downloads(&self) -> Result<Vec<Download>, String> {
        self.read_gate()?;
        Ok(self
            .downloads
            .items()
            .iter()
            .take(MAX_RESULTS)
            .cloned()
            .collect())
    }

    /// Privacy settings are visible but never agent-writable.
    pub fn privacy_settings(&self) -> Result<PrivacySettings, String> {
        self.read_gate()?;
        Ok(self.privacy.clone())
    }

    /// Search browsing history. Sensitive: needs
    /// `can_read_history` and is audited either way. The audit
    /// detail records the query and hit count, not the URLs
    /// returned.
    pub fn search_history(&mut self, query: &str, now: i64) -> Result<Vec<HistoryEntry>, String> {
        if !self.permissions.can_read_history {
            self.log(
                now,
                "search_history",
                "refused: no history permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read browsing history".into());
        }
        let hits: Vec<HistoryEntry> = self
            .history
            .search(query)
            .into_iter()
            .take(MAX_RESULTS)
            .cloned()
            .collect();
        self.log(
            now,
            "search_history",
            format!(
                "query ({} chars): {} entries returned",
                query.chars().count(),
                hits.len()
            ),
            true,
            "read-only",
        );
        Ok(hits)
    }

    /// Most-visited sites; same history gate and audit as
    /// [`Self::search_history`].
    pub fn top_sites(&mut self, n: usize, now: i64) -> Result<Vec<HistoryEntry>, String> {
        if !self.permissions.can_read_history {
            self.log(
                now,
                "top_sites",
                "refused: no history permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read browsing history".into());
        }
        let hits: Vec<HistoryEntry> = self
            .history
            .top_sites(n.min(MAX_RESULTS))
            .into_iter()
            .cloned()
            .collect();
        self.log(
            now,
            "top_sites",
            format!("{} entries returned", hits.len()),
            true,
            "read-only",
        );
        Ok(hits)
    }

    /// Address-bar suggestions over bookmarks + reading list,
    /// plus history only with the history grant (Leap-7). The
    /// merged rows can reveal history, so without
    /// `can_read_history` history contributes nothing -- not even
    /// visit counts on bookmarked pages. Always audited (the
    /// query itself is intent); the audit detail records query
    /// length, hit count and whether history was included,
    /// never the query or returned URLs. Local stores only: no
    /// search-engine autocomplete request is ever made.
    pub fn suggestions(
        &mut self,
        query: &str,
        limit: usize,
        now: i64,
    ) -> Result<Vec<Suggestion>, String> {
        if !self.permissions.can_read {
            self.log(
                now,
                "suggestions",
                "refused: no read permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read the browser".into());
        }
        let include_history = self.permissions.can_read_history;
        let empty = History::new();
        let history = if include_history {
            &self.history
        } else {
            &empty
        };
        let hits = suggestions_with_reading(
            query,
            history,
            &self.bookmarks,
            &self.reading_list,
            limit.min(MAX_RESULTS),
        );
        self.log(
            now,
            "suggestions",
            format!(
                "query ({} chars): {} suggestions returned, history {}",
                query.chars().count(),
                hits.len(),
                if include_history {
                    "included"
                } else {
                    "excluded"
                }
            ),
            true,
            "read-only",
        );
        Ok(hits)
    }

    pub fn actions(&self) -> Vec<ActionInfo> {
        let p = self.permissions;
        let read_reason = if p.can_read {
            "allowed".to_string()
        } else {
            "permission denied: agent may not read".to_string()
        };
        let history_reason = if p.can_read_history {
            "allowed; every read is audited".to_string()
        } else {
            "permission denied: history needs its own grant".to_string()
        };
        let control_reason = if !p.can_control {
            "permission denied: agent has read-only access".to_string()
        } else if p.require_confirmation {
            "allowed with explicit confirmation".to_string()
        } else {
            "allowed".to_string()
        };
        let destructive_reason = if p.can_control {
            "allowed only with explicit confirmation (always required)".to_string()
        } else {
            "permission denied: agent has read-only access".to_string()
        };
        let info = |name, description, allowed, requires_confirmation, reason: String| ActionInfo {
            name,
            description,
            allowed,
            requires_confirmation,
            reason,
        };
        vec![
            info(
                "list_tabs",
                "List open tabs",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "list_bookmarks",
                "Search bookmarks",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "list_reading_list",
                "Search the reading list (saved pages, read state, tags)",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "list_downloads",
                "List downloads and their state",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "privacy_settings",
                "Read privacy settings (never agent-writable)",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "search_history",
                "Search browsing history (audited)",
                p.can_read_history,
                false,
                history_reason.clone(),
            ),
            info(
                "top_sites",
                "Most-visited sites from history (audited)",
                p.can_read_history,
                false,
                history_reason.clone(),
            ),
            info(
                "suggestions",
                "Address-bar suggestions from bookmarks/reading list (history only with its grant; audited)",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "health",
                "Counts-only browser health (no URLs or history contents)",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "list_service_workers",
                "List service-worker registrations with state/counts (history grant; audited; no script source or cache contents)",
                p.can_read_history,
                false,
                history_reason.clone(),
            ),
            info(
                "unregister_service_worker",
                "Unregister one service worker by scope (always confirmation-gated)",
                p.can_control,
                true,
                destructive_reason.clone(),
            ),
            info(
                "open_tab",
                "Open a tab for an address or search (session record; GUI renders)",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "navigate_active",
                "Navigate the active tab to an address or search",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "close_tab",
                "Close a tab by index (restorable in the GUI)",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "activate_tab",
                "Make a tab active by index",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "toggle_pin_tab",
                "Pin or unpin a tab by index",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "list_tab_groups",
                "List tab groups with member tab indices",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "create_tab_group",
                "Create a named/colored tab group from tab indices (pinned tabs skipped)",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "rename_tab_group",
                "Rename a tab group by id (empty name shows its color)",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "set_tab_group_color",
                "Set a tab group's color by id (grey/blue/red/yellow/green/pink/purple/cyan)",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "toggle_tab_group_collapsed",
                "Collapse or expand a tab group in the strip by id",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "add_tab_to_group",
                "Add a tab to an existing tab group",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "remove_tab_from_group",
                "Remove a tab from its group (tab stays open)",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "ungroup_tabs",
                "Dissolve a tab group, keeping its tabs open",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "group_tabs_by_site",
                "Group ungrouped tabs by host (hosts with 2+ tabs)",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "close_tab_group",
                "Close every tab in a group (restorable from recently closed)",
                p.can_control,
                true,
                destructive_reason.clone(),
            ),
            info(
                "restore_closed_tab",
                "Restore the most recently closed tab",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "add_bookmark",
                "Add or update a bookmark",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "save_reading_item",
                "Save a page to the reading list (dedupe by URL, marks unread)",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "set_reading_item_read",
                "Mark a reading-list item read or unread by id",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "remove_reading_item",
                "Remove a reading-list item by id",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "update_reading_item",
                "Edit a reading-list item's title, tags and note by id",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "export_reading_list",
                "Export the reading list as Netscape HTML (bulk read, audited)",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "reading_snapshot",
                "Read one offline reading snapshot by id (audited, counts only)",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "export_reading_snapshot",
                "Export one offline snapshot as standalone HTML, or all when id is omitted (audited)",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "clear_reading_snapshot",
                "Delete one item's offline snapshot, keeping the item (always confirmed)",
                p.can_control,
                true,
                destructive_reason.clone(),
            ),
            info(
                "import_reading_list",
                "Import reading-list items from Netscape HTML (merge, never resets read state)",
                p.can_control,
                true,
                destructive_reason.clone(),
            ),
            info(
                "clear_read_reading_items",
                "Remove every read item from the reading list",
                p.can_control,
                true,
                destructive_reason.clone(),
            ),
            info(
                "remove_bookmark",
                "Remove a bookmark by id",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "cancel_download",
                "Cancel an unfinished download by id",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "retry_download",
                "Queue a paused/failed download for retry (bounded attempts; range-resume only with a strong validator)",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "forget_history_host",
                "Erase every history entry from one host (bookmarks/reading list untouched)",
                p.can_control,
                true,
                destructive_reason.clone(),
            ),
            info(
                "remove_history_entry",
                "Erase one URL from history",
                p.can_control,
                true,
                destructive_reason.clone(),
            ),
            info(
                "clear_data",
                "Clear history/downloads/cookies/cache/storage selection",
                p.can_control,
                true,
                destructive_reason.clone(),
            ),
            info(
                "start_download",
                "Download a URL to the Downloads folder (32 MiB cap, atomic save)",
                p.can_control,
                true,
                destructive_reason.clone(),
            ),
            info(
                "list_site_permissions",
                "List per-site permission decisions and defaults (camera/microphone/location/notifications/clipboard/autoplay)",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "site_permission",
                "Effective permission decision for one origin and kind, with its source",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "set_site_permission",
                "Tighten one site permission to block or ask (allow is user-only, never delegable)",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "reset_site_permission",
                "Forget one site permission decision (refused when the fallback would allow)",
                p.can_control,
                true,
                destructive_reason.clone(),
            ),
            info(
                "list_session_snapshots",
                "List session snapshots (counts/metadata only, never URLs)",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "snapshot_session",
                "Capture the current tabs/groups/scroll as a session snapshot",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "restore_session_snapshot",
                "Merge a session snapshot's tabs into the live session (deduped; private/file/form state never restored)",
                p.can_control,
                true,
                destructive_reason.clone(),
            ),
            info(
                "discard_session_snapshot",
                "Forget one stored session snapshot by id",
                p.can_control,
                true,
                destructive_reason.clone(),
            ),
            info(
                "memory_saver_status",
                "Memory-saver mode, thresholds and discard counts (estimates only, no URLs)",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "plan_tab_discards",
                "Preview which tabs an idle sweep would discard (audited; session signals only)",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "list_discard_exceptions",
                "List per-site never-discard / custom-idle exceptions",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "discard_tab",
                "Discard one tab by index to free memory (hard protections still refuse; reversible)",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "restore_discarded_tab",
                "Restore a discarded tab by index",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "discard_idle_tabs",
                "Run one idle/budget discard sweep over all tabs (protections intact; reversible)",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "protect_site_from_discard",
                "Add a never-discard exception for a site (tightening only)",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "set_memory_saver_idle_threshold",
                "Raise the idle threshold before tabs are discarded (lowering is user-only)",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "disable_memory_saver",
                "Turn the memory saver off (tightening only; enabling is user-only)",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "plan_bookmark_import",
                "Dry-run a bookmark import file (Netscape HTML or JSON); counts only, nothing applied",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "plan_history_import",
                "Dry-run a history import file (JSON); counts only, nothing applied (audited)",
                p.can_read_history,
                false,
                history_reason,
            ),
            info(
                "plan_library_export",
                "Dry-run a bookmarks/history export; counts and byte size only, contents never returned",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "plan_site_permission",
                "Resolve what a site permission request would do (outcome and source; one-time decisions peeked, not consumed)",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "plan_download_queue",
                "Dry-run the download queue schedule (caps, budgets, backoff); counts only, nothing started",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "site_data_usage",
                "Site-data totals across cookies/storage/cache buckets; counts and bytes only, no origins",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "plan_site_data_cleanup",
                "Dry-run a site-data cleanup sweep (expiry, inactivity, quota pressure); counts only, nothing deleted",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "plan_site_data_write",
                "Verdict on a proposed site-data write against bucket/origin/global quotas; nothing written",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "clear_site_data",
                "Execute a site-data clear for one site",
                false,
                false,
                "never delegable: erasing a site's data is user-only (confirmed clear_data covers the all-data selection)".into(),
            ),
            info(
                "enable_memory_saver",
                "Enable the memory saver or weaken its protections",
                false,
                false,
                "never delegable: discarding policy that can lose page state is user-only".into(),
            ),
            info(
                "remove_discard_exception",
                "Remove a per-site discard protection",
                false,
                false,
                "never delegable: removing a protection is user-only".into(),
            ),
            info(
                "set_default_permission",
                "Change a permission default for all sites",
                false,
                false,
                "never delegable: permission-changing settings are user-only".into(),
            ),
            info(
                "set_privacy_settings",
                "Change privacy settings",
                false,
                false,
                "never delegable: permission-changing settings are user-only".into(),
            ),
        ]
    }

    fn gate(&mut self, action: &str, confirmed: bool, now: i64) -> Result<(), String> {
        self.gate_inner(
            action,
            confirmed,
            now,
            self.permissions.require_confirmation,
        )
    }

    /// Destructive erasure: confirmation is required even when
    /// the host turned it off for ordinary control actions.
    fn gate_destructive(&mut self, action: &str, confirmed: bool, now: i64) -> Result<(), String> {
        self.gate_inner(action, confirmed, now, true)
    }

    fn gate_inner(
        &mut self,
        action: &str,
        confirmed: bool,
        now: i64,
        need_confirmation: bool,
    ) -> Result<(), String> {
        if !self.permissions.can_control {
            self.log(
                now,
                action,
                "refused: read-only".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent has read-only access".into());
        }
        if need_confirmation && !confirmed {
            self.log(
                now,
                action,
                "refused: confirmation required".into(),
                false,
                "no state changed",
            );
            return Err("confirmation required for this action".into());
        }
        Ok(())
    }

    /// Parse address-bar input the same way the GUI does,
    /// including the HTTPS-only upgrade. `Err` is the refusal
    /// reason (`javascript:`/`data:` and friends).
    fn resolve(&self, input: &str) -> Result<NavEntry, String> {
        if input.len() > crate::library::MAX_URL_BYTES {
            return Err("address is too long".into());
        }
        match parse_address(input, self.privacy.search_engine) {
            Address::Internal(page) => Ok(NavEntry::new(page.url(), page.title())),
            Address::Web(mut url) => {
                if self
                    .privacy
                    .should_upgrade_to_https(&url.scheme, url.is_local())
                {
                    url.scheme = "https".into();
                }
                let title = url.host_label().to_string();
                Ok(NavEntry::new(url.display(), title))
            }
            Address::Search { query, url } => {
                Ok(NavEntry::new(url.display(), format!("{query} - Search")))
            }
            // Agents may not open data: URLs (arbitrary embedded
            // documents would also leak into audit details).
            Address::Data { .. } => Err("data: URLs are not agent-openable".into()),
            Address::Invalid { reason, .. } => Err(reason),
        }
    }

    pub fn open_tab(&mut self, input: &str, confirmed: bool, now: i64) -> Result<TabView, String> {
        self.gate("open_tab", confirmed, now)?;
        let entry = match self.resolve(input) {
            Ok(e) => e,
            Err(reason) => {
                self.log(
                    now,
                    "open_tab",
                    format!("refused address {}: {reason}", redact_url_for_audit(input)),
                    false,
                    "no state changed",
                );
                return Err(reason);
            }
        };
        if self.session.tabs().len() >= crate::session::MAX_TABS {
            self.log(
                now,
                "open_tab",
                "refused: tab limit reached".into(),
                false,
                "no state changed",
            );
            return Err("tab limit reached; close a tab first".into());
        }
        self.history
            .record(&entry.url, &entry.title, now.max(0) as u64);
        let index = self.session.open_tab(entry, true);
        self.memory_saver
            .note_activity(self.session.tabs()[index].id, now);
        let view = self.tab_view(index);
        self.log(
            now,
            "open_tab",
            format!(
                "opened {} ({})",
                redact_url_for_audit(&view.url),
                view.load_state
            ),
            true,
            "close the tab to undo",
        );
        Ok(view)
    }

    pub fn navigate_active(
        &mut self,
        input: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<TabView, String> {
        self.gate("navigate_active", confirmed, now)?;
        let entry = match self.resolve(input) {
            Ok(e) => e,
            Err(reason) => {
                self.log(
                    now,
                    "navigate_active",
                    format!("refused address {}: {reason}", redact_url_for_audit(input)),
                    false,
                    "no state changed",
                );
                return Err(reason);
            }
        };
        let before = self.session.active().current.url.clone();
        self.history
            .record(&entry.url, &entry.title, now.max(0) as u64);
        self.session.active_mut().navigate(entry);
        let active_id = self.session.active().id;
        self.memory_saver.note_activity(active_id, now);
        let view = self.tab_view(self.session.active_index());
        self.log(
            now,
            "navigate_active",
            format!(
                "{} -> {} ({})",
                redact_url_for_audit(&before),
                redact_url_for_audit(&view.url),
                view.load_state
            ),
            true,
            "navigate back in the tab to undo",
        );
        Ok(view)
    }

    pub fn close_tab(&mut self, index: usize, confirmed: bool, now: i64) -> Result<String, String> {
        self.gate("close_tab", confirmed, now)?;
        let closing_id = self.session.tabs().get(index).map(|t| t.id);
        match self.session.close_tab(index) {
            Some(title) => {
                if let Some(id) = closing_id {
                    self.memory_saver.note_tab_closed(id);
                }
                self.log(
                    now,
                    "close_tab",
                    format!("closed tab {index}"),
                    true,
                    "restore-closed in the GUI to undo",
                );
                Ok(title)
            }
            None => {
                self.log(
                    now,
                    "close_tab",
                    format!("no tab at index {index}"),
                    false,
                    "no state changed",
                );
                Err(format!("no tab at index {index}"))
            }
        }
    }

    pub fn add_bookmark(
        &mut self,
        title: &str,
        url: &str,
        folder: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<bool, String> {
        self.gate("add_bookmark", confirmed, now)?;
        // Only real web/internal addresses may be bookmarked;
        // refused schemes must not enter the library via an
        // agent, and the stored URL is the resolved/normalized
        // one (never raw input with credentials or a search
        // query masquerading as an address).
        let entry = match self.resolve(url) {
            Ok(entry) => entry,
            Err(reason) => {
                self.log(
                    now,
                    "add_bookmark",
                    format!("refused url {}: {reason}", redact_url_for_audit(url)),
                    false,
                    "no state changed",
                );
                return Err(reason);
            }
        };
        let title = if title.trim().is_empty() {
            entry.title.as_str()
        } else {
            title
        };
        let created = self
            .bookmarks
            .add(title, &entry.url, folder, now.max(0) as u64);
        self.log(
            now,
            "add_bookmark",
            format!(
                "{} bookmark {}",
                if created { "added" } else { "updated" },
                redact_url_for_audit(&entry.url)
            ),
            true,
            "remove the bookmark to undo",
        );
        Ok(created)
    }

    pub fn activate_tab(
        &mut self,
        index: usize,
        confirmed: bool,
        now: i64,
    ) -> Result<TabView, String> {
        self.gate("activate_tab", confirmed, now)?;
        if index >= self.session.tabs().len() {
            self.log(
                now,
                "activate_tab",
                format!("no tab at index {index}"),
                false,
                "no state changed",
            );
            return Err(format!("no tab at index {index}"));
        }
        self.session.activate(index);
        let active_id = self.session.tabs()[index].id;
        self.memory_saver.note_activity(active_id, now);
        self.log(
            now,
            "activate_tab",
            format!("activated tab {index}"),
            true,
            "activate another tab to undo",
        );
        Ok(self.tab_view(index))
    }

    pub fn toggle_pin_tab(
        &mut self,
        index: usize,
        confirmed: bool,
        now: i64,
    ) -> Result<TabView, String> {
        self.gate("toggle_pin_tab", confirmed, now)?;
        match self.session.toggle_pin(index) {
            Some(new_index) => {
                let pinned = self.session.tabs()[new_index].pinned;
                self.log(
                    now,
                    "toggle_pin_tab",
                    format!("tab {} pinned={pinned}", new_index),
                    true,
                    "toggle pin again to undo",
                );
                Ok(self.tab_view(new_index))
            }
            None => {
                self.log(
                    now,
                    "toggle_pin_tab",
                    format!("no tab at index {index}"),
                    false,
                    "no state changed",
                );
                Err(format!("no tab at index {index}"))
            }
        }
    }

    // ---- tab groups (Leap-8) ----
    // Group names are user text: audit details carry ids,
    // counts and colors, never the name itself.

    pub fn create_tab_group(
        &mut self,
        indices: &[usize],
        name: &str,
        color: Option<&str>,
        confirmed: bool,
        now: i64,
    ) -> Result<TabGroupView, String> {
        self.gate("create_tab_group", confirmed, now)?;
        let color = match color {
            Some(c) => match GroupColor::from_name(c) {
                Some(c) => c,
                None => {
                    self.log(
                        now,
                        "create_tab_group",
                        "refused: unknown color".into(),
                        false,
                        "no state changed",
                    );
                    return Err(format!("unknown group color: {c}"));
                }
            },
            None => self.session.next_group_color(),
        };
        match self.session.create_group(indices, name, color) {
            Some(id) => {
                let view = self.group_view(id).expect("just created");
                self.log(
                    now,
                    "create_tab_group",
                    format!(
                        "group {id} ({}) with {} tab(s), name {} chars",
                        view.color,
                        view.member_indices.len(),
                        view.name.chars().count()
                    ),
                    true,
                    "ungroup_tabs to undo",
                );
                Ok(view)
            }
            None => {
                self.log(
                    now,
                    "create_tab_group",
                    "refused: no eligible tabs or group cap reached".into(),
                    false,
                    "no state changed",
                );
                Err("no eligible tabs (pinned/missing) or group cap reached".into())
            }
        }
    }

    pub fn rename_tab_group(
        &mut self,
        id: u64,
        name: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<TabGroupView, String> {
        self.gate("rename_tab_group", confirmed, now)?;
        if self.session.rename_group(id, name) {
            self.log(
                now,
                "rename_tab_group",
                format!("group {id} renamed ({} chars)", name.chars().count()),
                true,
                "rename again to undo",
            );
            Ok(self.group_view(id).expect("renamed group exists"))
        } else {
            self.log(
                now,
                "rename_tab_group",
                format!("no group {id}"),
                false,
                "no state changed",
            );
            Err(format!("no tab group {id}"))
        }
    }

    pub fn set_tab_group_color(
        &mut self,
        id: u64,
        color: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<TabGroupView, String> {
        self.gate("set_tab_group_color", confirmed, now)?;
        let Some(color) = GroupColor::from_name(color) else {
            self.log(
                now,
                "set_tab_group_color",
                "refused: unknown color".into(),
                false,
                "no state changed",
            );
            return Err(format!("unknown group color: {color}"));
        };
        if self.session.set_group_color(id, color) {
            self.log(
                now,
                "set_tab_group_color",
                format!("group {id} color {}", color.name()),
                true,
                "set another color to undo",
            );
            Ok(self.group_view(id).expect("recolored group exists"))
        } else {
            self.log(
                now,
                "set_tab_group_color",
                format!("no group {id}"),
                false,
                "no state changed",
            );
            Err(format!("no tab group {id}"))
        }
    }

    pub fn toggle_tab_group_collapsed(
        &mut self,
        id: u64,
        confirmed: bool,
        now: i64,
    ) -> Result<TabGroupView, String> {
        self.gate("toggle_tab_group_collapsed", confirmed, now)?;
        match self.session.toggle_group_collapsed(id) {
            Some(collapsed) => {
                self.log(
                    now,
                    "toggle_tab_group_collapsed",
                    format!("group {id} collapsed={collapsed}"),
                    true,
                    "toggle again to undo",
                );
                Ok(self.group_view(id).expect("toggled group exists"))
            }
            None => {
                self.log(
                    now,
                    "toggle_tab_group_collapsed",
                    format!("no group {id}"),
                    false,
                    "no state changed",
                );
                Err(format!("no tab group {id}"))
            }
        }
    }

    pub fn add_tab_to_group(
        &mut self,
        index: usize,
        group_id: u64,
        confirmed: bool,
        now: i64,
    ) -> Result<TabGroupView, String> {
        self.gate("add_tab_to_group", confirmed, now)?;
        if self.session.add_tab_to_group(index, group_id) {
            self.log(
                now,
                "add_tab_to_group",
                format!("tab {index} added to group {group_id}"),
                true,
                "remove_tab_from_group to undo",
            );
            Ok(self.group_view(group_id).expect("group exists"))
        } else {
            self.log(
                now,
                "add_tab_to_group",
                format!("refused: tab {index} pinned/missing or no group {group_id}"),
                false,
                "no state changed",
            );
            Err(format!(
                "cannot add tab {index} to group {group_id} (pinned/missing tab or group)"
            ))
        }
    }

    pub fn remove_tab_from_group(
        &mut self,
        index: usize,
        confirmed: bool,
        now: i64,
    ) -> Result<TabView, String> {
        self.gate("remove_tab_from_group", confirmed, now)?;
        match self.session.remove_tab_from_group(index) {
            Some(left) => {
                self.log(
                    now,
                    "remove_tab_from_group",
                    format!("tab {index} left group {left}"),
                    true,
                    "add_tab_to_group to undo",
                );
                Ok(self.tab_view(index))
            }
            None => {
                self.log(
                    now,
                    "remove_tab_from_group",
                    format!("tab {index} is not grouped"),
                    false,
                    "no state changed",
                );
                Err(format!("tab {index} is not in a group"))
            }
        }
    }

    pub fn ungroup_tabs(&mut self, id: u64, confirmed: bool, now: i64) -> Result<usize, String> {
        self.gate("ungroup_tabs", confirmed, now)?;
        let freed = self.session.ungroup(id);
        if freed > 0 {
            self.log(
                now,
                "ungroup_tabs",
                format!("group {id} dissolved, {freed} tab(s) kept open"),
                true,
                "create_tab_group to undo",
            );
            Ok(freed)
        } else {
            self.log(
                now,
                "ungroup_tabs",
                format!("no group {id}"),
                false,
                "no state changed",
            );
            Err(format!("no tab group {id}"))
        }
    }

    pub fn group_tabs_by_site(
        &mut self,
        confirmed: bool,
        now: i64,
    ) -> Result<Vec<TabGroupView>, String> {
        self.gate("group_tabs_by_site", confirmed, now)?;
        let created = self.session.group_tabs_by_site();
        self.log(
            now,
            "group_tabs_by_site",
            format!("{created} group(s) created by host"),
            true,
            "ungroup_tabs to undo each",
        );
        self.list_tab_groups()
    }

    /// Closing a whole group is destructive: confirmation is
    /// always required, like erasure.
    pub fn close_tab_group(&mut self, id: u64, confirmed: bool, now: i64) -> Result<usize, String> {
        self.gate_destructive("close_tab_group", confirmed, now)?;
        let closed = self.session.close_group(id);
        if closed > 0 {
            self.log(
                now,
                "close_tab_group",
                format!("group {id} closed, {closed} tab(s) restorable"),
                true,
                "restore_closed_tab to undo (one tab at a time)",
            );
            Ok(closed)
        } else {
            self.log(
                now,
                "close_tab_group",
                format!("no group {id}"),
                false,
                "no state changed",
            );
            Err(format!("no tab group {id}"))
        }
    }

    pub fn restore_closed_tab(&mut self, confirmed: bool, now: i64) -> Result<TabView, String> {
        self.gate("restore_closed_tab", confirmed, now)?;
        match self.session.restore_closed() {
            Some(index) => {
                let restored_id = self.session.tabs()[index].id;
                self.memory_saver.note_activity(restored_id, now);
                let view = self.tab_view(index);
                self.log(
                    now,
                    "restore_closed_tab",
                    format!("restored {}", redact_url_for_audit(&view.url)),
                    true,
                    "close the tab to undo",
                );
                Ok(view)
            }
            None => {
                self.log(
                    now,
                    "restore_closed_tab",
                    "no closed tabs".into(),
                    false,
                    "no state changed",
                );
                Err("no closed tabs to restore".into())
            }
        }
    }

    /// Session snapshots, counts/metadata only (Leap-10):
    /// snapshot URLs are history and need more than the read
    /// grant, so they are never listed here.
    pub fn list_session_snapshots(&self) -> Result<Vec<SnapshotView>, String> {
        self.read_gate()?;
        Ok(self
            .restore_store
            .snapshots()
            .iter()
            .map(|s| SnapshotView {
                id: s.id,
                created_unix: s.created_unix,
                trigger: s.trigger.name(),
                clean_shutdown: s.clean_shutdown,
                windows: s.windows.len(),
                tabs: s.tab_count(),
                tab_groups: s.group_count(),
            })
            .collect())
    }

    /// Capture the live session as a manual snapshot. The
    /// facade session has no private tabs and no form state,
    /// so capture is exactly tabs/groups/pinned/zoom/scroll/
    /// stacks. Audited with counts only.
    pub fn snapshot_session(&mut self, confirmed: bool, now: i64) -> Result<SnapshotView, String> {
        self.gate("snapshot_session", confirmed, now)?;
        let id = self.restore_store.alloc_snapshot_id();
        let snapshot = capture_snapshot(
            id,
            now,
            SnapshotTrigger::Manual,
            &[WindowCapture::new(1, &self.session)],
        );
        let view = SnapshotView {
            id: snapshot.id,
            created_unix: snapshot.created_unix,
            trigger: snapshot.trigger.name(),
            clean_shutdown: snapshot.clean_shutdown,
            windows: snapshot.windows.len(),
            tabs: snapshot.tab_count(),
            tab_groups: snapshot.group_count(),
        };
        self.restore_store
            .add_snapshot(snapshot, now, RetentionPolicy::default());
        self.log(
            now,
            "snapshot_session",
            format!("snapshot {id}: {} tab(s)", view.tabs),
            true,
            "discard_session_snapshot to undo",
        );
        Ok(view)
    }

    /// Merge a snapshot's tabs into the live session (the
    /// facade owns one window; snapshot windows merge in
    /// order, groups recreated). Always confirmation-gated:
    /// it bulk-opens history-derived tabs. Private, `file:`/
    /// `data:`/script and form state are never restored by an
    /// agent, duplicates and already-open URLs are skipped,
    /// and the audit entry carries counts only.
    pub fn restore_session_snapshot(
        &mut self,
        snapshot_id: Option<u64>,
        confirmed: bool,
        now: i64,
    ) -> Result<RestoreSummaryView, String> {
        self.gate_destructive("restore_session_snapshot", confirmed, now)?;
        let selection = RestoreSelection {
            snapshot_id,
            dedupe: DedupeMode::AcrossWindows,
            already_open_urls: self
                .session
                .tabs()
                .iter()
                .map(|t| t.current.url.clone())
                .collect(),
            include_form_state: false,
            include_recently_closed: false,
            allow_file_urls: false,
            ..Default::default()
        };
        let plan = match self.restore_store.plan(&selection) {
            Ok(plan) => plan,
            Err(reason) => {
                self.log(
                    now,
                    "restore_session_snapshot",
                    format!("refused: {reason}"),
                    false,
                    "no state changed",
                );
                return Err(reason);
            }
        };
        use crate::restore::SkipReason;
        let mut summary = RestoreSummaryView {
            snapshot_id: plan.snapshot_id,
            windows: plan.windows.len(),
            tabs_opened: 0,
            groups_created: 0,
            skipped_duplicate: plan.skipped_count(SkipReason::Duplicate),
            skipped_already_open: plan.skipped_count(SkipReason::AlreadyOpen),
            skipped_unsafe_url: plan.skipped_count(SkipReason::UnsafeUrl),
            skipped_private: plan.skipped_count(SkipReason::PrivateTab)
                + plan.skipped_count(SkipReason::PrivateWindow),
            skipped_other: plan.skipped.len(),
        };
        summary.skipped_other -= summary.skipped_duplicate
            + summary.skipped_already_open
            + summary.skipped_unsafe_url
            + summary.skipped_private;
        // Open tabs, tracking live ids so pin/group fixups
        // survive the strip reordering those operations do.
        let mut opened: Vec<(u64, Option<(u64, u64)>, bool)> = Vec::new();
        for window in &plan.windows {
            for tab in &window.tabs {
                if self.session.tabs().len() >= crate::session::MAX_TABS {
                    summary.skipped_other += 1;
                    continue;
                }
                let index = self
                    .session
                    .open_tab(NavEntry::new(tab.url.clone(), tab.title.clone()), false);
                let live_id = self.session.tabs()[index].id;
                self.session.activate(index);
                let active = self.session.active_mut();
                active.zoom = tab.zoom;
                active.scroll = tab.scroll_y;
                active.back = tab.back.clone();
                active.forward = tab.forward.clone();
                active.group_id = None;
                opened.push((
                    live_id,
                    tab.group_id.map(|gid| (window.source_window_id, gid)),
                    tab.pinned,
                ));
                summary.tabs_opened += 1;
            }
        }
        // Pin after opening (pinning reorders the strip).
        for (live_id, _, pinned) in &opened {
            if *pinned {
                if let Some(index) = self.session.tabs().iter().position(|t| t.id == *live_id) {
                    if !self.session.tabs()[index].pinned {
                        self.session.toggle_pin(index);
                    }
                }
            }
        }
        // Recreate each source group over its opened members.
        for window in &plan.windows {
            for group in &window.groups {
                let indices: Vec<usize> = opened
                    .iter()
                    .filter(|(_, source, pinned)| {
                        !pinned && *source == Some((window.source_window_id, group.id))
                    })
                    .filter_map(|(live_id, _, _)| {
                        self.session.tabs().iter().position(|t| t.id == *live_id)
                    })
                    .collect();
                if indices.len() > 1 || (indices.len() == 1 && !group.name.is_empty()) {
                    if let Some(new_id) =
                        self.session
                            .create_group(&indices, &group.name, group.color)
                    {
                        if group.collapsed {
                            self.session.set_group_collapsed(new_id, true);
                        }
                        summary.groups_created += 1;
                    }
                }
            }
        }
        self.log(
            now,
            "restore_session_snapshot",
            format!(
                "snapshot {}: {} tab(s) opened, {} group(s), {} skipped",
                summary.snapshot_id,
                summary.tabs_opened,
                summary.groups_created,
                plan.skipped.len()
            ),
            true,
            "close the opened tabs to undo",
        );
        Ok(summary)
    }

    /// Forget one stored snapshot. Erasure: confirmation is
    /// always required, like history erasure.
    pub fn discard_session_snapshot(
        &mut self,
        snapshot_id: u64,
        confirmed: bool,
        now: i64,
    ) -> Result<(), String> {
        self.gate_destructive("discard_session_snapshot", confirmed, now)?;
        if self.restore_store.discard(snapshot_id) {
            self.log(
                now,
                "discard_session_snapshot",
                format!("snapshot {snapshot_id} discarded"),
                true,
                "cannot be undone",
            );
            Ok(())
        } else {
            self.log(
                now,
                "discard_session_snapshot",
                format!("no snapshot {snapshot_id}"),
                false,
                "no state changed",
            );
            Err(format!("no session snapshot {snapshot_id}"))
        }
    }

    pub fn remove_bookmark(&mut self, id: u64, confirmed: bool, now: i64) -> Result<(), String> {
        self.gate("remove_bookmark", confirmed, now)?;
        let url = self
            .bookmarks
            .items()
            .iter()
            .find(|b| b.id == id)
            .map(|b| b.url.clone());
        if self.bookmarks.remove(id) {
            self.log(
                now,
                "remove_bookmark",
                format!(
                    "removed bookmark {id} {}",
                    redact_url_for_audit(&url.unwrap_or_default())
                ),
                true,
                "re-add the bookmark to undo",
            );
            Ok(())
        } else {
            self.log(
                now,
                "remove_bookmark",
                format!("no bookmark {id}"),
                false,
                "no state changed",
            );
            Err(format!("no bookmark with id {id}"))
        }
    }

    /// Save a page for later. The stored URL is the resolved,
    /// normalized one (never raw input); internal/data/script
    /// addresses are refused by the model's storage discipline.
    /// Re-saving a listed URL refreshes it and marks it unread.
    pub fn save_reading_item(
        &mut self,
        title: &str,
        url: &str,
        tags: &[&str],
        confirmed: bool,
        now: i64,
    ) -> Result<u64, String> {
        self.gate("save_reading_item", confirmed, now)?;
        let entry = match self.resolve(url) {
            Ok(entry) => entry,
            Err(reason) => {
                self.log(
                    now,
                    "save_reading_item",
                    format!("refused url {}: {reason}", redact_url_for_audit(url)),
                    false,
                    "no state changed",
                );
                return Err(reason);
            }
        };
        let title = if title.trim().is_empty() {
            entry.title.as_str()
        } else {
            title
        };
        match self
            .reading_list
            .save(&entry.url, title, tags, "", now.max(0) as u64)
        {
            Some(id) => {
                self.log(
                    now,
                    "save_reading_item",
                    format!("saved {} as item {id}", redact_url_for_audit(&entry.url)),
                    true,
                    "remove the reading-list item to undo",
                );
                Ok(id)
            }
            None => {
                self.log(
                    now,
                    "save_reading_item",
                    format!(
                        "refused url {}: not storable or list full",
                        redact_url_for_audit(&entry.url)
                    ),
                    false,
                    "no state changed",
                );
                Err("page cannot be saved to the reading list".into())
            }
        }
    }

    pub fn set_reading_item_read(
        &mut self,
        id: u64,
        read: bool,
        confirmed: bool,
        now: i64,
    ) -> Result<(), String> {
        self.gate("set_reading_item_read", confirmed, now)?;
        let done = if read {
            self.reading_list.mark_read(id, now.max(0) as u64)
        } else {
            self.reading_list.mark_unread(id)
        };
        if done {
            self.log(
                now,
                "set_reading_item_read",
                format!("item {id} read={read}"),
                true,
                "toggle the read state to undo",
            );
            Ok(())
        } else {
            self.log(
                now,
                "set_reading_item_read",
                format!("no reading-list item {id}"),
                false,
                "no state changed",
            );
            Err(format!("no reading-list item with id {id}"))
        }
    }

    pub fn remove_reading_item(
        &mut self,
        id: u64,
        confirmed: bool,
        now: i64,
    ) -> Result<(), String> {
        self.gate("remove_reading_item", confirmed, now)?;
        let url = self
            .reading_list
            .items()
            .iter()
            .find(|i| i.id == id)
            .map(|i| i.url.clone());
        if self.reading_list.remove(id) {
            self.log(
                now,
                "remove_reading_item",
                format!(
                    "removed item {id} {}",
                    redact_url_for_audit(&url.unwrap_or_default())
                ),
                true,
                "re-save the page to undo",
            );
            Ok(())
        } else {
            self.log(
                now,
                "remove_reading_item",
                format!("no reading-list item {id}"),
                false,
                "no state changed",
            );
            Err(format!("no reading-list item with id {id}"))
        }
    }

    /// Bulk erasure of read items: confirmation always required,
    /// like other destructive verbs.
    pub fn clear_read_reading_items(&mut self, confirmed: bool, now: i64) -> Result<usize, String> {
        self.gate_destructive("clear_read_reading_items", confirmed, now)?;
        let removed = self.reading_list.clear_read();
        self.log(
            now,
            "clear_read_reading_items",
            format!("removed {removed} read item(s)"),
            true,
            "cleared items cannot be restored",
        );
        Ok(removed)
    }

    /// Editor verb: replace title/tags/note of one item.
    /// `None` leaves a field untouched. The audit detail
    /// records field sizes only — note/title text is user
    /// content and never enters the audit trail.
    pub fn update_reading_item(
        &mut self,
        id: u64,
        title: Option<&str>,
        tags: Option<&[&str]>,
        note: Option<&str>,
        confirmed: bool,
        now: i64,
    ) -> Result<(), String> {
        self.gate("update_reading_item", confirmed, now)?;
        if self.reading_list.update(id, title, tags, note) {
            self.log(
                now,
                "update_reading_item",
                format!(
                    "item {id} edited (title {}, {} tag(s), note {} chars)",
                    if title.is_some() { "set" } else { "kept" },
                    tags.map(|t| t.len()).unwrap_or(0),
                    note.map(|n| n.chars().count()).unwrap_or(0),
                ),
                true,
                "edit the item again to undo",
            );
            Ok(())
        } else {
            self.log(
                now,
                "update_reading_item",
                format!("no reading-list item {id}"),
                false,
                "no state changed",
            );
            Err(format!("no reading-list item with id {id}"))
        }
    }

    /// Bulk read of user-saved pages: read grant plus an
    /// audit entry with counts only (never URLs/titles).
    pub fn export_reading_list(&mut self, now: i64) -> Result<String, String> {
        if let Err(reason) = self.read_gate() {
            self.log(
                now,
                "export_reading_list",
                "refused: no read permission".into(),
                false,
                "no state changed",
            );
            return Err(reason);
        }
        let html = self.reading_list.export_html();
        self.log(
            now,
            "export_reading_list",
            format!(
                "exported {} item(s), {} bytes",
                self.reading_list.len(),
                html.len()
            ),
            true,
            "read-only",
        );
        Ok(html)
    }

    /// One offline snapshot's captured text (Leap-19).
    /// Read grant plus audit by counts; paragraph text never
    /// enters the audit detail.
    pub fn reading_snapshot(&mut self, id: u64, now: i64) -> Result<ReadingSnapshotView, String> {
        if let Err(reason) = self.read_gate() {
            self.log(
                now,
                "reading_snapshot",
                "refused: no read permission".into(),
                false,
                "no state changed",
            );
            return Err(reason);
        }
        let item = self
            .reading_list
            .items()
            .iter()
            .find(|i| i.id == id)
            .cloned();
        match item {
            Some(item) => match &item.snapshot {
                Some(snap) => {
                    let view = ReadingSnapshotView {
                        id: item.id,
                        title: item.title.clone(),
                        url: item.url.clone(),
                        captured_unix: snap.captured_unix,
                        word_count: snap.word_count,
                        reading_minutes: snap.reading_minutes(),
                        sha256: snap.sha256.clone(),
                        has_favicon: item.favicon.is_some(),
                        paragraphs: snap.paragraphs.clone(),
                    };
                    self.log(
                        now,
                        "reading_snapshot",
                        format!(
                            "snapshot {id}: {} paragraph(s), {} word(s)",
                            view.paragraphs.len(),
                            view.word_count
                        ),
                        true,
                        "read-only",
                    );
                    Ok(view)
                }
                None => {
                    self.log(
                        now,
                        "reading_snapshot",
                        format!("no snapshot for item {id}"),
                        false,
                        "no state changed",
                    );
                    Err(format!("reading-list item {id} has no offline snapshot"))
                }
            },
            None => {
                self.log(
                    now,
                    "reading_snapshot",
                    format!("no item {id}"),
                    false,
                    "no state changed",
                );
                Err(format!("no reading-list item with id {id}"))
            }
        }
    }

    /// Standalone HTML archive of one snapshot (`Some(id)`)
    /// or every held snapshot (`None`). Audited bulk read,
    /// counts/bytes only.
    pub fn export_reading_snapshot(&mut self, id: Option<u64>, now: i64) -> Result<String, String> {
        if let Err(reason) = self.read_gate() {
            self.log(
                now,
                "export_reading_snapshot",
                "refused: no read permission".into(),
                false,
                "no state changed",
            );
            return Err(reason);
        }
        let (html, count) = match id {
            Some(id) => match self.reading_list.export_snapshot_html(id) {
                Some(html) => (html, 1),
                None => {
                    self.log(
                        now,
                        "export_reading_snapshot",
                        format!("no snapshot for item {id}"),
                        false,
                        "no state changed",
                    );
                    return Err(format!("reading-list item {id} has no offline snapshot"));
                }
            },
            None => (
                self.reading_list.export_snapshots_html(),
                self.reading_list.snapshot_count(),
            ),
        };
        self.log(
            now,
            "export_reading_snapshot",
            format!("exported {count} snapshot(s), {} bytes", html.len()),
            true,
            "read-only",
        );
        Ok(html)
    }

    /// Delete one item's offline snapshot (the item, tags,
    /// note and favicon stay). Erasure: always confirmed.
    pub fn clear_reading_snapshot(
        &mut self,
        id: u64,
        confirmed: bool,
        now: i64,
    ) -> Result<(), String> {
        self.gate_destructive("clear_reading_snapshot", confirmed, now)?;
        if self.reading_list.clear_snapshot(id) {
            self.log(
                now,
                "clear_reading_snapshot",
                format!("snapshot for item {id} deleted"),
                true,
                "re-save the loaded page to capture a new snapshot",
            );
            Ok(())
        } else {
            self.log(
                now,
                "clear_reading_snapshot",
                format!("no snapshot for item {id}"),
                false,
                "no state changed",
            );
            Err(format!("reading-list item {id} has no offline snapshot"))
        }
    }

    /// Bulk merge from a Netscape file. Always confirmed
    /// (bulk state change), size-capped, audited by counts.
    pub fn import_reading_list(
        &mut self,
        html: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<usize, String> {
        self.gate_destructive("import_reading_list", confirmed, now)?;
        if html.len() > crate::library::MAX_IMPORT_BYTES {
            self.log(
                now,
                "import_reading_list",
                format!("refused: {} bytes over the import cap", html.len()),
                false,
                "no state changed",
            );
            return Err("import file is too large".into());
        }
        let added = self.reading_list.import_html(html, now.max(0) as u64);
        self.log(
            now,
            "import_reading_list",
            format!(
                "imported {added} new item(s); list now {}",
                self.reading_list.len()
            ),
            true,
            "remove imported items to undo",
        );
        Ok(added)
    }

    pub fn cancel_download(&mut self, id: u64, confirmed: bool, now: i64) -> Result<(), String> {
        self.gate("cancel_download", confirmed, now)?;
        if self.downloads.cancel(id) {
            self.log(
                now,
                "cancel_download",
                format!("cancelled download {id}"),
                true,
                "a cancelled download restarts as a new download; paused/failed ones can retry",
            );
            Ok(())
        } else {
            self.log(
                now,
                "cancel_download",
                format!("download {id} missing or already finished"),
                false,
                "no state changed",
            );
            Err(format!("no unfinished download with id {id}"))
        }
    }

    /// Queue a paused/failed download for retry and return
    /// the resume plan the fetch layer must follow. Honest
    /// scope: this records the retry (bounded attempts, held
    /// bytes kept only for a validator-backed range resume);
    /// the host/GUI performs the actual fetch, as with tab
    /// open/navigate recording.
    pub fn retry_download(&mut self, id: u64, confirmed: bool, now: i64) -> Result<String, String> {
        self.gate("retry_download", confirmed, now)?;
        match self.downloads.retry(id) {
            Some(plan) => {
                let description = match &plan {
                    crate::library::ResumePlan::Fresh { reason } => {
                        format!("restart from byte 0 ({reason})")
                    }
                    crate::library::ResumePlan::Range { from, .. } => {
                        format!("range-resume from byte {from} with If-Range validator")
                    }
                    crate::library::ResumePlan::VerifyOnly => {
                        "all bytes held; verification only".to_string()
                    }
                    crate::library::ResumePlan::NotResumable { reason } => {
                        format!("not resumable ({reason})")
                    }
                };
                self.log(
                    now,
                    "retry_download",
                    format!("queued download {id}: {description}"),
                    true,
                    "cancel the download to undo the queued retry",
                );
                Ok(description)
            }
            None => {
                self.log(
                    now,
                    "retry_download",
                    format!("download {id} missing or not resumable"),
                    false,
                    "no state changed",
                );
                Err(format!("download {id} is missing or not resumable"))
            }
        }
    }

    /// "Forget this site": erase every history entry from
    /// one host. Destructive gate; bookmarks and the reading
    /// list are user-saved and untouched. The audit detail
    /// names the host only, never the erased URLs.
    pub fn forget_history_host(
        &mut self,
        host: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<usize, String> {
        self.gate_destructive("forget_history_host", confirmed, now)?;
        let clean_host = crate::library::clean_display_text(host, 256);
        let removed = self.history.forget_host(&clean_host);
        self.log(
            now,
            "forget_history_host",
            format!("erased {removed} history entr(ies) for host {clean_host}"),
            true,
            "history erasure cannot be undone",
        );
        Ok(removed)
    }

    pub fn remove_history_entry(
        &mut self,
        url: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<(), String> {
        self.gate_destructive("remove_history_entry", confirmed, now)?;
        if self.history.remove(url) {
            self.log(
                now,
                "remove_history_entry",
                format!("erased history entry {}", redact_url_for_audit(url)),
                true,
                "history erasure cannot be undone",
            );
            Ok(())
        } else {
            self.log(
                now,
                "remove_history_entry",
                format!("no history entry {}", redact_url_for_audit(url)),
                false,
                "no state changed",
            );
            Err(format!("no history entry for {url}"))
        }
    }

    /// Download `url` through the engine and save it
    /// atomically (collision-safe name) into `dest_dir`, or
    /// the user's Downloads folder when None. Always requires
    /// explicit confirmation: it writes a file and uses the
    /// network. The recorded download is returned complete or
    /// failed with the honest reason; a refused scheme or
    /// missing confirmation is an error and audited.
    pub fn start_download(
        &mut self,
        url: &str,
        confirmed: bool,
        now: i64,
        dest_dir: Option<&std::path::Path>,
    ) -> Result<Download, String> {
        self.start_download_with(url, confirmed, now, dest_dir, crate::engine::fetch_download)
    }

    fn start_download_with(
        &mut self,
        url: &str,
        confirmed: bool,
        now: i64,
        dest_dir: Option<&std::path::Path>,
        fetch: impl FnOnce(&str) -> Result<crate::engine::Fetched, crate::engine::FetchError>,
    ) -> Result<Download, String> {
        self.gate_destructive("start_download", confirmed, now)?;
        // Public http/https only, checked before any fetch:
        // file:/data: would copy local files into Downloads,
        // loopback/private/link-local would reach internal
        // services. Confirmation does not override this.
        let mut url = match crate::engine::validate_download_url(url) {
            Ok(url) => url,
            Err(reason) => {
                self.log(
                    now,
                    "start_download",
                    format!(
                        "refused download URL {}: {reason}",
                        redact_url_for_audit(url)
                    ),
                    false,
                    "no state changed",
                );
                return Err(reason);
            }
        };
        // HTTPS-only applies to agent downloads too (public
        // hosts only reach this point, so no local exemption).
        if self.privacy.https_only && url.starts_with("http://") {
            url = format!("https://{}", &url["http://".len()..]);
        }
        let url = url.as_str();
        let fetched = match fetch(url) {
            Ok(fetched) => fetched,
            Err(e) => {
                let id = self.downloads.start(url, None, now.max(0) as u64);
                self.downloads.fail(id, format!("Download failed: {e}"));
                self.log(
                    now,
                    "start_download",
                    format!("failed {}: {e}", redact_url_for_audit(url)),
                    false,
                    "failed entry can be cleared",
                );
                return Ok(self
                    .downloads
                    .items()
                    .iter()
                    .find(|d| d.id == id)
                    .cloned()
                    .unwrap());
            }
        };
        let disposition = crate::downloads::decide(
            &fetched.final_url,
            &fetched.content_type,
            &fetched.headers,
            None,
        );
        let filename = match disposition {
            crate::downloads::NavigationDisposition::Download { filename, .. } => filename,
            crate::downloads::NavigationDisposition::Render => {
                crate::library::filename_from_url(&fetched.final_url)
            }
        };
        let total = fetched.bytes.len() as u64;
        let id = self.downloads.start_named(
            &fetched.final_url,
            &filename,
            Some(total),
            now.max(0) as u64,
        );
        let fail = |api: &mut Self, message: String| -> Download {
            api.downloads.fail(id, message.clone());
            api.log(
                now,
                "start_download",
                format!(
                    "failed {}: {message}",
                    redact_url_for_audit(&fetched.final_url)
                ),
                false,
                "failed entry can be cleared",
            );
            api.downloads
                .items()
                .iter()
                .find(|d| d.id == id)
                .cloned()
                .unwrap()
        };
        if fetched.truncated {
            return Ok(fail(
                self,
                "Download failed: larger than the 32 MiB download limit; nothing was saved".into(),
            ));
        }
        if !(200..300).contains(&fetched.status) {
            return Ok(fail(
                self,
                format!(
                    "Download failed: server returned {} {}",
                    fetched.status, fetched.status_text
                ),
            ));
        }
        let (etag, last_modified) = crate::downloads::validators_from_headers(&fetched.headers);
        self.downloads
            .note_response(id, Some(total), etag.as_deref(), last_modified.as_deref());
        let digest = match self.downloads.verify_bytes(id, &fetched.bytes) {
            Ok(digest) => digest,
            Err(msg) => return Ok(fail(self, format!("Download failed: {msg}"))),
        };
        let dir = dest_dir
            .map(|d| d.to_path_buf())
            .unwrap_or_else(|| crate::downloads::downloads_dir(None));
        match crate::downloads::save_download(&dir, &filename, &fetched.bytes) {
            Ok(path) => {
                self.downloads
                    .complete_verified(id, total, &path.to_string_lossy(), Some(&digest));
                let warning = if crate::downloads::is_executable_name(&filename) {
                    " (executable file type - verify before opening)"
                } else {
                    ""
                };
                self.log(
                    now,
                    "start_download",
                    format!(
                        "downloaded {} to {}{warning}",
                        redact_url_for_audit(&fetched.final_url),
                        path.file_name()
                            .map(|n| n.to_string_lossy().into_owned())
                            .unwrap_or_default()
                    ),
                    true,
                    "delete the saved file to undo",
                );
                Ok(self
                    .downloads
                    .items()
                    .iter()
                    .find(|d| d.id == id)
                    .cloned()
                    .unwrap())
            }
            Err(e) => Ok(fail(self, format!("Download failed: could not save: {e}"))),
        }
    }

    pub fn clear_data(
        &mut self,
        selection: ClearSelection,
        confirmed: bool,
        now: i64,
    ) -> Result<ClearReport, String> {
        self.gate_destructive("clear_data", confirmed, now)?;
        // Counts come from the real engine jar/cache, and the
        // clear empties them, not just the counters.
        let (storage_origins, storage_entries) = crate::storage::storage_counts();
        let (sw_registrations, _sw_origins, sw_cache_entries, _sw_bytes) =
            crate::service_worker::sw_counts();
        self.stores = DataStores {
            cookie_count: crate::engine::cookie_count(),
            cache_bytes: crate::engine::cache_bytes(),
            storage_origins,
            storage_entries,
            service_worker_registrations: sw_registrations,
            cache_storage_entries: sw_cache_entries,
        };
        if selection.cookies {
            crate::engine::clear_cookies();
        }
        if selection.cache {
            crate::engine::clear_cache();
        }
        if selection.storage {
            crate::storage::clear_web_storage();
        }
        if selection.service_workers {
            crate::service_worker::clear_service_workers();
            crate::js::sw_drop_all_worker_realms();
        }
        let report = apply_clear(
            selection,
            &mut self.history,
            &mut self.downloads,
            &mut self.stores,
        );
        self.log(
            now,
            "clear_data",
            format!(
                "cleared {} history, {} downloads, {} cookies, {} cache bytes, {} storage entries",
                report.history_removed,
                report.downloads_removed,
                report.cookies_removed,
                report.cache_bytes_removed,
                report.storage_entries_removed
            ),
            true,
            "clearing browsing data cannot be undone",
        );
        Ok(report)
    }

    // ---- service workers (Leap-18) ----
    // Listing is history-gated and audited (scopes reveal
    // visited origins); unregister is destructive control.

    pub fn list_service_workers(&mut self, now: i64) -> Result<Vec<ServiceWorkerView>, String> {
        if !self.permissions.can_read_history {
            self.log(
                now,
                "list_service_workers",
                "refused: no history permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: service-worker listing needs the history grant".into());
        }
        fn state_name(state: crate::service_worker::WorkerState) -> &'static str {
            state.js_name()
        }
        let views: Vec<ServiceWorkerView> = crate::service_worker::sw_registrations()
            .into_iter()
            .take(MAX_RESULTS)
            .map(|reg| {
                let origin = crate::storage::origin_for_url(&reg.scope).unwrap_or_default();
                let (cache_names, cache_entries, cache_bytes) =
                    crate::service_worker::sw_cache_summary(&origin);
                ServiceWorkerView {
                    live_clients: crate::service_worker::sw_clients_for_scope(&reg.scope, true)
                        .len(),
                    claimed: crate::service_worker::sw_is_claimed(&reg.scope),
                    installing_state: reg.installing.as_ref().map(|w| state_name(w.state)),
                    waiting_state: reg.waiting.as_ref().map(|w| state_name(w.state)),
                    active_state: reg.active.as_ref().map(|w| state_name(w.state)),
                    cache_names,
                    cache_entries,
                    cache_bytes,
                    sync_tags: reg.sync_tags.clone(),
                    navigation_preload_enabled: reg.navigation_preload_enabled,
                    scope: redact_url_for_audit(&reg.scope),
                    script_url: redact_url_for_audit(&reg.script_url),
                }
            })
            .collect();
        self.log(
            now,
            "list_service_workers",
            format!("{} registrations returned", views.len()),
            true,
            "read-only",
        );
        Ok(views)
    }

    /// Unregister one registration by exact scope. Always
    /// confirmation-gated (destructive), audited either way;
    /// the retained worker realm is dropped with it.
    pub fn unregister_service_worker(
        &mut self,
        scope: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<bool, String> {
        self.gate_destructive("unregister_service_worker", confirmed, now)?;
        let workers: Vec<crate::service_worker::Worker> =
            crate::service_worker::sw_registration_by_scope(scope)
                .map(|reg| {
                    [reg.installing, reg.waiting, reg.active]
                        .into_iter()
                        .flatten()
                        .collect()
                })
                .unwrap_or_default();
        let removed = crate::service_worker::sw_unregister(scope);
        if removed {
            // Queue `redundant` statechange for page
            // listeners (Leap-19), then kill the realm.
            crate::js::sw_worker_unregistered(scope, &workers);
            crate::js::sw_drop_worker_realm(scope);
        }
        self.log(
            now,
            "unregister_service_worker",
            format!(
                "{} {}",
                if removed {
                    "unregistered"
                } else {
                    "no registration at"
                },
                redact_url_for_audit(scope)
            ),
            removed,
            "the site may re-register on next visit; cache storage is kept",
        );
        Ok(removed)
    }

    // ---- site permissions (Leap-9) ----
    // Reading decisions is ordinary read. Writing is
    // tightening-only: an agent may move a site to Block or
    // Ask, and may forget a decision only when the fallback
    // would not Allow. Granting Allow -- per site or as a
    // default -- is a permission-changing act and stays
    // user-only, exactly like privacy settings above. Every
    // write attempt, allowed or refused, is audited with the
    // origin (never a full URL).

    fn permission_view(
        &self,
        origin: &str,
        kind: PermissionKind,
        now: u64,
    ) -> Option<SitePermissionView> {
        let eff = self.site_permissions.effective(origin, kind, now)?;
        Some(SitePermissionView {
            origin: crate::permissions::origin_key(origin)?,
            kind: kind.name(),
            decision: eff.decision.name(),
            source: eff.source.name(),
            expires_unix: eff.expires_unix,
        })
    }

    /// Defaults (origin "*") plus stored site decisions
    /// matching `query`, capped like every other read.
    pub fn list_site_permissions(
        &self,
        query: &str,
        now: i64,
    ) -> Result<Vec<SitePermissionView>, String> {
        self.read_gate()?;
        let now_u = now.max(0) as u64;
        let mut out: Vec<SitePermissionView> = self
            .site_permissions
            .default_rows()
            .into_iter()
            .map(|row| SitePermissionView {
                origin: "*".to_string(),
                kind: row.kind.name(),
                decision: row.decision.name(),
                source: "default",
                expires_unix: None,
            })
            .collect();
        out.extend(
            self.site_permissions
                .site_rows(query, now_u)
                .into_iter()
                .filter(|row| !row.expired)
                .take(MAX_RESULTS)
                .map(|row| SitePermissionView {
                    origin: row.origin,
                    kind: row.kind.name(),
                    decision: row.decision.name(),
                    source: "site",
                    expires_unix: row.expires_unix,
                }),
        );
        Ok(out)
    }

    /// Effective decision for one origin/kind pair.
    pub fn site_permission(
        &self,
        origin: &str,
        kind: &str,
        now: i64,
    ) -> Result<SitePermissionView, String> {
        self.read_gate()?;
        let kind = PermissionKind::from_name(kind)
            .ok_or_else(|| format!("unknown permission kind: {kind}"))?;
        self.permission_view(origin, kind, now.max(0) as u64)
            .ok_or_else(|| "origin cannot carry site permissions".to_string())
    }

    /// Tighten one site decision to Block or Ask, optionally
    /// expiring after `ttl_secs`. Allow is refused as
    /// never-delegable, confirmation or not.
    pub fn set_site_permission(
        &mut self,
        origin: &str,
        kind: &str,
        decision: &str,
        ttl_secs: Option<u64>,
        confirmed: bool,
        now: i64,
    ) -> Result<SitePermissionView, String> {
        self.gate("set_site_permission", confirmed, now)?;
        let refuse = |api: &mut Self, reason: String| -> String {
            api.log(
                now,
                "set_site_permission",
                format!("refused: {reason}"),
                false,
                "no state changed",
            );
            reason
        };
        let Some(kind) = PermissionKind::from_name(kind) else {
            return Err(refuse(self, format!("unknown permission kind: {kind}")));
        };
        let Some(decision) = Decision::from_name(decision) else {
            return Err(refuse(self, format!("unknown decision: {decision}")));
        };
        if decision == Decision::Allow {
            return Err(refuse(
                self,
                "never delegable: granting allow is user-only".into(),
            ));
        }
        let Some(origin_key) = crate::permissions::origin_key(origin) else {
            return Err(refuse(self, "origin cannot carry site permissions".into()));
        };
        if !self
            .site_permissions
            .set(&origin_key, kind, decision, now.max(0) as u64, ttl_secs)
        {
            return Err(refuse(self, "decision refused (zero expiry?)".into()));
        }
        self.log(
            now,
            "set_site_permission",
            format!(
                "{} {} -> {}{}",
                origin_key,
                kind.name(),
                decision.name(),
                ttl_secs.map(|t| format!(" for {t}s")).unwrap_or_default()
            ),
            true,
            "reset_site_permission to undo",
        );
        Ok(self
            .permission_view(&origin_key, kind, now.max(0) as u64)
            .expect("just set"))
    }

    /// Forget one site decision. Refused when forgetting
    /// would expose an Allow default -- that would be a
    /// grant by the back door.
    pub fn reset_site_permission(
        &mut self,
        origin: &str,
        kind: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<bool, String> {
        self.gate_destructive("reset_site_permission", confirmed, now)?;
        let Some(kind) = PermissionKind::from_name(kind) else {
            self.log(
                now,
                "reset_site_permission",
                "refused: unknown permission kind".into(),
                false,
                "no state changed",
            );
            return Err(format!("unknown permission kind: {kind}"));
        };
        let Some(origin_key) = crate::permissions::origin_key(origin) else {
            self.log(
                now,
                "reset_site_permission",
                "refused: origin cannot carry site permissions".into(),
                false,
                "no state changed",
            );
            return Err("origin cannot carry site permissions".into());
        };
        if self.site_permissions.default_for(kind) == Decision::Allow
            && !(kind.requires_secure_context()
                && !crate::permissions::is_secure_origin(&origin_key))
        {
            self.log(
                now,
                "reset_site_permission",
                format!(
                    "refused: {} {} would fall back to allow",
                    origin_key,
                    kind.name()
                ),
                false,
                "no state changed",
            );
            return Err("never delegable: reset would fall back to an allow default".into());
        }
        let removed = self.site_permissions.reset(&origin_key, kind);
        self.log(
            now,
            "reset_site_permission",
            format!(
                "{} {} reset (was present: {removed})",
                origin_key,
                kind.name()
            ),
            true,
            "set_site_permission to re-tighten",
        );
        Ok(removed)
    }

    // ---- import/export + permission planning (Leap-12) ----
    // Dry-run planning only: counts and outcomes, never URLs,
    // titles or file contents. Applying an import, writing an
    // export file, and granting a permission stay user/GUI
    // acts. Every planning verb is audited with counts (and,
    // for permissions, the canonical origin) only.

    fn import_plan_view(
        &mut self,
        verb: &'static str,
        text: &str,
        target: ImportTarget,
        now: i64,
    ) -> ImportPlanView {
        let policy = ImportPolicy {
            target,
            ..ImportPolicy::default()
        };
        let plan = plan_import(
            text,
            None,
            &self.bookmarks,
            &self.history,
            &policy,
            now.max(0) as u64,
        );
        let report = &plan.report;
        self.log(
            now,
            verb,
            format!(
                "dry-run {} import of {} bytes: {} candidate(s), add {} bookmark(s)/{} history, update {} bookmark(s)/{} history, reject {}, parse error: {}",
                report.format.name(),
                text.len(),
                report.total_candidates,
                report.add_bookmarks,
                report.add_history,
                report.update_bookmarks,
                report.update_history,
                report.rejected,
                report.parse_error.is_some(),
            ),
            report.parse_error.is_none(),
            "read-only",
        );
        ImportPlanView {
            format: report.format.name(),
            total_candidates: report.total_candidates,
            add_bookmarks: report.add_bookmarks,
            update_bookmarks: report.update_bookmarks,
            add_history: report.add_history,
            update_history: report.update_history,
            duplicates_in_import: report.duplicates_in_import,
            skipped_existing: report.skipped_existing,
            skipped_over_limit: report.skipped_over_limit,
            rejected: report.rejected,
            gated_bookmarklets: report.gated_bookmarklets,
            credentials_stripped: report.credentials_stripped,
            folders_to_create: report.folders_to_create,
            parse_error: report.parse_error.is_some(),
        }
    }

    /// Dry-run a bookmark import (Netscape HTML or JSON).
    /// Bookmarks are user-saved, so the ordinary read grant
    /// suffices; history candidates in the file are skipped.
    pub fn plan_bookmark_import(&mut self, text: &str, now: i64) -> Result<ImportPlanView, String> {
        if let Err(reason) = self.read_gate() {
            self.log(
                now,
                "plan_bookmark_import",
                "refused: no read permission".into(),
                false,
                "no state changed",
            );
            return Err(reason);
        }
        Ok(self.import_plan_view("plan_bookmark_import", text, ImportTarget::Bookmarks, now))
    }

    /// Dry-run a history import. Comparing against existing
    /// history reveals history-derived counts, so this needs
    /// the history grant and is audited either way.
    pub fn plan_history_import(&mut self, text: &str, now: i64) -> Result<ImportPlanView, String> {
        if !self.permissions.can_read_history {
            self.log(
                now,
                "plan_history_import",
                "refused: no history permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read browsing history".into());
        }
        Ok(self.import_plan_view("plan_history_import", text, ImportTarget::History, now))
    }

    /// Dry-run a library export: counts and exact byte size,
    /// never the contents. Including history needs the
    /// history grant.
    pub fn plan_library_export(
        &mut self,
        format: &str,
        include_history: bool,
        now: i64,
    ) -> Result<ExportPlanView, String> {
        if let Err(reason) = self.read_gate() {
            self.log(
                now,
                "plan_library_export",
                "refused: no read permission".into(),
                false,
                "no state changed",
            );
            return Err(reason);
        }
        if include_history && !self.permissions.can_read_history {
            self.log(
                now,
                "plan_library_export",
                "refused: history export needs the history grant".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read browsing history".into());
        }
        let Some(format) = ExportFormat::from_name(format) else {
            self.log(
                now,
                "plan_library_export",
                "refused: unknown export format".into(),
                false,
                "no state changed",
            );
            return Err(format!("unknown export format: {format}"));
        };
        let policy = ExportPolicy {
            format,
            include_history,
            history_as_folder: true,
            ..ExportPolicy::default()
        };
        let plan = plan_export(&self.bookmarks, &self.history, &policy, now.max(0) as u64);
        let report = &plan.report;
        self.log(
            now,
            "plan_library_export",
            format!(
                "dry-run {} export: {} bookmark(s), {} history, {} bytes",
                report.format.name(),
                report.bookmarks_included,
                report.history_included,
                report.bytes,
            ),
            true,
            "read-only",
        );
        Ok(ExportPlanView {
            format: report.format.name(),
            bookmarks_included: report.bookmarks_included,
            history_included: report.history_included,
            excluded: report.excluded_unsafe
                + report.excluded_filter
                + report.excluded_over_limit
                + report.duplicates_excluded,
            bytes: report.bytes,
        })
    }

    /// Resolve what a permission request would do right now.
    /// Peeks: a one-time decision is reported, not consumed,
    /// and nothing is granted.
    pub fn plan_site_permission(
        &mut self,
        origin: &str,
        kind: &str,
        top_level_origin: Option<&str>,
        user_gesture: bool,
        now: i64,
    ) -> Result<PermissionPlanView, String> {
        if let Err(reason) = self.read_gate() {
            self.log(
                now,
                "plan_site_permission",
                "refused: no read permission".into(),
                false,
                "no state changed",
            );
            return Err(reason);
        }
        let plan = self.permission_planner.plan_named(
            &self.site_permissions,
            origin,
            kind,
            top_level_origin,
            user_gesture,
            now.max(0) as u64,
        );
        self.log(
            now,
            "plan_site_permission",
            format!(
                "{} {} -> {} ({})",
                plan.origin.as_deref().unwrap_or("(invalid origin)"),
                plan.kind_name,
                plan.outcome.name(),
                plan.source.name(),
            ),
            true,
            "read-only",
        );
        Ok(PermissionPlanView {
            origin: plan.origin,
            kind: plan.kind_name,
            outcome: plan.outcome.name(),
            source: plan.source.name(),
            matched_origin: plan.matched_origin,
            expires_unix: plan.expires_unix,
            would_consume_one_time: plan.would_consume_one_time,
            default_prompt_option: plan.prompt.map(|p| p.default_option.name()),
        })
    }

    /// Dry-run the download-queue schedule over the current
    /// download list (Leap-13): concurrency/per-host caps,
    /// priority aging, bandwidth/disk budgets, retry backoff,
    /// stall restart and duplicate holds, as counts only.
    /// Read-gated and audited; nothing is started, paused or
    /// renamed -- execution stays with the GUI and the
    /// confirmed `start_download`/`retry_download` verbs.
    /// The facade has no progress/throughput signals, so
    /// stall detection does not engage here; the GUI host
    /// supplies those through `download_queue` directly.
    pub fn plan_download_queue(
        &mut self,
        max_concurrent: usize,
        max_per_host: usize,
        bandwidth_cap_bps: Option<u64>,
        now: i64,
    ) -> Result<DownloadQueuePlanView, String> {
        if let Err(reason) = self.read_gate() {
            self.log(
                now,
                "plan_download_queue",
                "refused: no read permission".into(),
                false,
                "no state changed",
            );
            return Err(reason);
        }
        let candidates: Vec<QueueCandidate> = self
            .downloads
            .items()
            .iter()
            .map(|d| {
                QueueCandidate::from_download(
                    d,
                    QueuePriority::Normal,
                    i64::try_from(d.started).unwrap_or(i64::MAX),
                )
            })
            .collect();
        let policy = QueuePolicy {
            max_concurrent,
            max_per_host,
            bandwidth_cap_bps,
            ..QueuePolicy::default()
        };
        let plan = plan_download_queue(&candidates, &policy, now);
        let summary = plan.summary;
        self.log(
            now,
            "plan_download_queue",
            format!(
                "dry-run queue: {} candidate(s), {} start, {} waiting, {} held, {}/{} slots",
                summary.candidates,
                summary.start_now,
                summary.waiting,
                summary.held,
                summary.slots_used,
                summary.slots_total,
            ),
            true,
            "read-only",
        );
        Ok(DownloadQueuePlanView {
            candidates: summary.candidates,
            start_now: summary.start_now,
            keep_active: summary.keep_active,
            restart_stalled: summary.restart_stalled,
            waiting: summary.waiting,
            held: summary.held,
            terminal: summary.terminal,
            duplicates_held: summary.duplicates_held,
            executables_held: summary.executables_held,
            renamed_targets: summary.renamed_targets,
            slots_used: summary.slots_used,
            slots_total: summary.slots_total,
            hosts_running: summary.hosts_running,
            remaining_known_bytes: summary.remaining_known_bytes,
            unknown_size: summary.unknown_size,
            disk_committed_bytes: summary.disk_committed_bytes,
            bandwidth_allocated_bps: summary.bandwidth_allocated_bps,
            bandwidth_cap_bps: summary.bandwidth_cap_bps,
            next_retry_at: summary.next_retry_at,
            running_eta_secs: summary.running_eta_secs,
        })
    }

    // ---- site data (Leap-14) ----
    // Usage/cleanup/write planning over the host-measured
    // inventory: counts and bytes only, read-gated and
    // audited (which sites hold data is history-adjacent, so
    // audit details carry totals, never origins). Nothing is
    // deleted or written; execution stays with the confirmed
    // clear_data verb and the GUI.

    pub fn site_data_usage(&mut self, now: i64) -> Result<SiteDataUsageView, String> {
        if let Err(reason) = self.read_gate() {
            self.log(
                now,
                "site_data_usage",
                "refused: no read permission".into(),
                false,
                "no state changed",
            );
            return Err(reason);
        }
        let report = usage_report(&self.site_data_entries, &self.site_data_policy, now);
        let view = SiteDataUsageView {
            origins: report.origins.len(),
            sites: report.sites.len(),
            total_bytes: report.total_bytes,
            first_party_bytes: report.first_party_bytes,
            partitioned_bytes: report.partitioned_bytes,
            global_budget_bytes: report.global_budget_bytes,
            over_global_budget: report.over_global_budget,
            origins_over_quota: report.origins.iter().filter(|o| o.over_quota).count(),
            refused_entries: report.refused.len(),
        };
        self.log(
            now,
            "site_data_usage",
            format!(
                "{} origin(s), {} site(s), {} byte(s) total",
                view.origins, view.sites, view.total_bytes
            ),
            true,
            "read-only",
        );
        Ok(view)
    }

    /// Dry-run one cleanup sweep. `trigger` is "periodic",
    /// "on_exit" or "quota_pressure"; manual clears are
    /// never agent-plannable (they name a site, which is
    /// history-adjacent, and execution is user-only).
    pub fn plan_site_data_cleanup(
        &mut self,
        trigger: &str,
        now: i64,
    ) -> Result<SiteDataCleanupView, String> {
        if let Err(reason) = self.read_gate() {
            self.log(
                now,
                "plan_site_data_cleanup",
                "refused: no read permission".into(),
                false,
                "no state changed",
            );
            return Err(reason);
        }
        let trigger = match trigger {
            "periodic" => CleanupTrigger::Periodic,
            "on_exit" => CleanupTrigger::OnExit,
            "quota_pressure" => CleanupTrigger::QuotaPressure,
            other => {
                self.log(
                    now,
                    "plan_site_data_cleanup",
                    format!("refused trigger {other:?}"),
                    false,
                    "no state changed",
                );
                return Err(format!("unknown cleanup trigger {other:?}"));
            }
        };
        let plan = plan_cleanup(
            &self.site_data_entries,
            &trigger,
            &self.site_data_policy,
            now,
        );
        let view = SiteDataCleanupView {
            entries_deleted: plan.entries_deleted,
            entries_kept: plan.entries_kept,
            bytes_to_free: plan.bytes_to_free,
            bytes_kept: plan.bytes_kept,
            shortfall_bytes: plan.shortfall_bytes,
            refused_entries: plan.refused.len(),
        };
        self.log(
            now,
            "plan_site_data_cleanup",
            format!(
                "dry-run: {} to delete ({} byte(s)), {} kept",
                view.entries_deleted, view.bytes_to_free, view.entries_kept
            ),
            true,
            "read-only",
        );
        Ok(view)
    }

    /// Verdict on a proposed first-party write by bucket
    /// name (see `BucketKind::from_name`).
    pub fn plan_site_data_write(
        &mut self,
        origin: &str,
        bucket: &str,
        add_bytes: u64,
        now: i64,
    ) -> Result<SiteDataWriteView, String> {
        if let Err(reason) = self.read_gate() {
            self.log(
                now,
                "plan_site_data_write",
                "refused: no read permission".into(),
                false,
                "no state changed",
            );
            return Err(reason);
        }
        let Some(bucket) = BucketKind::from_name(bucket) else {
            self.log(
                now,
                "plan_site_data_write",
                format!("refused bucket {bucket:?}"),
                false,
                "no state changed",
            );
            return Err(format!("unknown bucket {bucket:?}"));
        };
        let request = WriteRequest {
            origin: origin.to_string(),
            bucket,
            add_bytes,
            partitioned_under: None,
            embedded: false,
        };
        let decision = plan_write(
            &self.site_data_entries,
            &request,
            &self.site_data_policy,
            now,
        );
        let view = match &decision {
            WriteDecision::Allow => SiteDataWriteView {
                decision: "allow",
                denial: None,
                evictions: 0,
                bytes_to_evict: 0,
            },
            WriteDecision::AllowAfterEvicting(evictions) => SiteDataWriteView {
                decision: "allow_after_evicting",
                denial: None,
                evictions: evictions.len(),
                bytes_to_evict: evictions.iter().map(|e| e.bytes_freed).sum(),
            },
            WriteDecision::Deny(denial) => SiteDataWriteView {
                decision: "deny",
                denial: Some(denial.name()),
                evictions: 0,
                bytes_to_evict: 0,
            },
        };
        // Origin is not logged: which site an agent asked
        // about is history-adjacent.
        self.log(
            now,
            "plan_site_data_write",
            format!(
                "{} +{} byte(s) -> {}",
                bucket.name(),
                add_bytes,
                view.decision
            ),
            true,
            "read-only",
        );
        Ok(view)
    }

    // ---- memory saver (Leap-11) ----
    // Status/planning are counts and estimates only. Discard
    // and restore are ordinary confirmed control (reversible).
    // Policy verbs are tightening-only: protect a site, raise
    // the idle threshold, disable. Enabling, lowering, removing
    // a protection, or weakening a toggle is never delegable,
    // mirroring site permissions. The facade has no audible /
    // form-dirty / capture signals, so evaluations here use
    // session state plus tracked activity only.

    pub fn memory_saver_status(&self) -> Result<MemorySaverStatusView, String> {
        self.read_gate()?;
        let summary = self.memory_saver.summary();
        Ok(MemorySaverStatusView {
            mode: summary.mode.name(),
            idle_threshold_secs: summary.idle_threshold_secs,
            effective_idle_threshold_secs: summary.effective_idle_threshold_secs,
            memory_budget_bytes: summary.memory_budget_bytes,
            tracked_tabs: summary.tracked_tabs,
            discarded_tabs: summary.discarded_tabs,
            est_saved_bytes_now: summary.est_saved_bytes_now,
            site_exceptions: summary.site_exceptions,
            discards_total: summary.stats.discards_total,
            restores_total: summary.stats.restores_total,
        })
    }

    fn discard_plan_view(&self, plan: &crate::memory_saver::DiscardPlan) -> DiscardPlanView {
        DiscardPlanView {
            discard_indices: plan
                .discards
                .iter()
                .filter_map(|d| self.session.tabs().iter().position(|t| t.id == d.tab_id))
                .collect(),
            discarded: 0,
            est_saved_bytes: plan.est_saved_bytes,
            projected_est_bytes: plan.projected_est_bytes,
            shortfall_bytes: plan.shortfall_bytes,
            protected_tabs: plan.protected_count(),
            not_idle_tabs: plan.not_idle_count(),
        }
    }

    /// Preview one idle/budget sweep without applying it.
    /// Audited: idle ages reveal activity patterns, so the
    /// audit entry carries counts only, never tab URLs.
    pub fn plan_tab_discards(&mut self, now: i64) -> Result<DiscardPlanView, String> {
        if !self.permissions.can_read {
            self.log(
                now,
                "plan_tab_discards",
                "refused: no read permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read the browser".into());
        }
        let signals = self
            .memory_saver
            .signals_from_session(&self.session, &[], now);
        let plan = self.memory_saver.plan(&signals, now);
        let view = self.discard_plan_view(&plan);
        self.log(
            now,
            "plan_tab_discards",
            format!(
                "{} discard candidate(s), {} protected, {} not idle",
                view.discard_indices.len(),
                view.protected_tabs,
                view.not_idle_tabs
            ),
            true,
            "read-only",
        );
        Ok(view)
    }

    pub fn list_discard_exceptions(&self) -> Result<Vec<DiscardExceptionView>, String> {
        self.read_gate()?;
        Ok(self
            .memory_saver
            .exceptions()
            .iter()
            .map(|e| DiscardExceptionView {
                pattern: e.pattern.clone(),
                kind: e.kind.name(),
                custom_idle_secs: match e.kind {
                    ExceptionKind::CustomIdle { secs } => Some(secs),
                    ExceptionKind::NeverDiscard => None,
                },
            })
            .collect())
    }

    /// Discard one tab by index (manual: bypasses mode, idle
    /// threshold and site exceptions; active/pinned/internal
    /// and other hard protections still refuse, with reasons).
    pub fn discard_tab(
        &mut self,
        index: usize,
        confirmed: bool,
        now: i64,
    ) -> Result<TabView, String> {
        self.gate("discard_tab", confirmed, now)?;
        if index >= self.session.tabs().len() {
            self.log(
                now,
                "discard_tab",
                format!("no tab at index {index}"),
                false,
                "no state changed",
            );
            return Err(format!("no tab at index {index}"));
        }
        let signals = self
            .memory_saver
            .signals_from_session(&self.session, &[], now);
        match self.memory_saver.discard_tab(&signals[index], now) {
            Ok(planned) => {
                self.log(
                    now,
                    "discard_tab",
                    format!(
                        "discarded tab {index} (est {} bytes saved)",
                        planned.est_saved_bytes
                    ),
                    true,
                    "restore_discarded_tab to undo",
                );
                Ok(self.tab_view(index))
            }
            Err(eval) => {
                let reasons: Vec<&str> = eval.protections.iter().map(|r| r.name()).collect();
                let reason = if reasons.is_empty() {
                    eval.verdict.name().to_string()
                } else {
                    reasons.join(", ")
                };
                self.log(
                    now,
                    "discard_tab",
                    format!("refused tab {index}: {reason}"),
                    false,
                    "no state changed",
                );
                Err(format!("tab {index} cannot be discarded: {reason}"))
            }
        }
    }

    pub fn restore_discarded_tab(
        &mut self,
        index: usize,
        confirmed: bool,
        now: i64,
    ) -> Result<TabView, String> {
        self.gate("restore_discarded_tab", confirmed, now)?;
        let Some(tab) = self.session.tabs().get(index) else {
            self.log(
                now,
                "restore_discarded_tab",
                format!("no tab at index {index}"),
                false,
                "no state changed",
            );
            return Err(format!("no tab at index {index}"));
        };
        let tab_id = tab.id;
        match self.memory_saver.restore_tab(tab_id, now) {
            Ok(outcome) => {
                self.log(
                    now,
                    "restore_discarded_tab",
                    format!(
                        "restored tab {index} after {}s discarded",
                        outcome.discarded_for_secs
                    ),
                    true,
                    "discard_tab to undo",
                );
                Ok(self.tab_view(index))
            }
            Err(err) => {
                self.log(
                    now,
                    "restore_discarded_tab",
                    format!("refused tab {index}: {}", err.message()),
                    false,
                    "no state changed",
                );
                Err(format!("tab {index}: {}", err.message()))
            }
        }
    }

    /// Run one automatic idle/budget sweep. The plan is
    /// re-checked against fresh session signals at apply time,
    /// so a tab activated in between is never discarded.
    pub fn discard_idle_tabs(
        &mut self,
        confirmed: bool,
        now: i64,
    ) -> Result<DiscardPlanView, String> {
        self.gate("discard_idle_tabs", confirmed, now)?;
        let signals = self
            .memory_saver
            .signals_from_session(&self.session, &[], now);
        let plan = self.memory_saver.plan(&signals, now);
        let mut view = self.discard_plan_view(&plan);
        let fresh = self
            .memory_saver
            .signals_from_session(&self.session, &[], now);
        let report = self.memory_saver.apply_plan(&plan, &fresh, now);
        view.discarded = report.discarded.len();
        view.est_saved_bytes = report.est_saved_bytes;
        view.discard_indices = report
            .discarded
            .iter()
            .filter_map(|id| self.session.tabs().iter().position(|t| t.id == *id))
            .collect();
        self.log(
            now,
            "discard_idle_tabs",
            format!(
                "discarded {} tab(s), {} skipped, est {} bytes saved",
                report.discarded.len(),
                report.skipped_changed.len() + report.skipped_already_discarded.len(),
                report.est_saved_bytes
            ),
            true,
            "restore_discarded_tab per tab to undo",
        );
        Ok(view)
    }

    /// Tightening only: add a never-discard exception. Input
    /// may be a host, `*.host`, or a full URL (reduced to its
    /// host; credentials in a pasted URL never persist).
    pub fn protect_site_from_discard(
        &mut self,
        site: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<String, String> {
        self.gate("protect_site_from_discard", confirmed, now)?;
        match self
            .memory_saver
            .add_exception(site, ExceptionKind::NeverDiscard)
        {
            Some(pattern) => {
                self.log(
                    now,
                    "protect_site_from_discard",
                    format!("site {pattern} protected from discard"),
                    true,
                    "removing the protection is user-only",
                );
                Ok(pattern)
            }
            None => {
                self.log(
                    now,
                    "protect_site_from_discard",
                    "refused: invalid site pattern or exception cap reached".into(),
                    false,
                    "no state changed",
                );
                Err("invalid site pattern or exception cap reached".into())
            }
        }
    }

    /// Tightening only: the threshold may rise, never fall.
    pub fn set_memory_saver_idle_threshold(
        &mut self,
        secs: i64,
        confirmed: bool,
        now: i64,
    ) -> Result<i64, String> {
        self.gate("set_memory_saver_idle_threshold", confirmed, now)?;
        let current = self.memory_saver.policy.idle_threshold_secs;
        if secs < current {
            self.log(
                now,
                "set_memory_saver_idle_threshold",
                format!("refused: lowering {current}s to {secs}s is user-only"),
                false,
                "no state changed",
            );
            return Err("never delegable: lowering the idle threshold is user-only".into());
        }
        self.memory_saver.policy.idle_threshold_secs = secs;
        self.memory_saver.policy.sanitize();
        let applied = self.memory_saver.policy.idle_threshold_secs;
        self.log(
            now,
            "set_memory_saver_idle_threshold",
            format!("idle threshold {current}s -> {applied}s"),
            true,
            "lowering it again is user-only",
        );
        Ok(applied)
    }

    /// Tightening only: turning the saver off. Re-enabling is
    /// user-only (see the `enable_memory_saver` action entry).
    pub fn disable_memory_saver(&mut self, confirmed: bool, now: i64) -> Result<(), String> {
        self.gate("disable_memory_saver", confirmed, now)?;
        self.memory_saver.policy.mode = crate::memory_saver::SaverMode::Off;
        self.log(
            now,
            "disable_memory_saver",
            "memory saver disabled".into(),
            true,
            "re-enabling is user-only",
        );
        Ok(())
    }

    pub fn audit(&self) -> &[AuditEntry] {
        &self.audit
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn demo_api(perms: AgentPermissions) -> AgentApi {
        let mut history = History::new();
        history.record("https://example.com/", "Example", 1_700_000_000);
        history.record("https://rust-lang.org/", "Rust", 1_700_000_100);
        let mut bookmarks = Bookmarks::new();
        bookmarks.add("Example", "https://example.com/", "", 1_700_000_000);
        AgentApi::new(
            Session::new(),
            history,
            bookmarks,
            Downloads::new(),
            PrivacySettings::default(),
            perms,
        )
    }

    #[test]
    fn default_grant_cannot_read_history_or_control() {
        let mut api = demo_api(AgentPermissions::default());
        assert_eq!(api.list_tabs().unwrap().len(), 1);
        assert_eq!(api.list_bookmarks("").unwrap().len(), 1);
        let now = 1_700_000_200;
        assert!(api.search_history("example", now).is_err());
        assert!(api.top_sites(5, now).is_err());
        assert!(api.open_tab("example.com", true, now).is_err());
        assert!(api
            .clear_data(ClearSelection::default(), true, now)
            .is_err());
        assert_eq!(api.history.len(), 2);
        // Every refusal audited.
        assert_eq!(api.audit().len(), 4);
        assert!(api.audit().iter().all(|e| !e.ok));
    }

    #[test]
    fn history_reads_are_audited_and_capped() {
        let perms = AgentPermissions {
            can_read_history: true,
            ..AgentPermissions::default()
        };
        let mut api = demo_api(perms);
        let now = 1_700_000_200;
        let hits = api.search_history("example", now).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(api.top_sites(10, now).unwrap().len(), 2);
        assert_eq!(api.audit().len(), 2);
        assert!(api.audit().iter().all(|e| e.ok));
        // Audit detail carries counts, not returned URLs.
        assert!(!api.audit()[0].detail.contains("example.com"));
    }

    #[test]
    fn control_flow_confirmation_https_upgrade_and_refusals() {
        let perms = AgentPermissions {
            can_read: true,
            can_read_history: true,
            can_control: true,
            require_confirmation: true,
        };
        let mut api = demo_api(perms);
        let now = 1_700_000_200;
        assert!(api.open_tab("example.org", false, now).is_err());
        let tab = api.open_tab("http://example.org/page", true, now).unwrap();
        // HTTPS-only default upgrades; no engine, honestly labelled.
        assert_eq!(tab.url, "https://example.org/page");
        assert_eq!(tab.load_state, "no_engine");
        assert!(api.open_tab("javascript:alert(1)", true, now).is_err());
        assert!(api
            .add_bookmark("Bad", "data:text/html,hi", "", true, now)
            .is_err());
        assert!(api
            .add_bookmark("Org", "https://example.org/", "", true, now)
            .unwrap());
        let id = api.list_bookmarks("example.org").unwrap()[0].id;
        api.remove_bookmark(id, true, now).unwrap();
        assert!(api.remove_bookmark(999, true, now).is_err());
        let title = api.close_tab(tab.index, true, now).unwrap();
        assert!(!title.is_empty());
        assert!(api.audit().len() >= 8);
    }

    #[test]
    fn erasure_always_needs_confirmation() {
        // Host disabled confirmation for ordinary control; erasure
        // must still demand it.
        let perms = AgentPermissions {
            can_read: true,
            can_read_history: false,
            can_control: true,
            require_confirmation: false,
        };
        let mut api = demo_api(perms);
        let now = 1_700_000_200;
        assert!(api
            .remove_history_entry("https://example.com/", false, now)
            .is_err());
        assert!(api
            .clear_data(ClearSelection::default(), false, now)
            .is_err());
        assert_eq!(api.history.len(), 2);
        api.remove_history_entry("https://example.com/", true, now)
            .unwrap();
        let report = api
            .clear_data(ClearSelection::default(), true, now)
            .unwrap();
        assert_eq!(report.history_removed, 1);
        assert!(api.history.is_empty());
        // Ordinary control needed no confirmation.
        assert!(api.open_tab("example.net", false, now).is_ok());
    }

    #[test]
    fn leap7_suggestions_history_gated_and_audited() {
        let now = 1_700_000_200;
        // Default grant: bookmarked example.com appears, but
        // history-only rust-lang.org does not, and no visit
        // count leaks onto the bookmark row.
        let mut api = demo_api(AgentPermissions::default());
        let hits = api.suggestions("example", 10, now).unwrap();
        assert_eq!(hits.len(), 1);
        assert!(hits[0].bookmarked);
        assert_eq!(hits[0].visit_count, 0);
        assert!(api.suggestions("rust", 10, now).unwrap().is_empty());
        assert_eq!(api.audit().len(), 2);
        assert!(api
            .audit()
            .iter()
            .all(|e| e.ok && e.action == "suggestions"));
        assert!(!api.audit()[0].detail.contains("example"));
        assert!(api.audit()[0].detail.contains("history excluded"));
        // History grant: history rows and counts join the merge.
        let perms = AgentPermissions {
            can_read_history: true,
            ..AgentPermissions::default()
        };
        let mut api = demo_api(perms);
        let hits = api.suggestions("rust", 10, now).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].visit_count, 1);
        assert!(api.audit()[0].detail.contains("history included"));
        // No read grant at all: refused and audited.
        let perms = AgentPermissions {
            can_read: false,
            ..AgentPermissions::default()
        };
        let mut api = demo_api(perms);
        assert!(api.suggestions("example", 10, now).is_err());
        assert_eq!(api.audit().len(), 1);
        assert!(!api.audit()[0].ok);
        // Limit is honored and capped.
        let mut api = demo_api(AgentPermissions::default());
        assert!(api.suggestions("example", 0, now).unwrap().is_empty());
    }

    #[test]
    fn actions_catalog_marks_unavailable_and_never_delegable() {
        let api = demo_api(AgentPermissions::default());
        let actions = api.actions();
        let find = |name: &str| actions.iter().find(|a| a.name == name).unwrap();
        assert!(!find("search_history").allowed);
        assert!(find("clear_data").requires_confirmation);
        assert!(!find("start_download").allowed);
        assert!(find("start_download").requires_confirmation);
        assert!(!find("set_privacy_settings").allowed);
    }

    #[test]
    fn start_download_requires_confirmation_and_saves_file() {
        let dir = std::env::temp_dir().join(format!(
            "crabby-browser-agent-download-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut api = demo_api(AgentPermissions {
            can_read: true,
            can_read_history: false,
            can_control: true,
            require_confirmation: false,
        });
        let now = 1_700_000_200;
        // Confirmation always required, even with it disabled
        // for ordinary control.
        assert!(api
            .start_download("https://example.com/report.txt", false, now, Some(&dir))
            .is_err());
        // Local/private targets are refused even confirmed:
        // an agent download must never copy a local file or
        // reach an internal service into Downloads.
        for url in [
            "javascript:alert(1)",
            "file:///home/user/.ssh/id_rsa",
            "FILE:///etc/passwd",
            "data:text/plain,hello",
            "http://127.0.0.1:8080/admin",
            "http://2130706433/admin",
            "http://169.254.169.254/latest/meta-data/",
            "https://192.168.1.1/router",
            "https://localhost/secret",
        ] {
            assert!(
                api.start_download(url, true, now, Some(&dir)).is_err(),
                "{url}"
            );
        }
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
        // Success path via injected fetch (public hosts only
        // reach the fetcher; https-only upgrades http first).
        let done = api
            .start_download_with(
                "http://example.com/report.txt",
                true,
                now,
                Some(&dir),
                |url| {
                    assert_eq!(url, "https://example.com/report.txt");
                    Ok(crate::engine::Fetched {
                        final_url: url.to_string(),
                        status: 200,
                        content_type: "text/plain".into(),
                        body: "hello download".into(),
                        bytes: b"hello download".to_vec(),
                        is_html: false,
                        headers: vec![("content-type".into(), "text/plain".into())],
                        status_text: "OK".into(),
                        truncated: false,
                        body_truncated: false,
                        from_cache: false,
                    })
                },
            )
            .unwrap();
        assert_eq!(done.state, crate::library::DownloadState::Complete);
        let saved = done.saved_path.expect("saved path");
        assert_eq!(std::fs::read(&saved).unwrap(), b"hello download");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn leap2_agent_health_redaction_and_tab_verbs() {
        let mut api = demo_api(AgentPermissions {
            can_read: true,
            can_read_history: false,
            can_control: true,
            require_confirmation: false,
        });
        let now = 1_700_000_200;
        let health = api.health().unwrap();
        assert_eq!(health.tabs, 1);
        assert_eq!(health.history_entries, None); // no history grant
        assert!(health.https_only);
        // Audit never carries query tokens or credentials.
        api.open_tab(
            "https://user:pass@example.com/a?token=secret#frag",
            false,
            now,
        )
        .unwrap();
        assert!(api
            .audit()
            .iter()
            .all(|e| !e.detail.contains("secret") && !e.detail.contains("pass")));
        assert_eq!(
            redact_url_for_audit("https://example.com/a?x=1"),
            "https://example.com/a"
        );
        // Bookmark stores the normalized URL, not raw input.
        api.add_bookmark("", "example.org/docs?x=1", "", false, now)
            .unwrap();
        assert!(api
            .list_bookmarks("example.org")
            .unwrap()
            .iter()
            .any(|b| b.url == "https://example.org/docs?x=1"));
        // New tab verbs are gated and audited.
        let view = api.toggle_pin_tab(0, false, now).unwrap();
        assert!(view.pinned);
        api.activate_tab(0, false, now).unwrap();
        assert!(api.activate_tab(99, false, now).is_err());
        api.close_tab(1, false, now).unwrap();
        let restored = api.restore_closed_tab(false, now).unwrap();
        assert_eq!(restored.url, "https://example.com/a?token=secret#frag");
        let names: Vec<&str> = api.actions().iter().map(|a| a.name).collect();
        for verb in [
            "health",
            "activate_tab",
            "toggle_pin_tab",
            "restore_closed_tab",
        ] {
            assert!(names.contains(&verb), "{verb}");
        }
        // History search audit records length, not the query.
        let mut api2 = demo_api(AgentPermissions {
            can_read_history: true,
            ..AgentPermissions::default()
        });
        api2.search_history("secretquery", now).unwrap();
        assert!(!api2.audit()[0].detail.contains("secretquery"));
    }

    #[test]
    fn leap5_reading_list_verbs_gated_audited_and_in_health() {
        let now = 1_700_000_200;
        // Default grant: reading list readable (like bookmarks),
        // not writable.
        let mut api = demo_api(AgentPermissions::default());
        assert!(api.list_reading_list("").unwrap().is_empty());
        assert!(api
            .save_reading_item("A", "https://example.com/a", &[], true, now)
            .is_err());
        let health = api.health().unwrap();
        assert_eq!(health.reading_items, 0);
        assert_eq!(health.reading_unread, 0);

        let perms = AgentPermissions {
            can_control: true,
            require_confirmation: true,
            ..AgentPermissions::default()
        };
        let mut api = demo_api(perms);
        // Confirmation required for ordinary control.
        assert!(api
            .save_reading_item("A", "https://example.com/a", &["rust"], false, now)
            .is_err());
        let id = api
            .save_reading_item("A", "example.com/a?token=secret", &["rust"], true, now)
            .unwrap();
        // Stored URL is resolved/normalized (https upgrade).
        let items = api.list_reading_list("rust").unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].url, "https://example.com/a?token=secret");
        assert!(items[0].is_unread());
        // Audit redacts the query token.
        assert!(api.audit().iter().all(|e| !e.detail.contains("secret")));
        // Internal/script pages cannot be saved.
        assert!(api
            .save_reading_item("H", "crabby://history", &[], true, now)
            .is_err());
        assert!(api
            .save_reading_item("J", "javascript:alert(1)", &[], true, now)
            .is_err());
        // Read-state toggle + health counts.
        api.set_reading_item_read(id, true, true, now).unwrap();
        let health = api.health().unwrap();
        assert_eq!(health.reading_items, 1);
        assert_eq!(health.reading_unread, 0);
        assert!(api.set_reading_item_read(999, true, true, now).is_err());
        // Clear-read is destructive: confirmation always required,
        // even with ordinary confirmation disabled.
        let mut api2 = demo_api(AgentPermissions {
            can_control: true,
            require_confirmation: false,
            ..AgentPermissions::default()
        });
        let id2 = api2
            .save_reading_item("B", "https://example.org/b", &[], false, now)
            .unwrap();
        api2.set_reading_item_read(id2, true, false, now).unwrap();
        assert!(api2.clear_read_reading_items(false, now).is_err());
        assert_eq!(api2.clear_read_reading_items(true, now).unwrap(), 1);
        assert!(api2.list_reading_list("").unwrap().is_empty());
        // Remove + actions catalog.
        api.remove_reading_item(id, true, now).unwrap();
        assert!(api.remove_reading_item(id, true, now).is_err());
        let names: Vec<&str> = api.actions().iter().map(|a| a.name).collect();
        for verb in [
            "list_reading_list",
            "save_reading_item",
            "set_reading_item_read",
            "remove_reading_item",
            "clear_read_reading_items",
        ] {
            assert!(names.contains(&verb), "{verb}");
        }
        let clear = api
            .actions()
            .into_iter()
            .find(|a| a.name == "clear_read_reading_items")
            .unwrap();
        assert!(clear.requires_confirmation);
    }

    #[test]
    fn leap6_reading_editor_import_export_and_forget_host() {
        let now = 1_700_000_200;
        let mut api = demo_api(AgentPermissions {
            can_control: true,
            require_confirmation: false,
            ..AgentPermissions::default()
        });
        let id = api
            .save_reading_item("A", "https://example.com/a", &["rust"], false, now)
            .unwrap();
        // Editor verb; audit carries sizes, never note text.
        api.update_reading_item(
            id,
            Some("A renamed"),
            Some(&["web", "rust"]),
            Some("private note text"),
            false,
            now,
        )
        .unwrap();
        let items = api.list_reading_list("renamed").unwrap();
        assert_eq!(items[0].note, "private note text");
        assert_eq!(items[0].tags, vec!["web", "rust"]);
        assert!(api
            .audit()
            .iter()
            .all(|e| !e.detail.contains("private note")));
        assert!(api
            .update_reading_item(999, Some("x"), None, None, false, now)
            .is_err());

        // Export is an audited bulk read; import always needs
        // confirmation even with ordinary confirmation off.
        let html = api.export_reading_list(now).unwrap();
        assert!(html.contains("TAGS=\"web,rust\""));
        assert!(api
            .audit()
            .iter()
            .any(|e| e.action == "export_reading_list" && e.ok));
        let mut api2 = demo_api(AgentPermissions {
            can_control: true,
            require_confirmation: false,
            ..AgentPermissions::default()
        });
        assert!(api2.import_reading_list(&html, false, now).is_err());
        assert_eq!(api2.import_reading_list(&html, true, now).unwrap(), 1);
        assert_eq!(api2.import_reading_list(&html, true, now).unwrap(), 0);
        // Oversized import refused before parsing.
        let big = "x".repeat(crate::library::MAX_IMPORT_BYTES + 1);
        assert!(api2.import_reading_list(&big, true, now).is_err());
        // Read-only grant cannot export without can_read.
        let mut api3 = demo_api(AgentPermissions {
            can_read: false,
            ..AgentPermissions::default()
        });
        assert!(api3.export_reading_list(now).is_err());

        // Forget-host: destructive gate, history only.
        assert!(api.forget_history_host("example.com", false, now).is_err());
        assert_eq!(
            api.forget_history_host("example.com", true, now).unwrap(),
            1
        );
        assert_eq!(
            api.forget_history_host("example.com", true, now).unwrap(),
            0
        );
        // Bookmark + reading item for the same host survive.
        assert_eq!(api.list_bookmarks("example").unwrap().len(), 1);
        assert_eq!(api.list_reading_list("").unwrap().len(), 1);

        let names: Vec<&str> = api.actions().iter().map(|a| a.name).collect();
        for verb in [
            "update_reading_item",
            "export_reading_list",
            "import_reading_list",
            "forget_history_host",
        ] {
            assert!(names.contains(&verb), "{verb}");
        }
        for verb in ["import_reading_list", "forget_history_host"] {
            let action = api.actions().into_iter().find(|a| a.name == verb).unwrap();
            assert!(action.requires_confirmation, "{verb}");
        }
    }

    #[test]
    fn leap8_tab_group_verbs_gating_audit_and_views() {
        let perms = AgentPermissions {
            can_read: true,
            can_read_history: false,
            can_control: true,
            require_confirmation: true,
        };
        let mut api = demo_api(perms);
        let now = 1_700_000_200;
        api.open_tab("example.org", true, now).unwrap();
        api.open_tab("rust-lang.org", true, now).unwrap();
        // Confirmation gate + unknown color refusal.
        assert!(api
            .create_tab_group(&[0, 1], "Work", None, false, now)
            .is_err());
        assert!(api
            .create_tab_group(&[0, 1], "Work", Some("orange"), true, now)
            .is_err());
        let group = api
            .create_tab_group(&[0, 1], "Secret project", Some("purple"), true, now)
            .unwrap();
        assert_eq!(group.color, "purple");
        assert_eq!(group.member_indices.len(), 2);
        // TabView carries membership; health counts groups.
        let tabs = api.list_tabs().unwrap();
        assert_eq!(tabs[0].group_id, Some(group.id));
        assert_eq!(tabs[0].group_name.as_deref(), Some("Secret project"));
        let health = api.health().unwrap();
        assert_eq!(health.tab_groups, 1);
        assert_eq!(health.grouped_tabs, 2);
        assert_eq!(api.list_tab_groups().unwrap().len(), 1);
        // Audit never carries the group name.
        assert!(api.audit().iter().all(|e| !e.detail.contains("Secret")));
        // Rename/recolor/collapse/add/remove.
        assert_eq!(
            api.rename_tab_group(group.id, "Renamed", true, now)
                .unwrap()
                .name,
            "Renamed"
        );
        assert_eq!(
            api.set_tab_group_color(group.id, "cyan", true, now)
                .unwrap()
                .color,
            "cyan"
        );
        assert!(api
            .set_tab_group_color(group.id, "plaid", true, now)
            .is_err());
        assert!(
            api.toggle_tab_group_collapsed(group.id, true, now)
                .unwrap()
                .collapsed
        );
        let third = api.list_tabs().unwrap().len() - 1;
        assert_eq!(
            api.add_tab_to_group(third, group.id, true, now)
                .unwrap()
                .member_indices
                .len(),
            3
        );
        assert!(api
            .remove_tab_from_group(third, true, now)
            .unwrap()
            .group_id
            .is_none());
        assert!(api.remove_tab_from_group(third, true, now).is_err());
        assert!(api.rename_tab_group(9999, "x", true, now).is_err());
        // Actions advertise the verbs with honest gating.
        let actions = api.actions();
        for name in [
            "list_tab_groups",
            "create_tab_group",
            "close_tab_group",
            "group_tabs_by_site",
        ] {
            assert!(actions.iter().any(|a| a.name == name), "{name}");
        }
        let close = actions
            .iter()
            .find(|a| a.name == "close_tab_group")
            .unwrap();
        assert!(close.requires_confirmation);
        // Ungroup keeps tabs; close_group needs confirmation.
        assert_eq!(api.ungroup_tabs(group.id, true, now).unwrap(), 2);
        assert!(api.list_tab_groups().unwrap().is_empty());
        let g2 = api.create_tab_group(&[0], "Temp", None, true, now).unwrap();
        assert!(api.close_tab_group(g2.id, false, now).is_err());
        assert_eq!(api.close_tab_group(g2.id, true, now).unwrap(), 1);
    }

    #[test]
    fn leap8_group_by_site_verb_and_read_gate() {
        let mut api = demo_api(AgentPermissions {
            can_read: true,
            can_read_history: false,
            can_control: true,
            require_confirmation: false,
        });
        let now = 1_700_000_200;
        api.open_tab("example.com/a", true, now).unwrap();
        api.open_tab("example.com/b", true, now).unwrap();
        let groups = api.group_tabs_by_site(true, now).unwrap();
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].name, "example.com");
        assert_eq!(groups[0].member_indices.len(), 2);
        // Read-only grant cannot create, and list is read-gated.
        let mut ro = demo_api(AgentPermissions::default());
        assert!(ro.create_tab_group(&[0], "x", None, true, now).is_err());
        assert!(ro.list_tab_groups().is_ok());
        let blind = demo_api(AgentPermissions {
            can_read: false,
            ..AgentPermissions::default()
        });
        assert!(blind.list_tab_groups().is_err());
    }

    #[test]
    fn leap9_site_permissions_tightening_only() {
        let now = 1_700_000_200i64;
        // Read-only default grant: reads work, writes refused.
        let mut api = demo_api(AgentPermissions::default());
        let listed = api.list_site_permissions("", now).unwrap();
        assert_eq!(listed.len(), 6);
        assert!(listed
            .iter()
            .all(|v| v.origin == "*" && v.source == "default"));
        let eff = api
            .site_permission("https://meet.example/room", "camera", now)
            .unwrap();
        assert_eq!((eff.decision, eff.source), ("ask", "default"));
        assert!(api
            .site_permission("https://meet.example", "webcam", now)
            .is_err());
        assert!(api.site_permission("file:///etc", "camera", now).is_err());
        assert!(api
            .set_site_permission("https://meet.example", "camera", "block", None, true, now)
            .is_err());

        // Control grant: tighten works, allow never does.
        let mut api = demo_api(AgentPermissions {
            can_control: true,
            ..AgentPermissions::default()
        });
        assert!(api
            .set_site_permission("https://meet.example", "camera", "block", None, false, now)
            .is_err());
        let view = api
            .set_site_permission(
                "https://meet.example/room?x=1",
                "camera",
                "block",
                Some(3600),
                true,
                now,
            )
            .unwrap();
        assert_eq!(view.origin, "https://meet.example");
        assert_eq!((view.decision, view.source), ("block", "site"));
        assert_eq!(view.expires_unix, Some(now as u64 + 3600));
        let err = api
            .set_site_permission("https://meet.example", "camera", "allow", None, true, now)
            .unwrap_err();
        assert!(err.contains("never delegable"), "{err}");
        // The refused grant changed nothing and was audited
        // without the query string.
        assert_eq!(
            api.site_permission("https://meet.example", "camera", now)
                .unwrap()
                .decision,
            "block"
        );
        assert!(api.audit().iter().all(|e| !e.detail.contains("x=1")));
        assert!(api
            .audit()
            .iter()
            .any(|e| e.action == "set_site_permission" && !e.ok));
        // Health counts the stored decision.
        let health = api.health().unwrap();
        assert_eq!((health.permission_sites, health.permission_entries), (1, 1));
        // Reset needs destructive confirmation, then works.
        assert!(api
            .reset_site_permission("https://meet.example", "camera", false, now)
            .is_err());
        assert!(api
            .reset_site_permission("https://meet.example", "camera", true, now)
            .unwrap());
        assert_eq!(
            api.site_permission("https://meet.example", "camera", now)
                .unwrap()
                .source,
            "default"
        );
        // Reset that would expose an Allow default is refused.
        api.site_permissions
            .set_default(PermissionKind::Autoplay, Decision::Allow);
        api.set_site_permission("https://news.example", "autoplay", "block", None, true, now)
            .unwrap();
        let err = api
            .reset_site_permission("https://news.example", "autoplay", true, now)
            .unwrap_err();
        assert!(err.contains("never delegable"), "{err}");
        // Actions catalog surface.
        let actions = api.actions();
        let find = |name: &str| actions.iter().find(|a| a.name == name).unwrap();
        assert!(find("list_site_permissions").allowed);
        assert!(find("set_site_permission").allowed);
        assert!(find("reset_site_permission").requires_confirmation);
        assert!(!find("set_default_permission").allowed);
    }

    #[test]
    fn leap10_session_snapshot_verbs_are_gated_and_counts_only() {
        let now = 1_700_000_200;
        // Read-only default grant: listing works (empty),
        // capture/restore/discard are refused and audited.
        let mut api = demo_api(AgentPermissions::default());
        assert!(api.list_session_snapshots().unwrap().is_empty());
        assert!(api.snapshot_session(true, now).is_err());
        assert!(api.restore_session_snapshot(None, true, now).is_err());
        assert!(api.discard_session_snapshot(1, true, now).is_err());

        let mut api = demo_api(AgentPermissions {
            can_read: true,
            can_read_history: false,
            can_control: true,
            require_confirmation: false,
        });
        api.open_tab("https://a.example/", true, now).unwrap();
        api.open_tab("https://b.example/", false, now).unwrap();
        let view = api.snapshot_session(false, now).unwrap();
        assert_eq!(view.tabs, 3);
        assert_eq!(view.trigger, "manual");
        let listed = api.list_session_snapshots().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, view.id);
        assert_eq!(api.health().unwrap().session_snapshots, 1);

        // Restore always needs confirmation, even with ordinary
        // confirmation disabled; then it dedupes against the
        // already-open tabs instead of reopening them.
        assert!(api.restore_session_snapshot(None, false, now).is_err());
        let summary = api.restore_session_snapshot(None, true, now).unwrap();
        assert_eq!(summary.tabs_opened, 0);
        assert_eq!(summary.skipped_already_open, 3);

        // Close one tab, restore brings exactly that one back.
        let index = api
            .list_tabs()
            .unwrap()
            .iter()
            .position(|t| t.url == "https://b.example/")
            .unwrap();
        api.close_tab(index, false, now).unwrap();
        let summary = api
            .restore_session_snapshot(Some(view.id), true, now)
            .unwrap();
        assert_eq!(summary.tabs_opened, 1);
        assert!(api
            .list_tabs()
            .unwrap()
            .iter()
            .any(|t| t.url == "https://b.example/"));

        // Audit carries counts, never snapshot URLs.
        assert!(api
            .audit()
            .iter()
            .filter(|e| e.action.contains("session_snapshot") || e.action == "snapshot_session")
            .all(|e| !e.detail.contains("example")));

        // Discard is erasure: always confirmation-gated.
        assert!(api.discard_session_snapshot(view.id, false, now).is_err());
        api.discard_session_snapshot(view.id, true, now).unwrap();
        assert!(api.list_session_snapshots().unwrap().is_empty());
        assert!(api.restore_session_snapshot(None, true, now).is_err());

        let actions = api.actions();
        let find = |name: &str| actions.iter().find(|x| x.name == name).unwrap();
        assert!(find("list_session_snapshots").allowed);
        assert!(find("snapshot_session").allowed);
        assert!(find("restore_session_snapshot").requires_confirmation);
        assert!(find("discard_session_snapshot").requires_confirmation);
    }

    #[test]
    fn leap11_memory_saver_verbs_gating_tightening_and_views() {
        let now = 1_700_000_200;
        // Default grant: status/exceptions readable, no control.
        let mut api = demo_api(AgentPermissions::default());
        let status = api.memory_saver_status().unwrap();
        assert_eq!(status.mode, "balanced");
        assert_eq!(status.discarded_tabs, 0);
        assert!(api.list_discard_exceptions().unwrap().is_empty());
        assert!(api.discard_tab(0, true, now).is_err());
        assert!(api
            .protect_site_from_discard("example.com", true, now)
            .is_err());
        let health = api.health().unwrap();
        assert!(health.memory_saver_enabled);
        assert_eq!(health.discarded_tabs, 0);

        let perms = AgentPermissions {
            can_control: true,
            require_confirmation: true,
            ..AgentPermissions::default()
        };
        let mut api = demo_api(perms);
        api.open_tab("example.com/a", true, now).unwrap();
        api.open_tab("example.org/b", true, now).unwrap();
        // Tabs: start, example.com/a, example.org/b (active).
        // Manual discard needs confirmation; active/internal refuse.
        assert!(api.discard_tab(1, false, now).is_err());
        assert!(api
            .discard_tab(2, true, now)
            .unwrap_err()
            .contains("active"));
        assert!(api
            .discard_tab(0, true, now)
            .unwrap_err()
            .contains("internal_page"));
        let view = api.discard_tab(1, true, now).unwrap();
        assert!(view.discarded);
        assert!(api.list_tabs().unwrap()[1].discarded);
        assert_eq!(api.memory_saver_status().unwrap().discarded_tabs, 1);
        assert_eq!(api.health().unwrap().discarded_tabs, 1);
        // Restore is the undo; second restore refuses.
        let view = api.restore_discarded_tab(1, true, now + 60).unwrap();
        assert!(!view.discarded);
        assert!(api.restore_discarded_tab(1, true, now + 61).is_err());
        assert!(api.restore_discarded_tab(99, true, now).is_err());

        // Idle sweep: nothing is idle yet (activity tracked on
        // open), everything is after the threshold passes --
        // except active, internal, and grace-protected tabs.
        let plan = api.plan_tab_discards(now + 120).unwrap();
        assert!(plan.discard_indices.is_empty());
        let later = now + 31 * 60;
        let plan = api.plan_tab_discards(later).unwrap();
        assert_eq!(plan.discard_indices, vec![1]);
        let swept = api.discard_idle_tabs(true, later).unwrap();
        assert_eq!(swept.discarded, 1);
        assert_eq!(swept.discard_indices, vec![1]);
        assert!(swept.est_saved_bytes > 0);

        // Tightening only: protect a site, raise threshold,
        // disable. Lowering and hostile patterns refuse.
        let pattern = api
            .protect_site_from_discard("https://user:secret@mail.example.com/inbox", true, now)
            .unwrap();
        assert_eq!(pattern, "mail.example.com");
        assert_eq!(api.list_discard_exceptions().unwrap().len(), 1);
        assert!(api
            .protect_site_from_discard("bad host!!", true, now)
            .is_err());
        assert_eq!(
            api.set_memory_saver_idle_threshold(3_600, true, now)
                .unwrap(),
            3_600
        );
        assert!(api.set_memory_saver_idle_threshold(60, true, now).is_err());
        api.disable_memory_saver(true, now).unwrap();
        assert_eq!(api.memory_saver_status().unwrap().mode, "off");
        // Manual discard still works with the saver off.
        api.restore_discarded_tab(1, true, later + 10).unwrap();
        assert!(api.discard_tab(1, true, later + 20).unwrap().discarded);

        // Actions catalog: loosening is never delegable.
        let actions = api.actions();
        let find = |name: &str| actions.iter().find(|x| x.name == name).unwrap();
        for verb in [
            "memory_saver_status",
            "plan_tab_discards",
            "list_discard_exceptions",
            "discard_tab",
            "restore_discarded_tab",
            "discard_idle_tabs",
            "protect_site_from_discard",
            "set_memory_saver_idle_threshold",
            "disable_memory_saver",
        ] {
            assert!(find(verb).allowed, "{verb}");
        }
        assert!(!find("enable_memory_saver").allowed);
        assert!(!find("remove_discard_exception").allowed);
        // Audit carries counts/patterns, never page URLs or the
        // credential from the pasted exception URL.
        assert!(api
            .audit()
            .iter()
            .all(|e| !e.detail.contains("secret") && !e.detail.contains("/inbox")));
    }

    #[test]
    fn leap12_planning_verbs_gated_counts_only_and_audited() {
        let now = 1_700_000_200;
        // Default grant: bookmark/export/permission planning is
        // readable, history planning is not.
        let mut api = demo_api(AgentPermissions::default());
        let html = "<!DOCTYPE NETSCAPE-Bookmark-file-1><DL><p>\
            <DT><A HREF=\"https://new.example/secret-path\">New</A>\
            <DT><A HREF=\"javascript:alert(1)\">Evil</A></DL><p>";
        let view = api.plan_bookmark_import(html, now).unwrap();
        assert_eq!(view.format, "netscape_html");
        assert_eq!(view.add_bookmarks, 1);
        assert_eq!(view.rejected, 1);
        assert!(!view.parse_error);
        // Dry run applied nothing.
        assert_eq!(api.bookmarks.len(), 1);
        assert!(api.plan_history_import(html, now).is_err());
        let export = api.plan_library_export("json", false, now).unwrap();
        assert_eq!(export.bookmarks_included, 1);
        assert_eq!(export.history_included, 0);
        assert!(export.bytes > 0);
        assert!(api.plan_library_export("json", true, now).is_err());
        assert!(api.plan_library_export("yaml", false, now).is_err());
        let plan = api
            .plan_site_permission(
                "https://meet.example/room?token=x",
                "camera",
                None,
                false,
                now,
            )
            .unwrap();
        assert_eq!(plan.origin.as_deref(), Some("https://meet.example"));
        assert_eq!(plan.outcome, "prompt");
        assert_eq!(plan.default_prompt_option, Some("block_once"));
        let plan = api
            .plan_site_permission("https://meet.example", "usb", None, false, now)
            .unwrap();
        assert_eq!(plan.outcome, "block"); // deny-by-default device kind
        let plan = api
            .plan_site_permission("https://meet.example", "webcam", None, false, now)
            .unwrap();
        assert_eq!(plan.outcome, "block");
        assert_eq!(plan.source, "unknown_kind");
        // Audit carries counts/origins, never URLs or tokens.
        assert!(api
            .audit()
            .iter()
            .all(|e| !e.detail.contains("secret") && !e.detail.contains("token")));
        // Catalog advertises the verbs with honest gating.
        let actions = api.actions();
        let find = |name: &str| actions.iter().find(|x| x.name == name).unwrap();
        assert!(find("plan_bookmark_import").allowed);
        assert!(!find("plan_history_import").allowed);
        assert!(find("plan_library_export").allowed);
        assert!(find("plan_site_permission").allowed);
        assert!(find("plan_download_queue").allowed);
        // Queue planning is counts-only and starts nothing.
        let queue = api.plan_download_queue(4, 2, None, now).unwrap();
        assert_eq!(queue.candidates, 0);
        assert_eq!(queue.start_now, 0);
        assert_eq!(queue.slots_total, 4);

        // History grant unlocks history planning/export counts.
        let mut api = demo_api(AgentPermissions {
            can_read_history: true,
            ..AgentPermissions::default()
        });
        let json = r#"{"history":[{"url":"https://example.com/","title":"Example","last_visited":1700000000,"visit_count":2}]}"#;
        let view = api.plan_history_import(json, now).unwrap();
        assert_eq!(view.update_history, 1);
        let export = api.plan_library_export("netscape_html", true, now).unwrap();
        assert_eq!(export.history_included, 2);

        // No read grant: planning verbs refuse and audit.
        let mut api = demo_api(AgentPermissions {
            can_read: false,
            can_read_history: false,
            can_control: false,
            require_confirmation: true,
        });
        assert!(api.plan_bookmark_import(html, now).is_err());
        assert!(api.plan_library_export("json", false, now).is_err());
        assert!(api
            .plan_site_permission("https://meet.example", "camera", None, false, now)
            .is_err());
        assert!(api.plan_download_queue(4, 2, None, now).is_err());
        assert_eq!(api.audit().len(), 4);
        assert!(api.audit().iter().all(|e| !e.ok));
    }

    #[test]
    fn site_data_verbs_counts_only_gated_and_audited() {
        use crate::site_data::{BucketKind, SiteDataEntry};
        let now = 1_800_000_000i64;
        let mut api = demo_api(AgentPermissions::default());
        let mut stale = SiteDataEntry::new(
            "https://stale.example",
            BucketKind::LocalStorage,
            2_000,
            now - 40 * 86400,
        );
        stale.last_interaction = Some(now - 40 * 86400);
        api.site_data_entries = vec![
            SiteDataEntry::new(
                "https://example.com",
                BucketKind::IndexedDb,
                5_000,
                now - 60,
            ),
            stale,
        ];
        let usage = api.site_data_usage(now).unwrap();
        assert_eq!(usage.origins, 2);
        assert_eq!(usage.total_bytes, 7_000);
        assert!(!usage.over_global_budget);
        let cleanup = api.plan_site_data_cleanup("periodic", now).unwrap();
        assert_eq!(cleanup.entries_deleted, 1);
        assert_eq!(cleanup.bytes_to_free, 2_000);
        // Planning deleted nothing.
        assert_eq!(api.site_data_entries.len(), 2);
        assert!(api.plan_site_data_cleanup("manual_all", now).is_err());
        let write = api
            .plan_site_data_write("https://example.com", "indexed_db", 1_000, now)
            .unwrap();
        assert_eq!(write.decision, "allow");
        assert!(api
            .plan_site_data_write("https://example.com", "bogus", 1, now)
            .is_err());
        // Audit carries counts, never origins.
        assert!(api.audit().iter().all(|e| !e.detail.contains("example")));
        let actions = api.actions();
        let find = |name: &str| actions.iter().find(|x| x.name == name).unwrap();
        assert!(find("site_data_usage").allowed);
        assert!(find("plan_site_data_cleanup").allowed);
        assert!(find("plan_site_data_write").allowed);
        assert!(!find("clear_site_data").allowed);

        let mut api = demo_api(AgentPermissions {
            can_read: false,
            ..AgentPermissions::default()
        });
        assert!(api.site_data_usage(now).is_err());
        assert!(api.plan_site_data_cleanup("periodic", now).is_err());
        assert!(api
            .plan_site_data_write("https://example.com", "cookies", 1, now)
            .is_err());
        assert_eq!(api.audit().len(), 3);
        assert!(api.audit().iter().all(|e| !e.ok));
    }
    #[test]
    fn service_worker_listing_history_gated_and_unregister_confirmed() {
        let _guard = crate::service_worker::SW_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let request = crate::service_worker::RegistrationRequest {
            scope: "https://agent-sw.example/app/".into(),
            script_url: "https://agent-sw.example/app/sw.js".into(),
        };
        crate::service_worker::sw_register(
            &request,
            "self.addEventListener('fetch',e=>{});".into(),
        )
        .unwrap();
        crate::service_worker::sw_install_succeeded(&request.scope, false, false);
        crate::service_worker::sw_activate_succeeded(&request.scope);
        let now = 1_700_000_200;
        // Default grant: listing refused and audited.
        let mut api = demo_api(AgentPermissions::default());
        assert!(api.list_service_workers(now).is_err());
        assert!(api
            .audit()
            .iter()
            .any(|e| e.action == "list_service_workers" && !e.ok));
        assert!(api
            .actions()
            .iter()
            .any(|a| a.name == "list_service_workers" && !a.allowed));
        // History grant: listing shows state/counts, no source.
        let perms = AgentPermissions {
            can_read: true,
            can_read_history: true,
            can_control: true,
            require_confirmation: true,
        };
        let mut api = demo_api(perms);
        let views = api.list_service_workers(now).unwrap();
        let view = views
            .iter()
            .find(|v| v.scope == "https://agent-sw.example/app/")
            .expect("seeded registration listed");
        assert_eq!(view.active_state, Some("activated"));
        assert_eq!(
            api.health().unwrap().service_worker_registrations,
            views.len()
        );
        // Unregister needs explicit confirmation, then works.
        assert!(api
            .unregister_service_worker(&request.scope, false, now)
            .is_err());
        assert!(api
            .unregister_service_worker(&request.scope, true, now)
            .unwrap());
        assert!(api
            .list_service_workers(now)
            .unwrap()
            .iter()
            .all(|v| v.scope != "https://agent-sw.example/app/"));
    }
    #[test]
    fn leap19_reading_snapshot_verbs_gated_audited_counts_only() {
        let now = 1_700_000_300;
        let paras = vec![
            "The tide pools below the lighthouse are busy again, and every rock pool holds a small tenant that keeps its neighbours honest.".to_string(),
            "Visitors are asked to look without lifting, because a turned rock is a roof removed.".to_string(),
        ];
        // Read-only grant: snapshot read/export allowed and
        // audited, clear refused.
        let mut api = demo_api(AgentPermissions::default());
        let (id, _) = api
            .reading_list
            .save_with_metadata("https://example.com/tides", "Tides", &paras, 100)
            .unwrap();
        let view = api.reading_snapshot(id, now).unwrap();
        assert_eq!(view.paragraphs.len(), 2);
        assert!(view.word_count >= 20);
        let html = api.export_reading_snapshot(Some(id), now).unwrap();
        assert!(html.contains("Content-Security-Policy"));
        assert!(api
            .export_reading_snapshot(None, now)
            .unwrap()
            .contains("Tides"));
        assert!(api.clear_reading_snapshot(id, true, now).is_err());
        assert_eq!(api.health().unwrap().reading_snapshots, 1);
        // Audit never carries paragraph text.
        assert!(api.audit().iter().all(|e| !e.detail.contains("lighthouse")));
        // Missing snapshot/item errors are explicit.
        let bare = api
            .reading_list
            .save("https://example.org/b", "B", &[], "", 101)
            .unwrap();
        assert!(api.reading_snapshot(bare, now).is_err());
        assert!(api.reading_snapshot(9999, now).is_err());
        // Clear needs confirmation even with ordinary
        // confirmation disabled, then removes only the snapshot.
        let mut api2 = demo_api(AgentPermissions {
            can_control: true,
            require_confirmation: false,
            ..AgentPermissions::default()
        });
        let (id2, _) = api2
            .reading_list
            .save_with_metadata("https://example.com/tides", "Tides", &paras, 100)
            .unwrap();
        assert!(api2.clear_reading_snapshot(id2, false, now).is_err());
        api2.clear_reading_snapshot(id2, true, now).unwrap();
        assert!(api2.reading_snapshot(id2, now).is_err());
        assert_eq!(api2.reading_list.len(), 1);
        let names: Vec<&str> = api.actions().iter().map(|a| a.name).collect();
        for verb in [
            "reading_snapshot",
            "export_reading_snapshot",
            "clear_reading_snapshot",
        ] {
            assert!(names.contains(&verb), "{verb}");
        }
        let clear = api
            .actions()
            .into_iter()
            .find(|a| a.name == "clear_reading_snapshot")
            .unwrap();
        assert!(clear.requires_confirmation);
    }
}
