//! Semantic agent API: a UI-free facade over the catalog /
//! install state machine for agents and automation, following
//! the suite pattern (crabby-paint / crabby-clipboard):
//! explicit permissions, confirmation for destructive control
//! actions, and an audit entry for every control attempt.
//!
//! Safety shape (install/update is the destructive surface):
//! - Default is read-only catalog/installed state.
//! - There is deliberately **no** way to inject bare state
//!   machine events (`VerificationPassed`, `InstallFinished`,
//!   `set_installed`, ...). An agent install must present
//!   artifact bytes that verify (size + SHA-256) against an
//!   entry in a manifest whose Ed25519 signature verified
//!   against the host-pinned public key, on the expected
//!   channel, no older than the last manifest this facade
//!   accepted (anti-rollback/replay). Downgrades and
//!   same-version reinstalls over an installed app are refused.
//! - With no pinned key configured, manifest loading and
//!   installs are refused outright (the shipped app pins no
//!   production key yet and must keep saying so).
//! - A manifest at a partial staged-rollout wave does not
//!   offer (or install) updates to a device outside the wave:
//!   the host supplies the persisted local device id via
//!   [`AgentApi::with_device_id`], the bucket math is local,
//!   and with no device id configured a partial wave fails
//!   closed instead of silently bypassing the publisher's
//!   staging. Fresh installs are not rollout-gated, matching
//!   the GUI (the wave stages update offers).
//! - Honest scope: the in-memory verbs drive the install
//!   *state machine* after real signature/hash verification.
//!   Leap-25 adds home-bound on-disk batch verbs
//!   (`install_batch_on_disk`, `uninstall_batch_on_disk`, and
//!   their journal-recovery companions) for hosts that supply
//!   a store home via [`AgentApi::with_store_home`]: they run
//!   the same journaled executors as the CLI, under the same
//!   gate/confirmation/audit, and refuse without a home (and,
//!   for installs, without a verified manifest). There is
//!   still no network downloader in this facade; artifact
//!   files are host-supplied paths the executor re-hashes.
//!
//! Library facade only, not a network service / MCP endpoint.
//! A future MCP transport must authenticate the caller and map
//! tools onto these methods, not bypass them.

use std::path::{Path, PathBuf};

use crate::channels::{Channel, UpdatePolicy, VersionHistory};
use crate::deps::{
    merge_ranged_relations, merge_relations, plan_uninstall, relations_from_manifest,
    resolve_install_full, signed_install_blockers, AppRelations, FullResolutionPlan,
    ResolutionPlan, UninstallPlan, UninstallPolicy,
};
use crate::entitlement::{
    plan_update_access, resolve_channel, ChannelOffer, ChannelResolution, UpdateAccessInput,
    UpdateAccessPlan,
};
use crate::offline_bundle::{plan_offline_bundle, BundlePolicy, OfflineBundlePlan};
use crate::remote::RemoteConfig;
use crate::rollout_plan::{
    device_wave_decision, plan_channel_promotion, plan_rollout, DeviceWave, PromotionFacts,
    PromotionGate, PromotionPlan, RolloutPlan, RolloutSchedule, WaveOutcomes,
};
use crate::schedule::{
    probe_real_host_conditions, AutoUpdatePolicy, DeviceConditions, HostProbe, PendingUpdate,
    QueuePlan,
};
use crate::update_plan::{
    build_update_plan, channel_switch_report, plan_rollback_detailed, ChannelSwitchReport,
    DetailedRollbackPlan, MigrationFlags, RetentionPolicy, RollbackRequest, UpdatePlan,
};
use crate::version_range::{ranged_relations_from_manifest, OptionalPolicy, RangedRelation};
use crate::{
    apply_update_offers, assess_manifest_freshness, build_install_plan, builtin_catalog,
    check_updates, execute_install_batch, execute_uninstall_batch, generated_at_epoch,
    is_format_char, load_signed_manifest_file, load_state, merge_remote_catalog,
    recover_install_batch, recover_uninstalls, rollout_bucket, verify_artifact, Catalog,
    InstallBatchReport, InstallState, Manifest, ManifestFreshness, Store, StoreEvent,
    UninstallExecReport, UpdateOffer,
};

/// Typed caller-supplied app id gate for the plan verbs: the
/// same refusal the CLI spec parsers apply (proof102/107), so a
/// format-spoofed id (zero-width, bidi, variation selector,
/// control) cannot plan or render as the app it imitates.
fn typed_id_ok(id: &str) -> bool {
    !id.is_empty()
        && id.chars().count() <= 128
        && !id
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || is_format_char(c))
}

/// Single-id list verbs: empty id is the documented
/// list-all spelling; anything else must be a clean typed
/// id. A whitespace-only or format-spoofed id is refused,
/// never read as list-all or as an empty result (proof151).
fn optional_typed_id_ok(id: &str) -> bool {
    id.is_empty() || typed_id_ok(id)
}

fn relations_typed_ids_ok(relations: &[AppRelations]) -> bool {
    relations.iter().all(|r| {
        typed_id_ok(&r.app_id)
            && r.depends_on.iter().all(|d| typed_id_ok(&d.app_id))
            && r.conflicts_with.iter().all(|c| typed_id_ok(c))
    })
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct AgentPermissions {
    pub can_read: bool,
    pub can_control: bool,
    pub require_confirmation: bool,
}

impl Default for AgentPermissions {
    fn default() -> Self {
        Self {
            can_read: true,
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

#[derive(Clone, Debug, PartialEq)]
pub struct AppView {
    pub id: String,
    pub name: String,
    pub tagline: String,
    pub category: String,
    pub availability: String,
    pub version: Option<String>,
    pub installable: bool,
    pub state: String,
}

/// Read-only install plan for one app: what `install` would do
/// and every reason it would refuse, computed without changing
/// any state. `can_proceed_real` is true only with a verified
/// manifest entry and no blockers; there is no production
/// signing key or remote catalog, so on a shipped host the plan
/// honestly reports that blocker instead of simulating.
#[derive(Clone, Debug, PartialEq)]
pub struct InstallPlanView {
    pub app_id: String,
    pub headline: String,
    pub can_proceed_real: bool,
    pub simulated_only: bool,
    pub download_bytes: Option<u64>,
    pub target_version: Option<String>,
    pub installed_version: Option<String>,
    pub manifest: Option<ManifestSummary>,
    pub steps: Vec<(String, String, String)>,
    pub blockers: Vec<String>,
    /// Confirmation an actual install would still require.
    pub requires_confirmation: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManifestSummary {
    pub channel: String,
    pub generated_at: String,
    /// Publisher expiry, when the signed manifest carries one.
    pub expires_at: Option<String>,
    pub entries: usize,
    /// Publisher staged-rollout wave (100 = all devices).
    pub rollout_percent: u8,
    pub digest_hex: String,
}

/// Read-only store health for a host dashboard / overnight
/// check: catalog and install counts, update/revocation state
/// from the last verified manifest, and the honest blockers
/// (no pinned key, no verified manifest, expired manifest).
/// Never carries key material or device id.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HealthView {
    pub catalog_apps: usize,
    pub installed_apps: usize,
    pub updates_pending: usize,
    pub revoked_installed: usize,
    pub pinned_key_configured: bool,
    pub expected_channel: String,
    pub verified_manifest: Option<ManifestSummary>,
    pub manifest_expired: bool,
    pub audit_entries: usize,
    pub blockers: Vec<String>,
}

/// Remote manifest configuration status (Leap-18).
/// Read-only and network-free: it reports what the host
/// configured (primary, mirrors, source label) and the
/// honest blockers, never a guessed production server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoteStatusView {
    pub configured: bool,
    pub source_label: Option<String>,
    pub manifest_url: Option<String>,
    pub mirror_urls: Vec<String>,
    pub pinned_key_configured: bool,
    pub blockers: Vec<String>,
}

/// Outcome of a batch install (Leap-21): the unified
/// resolution plan that was executed, what actually
/// installed (dependencies first), what was already
/// satisfied, and the verified byte total. Skipped
/// recommendations/optionals ride in `plan.skipped`.
#[derive(Clone, Debug, PartialEq)]
pub struct BatchInstallReport {
    pub plan: FullResolutionPlan,
    pub installed: Vec<(String, String)>,
    pub already_satisfied: Vec<String>,
    pub total_bytes: u64,
}

impl BatchInstallReport {
    pub fn summary(&self) -> String {
        format!(
            "batch install: {} installed ({} verified byte(s)), {} already satisfied, {} skipped",
            self.installed.len(),
            self.total_bytes,
            self.already_satisfied.len(),
            self.plan.skipped.len()
        )
    }
}

/// Result of a batch uninstall (Leap-22).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BatchUninstallReport {
    pub plan: UninstallPlan,
    /// (app_id, version) actually removed, in removal order.
    pub removed: Vec<(String, String)>,
}

impl BatchUninstallReport {
    pub fn summary(&self) -> String {
        format!(
            "batch uninstall: {} removed, {} warning(s), {} orphan(s) kept",
            self.removed.len(),
            self.plan.warnings.len(),
            self.plan.kept_orphans.len()
        )
    }
}

/// Leap-31 library integrity audit view: exact totals with
/// bounded finding labels (paths are withheld at this layer;
/// labels name location/app/version/role/integrity only).
#[derive(Clone, Debug, PartialEq)]
pub struct LibraryAuditView {
    pub summary: String,
    pub findings_total: usize,
    pub findings: Vec<String>,
    pub total_bytes: u64,
    pub current_ok: usize,
    pub reclaimable_count: usize,
    pub reclaimable_bytes: u64,
    pub attention_count: usize,
    /// True when a signature-verified manifest was loaded, so
    /// current artifacts were checked against signed entries;
    /// false means self-consistent (marker) checks only.
    pub manifest_checked: bool,
}

pub struct AgentApi {
    pub catalog: Catalog,
    pub store: Store,
    /// Host-pinned Ed25519 public key; `None` = no installs.
    pinned_key: Option<[u8; 32]>,
    expected_channel: String,
    /// Newest manifest `generated_at` accepted so far
    /// (fixed-width UTC, lexical = chronological).
    last_manifest_at: Option<String>,
    verified_manifest: Option<Manifest>,
    /// Host-supplied persisted local device id for staged-
    /// rollout bucketing. Empty = not configured (partial
    /// waves then fail closed for updates). Never transmitted.
    device_id: String,
    /// Host-supplied persisted activity journal (read-only
    /// here; the GUI/state layer records it).
    journal: Vec<crate::JournalEntry>,
    /// Host-supplied remote manifest config (Leap-18);
    /// `None` = no remote store configured (shipped state).
    remote_config: Option<RemoteConfig>,
    /// Host-supplied store home for the on-disk batch verbs
    /// (Leap-25); `None` = those verbs refuse, in-memory
    /// verbs unaffected.
    store_home: Option<PathBuf>,
    pub permissions: AgentPermissions,
    audit: Vec<AuditEntry>,
}

impl AgentApi {
    pub fn new(
        pinned_key: Option<[u8; 32]>,
        expected_channel: impl Into<String>,
        permissions: AgentPermissions,
    ) -> Self {
        Self {
            catalog: builtin_catalog(),
            store: Store::new(),
            pinned_key,
            expected_channel: expected_channel.into(),
            last_manifest_at: None,
            verified_manifest: None,
            device_id: String::new(),
            journal: Vec::new(),
            remote_config: None,
            store_home: None,
            permissions,
            audit: Vec::new(),
        }
    }

    /// Supply the persisted local device id (see
    /// `crabby_store::state::StoreState::device_id`) so partial
    /// rollout waves bucket this device the same way the GUI
    /// does. The id is used only for local bucket math.
    pub fn with_device_id(mut self, device_id: impl Into<String>) -> Self {
        let device_id = device_id.into();
        // A malformed id must not silently re-bucket the device;
        // treat it as unconfigured (partial waves fail closed).
        self.device_id = if crate::state::valid_device_id(&device_id) {
            device_id
        } else {
            String::new()
        };
        self
    }

    /// Supply the host-resolved remote manifest config for
    /// the `remote_status` read verb. The facade itself
    /// never fetches: update checks stay with the host's
    /// gated path (`check_remote_updates_gated_report`).
    pub fn with_remote_config(mut self, config: Option<RemoteConfig>) -> Self {
        self.remote_config = config;
        self
    }

    /// Supply the store home the on-disk batch verbs operate
    /// on (Leap-25): the same directory the GUI/CLI persist
    /// state and journals in. Without it those verbs refuse;
    /// nothing here creates the directory implicitly beyond
    /// what the journaled executors themselves do.
    pub fn with_store_home(mut self, home: impl Into<PathBuf>) -> Self {
        self.store_home = Some(home.into());
        self
    }

    /// Whether a store home is configured (approver display).
    pub fn has_store_home(&self) -> bool {
        self.store_home.is_some()
    }

    /// Persisted state for library verbs: malformed state
    /// refuses (never audit/reclaim against a guess), a
    /// missing state file is an empty installed set.
    fn library_state(
        &mut self,
        action: &str,
        now: i64,
    ) -> Result<(PathBuf, crate::state::StoreState), String> {
        let Some(home) = self.store_home.clone() else {
            let detail = "refused: no store home configured by host".to_string();
            self.log(now, action, detail.clone(), false, "no state changed");
            return Err(detail);
        };
        match load_state(&home) {
            Ok(state) => Ok((home, state.unwrap_or_default())),
            Err(e) => {
                let detail = format!(
                    "refused: store state is malformed ({e}); fix it before library audit/reclaim"
                );
                self.log(now, action, detail.clone(), false, "no state changed");
                Err(detail)
            }
        }
    }

    /// Library integrity audit (Leap-31): classify every
    /// installed/staged artifact against persisted state and,
    /// when loaded, the signature-verified manifest.
    /// Read-only and audited; deletes nothing. Without a
    /// verified manifest the verdict is self-consistent only
    /// and the view says so (`manifest_checked` false).
    pub fn library_audit(&mut self, now: i64) -> Result<LibraryAuditView, String> {
        if !self.permissions.can_read {
            self.log(
                now,
                "library_audit",
                "refused: no read permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read the catalog".into());
        }
        let (home, state) = self.library_state("library_audit", now)?;
        let audit = crate::library::audit_library(&home, &state, self.verified_manifest.as_ref());
        let view = LibraryAuditView {
            summary: audit.summary(),
            findings_total: audit.findings.len(),
            findings: audit.findings.iter().take(200).map(|f| f.label()).collect(),
            total_bytes: audit.total_bytes,
            current_ok: audit.current_count(),
            reclaimable_count: audit.reclaimable_count(),
            reclaimable_bytes: audit.reclaimable_bytes,
            attention_count: audit.attention_count(),
            manifest_checked: self.verified_manifest.is_some(),
        };
        self.log(
            now,
            "library_audit",
            view.summary.clone(),
            view.attention_count == 0,
            "read-only; nothing deleted",
        );
        Ok(view)
    }

    /// Safe space reclaim (Leap-31): remove only superseded /
    /// orphan / redundant / unusable artifacts (artifact +
    /// marker), re-audited from disk at execute time. The
    /// current install, unknown files and symlinks are never
    /// removed. Control + confirmation; when
    /// `expected_reclaimable_bytes` is given and the fresh
    /// audit disagrees, refuse so an approval cannot launder
    /// a changed reclaim set.
    pub fn reclaim_library(
        &mut self,
        confirmed: bool,
        expected_reclaimable_bytes: Option<u64>,
        now: i64,
    ) -> Result<crate::library::ReclaimReport, String> {
        self.gate("reclaim_library", confirmed, now)?;
        let (home, state) = self.library_state("reclaim_library", now)?;
        if let Some(expected) = expected_reclaimable_bytes {
            let audit =
                crate::library::audit_library(&home, &state, self.verified_manifest.as_ref());
            if audit.reclaimable_bytes != expected {
                let detail = format!(
                    "refused: reclaimable bytes changed since approval (expected {expected}, now {}); re-audit and re-approve",
                    audit.reclaimable_bytes
                );
                self.log(
                    now,
                    "reclaim_library",
                    detail.clone(),
                    false,
                    "nothing deleted",
                );
                return Err(detail);
            }
        }
        let report =
            crate::library::reclaim_library(&home, &state, self.verified_manifest.as_ref());
        self.log(
            now,
            "reclaim_library",
            report.summary(),
            report.failures.is_empty(),
            "current installs and unknown files kept; reinstall to undo",
        );
        Ok(report)
    }

    /// Wishlist / collections (Leap-32): local-only wished
    /// apps grouped by collection, persisted in the store
    /// home. Read is sensitive (names user picks); toggle is
    /// control + confirmation. Wishing downloads, installs
    /// and transmits nothing; no account/sharing backend.
    pub fn wishlist_list(&mut self, now: i64) -> Result<Vec<(String, Vec<String>)>, String> {
        if !self.permissions.can_read {
            self.log(
                now,
                "wishlist_list",
                "refused: no read permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read the catalog".into());
        }
        let (home, _) = self.library_state("wishlist_list", now)?;
        let wishlist = crate::wishlist::load_wishlist(&home)
            .map_err(|e| format!("refused: {e}"))?
            .unwrap_or_default();
        self.log(
            now,
            "wishlist_list",
            wishlist.summary(),
            true,
            "read-only; nothing transmitted",
        );
        Ok(wishlist.collections())
    }

    pub fn wishlist_toggle(
        &mut self,
        app_id: &str,
        collection: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<(bool, String), String> {
        self.gate("wishlist_toggle", confirmed, now)?;
        if self.catalog.get(app_id).is_none() {
            let detail = format!("refused: {app_id:?} is not in the catalog");
            self.log(
                now,
                "wishlist_toggle",
                detail.clone(),
                false,
                "no state changed",
            );
            return Err(detail);
        }
        let (home, _) = self.library_state("wishlist_toggle", now)?;
        let mut wishlist = crate::wishlist::load_wishlist(&home)
            .map_err(|e| format!("refused: {e}"))?
            .unwrap_or_default();
        let wished = wishlist.toggle(app_id, collection)?;
        crate::wishlist::save_wishlist(&home, &wishlist)
            .map_err(|e| format!("could not save wishlist: {e}"))?;
        let summary = wishlist.summary();
        self.log(
            now,
            "wishlist_toggle",
            format!(
                "{app_id} {} collection {collection:?}; {summary}",
                if wished { "wished in" } else { "removed from" }
            ),
            true,
            "toggle again to undo; nothing downloaded or installed",
        );
        Ok((wished, summary))
    }

    /// Ratings / reviews (Leap-33): local-only reviews
    /// with moderation states, persisted in the store
    /// home. Read is sensitive (user-written text); submit
    /// and moderate are control + confirmation. Nothing
    /// is transmitted or published — no server exists.
    pub fn reviews_list(&mut self, app_id: &str, now: i64) -> Result<Vec<String>, String> {
        if !self.permissions.can_read {
            self.log(
                now,
                "reviews_list",
                "refused: no read permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read the catalog".into());
        }
        if !optional_typed_id_ok(app_id) {
            return Err(format!("refused: malformed id {app_id:?}"));
        }
        let (home, _) = self.library_state("reviews_list", now)?;
        let reviews = crate::reviews::load_reviews(&home)
            .map_err(|e| format!("refused: {e}"))?
            .unwrap_or_default();
        let filter = if app_id.is_empty() {
            None
        } else {
            Some(app_id)
        };
        let lines = reviews.lines(filter, 50);
        self.log(
            now,
            "reviews_list",
            reviews.summary(),
            true,
            "read-only; nothing published",
        );
        Ok(lines)
    }

    pub fn review_submit(
        &mut self,
        app_id: &str,
        author: &str,
        stars: u8,
        title: &str,
        body: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<String, String> {
        self.gate("review_submit", confirmed, now)?;
        if self.catalog.get(app_id).is_none() {
            return Err(format!("refused: {app_id:?} is not in the catalog"));
        }
        let (home, _) = self.library_state("review_submit", now)?;
        let mut reviews = crate::reviews::load_reviews(&home)
            .map_err(|e| format!("refused: {e}"))?
            .unwrap_or_default();
        let review = reviews.submit(app_id, author, stars, title, body, now.max(0) as u64)?;
        crate::reviews::save_reviews(&home, &reviews)
            .map_err(|e| format!("could not save reviews: {e}"))?;
        let summary = format!(
            "submitted pending review {} (local only; not published)",
            review.id
        );
        self.log(
            now,
            "review_submit",
            summary.clone(),
            true,
            "moderate to rejected to withdraw",
        );
        Ok(summary)
    }

    pub fn review_moderate(
        &mut self,
        review_id: &str,
        state: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<String, String> {
        self.gate("review_moderate", confirmed, now)?;
        let next = crate::reviews::ReviewState::parse(state)?;
        let (home, _) = self.library_state("review_moderate", now)?;
        let mut reviews = crate::reviews::load_reviews(&home)
            .map_err(|e| format!("refused: {e}"))?
            .unwrap_or_default();
        let review = reviews.moderate(review_id, next)?;
        crate::reviews::save_reviews(&home, &reviews)
            .map_err(|e| format!("could not save reviews: {e}"))?;
        let summary = format!("review {} now {}", review.id, review.state.token());
        self.log(
            now,
            "review_moderate",
            summary.clone(),
            true,
            "moderate again where the state machine allows",
        );
        Ok(summary)
    }

    /// Download queue (Leap-33): persisted queue state
    /// with pause/resume/retry and integrity states.
    /// State only — bytes move through the verified
    /// download path, Ready needs hash-ok.
    pub fn download_queue_list(&mut self, now: i64) -> Result<Vec<String>, String> {
        if !self.permissions.can_read {
            self.log(
                now,
                "download_queue_list",
                "refused: no read permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read the catalog".into());
        }
        let (home, _) = self.library_state("download_queue_list", now)?;
        let queue = crate::download_queue::load_queue(&home)
            .map_err(|e| format!("refused: {e}"))?
            .unwrap_or_default();
        let lines = queue.lines(50);
        self.log(
            now,
            "download_queue_list",
            queue.summary(),
            true,
            "read-only; nothing downloaded",
        );
        Ok(lines)
    }

    pub fn download_queue_apply(
        &mut self,
        action: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<String, String> {
        self.gate("download_queue_apply", confirmed, now)?;
        let (home, _) = self.library_state("download_queue_apply", now)?;
        let mut queue = crate::download_queue::load_queue(&home)
            .map_err(|e| format!("refused: {e}"))?
            .unwrap_or_default();
        let entry = queue.apply(action, now.max(0) as u64)?;
        crate::download_queue::save_queue(&home, &queue)
            .map_err(|e| format!("could not save download queue: {e}"))?;
        let summary = format!("queue: {}", entry.label());
        self.log(
            now,
            "download_queue_apply",
            summary.clone(),
            true,
            "cancel or resume to change state",
        );
        Ok(summary)
    }

    /// Storage usage + clear-cache plan (Leap-34) with
    /// live measurement + safe executor: recorded sizes
    /// by category; only cache/logs are ever planned or
    /// cleared, and planning deletes nothing.
    pub fn storage_usage_list(&mut self, app_id: &str, now: i64) -> Result<Vec<String>, String> {
        if !self.permissions.can_read {
            self.log(
                now,
                "storage_usage_list",
                "refused: no read permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read the catalog".into());
        }
        if !optional_typed_id_ok(app_id) {
            return Err(format!("refused: malformed id {app_id:?}"));
        }
        let (home, _) = self.library_state("storage_usage_list", now)?;
        let usage = crate::storage_usage::load_usage(&home)
            .map_err(|e| format!("refused: {e}"))?
            .unwrap_or_default();
        let filter = if app_id.is_empty() {
            None
        } else {
            Some(app_id)
        };
        let lines = usage.lines(filter, 50);
        self.log(
            now,
            "storage_usage_list",
            usage.summary(),
            true,
            "read-only; nothing deleted",
        );
        Ok(lines)
    }

    pub fn storage_clear_cache_plan(
        &mut self,
        app_id: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<Vec<String>, String> {
        self.gate("storage_clear_cache_plan", confirmed, now)?;
        if !optional_typed_id_ok(app_id) {
            return Err(format!("refused: malformed app id {app_id:?}"));
        }
        let (home, _) = self.library_state("storage_clear_cache_plan", now)?;
        let usage = crate::storage_usage::load_usage(&home)
            .map_err(|e| format!("refused: {e}"))?
            .unwrap_or_default();
        let filter = if app_id.is_empty() {
            None
        } else {
            Some(app_id)
        };
        let plan = usage.clear_cache_plan(filter, confirmed)?;
        let lines = plan.lines();
        self.log(
            now,
            "storage_clear_cache_plan",
            plan.summary(),
            true,
            "plan only; nothing deleted (execution is storage_clear_cache)",
        );
        Ok(lines)
    }

    /// Live per-app storage measurement: walks the
    /// canonical roots under the store home (bounded,
    /// symlinks never followed) and records the present
    /// categories into the usage snapshot.
    pub fn storage_measure(
        &mut self,
        app_id: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<Vec<String>, String> {
        self.gate("storage_measure", confirmed, now)?;
        if !typed_id_ok(app_id) {
            return Err(format!("refused: malformed app id {app_id:?}"));
        }
        let (home, _) = self.library_state("storage_measure", now)?;
        let mut usage = crate::storage_usage::load_usage(&home)
            .map_err(|e| format!("refused: {e}"))?
            .unwrap_or_default();
        let (recorded, measured) =
            crate::storage_usage::measure_and_record(&mut usage, &home, app_id, now.max(0) as u64)
                .map_err(|e| format!("refused: {e}"))?;
        crate::storage_usage::save_usage(&home, &usage)
            .map_err(|e| format!("could not save storage usage: {e}"))?;
        let mut lines = vec![format!("measured live: {}", recorded.label())];
        lines.extend(measured.iter().map(|m| m.line(app_id)));
        self.log(
            now,
            "storage_measure",
            recorded.label(),
            true,
            "snapshot updated; nothing deleted",
        );
        Ok(lines)
    }

    /// Safe clear-cache/logs executor: confirmed only,
    /// preflighted, cache/logs contents only under the
    /// canonical roots; symlinks/escapes refuse with
    /// nothing deleted. Afterwards affected snapshot
    /// entries are re-measured so recorded sizes stay
    /// truthful.
    pub fn storage_clear_cache(
        &mut self,
        app_id: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<Vec<String>, String> {
        self.gate("storage_clear_cache", confirmed, now)?;
        if !optional_typed_id_ok(app_id) {
            return Err(format!("refused: malformed app id {app_id:?}"));
        }
        let (home, _) = self.library_state("storage_clear_cache", now)?;
        let filter = if app_id.is_empty() {
            None
        } else {
            Some(app_id)
        };
        let report = crate::storage_usage::execute_clear_cache(&home, filter, confirmed)
            .map_err(|e| format!("refused: {e}"))?;
        // Refresh recorded sizes for cleared apps.
        if let Ok(Some(mut usage)) = crate::storage_usage::load_usage(&home) {
            let mut apps: Vec<String> = report.cleared.iter().map(|c| c.app_id.clone()).collect();
            apps.sort();
            apps.dedup();
            let mut changed = false;
            for app in apps {
                if usage.entries.iter().any(|e| e.app_id == app)
                    && crate::storage_usage::measure_and_record(
                        &mut usage,
                        &home,
                        &app,
                        now.max(0) as u64,
                    )
                    .is_ok()
                {
                    changed = true;
                }
            }
            if changed {
                let _ = crate::storage_usage::save_usage(&home, &usage);
            }
        }
        let lines = report.lines();
        self.log(
            now,
            "storage_clear_cache",
            report.summary(),
            true,
            "cache/logs only; re-measure to verify, cleared bytes are not recoverable",
        );
        Ok(lines)
    }

    /// Library/family sharing (Leap-35): local records
    /// only; no family backend exists.
    pub fn sharing_list(&mut self, now: i64) -> Result<Vec<String>, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the catalog".into());
        }
        let (home, _) = self.library_state("sharing_list", now)?;
        let sharing = crate::sharing::load_sharing(&home)
            .map_err(|e| format!("refused: {e}"))?
            .unwrap_or_default();
        let lines = sharing.lines(50);
        self.log(
            now,
            "sharing_list",
            sharing.summary(),
            true,
            "read-only; local records only",
        );
        Ok(lines)
    }

    pub fn sharing_plan(
        &mut self,
        app_id: &str,
        member: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<Vec<String>, String> {
        self.gate("sharing_plan", confirmed, now)?;
        let (home, _) = self.library_state("sharing_plan", now)?;
        let mut sharing = crate::sharing::load_sharing(&home)
            .map_err(|e| format!("refused: {e}"))?
            .unwrap_or_default();
        let mut lines = sharing.share_plan(app_id, member)?;
        let entry = sharing
            .get(app_id)
            .expect("share plan checked entry")
            .clone();
        let mut members = entry.members.clone();
        members.push(member.to_string());
        sharing.record(
            app_id,
            &entry.owner_label,
            crate::sharing::ShareState::SharedOut,
            members,
            now.max(0) as u64,
        )?;
        crate::sharing::save_sharing(&home, &sharing)
            .map_err(|e| format!("could not save sharing: {e}"))?;
        lines.push(format!("Recorded: {}", sharing.summary()));
        self.log(
            now,
            "sharing_plan",
            format!("share plan {app_id} -> {member}"),
            true,
            "local record only; nobody invited or granted access",
        );
        Ok(lines)
    }

    /// App bundles (Leap-35): complete-my-bundle quote /
    /// plan over recorded bundles. No checkout exists.
    pub fn bundle_quote(
        &mut self,
        bundle_id: &str,
        owned_csv: &str,
        now: i64,
    ) -> Result<Vec<String>, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the catalog".into());
        }
        let (home, _) = self.library_state("bundle_quote", now)?;
        let bundles = crate::bundles::load_bundles(&home)
            .map_err(|e| format!("refused: {e}"))?
            .unwrap_or_default();
        let bundle = bundles
            .get(bundle_id)
            .ok_or_else(|| format!("no bundle {bundle_id:?} recorded"))?;
        let owned: Vec<String> = owned_csv
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .collect();
        let quote = bundle.quote(&owned)?;
        let lines = quote.lines();
        self.log(
            now,
            "bundle_quote",
            format!("bundle {bundle_id} quote"),
            true,
            "quote only; nothing bought",
        );
        Ok(lines)
    }

    pub fn bundle_plan(
        &mut self,
        bundle_id: &str,
        owned_csv: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<Vec<String>, String> {
        self.gate("bundle_plan", confirmed, now)?;
        let (home, _) = self.library_state("bundle_plan", now)?;
        let mut bundles = crate::bundles::load_bundles(&home)
            .map_err(|e| format!("refused: {e}"))?
            .unwrap_or_default();
        let owned: Vec<String> = owned_csv
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .collect();
        let quote = bundles.record_plan(bundle_id, &owned, now.max(0) as u64)?;
        crate::bundles::save_bundles(&home, &bundles)
            .map_err(|e| format!("could not save bundles: {e}"))?;
        let mut lines = quote.lines();
        lines.push(format!("Recorded: {}", bundles.summary()));
        self.log(
            now,
            "bundle_plan",
            format!("bundle {bundle_id} complete plan"),
            true,
            "plan only; nothing bought, no payment backend",
        );
        Ok(lines)
    }

    /// Price history + sale alerts (Leap-36): local
    /// records only; no price feed/notification backend.
    pub fn price_history_list(&mut self, now: i64) -> Result<Vec<String>, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the catalog".into());
        }
        let (home, _) = self.library_state("price_history_list", now)?;
        let history = crate::price_history::load_price_history(&home)
            .map_err(|e| format!("refused: {e}"))?
            .unwrap_or_default();
        let lines = history.lines(50);
        self.log(
            now,
            "price_history_list",
            history.summary(),
            true,
            "read-only; local records only, no price feed",
        );
        Ok(lines)
    }

    pub fn price_alert_plan(
        &mut self,
        app_id: &str,
        currency: &str,
        target_cents: u64,
        confirmed: bool,
        now: i64,
    ) -> Result<Vec<String>, String> {
        self.gate("price_alert_plan", confirmed, now)?;
        let (home, _) = self.library_state("price_alert_plan", now)?;
        let mut history = crate::price_history::load_price_history(&home)
            .map_err(|e| format!("refused: {e}"))?
            .unwrap_or_default();
        let mut lines = history.alert_plan(app_id, currency, target_cents)?;
        let line = history.record_alert(crate::price_history::SaleAlert {
            app_id: app_id.to_string(),
            currency: currency.to_string(),
            target_cents,
            state: crate::price_history::AlertState::Armed,
            created_unix: now.max(0) as u64,
            expires_unix: None,
        })?;
        crate::price_history::save_price_history(&home, &history)
            .map_err(|e| format!("could not save price history: {e}"))?;
        lines.push(format!("Recorded: {line}"));
        self.log(
            now,
            "price_alert_plan",
            format!("sale alert {app_id} {currency} {target_cents}"),
            true,
            "local record only; nobody notified, nothing bought",
        );
        Ok(lines)
    }

    /// App detail media + declarations (Leap-37): local
    /// records only; nothing verified/published/granted.
    pub fn app_detail_list(&mut self, now: i64) -> Result<Vec<String>, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the catalog".into());
        }
        let (home, _) = self.library_state("app_detail_list", now)?;
        let detail = crate::detail_media::load_app_detail(&home)
            .map_err(|e| format!("refused: {e}"))?
            .unwrap_or_default();
        let lines = detail.lines(50);
        self.log(
            now,
            "app_detail_list",
            detail.summary(),
            true,
            "read-only; recorded declarations only, nothing verified",
        );
        Ok(lines)
    }

    pub fn app_detail_declare(
        &mut self,
        app_id: &str,
        category: &str,
        use_token: &str,
        purpose: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<Vec<String>, String> {
        self.gate("app_detail_declare", confirmed, now)?;
        let (home, _) = self.library_state("app_detail_declare", now)?;
        let mut detail = crate::detail_media::load_app_detail(&home)
            .map_err(|e| format!("refused: {e}"))?
            .unwrap_or_default();
        let mut lines = detail.declare_plan(app_id)?;
        let line = detail.record_privacy(crate::detail_media::PrivacyDeclaration {
            app_id: app_id.to_string(),
            category: category.to_string(),
            use_: crate::detail_media::PrivacyUse::parse(use_token)?,
            purpose: purpose.to_string(),
        })?;
        crate::detail_media::save_app_detail(&home, &detail)
            .map_err(|e| format!("could not save app detail: {e}"))?;
        lines.push(format!("Recorded: {line}"));
        self.log(
            now,
            "app_detail_declare",
            format!("privacy declaration {app_id} {category} {use_token}"),
            true,
            "declaration only; nothing verified, published or granted",
        );
        Ok(lines)
    }

    /// Install size + device compatibility check (Leap-38):
    /// recorded requirements against the recorded device
    /// profile. Read-only; downloads/installs nothing and
    /// probes no device.
    pub fn app_compat_check(&mut self, app_id: &str, now: i64) -> Result<Vec<String>, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the catalog".into());
        }
        if !optional_typed_id_ok(app_id) {
            return Err(format!("refused: malformed id {app_id:?}"));
        }
        let (home, _) = self.library_state("app_compat_check", now)?;
        let book = crate::compat::load_compat(&home)
            .map_err(|e| format!("refused: {e}"))?
            .unwrap_or_default();
        let lines = if app_id.is_empty() {
            book.lines(50)
        } else {
            book.check_plan(app_id)?
        };
        self.log(
            now,
            "app_compat_check",
            book.summary(),
            true,
            "read-only; recorded facts only, nothing downloaded or installed",
        );
        Ok(lines)
    }

    /// Record app requirements or a device profile (Leap-38;
    /// control + confirmation). Exactly one of `device_spec`
    /// / `requirements_spec` must be given.
    pub fn app_compat_record(
        &mut self,
        device_spec: &str,
        requirements_spec: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<Vec<String>, String> {
        self.gate("app_compat_record", confirmed, now)?;
        if device_spec.trim().is_empty() == requirements_spec.trim().is_empty() {
            return Err("refused: give exactly one of device_spec or requirements_spec".into());
        }
        let (home, _) = self.library_state("app_compat_record", now)?;
        let mut book = crate::compat::load_compat(&home)
            .map_err(|e| format!("refused: {e}"))?
            .unwrap_or_default();
        let line = if !device_spec.trim().is_empty() {
            book.record_device(crate::compat::DeviceProfile::parse_spec(device_spec)?)?
        } else {
            book.record_requirements(crate::compat::AppRequirements::parse_spec(
                requirements_spec,
            )?)?
        };
        crate::compat::save_compat(&home, &book)
            .map_err(|e| format!("could not save compat book: {e}"))?;
        self.log(
            now,
            "app_compat_record",
            line.clone(),
            true,
            "recorded facts only; nothing downloaded, installed or probed",
        );
        Ok(vec![format!("Recorded: {line}"), book.summary()])
    }

    /// Editorial collections list / publish plan (Leap-39).
    /// Read-only; local records only.
    pub fn editorial_list(&mut self, collection_id: &str, now: i64) -> Result<Vec<String>, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the catalog".into());
        }
        if !optional_typed_id_ok(collection_id) {
            return Err(format!("refused: malformed id {collection_id:?}"));
        }
        let (home, _) = self.library_state("editorial_list", now)?;
        let book = crate::editorial::load_editorial(&home)
            .map_err(|e| format!("refused: {e}"))?
            .unwrap_or_default();
        let lines = if collection_id.is_empty() {
            book.lines(50)
        } else {
            book.publish_plan(collection_id)?
        };
        self.log(
            now,
            "editorial_list",
            book.summary(),
            true,
            "read-only; local records only, nothing published",
        );
        Ok(lines)
    }

    /// Record one editorial collection (Leap-39; control +
    /// confirmation). Local record only.
    pub fn editorial_record(
        &mut self,
        spec: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<Vec<String>, String> {
        self.gate("editorial_record", confirmed, now)?;
        let (home, _) = self.library_state("editorial_record", now)?;
        let mut book = crate::editorial::load_editorial(&home)
            .map_err(|e| format!("refused: {e}"))?
            .unwrap_or_default();
        let line = book.record(crate::editorial::Collection::parse_spec(spec)?)?;
        crate::editorial::save_editorial(&home, &book)
            .map_err(|e| format!("could not save editorial book: {e}"))?;
        self.log(
            now,
            "editorial_record",
            line.clone(),
            true,
            "local record only; nothing published to a server",
        );
        Ok(vec![format!("Recorded: {line}"), book.summary()])
    }

    /// Parental gate check (Leap-39). Read-only; empty
    /// profile/app lists the recorded book.
    pub fn parental_check(
        &mut self,
        profile: &str,
        app_id: &str,
        now: i64,
    ) -> Result<Vec<String>, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the catalog".into());
        }
        let (home, _) = self.library_state("parental_check", now)?;
        let book = crate::parental::load_parental(&home)
            .map_err(|e| format!("refused: {e}"))?
            .unwrap_or_default();
        if !optional_typed_id_ok(profile) || !optional_typed_id_ok(app_id) {
            return Err("refused: malformed profile or app id".into());
        }
        let lines = if profile.is_empty() && app_id.is_empty() {
            book.lines(50)
        } else if profile.is_empty() || app_id.is_empty() {
            return Err("refused: parental check needs both profile and app_id".into());
        } else {
            book.check(profile, app_id)?
        };
        self.log(
            now,
            "parental_check",
            book.summary(),
            true,
            "read-only; recorded facts only, nothing installed or bought",
        );
        Ok(lines)
    }

    /// Decide a pending parental approval (Leap-39; control
    /// + confirmation naming exact profile + app).
    pub fn parental_approve(
        &mut self,
        profile: &str,
        app_id: &str,
        decision: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<Vec<String>, String> {
        self.gate("parental_approve", confirmed, now)?;
        let (home, _) = self.library_state("parental_approve", now)?;
        let mut book = crate::parental::load_parental(&home)
            .map_err(|e| format!("refused: {e}"))?
            .unwrap_or_default();
        let lines = book.apply_decision(
            profile,
            app_id,
            crate::parental::ApprovalState::parse(decision)?,
        )?;
        crate::parental::save_parental(&home, &book)
            .map_err(|e| format!("could not save parental book: {e}"))?;
        self.log(
            now,
            "parental_approve",
            format!("decided approval for {profile:?} / {app_id:?}: {decision}"),
            true,
            "local gate only; nothing installed or bought",
        );
        Ok(lines)
    }

    /// Pre-order offers / release plan (Leap-40).
    /// Read-only; empty app lists the recorded book.
    pub fn preorder_list(
        &mut self,
        app_id: &str,
        today: &str,
        now: i64,
    ) -> Result<Vec<String>, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the catalog".into());
        }
        if !optional_typed_id_ok(app_id) {
            return Err(format!("refused: malformed id {app_id:?}"));
        }
        let (home, _) = self.library_state("preorder_list", now)?;
        let book = crate::preorder::load_preorder(&home)
            .map_err(|e| format!("refused: {e}"))?
            .unwrap_or_default();
        let lines = if app_id.is_empty() {
            book.lines(50)
        } else {
            book.release_plan(app_id, today)?
        };
        self.log(
            now,
            "preorder_list",
            book.summary(),
            true,
            "read-only; local records only, nothing charged",
        );
        Ok(lines)
    }

    /// Record one pre-order offer (Leap-40; control +
    /// confirmation). Local record only.
    pub fn preorder_record(
        &mut self,
        spec: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<Vec<String>, String> {
        self.gate("preorder_record", confirmed, now)?;
        let (home, _) = self.library_state("preorder_record", now)?;
        let mut book = crate::preorder::load_preorder(&home)
            .map_err(|e| format!("refused: {e}"))?
            .unwrap_or_default();
        let line = book.record_offer(crate::preorder::Offer::parse_spec(spec)?)?;
        crate::preorder::save_preorder(&home, &book)
            .map_err(|e| format!("could not save preorder book: {e}"))?;
        self.log(
            now,
            "preorder_record",
            line.clone(),
            true,
            "local record only; nothing charged or downloaded",
        );
        Ok(vec![format!("Recorded {line}"), book.summary()])
    }

    /// Add-on catalog / collection quote (Leap-40).
    /// Read-only; empty app lists the recorded book.
    pub fn addons_list(&mut self, app_id: &str, now: i64) -> Result<Vec<String>, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the catalog".into());
        }
        if !optional_typed_id_ok(app_id) {
            return Err(format!("refused: malformed id {app_id:?}"));
        }
        let (home, _) = self.library_state("addons_list", now)?;
        let book = crate::addons::load_addons(&home)
            .map_err(|e| format!("refused: {e}"))?
            .unwrap_or_default();
        let lines = if app_id.is_empty() {
            book.lines(50)
        } else {
            book.collection_quote(app_id)?
        };
        self.log(
            now,
            "addons_list",
            book.summary(),
            true,
            "read-only; local records only, nothing bought",
        );
        Ok(lines)
    }

    /// Record one add-on (Leap-40; control +
    /// confirmation). Local record only.
    pub fn addons_record(
        &mut self,
        spec: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<Vec<String>, String> {
        self.gate("addons_record", confirmed, now)?;
        let (home, _) = self.library_state("addons_record", now)?;
        let mut book = crate::addons::load_addons(&home)
            .map_err(|e| format!("refused: {e}"))?
            .unwrap_or_default();
        let line = book.record_addon(crate::addons::Addon::parse_spec(spec)?)?;
        crate::addons::save_addons(&home, &book)
            .map_err(|e| format!("could not save addons book: {e}"))?;
        self.log(
            now,
            "addons_record",
            line.clone(),
            true,
            "local record only; nothing bought, granted or installed",
        );
        Ok(vec![format!("Recorded {line}"), book.summary()])
    }

    /// Update-notes diff (Leap-41). Read-only.
    pub fn update_notes_diff_list(&mut self, now: i64) -> Result<Vec<String>, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the catalog".into());
        }
        let (home, _) = self.library_state("update_notes_diff_list", now)?;
        let book = crate::update_notes_diff::load_update_notes_diff(&home)
            .map_err(|e| format!("refused: {e}"))?
            .unwrap_or_default();
        self.log(
            now,
            "update_notes_diff_list",
            book.summary(),
            true,
            "read-only; local records only, nothing installed",
        );
        Ok(book.lines(50))
    }

    /// Record one new-side release note (Leap-41; control
    /// + confirmation). Local record only.
    pub fn update_notes_diff_record(
        &mut self,
        spec: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<Vec<String>, String> {
        self.gate("update_notes_diff_record", confirmed, now)?;
        let (home, _) = self.library_state("update_notes_diff_record", now)?;
        let mut book = crate::update_notes_diff::load_update_notes_diff(&home)
            .map_err(|e| format!("refused: {e}"))?
            .unwrap_or_default();
        let lines = book.apply_record(spec)?;
        crate::update_notes_diff::save_update_notes_diff(&home, &book)
            .map_err(|e| format!("could not save update notes diff book: {e}"))?;
        self.log(
            now,
            "update_notes_diff_record",
            book.summary(),
            true,
            "local record only; nothing downloaded or installed",
        );
        Ok(lines)
    }

    /// Sandbox grants (Leap-41). Read-only; day 0 skips
    /// expiry checks.
    pub fn sandbox_grants_list(&mut self, today_day: u64, now: i64) -> Result<Vec<String>, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the catalog".into());
        }
        let (home, _) = self.library_state("sandbox_grants_list", now)?;
        let book = crate::sandbox_grants::load_sandbox_grants(&home)
            .map_err(|e| format!("refused: {e}"))?
            .unwrap_or_default();
        self.log(
            now,
            "sandbox_grants_list",
            book.summary(),
            true,
            "read-only; local decisions only, no live grant",
        );
        Ok(book.lines_as_of(today_day, 50))
    }

    /// Record one grant / legal transition (Leap-41;
    /// control + confirmation). No live host grant.
    pub fn sandbox_grants_record(
        &mut self,
        spec: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<Vec<String>, String> {
        self.gate("sandbox_grants_record", confirmed, now)?;
        let (home, _) = self.library_state("sandbox_grants_record", now)?;
        let mut book = crate::sandbox_grants::load_sandbox_grants(&home)
            .map_err(|e| format!("refused: {e}"))?
            .unwrap_or_default();
        let lines = book.apply_record(spec)?;
        crate::sandbox_grants::save_sandbox_grants(&home, &book)
            .map_err(|e| format!("could not save sandbox grants book: {e}"))?;
        self.log(
            now,
            "sandbox_grants_record",
            book.summary(),
            true,
            "local decision only; no live host grant issued",
        );
        Ok(lines)
    }

    /// Developer responses (Leap-42). Read-only.
    pub fn dev_responses_list(&mut self, now: i64) -> Result<Vec<String>, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the catalog".into());
        }
        let (home, _) = self.library_state("dev_responses_list", now)?;
        let book = crate::dev_responses::load_dev_responses(&home)
            .map_err(|e| format!("refused: {e}"))?
            .unwrap_or_default();
        self.log(
            now,
            "dev_responses_list",
            book.summary(),
            true,
            "read-only; local records only, nothing published",
        );
        Ok(book.lines(50))
    }

    /// Record one response / lifecycle step (Leap-42;
    /// control + confirmation). Local record only.
    pub fn dev_responses_record(
        &mut self,
        spec: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<Vec<String>, String> {
        self.gate("dev_responses_record", confirmed, now)?;
        let (home, _) = self.library_state("dev_responses_record", now)?;
        let mut book = crate::dev_responses::load_dev_responses(&home)
            .map_err(|e| format!("refused: {e}"))?
            .unwrap_or_default();
        let lines = book.apply_record(spec)?;
        crate::dev_responses::save_dev_responses(&home, &book)
            .map_err(|e| format!("could not save developer responses book: {e}"))?;
        self.log(
            now,
            "dev_responses_record",
            book.summary(),
            true,
            "local record only; nothing published",
        );
        Ok(lines)
    }

    /// Search facets (Leap-42). Read-only; filter spec
    /// category|free|paid|any|max-price|min-rating|
    /// platform|max-age, empty means any.
    pub fn search_facets_list(
        &mut self,
        filter_spec: &str,
        now: i64,
    ) -> Result<Vec<String>, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the catalog".into());
        }
        let filter = crate::search_facets::FacetFilter::parse_spec(filter_spec)?;
        let (home, _) = self.library_state("search_facets_list", now)?;
        let book = crate::search_facets::load_search_facets(&home)
            .map_err(|e| format!("refused: {e}"))?
            .unwrap_or_default();
        self.log(
            now,
            "search_facets_list",
            book.summary(),
            true,
            "read-only; recorded catalog model only, no server searched",
        );
        Ok(book.lines_filtered(&filter, 50))
    }

    /// Record one facet entry (Leap-42; control +
    /// confirmation). Local record only.
    pub fn search_facets_record(
        &mut self,
        spec: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<Vec<String>, String> {
        self.gate("search_facets_record", confirmed, now)?;
        let (home, _) = self.library_state("search_facets_record", now)?;
        let mut book = crate::search_facets::load_search_facets(&home)
            .map_err(|e| format!("refused: {e}"))?
            .unwrap_or_default();
        let lines = book.apply_record(spec)?;
        crate::search_facets::save_search_facets(&home, &book)
            .map_err(|e| format!("could not save search facets book: {e}"))?;
        self.log(
            now,
            "search_facets_record",
            book.summary(),
            true,
            "local record only; no server searched",
        );
        Ok(lines)
    }

    /// bundle_depth (Leap-43). Read-only.
    pub fn bundle_depth_list(&mut self, now: i64) -> Result<Vec<String>, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the catalog".into());
        }
        let (home, _) = self.library_state("bundle_depth_list", now)?;
        let book = crate::bundle_depth::load_bundle_depth(&home)
            .map_err(|e| format!("refused: {e}"))?
            .unwrap_or_default();
        self.log(
            now,
            "bundle_depth_list",
            book.summary(),
            true,
            "read-only; local model only; no checkout, refund or gift executed",
        );
        Ok(book.lines(50))
    }

    /// Record one bundle_depth entry/step (Leap-43;
    /// control + confirmation). Local record only.
    pub fn bundle_depth_record(
        &mut self,
        spec: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<Vec<String>, String> {
        self.gate("bundle_depth_record", confirmed, now)?;
        let (home, _) = self.library_state("bundle_depth_record", now)?;
        let mut book = crate::bundle_depth::load_bundle_depth(&home)
            .map_err(|e| format!("refused: {e}"))?
            .unwrap_or_default();
        let lines = book.apply_record(spec)?;
        crate::bundle_depth::save_bundle_depth(&home, &book)
            .map_err(|e| format!("could not save bundle_depth book: {e}"))?;
        self.log(
            now,
            "bundle_depth_record",
            book.summary(),
            true,
            "local model only; no checkout, refund or gift executed",
        );
        Ok(lines)
    }

    /// region_pricing (Leap-43). Read-only.
    pub fn region_pricing_list(&mut self, now: i64) -> Result<Vec<String>, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the catalog".into());
        }
        let (home, _) = self.library_state("region_pricing_list", now)?;
        let book = crate::region_pricing::load_region_pricing(&home)
            .map_err(|e| format!("refused: {e}"))?
            .unwrap_or_default();
        self.log(
            now,
            "region_pricing_list",
            book.summary(),
            true,
            "read-only; local model only; conversions are estimates, nothing charged",
        );
        Ok(book.lines(50))
    }

    /// Record one region_pricing entry/step (Leap-43;
    /// control + confirmation). Local record only.
    pub fn region_pricing_record(
        &mut self,
        spec: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<Vec<String>, String> {
        self.gate("region_pricing_record", confirmed, now)?;
        let (home, _) = self.library_state("region_pricing_record", now)?;
        let mut book = crate::region_pricing::load_region_pricing(&home)
            .map_err(|e| format!("refused: {e}"))?
            .unwrap_or_default();
        let lines = book.apply_record(spec)?;
        crate::region_pricing::save_region_pricing(&home, &book)
            .map_err(|e| format!("could not save region_pricing book: {e}"))?;
        self.log(
            now,
            "region_pricing_record",
            book.summary(),
            true,
            "local model only; conversions are estimates, nothing charged",
        );
        Ok(lines)
    }

    /// subscriptions (Leap-44). Read-only.
    pub fn subscriptions_list(&mut self, now: i64) -> Result<Vec<String>, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the catalog".into());
        }
        let (home, _) = self.library_state("subscriptions_list", now)?;
        let book = crate::subscriptions::load_subscriptions(&home)
            .map_err(|e| format!("refused: {e}"))?
            .unwrap_or_default();
        self.log(
            now,
            "subscriptions_list",
            book.summary(),
            true,
            "read-only; local model only; nothing charged, renewed or cancelled",
        );
        Ok(book.lines(50))
    }

    /// Record one subscriptions entry/step (Leap-44;
    /// control + confirmation). Local record only.
    pub fn subscriptions_record(
        &mut self,
        spec: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<Vec<String>, String> {
        self.gate("subscriptions_record", confirmed, now)?;
        let (home, _) = self.library_state("subscriptions_record", now)?;
        let mut book = crate::subscriptions::load_subscriptions(&home)
            .map_err(|e| format!("refused: {e}"))?
            .unwrap_or_default();
        let lines = book.apply_record(spec)?;
        crate::subscriptions::save_subscriptions(&home, &book)
            .map_err(|e| format!("could not save subscriptions book: {e}"))?;
        self.log(
            now,
            "subscriptions_record",
            book.summary(),
            true,
            "local model only; nothing charged, renewed or cancelled",
        );
        Ok(lines)
    }

    /// update_scheduling (Leap-45). Read-only.
    pub fn update_scheduling_list(&mut self, now: i64) -> Result<Vec<String>, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the catalog".into());
        }
        let (home, _) = self.library_state("update_scheduling_list", now)?;
        let book = crate::update_scheduling::load_update_scheduling(&home)
            .map_err(|e| format!("refused: {e}"))?
            .unwrap_or_default();
        self.log(
            now,
            "update_scheduling_list",
            book.summary(),
            true,
            "read-only; recorded model only",
        );
        Ok(book.lines(50))
    }

    /// Record one update_scheduling entry/step (Leap-45; control +
    /// confirmation). Local record only.
    pub fn update_scheduling_record(
        &mut self,
        spec: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<Vec<String>, String> {
        self.gate("update_scheduling_record", confirmed, now)?;
        let (home, _) = self.library_state("update_scheduling_record", now)?;
        let mut book = crate::update_scheduling::load_update_scheduling(&home)
            .map_err(|e| format!("refused: {e}"))?
            .unwrap_or_default();
        let lines = book.apply_record(spec)?;
        crate::update_scheduling::save_update_scheduling(&home, &book)
            .map_err(|e| format!("could not save update_scheduling book: {e}"))?;
        self.log(
            now,
            "update_scheduling_record",
            book.summary(),
            true,
            "recorded model only",
        );
        Ok(lines)
    }

    /// download_history (Leap-46). Read-only.
    pub fn download_history_list(&mut self, now: i64) -> Result<Vec<String>, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the catalog".into());
        }
        let (home, _) = self.library_state("download_history_list", now)?;
        let book = crate::download_history::load_download_history(&home)
            .map_err(|e| format!("refused: {e}"))?
            .unwrap_or_default();
        self.log(
            now,
            "download_history_list",
            book.summary(),
            true,
            "read-only; recorded model only",
        );
        Ok(book.lines(50))
    }

    /// Record one download_history entry/step (Leap-46; control +
    /// confirmation). Local record only.
    pub fn download_history_record(
        &mut self,
        spec: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<Vec<String>, String> {
        self.gate("download_history_record", confirmed, now)?;
        let (home, _) = self.library_state("download_history_record", now)?;
        let mut book = crate::download_history::load_download_history(&home)
            .map_err(|e| format!("refused: {e}"))?
            .unwrap_or_default();
        let lines = book.apply_record(spec)?;
        crate::download_history::save_download_history(&home, &book)
            .map_err(|e| format!("could not save download_history book: {e}"))?;
        self.log(
            now,
            "download_history_record",
            book.summary(),
            true,
            "recorded model only",
        );
        Ok(lines)
    }

    pub fn ratings_histogram_list(&mut self, now: i64) -> Result<Vec<String>, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the catalog".into());
        }
        let (home, _) = self.library_state("ratings_histogram_list", now)?;
        let book = crate::ratings_histogram::load_ratings_histogram(&home)
            .map_err(|e| format!("refused: {e}"))?
            .unwrap_or_default();
        self.log(
            now,
            "ratings_histogram_list",
            book.summary(),
            true,
            "read-only; recorded model only",
        );
        Ok(book.lines(50))
    }
    pub fn ratings_histogram_record(
        &mut self,
        spec: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<Vec<String>, String> {
        self.gate("ratings_histogram_record", confirmed, now)?;
        let (home, _) = self.library_state("ratings_histogram_record", now)?;
        let mut book = crate::ratings_histogram::load_ratings_histogram(&home)
            .map_err(|e| format!("refused: {e}"))?
            .unwrap_or_default();
        let lines = book.apply_record(spec)?;
        crate::ratings_histogram::save_ratings_histogram(&home, &book)
            .map_err(|e| format!("could not save ratings_histogram book: {e}"))?;
        self.log(
            now,
            "ratings_histogram_record",
            book.summary(),
            true,
            "recorded model only",
        );
        Ok(lines)
    }
    /// developer_verification (Leap-46). Read-only.
    pub fn developer_verification_list(&mut self, now: i64) -> Result<Vec<String>, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the catalog".into());
        }
        let (home, _) = self.library_state("developer_verification_list", now)?;
        let book = crate::developer_verification::load_developer_verification(&home)
            .map_err(|e| format!("refused: {e}"))?
            .unwrap_or_default();
        self.log(
            now,
            "developer_verification_list",
            book.summary(),
            true,
            "read-only; recorded model only",
        );
        Ok(book.lines(50))
    }

    /// Record one developer_verification entry/step (Leap-46; control +
    /// confirmation). Local record only.
    pub fn developer_verification_record(
        &mut self,
        spec: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<Vec<String>, String> {
        self.gate("developer_verification_record", confirmed, now)?;
        let (home, _) = self.library_state("developer_verification_record", now)?;
        let mut book = crate::developer_verification::load_developer_verification(&home)
            .map_err(|e| format!("refused: {e}"))?
            .unwrap_or_default();
        let lines = book.apply_record(spec)?;
        crate::developer_verification::save_developer_verification(&home, &book)
            .map_err(|e| format!("could not save developer_verification book: {e}"))?;
        self.log(
            now,
            "developer_verification_record",
            book.summary(),
            true,
            "recorded model only",
        );
        Ok(lines)
    }

    /// family_approvals (Leap-45). Read-only.
    pub fn family_approvals_list(&mut self, now: i64) -> Result<Vec<String>, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the catalog".into());
        }
        let (home, _) = self.library_state("family_approvals_list", now)?;
        let book = crate::family_approvals::load_family_approvals(&home)
            .map_err(|e| format!("refused: {e}"))?
            .unwrap_or_default();
        self.log(
            now,
            "family_approvals_list",
            book.summary(),
            true,
            "read-only; recorded model only",
        );
        Ok(book.lines(50))
    }

    /// Record one family_approvals entry/step (Leap-45; control +
    /// confirmation). Local record only.
    pub fn family_approvals_record(
        &mut self,
        spec: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<Vec<String>, String> {
        self.gate("family_approvals_record", confirmed, now)?;
        let (home, _) = self.library_state("family_approvals_record", now)?;
        let mut book = crate::family_approvals::load_family_approvals(&home)
            .map_err(|e| format!("refused: {e}"))?
            .unwrap_or_default();
        let lines = book.apply_record(spec)?;
        crate::family_approvals::save_family_approvals(&home, &book)
            .map_err(|e| format!("could not save family_approvals book: {e}"))?;
        self.log(
            now,
            "family_approvals_record",
            book.summary(),
            true,
            "recorded model only",
        );
        Ok(lines)
    }

    /// Gift / redeem code (Leap-34): format validation
    /// only. No account/balance backend exists; codes are
    /// never stored or logged (masked form only).
    pub fn gift_code_validate(&mut self, code: &str, now: i64) -> Result<String, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the catalog".into());
        }
        let masked = crate::gift_redeem::validate_code(code)?;
        let summary = format!(
            "{masked} is well-formed (format + checksum only; value and validity need a store backend that does not exist)"
        );
        self.log(
            now,
            "gift_code_validate",
            summary.clone(),
            true,
            "read-only; code not stored or logged",
        );
        Ok(summary)
    }

    pub fn gift_redeem_plan(
        &mut self,
        code: &str,
        denomination: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<String, String> {
        self.gate("gift_redeem_plan", confirmed, now)?;
        let (home, _) = self.library_state("gift_redeem_plan", now)?;
        let mut plans = crate::gift_redeem::load_gift_plans(&home)
            .map_err(|e| format!("refused: {e}"))?
            .unwrap_or_default();
        let plan = plans.plan(code, denomination, now.max(0) as u64)?;
        crate::gift_redeem::save_gift_plans(&home, &plans)
            .map_err(|e| format!("could not save gift plans: {e}"))?;
        let summary = format!("recorded redeem plan {}", plan.label());
        self.log(
            now,
            "gift_redeem_plan",
            summary.clone(),
            true,
            "cancel the plan to withdraw; nothing redeemed or credited",
        );
        Ok(summary)
    }

    /// Re-read persisted installed state into the in-memory
    /// state machine after an on-disk verb: disk is the truth
    /// once the journaled executor has run. Transient states
    /// (downloading etc.) do not survive a sync.
    fn sync_installed_from_disk(&mut self) {
        if let Some(home) = &self.store_home {
            if let Ok(state) = load_state(home) {
                let mut store = Store::new();
                if let Some(state) = state {
                    for (id, version) in &state.installed {
                        store.set_installed(id, version.clone());
                    }
                }
                self.store = store;
            }
        }
    }

    /// Remote configuration status (Leap-18). Read-only,
    /// audited, no network.
    pub fn remote_status(&mut self, now: i64) -> Result<RemoteStatusView, String> {
        if !self.permissions.can_read {
            self.log(
                now,
                "remote_status",
                "refused: no read permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read the catalog".into());
        }
        let mut blockers = Vec::new();
        if self.pinned_key.is_none() {
            blockers.push(
                "no pinned signing key configured by host (no production key exists yet)".into(),
            );
        }
        let view = match &self.remote_config {
            Some(config) => RemoteStatusView {
                configured: true,
                source_label: Some(config.source_label.clone()),
                manifest_url: Some(config.manifest_url.clone()),
                mirror_urls: config.mirror_urls.clone(),
                pinned_key_configured: self.pinned_key.is_some(),
                blockers,
            },
            None => {
                blockers
                    .push("no remote store configured (no server or pinned signing key)".into());
                RemoteStatusView {
                    configured: false,
                    source_label: None,
                    manifest_url: None,
                    mirror_urls: Vec::new(),
                    pinned_key_configured: self.pinned_key.is_some(),
                    blockers,
                }
            }
        };
        self.log(
            now,
            "remote_status",
            format!(
                "configured={} mirrors={}",
                view.configured,
                view.mirror_urls.len()
            ),
            true,
            "read-only; no network fetch",
        );
        Ok(view)
    }

    /// Supply the persisted activity journal for the `history`
    /// read verb (bounded by the state layer already).
    pub fn with_journal(mut self, journal: Vec<crate::JournalEntry>) -> Self {
        self.journal = journal;
        self
    }

    /// Recorded store activity, newest first, at most `limit`
    /// (clamped to 512). Empty when the host supplied no journal
    /// — never fabricated from preview state.
    pub fn history(&self, limit: usize) -> Result<Vec<crate::JournalEntry>, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the catalog".into());
        }
        Ok(self
            .journal
            .iter()
            .rev()
            .take(limit.min(512))
            .cloned()
            .collect())
    }

    /// Why an *update* to `app_id` under `manifest` is deferred
    /// by the staged-rollout wave, if it is.
    fn rollout_deferral(
        &self,
        manifest: &Manifest,
        app_id: &str,
        installed: Option<&crate::Version>,
    ) -> Option<String> {
        // Below the signed security floor, or running a yanked
        // build, the wave does not defer, matching GUI offer
        // evaluation.
        if let (Some(installed), Some(entry)) = (installed, manifest.entry(app_id)) {
            if entry.below_security_floor(installed) || entry.is_revoked(installed) {
                return None;
            }
        }
        let wave = manifest.effective_rollout_percent();
        if wave >= 100 {
            return None;
        }
        if self.device_id.is_empty() {
            return Some(format!(
                "staged rollout wave {wave}% and no device id configured by host; refusing to bypass staging"
            ));
        }
        let bucket = rollout_bucket(app_id, &self.device_id);
        (bucket >= wave).then(|| {
            format!("staged rollout: this device bucket {bucket} is outside the {wave}% wave")
        })
    }

    fn log(&mut self, now: i64, action: &str, detail: String, ok: bool, undo: &str) {
        // Bounded audit: keep the newest 512 entries, each detail
        // capped so a hostile app id / reason cannot bloat the
        // log. Truncation is marked, never silent.
        if self.audit.len() >= 512 {
            self.audit.drain(..self.audit.len() - 511);
        }
        let detail = if detail.chars().count() > 512 {
            let kept: String = detail.chars().take(512).collect();
            format!("{kept}... [truncated]")
        } else {
            detail
        };
        self.audit.push(AuditEntry {
            at_unix: now,
            action: action.to_string(),
            detail,
            ok,
            undo_note: undo.to_string(),
        });
    }

    pub fn search(&self, query: &str) -> Result<Vec<AppView>, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the catalog".into());
        }
        if query.chars().count() > 256 {
            return Err("search query too long (max 256 chars)".into());
        }
        Ok(self
            .catalog
            .search(query, None)
            .into_iter()
            .take(200)
            .map(|a| self.app_view(a))
            .collect())
    }

    fn app_view(&self, a: &crate::AppEntry) -> AppView {
        AppView {
            id: a.id.clone(),
            name: a.name.clone(),
            tagline: a.tagline.clone(),
            category: a.category.label().to_string(),
            availability: a.availability.label().to_string(),
            version: a.version.as_ref().map(|v| v.to_string()),
            installable: a.installable(),
            state: self.store.state(&a.id).chip_label(),
        }
    }

    /// Whole catalog with its honest source label (local preview
    /// catalog vs merged verified-manifest catalog), categories,
    /// availability and per-app install state.
    pub fn catalog(&self) -> Result<(String, Vec<AppView>), String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the catalog".into());
        }
        Ok((
            self.catalog.source_label.clone(),
            self.catalog
                .apps
                .iter()
                .take(200)
                .map(|a| self.app_view(a))
                .collect(),
        ))
    }

    /// Plan-only install preview: mirrors every refusal
    /// `install` would make (unknown app, no pinned key, no
    /// verified manifest/entry, revoked target, expired
    /// manifest, downgrade/reinstall, rollout deferral) plus
    /// the GUI plan steps, without mutating state or audit.
    /// Artifact bytes are not part of a plan; size/SHA-256
    /// verification still happens at install time.
    pub fn install_plan(&self, app_id: &str, now: i64) -> Result<InstallPlanView, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the catalog".into());
        }
        if !typed_id_ok(app_id) {
            return Err(format!("refused: malformed app id {app_id:?}"));
        }
        let entry = self
            .catalog
            .get(app_id)
            .ok_or_else(|| format!("{app_id:?} is not in the catalog"))?;
        let state = self.store.state(app_id);
        let installed = state.installed_version().cloned();
        let manifest_entry = self
            .verified_manifest
            .as_ref()
            .and_then(|m| m.entry(app_id).cloned());
        let plan = build_install_plan(
            entry,
            &state,
            manifest_entry.as_ref(),
            self.verified_manifest.is_some(),
        );
        let mut blockers = plan.blockers.clone();
        let mut push = |b: String| {
            if !blockers.contains(&b) {
                blockers.push(b);
            }
        };
        if self.pinned_key.is_none() {
            push(
                "no pinned signing key configured by host (no production key exists yet);                  manifest loading and installs are refused"
                    .into(),
            );
        }
        match (&self.verified_manifest, &manifest_entry) {
            (None, _) => push("no verified manifest loaded".into()),
            (Some(_), None) => push(format!("no manifest entry for {app_id:?}")),
            (Some(manifest), Some(me)) => {
                if let Some(r) = me.revocation(&me.version) {
                    push(format!(
                        "{app_id} v{} was revoked by the publisher ({})",
                        me.version, r.reason
                    ));
                }
                // Signed depends/conflicts (Leap-8): a single-app
                // install refuses until dependencies are present
                // and conflicts are gone; resolve_plan orders a
                // whole set instead.
                let installed_set: Vec<(String, crate::Version)> = self
                    .store
                    .installed()
                    .into_iter()
                    .map(|(id, v)| (id.clone(), v.clone()))
                    .collect();
                for blocker in signed_install_blockers(me, &installed_set) {
                    push(blocker);
                }
                if let ManifestFreshness::Expired { .. } =
                    assess_manifest_freshness(manifest, now, None, i64::MAX / 2)
                {
                    push(
                        "accepted manifest is past its publisher-signed expiry;                          load a fresh manifest"
                            .into(),
                    );
                }
                if let Some(inst) = &installed {
                    if me.version <= *inst {
                        push(format!(
                            "manifest version {} is not newer than installed {inst}                              (no downgrade/reinstall)",
                            me.version
                        ));
                    } else if let Some(reason) = self.rollout_deferral(manifest, app_id, Some(inst))
                    {
                        push(reason);
                    }
                }
            }
        }
        if !self.permissions.can_control {
            push("agent has read-only access; install is not permitted".into());
        }
        Ok(InstallPlanView {
            app_id: app_id.to_string(),
            headline: plan.headline,
            can_proceed_real: plan.can_proceed_real && blockers.is_empty(),
            simulated_only: plan.simulated_only,
            download_bytes: plan.download_bytes,
            target_version: manifest_entry.as_ref().map(|e| e.version.to_string()),
            installed_version: installed.map(|v| v.to_string()),
            manifest: self.verified_manifest_summary(),
            steps: plan
                .steps
                .iter()
                .map(|s| {
                    (
                        s.title.clone(),
                        s.detail.clone(),
                        s.status.label().to_string(),
                    )
                })
                .collect(),
            blockers,
            requires_confirmation: self.permissions.require_confirmation,
        })
    }

    pub fn installed(&self) -> Result<Vec<(String, String)>, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the catalog".into());
        }
        Ok(self
            .store
            .installed()
            .into_iter()
            .map(|(id, v)| (id.clone(), v.to_string()))
            .collect())
    }

    /// Update offers from the last verified manifest, if any.
    pub fn update_offers(&self) -> Result<Vec<UpdateOffer>, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the catalog".into());
        }
        let Some(manifest) = &self.verified_manifest else {
            return Ok(Vec::new());
        };
        let installed: Vec<(String, crate::Version)> = self
            .store
            .installed()
            .into_iter()
            .map(|(id, v)| (id.clone(), v.clone()))
            .collect();
        // Offers are updates by construction, so the wave
        // applies: deferred apps are not offered yet.
        Ok(check_updates(&installed, manifest)
            .into_iter()
            .filter(|o| {
                self.rollout_deferral(manifest, &o.app_id, Some(&o.installed))
                    .is_none()
            })
            .collect())
    }

    /// Installed builds the last verified manifest yanks,
    /// including when no replacement is offered yet.
    pub fn revoked_installed(&self) -> Result<Vec<crate::RevokedInstalled>, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the catalog".into());
        }
        let Some(manifest) = &self.verified_manifest else {
            return Ok(Vec::new());
        };
        let installed: Vec<(String, crate::Version)> = self
            .store
            .installed()
            .into_iter()
            .map(|(id, v)| (id.clone(), v.clone()))
            .collect();
        Ok(crate::revoked_installed(&installed, manifest))
    }

    /// Aggregate health (see [`HealthView`]). Read-only; counts
    /// come from the same offer/revocation paths the individual
    /// verbs use, so health can never disagree with them.
    pub fn health(&self, now: i64) -> Result<HealthView, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the catalog".into());
        }
        let mut blockers = Vec::new();
        if self.pinned_key.is_none() {
            blockers.push(
                "no pinned signing key configured by host (no production key exists yet); manifest loading and installs are refused"
                    .into(),
            );
        }
        let manifest_expired = self.verified_manifest.as_ref().is_some_and(|m| {
            matches!(
                assess_manifest_freshness(m, now, None, i64::MAX / 2),
                ManifestFreshness::Expired { .. }
            )
        });
        if self.verified_manifest.is_none() {
            blockers.push("no verified manifest loaded".into());
        } else if manifest_expired {
            blockers.push(
                "accepted manifest is past its publisher-signed expiry; load a fresh manifest"
                    .into(),
            );
        }
        Ok(HealthView {
            catalog_apps: self.catalog.apps.len(),
            installed_apps: self.store.installed().len(),
            updates_pending: self.update_offers()?.len(),
            revoked_installed: self.revoked_installed()?.len(),
            pinned_key_configured: self.pinned_key.is_some(),
            expected_channel: self.expected_channel.clone(),
            verified_manifest: self.verified_manifest_summary(),
            manifest_expired,
            audit_entries: self.audit.len(),
            blockers,
        })
    }

    /// Plan when already-accepted pending updates should run
    /// under the host's scheduling policy and device conditions
    /// (Leap-5 wiring of the Leap-4 `schedule` planner, which
    /// was library-only). Plan only: downloads and installs
    /// nothing, probes no OS state — the host supplies policy,
    /// pending list and conditions. Read-only; audited.
    /// Oversized inputs are refused, not silently truncated.
    pub fn schedule_plan(
        &mut self,
        policy: &AutoUpdatePolicy,
        pending: &[PendingUpdate],
        conditions: &DeviceConditions,
        now: i64,
        utc_offset_minutes: i32,
        throughput_bytes_per_sec: Option<u64>,
    ) -> Result<QueuePlan, String> {
        if !self.permissions.can_read {
            self.log(
                now,
                "schedule_plan",
                "refused: no read permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read the catalog".into());
        }
        if pending.len() > crate::schedule::MAX_PENDING_UPDATES {
            self.log(
                now,
                "schedule_plan",
                format!("refused: {} pending updates over cap", pending.len()),
                false,
                "no state changed",
            );
            return Err(format!(
                "too many pending updates ({} > {})",
                pending.len(),
                crate::schedule::MAX_PENDING_UPDATES
            ));
        }
        if !(-720..=840).contains(&utc_offset_minutes) {
            return Err(format!(
                "utc offset {utc_offset_minutes} minutes out of range"
            ));
        }
        if pending.iter().any(|u| !typed_id_ok(&u.app_id)) {
            return Err("pending update with empty, overlong or format-spoofed app id".into());
        }
        let plan = policy.plan_queue(
            pending,
            conditions,
            now,
            utc_offset_minutes,
            throughput_bytes_per_sec,
        );
        self.log(
            now,
            "schedule_plan",
            format!(
                "mode {}: {} install, {} download-only, {} deferred, {} planned byte(s)",
                policy.mode.code(),
                plan.install_count,
                plan.download_count,
                plan.deferred_count,
                plan.planned_download_bytes
            ),
            true,
            "plan only; nothing downloaded or installed",
        );
        Ok(plan)
    }

    /// Resolve a multi-app install against dependency/conflict
    /// relations (Leap-6 wiring of the Leap-2 `deps` planner;
    /// signed manifest lines Leap-8). Plan only: installs and
    /// removes nothing. Offered versions come solely from the
    /// verified manifest this facade accepted — with none
    /// loaded the plan carries that as an explicit blocker and
    /// only already-satisfied installed apps can resolve.
    /// Signed `depends:`/`conflicts:` lines from that manifest
    /// always apply; caller relations may add or tighten but
    /// never drop or weaken them, and are never trusted for
    /// versions, sizes or revocation. Read-only; audited.
    /// Oversized inputs are refused, not truncated.
    pub fn resolve_plan(
        &mut self,
        requested: &[String],
        relations: &[AppRelations],
        now: i64,
    ) -> Result<ResolutionPlan, String> {
        Ok(self
            .resolve_plan_full(requested, relations, &[], &OptionalPolicy::new(), now)?
            .plan)
    }

    /// Leap-20 unified resolution: like [`Self::resolve_plan`]
    /// plus signed ranged relations from the verified manifest
    /// (required ranges pull/block, recommended included when
    /// clean, optional only on `policy` opt-in, budget drops
    /// optional then recommended). Caller `ranged` relations
    /// may add/tighten, never drop/weaken signed ones. The
    /// returned plan names every skipped recommendation.
    /// Read-only; audited; plan only.
    pub fn resolve_plan_full(
        &mut self,
        requested: &[String],
        relations: &[AppRelations],
        ranged: &[RangedRelation],
        policy: &OptionalPolicy,
        now: i64,
    ) -> Result<FullResolutionPlan, String> {
        if !self.permissions.can_read {
            self.log(
                now,
                "resolve_plan",
                "refused: no read permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read the catalog".into());
        }
        if requested.len() > crate::deps::MAX_RESOLVE_APPS
            || relations.len() > crate::deps::MAX_RELATIONS
            || ranged.len() > crate::version_range::MAX_OPTIONAL_RELATIONS
        {
            self.log(
                now,
                "resolve_plan",
                format!(
                    "refused: {} requested / {} relation rows over cap",
                    requested.len(),
                    relations.len()
                ),
                false,
                "no state changed",
            );
            return Err(format!(
                "resolution input too large (max {} requested, {} relation rows)",
                crate::deps::MAX_RESOLVE_APPS,
                crate::deps::MAX_RELATIONS
            ));
        }
        if !requested.iter().all(|id| typed_id_ok(id))
            || !relations_typed_ids_ok(relations)
            || !ranged
                .iter()
                .all(|r| typed_id_ok(&r.app_id) && typed_id_ok(&r.dependency))
            || !policy.opt_in.iter().all(|id| typed_id_ok(id))
        {
            self.log(
                now,
                "resolve_plan",
                "refused: format-spoofed app id in typed input".into(),
                false,
                "no state changed",
            );
            return Err("format-spoofed app id in resolution input".into());
        }
        let installed: Vec<(String, crate::Version)> = self
            .store
            .installed()
            .into_iter()
            .map(|(id, v)| (id.clone(), v.clone()))
            .collect();
        let (offered, manifest_blocker) = match &self.verified_manifest {
            Some(m) => (m.entries.clone(), None),
            None => (
                Vec::new(),
                Some(
                    "no verified manifest loaded; offered versions are unknown, so only                      already-satisfied installed apps can resolve"
                        .to_string(),
                ),
            ),
        };
        let signed_relations = self
            .verified_manifest
            .as_ref()
            .map(relations_from_manifest)
            .unwrap_or_default();
        let merged = merge_relations(&signed_relations, relations);
        let signed_ranged = self
            .verified_manifest
            .as_ref()
            .map(ranged_relations_from_manifest)
            .unwrap_or_default();
        let merged_ranged = merge_ranged_relations(&signed_ranged, ranged);
        let mut full = resolve_install_full(
            requested,
            &merged,
            &merged_ranged,
            &offered,
            &installed,
            policy,
        );
        let plan = &mut full.plan;
        if let Some(blocker) = manifest_blocker {
            // An all-satisfied plan needs no offered bytes, so
            // the missing manifest only blocks when something
            // would actually download (or already blocked).
            let needs_offer = plan
                .ordered
                .iter()
                .any(|a| a.action != crate::ResolveAction::AlreadySatisfied)
                || !plan.blockers.is_empty();
            if needs_offer && !requested.is_empty() {
                plan.blockers.insert(0, blocker);
            }
        }
        self.log(
            now,
            "resolve_plan",
            format!(
                "requested {requested:?}: {}",
                if plan.can_proceed() {
                    plan.summary()
                } else {
                    format!("blocked: {}", plan.summary())
                }
            ),
            plan.can_proceed(),
            "plan only; nothing downloaded, installed or removed",
        );
        Ok(full)
    }

    /// Unified update plan (Leap-10): channel/pin/skip/hold/
    /// rollout policy, downgrade guard, and the signed
    /// depends/conflicts gate composed over the last verified
    /// manifest, with a confirmation fingerprint. Plan only:
    /// downloads and installs nothing. With no verified
    /// manifest the plan carries that blocker instead of
    /// simulating. A policy with no device id inherits the
    /// host-configured one so partial waves bucket identically
    /// to `update_offers`. Read-only; audited.
    pub fn update_plan(
        &mut self,
        policy: &UpdatePolicy,
        caller_relations: &[AppRelations],
        now: i64,
    ) -> Result<UpdatePlan, String> {
        if !self.permissions.can_read {
            self.log(
                now,
                "update_plan",
                "refused: no read permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read the catalog".into());
        }
        if caller_relations.len() > crate::deps::MAX_RELATIONS {
            self.log(
                now,
                "update_plan",
                format!("refused: {} relation rows over cap", caller_relations.len()),
                false,
                "no state changed",
            );
            return Err(format!(
                "too many relation rows (max {})",
                crate::deps::MAX_RELATIONS
            ));
        }
        if !relations_typed_ids_ok(caller_relations) {
            self.log(
                now,
                "update_plan",
                "refused: format-spoofed app id in typed relations".into(),
                false,
                "no state changed",
            );
            return Err("format-spoofed app id in update relations".into());
        }
        let installed: Vec<(String, crate::Version)> = self
            .store
            .installed()
            .into_iter()
            .map(|(id, v)| (id.clone(), v.clone()))
            .collect();
        let mut policy = policy.clone();
        if policy.device_id.is_empty() {
            policy.device_id = self.device_id.clone();
        }
        let plan = build_update_plan(
            &installed,
            self.verified_manifest.as_ref(),
            self.verified_manifest.is_some(),
            &policy,
            caller_relations,
            now,
        );
        self.log(
            now,
            "update_plan",
            format!("channel {}: {}", plan.channel, plan.summary()),
            plan.can_proceed(),
            "plan only; nothing downloaded or installed",
        );
        Ok(plan)
    }

    /// Aggregated updates report (Leap-30): every offer
    /// from the verified manifest evaluated under policy,
    /// security/revoked first, held named with reasons,
    /// download/delta totals. Read-only; honest empty
    /// report when no manifest is verified.
    pub fn updates_report(
        &mut self,
        policy: &UpdatePolicy,
        now: i64,
    ) -> Result<crate::update_plan::UpdatesReport, String> {
        if !self.permissions.can_read {
            self.log(
                now,
                "updates_report",
                "refused: no read permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read the catalog".into());
        }
        let report = match &self.verified_manifest {
            None => crate::update_plan::UpdatesReport::default(),
            Some(manifest) => {
                let installed: Vec<(String, crate::Version)> = self
                    .store
                    .installed()
                    .into_iter()
                    .map(|(id, v)| (id.clone(), v.clone()))
                    .collect();
                let offers = crate::check_updates(&installed, manifest);
                let mut policy = policy.clone();
                if policy.device_id.is_empty() {
                    policy.device_id = self.device_id.clone();
                }
                let evaluated = crate::channels::evaluate_offers(
                    &offers,
                    &crate::channels::Channel::parse(&manifest.channel),
                    &policy,
                    now,
                );
                crate::update_plan::build_updates_report(&evaluated)
            }
        };
        self.log(
            now,
            "updates_report",
            report.summary(),
            true,
            "plan only; nothing downloaded or installed",
        );
        Ok(report)
    }

    /// Channel-switch impact report (Leap-10): what moving
    /// this device from its expected channel to `to_channel`
    /// means per installed app. Target latest versions come
    /// only from the verified manifest, and only when it is
    /// actually for the target channel; otherwise the target
    /// is honestly unknown. Never plans a downgrade.
    /// Read-only; audited.
    pub fn channel_switch_impact(
        &mut self,
        to_channel: &str,
        now: i64,
    ) -> Result<ChannelSwitchReport, String> {
        if !self.permissions.can_read {
            self.log(
                now,
                "channel_switch_impact",
                "refused: no read permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read the catalog".into());
        }
        if to_channel.is_empty()
            || to_channel.chars().count() > 64
            || !to_channel
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(format!("malformed channel name {to_channel:?}"));
        }
        let from = Channel::parse(&self.expected_channel);
        let to = Channel::parse(to_channel);
        let installed: Vec<(String, crate::Version)> = self
            .store
            .installed()
            .into_iter()
            .map(|(id, v)| (id.clone(), v.clone()))
            .collect();
        // Only a verified manifest for the target channel can
        // name its latest versions; any other manifest means
        // the target is unknown, not mismatched.
        let target_manifest = self
            .verified_manifest
            .as_ref()
            .filter(|m| Channel::parse(&m.channel) == to);
        let report = channel_switch_report(&from, &to, &installed, target_manifest);
        self.log(
            now,
            "channel_switch_impact",
            report.summary(),
            report.blockers.is_empty(),
            "report only; channel unchanged",
        );
        Ok(report)
    }

    /// Detailed rollback preview (Leap-10): signed-manifest,
    /// consent, revocation, retention, and data-migration
    /// gates plus a confirmation fingerprint, for rolling
    /// `app_id` back to `target`. Preview only: downloads and
    /// installs nothing, and the fingerprint binds the exact
    /// plan a later confirmed execution must match. History is
    /// host state this facade does not hold, so retention is
    /// planned over an empty history and `target_retained`
    /// honestly reports re-download from the signed manifest.
    /// Read-only; audited.
    pub fn rollback_preview(
        &mut self,
        app_id: &str,
        target: &str,
        migration: MigrationFlags,
        user_confirmed: bool,
        data_risk_acknowledged: bool,
        now: i64,
    ) -> Result<DetailedRollbackPlan, String> {
        if !self.permissions.can_read {
            self.log(
                now,
                "rollback_preview",
                "refused: no read permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read the catalog".into());
        }
        if !typed_id_ok(app_id) {
            return Err(format!("refused: malformed app id {app_id:?}"));
        }
        let installed = self
            .store
            .installed()
            .into_iter()
            .find(|(id, _)| id.as_str() == app_id)
            .map(|(_, v)| v.clone())
            .ok_or_else(|| format!("{app_id} is not installed; nothing to roll back"))?;
        let target = crate::Version::parse(target)
            .ok_or_else(|| format!("malformed target version {target:?}"))?;
        let manifest = self.verified_manifest.as_ref().ok_or_else(|| {
            "no verified manifest loaded; rollback targets are never fetched from unsigned sources".to_string()
        })?;
        let history = VersionHistory::default();
        let request = RollbackRequest {
            app_id,
            installed: &installed,
            target: &target,
            history: &history,
            retention: RetentionPolicy::default(),
            migration,
            user_confirmed,
            data_risk_acknowledged,
            now_unix: now,
        };
        let channel = Channel::parse(&self.expected_channel);
        match plan_rollback_detailed(&request, manifest, true, &channel) {
            Ok(plan) => {
                self.log(
                    now,
                    "rollback_preview",
                    format!(
                        "{} v{} -> v{} fingerprint {}",
                        app_id, plan.base.from, plan.base.to, plan.confirmation_fingerprint
                    ),
                    true,
                    "preview only; nothing downloaded or installed",
                );
                Ok(plan)
            }
            Err(refusal) => {
                self.log(
                    now,
                    "rollback_preview",
                    format!("refused: {}", refusal.label()),
                    false,
                    "no state changed",
                );
                Err(refusal.label())
            }
        }
    }

    /// Leap-12 channel resolution: the best strictly-newer
    /// offer this device's expected channel accepts for
    /// `app_id`, with downgrade protection (same/older versions
    /// are never updates) and channel-mismatch named. Offers
    /// are caller-supplied facts from a verified manifest; this
    /// verb fetches and installs nothing. Read-only; audited.
    pub fn channel_resolution_plan(
        &mut self,
        app_id: &str,
        offers: &[ChannelOffer],
        now: i64,
    ) -> Result<ChannelResolution, String> {
        if !self.permissions.can_read {
            self.log(
                now,
                "channel_resolution_plan",
                "refused: no read permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read the catalog".into());
        }
        if !typed_id_ok(app_id) {
            return Err(format!("refused: malformed app id {app_id:?}"));
        }
        let installed = self
            .store
            .installed()
            .into_iter()
            .find(|(id, _)| id.as_str() == app_id)
            .map(|(_, v)| v.clone());
        let channel = Channel::parse(&self.expected_channel);
        match resolve_channel(&channel, installed.as_ref(), offers) {
            Ok(resolution) => {
                self.log(
                    now,
                    "channel_resolution_plan",
                    format!("{app_id} on {}: {resolution:?}", channel.name()),
                    matches!(resolution, ChannelResolution::Resolved(_)),
                    "plan only; nothing downloaded or installed",
                );
                Ok(resolution)
            }
            Err(e) => {
                self.log(
                    now,
                    "channel_resolution_plan",
                    format!("{app_id}: {e}"),
                    false,
                    "no state changed",
                );
                Err(e)
            }
        }
    }

    /// Leap-12 update-channel + entitlement plan: channel
    /// resolution with downgrade protection, entitlement state
    /// (owned/trial/expired/refunded), offline grace, version
    /// ceiling, and deterministic local staged-rollout
    /// bucketing composed into one decision. Entitlement facts
    /// are host-supplied; this facade holds no payment or
    /// licensing state and invents none. An empty install id
    /// inherits the host-configured device id so partial waves
    /// bucket identically to `update_offers`. Plan only:
    /// downloads, charges and installs nothing. Read-only;
    /// audited.
    pub fn entitlement_update_plan(
        &mut self,
        input: &UpdateAccessInput,
        now: i64,
    ) -> Result<UpdateAccessPlan, String> {
        if !self.permissions.can_read {
            self.log(
                now,
                "entitlement_update_plan",
                "refused: no read permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read the catalog".into());
        }
        if !typed_id_ok(&input.app_id)
            || (!input.install_id.is_empty() && !typed_id_ok(&input.install_id))
        {
            return Err(format!(
                "refused: malformed app/install id {:?}",
                input.app_id
            ));
        }
        let mut input = input.clone();
        if input.install_id.is_empty() {
            input.install_id = self.device_id.clone();
        }
        match plan_update_access(&input) {
            Ok(plan) => {
                self.log(
                    now,
                    "entitlement_update_plan",
                    plan.summary(),
                    plan.decision.is_offer(),
                    "plan only; nothing downloaded, charged or installed",
                );
                Ok(plan)
            }
            Err(e) => {
                self.log(
                    now,
                    "entitlement_update_plan",
                    format!("{}: {e}", input.app_id),
                    false,
                    "no state changed",
                );
                Err(e)
            }
        }
    }

    /// Leap-13 fleet rollout-wave plan: advance / hold / halt /
    /// rollback-recommended / complete for the current wave from
    /// caller-supplied aggregate outcomes, plus where this
    /// device (host-configured id; empty = no bucket guess)
    /// falls relative to current/next wave. Advice only: the
    /// signed manifest percentage remains the enforcement
    /// point; downloads and installs nothing. Read-only; audited.
    pub fn rollout_wave_plan(
        &mut self,
        app_id: &str,
        schedule: &RolloutSchedule,
        current_wave: usize,
        wave_started_unix: u64,
        outcomes: &WaveOutcomes,
        now: i64,
    ) -> Result<(RolloutPlan, Option<DeviceWave>), String> {
        if !self.permissions.can_read {
            self.log(
                now,
                "rollout_wave_plan",
                "refused: no read permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read the catalog".into());
        }
        if !typed_id_ok(app_id) {
            return Err(format!("refused: malformed app id {app_id:?}"));
        }
        let plan = plan_rollout(
            app_id,
            schedule,
            current_wave,
            wave_started_unix,
            outcomes,
            now.max(0) as u64,
        )
        .map_err(|e| {
            self.log(
                now,
                "rollout_wave_plan",
                format!("{app_id}: {e}"),
                false,
                "no state changed",
            );
            e
        })?;
        let device = if self.device_id.is_empty() {
            None
        } else {
            device_wave_decision(app_id, &self.device_id, schedule, current_wave).ok()
        };
        self.log(
            now,
            "rollout_wave_plan",
            format!("{}; this device {device:?}", plan.summary()),
            matches!(
                plan.decision,
                crate::rollout_plan::RolloutDecision::Advance { .. }
                    | crate::rollout_plan::RolloutDecision::Complete
            ),
            "plan only; nothing downloaded or installed",
        );
        Ok((plan, device))
    }

    /// Leap-13 beta -> stable promotion gate: soak, installs,
    /// failure ceiling and open-critical checklist over
    /// caller-supplied aggregates. Promoting (signing/publishing
    /// a stable manifest) stays with the publisher pipeline.
    /// Read-only; audited.
    pub fn channel_promotion_plan(
        &mut self,
        gate: &PromotionGate,
        facts: &PromotionFacts,
        now: i64,
    ) -> Result<PromotionPlan, String> {
        if !self.permissions.can_read {
            self.log(
                now,
                "channel_promotion_plan",
                "refused: no read permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read the catalog".into());
        }
        match plan_channel_promotion(gate, facts, now.max(0) as u64) {
            Ok(plan) => {
                self.log(
                    now,
                    "channel_promotion_plan",
                    plan.summary(),
                    plan.promotable,
                    "plan only; nothing signed, published or installed",
                );
                Ok(plan)
            }
            Err(e) => {
                self.log(
                    now,
                    "channel_promotion_plan",
                    e.clone(),
                    false,
                    "no state changed",
                );
                Err(e)
            }
        }
    }

    /// Leap-14 offline install-bundle plan: dependency
    /// closure, size/SHA-256-pinned artifacts, manifest
    /// freshness and sequential volume packing for carrying
    /// apps to a machine with no network, over the last
    /// verified manifest (signed relations merged exactly as
    /// `resolve_plan` does; with no verified manifest the
    /// bundle blocks instead of simulating). Plan only:
    /// downloads, copies and installs nothing. Read-only;
    /// audited.
    pub fn offline_bundle_plan(
        &mut self,
        requested: &[String],
        relations: &[AppRelations],
        policy: &BundlePolicy,
        now: i64,
    ) -> Result<OfflineBundlePlan, String> {
        if !self.permissions.can_read {
            self.log(
                now,
                "offline_bundle_plan",
                "refused: no read permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read the catalog".into());
        }
        if requested.len() > crate::offline_bundle::MAX_BUNDLE_ITEMS
            || relations.len() > crate::deps::MAX_RELATIONS
        {
            let e = "requested/relation rows over cap".to_string();
            self.log(
                now,
                "offline_bundle_plan",
                e.clone(),
                false,
                "no state changed",
            );
            return Err(e);
        }
        if !requested.iter().all(|id| typed_id_ok(id)) || !relations_typed_ids_ok(relations) {
            let e = "format-spoofed app id in bundle input".to_string();
            self.log(
                now,
                "offline_bundle_plan",
                e.clone(),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let installed: Vec<(String, crate::Version)> = self
            .store
            .installed()
            .into_iter()
            .map(|(id, v)| (id.clone(), v.clone()))
            .collect();
        let (offered, generated_unix) = match &self.verified_manifest {
            Some(m) => (
                m.entries.clone(),
                generated_at_epoch(&m.generated_at).and_then(|t| u64::try_from(t).ok()),
            ),
            None => (Vec::new(), None),
        };
        let signed_relations = self
            .verified_manifest
            .as_ref()
            .map(relations_from_manifest)
            .unwrap_or_default();
        let merged = merge_relations(&signed_relations, relations);
        match plan_offline_bundle(
            requested,
            &merged,
            &offered,
            &installed,
            generated_unix,
            policy,
            now.max(0) as u64,
        ) {
            Ok(mut plan) => {
                if self.verified_manifest.is_none() && !requested.is_empty() {
                    plan.blockers.insert(
                        0,
                        crate::offline_bundle::BundleBlocker::Resolver(
                            "no verified manifest loaded; bundle artifacts are unknown".into(),
                        ),
                    );
                }
                self.log(
                    now,
                    "offline_bundle_plan",
                    format!("requested {requested:?}: {}", plan.summary()),
                    plan.can_proceed(),
                    "plan only; nothing downloaded, copied or installed",
                );
                Ok(plan)
            }
            Err(e) => {
                self.log(
                    now,
                    "offline_bundle_plan",
                    e.clone(),
                    false,
                    "no state changed",
                );
                Err(e)
            }
        }
    }

    /// Probe real host device conditions (Leap-7): Linux sysfs
    /// power-supply/net facts for the scheduling planner, with
    /// unknowable fields named unknown instead of guessed.
    /// Read-only; audited. Bus registration still owed.
    pub fn host_conditions(&mut self, now: i64) -> Result<HostProbe, String> {
        if !self.permissions.can_read {
            self.log(
                now,
                "host_conditions",
                "refused: no read permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read the catalog".into());
        }
        let probe = probe_real_host_conditions();
        self.log(
            now,
            "host_conditions",
            format!(
                "on_battery={} charging={} battery_percent={} unknown={}",
                probe.conditions.on_battery,
                probe.conditions.charging,
                probe
                    .conditions
                    .battery_percent
                    .map(|b| b.to_string())
                    .unwrap_or_else(|| "unknown".into()),
                probe.unknown.join(",")
            ),
            true,
            "read-only host probe; nothing downloaded or installed",
        );
        Ok(probe)
    }

    /// Preview importing a portability bundle against the
    /// persisted state in the host-configured store home.
    /// Plan only: applying stays with the user/CLI `--apply`,
    /// so an agent can never silently replace store state.
    pub fn import_preview(
        &mut self,
        bundle_text: &str,
        policy: crate::ImportPolicy,
        now: i64,
    ) -> Result<crate::ImportPreview, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read".into());
        }
        let Some(home) = self.store_home.clone() else {
            self.log(
                now,
                "import_preview",
                "refused: no store home".into(),
                false,
                "no state changed",
            );
            return Err("refused: no store home configured by host".into());
        };
        let current = load_state(&home)?.unwrap_or_default();
        let bundle = crate::parse_bundle(bundle_text)?;
        let preview = crate::preview_import(&current, &bundle, policy);
        self.log(
            now,
            "import_preview",
            preview.summary(),
            true,
            "read-only preview; nothing applied",
        );
        Ok(preview)
    }

    pub fn actions(&self) -> Vec<ActionInfo> {
        let read_reason = if self.permissions.can_read {
            "allowed".to_string()
        } else {
            "permission denied: agent may not read".to_string()
        };
        let control_reason = if !self.permissions.can_control {
            "permission denied: agent has read-only access".to_string()
        } else if self.pinned_key.is_none() {
            "permission denied: no pinned signing key configured by host".to_string()
        } else if self.permissions.require_confirmation {
            "allowed with explicit confirmation".to_string()
        } else {
            "allowed".to_string()
        };
        let control_allowed = self.permissions.can_control && self.pinned_key.is_some();
        let disk_reason = if !self.permissions.can_control {
            "permission denied: agent has read-only access".to_string()
        } else if self.store_home.is_none() {
            "refused: no store home configured by host".to_string()
        } else if self.permissions.require_confirmation {
            "allowed with explicit confirmation".to_string()
        } else {
            "allowed".to_string()
        };
        let mk = |name, description, allowed, confirmation, reason: String| ActionInfo {
            name,
            description,
            allowed,
            requires_confirmation: confirmation,
            reason,
        };
        vec![
            mk(
                "catalog",
                "Whole catalog with source label, categories and states",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "search",
                "Search the catalog",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "installed",
                "Installed apps/versions",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "update_offers",
                "Offers from last verified manifest",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "revoked_installed",
                "Installed builds yanked by the verified manifest",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "install_plan",
                "Plan-only install preview with refusal blockers (no state change)",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "health",
                "Aggregate store health: counts, manifest state, blockers",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "remote_status",
                "Remote manifest config: primary, mirrors, source label, blockers (no network)",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "history",
                "Recorded store activity journal, newest first (host-supplied)",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "schedule_plan",
                "When accepted updates should run (policy + conditions; plan only)",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "channel_resolution_plan",
                "Best acceptable strictly-newer channel offer with downgrade protection (plan only)",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "entitlement_update_plan",
                "Channel + entitlement (owned/trial/expired/refunded) + offline grace + rollout decision (plan only)",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "rollout_wave_plan",
                "Fleet rollout wave decision (advance/hold/halt/rollback) + this device wave (plan only)",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "channel_promotion_plan",
                "Beta to stable promotion gate checklist (plan only)",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "offline_bundle_plan",
                "Offline install bundle: dependency closure, pinned artifacts, manifest freshness, volume packing (plan only)",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "host_conditions",
                "Probe real host battery/AC/link facts for scheduling (unknowns named, never guessed)",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "import_preview",
                "Preview a state portability bundle import (plan only, never applies)",
                self.permissions.can_read && self.store_home.is_some(),
                false,
                if self.store_home.is_none() {
                    "refused: no store home configured by host".into()
                } else {
                    read_reason.clone()
                },
            ),
            mk(
                "resolve_plan",
                "Dependency/conflict resolution over signed manifest relations plus caller additions (plan only)",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "update_plan",
                "Unified update plan: channel/rollout policy, downgrade guard, depends/conflicts gate, confirmation fingerprint (plan only)",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "updates_report",
                "Aggregated updates report: security/revoked first, held named, download/delta totals (plan only)",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "channel_switch_impact",
                "Per-app impact of switching update channel (never downgrades; report only)",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "rollback_preview",
                "Detailed rollback plan with retention/migration gates and confirmation fingerprint (preview only)",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "library_audit",
                "Installed-library integrity audit: current/superseded/orphan/staged classification, reclaimable and attention counts; deletes nothing (needs store home)",
                self.permissions.can_read && self.store_home.is_some(),
                false,
                if self.store_home.is_none() {
                    "refused: no store home configured by host".into()
                } else {
                    read_reason.clone()
                },
            ),
            mk(
                "reclaim_library",
                "Remove superseded/orphan/redundant/unusable artifacts only (re-audited; current install, unknown files and symlinks kept; needs store home)",
                self.permissions.can_control && self.store_home.is_some(),
                self.permissions.require_confirmation,
                disk_reason.clone(),
            ),
            mk(
                "wishlist_list",
                "Local wishlist grouped by collection; read-only, transmits nothing (needs store home)",
                self.permissions.can_read && self.store_home.is_some(),
                false,
                if self.store_home.is_none() {
                    "refused: no store home configured by host".into()
                } else {
                    read_reason.clone()
                },
            ),
            mk(
                "wishlist_toggle",
                "Wish/unwish a catalog app in a named collection, persisted locally; downloads and installs nothing (needs store home)",
                self.permissions.can_control && self.store_home.is_some(),
                self.permissions.require_confirmation,
                disk_reason.clone(),
            ),
            mk(
                "reviews_list",
                "Local ratings/reviews with moderation states; read-only, publishes nothing (needs store home)",
                self.permissions.can_read && self.store_home.is_some(),
                false,
                if self.store_home.is_none() {
                    "refused: no store home configured by host".into()
                } else {
                    read_reason.clone()
                },
            ),
            mk(
                "review_submit",
                "Submit a local review (lands pending; nothing transmitted or published; needs store home)",
                self.permissions.can_control && self.store_home.is_some(),
                self.permissions.require_confirmation,
                disk_reason.clone(),
            ),
            mk(
                "review_moderate",
                "Move a local review through moderation states (pending/approved/flagged/rejected; needs store home)",
                self.permissions.can_control && self.store_home.is_some(),
                self.permissions.require_confirmation,
                disk_reason.clone(),
            ),
            mk(
                "download_queue_list",
                "Persisted download-queue state with integrity states; read-only, downloads nothing (needs store home)",
                self.permissions.can_read && self.store_home.is_some(),
                false,
                if self.store_home.is_none() {
                    "refused: no store home configured by host".into()
                } else {
                    read_reason.clone()
                },
            ),
            mk(
                "download_queue_apply",
                "Apply one download-queue action (enqueue/start/pause/resume/cancel/progress/fail/verify); state only, installs nothing (needs store home)",
                self.permissions.can_control && self.store_home.is_some(),
                self.permissions.require_confirmation,
                disk_reason.clone(),
            ),
            mk(
                "storage_usage_list",
                "Recorded per-app storage usage by category with safe/unsafe clear classification; read-only, deletes nothing (needs store home)",
                self.permissions.can_read && self.store_home.is_some(),
                false,
                if self.store_home.is_none() {
                    "refused: no store home configured by host".into()
                } else {
                    read_reason.clone()
                },
            ),
            mk(
                "storage_clear_cache_plan",
                "Two-step clear-cache plan naming exact cache/log targets and bytes; plan only, deletes nothing (needs store home)",
                self.permissions.can_control && self.store_home.is_some(),
                self.permissions.require_confirmation,
                disk_reason.clone(),
            ),
            mk(
                "storage_measure",
                "Live-measure one app's storage roots under the store home (bounded, symlinks never followed) and record present categories into the usage snapshot (needs store home)",
                self.permissions.can_control && self.store_home.is_some(),
                self.permissions.require_confirmation,
                disk_reason.clone(),
            ),
            mk(
                "storage_clear_cache",
                "Execute confirmed clear of cache/logs contents only under canonical per-app roots; preflighted, symlinks/escapes/out-of-bounds refuse with nothing deleted; app data, documents, downloads and binaries never touched (needs store home)",
                self.permissions.can_control && self.store_home.is_some(),
                self.permissions.require_confirmation,
                disk_reason.clone(),
            ),
            mk(
                "gift_code_validate",
                "Gift/redeem code format + checksum validation only; code never stored or logged, nothing redeemed",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "gift_redeem_plan",
                "Record a gift redeem plan (masked code only) awaiting a store backend; redeems and credits nothing (needs store home)",
                self.permissions.can_control && self.store_home.is_some(),
                self.permissions.require_confirmation,
                disk_reason.clone(),
            ),
            mk(
                "sharing_list",
                "Library/family sharing records (owned/shared-out/shared-in/borrowed); local records only, no family backend (needs store home)",
                self.permissions.can_read && self.store_home.is_some(),
                false,
                if self.store_home.is_none() {
                    "refused: no store home configured by host".into()
                } else {
                    read_reason.clone()
                },
            ),
            mk(
                "sharing_plan",
                "Record a family share plan for an owned app and exact member (local record only; nobody invited or granted access; needs store home)",
                self.permissions.can_control && self.store_home.is_some(),
                self.permissions.require_confirmation,
                disk_reason.clone(),
            ),
            mk(
                "bundle_quote",
                "Complete-my-bundle quote for a recorded bundle (owned credit, exact missing apps, saving); quote only, no checkout (needs store home)",
                self.permissions.can_read && self.store_home.is_some(),
                false,
                if self.store_home.is_none() {
                    "refused: no store home configured by host".into()
                } else {
                    read_reason.clone()
                },
            ),
            mk(
                "bundle_plan",
                "Record a complete-my-bundle plan naming exact missing apps and price; buys nothing, no payment backend (needs store home)",
                self.permissions.can_control && self.store_home.is_some(),
                self.permissions.require_confirmation,
                disk_reason.clone(),
            ),
            mk(
                "price_history_list",
                "Recorded price observations + sale alerts (current/lowest/highest per app); local records only, no price feed or notification backend (needs store home)",
                self.permissions.can_read && self.store_home.is_some(),
                false,
                if self.store_home.is_none() {
                    "refused: no store home configured by host".into()
                } else {
                    read_reason.clone()
                },
            ),
            mk(
                "price_alert_plan",
                "Record a sale-alert plan for an exact app/currency/target price (local record only; nobody notified, nothing bought; needs store home)",
                self.permissions.can_control && self.store_home.is_some(),
                self.permissions.require_confirmation,
                disk_reason.clone(),
            ),
            mk(
                "app_detail_list",
                "Recorded app media gallery + permission/privacy declarations; local records only, nothing verified, published or granted (needs store home)",
                self.permissions.can_read && self.store_home.is_some(),
                false,
                if self.store_home.is_none() {
                    "refused: no store home configured by host".into()
                } else {
                    read_reason.clone()
                },
            ),
            mk(
                "app_detail_declare",
                "Record a privacy declaration for an exact app/category/use (declaration only; nothing verified, published or granted; needs store home)",
                self.permissions.can_control && self.store_home.is_some(),
                self.permissions.require_confirmation,
                disk_reason.clone(),
            ),
            mk(
                "app_compat_check",
                "Install size + device compatibility check over recorded requirements and device profile (download/install/peak bytes, OS, arch, memory, display, touch); recorded facts only, downloads and installs nothing (needs store home)",
                self.permissions.can_read && self.store_home.is_some(),
                false,
                if self.store_home.is_none() {
                    "refused: no store home configured by host".into()
                } else {
                    read_reason.clone()
                },
            ),
            mk(
                "app_compat_record",
                "Record a device profile or per-app requirements for compatibility checks (recorded facts only; no device is probed, nothing downloaded or installed; needs store home)",
                self.permissions.can_control && self.store_home.is_some(),
                self.permissions.require_confirmation,
                disk_reason.clone(),
            ),
            mk(
                "editorial_list",
                "Recorded editorial collections (curator, blurb, ordered apps, draft/published/archived) or one collection publish plan; local records only, no store server publishes them (needs store home)",
                self.permissions.can_read && self.store_home.is_some(),
                false,
                if self.store_home.is_none() {
                    "refused: no store home configured by host".into()
                } else {
                    read_reason.clone()
                },
            ),
            mk(
                "editorial_record",
                "Record one editorial collection (id|title|curator|blurb|apps|featured|state) locally; duplicates and unready published collections refuse, nothing is published to a server (needs store home)",
                self.permissions.can_control && self.store_home.is_some(),
                self.permissions.require_confirmation,
                disk_reason.clone(),
            ),
            mk(
                "parental_check",
                "Parental age-rating gate check for an exact family profile + app over recorded ratings, blocked categories, purchase gate and approval state; recorded facts only, no age verified, no PIN stored, nothing installed or bought (needs store home)",
                self.permissions.can_read && self.store_home.is_some(),
                false,
                if self.store_home.is_none() {
                    "refused: no store home configured by host".into()
                } else {
                    read_reason.clone()
                },
            ),
            mk(
                "parental_approve",
                "Decide a pending parental approval request for an exact family profile + app (approved|denied); re-deciding refuses, local gate only, installs and buys nothing (needs store home)",
                self.permissions.can_control && self.store_home.is_some(),
                self.permissions.require_confirmation,
                disk_reason.clone(),
            ),
            mk(
                "preorder_list",
                "Recorded pre-order offers and reservations, or one offer release plan against a stated date; local records only, nothing charged, reserved with a publisher or downloaded (needs store home)",
                self.permissions.can_read && self.store_home.is_some(),
                false,
                if self.store_home.is_none() {
                    "refused: no store home configured by host".into()
                } else {
                    read_reason.clone()
                },
            ),
            mk(
                "preorder_record",
                "Record one pre-order offer (app-id|title|date|price-cents|deposit-cents|currency|state) locally; duplicates and deposit-over-price refuse, nothing is charged (needs store home)",
                self.permissions.can_control && self.store_home.is_some(),
                self.permissions.require_confirmation,
                disk_reason.clone(),
            ),
            mk(
                "addons_list",
                "Recorded add-on catalog and ownership, or one base app complete-the-collection quote; local records only, nothing bought, granted or installed (needs store home)",
                self.permissions.can_read && self.store_home.is_some(),
                false,
                if self.store_home.is_none() {
                    "refused: no store home configured by host".into()
                } else {
                    read_reason.clone()
                },
            ),
            mk(
                "addons_record",
                "Record one add-on (id|app-id|title|kind|price-cents|currency|requires-version|state) locally; duplicates refuse, nothing is bought or installed (needs store home)",
                self.permissions.can_control && self.store_home.is_some(),
                self.permissions.require_confirmation,
                disk_reason.clone(),
            ),
            mk(
                "update_notes_diff_list",
                "Recorded update-notes diff for one app between two versions (added/removed/unchanged notes, security highlighting); local records only, no server asked and no update installed (needs store home)",
                self.permissions.can_read && self.store_home.is_some(),
                false,
                if self.store_home.is_none() {
                    "refused: no store home configured by host".into()
                } else {
                    read_reason.clone()
                },
            ),
            mk(
                "update_notes_diff_record",
                "Record one release note (category|text) on the new-version side of the recorded diff locally; duplicates and secret material refuse, nothing is downloaded (needs store home)",
                self.permissions.can_control && self.store_home.is_some(),
                self.permissions.require_confirmation,
                disk_reason.clone(),
            ),
            mk(
                "sandbox_grants_list",
                "Recorded per-app sandbox permission grants (scope, state, expiry, sensitive findings) as of a stated day; local decisions only, no live host grant issued or probed (needs store home)",
                self.permissions.can_read && self.store_home.is_some(),
                false,
                if self.store_home.is_none() {
                    "refused: no store home configured by host".into()
                } else {
                    read_reason.clone()
                },
            ),
            mk(
                "sandbox_grants_record",
                "Record one sandbox grant or legal state transition (app-id|permission|scope|state|expires-day) locally; illegal transitions and duplicates refuse, no live host grant is issued (needs store home)",
                self.permissions.can_control && self.store_home.is_some(),
                self.permissions.require_confirmation,
                disk_reason.clone(),
            ),
            mk(
                "dev_responses_list",
                "Recorded developer responses to reviews (draft/published/edited/moderation states, unanswered low-rating audit); local records only, nothing published (needs store home)",
                self.permissions.can_read && self.store_home.is_some(),
                false,
                if self.store_home.is_none() {
                    "refused: no store home configured by host".into()
                } else {
                    read_reason.clone()
                },
            ),
            mk(
                "dev_responses_record",
                "Record one developer response or lifecycle step (respond/publish/edit/moderate/remove) locally; illegal transitions refuse, nothing is published (needs store home)",
                self.permissions.can_control && self.store_home.is_some(),
                self.permissions.require_confirmation,
                disk_reason.clone(),
            ),
            mk(
                "search_facets_list",
                "Recorded catalog entries filtered by category/price/rating/platform/age with facet counts; recorded model only, no server searched (needs store home)",
                self.permissions.can_read && self.store_home.is_some(),
                false,
                if self.store_home.is_none() {
                    "refused: no store home configured by host".into()
                } else {
                    read_reason.clone()
                },
            ),
            mk(
                "search_facets_record",
                "Record one catalog facet entry (app-id|category|rating-x10|price-cents|size-mb|age|platforms) locally; duplicates refuse, no server is searched (needs store home)",
                self.permissions.can_control && self.store_home.is_some(),
                self.permissions.require_confirmation,
                disk_reason.clone(),
            ),
            mk(
                "bundle_depth_list",
                "Recorded bundle updates, partial-refund plans and gifting plans over complete-my-bundle; local model only, no checkout, refund or gift executed (needs store home)",
                self.permissions.can_read && self.store_home.is_some(),
                false,
                if self.store_home.is_none() {
                    "refused: no store home configured by host".into()
                } else {
                    read_reason.clone()
                },
            ),
            mk(
                "bundle_depth_record",
                "Record one bundle or lifecycle step (update/apply-update/refund/gift/confirm-gift) locally; illegal transitions and over-cap refunds refuse, nothing is charged, refunded or sent (needs store home)",
                self.permissions.can_control && self.store_home.is_some(),
                self.permissions.require_confirmation,
                disk_reason.clone(),
            ),
            mk(
                "region_pricing_list",
                "Recorded per-region prices with tax-inclusive/availability flags and conversion estimates labelled with rate source and date; local model only, no server contacted, nothing charged (needs store home)",
                self.permissions.can_read && self.store_home.is_some(),
                false,
                if self.store_home.is_none() {
                    "refused: no store home configured by host".into()
                } else {
                    read_reason.clone()
                },
            ),
            mk(
                "region_pricing_record",
                "Record one region price (app-id|region|currency|price-cents|tax|available|rate-milli) or availability step locally; duplicates refuse, conversions stay estimates (needs store home)",
                self.permissions.can_control && self.store_home.is_some(),
                self.permissions.require_confirmation,
                disk_reason.clone(),
            ),
            mk(
                "subscriptions_list",
                "Recorded subscriptions with plan, period, price, state, renewal day, auto-renew and seats plus lifecycle audit and renewal plan; local model only, no server contacted, nothing charged (needs store home)",
                self.permissions.can_read && self.store_home.is_some(),
                false,
                if self.store_home.is_none() {
                    "refused: no store home configured by host".into()
                } else {
                    read_reason.clone()
                },
            ),
            mk(
                "subscriptions_record",
                "Record one subscription (app-id|plan|period|price-cents|currency|state|renew-day|auto-renew|seats) or lifecycle step locally; duplicates and illegal transitions refuse, nothing is charged or renewed (needs store home)",
                self.permissions.can_control && self.store_home.is_some(),
                self.permissions.require_confirmation,
                disk_reason.clone(),
            ),
            mk(
                "update_scheduling_list",
                "Recorded per-app update windows with metered and battery rules, mode and next day plus scheduling audit and due plan; local model only, nothing downloaded or installed (needs store home)",
                self.permissions.can_read && self.store_home.is_some(),
                false,
                if self.store_home.is_none() {
                    "refused: no store home configured by host".into()
                } else {
                    read_reason.clone()
                },
            ),
            mk(
                "update_scheduling_record",
                "Record one update schedule (app|window|metered|battery-pct|mode|next-day) or reschedule/mode/window step locally; duplicates and past reschedules refuse, nothing is downloaded (needs store home)",
                self.permissions.can_control && self.store_home.is_some(),
                self.permissions.require_confirmation,
                disk_reason.clone(),
            ),
            mk(
                "download_history_list",
                "Recorded finished downloads with result, size and verification plus totals, integrity audit and prune plan; local model only, nothing downloaded or deleted (needs store home)",
                self.permissions.can_read && self.store_home.is_some(),
                false,
                if self.store_home.is_none() {
                    "refused: no store home configured by host".into()
                } else {
                    read_reason.clone()
                },
            ),
            mk(
                "download_history_record",
                "Record one download (app|version|day|size-mb|result|verified) or result/verify step locally; duplicates and illegal transitions refuse, nothing is downloaded or deleted (needs store home)",
                self.permissions.can_control && self.store_home.is_some(),
                self.permissions.require_confirmation,
                disk_reason.clone(),
            ),
            mk("ratings_histogram_list", "Recorded ratings histograms (one-to-five star buckets, average) with low-sample/skew audit and display plan; local model only, no rating fetched (needs store home)", self.permissions.can_read && self.store_home.is_some(), false, if self.store_home.is_none() { "refused: no store home configured by host".into() } else { read_reason.clone() }),
            mk("ratings_histogram_record", "Record one histogram (app|one|two|three|four|five|state) or state step locally; duplicates refuse, nothing fetched (needs store home)", self.permissions.can_control && self.store_home.is_some(), self.permissions.require_confirmation, disk_reason.clone()),
            mk(
                "developer_verification_list",
                "Recorded developer verification checklist with evidence labels, states, expiry and reviewer roles plus expiry audit and submit plan; local model only, nothing submitted (needs store home)",
                self.permissions.can_read && self.store_home.is_some(),
                false,
                if self.store_home.is_none() {
                    "refused: no store home configured by host".into()
                } else {
                    read_reason.clone()
                },
            ),
            mk(
                "developer_verification_record",
                "Record one verification check (check|evidence-label|state|expiry-day|reviewer-role) or state step locally; duplicates and illegal transitions refuse, nothing is submitted (needs store home)",
                self.permissions.can_control && self.store_home.is_some(),
                self.permissions.require_confirmation,
                disk_reason.clone(),
            ),
            mk(
                "family_approvals_list",
                "Recorded family purchase approval requests with profile, app, approver role, state, expiry and price plus lifecycle audit and queue plan; local model only, no PIN or payment, nothing charged (needs store home)",
                self.permissions.can_read && self.store_home.is_some(),
                false,
                if self.store_home.is_none() {
                    "refused: no store home configured by host".into()
                } else {
                    read_reason.clone()
                },
            ),
            mk(
                "family_approvals_record",
                "Record one approval request (id|profile|app|role|state|requested-day|expiry-day|price-cents) or decide/expire/cancel step locally; wrong-role and illegal transitions refuse, nothing is charged (needs store home)",
                self.permissions.can_control && self.store_home.is_some(),
                self.permissions.require_confirmation,
                disk_reason.clone(),
            ),
            mk(
                "load_manifest",
                "Load + verify a signed manifest file",
                control_allowed,
                self.permissions.require_confirmation,
                control_reason.clone(),
            ),
            mk(
                "install",
                "Install/update from verified manifest + artifact bytes",
                control_allowed,
                self.permissions.require_confirmation,
                control_reason.clone(),
            ),
            mk(
                "install_batch",
                "Batch install/update in dependency order over the unified resolver (all artifacts pre-verified; nothing installs on a bad batch)",
                control_allowed,
                self.permissions.require_confirmation,
                control_reason.clone(),
            ),
            mk(
                "uninstall_plan",
                "Dependency-aware removal plan: dependents block or cascade, orphans named; removes nothing",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "uninstall_batch",
                "Batch uninstall in dependents-first order over the uninstall plan (preflighted; blocked plan removes nothing)",
                self.permissions.can_control,
                self.permissions.require_confirmation,
                if !self.permissions.can_control {
                    "permission denied: agent has read-only access".into()
                } else if self.permissions.require_confirmation {
                    "allowed with explicit confirmation".into()
                } else {
                    "allowed".into()
                },
            ),
            mk(
                "install_batch_on_disk",
                "Journaled on-disk batch install from host-supplied artifact files (needs store home + verified manifest)",
                control_allowed && self.store_home.is_some() && self.verified_manifest.is_some(),
                self.permissions.require_confirmation,
                if !self.permissions.can_control {
                    "permission denied: agent has read-only access".into()
                } else if self.pinned_key.is_none() {
                    "permission denied: no pinned signing key configured by host".into()
                } else if self.store_home.is_none() {
                    "refused: no store home configured by host".into()
                } else if self.verified_manifest.is_none() {
                    "refused: no verified manifest loaded".into()
                } else if self.permissions.require_confirmation {
                    "allowed with explicit confirmation".into()
                } else {
                    "allowed".into()
                },
            ),
            mk(
                "recover_install_batch_on_disk",
                "Roll an interrupted on-disk install batch forward/back from its journal (needs store home)",
                self.permissions.can_control && self.store_home.is_some(),
                self.permissions.require_confirmation,
                disk_reason.clone(),
            ),
            mk(
                "uninstall_batch_on_disk",
                "Journaled on-disk batch uninstall, dependents-first (needs store home; no signing key: it removes, never trusts new bytes)",
                self.permissions.can_control && self.store_home.is_some(),
                self.permissions.require_confirmation,
                disk_reason.clone(),
            ),
            mk(
                "recover_uninstalls_on_disk",
                "Finish an interrupted on-disk uninstall batch from its journal (needs store home)",
                self.permissions.can_control && self.store_home.is_some(),
                self.permissions.require_confirmation,
                disk_reason,
            ),
            mk(
                "uninstall",
                "Uninstall an app (state machine; refuses while installed dependents require it)",
                self.permissions.can_control,
                self.permissions.require_confirmation,
                // Uninstall needs no signing key: it removes, it
                // never trusts new bytes.
                if !self.permissions.can_control {
                    "permission denied: agent has read-only access".into()
                } else if self.permissions.require_confirmation {
                    "allowed with explicit confirmation".into()
                } else {
                    "allowed".into()
                },
            ),
        ]
    }

    fn gate(&mut self, action: &str, confirmed: bool, now: i64) -> Result<(), String> {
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
        if self.permissions.require_confirmation && !confirmed {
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

    /// Identity of a manifest this facade would accept (or has
    /// accepted), for approver display: channel, generation
    /// time, entry count, and a SHA-256 over the canonical
    /// signed bytes. Two manifests with the same timestamp but
    /// different contents have different digests, which is
    /// what binds an approval to one exact manifest.
    pub fn manifest_summary(manifest: &Manifest) -> ManifestSummary {
        ManifestSummary {
            channel: manifest.channel.clone(),
            generated_at: manifest.generated_at.clone(),
            expires_at: manifest.expires_at.clone(),
            entries: manifest.entries.len(),
            rollout_percent: manifest.effective_rollout_percent(),
            digest_hex: crate::hex_encode(&foundation::crypto::sha256(&manifest.canonical_bytes())),
        }
    }

    /// Summary of the currently accepted manifest, if any.
    pub fn verified_manifest_summary(&self) -> Option<ManifestSummary> {
        if !self.permissions.can_read {
            return None;
        }
        self.verified_manifest.as_ref().map(Self::manifest_summary)
    }

    /// The accepted manifest's entry for `app_id`, if any
    /// (approver display for `install`, whose arguments carry
    /// only the app id and artifact bytes).
    pub fn verified_entry(&self, app_id: &str) -> Option<crate::ManifestEntry> {
        if !self.permissions.can_read {
            return None;
        }
        self.verified_manifest
            .as_ref()
            .and_then(|m| m.entry(app_id).cloned())
    }

    /// Verify a manifest file exactly as [`Self::load_manifest`]
    /// would — signature against the pinned key, channel,
    /// anti-rollback, future-dating — without accepting it or
    /// changing any state. The bus adapter plans
    /// `store.load_manifest` with this, so the approver sees
    /// the manifest identity (not just a path whose contents
    /// could be swapped after approval) and the host's
    /// execute-time re-plan detects such a swap.
    pub fn preview_manifest(&self, path: &Path, now: i64) -> Result<ManifestSummary, String> {
        if !self.permissions.can_read && !self.permissions.can_control {
            return Err("permission denied: agent may not read the catalog".into());
        }
        let Some(key) = self.pinned_key else {
            return Err("permission denied: no pinned signing key configured by host".into());
        };
        let manifest = load_signed_manifest_file(path, &key).map_err(|e| e.to_string())?;
        self.check_manifest_acceptable(&manifest, now)?;
        Ok(Self::manifest_summary(&manifest))
    }

    /// Channel + anti-rollback + future-dating gate shared by
    /// preview and load. Equal `generated_at` is accepted only
    /// for the identical manifest (same digest): a different
    /// manifest stamped with the same second is a replay
    /// variant, not a refresh. Future-dated manifests are
    /// refused so one cannot poison the anti-rollback clock
    /// and block every legitimate later manifest.
    fn check_manifest_acceptable(&self, manifest: &Manifest, now: i64) -> Result<(), String> {
        // Same acceptance as the GUI: a beta/nightly device also
        // accepts more-stable manifests, never the reverse.
        let device = Channel::parse(&self.expected_channel);
        let manifest_channel = Channel::parse(&manifest.channel);
        if !device.accepts(&manifest_channel) {
            return Err(format!(
                "manifest channel {:?} is not accepted on the {:?} channel",
                manifest.channel, self.expected_channel
            ));
        }
        let last_seen = self
            .last_manifest_at
            .as_deref()
            .and_then(generated_at_epoch);
        match assess_manifest_freshness(manifest, now, last_seen, i64::MAX / 2) {
            ManifestFreshness::FromFuture { .. } => {
                return Err(
                    "manifest is future-dated; refusing (anti-rollback clock protection)".into(),
                );
            }
            ManifestFreshness::Rollback { .. } => {
                return Err(
                    "manifest is older than the last accepted manifest; refusing rollback".into(),
                );
            }
            ManifestFreshness::Expired { .. } => {
                return Err("manifest is past its publisher-signed expiry; refusing".into());
            }
            ManifestFreshness::Fresh { .. } | ManifestFreshness::Stale { .. } => {}
        }
        if let (Some(last), Some(accepted)) = (&self.last_manifest_at, &self.verified_manifest) {
            if &manifest.generated_at == last
                && Self::manifest_summary(manifest).digest_hex
                    != Self::manifest_summary(accepted).digest_hex
            {
                return Err(
                    "a different manifest with the same generated_at as the accepted                      manifest; refusing replay variant"
                        .into(),
                );
            }
        }
        Ok(())
    }

    /// Load a signed manifest file and accept it only if the
    /// signature verifies against the pinned key, the channel
    /// matches, and it is not older than the last accepted
    /// manifest (replay/rollback protection). On acceptance,
    /// update offers are applied to the registry.
    pub fn load_manifest(
        &mut self,
        path: &Path,
        confirmed: bool,
        now: i64,
    ) -> Result<usize, String> {
        self.gate("load_manifest", confirmed, now)?;
        let Some(key) = self.pinned_key else {
            self.log(
                now,
                "load_manifest",
                "refused: no pinned signing key".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: no pinned signing key configured by host".into());
        };
        let manifest = match load_signed_manifest_file(path, &key) {
            Ok(m) => m,
            Err(e) => {
                self.log(
                    now,
                    "load_manifest",
                    format!("{}: {e}", path.display()),
                    false,
                    "no state changed",
                );
                return Err(e.to_string());
            }
        };
        if let Err(reason) = self.check_manifest_acceptable(&manifest, now) {
            self.log(
                now,
                "load_manifest",
                format!("refused: {reason}"),
                false,
                "no state changed",
            );
            return Err(reason);
        }
        let entries = manifest.entries.len();
        let installed: Vec<(String, crate::Version)> = self
            .store
            .installed()
            .into_iter()
            .map(|(id, v)| (id.clone(), v.clone()))
            .collect();
        let offers: Vec<UpdateOffer> = check_updates(&installed, &manifest)
            .into_iter()
            .filter(|o| {
                self.rollout_deferral(&manifest, &o.app_id, Some(&o.installed))
                    .is_none()
            })
            .collect();
        // Merge like the GUI: apps the local catalog did not know
        // become searchable/installable from the verified
        // manifest, honestly labeled.
        self.catalog = merge_remote_catalog(&self.catalog, &manifest, "Remote store catalog");
        let known: Vec<String> = self.catalog.apps.iter().map(|a| a.id.clone()).collect();
        apply_update_offers(&mut self.store, &offers, &known);
        self.log(
            now,
            "load_manifest",
            format!(
                "{}: channel {} generated {} entries {entries}, {} update offers",
                path.display(),
                manifest.channel,
                manifest.generated_at,
                offers.len()
            ),
            true,
            "loading a newer manifest supersedes this one",
        );
        self.last_manifest_at = Some(manifest.generated_at.clone());
        self.verified_manifest = Some(manifest);
        Ok(entries)
    }

    /// Install or update `app_id` from artifact bytes that must
    /// verify against the accepted manifest. No downgrade, no
    /// same-version reinstall over an installed app, no app
    /// outside the catalog. Drives the state machine through
    /// download/verify/install only after verification passes.
    pub fn install(
        &mut self,
        app_id: &str,
        artifact: &[u8],
        confirmed: bool,
        now: i64,
    ) -> Result<InstallState, String> {
        self.gate("install", confirmed, now)?;
        let refuse = |api: &mut Self, detail: String| -> String {
            api.log(now, "install", detail.clone(), false, "no state changed");
            detail
        };
        if self.catalog.get(app_id).is_none() {
            return Err(refuse(
                self,
                format!("refused: {app_id:?} is not in the catalog"),
            ));
        }
        let Some(manifest) = &self.verified_manifest else {
            return Err(refuse(self, "refused: no verified manifest loaded".into()));
        };
        let Some(entry) = manifest.entry(app_id).cloned() else {
            return Err(refuse(
                self,
                format!("refused: no manifest entry for {app_id:?}"),
            ));
        };
        // A yanked offered build is never installed, fresh or
        // as an update, however valid its artifact hash is.
        if let Some(r) = entry.revocation(&entry.version) {
            return Err(refuse(
                self,
                format!(
                    "refused: {app_id} v{} was revoked by the publisher ({})",
                    entry.version, r.reason
                ),
            ));
        }
        // Signed depends/conflicts (Leap-8) gate the install
        // itself, not just the plan: dependencies must already
        // be installed at their minimum and conflicts absent.
        {
            let installed_set: Vec<(String, crate::Version)> = self
                .store
                .installed()
                .into_iter()
                .map(|(id, v)| (id.clone(), v.clone()))
                .collect();
            let blockers = signed_install_blockers(&entry, &installed_set);
            if !blockers.is_empty() {
                return Err(refuse(self, format!("refused: {}", blockers.join("; "))));
            }
        }
        // The accepted manifest may have expired since it was
        // loaded; expiry refuses installs, not just loads.
        if let Some(manifest) = &self.verified_manifest {
            if let ManifestFreshness::Expired { .. } =
                assess_manifest_freshness(manifest, now, None, i64::MAX / 2)
            {
                return Err(refuse(
                    self,
                    "refused: accepted manifest is past its publisher-signed expiry; load a fresh manifest".into(),
                ));
            }
        }
        if let Some(installed) = self.store.state(app_id).installed_version().cloned() {
            if entry.version <= installed {
                return Err(refuse(self, format!("refused: manifest version {} is not newer than installed {installed} (no downgrade/reinstall)", entry.version)));
            }
            // An update under a partial rollout wave: same gate
            // as the GUI's offer evaluation. Fresh installs (no
            // installed version) are not wave-gated.
            let manifest = self.verified_manifest.as_ref().expect("checked above");
            if let Some(reason) = self.rollout_deferral(manifest, app_id, Some(&installed)) {
                return Err(refuse(self, format!("refused: {reason}")));
            }
        }
        if !verify_artifact(artifact, &entry) {
            return Err(refuse(self, format!("refused: artifact for {app_id:?} failed size/SHA-256 verification against signed manifest")));
        }
        // Verified: now drive the state machine. If a transition
        // is illegal (e.g. busy), surface it and audit the failure.
        let steps = [
            StoreEvent::RequestInstall {
                target: entry.version.clone(),
                total_bytes: entry.size_bytes,
            },
            StoreEvent::DownloadStarted,
            StoreEvent::DownloadProgressed {
                downloaded: entry.size_bytes,
            },
            StoreEvent::DownloadFinished,
            StoreEvent::VerificationPassed,
            StoreEvent::InstallFinished,
        ];
        let mut state = self.store.state(app_id);
        for step in steps {
            match self.store.apply(app_id, step) {
                Ok(s) => state = s,
                Err(e) => {
                    self.log(
                        now,
                        "install",
                        format!("{app_id} {}: {e}", entry.version),
                        false,
                        "state machine may be mid-install; dismiss/cancel via host UI",
                    );
                    return Err(e.to_string());
                }
            }
        }
        self.log(now, "install", format!("{app_id} {} verified (signed manifest + artifact SHA-256) and marked installed; P1 state machine only, no on-disk installer yet", entry.version), true, "uninstall to undo");
        Ok(state)
    }

    /// Batch install/update (Leap-21): execute the unified
    /// resolver's plan instead of only printing it. The
    /// whole batch is preflighted before anything installs
    /// — resolution must proceed, every non-satisfied app
    /// needs exactly one artifact whose size+SHA-256 verify
    /// against the signed manifest, no revoked/expired/
    /// downgrade/rollout-deferred entry, no extra or
    /// duplicate artifacts — so a bad artifact late in the
    /// order cannot strand earlier installs. Execution then
    /// installs dependencies first through [`Self::install`]
    /// (each step re-checks signed relations against the
    /// now-installed set). Already-satisfied apps need no
    /// artifact. Control + confirmation, audited as
    /// `install_batch` plus each `install`.
    pub fn install_batch(
        &mut self,
        requested: &[String],
        relations: &[AppRelations],
        ranged: &[RangedRelation],
        policy: &OptionalPolicy,
        artifacts: &[(String, Vec<u8>)],
        confirmed: bool,
        now: i64,
    ) -> Result<BatchInstallReport, String> {
        self.gate("install_batch", confirmed, now)?;
        let refuse = |api: &mut Self, detail: String| -> String {
            api.log(
                now,
                "install_batch",
                detail.clone(),
                false,
                "no state changed",
            );
            detail
        };
        if artifacts.len() > crate::deps::MAX_RESOLVE_APPS {
            return Err(refuse(
                self,
                format!(
                    "refused: {} artifacts over the {} cap",
                    artifacts.len(),
                    crate::deps::MAX_RESOLVE_APPS
                ),
            ));
        }
        let full = match self.resolve_plan_full(requested, relations, ranged, policy, now) {
            Ok(full) => full,
            Err(e) => return Err(refuse(self, format!("refused: {e}"))),
        };
        if !full.can_proceed() {
            return Err(refuse(
                self,
                format!(
                    "refused: resolution blocked: {}",
                    full.plan.blockers.join("; ")
                ),
            ));
        }
        // Artifact map: duplicates and extras refuse.
        let mut by_id: std::collections::BTreeMap<&str, &[u8]> = std::collections::BTreeMap::new();
        for (app_id, bytes) in artifacts {
            if by_id.insert(app_id.as_str(), bytes.as_slice()).is_some() {
                return Err(refuse(
                    self,
                    format!("refused: duplicate artifact for {app_id:?}"),
                ));
            }
        }
        let wanted: std::collections::BTreeSet<&str> = full
            .plan
            .ordered
            .iter()
            .filter(|a| a.action != crate::ResolveAction::AlreadySatisfied)
            .map(|a| a.app_id.as_str())
            .collect();
        for app_id in by_id.keys() {
            if !wanted.contains(app_id) {
                return Err(refuse(
                    self,
                    format!(
                        "refused: artifact for {app_id:?} is not needed by the plan (unknown, satisfied, or skipped)"
                    ),
                ));
            }
        }
        // Preflight every install step against the signed
        // manifest before the first state change.
        let Some(manifest) = self.verified_manifest.clone() else {
            return Err(refuse(self, "refused: no verified manifest loaded".into()));
        };
        if let ManifestFreshness::Expired { .. } =
            assess_manifest_freshness(&manifest, now, None, i64::MAX / 2)
        {
            return Err(refuse(
                self,
                "refused: accepted manifest is past its publisher-signed expiry; load a fresh manifest".into(),
            ));
        }
        let mut total_bytes = 0u64;
        for app in &full.plan.ordered {
            if app.action == crate::ResolveAction::AlreadySatisfied {
                continue;
            }
            if self.catalog.get(&app.app_id).is_none() {
                return Err(refuse(
                    self,
                    format!("refused: {:?} is not in the catalog", app.app_id),
                ));
            }
            let Some(entry) = manifest.entry(&app.app_id) else {
                return Err(refuse(
                    self,
                    format!("refused: no manifest entry for {:?}", app.app_id),
                ));
            };
            if entry.version != app.version {
                return Err(refuse(
                    self,
                    format!(
                        "refused: plan version {} for {} does not match signed entry {}",
                        app.version, app.app_id, entry.version
                    ),
                ));
            }
            if let Some(r) = entry.revocation(&entry.version) {
                return Err(refuse(
                    self,
                    format!(
                        "refused: {} v{} was revoked by the publisher ({})",
                        app.app_id, entry.version, r.reason
                    ),
                ));
            }
            if let Some(installed) = self.store.state(&app.app_id).installed_version().cloned() {
                if entry.version <= installed {
                    return Err(refuse(
                        self,
                        format!(
                            "refused: manifest version {} is not newer than installed {installed} for {} (no downgrade/reinstall)",
                            entry.version, app.app_id
                        ),
                    ));
                }
                if let Some(reason) =
                    self.rollout_deferral(&manifest, &app.app_id, Some(&installed))
                {
                    return Err(refuse(self, format!("refused: {reason}")));
                }
            }
            let Some(bytes) = by_id.get(app.app_id.as_str()) else {
                return Err(refuse(
                    self,
                    format!("refused: no artifact supplied for {:?}", app.app_id),
                ));
            };
            if !verify_artifact(bytes, entry) {
                return Err(refuse(
                    self,
                    format!(
                        "refused: artifact for {:?} failed size/SHA-256 verification against signed manifest; nothing installed",
                        app.app_id
                    ),
                ));
            }
            total_bytes = total_bytes.saturating_add(entry.size_bytes);
        }
        // Execute in resolver order (dependencies first).
        let mut installed = Vec::new();
        let mut already_satisfied = Vec::new();
        for app in &full.plan.ordered {
            if app.action == crate::ResolveAction::AlreadySatisfied {
                already_satisfied.push(app.app_id.clone());
                continue;
            }
            let bytes = by_id[app.app_id.as_str()].to_vec();
            match self.install(&app.app_id, &bytes, true, now) {
                Ok(state) => installed.push((
                    app.app_id.clone(),
                    state
                        .installed_version()
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| app.version.to_string()),
                )),
                Err(e) => {
                    let done: Vec<String> = installed
                        .iter()
                        .map(|(id, v)| format!("{id} {v}"))
                        .collect();
                    let detail = format!(
                        "batch stopped at {}: {e}; already installed in this batch: [{}]",
                        app.app_id,
                        done.join(", ")
                    );
                    self.log(
                        now,
                        "install_batch",
                        detail.clone(),
                        false,
                        "uninstall completed apps to undo; preflight makes this a state-machine refusal, not a verification failure",
                    );
                    return Err(detail);
                }
            }
        }
        let report = BatchInstallReport {
            plan: full,
            installed,
            already_satisfied,
            total_bytes,
        };
        self.log(
            now,
            "install_batch",
            report.summary(),
            true,
            "uninstall each app to undo",
        );
        Ok(report)
    }

    /// Relations for uninstall planning: signed (from the
    /// verified manifest, when loaded) merged with caller
    /// relations, union-style like resolution. Without a
    /// verified manifest only caller relations are known and
    /// the plan says so via the audit detail at the call site.
    fn uninstall_relations(
        &self,
        relations: &[AppRelations],
        ranged: &[RangedRelation],
    ) -> (Vec<AppRelations>, Vec<RangedRelation>) {
        let signed = self
            .verified_manifest
            .as_ref()
            .map(relations_from_manifest)
            .unwrap_or_default();
        let signed_ranged = self
            .verified_manifest
            .as_ref()
            .map(ranged_relations_from_manifest)
            .unwrap_or_default();
        (
            merge_relations(&signed, relations),
            merge_ranged_relations(&signed_ranged, ranged),
        )
    }

    fn installed_pairs(&self) -> Vec<(String, crate::Version)> {
        self.store
            .installed()
            .into_iter()
            .map(|(id, v)| (id.clone(), v.clone()))
            .collect()
    }

    /// Dependency-aware uninstall plan (Leap-22). Read-only;
    /// audited; removes nothing. Signed relations from the
    /// verified manifest always apply; caller relations may
    /// add/tighten, never weaken.
    pub fn uninstall_plan(
        &mut self,
        requested: &[String],
        relations: &[AppRelations],
        ranged: &[RangedRelation],
        policy: &UninstallPolicy,
        now: i64,
    ) -> Result<UninstallPlan, String> {
        if !self.permissions.can_read {
            self.log(
                now,
                "uninstall_plan",
                "refused: no read permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read the catalog".into());
        }
        if !requested.iter().all(|id| typed_id_ok(id))
            || !relations_typed_ids_ok(relations)
            || !ranged
                .iter()
                .all(|r| typed_id_ok(&r.app_id) && typed_id_ok(&r.dependency))
        {
            return Err("refused: malformed app id in uninstall plan".into());
        }
        let (relations, ranged) = self.uninstall_relations(relations, ranged);
        let plan = plan_uninstall(
            requested,
            &self.installed_pairs(),
            &relations,
            &ranged,
            policy,
        );
        self.log(
            now,
            "uninstall_plan",
            format!(
                "{}{}",
                plan.summary(),
                if self.verified_manifest.is_none() {
                    " (no verified manifest: signed relations unknown, caller relations only)"
                } else {
                    ""
                }
            ),
            true,
            "plan only; nothing removed",
        );
        Ok(plan)
    }

    /// Batch uninstall (Leap-22): execute the uninstall plan
    /// dependents-first. The whole batch is preflighted
    /// before any state change — plan must proceed, every
    /// app in the catalog and currently installed at the
    /// planned version — so a blocked plan removes nothing.
    /// Control + confirmation, audited as `uninstall_batch`
    /// plus each `uninstall`.
    pub fn uninstall_batch(
        &mut self,
        requested: &[String],
        relations: &[AppRelations],
        ranged: &[RangedRelation],
        policy: &UninstallPolicy,
        confirmed: bool,
        now: i64,
    ) -> Result<BatchUninstallReport, String> {
        self.gate("uninstall_batch", confirmed, now)?;
        let refuse = |api: &mut Self, detail: String| -> String {
            api.log(
                now,
                "uninstall_batch",
                detail.clone(),
                false,
                "no state changed",
            );
            detail
        };
        let (relations, ranged) = self.uninstall_relations(relations, ranged);
        let plan = plan_uninstall(
            requested,
            &self.installed_pairs(),
            &relations,
            &ranged,
            policy,
        );
        if !plan.can_proceed() {
            return Err(refuse(
                self,
                format!("refused: {}", plan.blockers.join("; ")),
            ));
        }
        for app in &plan.ordered {
            if self.catalog.get(&app.app_id).is_none() {
                return Err(refuse(
                    self,
                    format!("refused: {:?} is not in the catalog", app.app_id),
                ));
            }
            match self.store.state(&app.app_id).installed_version() {
                Some(v) if *v == app.version => {}
                Some(v) => {
                    return Err(refuse(
                        self,
                        format!(
                            "refused: {} installed version {v} changed since planning ({})",
                            app.app_id, app.version
                        ),
                    ))
                }
                None => {
                    return Err(refuse(
                        self,
                        format!("refused: {} is not installed", app.app_id),
                    ))
                }
            }
        }
        let mut removed = Vec::new();
        for app in &plan.ordered {
            match self.uninstall(&app.app_id, true, now) {
                Ok(_) => removed.push((app.app_id.clone(), app.version.to_string())),
                Err(e) => {
                    let done: Vec<String> =
                        removed.iter().map(|(id, v)| format!("{id} {v}")).collect();
                    let detail = format!(
                        "batch stopped at {}: {e}; already removed in this batch: [{}]",
                        app.app_id,
                        done.join(", ")
                    );
                    self.log(
                        now,
                        "uninstall_batch",
                        detail.clone(),
                        false,
                        "reinstall removed apps from a verified manifest to undo",
                    );
                    return Err(detail);
                }
            }
        }
        let report = BatchUninstallReport { plan, removed };
        self.log(
            now,
            "uninstall_batch",
            report.summary(),
            true,
            "reinstall from a verified manifest to undo",
        );
        Ok(report)
    }

    /// Journaled on-disk batch install (Leap-25): the CLI
    /// executor under this facade's gate/confirmation/audit.
    /// Artifact *files* are host-supplied paths; the executor
    /// re-hashes every one against the verified manifest
    /// before anything lands, and a pending journal of any
    /// kind refuses. Signed relations from the verified
    /// manifest always apply; caller relations may add or
    /// tighten, never weaken (same merge as the CLI).
    #[allow(clippy::too_many_arguments)]
    pub fn install_batch_on_disk(
        &mut self,
        requested: &[String],
        relations: &[AppRelations],
        ranged: &[RangedRelation],
        policy: &OptionalPolicy,
        artifacts: &[(String, PathBuf)],
        confirmed: bool,
        now: i64,
    ) -> Result<InstallBatchReport, String> {
        self.gate("install_batch_on_disk", confirmed, now)?;
        let refuse = |api: &mut Self, detail: String| -> String {
            api.log(
                now,
                "install_batch_on_disk",
                detail.clone(),
                false,
                "no state changed",
            );
            detail
        };
        let Some(home) = self.store_home.clone() else {
            return Err(refuse(
                self,
                "refused: no store home configured by host".into(),
            ));
        };
        let Some(manifest) = self.verified_manifest.clone() else {
            return Err(refuse(self, "refused: no verified manifest loaded".into()));
        };
        if let ManifestFreshness::Expired { .. } =
            assess_manifest_freshness(&manifest, now, None, i64::MAX / 2)
        {
            return Err(refuse(
                self,
                "refused: accepted manifest is past its publisher-signed expiry; load a fresh manifest".into(),
            ));
        }
        // Leap-26: a partial staged-rollout wave refuses here.
        // Wave bucketing gates updates (fresh installs are not
        // wave-gated in `install`), and a batch can mix both;
        // the host GUI path applies the bucket, this verb waits
        // for the full wave rather than guessing.
        if manifest.effective_rollout_percent() < 100 {
            return Err(refuse(
                self,
                "refused: manifest is at a partial staged-rollout wave; on-disk batch install waits for the full wave (host GUI path applies wave bucketing)".into(),
            ));
        }
        let (relations, ranged) = self.uninstall_relations(relations, ranged);
        match execute_install_batch(
            &home, requested, &manifest, &relations, &ranged, policy, artifacts, now,
        ) {
            Ok(report) => {
                self.sync_installed_from_disk();
                self.log(
                    now,
                    "install_batch_on_disk",
                    report.summary(),
                    true,
                    "uninstall the batch (on-disk verb) to undo",
                );
                Ok(report)
            }
            Err(e) => Err(refuse(self, format!("refused: {e}"))),
        }
    }

    /// Recover an interrupted on-disk install batch from its
    /// journal (Leap-25): recorded items roll forward,
    /// unrecorded staged items roll back; drift refuses with
    /// the journal kept. No journal is a clean no-op report.
    pub fn recover_install_batch_on_disk(
        &mut self,
        confirmed: bool,
        now: i64,
    ) -> Result<InstallBatchReport, String> {
        self.gate("recover_install_batch_on_disk", confirmed, now)?;
        let Some(home) = self.store_home.clone() else {
            let detail = "refused: no store home configured by host".to_string();
            self.log(
                now,
                "recover_install_batch_on_disk",
                detail.clone(),
                false,
                "no state changed",
            );
            return Err(detail);
        };
        match recover_install_batch(&home, now) {
            Ok(report) => {
                self.sync_installed_from_disk();
                self.log(
                    now,
                    "recover_install_batch_on_disk",
                    report.summary(),
                    true,
                    "journal already reconciled; no undo",
                );
                Ok(report)
            }
            Err(e) => {
                let detail = format!("refused: {e}");
                self.log(
                    now,
                    "recover_install_batch_on_disk",
                    detail.clone(),
                    false,
                    "journal kept for a human decision",
                );
                Err(detail)
            }
        }
    }

    /// Journaled on-disk batch uninstall (Leap-25),
    /// dependents-first under the uninstall plan; a blocked
    /// plan removes nothing. Needs no signing key: it
    /// removes, it never trusts new bytes. Signed relations
    /// from any verified manifest still apply.
    pub fn uninstall_batch_on_disk(
        &mut self,
        requested: &[String],
        relations: &[AppRelations],
        ranged: &[RangedRelation],
        policy: &UninstallPolicy,
        confirmed: bool,
        now: i64,
    ) -> Result<UninstallExecReport, String> {
        self.gate("uninstall_batch_on_disk", confirmed, now)?;
        let refuse = |api: &mut Self, detail: String| -> String {
            api.log(
                now,
                "uninstall_batch_on_disk",
                detail.clone(),
                false,
                "no state changed",
            );
            detail
        };
        let Some(home) = self.store_home.clone() else {
            return Err(refuse(
                self,
                "refused: no store home configured by host".into(),
            ));
        };
        let (relations, ranged) = self.uninstall_relations(relations, ranged);
        match execute_uninstall_batch(&home, requested, &relations, &ranged, policy, now) {
            Ok(report) => {
                self.sync_installed_from_disk();
                self.log(
                    now,
                    "uninstall_batch_on_disk",
                    report.summary(),
                    true,
                    "reinstall from a verified manifest to undo",
                );
                Ok(report)
            }
            Err(e) => Err(refuse(self, format!("refused: {e}"))),
        }
    }

    /// Finish an interrupted on-disk uninstall batch from
    /// its journal (Leap-25); drift refuses with the journal
    /// kept. No journal is a clean no-op report.
    pub fn recover_uninstalls_on_disk(
        &mut self,
        confirmed: bool,
        now: i64,
    ) -> Result<UninstallExecReport, String> {
        self.gate("recover_uninstalls_on_disk", confirmed, now)?;
        let Some(home) = self.store_home.clone() else {
            let detail = "refused: no store home configured by host".to_string();
            self.log(
                now,
                "recover_uninstalls_on_disk",
                detail.clone(),
                false,
                "no state changed",
            );
            return Err(detail);
        };
        match recover_uninstalls(&home, now) {
            Ok(report) => {
                self.sync_installed_from_disk();
                self.log(
                    now,
                    "recover_uninstalls_on_disk",
                    report.summary(),
                    true,
                    "journal already reconciled; no undo",
                );
                Ok(report)
            }
            Err(e) => {
                let detail = format!("refused: {e}");
                self.log(
                    now,
                    "recover_uninstalls_on_disk",
                    detail.clone(),
                    false,
                    "journal kept for a human decision",
                );
                Err(detail)
            }
        }
    }

    pub fn uninstall(
        &mut self,
        app_id: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<InstallState, String> {
        self.gate("uninstall", confirmed, now)?;
        if self.catalog.get(app_id).is_none() {
            self.log(
                now,
                "uninstall",
                format!("refused: {app_id:?} is not in the catalog"),
                false,
                "no state changed",
            );
            return Err(format!("{app_id:?} is not in the catalog"));
        }
        // Leap-22: never strand an installed dependent. With
        // a verified manifest loaded, signed relations decide;
        // batch uninstall is the way to remove a set together.
        if self.verified_manifest.is_some() {
            let (relations, ranged) = self.uninstall_relations(&[], &[]);
            let plan = plan_uninstall(
                &[app_id.to_string()],
                &self.installed_pairs(),
                &relations,
                &ranged,
                &UninstallPolicy::default(),
            );
            let dependent_blockers: Vec<&String> = plan
                .blockers
                .iter()
                .filter(|b| b.contains("requires"))
                .collect();
            if !dependent_blockers.is_empty() {
                let detail = format!(
                    "refused: {}; use uninstall_batch with cascade to remove the set",
                    dependent_blockers
                        .iter()
                        .map(|b| b.as_str())
                        .collect::<Vec<_>>()
                        .join("; ")
                );
                self.log(now, "uninstall", detail.clone(), false, "no state changed");
                return Err(detail);
            }
        }
        let result = self
            .store
            .apply(app_id, StoreEvent::RequestUninstall)
            .and_then(|_| self.store.apply(app_id, StoreEvent::UninstallFinished));
        match result {
            Ok(state) => {
                self.log(
                    now,
                    "uninstall",
                    format!("{app_id} uninstalled (P1 state machine only)"),
                    true,
                    "reinstall from a verified manifest to undo",
                );
                Ok(state)
            }
            Err(e) => {
                self.log(
                    now,
                    "uninstall",
                    format!("{app_id}: {e}"),
                    false,
                    "no state changed",
                );
                Err(e.to_string())
            }
        }
    }

    pub fn audit(&self) -> &[AuditEntry] {
        &self.audit
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ManifestEntry, SignedManifest, Version};

    const SEED: [u8; 32] = [7u8; 32];
    const ARTIFACT: &[u8] = b"fake-crabbyfiles-artifact-bytes";

    fn manifest_file(dir: &Path, generated_at: &str, channel: &str) -> std::path::PathBuf {
        let manifest = Manifest {
            channel: channel.into(),
            generated_at: generated_at.into(),
            expires_at: None,
            rollout_percent: None,
            entries: vec![ManifestEntry {
                app_id: "com.crabbyfiles.files".into(),
                version: Version::parse("0.1.4").unwrap(),
                size_bytes: ARTIFACT.len() as u64,
                sha256_hex: crate::hex_encode(&foundation::crypto::sha256(ARTIFACT)),
                url: "https://crabbyfiles.com/releases/crabbyfiles-0.1.4.zip".into(),
                release_notes: "Bug fixes".into(),
                deltas: Vec::new(),
                security_floor: None,
                revoked: Vec::new(),
                depends_on: Vec::new(),
                conflicts_with: Vec::new(),
                range_relations: Vec::new(),
            }],
        };
        let signed = SignedManifest::sign(manifest, &SEED).unwrap();
        // ':' in the timestamp is an invalid Windows filename.
        let stamp = generated_at.replace(':', "-");
        let path = dir.join(format!("manifest-{stamp}-{channel}.txt"));
        std::fs::write(&path, signed.to_text()).unwrap();
        path
    }

    #[test]
    fn catalog_and_install_plan_are_read_only_and_honest_without_key() {
        let api = AgentApi::new(
            None,
            "stable",
            AgentPermissions {
                can_read: true,
                can_control: true,
                require_confirmation: true,
            },
        );
        let (source, apps) = api.catalog().unwrap();
        assert!(source.contains("no remote store"), "{source}");
        assert!(apps.len() >= 21, "{}", apps.len());
        assert!(apps.iter().all(|a| !a.category.is_empty()));
        let plan = api.install_plan("com.crabbyfiles.files", 100).unwrap();
        assert!(!plan.can_proceed_real);
        assert!(plan.requires_confirmation);
        assert!(
            plan.blockers
                .iter()
                .any(|b| b.contains("no pinned signing key")),
            "{:?}",
            plan.blockers
        );
        assert!(
            plan.blockers
                .iter()
                .any(|b| b.contains("no verified manifest")),
            "{:?}",
            plan.blockers
        );
        // Plan-only: no audit, no state change.
        assert!(api.audit().is_empty());
        assert_eq!(
            api.store.state("com.crabbyfiles.files"),
            InstallState::NotInstalled
        );
        assert!(api.install_plan("com.example.nope", 100).is_err());
        // Catalog verbs are registered read-only.
        let actions = api.actions();
        for name in ["catalog", "install_plan"] {
            let a = actions.iter().find(|a| a.name == name).unwrap();
            assert!(a.allowed && !a.requires_confirmation, "{name}");
        }
    }

    #[test]
    fn install_plan_proceeds_only_with_verified_manifest() {
        let dir = std::env::temp_dir().join(format!(
            "crabby-store-agent-plan-test-{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&dir);
        let pubkey = foundation::verify::ed25519_public_key(&SEED);
        let mut api = AgentApi::new(
            Some(pubkey),
            "stable",
            AgentPermissions {
                can_read: true,
                can_control: true,
                require_confirmation: true,
            },
        );
        let good = manifest_file(&dir, "2026-12-16T00:00:00Z", "stable");
        api.load_manifest(&good, true, 1_797_379_200 + 300).unwrap();
        let plan = api
            .install_plan("com.crabbyfiles.files", 1_797_379_200 + 301)
            .unwrap();
        assert!(plan.can_proceed_real, "{:?}", plan.blockers);
        assert_eq!(plan.target_version.as_deref(), Some("0.1.4"));
        assert_eq!(plan.download_bytes, Some(ARTIFACT.len() as u64));
        assert!(plan.manifest.is_some());
        // App absent from the manifest: blocked, not simulated.
        let other = api
            .install_plan("com.crabbyfiles.store", 1_797_379_200 + 302)
            .unwrap();
        assert!(!other.can_proceed_real);
        assert!(
            other
                .blockers
                .iter()
                .any(|b| b.contains("no manifest entry")),
            "{:?}",
            other.blockers
        );
    }

    #[test]
    fn read_only_and_no_key_no_install() {
        let mut api = AgentApi::new(None, "stable", AgentPermissions::default());
        assert!(!api.search("crabby").unwrap().is_empty());
        assert!(api
            .install("com.crabbyfiles.files", ARTIFACT, true, 100)
            .is_err());
        assert!(api.uninstall("com.crabbyfiles.files", true, 101).is_err());
        assert_eq!(api.audit().len(), 2);
    }

    #[test]
    fn verified_install_flow_and_rollback_refusal() {
        let dir =
            std::env::temp_dir().join(format!("crabby-store-agent-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let pubkey = foundation::verify::ed25519_public_key(&SEED);
        let perms = AgentPermissions {
            can_read: true,
            can_control: true,
            require_confirmation: true,
        };
        let mut api = AgentApi::new(Some(pubkey), "stable", perms);
        // Install before any manifest: refused.
        assert!(api
            .install("com.crabbyfiles.files", ARTIFACT, true, 1_797_379_200 + 200)
            .is_err());
        // Wrong channel: refused.
        let beta = manifest_file(&dir, "2026-12-15T00:00:00Z", "beta");
        assert!(api.load_manifest(&beta, true, 1_797_379_200 + 201).is_err());
        let good = manifest_file(&dir, "2026-12-16T00:00:00Z", "stable");
        assert!(api
            .load_manifest(&good, false, 1_797_379_200 + 202)
            .is_err());
        api.load_manifest(&good, true, 1_797_379_200 + 203).unwrap();
        // Tampered artifact: refused, state unchanged.
        assert!(api
            .install(
                "com.crabbyfiles.files",
                b"tampered-artifact-bytes!!!!!!",
                true,
                1_797_379_200 + 204
            )
            .is_err());
        assert_eq!(
            api.store.state("com.crabbyfiles.files"),
            InstallState::NotInstalled
        );
        // Verified artifact: installs.
        let state = api
            .install("com.crabbyfiles.files", ARTIFACT, true, 1_797_379_200 + 205)
            .unwrap();
        assert_eq!(
            state.installed_version().map(|v| v.to_string()),
            Some("0.1.4".into())
        );
        // Same version again: refused (no reinstall/downgrade).
        assert!(api
            .install("com.crabbyfiles.files", ARTIFACT, true, 1_797_379_200 + 206)
            .is_err());
        // Older manifest replay: refused.
        let old = manifest_file(&dir, "2026-12-15T00:00:00Z", "stable");
        assert!(api.load_manifest(&old, true, 1_797_379_200 + 207).is_err());
        // Future-dated manifest: refused, so it cannot poison
        // the anti-rollback clock.
        let future = manifest_file(&dir, "2027-06-01T00:00:00Z", "stable");
        assert!(api
            .load_manifest(&future, true, 1_797_379_200 + 210)
            .is_err());
        // Same generated_at, different contents: replay variant.
        let variant = {
            let manifest = Manifest {
                channel: "stable".into(),
                generated_at: "2026-12-16T00:00:00Z".into(),
                expires_at: None,
                rollout_percent: None,
                entries: vec![ManifestEntry {
                    app_id: "com.crabbyfiles.files".into(),
                    version: Version::parse("0.1.3").unwrap(),
                    size_bytes: ARTIFACT.len() as u64,
                    sha256_hex: crate::hex_encode(&foundation::crypto::sha256(ARTIFACT)),
                    url: "https://crabbyfiles.com/releases/crabbyfiles-0.1.3.zip".into(),
                    release_notes: "Older build, same stamp".into(),
                    deltas: Vec::new(),
                    security_floor: None,
                    revoked: Vec::new(),
                    depends_on: Vec::new(),
                    conflicts_with: Vec::new(),
                    range_relations: Vec::new(),
                }],
            };
            let signed = SignedManifest::sign(manifest, &SEED).unwrap();
            let path = dir.join("manifest-variant.txt");
            std::fs::write(&path, signed.to_text()).unwrap();
            path
        };
        assert!(api
            .load_manifest(&variant, true, 1_797_379_200 + 211)
            .is_err());
        // Preview verifies without accepting.
        let preview = api.preview_manifest(&good, 1_797_379_200 + 212).unwrap();
        assert_eq!(preview.channel, "stable");
        assert_eq!(preview.entries, 1);
        // Uninstall needs confirmation.
        assert!(api
            .uninstall("com.crabbyfiles.files", false, 1_797_379_200 + 208)
            .is_err());
        api.uninstall("com.crabbyfiles.files", true, 1_797_379_200 + 209)
            .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn below_security_floor_agent_update_bypasses_rollout_wave() {
        let dir =
            std::env::temp_dir().join(format!("crabby-store-agent-floor-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let pubkey = foundation::verify::ed25519_public_key(&SEED);
        let perms = AgentPermissions {
            can_read: true,
            can_control: true,
            require_confirmation: true,
        };
        let now = 1_797_379_200 + 90_000;
        // Installed v0.1.4 is below the signed v0.1.5 floor and
        // this device (bucket 69) is outside the 65% wave: the
        // security update is still offered and installable.
        // No device id at all also does not defer it.
        let manifest = Manifest {
            channel: "stable".into(),
            generated_at: "2026-12-17T00:00:00Z".into(),
            expires_at: None,
            rollout_percent: Some(65),
            entries: vec![ManifestEntry {
                app_id: "com.crabbyfiles.files".into(),
                version: Version::parse("0.1.6").unwrap(),
                size_bytes: ARTIFACT.len() as u64,
                sha256_hex: crate::hex_encode(&foundation::crypto::sha256(ARTIFACT)),
                url: "https://crabbyfiles.com/releases/crabbyfiles-0.1.6.zip".into(),
                release_notes: "Security".into(),
                deltas: Vec::new(),
                security_floor: Some(Version::parse("0.1.5").unwrap()),
                revoked: Vec::new(),
                depends_on: Vec::new(),
                conflicts_with: Vec::new(),
                range_relations: Vec::new(),
            }],
        };
        let signed = SignedManifest::sign(manifest, &SEED).unwrap();
        let path = dir.join("manifest-floor.txt");
        std::fs::write(&path, signed.to_text()).unwrap();
        for device in [Some("demo-device-0001"), None] {
            let mut api = AgentApi::new(Some(pubkey), "stable", perms);
            if let Some(id) = device {
                api = api.with_device_id(id);
            }
            api.store
                .set_installed("com.crabbyfiles.files", Version::parse("0.1.4").unwrap());
            api.load_manifest(&path, true, now).unwrap();
            let offers = api.update_offers().unwrap();
            assert_eq!(offers.len(), 1, "device {device:?}");
            assert!(offers[0].below_security_floor());
            api.install("com.crabbyfiles.files", ARTIFACT, true, now + 1)
                .unwrap();
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn revoked_builds_are_refused_and_revoked_installed_bypasses_wave() {
        let dir =
            std::env::temp_dir().join(format!("crabby-store-agent-revoked-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let pubkey = foundation::verify::ed25519_public_key(&SEED);
        let perms = AgentPermissions {
            can_read: true,
            can_control: true,
            require_confirmation: true,
        };
        let now = 1_797_379_200 + 90_000;
        let entry = |version: &str, revoked: Vec<crate::RevokedVersion>| ManifestEntry {
            app_id: "com.crabbyfiles.files".into(),
            version: Version::parse(version).unwrap(),
            size_bytes: ARTIFACT.len() as u64,
            sha256_hex: crate::hex_encode(&foundation::crypto::sha256(ARTIFACT)),
            url: "https://crabbyfiles.com/releases/crabbyfiles.zip".into(),
            release_notes: "fixture".into(),
            deltas: Vec::new(),
            security_floor: None,
            revoked,
            depends_on: Vec::new(),
            conflicts_with: Vec::new(),
            range_relations: Vec::new(),
        };
        let write = |name: &str, rollout: Option<u8>, e: ManifestEntry| {
            let signed = SignedManifest::sign(
                Manifest {
                    channel: "stable".into(),
                    generated_at: "2026-12-17T00:00:00Z".into(),
                    expires_at: None,
                    rollout_percent: rollout,
                    entries: vec![e],
                },
                &SEED,
            )
            .unwrap();
            let path = dir.join(name);
            std::fs::write(&path, signed.to_text()).unwrap();
            path
        };

        // Emergency yank of the offered build itself: fresh
        // install refused however valid the artifact is, and
        // an installed copy is named with no replacement.
        let yanked = write(
            "manifest-yanked.txt",
            None,
            entry(
                "0.1.6",
                vec![crate::RevokedVersion {
                    version: Version::parse("0.1.6").unwrap(),
                    reason: "compromised artifact".into(),
                }],
            ),
        );
        let mut api = AgentApi::new(Some(pubkey), "stable", perms);
        api.load_manifest(&yanked, true, now).unwrap();
        let err = api
            .install("com.crabbyfiles.files", ARTIFACT, true, now + 1)
            .unwrap_err();
        assert!(err.contains("revoked"), "{err}");
        api.store
            .set_installed("com.crabbyfiles.files", Version::parse("0.1.6").unwrap());
        assert!(api.update_offers().unwrap().is_empty());
        let named = api.revoked_installed().unwrap();
        assert_eq!(named.len(), 1);
        assert_eq!(named[0].replacement, None);

        // Installed yanked build, good replacement behind a
        // 65% wave this device is outside (bucket 69): the
        // escape update is still offered and installable, with
        // or without a configured device id.
        let escape = write(
            "manifest-escape.txt",
            Some(65),
            entry(
                "0.1.6",
                vec![crate::RevokedVersion {
                    version: Version::parse("0.1.5").unwrap(),
                    reason: "data loss on save".into(),
                }],
            ),
        );
        for device in [Some("demo-device-0001"), None] {
            let mut api = AgentApi::new(Some(pubkey), "stable", perms);
            if let Some(id) = device {
                api = api.with_device_id(id);
            }
            api.store
                .set_installed("com.crabbyfiles.files", Version::parse("0.1.5").unwrap());
            api.load_manifest(&escape, true, now).unwrap();
            let offers = api.update_offers().unwrap();
            assert_eq!(offers.len(), 1, "device {device:?}");
            assert!(offers[0].installed_revoked());
            api.install("com.crabbyfiles.files", ARTIFACT, true, now + 1)
                .unwrap();
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn partial_rollout_wave_gates_agent_updates_not_fresh_installs() {
        let dir =
            std::env::temp_dir().join(format!("crabby-store-agent-rollout-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let pubkey = foundation::verify::ed25519_public_key(&SEED);
        let perms = AgentPermissions {
            can_read: true,
            can_control: true,
            require_confirmation: true,
        };
        let now = 1_797_379_200 + 90_000; // after the staged manifest's generated-at
                                          // Install v0.1.4 from a full-wave manifest first.
        let full = manifest_file(&dir, "2026-12-16T00:00:00Z", "stable");
        let mut api =
            AgentApi::new(Some(pubkey), "stable", perms).with_device_id("demo-device-0001");
        api.load_manifest(&full, true, now).unwrap();
        api.install("com.crabbyfiles.files", ARTIFACT, true, now + 1)
            .unwrap();
        // v0.1.5 at a 65% wave: Files bucket for the demo id is
        // 69, outside the wave, so the update is neither offered
        // nor installable through the agent.
        let staged = {
            let manifest = Manifest {
                channel: "stable".into(),
                generated_at: "2026-12-17T00:00:00Z".into(),
                expires_at: None,
                rollout_percent: Some(65),
                entries: vec![ManifestEntry {
                    app_id: "com.crabbyfiles.files".into(),
                    version: Version::parse("0.1.5").unwrap(),
                    size_bytes: ARTIFACT.len() as u64,
                    sha256_hex: crate::hex_encode(&foundation::crypto::sha256(ARTIFACT)),
                    url: "https://crabbyfiles.com/releases/crabbyfiles-0.1.5.zip".into(),
                    release_notes: "Staged".into(),
                    deltas: Vec::new(),
                    security_floor: None,
                    revoked: Vec::new(),
                    depends_on: Vec::new(),
                    conflicts_with: Vec::new(),
                    range_relations: Vec::new(),
                }],
            };
            let signed = SignedManifest::sign(manifest, &SEED).unwrap();
            let path = dir.join("manifest-staged.txt");
            std::fs::write(&path, signed.to_text()).unwrap();
            path
        };
        api.load_manifest(&staged, true, now + 2).unwrap();
        assert_eq!(api.verified_manifest_summary().unwrap().rollout_percent, 65);
        assert!(api.update_offers().unwrap().is_empty());
        let err = api
            .install("com.crabbyfiles.files", ARTIFACT, true, now + 3)
            .unwrap_err();
        assert!(err.contains("staged rollout"), "{err}");
        assert_eq!(
            api.store
                .state("com.crabbyfiles.files")
                .installed_version()
                .map(|v| v.to_string()),
            Some("0.1.4".into())
        );
        // No device id configured: a partial wave fails closed
        // for updates instead of bypassing staging.
        let mut anon = AgentApi::new(Some(pubkey), "stable", perms);
        anon.store
            .set_installed("com.crabbyfiles.files", Version::parse("0.1.4").unwrap());
        anon.load_manifest(&staged, true, now + 4).unwrap();
        assert!(anon.update_offers().unwrap().is_empty());
        let err = anon
            .install("com.crabbyfiles.files", ARTIFACT, true, now + 5)
            .unwrap_err();
        assert!(err.contains("no device id"), "{err}");
        // Fresh install under the same wave is not gated.
        let mut fresh =
            AgentApi::new(Some(pubkey), "stable", perms).with_device_id("demo-device-0001");
        fresh.load_manifest(&staged, true, now + 6).unwrap();
        fresh
            .install("com.crabbyfiles.files", ARTIFACT, true, now + 7)
            .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn expired_manifest_refused_by_agent_gate() {
        let dir = std::env::temp_dir().join(format!(
            "crabby-store-agent-expiry-test-{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&dir);
        let pubkey = foundation::verify::ed25519_public_key(&SEED);
        let perms = AgentPermissions {
            can_read: true,
            can_control: true,
            require_confirmation: true,
        };
        let mut api = AgentApi::new(Some(pubkey), "stable", perms);
        let mut manifest = Manifest {
            channel: "stable".into(),
            generated_at: "2026-12-16T00:00:00Z".into(),
            expires_at: Some("2026-12-20T00:00:00Z".into()),
            rollout_percent: None,
            entries: vec![ManifestEntry {
                app_id: "com.crabbyfiles.files".into(),
                version: Version::parse("0.1.4").unwrap(),
                size_bytes: ARTIFACT.len() as u64,
                sha256_hex: crate::hex_encode(&foundation::crypto::sha256(ARTIFACT)),
                url: "https://crabbyfiles.com/releases/crabbyfiles-0.1.4.zip".into(),
                release_notes: String::new(),
                deltas: Vec::new(),
                security_floor: None,
                revoked: Vec::new(),
                depends_on: Vec::new(),
                conflicts_with: Vec::new(),
                range_relations: Vec::new(),
            }],
        };
        let path = dir.join("manifest-expiry.txt");
        let signed = SignedManifest::sign(manifest.clone(), &SEED).unwrap();
        std::fs::write(&path, signed.to_text()).unwrap();
        let gen = crate::generated_at_epoch("2026-12-16T00:00:00Z").unwrap();
        // Summary carries the expiry for the approver.
        let summary = api.preview_manifest(&path, gen + 60).unwrap();
        assert_eq!(summary.expires_at.as_deref(), Some("2026-12-20T00:00:00Z"));
        // After expiry both preview and load refuse, and no
        // manifest is accepted.
        let after = crate::generated_at_epoch("2026-12-21T00:00:00Z").unwrap();
        let err = api.preview_manifest(&path, after).unwrap_err();
        assert!(err.contains("expiry"), "{err}");
        assert!(api.load_manifest(&path, true, after).is_err());
        assert!(api.verified_manifest_summary().is_none());
        // The same manifest without an expiry line loads fine
        // at that later time (stale is labeled, not refused).
        manifest.expires_at = None;
        let signed = SignedManifest::sign(manifest, &SEED).unwrap();
        std::fs::write(&path, signed.to_text()).unwrap();
        api.load_manifest(&path, true, after).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn leap2_health_reports_honest_blockers_without_key() {
        let api = AgentApi::new(None, "stable", AgentPermissions::default());
        let health = api.health(1_700_000_000).unwrap();
        assert!(health.catalog_apps >= 19);
        assert_eq!(health.installed_apps, 0);
        assert_eq!(health.updates_pending, 0);
        assert!(!health.pinned_key_configured);
        assert!(health.verified_manifest.is_none());
        assert!(!health.manifest_expired);
        assert_eq!(health.blockers.len(), 2);
        assert!(api
            .actions()
            .iter()
            .any(|a| a.name == "health" && a.allowed));
        let blind = AgentApi::new(
            None,
            "stable",
            AgentPermissions {
                can_read: false,
                ..AgentPermissions::default()
            },
        );
        assert!(blind.health(0).is_err());
    }
    #[test]
    fn leap5_schedule_plan_is_read_only_audited_and_bounded() {
        use crate::schedule::{AutoUpdateMode, UpdateAction};
        use crate::Version;
        let pending = vec![
            PendingUpdate {
                app_id: "crabby-files".into(),
                from_version: Version::parse("0.1.3").unwrap(),
                to_version: Version::parse("0.2.0").unwrap(),
                download_bytes: 1_000,
                security: true,
                released_unix: 1_700_000_000,
                attempts: 0,
                last_attempt_unix: None,
            },
            PendingUpdate {
                app_id: "crabby-office".into(),
                from_version: Version::parse("0.1.0").unwrap(),
                to_version: Version::parse("0.2.0").unwrap(),
                download_bytes: 2_000,
                security: false,
                released_unix: 1_700_000_100,
                attempts: 0,
                last_attempt_unix: None,
            },
        ];
        let mut api = AgentApi::new(None, "stable", AgentPermissions::default());
        // Default policy is notify-only: everything defers.
        let plan = api
            .schedule_plan(
                &AutoUpdatePolicy::default(),
                &pending,
                &DeviceConditions::default(),
                1_700_100_000,
                0,
                None,
            )
            .unwrap();
        assert_eq!(plan.deferred_count, 2);
        assert_eq!(plan.install_count, 0);
        // Auto-install with clean conditions installs both,
        // security first.
        let auto = AutoUpdatePolicy {
            mode: AutoUpdateMode::AutoInstall,
            ..AutoUpdatePolicy::default()
        };
        let plan = api
            .schedule_plan(
                &auto,
                &pending,
                &DeviceConditions::default(),
                1_700_100_000,
                -300,
                Some(1_000),
            )
            .unwrap();
        assert_eq!(plan.install_count, 2);
        assert_eq!(plan.decisions[0].app_id, "crabby-files");
        assert_eq!(plan.decisions[0].action, UpdateAction::InstallNow);
        assert_eq!(plan.planned_download_bytes, 3_000);
        assert_eq!(plan.estimated_seconds, Some(3));
        assert!(api
            .actions()
            .iter()
            .any(|a| a.name == "schedule_plan" && a.allowed));
        assert_eq!(
            api.audit()
                .iter()
                .filter(|e| e.action == "schedule_plan")
                .count(),
            2
        );
        // Bounds are refused, not truncated; read gate applies.
        let many: Vec<PendingUpdate> = (0..=crate::schedule::MAX_PENDING_UPDATES)
            .map(|i| PendingUpdate {
                app_id: format!("app-{i}"),
                ..pending[0].clone()
            })
            .collect();
        assert!(api
            .schedule_plan(&auto, &many, &DeviceConditions::default(), 0, 0, None)
            .is_err());
        assert!(api
            .schedule_plan(&auto, &pending, &DeviceConditions::default(), 0, 9999, None)
            .is_err());
        let mut blind = AgentApi::new(
            None,
            "stable",
            AgentPermissions {
                can_read: false,
                ..AgentPermissions::default()
            },
        );
        assert!(blind
            .schedule_plan(&auto, &pending, &DeviceConditions::default(), 0, 0, None)
            .is_err());
    }

    #[test]
    fn leap6_resolve_plan_uses_only_verified_manifest() {
        use crate::deps::Dependency;
        let dir = std::env::temp_dir().join(format!(
            "crabby-store-agent-resolve-test-{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&dir);
        let pubkey = foundation::verify::ed25519_public_key(&SEED);
        let mut api = AgentApi::new(
            Some(pubkey),
            "stable",
            AgentPermissions {
                can_read: true,
                can_control: true,
                require_confirmation: true,
            },
        );
        let relations = vec![AppRelations {
            app_id: "com.crabbyfiles.files".into(),
            depends_on: vec![Dependency {
                app_id: "com.crabbyfiles.store".into(),
                min_version: Some(crate::Version::parse("0.9.0").unwrap()),
            }],
            conflicts_with: Vec::new(),
        }];
        let requested = vec!["com.crabbyfiles.files".to_string()];
        // No verified manifest: explicit blocker, nothing invented.
        let plan = api.resolve_plan(&requested, &relations, 100).unwrap();
        assert!(!plan.can_proceed());
        assert!(
            plan.blockers[0].contains("no verified manifest"),
            "{:?}",
            plan.blockers
        );
        // Verified manifest + satisfied installed dependency:
        // dependency first (already satisfied), then the install.
        api.store.set_installed(
            "com.crabbyfiles.store",
            crate::Version::parse("1.0.0").unwrap(),
        );
        let good = manifest_file(&dir, "2026-12-16T00:00:00Z", "stable");
        api.load_manifest(&good, true, 1_797_379_200 + 300).unwrap();
        let plan = api
            .resolve_plan(&requested, &relations, 1_797_379_200 + 301)
            .unwrap();
        assert!(plan.can_proceed(), "{:?}", plan.blockers);
        let ids: Vec<&str> = plan.ordered.iter().map(|a| a.app_id.as_str()).collect();
        assert_eq!(ids, vec!["com.crabbyfiles.store", "com.crabbyfiles.files"]);
        assert_eq!(
            plan.ordered[0].action,
            crate::ResolveAction::AlreadySatisfied
        );
        assert_eq!(plan.total_download_bytes, ARTIFACT.len() as u64);
        // Conflict with an installed app blocks; never proposes
        // removing it.
        let conflicting = vec![AppRelations {
            app_id: "com.crabbyfiles.files".into(),
            depends_on: Vec::new(),
            conflicts_with: vec!["com.crabbyfiles.store".into()],
        }];
        let plan = api
            .resolve_plan(&requested, &conflicting, 1_797_379_200 + 302)
            .unwrap();
        assert!(!plan.can_proceed());
        assert!(
            plan.blockers
                .iter()
                .any(|b| b.contains("conflicts with installed")),
            "{:?}",
            plan.blockers
        );
        // Registered read-only, audited, bounds refused.
        assert!(api
            .actions()
            .iter()
            .any(|a| a.name == "resolve_plan" && a.allowed && !a.requires_confirmation));
        assert_eq!(
            api.audit()
                .iter()
                .filter(|e| e.action == "resolve_plan")
                .count(),
            3
        );
        let many: Vec<String> = (0..=crate::deps::MAX_RESOLVE_APPS)
            .map(|i| format!("app-{i}"))
            .collect();
        assert!(api.resolve_plan(&many, &[], 1).is_err());
        let mut blind = AgentApi::new(
            None,
            "stable",
            AgentPermissions {
                can_read: false,
                ..AgentPermissions::default()
            },
        );
        assert!(blind.resolve_plan(&requested, &relations, 1).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn leap8_signed_relations_apply_without_caller_and_gate_install() {
        let dir = std::env::temp_dir().join(format!(
            "crabby-store-agent-signed-deps-test-{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&dir);
        let pubkey = foundation::verify::ed25519_public_key(&SEED);
        let mut api = AgentApi::new(
            Some(pubkey),
            "stable",
            AgentPermissions {
                can_read: true,
                can_control: true,
                require_confirmation: true,
            },
        );
        // Manifest whose files entry carries a signed dependency
        // on the store app; the caller declares nothing.
        let manifest = Manifest {
            channel: "stable".into(),
            generated_at: "2026-12-16T00:00:00Z".into(),
            expires_at: None,
            rollout_percent: None,
            entries: vec![ManifestEntry {
                app_id: "com.crabbyfiles.files".into(),
                version: Version::parse("0.1.4").unwrap(),
                size_bytes: ARTIFACT.len() as u64,
                sha256_hex: crate::hex_encode(&foundation::crypto::sha256(ARTIFACT)),
                url: "https://crabbyfiles.com/releases/crabbyfiles-0.1.4.zip".into(),
                release_notes: String::new(),
                deltas: Vec::new(),
                security_floor: None,
                revoked: Vec::new(),
                depends_on: vec![crate::deps::Dependency {
                    app_id: "com.crabbyfiles.store".into(),
                    min_version: Some(Version::parse("0.9.0").unwrap()),
                }],
                conflicts_with: Vec::new(),
                range_relations: Vec::new(),
            }],
        };
        let signed = crate::SignedManifest::sign(manifest, &SEED).unwrap();
        let path = dir.join("signed-deps-manifest.txt");
        std::fs::write(&path, signed.to_text()).unwrap();
        let now = 1_797_379_200 + 300;
        api.load_manifest(&path, true, now).unwrap();

        // Resolve with zero caller relations still sees the
        // signed dependency and blocks while it is missing.
        let requested = vec!["com.crabbyfiles.files".to_string()];
        let plan = api.resolve_plan(&requested, &[], now + 1).unwrap();
        assert!(!plan.can_proceed(), "{:?}", plan.blockers);
        assert!(
            plan.blockers
                .iter()
                .any(|b| b.contains("com.crabbyfiles.store")),
            "{:?}",
            plan.blockers
        );
        // Install plan and install itself refuse the same way.
        let view = api.install_plan("com.crabbyfiles.files", now + 2).unwrap();
        assert!(!view.can_proceed_real);
        assert!(
            view.blockers
                .iter()
                .any(|b| b.contains("requires com.crabbyfiles.store v0.9.0")),
            "{:?}",
            view.blockers
        );
        let err = api
            .install("com.crabbyfiles.files", ARTIFACT, true, now + 3)
            .unwrap_err();
        assert!(err.contains("requires com.crabbyfiles.store"), "{err}");

        // Once the dependency is installed at a satisfying
        // version, resolve orders it first and install proceeds.
        api.store
            .set_installed("com.crabbyfiles.store", Version::parse("1.0.0").unwrap());
        let plan = api.resolve_plan(&requested, &[], now + 4).unwrap();
        assert!(plan.can_proceed(), "{:?}", plan.blockers);
        let ids: Vec<&str> = plan.ordered.iter().map(|a| a.app_id.as_str()).collect();
        assert_eq!(ids, vec!["com.crabbyfiles.store", "com.crabbyfiles.files"]);
        api.install("com.crabbyfiles.files", ARTIFACT, true, now + 5)
            .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn leap10_update_plan_switch_and_rollback_verbs() {
        let dir = std::env::temp_dir().join(format!(
            "crabby-store-agent-leap10-test-{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&dir);
        let pubkey = foundation::verify::ed25519_public_key(&SEED);
        let mut api = AgentApi::new(
            Some(pubkey),
            "stable",
            AgentPermissions {
                can_read: true,
                can_control: true,
                require_confirmation: true,
            },
        );
        api.store
            .set_installed("com.crabbyfiles.files", Version::parse("0.1.3").unwrap());
        let policy = UpdatePolicy::default();
        // No verified manifest: blocker, no simulated plan;
        // rollback refuses unsigned targets.
        let plan = api.update_plan(&policy, &[], 100).unwrap();
        assert!(!plan.can_proceed() && plan.steps.is_empty());
        assert!(plan.blockers[0].contains("no verified manifest"));
        let err = api
            .rollback_preview(
                "com.crabbyfiles.files",
                "0.1.2",
                MigrationFlags::default(),
                true,
                true,
                100,
            )
            .unwrap_err();
        assert!(err.contains("unsigned"), "{err}");

        let good = manifest_file(&dir, "2026-12-16T00:00:00Z", "stable");
        api.load_manifest(&good, true, 1_797_379_200 + 300).unwrap();
        let plan = api.update_plan(&policy, &[], 1_797_379_200 + 301).unwrap();
        assert!(plan.can_proceed(), "{:?}", plan.blockers);
        assert_eq!(plan.steps.len(), 1);
        assert_eq!(plan.steps[0].to_version, Version::parse("0.1.4").unwrap());
        assert!(crate::verify_update_confirmation(
            &plan,
            &plan.confirmation_fingerprint
        ));

        // Stable -> beta: more frequent offers, no downgrade,
        // target latest unknown (verified manifest is stable).
        let report = api
            .channel_switch_impact("beta", 1_797_379_200 + 302)
            .unwrap();
        assert_eq!(report.more_frequent, 1);
        assert!(report.blockers.is_empty());
        assert!(api.channel_switch_impact("../beta", 0).is_err());

        // Rollback preview onto the signed 0.1.4 from 0.1.5.
        api.store
            .set_installed("com.crabbyfiles.files", Version::parse("0.1.5").unwrap());
        let err = api
            .rollback_preview(
                "com.crabbyfiles.files",
                "0.1.4",
                MigrationFlags::default(),
                false,
                true,
                1_797_379_200 + 303,
            )
            .unwrap_err();
        assert!(err.contains("confirmation"), "{err}");
        let preview = api
            .rollback_preview(
                "com.crabbyfiles.files",
                "0.1.4",
                MigrationFlags::default(),
                true,
                true,
                1_797_379_200 + 304,
            )
            .unwrap();
        assert!(!preview.target_retained);
        assert!(crate::verify_rollback_confirmation(
            &preview,
            &preview.confirmation_fingerprint
        ));
        // Preview changed no state.
        assert_eq!(
            api.installed().unwrap(),
            vec![("com.crabbyfiles.files".to_string(), "0.1.5".to_string())]
        );
        for name in ["update_plan", "channel_switch_impact", "rollback_preview"] {
            assert!(
                api.actions()
                    .iter()
                    .any(|a| a.name == name && a.allowed && !a.requires_confirmation),
                "{name}"
            );
            assert!(
                api.audit().iter().any(|e| e.action == name),
                "{name} audited"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn leap12_entitlement_and_channel_resolution_verbs() {
        use crate::entitlement::{
            ChannelOffer, Entitlement, EntitlementPolicy, EntitlementState, UpdateAccessInput,
        };
        let mut api = AgentApi::new(None, "stable", AgentPermissions::default());
        api.store
            .set_installed("com.crabbyfiles.files", Version::parse("1.0.0").unwrap());
        // Downgrade/same-version offers never resolve as updates.
        let offers = vec![
            ChannelOffer::new(Channel::Stable, Version::parse("0.9.0").unwrap()),
            ChannelOffer::new(Channel::Beta, Version::parse("2.0.0").unwrap()),
        ];
        assert!(matches!(
            api.channel_resolution_plan("com.crabbyfiles.files", &offers, 100)
                .unwrap(),
            ChannelResolution::ChannelMismatch { .. }
        ));
        let input = UpdateAccessInput {
            app_id: "com.crabbyfiles.files".into(),
            install_id: String::new(),
            installed: Some(Version::parse("1.0.0").unwrap()),
            device_channel: Channel::Stable,
            offers: vec![ChannelOffer::new(
                Channel::Stable,
                Version::parse("1.1.0").unwrap(),
            )],
            entitlement: Entitlement::new("com.crabbyfiles.files", EntitlementState::Owned),
            policy: EntitlementPolicy::default(),
            now_unix: 1_800_000_000,
        };
        assert!(api
            .entitlement_update_plan(&input, 101)
            .unwrap()
            .decision
            .is_offer());
        let mut refunded = input.clone();
        refunded.entitlement.state = EntitlementState::Refunded;
        assert!(!api
            .entitlement_update_plan(&refunded, 102)
            .unwrap()
            .decision
            .is_offer());
        for name in ["channel_resolution_plan", "entitlement_update_plan"] {
            assert!(
                api.actions()
                    .iter()
                    .any(|a| a.name == name && a.allowed && !a.requires_confirmation),
                "{name}"
            );
            assert!(api.audit().iter().any(|e| e.action == name), "{name}");
        }
        let mut blind = AgentApi::new(
            None,
            "stable",
            AgentPermissions {
                can_read: false,
                ..AgentPermissions::default()
            },
        );
        assert!(blind
            .channel_resolution_plan("com.crabbyfiles.files", &offers, 1)
            .is_err());
        assert!(blind.entitlement_update_plan(&input, 1).is_err());
    }

    #[test]
    fn offline_bundle_plan_without_manifest_blocks_honestly() {
        let mut api = AgentApi::new(None, "stable", AgentPermissions::default());
        let plan = api
            .offline_bundle_plan(
                &["com.crabbyfiles.files".to_string()],
                &[],
                &BundlePolicy::default(),
                1_700_000_000,
            )
            .unwrap();
        assert!(!plan.can_proceed());
        assert!(plan
            .blockers
            .iter()
            .any(|b| b.describe().contains("no verified manifest")));
        assert!(api
            .actions()
            .iter()
            .any(|a| a.name == "offline_bundle_plan" && a.allowed));
        let mut blind = AgentApi::new(
            None,
            "stable",
            AgentPermissions {
                can_read: false,
                ..AgentPermissions::default()
            },
        );
        assert!(blind
            .offline_bundle_plan(&[], &[], &BundlePolicy::default(), 1)
            .is_err());
    }

    #[test]
    fn leap21_install_batch_preflights_and_installs_in_order() {
        let dir = std::env::temp_dir().join(format!(
            "crabby-store-agent-batch-test-{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&dir);
        let pubkey = foundation::verify::ed25519_public_key(&SEED);
        let perms = AgentPermissions {
            can_read: true,
            can_control: true,
            require_confirmation: true,
        };
        let store_bytes: &[u8] = b"store-artifact-bytes-v1";
        let files_bytes: &[u8] = b"files-artifact-bytes-v1";
        let office_bytes: &[u8] = b"office-artifact-bytes-1";
        let entry = |app_id: &str, bytes: &[u8]| ManifestEntry {
            app_id: app_id.into(),
            version: Version::parse("1.0.0").unwrap(),
            size_bytes: bytes.len() as u64,
            sha256_hex: crate::hex_encode(&foundation::crypto::sha256(bytes)),
            url: format!("https://crabbyfiles.com/releases/{app_id}-1.0.0.zip"),
            release_notes: String::new(),
            deltas: Vec::new(),
            security_floor: None,
            revoked: Vec::new(),
            depends_on: Vec::new(),
            conflicts_with: Vec::new(),
            range_relations: Vec::new(),
        };
        let mut files = entry("com.crabbyfiles.files", files_bytes);
        files.depends_on = vec![crate::deps::Dependency {
            app_id: "com.crabbyfiles.store".into(),
            min_version: Some(Version::parse("0.9.0").unwrap()),
        }];
        files.range_relations = vec![crate::version_range::SignedRangeRelation::new(
            "com.crabbyfiles.office",
            crate::version_range::RelationKind::Recommended,
            ">=1.0.0",
        )
        .unwrap()];
        let manifest = Manifest {
            channel: "stable".into(),
            generated_at: "2026-12-16T00:00:00Z".into(),
            expires_at: None,
            rollout_percent: None,
            entries: vec![
                entry("com.crabbyfiles.store", store_bytes),
                files,
                entry("com.crabbyfiles.office", office_bytes),
            ],
        };
        let signed = SignedManifest::sign(manifest, &SEED).unwrap();
        let path = dir.join("batch-manifest.txt");
        std::fs::write(&path, signed.to_text()).unwrap();
        let now = 1_797_379_200 + 300;
        let requested = vec!["com.crabbyfiles.files".to_string()];
        let artifacts = vec![
            ("com.crabbyfiles.files".to_string(), files_bytes.to_vec()),
            ("com.crabbyfiles.store".to_string(), store_bytes.to_vec()),
            ("com.crabbyfiles.office".to_string(), office_bytes.to_vec()),
        ];

        // Bad artifact late in the order: preflight refuses
        // the whole batch, nothing installs.
        let mut api = AgentApi::new(Some(pubkey), "stable", perms);
        api.load_manifest(&path, true, now).unwrap();
        let mut bad = artifacts.clone();
        bad[2].1 = b"tampered-office-bytes!!".to_vec();
        let err = api
            .install_batch(
                &requested,
                &[],
                &[],
                &OptionalPolicy::new(),
                &bad,
                true,
                now + 1,
            )
            .unwrap_err();
        assert!(err.contains("nothing installed"), "{err}");
        for id in [
            "com.crabbyfiles.store",
            "com.crabbyfiles.files",
            "com.crabbyfiles.office",
        ] {
            assert_eq!(api.store.state(id), InstallState::NotInstalled, "{id}");
        }
        // Missing + extra + duplicate artifacts refuse too.
        assert!(api
            .install_batch(
                &requested,
                &[],
                &[],
                &OptionalPolicy::new(),
                &artifacts[..2],
                true,
                now + 2
            )
            .is_err());
        let mut extra = artifacts.clone();
        extra.push(("com.crabbyfiles.notes".into(), b"x".to_vec()));
        assert!(api
            .install_batch(
                &requested,
                &[],
                &[],
                &OptionalPolicy::new(),
                &extra,
                true,
                now + 3
            )
            .is_err());
        // Unconfirmed refuses.
        assert!(api
            .install_batch(
                &requested,
                &[],
                &[],
                &OptionalPolicy::new(),
                &artifacts,
                false,
                now + 4
            )
            .is_err());

        // Good batch: dependency + recommended + requested,
        // dependencies first.
        let report = api
            .install_batch(
                &requested,
                &[],
                &[],
                &OptionalPolicy::new(),
                &artifacts,
                true,
                now + 5,
            )
            .unwrap();
        let ids: Vec<&str> = report.installed.iter().map(|(id, _)| id.as_str()).collect();
        assert_eq!(ids.len(), 3, "{}", report.summary());
        assert!(
            ids.iter().position(|id| *id == "com.crabbyfiles.store")
                < ids.iter().position(|id| *id == "com.crabbyfiles.files"),
            "{ids:?}"
        );
        assert_eq!(
            report.total_bytes,
            (store_bytes.len() + files_bytes.len() + office_bytes.len()) as u64
        );
        for id in ids {
            assert_eq!(
                api.store
                    .state(id)
                    .installed_version()
                    .map(|v| v.to_string()),
                Some("1.0.0".into())
            );
        }
        assert!(api
            .actions()
            .iter()
            .any(|a| a.name == "install_batch" && a.allowed));
        assert!(api
            .audit()
            .iter()
            .any(|e| e.action == "install_batch" && e.ok));

        // Re-running the batch: everything already satisfied
        // at the offered version resolves as satisfied or
        // blocks honestly, never reinstalls.
        let again = api.install_batch(
            &requested,
            &[],
            &[],
            &OptionalPolicy::new(),
            &[],
            true,
            now + 6,
        );
        match again {
            Ok(report) => assert!(report.installed.is_empty(), "{}", report.summary()),
            Err(e) => assert!(!e.is_empty()),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn leap22_uninstall_plan_and_batch() {
        let mut api = AgentApi::new(
            None,
            "stable",
            AgentPermissions {
                can_read: true,
                can_control: true,
                require_confirmation: true,
            },
        );
        api.store
            .set_installed("com.crabbyfiles.files", Version::parse("1.0.0").unwrap());
        api.store
            .set_installed("com.crabbyfiles.store", Version::parse("1.0.0").unwrap());
        let relations = vec![AppRelations {
            app_id: "com.crabbyfiles.files".into(),
            depends_on: vec![crate::Dependency {
                app_id: "com.crabbyfiles.store".into(),
                min_version: None,
            }],
            conflicts_with: Vec::new(),
        }];
        // Plan blocks without cascade; nothing removed.
        let plan = api
            .uninstall_plan(
                &["com.crabbyfiles.store".into()],
                &relations,
                &[],
                &UninstallPolicy::default(),
                100,
            )
            .unwrap();
        assert!(!plan.can_proceed());
        // Batch with the same policy refuses, removes nothing.
        let err = api
            .uninstall_batch(
                &["com.crabbyfiles.store".into()],
                &relations,
                &[],
                &UninstallPolicy::default(),
                true,
                101,
            )
            .unwrap_err();
        assert!(err.contains("requires"), "{err}");
        assert_eq!(api.installed().unwrap().len(), 2);
        // Confirmation gate.
        assert!(api
            .uninstall_batch(
                &["com.crabbyfiles.store".into()],
                &relations,
                &[],
                &UninstallPolicy {
                    cascade_dependents: true,
                    remove_orphans: false,
                },
                false,
                102,
            )
            .is_err());
        // Cascade batch: dependent first, then the dependency.
        let report = api
            .uninstall_batch(
                &["com.crabbyfiles.store".into()],
                &relations,
                &[],
                &UninstallPolicy {
                    cascade_dependents: true,
                    remove_orphans: false,
                },
                true,
                103,
            )
            .unwrap();
        assert_eq!(
            report.removed,
            vec![
                ("com.crabbyfiles.files".to_string(), "1.0.0".to_string()),
                ("com.crabbyfiles.store".to_string(), "1.0.0".to_string()),
            ]
        );
        assert!(api.installed().unwrap().is_empty());
        for name in ["uninstall_plan", "uninstall_batch"] {
            assert!(
                api.actions().iter().any(|a| a.name == name && a.allowed),
                "{name}"
            );
            assert!(
                api.audit().iter().any(|e| e.action == name),
                "{name} audited"
            );
        }
    }

    #[test]
    fn leap25_on_disk_batch_verbs_need_home_and_sync_state() {
        let dir = std::env::temp_dir().join(format!(
            "crabby-store-agent-ondisk-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let home = dir.join("home");
        let pubkey = foundation::verify::ed25519_public_key(&SEED);
        let perms = AgentPermissions {
            can_read: true,
            can_control: true,
            require_confirmation: true,
        };
        let now = 1_797_379_200 + 300;
        let requested = vec!["com.crabbyfiles.files".to_string()];
        let artifact_path = dir.join("files.zip");
        std::fs::write(&artifact_path, ARTIFACT).unwrap();
        let artifacts = vec![("com.crabbyfiles.files".to_string(), artifact_path)];

        // No home: every on-disk verb refuses, actions say why.
        let mut api = AgentApi::new(Some(pubkey), "stable", perms);
        let manifest = manifest_file(&dir, "2026-12-16T00:00:00Z", "stable");
        api.load_manifest(&manifest, true, now).unwrap();
        let err = api
            .install_batch_on_disk(
                &requested,
                &[],
                &[],
                &OptionalPolicy::new(),
                &artifacts,
                true,
                now + 1,
            )
            .unwrap_err();
        assert!(err.contains("no store home"), "{err}");
        assert!(api.recover_install_batch_on_disk(true, now + 1).is_err());
        assert!(api.recover_uninstalls_on_disk(true, now + 1).is_err());
        let action = api
            .actions()
            .into_iter()
            .find(|a| a.name == "install_batch_on_disk")
            .unwrap();
        assert!(!action.allowed && action.reason.contains("no store home"));

        // With a home: unconfirmed refuses; confirmed installs
        // on disk and syncs the in-memory state machine.
        let mut api = AgentApi::new(Some(pubkey), "stable", perms).with_store_home(&home);
        assert!(api.has_store_home());
        api.load_manifest(&manifest, true, now).unwrap();
        assert!(api
            .install_batch_on_disk(
                &requested,
                &[],
                &[],
                &OptionalPolicy::new(),
                &artifacts,
                false,
                now + 2,
            )
            .is_err());
        let report = api
            .install_batch_on_disk(
                &requested,
                &[],
                &[],
                &OptionalPolicy::new(),
                &artifacts,
                true,
                now + 3,
            )
            .unwrap();
        assert_eq!(report.installed.len(), 1, "{}", report.summary());
        assert_eq!(
            api.store
                .state("com.crabbyfiles.files")
                .installed_version()
                .map(|v| v.to_string()),
            Some("0.1.4".into())
        );
        assert!(load_state(&home).unwrap().unwrap().installed.len() == 1);
        // Recovery with no journal: clean no-op reports.
        assert!(api
            .recover_install_batch_on_disk(true, now + 4)
            .unwrap()
            .installed
            .is_empty());
        assert!(api
            .recover_uninstalls_on_disk(true, now + 4)
            .unwrap()
            .removed
            .is_empty());
        // On-disk uninstall removes and syncs.
        let report = api
            .uninstall_batch_on_disk(
                &requested,
                &[],
                &[],
                &UninstallPolicy::default(),
                true,
                now + 5,
            )
            .unwrap();
        assert_eq!(report.removed.len(), 1, "{}", report.summary());
        assert_eq!(
            api.store.state("com.crabbyfiles.files"),
            InstallState::NotInstalled
        );
        for name in [
            "install_batch_on_disk",
            "recover_install_batch_on_disk",
            "uninstall_batch_on_disk",
            "recover_uninstalls_on_disk",
        ] {
            assert!(
                api.audit().iter().any(|e| e.action == name && e.ok),
                "{name} audited ok"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn leap26_on_disk_batch_install_refuses_partial_wave() {
        let dir = std::env::temp_dir().join(format!(
            "crabby-store-agent-ondisk-wave-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let manifest = Manifest {
            channel: "stable".into(),
            generated_at: "2026-12-16T00:00:00Z".into(),
            expires_at: None,
            rollout_percent: Some(65),
            entries: vec![ManifestEntry {
                app_id: "com.crabbyfiles.files".into(),
                version: Version::parse("0.1.4").unwrap(),
                size_bytes: ARTIFACT.len() as u64,
                sha256_hex: crate::hex_encode(&foundation::crypto::sha256(ARTIFACT)),
                url: "https://crabbyfiles.com/releases/crabbyfiles-0.1.4.zip".into(),
                release_notes: "Staged".into(),
                deltas: Vec::new(),
                security_floor: None,
                revoked: Vec::new(),
                depends_on: Vec::new(),
                conflicts_with: Vec::new(),
                range_relations: Vec::new(),
            }],
        };
        let signed = SignedManifest::sign(manifest, &SEED).unwrap();
        let path = dir.join("manifest-staged.txt");
        std::fs::write(&path, signed.to_text()).unwrap();
        let pubkey = foundation::verify::ed25519_public_key(&SEED);
        let mut api = AgentApi::new(
            Some(pubkey),
            "stable",
            AgentPermissions {
                can_read: true,
                can_control: true,
                require_confirmation: true,
            },
        )
        .with_store_home(dir.clone());
        let now = 1_797_379_200 + 300;
        api.load_manifest(&path, true, now).unwrap();
        let artifact = dir.join("artifact.bin");
        std::fs::write(&artifact, ARTIFACT).unwrap();
        let err = api
            .install_batch_on_disk(
                &["com.crabbyfiles.files".to_string()],
                &[],
                &[],
                &OptionalPolicy::new(),
                &[("com.crabbyfiles.files".to_string(), artifact)],
                true,
                now + 1,
            )
            .unwrap_err();
        assert!(err.contains("partial staged-rollout wave"), "{err}");
        assert!(!dir.join("install").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn leap31_library_audit_reclaim_facade_gates() {
        let dir =
            std::env::temp_dir().join(format!("crabby-store-agent-library-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let perms = AgentPermissions {
            can_read: true,
            can_control: true,
            require_confirmation: true,
        };
        // No home: both refuse honestly.
        let mut api = AgentApi::new(None, "stable", perms);
        assert!(api
            .library_audit(100)
            .unwrap_err()
            .contains("no store home"));
        assert!(api
            .reclaim_library(true, None, 100)
            .unwrap_err()
            .contains("no store home"));
        // Empty home audits clean; reclaim is a no-op.
        let mut api = AgentApi::new(None, "stable", perms).with_store_home(dir.clone());
        let view = api.library_audit(100).unwrap();
        assert_eq!(view.findings_total, 0);
        assert_eq!(view.reclaimable_bytes, 0);
        assert!(!view.manifest_checked);
        // Unconfirmed reclaim refuses; expected-bytes mismatch
        // refuses (approval cannot launder a changed set).
        assert!(api.reclaim_library(false, None, 101).is_err());
        assert!(api
            .reclaim_library(true, Some(999), 102)
            .unwrap_err()
            .contains("changed since approval"));
        let report = api.reclaim_library(true, Some(0), 103).unwrap();
        assert!(report.removed.is_empty());
        // Malformed state refuses both verbs.
        std::fs::write(dir.join("store-state.txt"), "bogus\n").unwrap();
        assert!(api.library_audit(104).unwrap_err().contains("malformed"));
        assert!(api
            .reclaim_library(true, None, 105)
            .unwrap_err()
            .contains("malformed"));
        // Catalog advertises both with honest availability.
        let names: Vec<&str> = api.actions().iter().map(|a| a.name).collect();
        assert!(names.contains(&"library_audit"));
        assert!(names.contains(&"reclaim_library"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn storage_measure_and_clear_cache_verbs_gate_and_work() {
        let dir = std::env::temp_dir().join(format!(
            "crabby-store-agent-storage-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let cache = dir.join("app-storage/com.crabbyfiles.notes/cache");
        let data = dir.join("app-storage/com.crabbyfiles.notes/data");
        std::fs::create_dir_all(&cache).unwrap();
        std::fs::create_dir_all(&data).unwrap();
        std::fs::write(cache.join("a.bin"), vec![b'x'; 64]).unwrap();
        std::fs::write(data.join("state.txt"), b"keep").unwrap();
        let perms = AgentPermissions {
            can_read: true,
            can_control: true,
            require_confirmation: true,
        };
        let mut api = AgentApi::new(None, "stable", perms).with_store_home(dir.clone());
        // Unconfirmed measure/clear refuse, nothing changes.
        assert!(api
            .storage_measure("com.crabbyfiles.notes", false, 10)
            .is_err());
        assert!(api
            .storage_clear_cache("com.crabbyfiles.notes", false, 11)
            .is_err());
        assert!(cache.join("a.bin").exists());
        let lines = api
            .storage_measure("com.crabbyfiles.notes", true, 12)
            .unwrap();
        assert!(lines[0].contains("measured live"), "{lines:?}");
        assert!(lines.iter().any(|l| l.contains("cache: 64 B")), "{lines:?}");
        let plan = api
            .storage_clear_cache_plan("com.crabbyfiles.notes", true, 13)
            .unwrap();
        assert!(plan.iter().any(|l| l.contains("64 B")), "{plan:?}");
        assert!(cache.join("a.bin").exists(), "planning deletes nothing");
        let cleared = api
            .storage_clear_cache("com.crabbyfiles.notes", true, 14)
            .unwrap();
        assert!(cleared[0].contains("64 B removed"), "{cleared:?}");
        assert!(!cache.join("a.bin").exists());
        assert_eq!(std::fs::read(data.join("state.txt")).unwrap(), b"keep");
        // Snapshot re-measured: cache now recorded as 0.
        let listed = api.storage_usage_list("com.crabbyfiles.notes", 15).unwrap();
        assert!(
            listed.iter().any(|l| l.contains("cache: 0 B")),
            "{listed:?}"
        );
        let names: Vec<&str> = api.actions().iter().map(|a| a.name).collect();
        assert!(names.contains(&"storage_measure"));
        assert!(names.contains(&"storage_clear_cache"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
