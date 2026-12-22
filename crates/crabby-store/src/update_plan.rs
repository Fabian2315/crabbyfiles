//! Leap-10: unified update plan, detailed rollback planner, and
//! channel-switch impact report.
//!
//! The pieces already existed separately and are reused, not
//! duplicated: channel acceptance / pin / skip / hold / staged
//! rollout / revocation policy in [`crate::channels`], signed
//! `depends:`/`conflicts:` resolution in [`crate::deps`]
//! (Leap-8), and the downgrade refusal inside
//! [`crate::check_updates`]. What was missing is the surface that
//! composes them into one answer a UI or agent can show and bind
//! a confirmation to:
//!
//! - `build_update_plan`: every installed app against one
//!   (already signature-verified) manifest — offers with their
//!   policy decision, downgrade/same-version entries named by the
//!   downgrade guard instead of silently ignored, the
//!   depends/conflicts gate run over exactly the offers that
//!   policy lets through, dependency pulls ordered first, totals,
//!   blockers, and a confirmation fingerprint over the whole
//!   plan so an approval cannot be replayed onto a different plan.
//! - `plan_rollback_detailed`: `channels::plan_rollback`
//!   plus previous-version retention (what to keep/prune so a
//!   rollback target survives), data-migration safety flags
//!   (forward-migrated schema, backup taken, downgrade-migration
//!   support known/unknown/unsupported), and a confirmation
//!   fingerprint binding all of it.
//! - `channel_switch_report`: the multi-app impact of moving
//!   this device between channels (stable/beta/nightly/custom),
//!   built on [`crate::channels::assess_channel_switch`]; a
//!   switch never plans a downgrade.
//!
//! Pure planning over already-verified data: nothing here
//! fetches, downloads, installs, signs, or transmits anything.
//! Rollout bucketing is local and deterministic; the device id
//! is only hashed locally and never leaves the device (no
//! telemetry).

use std::collections::BTreeMap;

use crate::channels::{
    assess_channel_switch, evaluate_offer, plan_rollback, rollout_bucket, Channel, ChannelSwitch,
    OfferDecision, RollbackPlan, RollbackRefusal, UpdatePolicy, VersionHistory,
};
use crate::deps::{merge_relations, relations_from_manifest, resolve_install_full, AppRelations};
use crate::version_range::{ranged_relations_from_manifest, OptionalPolicy};
use crate::{check_updates, hex_encode, Manifest, UpdateOffer, Version};

// ------------------------------------------------------- version relation

/// How a candidate version relates to the installed one,
/// including which component moved. This is the explicit,
/// explainable form of the comparison [`crate::check_updates`]
/// applies silently (only strictly-newer, non-revoked entries
/// become offers).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VersionRelation {
    Upgrade { step: VersionStep },
    SameVersion,
    Downgrade { step: VersionStep },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VersionStep {
    Major,
    Minor,
    Patch,
    /// Numeric parts equal; only the prerelease tag moved
    /// (e.g. `1.0.0-rc1` -> `1.0.0`, or `1.0.0-rc1` -> `1.0.0-rc2`).
    Prerelease,
}

impl VersionStep {
    pub fn label(self) -> &'static str {
        match self {
            VersionStep::Major => "major",
            VersionStep::Minor => "minor",
            VersionStep::Patch => "patch",
            VersionStep::Prerelease => "prerelease",
        }
    }
}

fn step_between(a: &Version, b: &Version) -> VersionStep {
    if a.parts[0] != b.parts[0] {
        VersionStep::Major
    } else if a.parts[1] != b.parts[1] {
        VersionStep::Minor
    } else if a.parts[2] != b.parts[2] {
        VersionStep::Patch
    } else {
        VersionStep::Prerelease
    }
}

pub fn compare_versions(installed: &Version, candidate: &Version) -> VersionRelation {
    use std::cmp::Ordering::*;
    match candidate.cmp(installed) {
        Greater => VersionRelation::Upgrade {
            step: step_between(installed, candidate),
        },
        Equal => VersionRelation::SameVersion,
        Less => VersionRelation::Downgrade {
            step: step_between(installed, candidate),
        },
    }
}

/// Verdict of the downgrade guard for putting `candidate` over
/// `installed` outside the update path. A downgrade is only
/// ever allowed as an explicitly confirmed rollback (which must
/// additionally pass [`plan_rollback_detailed`]); it is never
/// an update, whatever channel the candidate came from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DowngradeGuard {
    AllowedUpgrade,
    /// Same version: a reinstall, not an update; callers must
    /// not present it as one.
    SameVersionReinstall,
    RefusedDowngrade {
        installed: Version,
        candidate: Version,
    },
    AllowedExplicitRollback {
        installed: Version,
        candidate: Version,
    },
}

impl DowngradeGuard {
    pub fn label(&self) -> String {
        match self {
            DowngradeGuard::AllowedUpgrade => "upgrade".into(),
            DowngradeGuard::SameVersionReinstall => {
                "same version (reinstall, not an update)".into()
            }
            DowngradeGuard::RefusedDowngrade {
                installed,
                candidate,
            } => format!(
                "downgrade refused: v{candidate} is older than installed v{installed}; \
                 downgrades only happen as an explicitly confirmed rollback"
            ),
            DowngradeGuard::AllowedExplicitRollback {
                installed,
                candidate,
            } => format!("explicit rollback v{installed} -> v{candidate}"),
        }
    }
}

pub fn downgrade_guard(
    installed: &Version,
    candidate: &Version,
    explicit_rollback_confirmed: bool,
) -> DowngradeGuard {
    match compare_versions(installed, candidate) {
        VersionRelation::Upgrade { .. } => DowngradeGuard::AllowedUpgrade,
        VersionRelation::SameVersion => DowngradeGuard::SameVersionReinstall,
        VersionRelation::Downgrade { .. } if explicit_rollback_confirmed => {
            DowngradeGuard::AllowedExplicitRollback {
                installed: installed.clone(),
                candidate: candidate.clone(),
            }
        }
        VersionRelation::Downgrade { .. } => DowngradeGuard::RefusedDowngrade {
            installed: installed.clone(),
            candidate: candidate.clone(),
        },
    }
}

// ------------------------------------------------------------ rollout wave

/// One device's place in a staged-rollout wave. Deterministic
/// and local: the same (app, device) pair always lands in the
/// same bucket, inclusion is monotone in the wave percent (in
/// at 10% implies in at every larger wave), and nothing is
/// reported anywhere.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RolloutWave {
    /// 0..100, or `None` when no device id is configured and
    /// the wave is partial (fail closed, see `included`).
    pub bucket: Option<u8>,
    pub percent: u8,
    pub included: bool,
    /// True when inclusion was refused because a partial wave
    /// cannot be evaluated without a device id; staging is
    /// never silently bypassed.
    pub fail_closed_no_device: bool,
    /// True when `percent` was over 100: not a wave, refused
    /// fail-closed instead of clamped to everyone.
    pub invalid_percent: bool,
}

pub fn rollout_wave(app_id: &str, device_id: &str, percent: u8) -> RolloutWave {
    if percent > 100 {
        return RolloutWave {
            bucket: None,
            percent,
            included: false,
            fail_closed_no_device: false,
            invalid_percent: true,
        };
    }
    if percent == 100 {
        return RolloutWave {
            bucket: (!device_id.is_empty()).then(|| rollout_bucket(app_id, device_id)),
            percent,
            included: true,
            fail_closed_no_device: false,
            invalid_percent: false,
        };
    }
    if device_id.is_empty() {
        return RolloutWave {
            bucket: None,
            percent,
            included: false,
            fail_closed_no_device: true,
            invalid_percent: false,
        };
    }
    let bucket = rollout_bucket(app_id, device_id);
    RolloutWave {
        bucket: Some(bucket),
        percent,
        included: bucket < percent,
        fail_closed_no_device: false,
        invalid_percent: false,
    }
}

// ------------------------------------------------------------- update plan

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdatePlanRow {
    pub offer: UpdateOffer,
    pub decision: OfferDecision,
    pub wave: RolloutWave,
    /// Policy lets this offer proceed into the depends/conflicts
    /// gate (security/revocation overrides included).
    pub proceeds: bool,
    pub note: String,
}

/// An installed app whose manifest entry is not an update:
/// named by the guard instead of silently dropped, so a
/// channel switch or a re-issued older manifest is explainable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuardedEntry {
    pub app_id: String,
    pub installed: Version,
    pub manifest_version: Version,
    pub relation: VersionRelation,
    pub label: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdatePlanStep {
    pub app_id: String,
    pub to_version: Version,
    /// "Update" for a policy-approved offer, "Install" for a
    /// dependency pulled in by the gate.
    pub action: String,
    pub download_bytes: u64,
    pub dependency_pull: bool,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdatePlan {
    pub channel: String,
    pub manifest_generated_at: Option<String>,
    pub rows: Vec<UpdatePlanRow>,
    pub guarded: Vec<GuardedEntry>,
    /// Dependencies first, from the depends/conflicts gate.
    pub steps: Vec<UpdatePlanStep>,
    pub blockers: Vec<String>,
    pub total_download_bytes: u64,
    pub total_peak_bytes: u64,
    /// SHA-256 over the canonical plan lines (channel, manifest
    /// stamp, every row/guard/step/blocker). An approval bound
    /// to this fingerprint cannot be replayed onto another plan.
    pub confirmation_fingerprint: String,
}

impl UpdatePlan {
    pub fn can_proceed(&self) -> bool {
        self.blockers.is_empty() && !self.steps.is_empty()
    }

    pub fn summary(&self) -> String {
        if !self.blockers.is_empty() {
            return format!(
                "cannot update: {} blocker(s); first: {}",
                self.blockers.len(),
                self.blockers[0]
            );
        }
        if self.steps.is_empty() {
            let deferred = self.rows.iter().filter(|r| !r.proceeds).count();
            return format!(
                "no updates to install ({} deferred by policy, {} guarded non-update(s))",
                deferred,
                self.guarded.len()
            );
        }
        format!(
            "{} app(s) to update/install in dependency order, {} download byte(s) on channel {}",
            self.steps.len(),
            self.total_download_bytes,
            self.channel
        )
    }
}

fn fingerprint(lines: &[String]) -> String {
    // Length-prefix every line: a field containing a newline
    // or separator must not be able to forge a line boundary
    // and collide with a different plan's canonical form.
    let mut canonical = Vec::new();
    for line in lines {
        canonical.extend_from_slice(&(line.len() as u64).to_le_bytes());
        canonical.extend_from_slice(line.as_bytes());
    }
    hex_encode(&foundation::crypto::sha256(&canonical))
}

/// True when `presented` is the fingerprint of exactly this
/// plan. The fingerprint is an approval binding, not a secret,
/// so plain equality is the right check.
pub fn verify_update_confirmation(plan: &UpdatePlan, presented: &str) -> bool {
    !presented.is_empty() && presented == plan.confirmation_fingerprint
}

/// Build the unified update plan for `installed` against
/// `manifest`.
///
/// `manifest_verified` must be true only after the manifest's
/// signature verified against the host-pinned key (same
/// contract as [`crate::plan::build_install_plan`]); an
/// unverified or absent manifest yields blockers and no steps,
/// never a simulated plan. `caller_relations` may extend, never
/// weaken, the signed depends/conflicts lines (Leap-8 merge).
/// The effective rollout wave is the narrower of the policy
/// percent and the manifest's signed wave.
pub fn build_update_plan(
    installed: &[(String, Version)],
    manifest: Option<&Manifest>,
    manifest_verified: bool,
    policy: &UpdatePolicy,
    caller_relations: &[AppRelations],
    now_unix: i64,
) -> UpdatePlan {
    let mut blockers: Vec<String> = Vec::new();
    let mut rows: Vec<UpdatePlanRow> = Vec::new();
    let mut guarded: Vec<GuardedEntry> = Vec::new();
    let mut steps: Vec<UpdatePlanStep> = Vec::new();
    let (mut total_download_bytes, mut total_peak_bytes) = (0u64, 0u64);

    let Some(manifest) = manifest else {
        blockers.push("no verified manifest loaded; update plan is unknown".into());
        return finish_plan(policy, None, rows, guarded, steps, blockers, 0, 0);
    };
    if !manifest_verified {
        blockers.push(
            "manifest signature not verified against a pinned key; refusing to plan updates".into(),
        );
        return finish_plan(policy, Some(manifest), rows, guarded, steps, blockers, 0, 0);
    }
    // Re-validate even a verified manifest, and refuse
    // duplicate installed rows: a caller-built manifest no
    // signed manifest could carry (bad hash/size/URL, rollout
    // over 100, duplicate app ids) or a duplicated installed
    // app must block the whole plan, never yield steps the
    // download path would refuse or two steps for one app.
    // App ids are directory names, so duplicates are
    // case-insensitive, matching manifest validation.
    if let Err(e) = manifest.validate() {
        blockers.push(format!(
            "manifest is invalid ({e}); refusing to plan updates"
        ));
    }
    if policy.rollout_percent > 100 {
        blockers.push(format!(
            "invalid rollout percent {}; refusing to bypass staging",
            policy.rollout_percent
        ));
    }
    {
        let mut seen = std::collections::BTreeSet::new();
        for (app_id, _) in installed {
            if !seen.insert(app_id.to_ascii_lowercase()) {
                blockers.push(format!(
                    "duplicate installed entry for {app_id}; refusing to plan updates"
                ));
            }
        }
    }
    if !blockers.is_empty() {
        return finish_plan(policy, Some(manifest), rows, guarded, steps, blockers, 0, 0);
    }

    let manifest_channel = Channel::parse(&manifest.channel);
    let channel_ok = policy.channel.accepts(&manifest_channel);
    if !channel_ok {
        blockers.push(format!(
            "manifest is for the {} channel; this device is on {}",
            manifest.channel,
            policy.channel.name()
        ));
    }

    // Downgrade guard surface: installed apps whose manifest
    // entry is same/older, or whose newer entry is yanked.
    for (app_id, version) in installed {
        if let Some(entry) = manifest.entry(app_id) {
            let relation = compare_versions(version, &entry.version);
            let label =
                if entry.offered_revoked() && matches!(relation, VersionRelation::Upgrade { .. }) {
                    Some(format!(
                        "v{} was revoked by the publisher; not offered",
                        entry.version
                    ))
                } else {
                    match relation {
                        VersionRelation::Upgrade { .. } => None,
                        VersionRelation::SameVersion => {
                            Some(format!("manifest lists installed v{version}; no update"))
                        }
                        VersionRelation::Downgrade { .. } => {
                            Some(downgrade_guard(version, &entry.version, false).label())
                        }
                    }
                };
            if let Some(label) = label {
                guarded.push(GuardedEntry {
                    app_id: app_id.clone(),
                    installed: version.clone(),
                    manifest_version: entry.version.clone(),
                    relation,
                    label,
                });
            }
        }
    }
    guarded.sort_by(|a, b| a.app_id.cmp(&b.app_id));

    // Policy evaluation at the effective (narrower) wave.
    let effective_percent = policy
        .rollout_percent
        .min(manifest.effective_rollout_percent());
    let effective_policy = UpdatePolicy {
        rollout_percent: effective_percent,
        ..policy.clone()
    };
    let offers = check_updates(installed, manifest);
    for offer in offers {
        let decision = evaluate_offer(&offer, &manifest_channel, &effective_policy, now_unix);
        let wave = rollout_wave(&offer.app_id, &policy.device_id, effective_percent);
        // Security-floor / revoked-installed offers override the
        // wave inside evaluate_offer; every other offer at a
        // partial wave with no device id fails closed in
        // evaluate_offer itself (DeferredRolloutNoDevice).
        // This belt-and-braces check keeps the row note honest
        // if the decision ever disagrees with the wave.
        let fail_closed = wave.fail_closed_no_device
            && matches!(
                decision,
                OfferDecision::Offer | OfferDecision::DeferredRollout { .. }
            );
        let proceeds = decision.is_offer() && !fail_closed && channel_ok;
        let note = if fail_closed {
            format!(
                "staged rollout wave {effective_percent}% and no device id configured; \
                 refusing to bypass staging"
            )
        } else {
            decision.label()
        };
        rows.push(UpdatePlanRow {
            offer,
            decision,
            wave,
            proceeds,
            note,
        });
    }

    // Depends/conflicts gate over exactly the proceeding offers.
    let requested: Vec<String> = rows
        .iter()
        .filter(|r| r.proceeds)
        .map(|r| r.offer.app_id.clone())
        .collect();
    if !requested.is_empty() {
        let signed = relations_from_manifest(manifest);
        let merged = merge_relations(&signed, caller_relations);
        // Leap-20: signed required ranges gate/pull exactly
        // like plain depends; recommended/optional relations
        // are not pulled into an update the user did not ask
        // for (they surface in resolve/bundle planning).
        let ranged = ranged_relations_from_manifest(manifest);
        let mut optional_policy = OptionalPolicy::new();
        optional_policy.include_recommended = false;
        let resolution = resolve_install_full(
            &requested,
            &merged,
            &ranged,
            &manifest.entries,
            installed,
            &optional_policy,
        )
        .plan;
        blockers.extend(resolution.blockers.iter().cloned());
        let offer_by_id: BTreeMap<&str, &UpdatePlanRow> =
            rows.iter().map(|r| (r.offer.app_id.as_str(), r)).collect();
        for resolved in &resolution.ordered {
            if resolved.action == crate::deps::ResolveAction::AlreadySatisfied {
                continue;
            }
            let is_offer = offer_by_id.contains_key(resolved.app_id.as_str());
            // Offer rows know their delta-aware download size;
            // dependency pulls use the resolver's full size.
            let download_bytes = match offer_by_id.get(resolved.app_id.as_str()) {
                Some(row) => row.offer.download_size_bytes(),
                None => resolved.download_bytes,
            };
            steps.push(UpdatePlanStep {
                app_id: resolved.app_id.clone(),
                to_version: resolved.version.clone(),
                action: resolved.action.label().to_string(),
                download_bytes,
                dependency_pull: !is_offer,
                reason: resolved.reason.clone(),
            });
        }
        total_download_bytes = steps.iter().map(|s| s.download_bytes).sum();
        total_peak_bytes = resolution.total_peak_bytes;
        if !blockers.is_empty() {
            // A blocked gate plans no partial install: steps are
            // shown for explanation, but can_proceed() is false
            // and totals describe the would-be plan only.
        }
    }

    finish_plan(
        policy,
        Some(manifest),
        rows,
        guarded,
        steps,
        blockers,
        total_download_bytes,
        total_peak_bytes,
    )
}

#[allow(clippy::too_many_arguments)]
fn finish_plan(
    policy: &UpdatePolicy,
    manifest: Option<&Manifest>,
    rows: Vec<UpdatePlanRow>,
    guarded: Vec<GuardedEntry>,
    steps: Vec<UpdatePlanStep>,
    blockers: Vec<String>,
    total_download_bytes: u64,
    total_peak_bytes: u64,
) -> UpdatePlan {
    // Bind the whole signed manifest (every entry's artifact
    // size/SHA-256/URL/notes/deltas/floor/revocations/relations,
    // expiry and rollout wave), the totals, and every row /
    // guarded entry / step in full: changing the artifact
    // behind the same app+version must not replay an approval
    // given for a different plan.
    let mut lines = vec![
        format!("channel:{}", policy.channel.name()),
        format!("manifest:{manifest:?}"),
        format!("totals:{total_download_bytes}:{total_peak_bytes}"),
    ];
    for r in &rows {
        lines.push(format!("row:{r:?}"));
    }
    for g in &guarded {
        lines.push(format!("guarded:{g:?}"));
    }
    for s in &steps {
        lines.push(format!("step:{s:?}"));
    }
    for b in &blockers {
        lines.push(format!("blocker:{b}"));
    }
    UpdatePlan {
        channel: policy.channel.name().to_string(),
        manifest_generated_at: manifest.map(|m| m.generated_at.clone()),
        rows,
        guarded,
        steps,
        blockers,
        total_download_bytes,
        total_peak_bytes,
        confirmation_fingerprint: fingerprint(&lines),
    }
}

// ------------------------------------------------- retention + migration

/// Previous-version retention: how many older builds to keep on
/// disk so a rollback target actually exists when needed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RetentionPolicy {
    /// Newest previous versions to keep (excluding current).
    pub keep_previous: usize,
    /// Always keep the last known-good version before current,
    /// even beyond `keep_previous` / past `max_age_secs`.
    pub protect_known_good: bool,
    /// Prune previous versions installed longer ago than this,
    /// unless protected. `None` = no age limit.
    pub max_age_secs: Option<i64>,
}

impl Default for RetentionPolicy {
    fn default() -> Self {
        Self {
            keep_previous: 2,
            protect_known_good: true,
            max_age_secs: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RetentionDecision {
    pub version: Version,
    pub keep: bool,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RetentionPlan {
    pub current: Version,
    /// Newest first.
    pub decisions: Vec<RetentionDecision>,
}

impl RetentionPlan {
    pub fn kept(&self) -> Vec<Version> {
        self.decisions
            .iter()
            .filter(|d| d.keep)
            .map(|d| d.version.clone())
            .collect()
    }
    pub fn pruned(&self) -> Vec<Version> {
        self.decisions
            .iter()
            .filter(|d| !d.keep)
            .map(|d| d.version.clone())
            .collect()
    }
    /// Is `target` still retained (or the current version)?
    pub fn retains(&self, target: &Version) -> bool {
        target == &self.current
            || self
                .decisions
                .iter()
                .any(|d| d.keep && &d.version == target)
    }
}

/// Decide keep/prune for every distinct previous version in
/// `history`. The current version is never pruned and never
/// counted against `keep_previous`. Pure: deletes nothing.
pub fn retention_plan(
    history: &VersionHistory,
    current: &Version,
    policy: &RetentionPolicy,
    now_unix: i64,
) -> RetentionPlan {
    // Distinct versions, newest record per version, newest first.
    let mut by_version: BTreeMap<Version, (i64, bool)> = BTreeMap::new();
    for r in &history.entries {
        if &r.version == current {
            continue;
        }
        let slot = by_version
            .entry(r.version.clone())
            .or_insert((r.installed_at_unix, r.known_good));
        if r.installed_at_unix >= slot.0 {
            *slot = (r.installed_at_unix, r.known_good || slot.1);
        }
    }
    let protected = if policy.protect_known_good {
        history
            .last_known_good_before(current)
            .map(|r| r.version.clone())
    } else {
        None
    };
    let mut kept_previous = 0usize;
    let mut decisions = Vec::new();
    for (version, (installed_at, known_good)) in by_version.into_iter().rev() {
        let is_protected = protected.as_ref() == Some(&version);
        let aged = policy
            .max_age_secs
            .is_some_and(|max| now_unix.saturating_sub(installed_at) > max);
        let (keep, reason) = if is_protected {
            kept_previous += 1;
            (
                true,
                "last known-good before current; always retained as the rollback target".into(),
            )
        } else if aged {
            (false, "past retention age limit".into())
        } else if kept_previous < policy.keep_previous {
            kept_previous += 1;
            (
                true,
                format!(
                    "within keep-previous {} ({})",
                    policy.keep_previous,
                    if known_good {
                        "known-good"
                    } else {
                        "not marked known-good"
                    }
                ),
            )
        } else {
            (
                false,
                format!("beyond keep-previous {}", policy.keep_previous),
            )
        };
        decisions.push(RetentionDecision {
            version,
            keep,
            reason,
        });
    }
    RetentionPlan {
        current: current.clone(),
        decisions,
    }
}

/// Data-migration facts the host/app reports about rolling
/// back. Unknowns stay unknown; nothing is assumed safe.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MigrationFlags {
    /// The newer build migrated app data/schema forward.
    pub schema_migrated_forward: bool,
    /// A backup of app data was taken before the update /
    /// before this rollback.
    pub backup_taken: bool,
    /// Whether the older build can read/migrate-back the newer
    /// data. `None` = publisher/host has not said.
    pub downgrade_migration_supported: Option<bool>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MigrationLevel {
    /// No forward migration, or downgrade migration supported.
    Safe,
    /// Forward-migrated and support unknown: back up first.
    CautionUnknownSupport,
    /// Forward-migrated, support unknown/unsupported, and no
    /// backup yet: a backup is required before proceeding
    /// (warning-level for unknown, blocking for unsupported).
    BackupRequired,
    /// Forward-migrated, downgrade migration unsupported, no
    /// backup: rolling back would strand the data. Blocked.
    IrreversibleWithoutBackup,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MigrationAssessment {
    pub level: MigrationLevel,
    pub requires_backup: bool,
    pub blocks_rollback: bool,
    pub warnings: Vec<String>,
}

pub fn assess_migration(flags: &MigrationFlags) -> MigrationAssessment {
    if !flags.schema_migrated_forward {
        return MigrationAssessment {
            level: MigrationLevel::Safe,
            requires_backup: false,
            blocks_rollback: false,
            warnings: Vec::new(),
        };
    }
    match flags.downgrade_migration_supported {
        Some(true) => MigrationAssessment {
            level: MigrationLevel::Safe,
            requires_backup: false,
            blocks_rollback: false,
            warnings: vec![
                "data was migrated forward; the older build declares downgrade-migration support"
                    .into(),
            ],
        },
        Some(false) if !flags.backup_taken => MigrationAssessment {
            level: MigrationLevel::IrreversibleWithoutBackup,
            requires_backup: true,
            blocks_rollback: true,
            warnings: vec![
                "data was migrated forward and the older build cannot read it; \
                 take a backup before rolling back or the data is stranded"
                    .into(),
            ],
        },
        Some(false) => MigrationAssessment {
            level: MigrationLevel::BackupRequired,
            requires_backup: false,
            blocks_rollback: false,
            warnings: vec![
                "data was migrated forward and the older build cannot read it; \
                 rollback will need the backup that was taken"
                    .into(),
            ],
        },
        None if !flags.backup_taken => MigrationAssessment {
            level: MigrationLevel::BackupRequired,
            requires_backup: true,
            blocks_rollback: false,
            warnings: vec![
                "data was migrated forward and downgrade-migration support is unknown; \
                 back up app data before rolling back"
                    .into(),
            ],
        },
        None => MigrationAssessment {
            level: MigrationLevel::CautionUnknownSupport,
            requires_backup: false,
            blocks_rollback: false,
            warnings: vec![
                "data was migrated forward and downgrade-migration support is unknown; \
                 a backup was taken"
                    .into(),
            ],
        },
    }
}

// ------------------------------------------------------- detailed rollback

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DetailedRollbackRefusal {
    Base(Box<RollbackRefusal>),
    /// See [`MigrationLevel::IrreversibleWithoutBackup`].
    IrreversibleMigrationWithoutBackup,
}

impl DetailedRollbackRefusal {
    pub fn label(&self) -> String {
        match self {
            DetailedRollbackRefusal::Base(r) => r.label(),
            DetailedRollbackRefusal::IrreversibleMigrationWithoutBackup => {
                "app data was migrated forward, the older build cannot read it, and no \
                 backup was taken; refusing rollback that would strand the data"
                    .into()
            }
        }
    }
}

impl From<RollbackRefusal> for DetailedRollbackRefusal {
    fn from(r: RollbackRefusal) -> Self {
        DetailedRollbackRefusal::Base(Box::new(r))
    }
}

pub struct RollbackRequest<'a> {
    pub app_id: &'a str,
    pub installed: &'a Version,
    pub target: &'a Version,
    pub history: &'a VersionHistory,
    pub retention: RetentionPolicy,
    pub migration: MigrationFlags,
    pub user_confirmed: bool,
    pub data_risk_acknowledged: bool,
    pub now_unix: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DetailedRollbackPlan {
    pub base: RollbackPlan,
    pub retention: RetentionPlan,
    /// The target build is still retained on disk per the
    /// retention plan (false = it must be re-downloaded from
    /// the signed manifest, which the base plan already pins).
    pub target_retained: bool,
    pub migration: MigrationAssessment,
    /// SHA-256 binding app/from/to/artifact hash/channel,
    /// retention decisions, and migration flags.
    pub confirmation_fingerprint: String,
}

pub fn verify_rollback_confirmation(plan: &DetailedRollbackPlan, presented: &str) -> bool {
    !presented.is_empty() && presented == plan.confirmation_fingerprint
}

/// Detailed rollback planner: the signed-manifest/consent/
/// revocation gates of [`plan_rollback`], plus retention and
/// migration safety. Plans only; downloads and installs
/// nothing, and grants no freshness or signature exception.
pub fn plan_rollback_detailed(
    request: &RollbackRequest<'_>,
    manifest: &Manifest,
    manifest_verified: bool,
    policy_channel: &Channel,
) -> Result<DetailedRollbackPlan, DetailedRollbackRefusal> {
    // Base gates first: a signature/channel/revocation refusal
    // must be named as such, never masked by the schema block
    // below. Both fail closed; precedence is about the reason.
    let base = plan_rollback(
        request.app_id,
        request.installed,
        request.target,
        manifest,
        manifest_verified,
        policy_channel,
        request.user_confirmed,
        request.data_risk_acknowledged,
    )?;
    let migration = assess_migration(&request.migration);
    if migration.blocks_rollback {
        return Err(DetailedRollbackRefusal::IrreversibleMigrationWithoutBackup);
    }
    let retention = retention_plan(
        request.history,
        request.installed,
        &request.retention,
        request.now_unix,
    );
    let target_retained = retention.retains(request.target);
    // Bind the base plan in full (artifact URL, steps and
    // warnings included), the whole signed manifest, the
    // migration assessment, and every retention decision with
    // its reason.
    let mut lines = vec![
        format!("rollback:{base:?}"),
        format!("manifest:{manifest:?}"),
        format!("channel:{}", policy_channel.name()),
        format!(
            "migration:{}:{}:{:?}:{migration:?}",
            request.migration.schema_migrated_forward,
            request.migration.backup_taken,
            request.migration.downgrade_migration_supported
        ),
        format!("target-retained:{target_retained}"),
        format!("retention-current:{}", retention.current),
    ];
    for d in &retention.decisions {
        lines.push(format!("retention:{d:?}"));
    }
    Ok(DetailedRollbackPlan {
        base,
        retention,
        target_retained,
        migration,
        confirmation_fingerprint: fingerprint(&lines),
    })
}

// --------------------------------------------------- channel switch report

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChannelSwitchRow {
    pub app_id: String,
    pub installed: Version,
    pub target_latest: Option<Version>,
    pub switch: ChannelSwitch,
    pub action: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChannelSwitchReport {
    pub from: String,
    pub to: String,
    pub rows: Vec<ChannelSwitchRow>,
    pub seamless: usize,
    pub wait_for_catch_up: usize,
    pub more_frequent: usize,
    pub unknown_target: usize,
    pub blockers: Vec<String>,
}

impl ChannelSwitchReport {
    pub fn summary(&self) -> String {
        format!(
            "switch {} -> {}: {} app(s), {} seamless, {} waiting for the target channel \
             to catch up (never downgraded), {} may update more often, {} unknown target",
            self.from,
            self.to,
            self.rows.len(),
            self.seamless,
            self.wait_for_catch_up,
            self.more_frequent,
            self.unknown_target
        )
    }
}

/// Multi-app impact of switching this device from channel
/// `from` to `to`. `target_manifest` is the target channel's
/// verified manifest when one was seen; a manifest for a
/// different channel is a blocker and its versions are not
/// trusted as the target's latest. No row ever plans a
/// downgrade: apps ahead of the target channel wait.
pub fn channel_switch_report(
    from: &Channel,
    to: &Channel,
    installed: &[(String, Version)],
    target_manifest: Option<&Manifest>,
) -> ChannelSwitchReport {
    let mut blockers = Vec::new();
    let target = match target_manifest {
        Some(m) if Channel::parse(&m.channel) != *to => {
            blockers.push(format!(
                "target manifest is for the {} channel, not {}; its versions are not \
                 used as the {} latest",
                m.channel,
                to.name(),
                to.name()
            ));
            None
        }
        other => other,
    };
    let mut rows: Vec<ChannelSwitchRow> = installed
        .iter()
        .map(|(app_id, version)| {
            let target_latest = target
                .and_then(|m| m.entry(app_id))
                .map(|e| e.version.clone());
            let switch = assess_channel_switch(from, to, version, target_latest.as_ref());
            let action = match &switch {
                ChannelSwitch::NoChange => "no change".to_string(),
                ChannelSwitch::MoreFrequent => {
                    "stays installed; earlier/less-stable offers may appear".into()
                }
                ChannelSwitch::Seamless => {
                    "stays installed; target channel is already at or ahead".into()
                }
                ChannelSwitch::WaitForCatchUp { target_latest, .. } => format!(
                    "stays on v{version} (never downgraded) until {} reaches it; \
                     latest there is v{target_latest}",
                    to.name()
                ),
                ChannelSwitch::UnknownTarget => {
                    "stays installed; target channel latest is unknown, check after switching"
                        .into()
                }
            };
            ChannelSwitchRow {
                app_id: app_id.clone(),
                installed: version.clone(),
                target_latest,
                switch,
                action,
            }
        })
        .collect();
    rows.sort_by(|a, b| a.app_id.cmp(&b.app_id));
    let count = |pred: fn(&ChannelSwitch) -> bool| rows.iter().filter(|r| pred(&r.switch)).count();
    ChannelSwitchReport {
        from: from.name().to_string(),
        to: to.name().to_string(),
        seamless: count(|s| matches!(s, ChannelSwitch::Seamless | ChannelSwitch::NoChange)),
        wait_for_catch_up: count(|s| matches!(s, ChannelSwitch::WaitForCatchUp { .. })),
        more_frequent: count(|s| matches!(s, ChannelSwitch::MoreFrequent)),
        unknown_target: count(|s| matches!(s, ChannelSwitch::UnknownTarget)),
        rows,
        blockers,
    }
}

// ------------------------------------------------- updates report (Leap-30)

/// One row of the updates report: an evaluated offer in
/// install order (security/revoked first, then ordinary
/// offers, then held offers with their reason).
#[derive(Clone, Debug, PartialEq)]
pub struct UpdatesReportRow {
    pub app_id: String,
    pub installed: Version,
    pub available: Version,
    pub decision: OfferDecision,
    /// Bytes actually downloaded if installed now (delta
    /// when a signed delta applies, else full artifact).
    pub download_bytes: u64,
    pub full_bytes: u64,
    pub delta_saving_bytes: u64,
}

impl UpdatesReportRow {
    pub fn line(&self) -> String {
        format!(
            "{} v{} -> v{}: {} (download {} bytes{})",
            self.app_id,
            self.installed,
            self.available,
            self.decision.label(),
            self.download_bytes,
            if self.delta_saving_bytes > 0 {
                format!(", delta saves {} bytes", self.delta_saving_bytes)
            } else {
                String::new()
            }
        )
    }
}

/// Aggregated updates depth (Leap-30): every evaluated offer
/// in one ordered report with totals. Pure planning over
/// already-verified data; downloads and installs nothing,
/// and held offers are named with reasons, never hidden.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct UpdatesReport {
    pub rows: Vec<UpdatesReportRow>,
    pub security_count: usize,
    pub offer_count: usize,
    pub held_count: usize,
    /// Totals over installable rows only (held rows are not
    /// downloaded until policy lets them through).
    pub total_download_bytes: u64,
    pub total_full_bytes: u64,
    pub total_delta_saving_bytes: u64,
}

impl UpdatesReport {
    pub fn summary(&self) -> String {
        format!(
            "{} update(s): {} security/revoked, {} offered, {} held; download {} bytes (full {}, delta saves {})",
            self.rows.len(),
            self.security_count,
            self.offer_count,
            self.held_count,
            self.total_download_bytes,
            self.total_full_bytes,
            self.total_delta_saving_bytes
        )
    }
    pub fn report_lines(&self, max_rows: usize) -> Vec<String> {
        let mut lines = vec![self.summary()];
        if self.rows.is_empty() {
            lines.push("no updates offered by the verified manifest".into());
        }
        for row in self.rows.iter().take(max_rows) {
            lines.push(row.line());
        }
        if self.rows.len() > max_rows {
            lines.push(format!(
                "... and {} more update row(s)",
                self.rows.len() - max_rows
            ));
        }
        lines.push(
            "plan only: nothing downloaded or installed; each update still verifies size and SHA-256 before install"
                .into(),
        );
        lines
    }
    pub fn report_text(&self) -> String {
        self.report_lines(usize::MAX).join("\n") + "\n"
    }
}

fn decision_rank(decision: &OfferDecision) -> u8 {
    match decision {
        OfferDecision::SecurityUpdate { .. } | OfferDecision::RevokedInstalled { .. } => 0,
        OfferDecision::Offer => 1,
        _ => 2,
    }
}

/// Build the report from evaluated offers (the same
/// `evaluate_offers` output the GUI/CLI policy gate uses).
pub fn build_updates_report(evaluated: &[(UpdateOffer, OfferDecision)]) -> UpdatesReport {
    let mut rows: Vec<UpdatesReportRow> = evaluated
        .iter()
        .map(|(offer, decision)| UpdatesReportRow {
            app_id: offer.app_id.clone(),
            installed: offer.installed.clone(),
            available: offer.available.clone(),
            decision: decision.clone(),
            download_bytes: offer.download_size_bytes(),
            full_bytes: offer.size_bytes,
            delta_saving_bytes: offer.size_bytes.saturating_sub(offer.download_size_bytes()),
        })
        .collect();
    rows.sort_by(|a, b| {
        decision_rank(&a.decision)
            .cmp(&decision_rank(&b.decision))
            .then_with(|| a.app_id.cmp(&b.app_id))
    });
    let mut report = UpdatesReport {
        rows,
        ..Default::default()
    };
    for row in &report.rows {
        match decision_rank(&row.decision) {
            0 => report.security_count += 1,
            1 => report.offer_count += 1,
            _ => report.held_count += 1,
        }
        if row.decision.is_offer() {
            report.total_download_bytes += row.download_bytes;
            report.total_full_bytes += row.full_bytes;
            report.total_delta_saving_bytes += row.delta_saving_bytes;
        }
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::deps::Dependency;
    use crate::ManifestEntry;

    fn v(s: &str) -> Version {
        Version::parse(s).unwrap()
    }

    fn entry(app: &str, version: &str) -> ManifestEntry {
        ManifestEntry {
            app_id: app.into(),
            version: v(version),
            size_bytes: 1_000,
            sha256_hex: "ab".repeat(32),
            url: format!("https://example.invalid/{app}.bin"),
            release_notes: String::new(),
            deltas: Vec::new(),
            security_floor: None,
            revoked: Vec::new(),
            depends_on: Vec::new(),
            conflicts_with: Vec::new(),
            range_relations: Vec::new(),
        }
    }

    fn manifest(channel: &str, entries: Vec<ManifestEntry>) -> Manifest {
        Manifest {
            channel: channel.into(),
            generated_at: "2026-12-18T00:00:00Z".into(),
            expires_at: None,
            rollout_percent: None,
            entries,
        }
    }

    #[test]
    fn version_relation_and_downgrade_guard() {
        assert_eq!(
            compare_versions(&v("1.2.3"), &v("2.0.0")),
            VersionRelation::Upgrade {
                step: VersionStep::Major
            }
        );
        assert_eq!(
            compare_versions(&v("1.2.3"), &v("1.3.0")),
            VersionRelation::Upgrade {
                step: VersionStep::Minor
            }
        );
        assert_eq!(
            compare_versions(&v("1.0.0-rc1"), &v("1.0.0")),
            VersionRelation::Upgrade {
                step: VersionStep::Prerelease
            }
        );
        assert_eq!(
            compare_versions(&v("1.2.3"), &v("1.2.3")),
            VersionRelation::SameVersion
        );
        assert!(matches!(
            compare_versions(&v("2.0.0"), &v("1.9.9")),
            VersionRelation::Downgrade { .. }
        ));
        assert_eq!(
            downgrade_guard(&v("1.0.0"), &v("1.1.0"), false),
            DowngradeGuard::AllowedUpgrade
        );
        assert_eq!(
            downgrade_guard(&v("1.0.0"), &v("1.0.0"), false),
            DowngradeGuard::SameVersionReinstall
        );
        let refused = downgrade_guard(&v("2.0.0"), &v("1.0.0"), false);
        assert!(matches!(refused, DowngradeGuard::RefusedDowngrade { .. }));
        assert!(refused.label().contains("explicitly confirmed rollback"));
        assert!(matches!(
            downgrade_guard(&v("2.0.0"), &v("1.0.0"), true),
            DowngradeGuard::AllowedExplicitRollback { .. }
        ));
    }

    #[test]
    fn rollout_wave_deterministic_monotone_fail_closed() {
        let w = rollout_wave("crabby-notes", "device-42", 50);
        assert_eq!(w, rollout_wave("crabby-notes", "device-42", 50));
        let bucket = w.bucket.unwrap();
        assert!(bucket < 100);
        // Monotone: once in, always in at larger waves.
        for percent in 0..=100u8 {
            assert_eq!(
                rollout_wave("crabby-notes", "device-42", percent).included,
                bucket < percent || percent >= 100,
                "percent {percent}"
            );
        }
        assert!(!rollout_wave("crabby-notes", "device-42", 0).included);
        assert!(rollout_wave("crabby-notes", "device-42", 100).included);
        // Partial wave, no device id: fail closed, never bypass.
        let closed = rollout_wave("crabby-notes", "", 10);
        assert!(!closed.included && closed.fail_closed_no_device && closed.bucket.is_none());
        // Full wave needs no device id.
        assert!(rollout_wave("crabby-notes", "", 100).included);
    }

    #[test]
    fn update_plan_composes_policy_deps_and_guard() {
        // notes 1.0 -> 1.2 depends on files >= 2.0 (installed
        // 1.0, offered 2.0: dependency pull, ordered first);
        // paint is pinned; clock's manifest entry is older
        // (guarded downgrade); terminal is same-version.
        let mut notes = entry("crabby-notes", "1.2.0");
        notes.depends_on = vec![Dependency {
            app_id: "crabby-files".into(),
            min_version: Some(v("2.0.0")),
        }];
        let m = manifest(
            "stable",
            vec![
                notes,
                entry("crabby-files", "2.0.0"),
                entry("crabby-paint", "3.0.0"),
                entry("crabby-clock", "0.9.0"),
                entry("crabby-terminal", "1.0.0"),
            ],
        );
        let installed = vec![
            ("crabby-notes".to_string(), v("1.0.0")),
            // crabby-files not installed: the gate must pull it.
            ("crabby-paint".to_string(), v("2.0.0")),
            ("crabby-clock".to_string(), v("1.0.0")),
            ("crabby-terminal".to_string(), v("1.0.0")),
        ];
        let mut policy = UpdatePolicy {
            device_id: "device-42".into(),
            ..Default::default()
        };
        policy.pinned.insert("crabby-paint".into(), v("2.0.0"));
        let plan = build_update_plan(&installed, Some(&m), true, &policy, &[], 1_000);
        assert!(plan.can_proceed(), "{:?}", plan.blockers);
        // Dependency first, then the dependent; paint deferred.
        let step_ids: Vec<&str> = plan.steps.iter().map(|s| s.app_id.as_str()).collect();
        assert_eq!(step_ids, ["crabby-files", "crabby-notes"]);
        assert!(plan.steps[0].dependency_pull && plan.steps[0].action == "Install");
        assert!(!plan.steps[1].dependency_pull && plan.steps[1].action == "Update");
        let paint = plan
            .rows
            .iter()
            .find(|r| r.offer.app_id == "crabby-paint")
            .unwrap();
        assert!(!paint.proceeds && matches!(paint.decision, OfferDecision::Pinned { .. }));
        // Guarded: clock downgrade + terminal same-version named.
        assert_eq!(plan.guarded.len(), 2);
        assert!(plan
            .guarded
            .iter()
            .any(|g| g.app_id == "crabby-clock" && g.label.contains("downgrade refused")));
        assert!(plan
            .guarded
            .iter()
            .any(|g| g.app_id == "crabby-terminal" && g.label.contains("no update")));
        assert_eq!(plan.total_download_bytes, 2_000);
        // Fingerprint binds the plan and is deterministic.
        let again = build_update_plan(&installed, Some(&m), true, &policy, &[], 1_000);
        assert_eq!(
            plan.confirmation_fingerprint,
            again.confirmation_fingerprint
        );
        assert!(verify_update_confirmation(
            &plan,
            &plan.confirmation_fingerprint
        ));
        assert!(!verify_update_confirmation(&plan, ""));
        assert!(!verify_update_confirmation(&plan, &"00".repeat(32)));
        // Unpinning paint changes the plan and the fingerprint.
        policy.pinned.clear();
        let unpinned = build_update_plan(&installed, Some(&m), true, &policy, &[], 1_000);
        assert_ne!(
            plan.confirmation_fingerprint,
            unpinned.confirmation_fingerprint
        );
        assert_eq!(unpinned.steps.len(), 3);
    }

    #[test]
    fn update_plan_conflict_blocks_and_unverified_refused() {
        let mut notes = entry("crabby-notes", "1.2.0");
        notes.conflicts_with = vec!["crabby-legacy".into()];
        let m = manifest("stable", vec![notes]);
        let installed = vec![
            ("crabby-notes".to_string(), v("1.0.0")),
            ("crabby-legacy".to_string(), v("1.0.0")),
        ];
        let policy = UpdatePolicy::default();
        let plan = build_update_plan(&installed, Some(&m), true, &policy, &[], 0);
        assert!(!plan.can_proceed());
        assert!(
            plan.blockers.iter().any(|b| b.contains("conflicts")),
            "{:?}",
            plan.blockers
        );
        // Unverified / absent manifest: blockers, no steps, no
        // simulated plan.
        for (manifest, verified) in [(Some(&m), false), (None, false)] {
            let plan = build_update_plan(&installed, manifest, verified, &policy, &[], 0);
            assert!(!plan.can_proceed() && plan.steps.is_empty() && !plan.blockers.is_empty());
        }
        // Wrong-channel manifest blocks even a newer version.
        let beta = manifest("beta", vec![entry("crabby-notes", "9.0.0")]);
        let plan = build_update_plan(&installed, Some(&beta), true, &policy, &[], 0);
        assert!(!plan.can_proceed());
        assert!(plan.blockers.iter().any(|b| b.contains("beta channel")));
    }

    #[test]
    fn update_plan_partial_wave_without_device_fails_closed() {
        let mut m = manifest("stable", vec![entry("crabby-notes", "1.2.0")]);
        m.rollout_percent = Some(10);
        let installed = vec![("crabby-notes".to_string(), v("1.0.0"))];
        let policy = UpdatePolicy::default(); // no device id
        let plan = build_update_plan(&installed, Some(&m), true, &policy, &[], 0);
        assert!(!plan.can_proceed() && plan.steps.is_empty());
        assert_eq!(plan.rows.len(), 1);
        assert!(!plan.rows[0].proceeds);
        assert!(plan.rows[0].note.contains("refusing to bypass staging"));
        // Below the security floor the wave does not defer.
        m.entries[0].security_floor = Some(v("1.1.0"));
        let plan = build_update_plan(&installed, Some(&m), true, &policy, &[], 0);
        assert!(plan.can_proceed(), "{:?}", plan.blockers);
        assert!(matches!(
            plan.rows[0].decision,
            OfferDecision::SecurityUpdate { .. }
        ));
    }

    #[test]
    fn retention_keeps_known_good_and_prunes_rest() {
        let mut h = VersionHistory::default();
        h.record(v("1.0.0"), 100, true);
        h.record(v("1.1.0"), 200, false);
        h.record(v("1.2.0"), 300, true);
        h.record(v("1.3.0"), 400, false);
        h.record(v("2.0.0"), 500, false);
        let policy = RetentionPolicy {
            keep_previous: 1,
            protect_known_good: true,
            max_age_secs: None,
        };
        let plan = retention_plan(&h, &v("2.0.0"), &policy, 600);
        // 1.3.0 newest previous kept; 1.2.0 known-good protected
        // beyond the count; older pruned. Current never listed.
        assert_eq!(plan.kept(), vec![v("1.3.0"), v("1.2.0")]);
        assert_eq!(plan.pruned(), vec![v("1.1.0"), v("1.0.0")]);
        assert!(plan.retains(&v("1.2.0")) && plan.retains(&v("2.0.0")));
        assert!(!plan.retains(&v("1.0.0")));
        // Age limit prunes even the newest, never the protected.
        let aged = RetentionPolicy {
            keep_previous: 4,
            protect_known_good: true,
            max_age_secs: Some(150),
        };
        let plan = retention_plan(&h, &v("2.0.0"), &aged, 600);
        assert_eq!(plan.kept(), vec![v("1.2.0")]);
        // Without protection the age limit prunes everything old.
        let unprotected = RetentionPolicy {
            protect_known_good: false,
            ..aged
        };
        let plan = retention_plan(&h, &v("2.0.0"), &unprotected, 600);
        assert!(plan.kept().is_empty());
    }

    #[test]
    fn migration_assessment_levels() {
        let safe = assess_migration(&MigrationFlags::default());
        assert_eq!(safe.level, MigrationLevel::Safe);
        let supported = assess_migration(&MigrationFlags {
            schema_migrated_forward: true,
            backup_taken: false,
            downgrade_migration_supported: Some(true),
        });
        assert_eq!(supported.level, MigrationLevel::Safe);
        let unknown = assess_migration(&MigrationFlags {
            schema_migrated_forward: true,
            backup_taken: false,
            downgrade_migration_supported: None,
        });
        assert_eq!(unknown.level, MigrationLevel::BackupRequired);
        assert!(unknown.requires_backup && !unknown.blocks_rollback);
        let irreversible = assess_migration(&MigrationFlags {
            schema_migrated_forward: true,
            backup_taken: false,
            downgrade_migration_supported: Some(false),
        });
        assert_eq!(
            irreversible.level,
            MigrationLevel::IrreversibleWithoutBackup
        );
        assert!(irreversible.blocks_rollback);
        let with_backup = assess_migration(&MigrationFlags {
            schema_migrated_forward: true,
            backup_taken: true,
            downgrade_migration_supported: Some(false),
        });
        assert!(!with_backup.blocks_rollback);
    }

    #[test]
    fn detailed_rollback_binds_retention_migration_fingerprint() {
        let m = manifest("stable", vec![entry("crabby-notes", "1.1.0")]);
        let mut h = VersionHistory::default();
        h.record(v("1.0.0"), 100, true);
        h.record(v("1.1.0"), 200, true);
        h.record(v("1.2.0"), 300, false);
        let installed = v("1.2.0");
        let target = v("1.1.0");
        let req = |migration: MigrationFlags| RollbackRequest {
            app_id: "crabby-notes",
            installed: &installed,
            target: &target,
            history: &h,
            retention: RetentionPolicy::default(),
            migration,
            user_confirmed: true,
            data_risk_acknowledged: true,
            now_unix: 400,
        };
        let plan =
            plan_rollback_detailed(&req(MigrationFlags::default()), &m, true, &Channel::Stable)
                .unwrap();
        assert!(plan.target_retained);
        assert_eq!(plan.migration.level, MigrationLevel::Safe);
        assert!(verify_rollback_confirmation(
            &plan,
            &plan.confirmation_fingerprint
        ));
        // Irreversible migration without backup blocks a
        // rollback whose base gates otherwise pass.
        let blocked = req(MigrationFlags {
            schema_migrated_forward: true,
            backup_taken: false,
            downgrade_migration_supported: Some(false),
        });
        let err = plan_rollback_detailed(&blocked, &m, true, &Channel::Stable).unwrap_err();
        assert_eq!(
            err,
            DetailedRollbackRefusal::IrreversibleMigrationWithoutBackup
        );
        assert!(err.label().contains("strand the data"));
        // Base gates still apply (unverified manifest).
        let err =
            plan_rollback_detailed(&req(MigrationFlags::default()), &m, false, &Channel::Stable)
                .unwrap_err();
        assert_eq!(
            err,
            DetailedRollbackRefusal::Base(Box::new(RollbackRefusal::ManifestNotVerified))
        );
        // Fingerprint changes with migration flags.
        let caution = req(MigrationFlags {
            schema_migrated_forward: true,
            backup_taken: true,
            downgrade_migration_supported: None,
        });
        let caution_plan = plan_rollback_detailed(&caution, &m, true, &Channel::Stable).unwrap();
        assert_ne!(
            plan.confirmation_fingerprint,
            caution_plan.confirmation_fingerprint
        );
        assert_eq!(
            caution_plan.migration.level,
            MigrationLevel::CautionUnknownSupport
        );
    }

    #[test]
    fn chief2141_update_plan_refuses_invalid_manifest_and_duplicate_installed() {
        // A "verified" caller-built manifest no signed manifest
        // could carry (bad hash, rollout over 100) must block
        // the whole plan, not produce steps the download path
        // would refuse or a wave that bypasses staging.
        let installed = vec![("crabby-notes".to_string(), v("1.0.0"))];
        let policy = UpdatePolicy {
            device_id: "device-42".into(),
            ..Default::default()
        };
        for mutate in [
            (|m: &mut Manifest| m.entries[0].sha256_hex = "nope".into()) as fn(&mut Manifest),
            |m: &mut Manifest| m.rollout_percent = Some(200),
            |m: &mut Manifest| m.entries[0].size_bytes = 0,
        ] {
            let mut m = manifest("stable", vec![entry("crabby-notes", "1.2.0")]);
            mutate(&mut m);
            let plan = build_update_plan(&installed, Some(&m), true, &policy, &[], 100);
            assert!(!plan.can_proceed(), "{plan:?}");
            assert!(plan.steps.is_empty(), "{plan:?}");
            assert!(
                plan.blockers.iter().any(|b| b.contains("invalid")),
                "{:?}",
                plan.blockers
            );
        }
        // Duplicate installed rows for one app are caller
        // corruption: never two offers/steps for one app.
        let dup = vec![
            ("crabby-notes".to_string(), v("1.0.0")),
            ("crabby-notes".to_string(), v("1.1.0")),
        ];
        let m = manifest("stable", vec![entry("crabby-notes", "1.2.0")]);
        let plan = build_update_plan(&dup, Some(&m), true, &policy, &[], 100);
        assert!(!plan.can_proceed(), "{plan:?}");
        assert!(
            plan.blockers.iter().any(|b| b.contains("duplicate")),
            "{:?}",
            plan.blockers
        );
    }

    #[test]
    fn chief2141_detailed_rollback_signature_refusal_outranks_schema() {
        // Downgrade-across-schema blocking must not mask the
        // more fundamental refusal: an unverified manifest is
        // refused as unverified even when migration would
        // also block. Both fail closed; the named reason must
        // be the signature gate.
        let m = manifest("stable", vec![entry("crabby-notes", "1.1.0")]);
        let h = VersionHistory::default();
        let installed = v("1.2.0");
        let target = v("1.1.0");
        let req = RollbackRequest {
            app_id: "crabby-notes",
            installed: &installed,
            target: &target,
            history: &h,
            retention: RetentionPolicy::default(),
            migration: MigrationFlags {
                schema_migrated_forward: true,
                backup_taken: false,
                downgrade_migration_supported: Some(false),
            },
            user_confirmed: true,
            data_risk_acknowledged: true,
            now_unix: 400,
        };
        let err = plan_rollback_detailed(&req, &m, false, &Channel::Stable).unwrap_err();
        assert_eq!(
            err,
            DetailedRollbackRefusal::Base(Box::new(RollbackRefusal::ManifestNotVerified))
        );
        // Verified + irreversible schema still blocks by name.
        let err = plan_rollback_detailed(&req, &m, true, &Channel::Stable).unwrap_err();
        assert_eq!(
            err,
            DetailedRollbackRefusal::IrreversibleMigrationWithoutBackup
        );
    }

    #[test]
    fn channel_switch_report_never_downgrades() {
        let installed = vec![
            ("crabby-notes".to_string(), v("2.0.0")), // beta ahead of stable
            ("crabby-files".to_string(), v("1.0.0")), // stable caught up
            ("crabby-paint".to_string(), v("1.0.0")), // not in target manifest
        ];
        let stable = manifest(
            "stable",
            vec![
                entry("crabby-notes", "1.9.0"),
                entry("crabby-files", "1.0.0"),
            ],
        );
        let report =
            channel_switch_report(&Channel::Beta, &Channel::Stable, &installed, Some(&stable));
        assert_eq!(report.wait_for_catch_up, 1);
        assert_eq!(report.seamless, 1);
        assert_eq!(report.unknown_target, 1);
        assert!(report.blockers.is_empty());
        let notes = report
            .rows
            .iter()
            .find(|r| r.app_id == "crabby-notes")
            .unwrap();
        assert!(notes.action.contains("never downgraded"));
        assert!(report.summary().contains("beta -> stable"));
        // Moving to a less-stable channel: more frequent, no wait.
        let report = channel_switch_report(&Channel::Stable, &Channel::Nightly, &installed, None);
        assert_eq!(report.more_frequent, 3);
        // A manifest for the wrong channel is not trusted as
        // the target latest.
        let report = channel_switch_report(
            &Channel::Beta,
            &Channel::Stable,
            &installed,
            Some(&manifest("nightly", vec![entry("crabby-notes", "9.0.0")])),
        );
        assert_eq!(report.blockers.len(), 1);
        assert_eq!(report.unknown_target, 3);
        assert!(report.rows.iter().all(|r| r.target_latest.is_none()));
    }
    #[test]
    fn updates_report_orders_security_first_and_totals() {
        let offer = |app: &str, size: u64, delta: Option<u64>| UpdateOffer {
            app_id: app.into(),
            installed: v("1.0.0"),
            available: v("1.1.0"),
            size_bytes: size,
            release_notes: String::new(),
            delta_size_bytes: delta,
            security_floor: None,
            installed_revocation: None,
        };
        let evaluated = vec![
            (
                offer("held-app", 500, None),
                OfferDecision::Held { until_unix: 9 },
            ),
            (offer("plain-app", 1000, Some(250)), OfferDecision::Offer),
            (
                offer("sec-app", 800, None),
                OfferDecision::SecurityUpdate { floor: v("1.0.5") },
            ),
        ];
        let report = build_updates_report(&evaluated);
        assert_eq!(report.rows[0].app_id, "sec-app");
        assert_eq!(report.rows[1].app_id, "plain-app");
        assert_eq!(report.rows[2].app_id, "held-app");
        assert_eq!(report.security_count, 1);
        assert_eq!(report.held_count, 1);
        // Held bytes are not in the download total.
        assert_eq!(report.total_download_bytes, 800 + 250);
        assert_eq!(report.total_delta_saving_bytes, 750);
        assert!(report.report_text().contains("plan only"));
        assert!(build_updates_report(&[]).summary().contains("0 update(s)"));
    }

    #[test]
    fn proof56_fingerprint_binds_artifact_identity() {
        let installed = vec![("crabby-notes".to_string(), v("1.0.0"))];
        let policy = UpdatePolicy::default();
        let base = manifest("stable", vec![entry("crabby-notes", "1.2.0")]);
        let plan = build_update_plan(&installed, Some(&base), true, &policy, &[], 1_000);
        assert!(plan.can_proceed(), "{:?}", plan.blockers);
        // Same app/version/size, different artifact identity or
        // signed-manifest terms: an approval for the base plan
        // must not verify against any of these.
        let mut variants: Vec<Manifest> = Vec::new();
        let mut m = base.clone();
        m.entries[0].sha256_hex = "cd".repeat(32);
        variants.push(m);
        let mut m = base.clone();
        m.entries[0].url = "https://other.invalid/crabby-notes.bin".into();
        variants.push(m);
        let mut m = base.clone();
        m.entries[0].release_notes = "different notes".into();
        variants.push(m);
        let mut m = base.clone();
        m.expires_at = Some("2027-01-18T00:00:00Z".into());
        variants.push(m);
        let mut m = base.clone();
        m.rollout_percent = Some(100);
        variants.push(m);
        for variant in &variants {
            let other = build_update_plan(&installed, Some(variant), true, &policy, &[], 1_000);
            assert_ne!(
                plan.confirmation_fingerprint, other.confirmation_fingerprint,
                "variant {variant:?} replayed the base approval"
            );
            assert!(!verify_update_confirmation(
                &other,
                &plan.confirmation_fingerprint
            ));
        }
        // Rollback approval likewise binds the artifact URL,
        // not only size+hash.
        let mut h = VersionHistory::default();
        h.record(v("1.0.0"), 100, true);
        h.record(v("1.1.0"), 200, true);
        h.record(v("1.2.0"), 300, false);
        let (installed_v, target_v) = (v("1.2.0"), v("1.1.0"));
        let req = RollbackRequest {
            app_id: "crabby-notes",
            installed: &installed_v,
            target: &target_v,
            history: &h,
            retention: RetentionPolicy::default(),
            migration: MigrationFlags::default(),
            user_confirmed: true,
            data_risk_acknowledged: true,
            now_unix: 400,
        };
        let rb = manifest("stable", vec![entry("crabby-notes", "1.1.0")]);
        let rb_plan = plan_rollback_detailed(&req, &rb, true, &Channel::Stable).unwrap();
        let mut rb_other = rb.clone();
        rb_other.entries[0].url = "https://other.invalid/crabby-notes.bin".into();
        let rb_other_plan =
            plan_rollback_detailed(&req, &rb_other, true, &Channel::Stable).unwrap();
        assert_ne!(
            rb_plan.confirmation_fingerprint,
            rb_other_plan.confirmation_fingerprint
        );
    }
}
