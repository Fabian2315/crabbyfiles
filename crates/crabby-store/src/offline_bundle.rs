//! Offline install-bundle planner (Leap-14).
//!
//! Everything else in this crate assumes the device can
//! reach a manifest: [`crate::update_plan`] composes offers,
//! [`crate::entitlement`] decides access, [`crate::deps`]
//! resolves relations, [`crate::rollout_plan`] stages waves.
//! Nothing plans the air-gapped case — carrying a set of
//! apps to a machine with no network on removable media (or
//! a local mirror directory) and installing them there in
//! the right order with proof nothing was swapped in
//! transit. This module is that pure planner:
//!
//! * [`plan_offline_bundle`] — dependency closure and
//!   install order from the existing resolver (reused, not
//!   duplicated: signed `depends:`/`conflicts:` relations,
//!   revoked versions and conflicts block exactly as they do
//!   online), then the bundle-specific discipline on top:
//!   every artifact pinned by size + SHA-256 from the
//!   already-verified manifest, malformed hashes and
//!   zero-size artifacts refused, manifest age checked
//!   against a freshness budget (an old bundle silently
//!   installs old, possibly since-revoked builds), and
//!   sequential volume packing for fixed-capacity media.
//!   Packing is in install order, next-fit: volume 1
//!   installs completely before volume 2 is needed, so a
//!   target never needs two volumes mounted at once, and an
//!   artifact larger than one volume blocks the plan instead
//!   of being split (artifacts are verified whole or not at
//!   all — there is no honest split-artifact install here).
//! * **Purpose matters** — a bundle for a *fresh* machine
//!   must carry artifacts even for apps the *source* machine
//!   already has satisfied (and blocks when the manifest
//!   carries no artifact for that exact version); a bundle
//!   to *update this* machine skips already-satisfied apps
//!   and says so per item.
//! * **Target space** — peak install bytes from the
//!   resolver, plus the bundle itself when it will sit on
//!   the target disk, checked against caller-supplied free
//!   space; unknown free space is reported unknown, never
//!   assumed sufficient.
//! * [`verify_bundle_contents`] — the receiving side: a
//!   present-file list (app, version, size, SHA-256) checked
//!   against the plan. Missing, extra, duplicated or
//!   mismatched items are named; only an exact match is
//!   complete. Extra files are reported, never silently
//!   ignored (an unexpected artifact on install media is
//!   exactly what verification exists to catch).
//! * A confirmation fingerprint (FNV-1a over the canonical
//!   item lines, explicitly non-cryptographic) binds an
//!   approval to this exact bundle, like the update plan's.
//!
//! Pure planning over caller-supplied, already-verified
//! facts: nothing here fetches, downloads, copies, signs or
//! installs anything, and no telemetry is involved. The
//! signed manifest remains the trust root; this module
//! cannot make an unverified artifact trustworthy and
//! refuses to plan around one. Honest limit: entitlement is
//! not re-decided here — a bundle carrying a paid app still
//! needs [`crate::entitlement`] to allow it on the target.

use std::collections::{BTreeMap, HashSet};

use crate::deps::{resolve_install_full, AppRelations, ResolveAction};
use crate::version_range::{OptionalPolicy, RangedRelation};
use crate::{ManifestEntry, Version};

/// Most artifacts one bundle plan will carry.
pub const MAX_BUNDLE_ITEMS: usize = 10_000;
/// Most volumes one bundle may span.
pub const MAX_BUNDLE_VOLUMES: usize = 64;
const DAY: u64 = 86_400;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BundlePurpose {
    /// Carry everything needed to install on a machine that
    /// has none of it, regardless of the source's state.
    FreshMachine,
    /// Carry only what this machine still needs to download.
    UpdateThisMachine,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BundlePolicy {
    pub purpose: BundlePurpose,
    /// Capacity of one removable volume, if media-bound.
    /// `None` = single unbounded bundle (local directory).
    pub volume_capacity_bytes: Option<u64>,
    /// Bytes reserved on every volume for the manifest copy
    /// and index.
    pub volume_overhead_bytes: u64,
    /// Refuse a manifest older than this many days.
    pub max_manifest_age_days: u32,
    /// Free bytes on the target, if known.
    pub target_free_bytes: Option<u64>,
    /// The bundle itself will occupy target disk during
    /// install (counted in the space check).
    pub bundle_on_target: bool,
}

impl Default for BundlePolicy {
    fn default() -> Self {
        Self {
            purpose: BundlePurpose::FreshMachine,
            volume_capacity_bytes: None,
            volume_overhead_bytes: 1_048_576,
            max_manifest_age_days: 30,
            target_free_bytes: None,
            bundle_on_target: true,
        }
    }
}

impl BundlePolicy {
    pub fn validate(&self) -> Result<(), String> {
        if self.max_manifest_age_days > 3_650 {
            return Err(format!(
                "max_manifest_age_days {} over 3650",
                self.max_manifest_age_days
            ));
        }
        if let Some(cap) = self.volume_capacity_bytes {
            if cap <= self.volume_overhead_bytes {
                return Err("volume capacity must exceed the per-volume overhead".into());
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BundleItem {
    pub app_id: String,
    pub version: Version,
    pub size_bytes: u64,
    pub sha256_hex: String,
    /// 1-based volume this artifact rides on.
    pub volume: usize,
    /// 0-based install order (dependencies first).
    pub install_order: usize,
    pub action: ResolveAction,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BundleVolume {
    pub index: usize,
    pub item_count: usize,
    pub used_bytes: u64,
    pub capacity_bytes: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BundleBlocker {
    Resolver(String),
    ArtifactMissing {
        app_id: String,
        version: String,
    },
    ArtifactMalformed {
        app_id: String,
        reason: String,
    },
    DuplicateOffered {
        app_id: String,
    },
    ArtifactTooLargeForVolume {
        app_id: String,
        size: u64,
        capacity: u64,
    },
    TooManyVolumes {
        needed: usize,
    },
    ManifestStale {
        age_secs: u64,
        budget_days: u32,
    },
    ManifestFromFuture,
    TargetSpaceInsufficient {
        needed: u64,
        available: u64,
    },
    NothingToBundle,
}

impl BundleBlocker {
    pub fn describe(&self) -> String {
        match self {
            BundleBlocker::Resolver(msg) => msg.clone(),
            BundleBlocker::ArtifactMissing { app_id, version } => format!(
                "no manifest artifact for {app_id} {version} (needed for a fresh-machine bundle)"
            ),
            BundleBlocker::ArtifactMalformed { app_id, reason } => {
                format!("artifact for {app_id} is malformed: {reason}")
            }
            BundleBlocker::DuplicateOffered { app_id } => {
                format!("manifest offers {app_id} more than once; refusing to guess")
            }
            BundleBlocker::ArtifactTooLargeForVolume {
                app_id,
                size,
                capacity,
            } => format!(
                "{app_id} artifact ({size} bytes) exceeds one volume ({capacity} bytes) and artifacts are never split"
            ),
            BundleBlocker::TooManyVolumes { needed } => {
                format!("bundle needs {needed} volumes, over the {MAX_BUNDLE_VOLUMES} cap")
            }
            BundleBlocker::ManifestStale { age_secs, budget_days } => format!(
                "manifest is {age_secs}s old, over the {budget_days}-day freshness budget; re-export from a current manifest"
            ),
            BundleBlocker::ManifestFromFuture => {
                "manifest generation time is in the future (clock skew)".into()
            }
            BundleBlocker::TargetSpaceInsufficient { needed, available } => format!(
                "target needs {needed} bytes peak but only {available} are free"
            ),
            BundleBlocker::NothingToBundle => {
                "nothing to bundle: every requested app is already satisfied".into()
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OfflineBundlePlan {
    pub items: Vec<BundleItem>,
    pub volumes: Vec<BundleVolume>,
    pub total_bytes: u64,
    /// Peak target bytes (install peak + bundle if on target).
    pub target_peak_bytes: u64,
    pub blockers: Vec<BundleBlocker>,
    pub warnings: Vec<String>,
    /// Non-cryptographic confirmation fingerprint (FNV-1a).
    pub fingerprint: String,
}

impl OfflineBundlePlan {
    pub fn can_proceed(&self) -> bool {
        self.blockers.is_empty() && !self.items.is_empty()
    }
    pub fn summary(&self) -> String {
        format!(
            "offline bundle: {} item(s), {} byte(s) on {} volume(s), {} blocker(s) [{}]",
            self.items.len(),
            self.total_bytes,
            self.volumes.len(),
            self.blockers.len(),
            self.fingerprint
        )
    }
}

fn fingerprint(items: &[BundleItem]) -> String {
    // FNV-1a 64 over canonical lines. Confirmation binding
    // only; artifact integrity is the pinned SHA-256s.
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for item in items {
        let line = format!(
            "{}|{}|{}|{}|{}\n",
            item.install_order, item.app_id, item.version.raw, item.size_bytes, item.sha256_hex
        );
        for byte in line.bytes() {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
    }
    format!("{hash:016x}")
}

fn valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit())
}

/// Plan an offline bundle. `offered` must come from a
/// signature-verified manifest (the caller's duty, exactly
/// as for [`resolve_install`]); `manifest_generated_unix`
/// is that manifest's generation time when known.
#[allow(clippy::too_many_arguments)]
pub fn plan_offline_bundle(
    requested: &[String],
    relations: &[AppRelations],
    offered: &[ManifestEntry],
    installed: &[(String, Version)],
    manifest_generated_unix: Option<u64>,
    policy: &BundlePolicy,
    now_unix: u64,
) -> Result<OfflineBundlePlan, String> {
    // Leap-20: signed ranged relations ride on the offered
    // entries themselves, so even this entry point honours
    // them (required pull/block, recommended included when
    // clean, optional only via the ranged variant's policy).
    let ranged: Vec<RangedRelation> = offered
        .iter()
        .flat_map(|entry| {
            entry.range_relations.iter().map(|rel| RangedRelation {
                app_id: entry.app_id.clone(),
                dependency: rel.dependency.clone(),
                kind: rel.kind,
                range: rel
                    .parsed_range()
                    .map(|r| r.canonical())
                    .unwrap_or_else(|| rel.range.clone()),
            })
        })
        .collect();
    plan_offline_bundle_ranged(
        requested,
        relations,
        &ranged,
        offered,
        installed,
        manifest_generated_unix,
        policy,
        &OptionalPolicy::new(),
        now_unix,
    )
}

/// Leap-20 ranged variant: caller ranged relations (merged
/// with signed ones by the caller) and the optional policy
/// (opt-ins, recommended on/off, download budget) apply to
/// the bundle closure; skipped recommendations are warnings,
/// never silent omissions from the media.
#[allow(clippy::too_many_arguments)]
pub fn plan_offline_bundle_ranged(
    requested: &[String],
    relations: &[AppRelations],
    ranged: &[RangedRelation],
    offered: &[ManifestEntry],
    installed: &[(String, Version)],
    manifest_generated_unix: Option<u64>,
    policy: &BundlePolicy,
    optional_policy: &OptionalPolicy,
    now_unix: u64,
) -> Result<OfflineBundlePlan, String> {
    policy.validate()?;
    if requested.len() > MAX_BUNDLE_ITEMS || offered.len() > MAX_BUNDLE_ITEMS {
        return Err(format!("over the {MAX_BUNDLE_ITEMS}-item bundle cap"));
    }
    let mut blockers: Vec<BundleBlocker> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();

    match manifest_generated_unix {
        Some(generated) if generated > now_unix => blockers.push(BundleBlocker::ManifestFromFuture),
        Some(generated) => {
            let age = now_unix - generated;
            if age > u64::from(policy.max_manifest_age_days).saturating_mul(DAY) {
                blockers.push(BundleBlocker::ManifestStale {
                    age_secs: age,
                    budget_days: policy.max_manifest_age_days,
                });
            }
        }
        None => warnings.push("manifest generation time unknown; freshness not checked".into()),
    }

    // Duplicate offered ids: the resolver would pick one;
    // a bundle must not guess which bytes travel.
    let mut offered_by_id: BTreeMap<&str, &ManifestEntry> = BTreeMap::new();
    for entry in offered {
        if offered_by_id.insert(entry.app_id.as_str(), entry).is_some()
            && !blockers.iter().any(|b| {
                matches!(b, BundleBlocker::DuplicateOffered { app_id } if app_id == &entry.app_id)
            })
        {
            blockers.push(BundleBlocker::DuplicateOffered {
                app_id: entry.app_id.clone(),
            });
        }
    }

    // For a fresh machine the source's installed state must
    // not shrink the bundle: resolve against an empty
    // installed set so every closure app needs its artifact.
    let full = match policy.purpose {
        BundlePurpose::FreshMachine => {
            resolve_install_full(requested, relations, ranged, offered, &[], optional_policy)
        }
        BundlePurpose::UpdateThisMachine => resolve_install_full(
            requested,
            relations,
            ranged,
            offered,
            installed,
            optional_policy,
        ),
    };
    for skipped in &full.skipped {
        warnings.push(format!(
            "{} {} not bundled: {}",
            skipped.kind.label(),
            skipped.app_id,
            skipped.reason
        ));
    }
    let resolution = full.plan;
    for blocker in &resolution.blockers {
        blockers.push(BundleBlocker::Resolver(blocker.clone()));
    }

    let mut items: Vec<BundleItem> = Vec::new();
    for resolved in &resolution.ordered {
        if resolved.action == ResolveAction::AlreadySatisfied {
            warnings.push(format!(
                "{} {} already satisfied on this machine; not bundled",
                resolved.app_id, resolved.version.raw
            ));
            continue;
        }
        let Some(entry) = offered_by_id.get(resolved.app_id.as_str()) else {
            blockers.push(BundleBlocker::ArtifactMissing {
                app_id: resolved.app_id.clone(),
                version: resolved.version.raw.clone(),
            });
            continue;
        };
        if entry.version != resolved.version {
            blockers.push(BundleBlocker::ArtifactMissing {
                app_id: resolved.app_id.clone(),
                version: resolved.version.raw.clone(),
            });
            continue;
        }
        if entry.size_bytes == 0 {
            blockers.push(BundleBlocker::ArtifactMalformed {
                app_id: entry.app_id.clone(),
                reason: "zero-size artifact".into(),
            });
            continue;
        }
        if !valid_sha256_hex(&entry.sha256_hex) {
            blockers.push(BundleBlocker::ArtifactMalformed {
                app_id: entry.app_id.clone(),
                reason: "SHA-256 pin is not 64 hex characters".into(),
            });
            continue;
        }
        if entry.is_revoked(&entry.version) {
            blockers.push(BundleBlocker::ArtifactMalformed {
                app_id: entry.app_id.clone(),
                reason: "offered version is revoked in the manifest".into(),
            });
            continue;
        }
        items.push(BundleItem {
            app_id: entry.app_id.clone(),
            version: entry.version.clone(),
            size_bytes: entry.size_bytes,
            sha256_hex: entry.sha256_hex.to_lowercase(),
            volume: 1,
            install_order: items.len(),
            action: resolved.action,
        });
    }
    if items.is_empty() {
        blockers.push(BundleBlocker::NothingToBundle);
    }

    // Sequential (next-fit) volume packing in install order.
    let mut volumes: Vec<BundleVolume> = Vec::new();
    if let Some(capacity) = policy.volume_capacity_bytes {
        let usable = capacity - policy.volume_overhead_bytes;
        let mut current_used = 0u64;
        let mut current_items = 0usize;
        let mut volume_index = 1usize;
        for item in &mut items {
            if item.size_bytes > usable {
                blockers.push(BundleBlocker::ArtifactTooLargeForVolume {
                    app_id: item.app_id.clone(),
                    size: item.size_bytes,
                    capacity: usable,
                });
                item.volume = volume_index;
                continue;
            }
            if current_items > 0 && current_used.saturating_add(item.size_bytes) > usable {
                volumes.push(BundleVolume {
                    index: volume_index,
                    item_count: current_items,
                    used_bytes: current_used.saturating_add(policy.volume_overhead_bytes),
                    capacity_bytes: Some(capacity),
                });
                volume_index += 1;
                current_used = 0;
                current_items = 0;
            }
            item.volume = volume_index;
            current_used = current_used.saturating_add(item.size_bytes);
            current_items += 1;
        }
        if current_items > 0 || volumes.is_empty() {
            volumes.push(BundleVolume {
                index: volume_index,
                item_count: current_items,
                used_bytes: current_used.saturating_add(policy.volume_overhead_bytes),
                capacity_bytes: Some(capacity),
            });
        }
        if volumes.len() > MAX_BUNDLE_VOLUMES {
            blockers.push(BundleBlocker::TooManyVolumes {
                needed: volumes.len(),
            });
        }
    } else if !items.is_empty() {
        volumes.push(BundleVolume {
            index: 1,
            item_count: items.len(),
            used_bytes: items.iter().fold(policy.volume_overhead_bytes, |acc, i| {
                acc.saturating_add(i.size_bytes)
            }),
            capacity_bytes: None,
        });
    }

    let total_bytes = items
        .iter()
        .fold(0u64, |acc, i| acc.saturating_add(i.size_bytes));
    let target_peak_bytes =
        resolution
            .total_peak_bytes
            .saturating_add(if policy.bundle_on_target {
                total_bytes.saturating_add(policy.volume_overhead_bytes)
            } else {
                0
            });
    match policy.target_free_bytes {
        Some(free) if free < target_peak_bytes && !items.is_empty() => {
            blockers.push(BundleBlocker::TargetSpaceInsufficient {
                needed: target_peak_bytes,
                available: free,
            });
        }
        None => warnings.push("target free space unknown; space not checked".into()),
        _ => {}
    }

    let fp = fingerprint(&items);
    Ok(OfflineBundlePlan {
        items,
        volumes,
        total_bytes,
        target_peak_bytes,
        blockers,
        warnings,
        fingerprint: fp,
    })
}

/// One artifact found on received bundle media.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PresentArtifact {
    pub app_id: String,
    pub version: String,
    pub size_bytes: u64,
    pub sha256_hex: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BundleContentsReport {
    pub complete: bool,
    pub missing: Vec<String>,
    pub extra: Vec<String>,
    pub mismatched: Vec<String>,
    pub duplicates: Vec<String>,
}

impl BundleContentsReport {
    pub fn summary(&self) -> String {
        if self.complete {
            "bundle contents exact: every planned artifact present and pinned".into()
        } else {
            format!(
                "bundle contents incomplete: {} missing, {} extra, {} mismatched, {} duplicate(s)",
                self.missing.len(),
                self.extra.len(),
                self.mismatched.len(),
                self.duplicates.len()
            )
        }
    }
}

/// Receiving-side check: present media contents against the
/// plan, exact-match only.
pub fn verify_bundle_contents(
    plan: &OfflineBundlePlan,
    present: &[PresentArtifact],
) -> Result<BundleContentsReport, String> {
    if present.len() > MAX_BUNDLE_ITEMS {
        return Err(format!("over the {MAX_BUNDLE_ITEMS}-item bundle cap"));
    }
    let mut report = BundleContentsReport::default();
    // Duplicate planned records are inconsistent facts, not
    // last-wins: report them and never call the bundle exact.
    let mut planned: BTreeMap<&str, &BundleItem> = BTreeMap::new();
    for item in &plan.items {
        if planned.insert(item.app_id.as_str(), item).is_some()
            && !report.duplicates.contains(&item.app_id)
        {
            report.duplicates.push(item.app_id.clone());
        }
    }
    let mut seen: HashSet<&str> = HashSet::new();
    for artifact in present {
        if !seen.insert(artifact.app_id.as_str()) {
            report.duplicates.push(artifact.app_id.clone());
            continue;
        }
        match planned.get(artifact.app_id.as_str()) {
            None => report.extra.push(artifact.app_id.clone()),
            Some(item) => {
                if artifact.version != item.version.raw
                    || artifact.size_bytes != item.size_bytes
                    || !artifact.sha256_hex.eq_ignore_ascii_case(&item.sha256_hex)
                {
                    report.mismatched.push(format!(
                        "{}: expected {} {} bytes sha256 {}, found {} {} bytes sha256 {}",
                        item.app_id,
                        item.version.raw,
                        item.size_bytes,
                        item.sha256_hex,
                        artifact.version,
                        artifact.size_bytes,
                        artifact.sha256_hex
                    ));
                }
            }
        }
    }
    for item in &plan.items {
        if !seen.contains(item.app_id.as_str()) {
            report.missing.push(item.app_id.clone());
        }
    }
    report.complete = report.missing.is_empty()
        && report.extra.is_empty()
        && report.mismatched.is_empty()
        && report.duplicates.is_empty()
        && !plan.items.is_empty();
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::deps::Dependency;

    const NOW: u64 = 1_800_000_000;

    fn entry(app_id: &str, version: &str, size: u64) -> ManifestEntry {
        ManifestEntry {
            app_id: app_id.into(),
            version: Version::parse(version).unwrap(),
            size_bytes: size,
            sha256_hex: "a".repeat(64),
            url: format!("https://example.invalid/{app_id}.zip"),
            release_notes: String::new(),
            deltas: Vec::new(),
            security_floor: None,
            revoked: Vec::new(),
            depends_on: Vec::new(),
            conflicts_with: Vec::new(),
            range_relations: Vec::new(),
        }
    }

    fn plan(
        requested: &[&str],
        relations: &[AppRelations],
        offered: &[ManifestEntry],
        installed: &[(String, Version)],
        policy: &BundlePolicy,
    ) -> OfflineBundlePlan {
        plan_offline_bundle(
            &requested.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
            relations,
            offered,
            installed,
            Some(NOW - DAY),
            policy,
            NOW,
        )
        .unwrap()
    }

    #[test]
    fn fresh_bundle_carries_dependency_closure_in_order() {
        let offered = vec![
            entry("com.example.app", "2.0.0", 100),
            entry("com.example.lib", "1.0.0", 50),
        ];
        let relations = vec![AppRelations {
            app_id: "com.example.app".into(),
            depends_on: vec![Dependency {
                app_id: "com.example.lib".into(),
                min_version: None,
            }],
            conflicts_with: Vec::new(),
        }];
        // Source already has both; fresh-machine bundle still
        // carries both artifacts.
        let installed = vec![
            ("com.example.app".into(), Version::parse("2.0.0").unwrap()),
            ("com.example.lib".into(), Version::parse("1.0.0").unwrap()),
        ];
        let p = plan(
            &["com.example.app"],
            &relations,
            &offered,
            &installed,
            &BundlePolicy::default(),
        );
        assert!(p.can_proceed(), "{:?}", p.blockers);
        assert_eq!(p.items.len(), 2);
        assert_eq!(p.items[0].app_id, "com.example.lib");
        assert_eq!(p.total_bytes, 150);
    }

    #[test]
    fn update_bundle_skips_satisfied_and_blocks_when_empty() {
        let offered = vec![entry("com.example.app", "2.0.0", 100)];
        let installed = vec![("com.example.app".into(), Version::parse("2.0.0").unwrap())];
        let policy = BundlePolicy {
            purpose: BundlePurpose::UpdateThisMachine,
            ..BundlePolicy::default()
        };
        let p = plan(&["com.example.app"], &[], &offered, &installed, &policy);
        assert!(!p.can_proceed());
        assert!(p
            .blockers
            .iter()
            .any(|b| matches!(b, BundleBlocker::NothingToBundle)));
    }

    #[test]
    fn volume_packing_is_sequential_and_never_splits() {
        let offered = vec![
            entry("com.example.a", "1.0.0", 60),
            entry("com.example.b", "1.0.0", 60),
            entry("com.example.c", "1.0.0", 60),
        ];
        let policy = BundlePolicy {
            volume_capacity_bytes: Some(130),
            volume_overhead_bytes: 10,
            ..BundlePolicy::default()
        };
        let p = plan(
            &["com.example.a", "com.example.b", "com.example.c"],
            &[],
            &offered,
            &[],
            &policy,
        );
        assert!(p.can_proceed(), "{:?}", p.blockers);
        assert_eq!(p.volumes.len(), 2);
        assert_eq!(p.items[0].volume, 1);
        assert_eq!(p.items[1].volume, 1);
        assert_eq!(p.items[2].volume, 2);

        let offered = vec![entry("com.example.big", "1.0.0", 1_000)];
        let p = plan(&["com.example.big"], &[], &offered, &[], &policy);
        assert!(p
            .blockers
            .iter()
            .any(|b| matches!(b, BundleBlocker::ArtifactTooLargeForVolume { .. })));
    }

    #[test]
    fn stale_or_future_manifest_blocks() {
        let offered = vec![entry("com.example.a", "1.0.0", 10)];
        let stale = plan_offline_bundle(
            &["com.example.a".into()],
            &[],
            &offered,
            &[],
            Some(NOW - 60 * DAY),
            &BundlePolicy::default(),
            NOW,
        )
        .unwrap();
        assert!(stale
            .blockers
            .iter()
            .any(|b| matches!(b, BundleBlocker::ManifestStale { .. })));
        let future = plan_offline_bundle(
            &["com.example.a".into()],
            &[],
            &offered,
            &[],
            Some(NOW + DAY),
            &BundlePolicy::default(),
            NOW,
        )
        .unwrap();
        assert!(future
            .blockers
            .iter()
            .any(|b| matches!(b, BundleBlocker::ManifestFromFuture)));
    }

    #[test]
    fn malformed_duplicate_and_revoked_artifacts_refused() {
        let mut bad_hash = entry("com.example.a", "1.0.0", 10);
        bad_hash.sha256_hex = "xyz".into();
        let p = plan(
            &["com.example.a"],
            &[],
            &[bad_hash],
            &[],
            &BundlePolicy::default(),
        );
        assert!(p
            .blockers
            .iter()
            .any(|b| matches!(b, BundleBlocker::ArtifactMalformed { .. })));

        let dup = vec![
            entry("com.example.a", "1.0.0", 10),
            entry("com.example.a", "1.0.0", 10),
        ];
        let p = plan(&["com.example.a"], &[], &dup, &[], &BundlePolicy::default());
        assert!(p
            .blockers
            .iter()
            .any(|b| matches!(b, BundleBlocker::DuplicateOffered { .. })));
    }

    #[test]
    fn target_space_checked_when_known() {
        let offered = vec![entry("com.example.a", "1.0.0", 1_000_000)];
        let policy = BundlePolicy {
            target_free_bytes: Some(10),
            ..BundlePolicy::default()
        };
        let p = plan(&["com.example.a"], &[], &offered, &[], &policy);
        assert!(p
            .blockers
            .iter()
            .any(|b| matches!(b, BundleBlocker::TargetSpaceInsufficient { .. })));
    }

    #[test]
    fn contents_verification_exact_match_only() {
        let offered = vec![
            entry("com.example.a", "1.0.0", 10),
            entry("com.example.b", "1.0.0", 20),
        ];
        let p = plan(
            &["com.example.a", "com.example.b"],
            &[],
            &offered,
            &[],
            &BundlePolicy::default(),
        );
        let present: Vec<PresentArtifact> = p
            .items
            .iter()
            .map(|i| PresentArtifact {
                app_id: i.app_id.clone(),
                version: i.version.raw.clone(),
                size_bytes: i.size_bytes,
                sha256_hex: i.sha256_hex.clone(),
            })
            .collect();
        assert!(verify_bundle_contents(&p, &present).unwrap().complete);

        let mut tampered = present.clone();
        tampered[0].sha256_hex = "b".repeat(64);
        let report = verify_bundle_contents(&p, &tampered).unwrap();
        assert!(!report.complete && report.mismatched.len() == 1);

        let report = verify_bundle_contents(&p, &present[..1]).unwrap();
        assert_eq!(report.missing, vec!["com.example.b".to_string()]);

        let mut extra = present.clone();
        extra.push(PresentArtifact {
            app_id: "com.example.evil".into(),
            version: "9.9.9".into(),
            size_bytes: 1,
            sha256_hex: "c".repeat(64),
        });
        let report = verify_bundle_contents(&p, &extra).unwrap();
        assert!(!report.complete && report.extra.len() == 1);
    }

    #[test]
    fn proof51_duplicate_planned_items_are_not_complete() {
        let offered = vec![entry("com.example.a", "1.0.0", 10)];
        let mut p = plan(
            &["com.example.a"],
            &[],
            &offered,
            &[],
            &BundlePolicy::default(),
        );
        // A second planned record for the same app (different
        // version) must not resolve last-wins to complete.
        let mut dup = p.items[0].clone();
        dup.version = Version::parse("2.0.0").unwrap();
        p.items.push(dup);
        let present = vec![PresentArtifact {
            app_id: "com.example.a".into(),
            version: "2.0.0".into(),
            size_bytes: 10,
            sha256_hex: "a".repeat(64),
        }];
        let report = verify_bundle_contents(&p, &present).unwrap();
        assert!(!report.complete, "{}", report.summary());
        assert!(!report.duplicates.is_empty(), "{report:?}");
    }

    #[test]
    fn fingerprint_binds_contents() {
        let a = plan(
            &["com.example.a"],
            &[],
            &[entry("com.example.a", "1.0.0", 10)],
            &[],
            &BundlePolicy::default(),
        );
        let b = plan(
            &["com.example.a"],
            &[],
            &[entry("com.example.a", "1.0.1", 10)],
            &[],
            &BundlePolicy::default(),
        );
        assert_ne!(a.fingerprint, b.fingerprint);
        assert_eq!(a.fingerprint.len(), 16);
    }

    #[test]
    fn policy_validation() {
        let policy = BundlePolicy {
            volume_capacity_bytes: Some(10),
            volume_overhead_bytes: 10,
            ..BundlePolicy::default()
        };
        assert!(policy.validate().is_err());
    }
}
