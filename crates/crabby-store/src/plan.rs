//! Install/update plan: what would actually happen if the user
//! pressed Get/Update, step by step, with honesty about which
//! steps are real, simulated, or blocked.
//!
//! The shipped GUI has no production store server or signing key,
//! so without a signature-verified manifest entry a plan is
//! `simulated_only` and says so. With a verified entry the plan is
//! real: exact download size, SHA-256 verification, staging that
//! never executes an installer. An unverified manifest entry is a
//! blocker, never silently trusted.

use crate::preflight::{assess_space, SpaceRequirement, SpaceVerdict};
use crate::{format_bytes, AppEntry, Availability, InstallState, Manifest, ManifestEntry};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlanStepStatus {
    Done,
    Ready,
    InProgress,
    Blocked,
    Simulated,
    Pending,
}

impl PlanStepStatus {
    pub fn label(self) -> &'static str {
        match self {
            PlanStepStatus::Done => "Done",
            PlanStepStatus::Ready => "Ready",
            PlanStepStatus::InProgress => "In progress",
            PlanStepStatus::Blocked => "Blocked",
            PlanStepStatus::Simulated => "Simulated",
            PlanStepStatus::Pending => "Pending",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlanStep {
    pub title: String,
    pub detail: String,
    pub status: PlanStepStatus,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstallPlan {
    pub headline: String,
    /// True only when every step can really run (verified manifest).
    pub can_proceed_real: bool,
    /// True when pressing Get would only simulate a download.
    pub simulated_only: bool,
    /// Exact bytes to download when known; `None` is never invented.
    pub download_bytes: Option<u64>,
    /// Disk-space verdict at peak (staged + installed copies)
    /// when a verified size is known; `None` when no download is
    /// planned or no verified size exists to check against.
    pub space: Option<SpaceVerdict>,
    pub steps: Vec<PlanStep>,
    pub blockers: Vec<String>,
}

fn step(title: &str, detail: String, status: PlanStepStatus) -> PlanStep {
    PlanStep {
        title: title.into(),
        detail,
        status,
    }
}

/// Build the plan for `entry` in `state`. `manifest` is the signed
/// manifest's entry for this app when one was fetched/loaded;
/// `manifest_verified` must be true only after Ed25519 verification
/// against a pinned key actually passed. Free space is reported
/// unchecked; prefer [`build_install_plan_with_space`] with a real
/// probe of the destination volume.
pub fn build_install_plan(
    entry: &AppEntry,
    state: &InstallState,
    manifest: Option<&ManifestEntry>,
    manifest_verified: bool,
) -> InstallPlan {
    build_install_plan_with_space(entry, state, manifest, manifest_verified, None)
}

/// [`build_install_plan`] plus the destination volume's real free
/// space (`crate::preflight::available_space_bytes` of the stage
/// root; `None` = unprobeable, labeled unchecked). A known
/// shortfall at peak (staged + installed copies) is a blocker:
/// `can_proceed_real` is false and the download step is Blocked,
/// matching the refusal `remote::download_and_stage` will make
/// before fetching anything.
pub fn build_install_plan_with_space(
    entry: &AppEntry,
    state: &InstallState,
    manifest: Option<&ManifestEntry>,
    manifest_verified: bool,
    available_bytes: Option<u64>,
) -> InstallPlan {
    let mut steps = Vec::new();
    let mut blockers = Vec::new();

    // A signature-verified manifest entry outranks a stale local
    // Planned label (merge_remote_catalog flips it to Available);
    // without one, planned means nothing can install.
    if (entry.availability == Availability::Planned || !entry.installable())
        && !(manifest_verified && manifest.is_some())
    {
        blockers.push("Planned app: no build exists yet, so nothing can install.".into());
        steps.push(step(
            "Availability",
            "Roadmap entry only; no version or artifact exists.".into(),
            PlanStepStatus::Blocked,
        ));
        return InstallPlan {
            headline: format!("{} is not installable yet", entry.name),
            can_proceed_real: false,
            simulated_only: false,
            download_bytes: None,
            space: None,
            steps,
            blockers,
        };
    }

    if let Some(m) = manifest {
        if m.app_id != entry.id {
            blockers.push(format!(
                "Manifest entry is for {}, not {}; refusing to plan from it.",
                m.app_id, entry.id
            ));
            steps.push(step(
                "Manifest entry",
                "Entry app id does not match this app.".into(),
                PlanStepStatus::Blocked,
            ));
            return InstallPlan {
                headline: format!("{} cannot install from that manifest entry", entry.name),
                can_proceed_real: false,
                simulated_only: false,
                download_bytes: None,
                space: None,
                steps,
                blockers,
            };
        }
    }
    // A "verified" entry no valid signed manifest could carry
    // (bad hash, implausible size, plain-http/traversing URL,
    // floor above the offer, malformed delta/relations) is a
    // blocker, never a ready plan: the download/stage path
    // would refuse it, so can_proceed_real must not claim
    // otherwise. Reuse the manifest validator over exactly
    // this entry so the two gates cannot drift.
    if manifest_verified {
        if let Some(m) = manifest {
            let probe = Manifest {
                channel: "stable".into(),
                generated_at: "2026-01-01T00:00:00Z".into(),
                expires_at: None,
                rollout_percent: None,
                entries: vec![m.clone()],
            };
            if let Err(e) = probe.validate() {
                blockers.push(format!(
                    "Verified manifest entry is invalid and cannot install: {e}"
                ));
                steps.push(step(
                    "Manifest entry",
                    "Entry fails signed-manifest validation; refusing to plan from it.".into(),
                    PlanStepStatus::Blocked,
                ));
                return InstallPlan {
                    headline: format!("{} cannot install from that manifest entry", entry.name),
                    can_proceed_real: false,
                    simulated_only: false,
                    download_bytes: None,
                    space: None,
                    steps,
                    blockers,
                };
            }
        }
    }
    if state.is_busy() {
        blockers.push("Another operation for this app is already in progress.".into());
    }
    let installed = state.installed_version().cloned();
    let target = manifest
        .map(|m| m.version.clone())
        .or_else(|| entry.version.clone());
    let is_update = matches!(state, InstallState::UpdateAvailable { .. })
        || installed
            .as_ref()
            .zip(target.as_ref())
            .is_some_and(|(i, t)| t > i);

    if let (Some(inst), Some(tgt)) = (&installed, &target) {
        if tgt < inst && manifest_verified {
            // Downgrades ride the rollback planner with consent,
            // never the ordinary install plan.
            blockers.push(format!(
                "Manifest lists v{tgt}, older than installed v{inst}; use the rollback flow, not install."
            ));
            steps.push(step(
                "Downgrade",
                "Older than installed; rollback needs explicit confirmation.".into(),
                PlanStepStatus::Blocked,
            ));
            return InstallPlan {
                headline: format!("{} v{tgt} is older than installed v{inst}", entry.name),
                can_proceed_real: false,
                simulated_only: false,
                download_bytes: None,
                space: None,
                steps,
                blockers,
            };
        }
    }
    // A yanked offered build blocks the plan outright, even
    // when it is also the installed build (never report a
    // revoked install as simply up to date). Only a verified
    // manifest's revocation is trusted.
    if manifest_verified {
        if let Some(r) = manifest.and_then(|m| m.revocation(&m.version)) {
            blockers.push(format!(
                "v{} was revoked by the publisher ({}); it will not be offered, staged, or installed.",
                r.version, r.reason
            ));
            steps.push(step(
                "Revocation",
                format!("Publisher yanked v{}: {}", r.version, r.reason),
                PlanStepStatus::Blocked,
            ));
            return InstallPlan {
                headline: format!("{} v{} was revoked by the publisher", entry.name, r.version),
                can_proceed_real: false,
                simulated_only: false,
                download_bytes: None,
                space: None,
                steps,
                blockers,
            };
        }
    }

    if let (Some(inst), Some(tgt)) = (&installed, &target) {
        if inst == tgt && !state.is_busy() {
            steps.push(step(
                "Installed",
                format!("v{inst} is installed and matches the catalog version."),
                PlanStepStatus::Done,
            ));
            steps.push(step(
                "Update check",
                if manifest_verified {
                    "Verified manifest lists no newer version.".into()
                } else {
                    "No verified remote manifest is configured, so a newer release cannot be ruled out.".into()
                },
                if manifest_verified {
                    PlanStepStatus::Done
                } else {
                    PlanStepStatus::Blocked
                },
            ));
            return InstallPlan {
                headline: format!("{} v{inst} is installed", entry.name),
                can_proceed_real: false,
                simulated_only: false,
                download_bytes: None,
                space: None,
                steps,
                blockers,
            };
        }
    }

    // Manifest trust gate.
    let verified_entry = match (manifest, manifest_verified) {
        (Some(m), true) => Some(m),
        (Some(_), false) => {
            blockers.push(
                "A manifest entry exists but its signature was not verified; refusing to trust its size, hash, or URL.".into(),
            );
            None
        }
        (None, _) => None,
    };
    steps.push(step(
        "Verify manifest signature",
        match (manifest, manifest_verified) {
            (Some(_), true) => "Ed25519 signature verified against the pinned key.".into(),
            (Some(_), false) => "Signature not verified; plan stops here.".into(),
            (None, _) => {
                "No remote manifest configured (no production store server or signing key yet)."
                    .into()
            }
        },
        match (manifest, manifest_verified) {
            (Some(_), true) => PlanStepStatus::Done,
            (Some(_), false) => PlanStepStatus::Blocked,
            (None, _) => PlanStepStatus::Simulated,
        },
    ));

    // Disk-space preflight: only a verified size can be checked.
    // Without one the step says so instead of inventing a size;
    // with one, a known shortfall blocks before any download.
    let space = verified_entry.map(|m| {
        assess_space(
            SpaceRequirement::for_entry(m, None).peak_bytes,
            available_bytes,
        )
    });
    if let Some(verdict @ SpaceVerdict::Insufficient { .. }) = space {
        blockers.push(format!("Not enough disk space: {}", verdict.detail()));
    }
    steps.push(step(
        "Check disk space",
        match space {
            Some(verdict) => verdict.detail(),
            None if manifest.is_some() => {
                "Cannot check: the manifest entry is unverified, so its size is not trusted.".into()
            }
            None => {
                "Cannot check yet: no verified artifact size exists in a simulated preview.".into()
            }
        },
        match space {
            Some(SpaceVerdict::Enough { .. }) => PlanStepStatus::Done,
            Some(SpaceVerdict::Insufficient { .. }) => PlanStepStatus::Blocked,
            // Unchecked is not "enough": Pending, never Done.
            Some(SpaceVerdict::Unknown { .. }) => PlanStepStatus::Pending,
            None if manifest.is_some() => PlanStepStatus::Blocked,
            None => PlanStepStatus::Simulated,
        },
    ));

    let download_bytes = verified_entry.map(|m| m.size_bytes);
    let busy = state.is_busy();
    let space_blocked = space.is_some_and(|v| v.blocks());
    let failed = matches!(state, InstallState::Failed { .. });
    steps.push(step(
        if is_update {
            "Download update"
        } else {
            "Download"
        },
        match verified_entry {
            Some(m) => format!(
                "{} from the signed manifest URL (exact size pinned).",
                format_bytes(m.size_bytes)
            ),
            None => {
                "Simulated preview download only; no artifact is fetched and the size is not real."
                    .into()
            }
        },
        if busy {
            PlanStepStatus::InProgress
        } else if space_blocked || failed {
            PlanStepStatus::Blocked
        } else if verified_entry.is_some() {
            PlanStepStatus::Ready
        } else if manifest.is_some() {
            PlanStepStatus::Blocked
        } else {
            PlanStepStatus::Simulated
        },
    ));
    steps.push(step(
        "Verify artifact SHA-256",
        match verified_entry {
            Some(m) => format!(
                "Hash must match {}… before staging.",
                m.sha256_hex.chars().take(12).collect::<String>()
            ),
            None => "Nothing real to verify in a simulated download.".into(),
        },
        if verified_entry.is_some() && (space_blocked || failed) {
            PlanStepStatus::Blocked
        } else if verified_entry.is_some() {
            PlanStepStatus::Pending
        } else if manifest.is_some() {
            PlanStepStatus::Blocked
        } else {
            PlanStepStatus::Simulated
        },
    ));
    steps.push(step(
        "Stage install",
        "Staged without executing any installer; previous version stays usable.".into(),
        if verified_entry.is_some() && (space_blocked || failed) {
            PlanStepStatus::Blocked
        } else if verified_entry.is_some() {
            PlanStepStatus::Pending
        } else if manifest.is_some() {
            PlanStepStatus::Blocked
        } else {
            PlanStepStatus::Simulated
        },
    ));

    if let InstallState::Failed {
        stage,
        reason,
        retryable,
        ..
    } = state
    {
        blockers.push(format!(
            "Last attempt failed at {}: {reason}{}",
            stage.label(),
            if *retryable { " (retryable)" } else { "" }
        ));
    }

    let simulated_only = verified_entry.is_none() && manifest.is_none();
    InstallPlan {
        headline: if is_update {
            format!(
                "Update {} {} -> {}",
                entry.name,
                installed.map(|v| format!("v{v}")).unwrap_or_default(),
                target.map(|v| format!("v{v}")).unwrap_or_default()
            )
        } else if simulated_only {
            format!("Install {} (simulated preview)", entry.name)
        } else {
            format!("Install {}", entry.name)
        },
        can_proceed_real: verified_entry.is_some() && blockers.is_empty(),
        simulated_only,
        download_bytes,
        space,
        steps,
        blockers,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{builtin_catalog, Version};

    fn entry() -> AppEntry {
        builtin_catalog().apps[0].clone()
    }
    fn manifest_entry() -> ManifestEntry {
        ManifestEntry {
            app_id: "com.crabbyfiles.files".into(),
            version: Version::parse("0.2.0").unwrap(),
            size_bytes: 8_388_608,
            sha256_hex: "a".repeat(64),
            url: "https://example.invalid/files.zip".into(),
            release_notes: String::new(),
            deltas: vec![],
            security_floor: None,
            revoked: Vec::new(),
            depends_on: Vec::new(),
            conflicts_with: Vec::new(),
            range_relations: Vec::new(),
        }
    }

    #[test]
    fn no_manifest_is_simulated_only_and_invents_no_size() {
        let plan = build_install_plan(&entry(), &InstallState::NotInstalled, None, false);
        assert!(plan.simulated_only);
        assert!(!plan.can_proceed_real);
        assert_eq!(plan.download_bytes, None);
        assert!(plan
            .steps
            .iter()
            .any(|s| s.status == PlanStepStatus::Simulated));
    }

    #[test]
    fn unverified_manifest_is_blocked_not_trusted() {
        let m = manifest_entry();
        let plan = build_install_plan(&entry(), &InstallState::NotInstalled, Some(&m), false);
        assert!(!plan.can_proceed_real);
        assert!(!plan.simulated_only);
        assert_eq!(plan.download_bytes, None);
        assert!(plan.blockers[0].contains("not verified"));
    }

    #[test]
    fn verified_manifest_gives_real_plan_with_exact_size() {
        let m = manifest_entry();
        let plan = build_install_plan(&entry(), &InstallState::NotInstalled, Some(&m), true);
        assert!(plan.can_proceed_real);
        assert_eq!(plan.download_bytes, Some(8_388_608));
        assert!(plan.steps.iter().any(|s| s.detail.contains("8.0 MB")));
    }

    #[test]
    fn revoked_offered_build_blocks_plan_even_when_installed() {
        let mut m = manifest_entry();
        m.revoked = vec![crate::RevokedVersion {
            version: m.version.clone(),
            reason: "compromised artifact".into(),
        }];
        // Fresh install of the yanked build: blocked, no size.
        let plan = build_install_plan(&entry(), &InstallState::NotInstalled, Some(&m), true);
        assert!(!plan.can_proceed_real);
        assert_eq!(plan.download_bytes, None);
        assert!(plan.headline.contains("revoked"), "{}", plan.headline);
        assert!(plan.blockers[0].contains("compromised artifact"));
        // Installed copy of the yanked build is not "up to date".
        let installed = InstallState::Installed {
            version: m.version.clone(),
        };
        let plan = build_install_plan(&entry(), &installed, Some(&m), true);
        assert!(plan.headline.contains("revoked"), "{}", plan.headline);
        // An unverified manifest's revocation is not trusted.
        let plan = build_install_plan(&entry(), &InstallState::NotInstalled, Some(&m), false);
        assert!(plan.blockers[0].contains("not verified"));
    }

    #[test]
    fn disk_space_shortfall_blocks_before_download() {
        let m = manifest_entry(); // 8 MiB artifact, ~17 MiB peak
        let peak = SpaceRequirement::for_entry(&m, None).peak_bytes;
        let plan = build_install_plan_with_space(
            &entry(),
            &InstallState::NotInstalled,
            Some(&m),
            true,
            Some(peak - 1),
        );
        assert!(!plan.can_proceed_real);
        assert!(plan.space.is_some_and(|v| v.blocks()));
        assert!(plan.blockers.iter().any(|b| b.contains("disk space")));
        let disk = plan
            .steps
            .iter()
            .find(|s| s.title == "Check disk space")
            .unwrap();
        assert_eq!(disk.status, PlanStepStatus::Blocked);
        let download = plan.steps.iter().find(|s| s.title == "Download").unwrap();
        assert_eq!(download.status, PlanStepStatus::Blocked);

        // Exactly enough at peak proceeds; unchecked is Pending,
        // never Done, and does not claim space is fine.
        let plan = build_install_plan_with_space(
            &entry(),
            &InstallState::NotInstalled,
            Some(&m),
            true,
            Some(peak),
        );
        assert!(plan.can_proceed_real);
        assert_eq!(
            plan.steps
                .iter()
                .find(|s| s.title == "Check disk space")
                .unwrap()
                .status,
            PlanStepStatus::Done
        );
        let plan = build_install_plan(&entry(), &InstallState::NotInstalled, Some(&m), true);
        let disk = plan
            .steps
            .iter()
            .find(|s| s.title == "Check disk space")
            .unwrap();
        assert_eq!(disk.status, PlanStepStatus::Pending);
        assert!(disk.detail.contains("unchecked"));
    }

    #[test]
    fn simulated_plan_cannot_check_space_and_invents_no_size() {
        let plan = build_install_plan(&entry(), &InstallState::NotInstalled, None, false);
        assert_eq!(plan.space, None);
        let disk = plan
            .steps
            .iter()
            .find(|s| s.title == "Check disk space")
            .unwrap();
        assert_eq!(disk.status, PlanStepStatus::Simulated);
        assert!(disk.detail.contains("no verified artifact size"));
    }

    #[test]
    fn planned_app_cannot_install() {
        // No builtin entry is Planned any more (whole suite is
        // built); construct the roadmap shape directly.
        let mut planned = entry();
        planned.availability = Availability::Planned;
        planned.version = None;
        let plan = build_install_plan(&planned, &InstallState::NotInstalled, None, false);
        assert!(!plan.can_proceed_real && !plan.simulated_only);
        assert_eq!(plan.steps[0].status, PlanStepStatus::Blocked);
    }

    #[test]
    fn installed_current_version_is_done_but_update_check_is_honest() {
        let state = InstallState::Installed {
            version: Version::parse("0.1.3").unwrap(),
        };
        let plan = build_install_plan(&entry(), &state, None, false);
        assert!(plan.headline.contains("is installed"));
        assert!(plan
            .steps
            .iter()
            .any(|s| s.detail.contains("cannot be ruled out")));
    }

    #[test]
    fn update_and_failure_are_surfaced() {
        let state = InstallState::UpdateAvailable {
            installed: Version::parse("0.1.3").unwrap(),
            available: Version::parse("0.2.0").unwrap(),
        };
        let m = manifest_entry();
        let plan = build_install_plan(&entry(), &state, Some(&m), true);
        assert!(plan.headline.contains("Update"));
        assert!(plan.steps.iter().any(|s| s.title == "Download update"));

        let failed = InstallState::Failed {
            stage: crate::FailStage::Verify,
            reason: "hash mismatch".into(),
            installed: None,
            retryable: true,
        };
        let plan = build_install_plan(&entry(), &failed, Some(&m), true);
        assert!(plan.blockers[0].contains("hash mismatch"));
        assert!(!plan.can_proceed_real);
    }

    #[test]
    fn plan_blocks_downgrade_mismatch_and_busy() {
        let mut m = manifest_entry();
        m.version = Version::parse("0.1.0").unwrap();
        let state = InstallState::Installed {
            version: Version::parse("0.1.3").unwrap(),
        };
        let plan = build_install_plan(&entry(), &state, Some(&m), true);
        assert!(!plan.can_proceed_real);
        assert!(plan.blockers.iter().any(|b| b.contains("rollback")));
        let mut wrong = manifest_entry();
        wrong.app_id = "com.crabbyfiles.mail".into();
        let plan = build_install_plan(&entry(), &InstallState::NotInstalled, Some(&wrong), true);
        assert!(!plan.can_proceed_real);
        let busy = InstallState::Downloading {
            target: Version::parse("0.2.0").unwrap(),
            progress: crate::DownloadProgress::new(10),
            updating_from: None,
        };
        let plan = build_install_plan(&entry(), &busy, Some(&manifest_entry()), true);
        assert!(!plan.can_proceed_real);
    }

    #[test]
    fn proof56_verified_invalid_entry_never_ready() {
        // A caller claiming "verified" for an entry no valid
        // signed manifest could carry must not get a real plan.
        let mut variants: Vec<ManifestEntry> = Vec::new();
        let mut m = manifest_entry();
        m.sha256_hex = "z".repeat(64);
        variants.push(m);
        let mut m = manifest_entry();
        m.size_bytes = 0;
        variants.push(m);
        let mut m = manifest_entry();
        m.size_bytes = crate::MAX_ARTIFACT_BYTES + 1;
        variants.push(m);
        let mut m = manifest_entry();
        m.url = "http://example.com/files.zip".into();
        variants.push(m);
        let mut m = manifest_entry();
        m.url = "../escape.zip".into();
        variants.push(m);
        let mut m = manifest_entry();
        m.security_floor = Some(Version::parse("9.0.0").unwrap());
        variants.push(m);
        for m in &variants {
            let plan = build_install_plan(&entry(), &InstallState::NotInstalled, Some(m), true);
            assert!(!plan.can_proceed_real, "invalid entry {m:?} was ready");
            assert_eq!(plan.download_bytes, None);
            assert!(
                plan.blockers.iter().any(|b| b.contains("invalid")),
                "{:?}",
                plan.blockers
            );
            assert!(plan.steps.iter().all(|s| s.status != PlanStepStatus::Ready));
        }
        // A failed last attempt / known space shortfall must not
        // leave later steps looking Ready/Pending.
        let failed = InstallState::Failed {
            stage: crate::FailStage::Verify,
            reason: "hash mismatch".into(),
            installed: None,
            retryable: true,
        };
        let plan = build_install_plan(&entry(), &failed, Some(&manifest_entry()), true);
        assert!(!plan.can_proceed_real);
        assert_eq!(
            plan.steps
                .iter()
                .find(|s| s.title == "Download")
                .unwrap()
                .status,
            PlanStepStatus::Blocked
        );
        let plan = build_install_plan_with_space(
            &entry(),
            &InstallState::NotInstalled,
            Some(&manifest_entry()),
            true,
            Some(0),
        );
        assert!(!plan.can_proceed_real);
        assert_eq!(
            plan.steps
                .iter()
                .find(|s| s.title == "Stage install")
                .unwrap()
                .status,
            PlanStepStatus::Blocked
        );
    }
}
