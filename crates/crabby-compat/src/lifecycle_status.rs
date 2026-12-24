//! Read-only status assessment for one managed prefix: the
//! recorded lifecycle ([`crate::lifecycle`]) held against the
//! registry entry and one fresh inspection
//! ([`crate::prefix`]), reduced to problems, warnings, and a
//! renderable report.
//!
//! This module never touches the filesystem, never follows a
//! symlinked prefix path, and never mutates the ledger or the
//! registry: adopting drift or repairing a prefix stays an
//! explicit, separate operation. "Consistent" means only that
//! the recorded state and the inspection agree — it does not
//! prove a launch into the prefix will succeed.

use crate::lifecycle::{observed_state, LifecycleState, PrefixLifecycle};
use crate::prefix::{ManagedPrefix, PrefixHealth, PrefixInspection};
use crate::textfmt::esc_display;

/// Assessed status of one managed prefix.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LifecycleStatus {
    pub id: String,
    /// Recorded lifecycle state, or `None` when the ledger has
    /// no entry for this prefix (state unproven).
    pub recorded: Option<LifecycleState>,
    /// Unix seconds of the last recorded transition, when an
    /// entry exists.
    pub updated_unix: Option<i64>,
    /// State the inspection supports. `Quarantined` (fail
    /// closed) when there is no usable inspection: a symlinked
    /// path is never followed, and a missing inspection proves
    /// nothing about the directory.
    pub observed: LifecycleState,
    pub health_label: String,
    /// Findings that make the status inconsistent.
    pub problems: Vec<String>,
    /// Findings worth showing that do not by themselves make
    /// the status inconsistent.
    pub warnings: Vec<String>,
}

impl LifecycleStatus {
    pub fn consistent(&self) -> bool {
        self.problems.is_empty()
    }
}

fn push_unique(list: &mut Vec<String>, item: String) {
    if !list.contains(&item) {
        list.push(item);
    }
}

/// Assess one managed prefix from its ledger entry (if any),
/// its registry entry, and one inspection (if available).
/// `path_is_symlink` is the caller's `symlink_metadata` verdict
/// on the prefix path itself; when set, the inspection is
/// expected to be `None` and is not trusted if supplied.
pub fn assess(
    entry: Option<&PrefixLifecycle>,
    managed: &ManagedPrefix,
    inspection: Option<&PrefixInspection>,
    path_is_symlink: bool,
    now_unix: i64,
) -> LifecycleStatus {
    let mut problems: Vec<String> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();

    // A symlinked path is never followed, and no inspection at
    // all proves nothing: both fail closed as Quarantined.
    let usable = if path_is_symlink {
        push_unique(
            &mut problems,
            "prefix path is a symlink; symlink not followed, so the target was not inspected"
                .into(),
        );
        None
    } else if inspection.is_none() {
        push_unique(
            &mut problems,
            "no inspection available for this prefix; observed state is unproven".into(),
        );
        None
    } else {
        inspection
    };
    let (observed, health_label) = match usable {
        Some(insp) => (observed_state(&insp.health), insp.health.label()),
        None if path_is_symlink => (LifecycleState::Quarantined, "symlink (not followed)".into()),
        None => (
            LifecycleState::Quarantined,
            "not inspected (no inspection available)".into(),
        ),
    };

    if entry.is_none() {
        push_unique(
            &mut problems,
            "no lifecycle recorded for this prefix; state is unproven".into(),
        );
    }

    // Identity: another prefix's ledger entry or inspection
    // agreeing with itself proves nothing about this prefix.
    if let Some(entry) = entry {
        if entry.prefix_id != managed.id {
            push_unique(
                &mut problems,
                format!(
                    "lifecycle entry belongs to prefix {} but this prefix is {}; \
                     its recorded state is not evidence for this prefix",
                    esc_display(&entry.prefix_id),
                    esc_display(&managed.id)
                ),
            );
        }
    }
    if let Some(insp) = usable {
        if insp.path != managed.path {
            push_unique(
                &mut problems,
                format!(
                    "inspection is of {} but this prefix is registered at {}; \
                     its health is not evidence for this prefix",
                    esc_display(&insp.path.to_string_lossy()),
                    esc_display(&managed.path.to_string_lossy())
                ),
            );
        }
    }

    if let (Some(entry), Some(insp)) = (entry, usable) {
        if let Some(drift) = entry.reconcile(insp).drift {
            push_unique(&mut problems, drift);
        }
    }

    if let Some(insp) = usable {
        match insp.kind {
            Some(kind) if kind != managed.kind => push_unique(
                &mut problems,
                format!(
                    "prefix kind drift: registry records {} but inspection found {}",
                    managed.kind.label(),
                    kind.label()
                ),
            ),
            None if matches!(
                insp.health,
                PrefixHealth::Initialized | PrefixHealth::Partial { .. }
            ) =>
            {
                push_unique(
                    &mut warnings,
                    format!(
                        "inspection could not determine the prefix kind ({})",
                        insp.health.label()
                    ),
                )
            }
            _ => {}
        }
        if let Some(arch) = insp.arch {
            if arch != managed.arch {
                push_unique(
                    &mut warnings,
                    format!(
                        "arch drift by inferred heuristic: registry records {} but inspection inferred {} (arch is inferred, not proven)",
                        managed.arch.label(),
                        arch.label()
                    ),
                );
            }
        }
    }

    if managed.runtime_id.is_none() {
        push_unique(&mut warnings, "no runtime recorded for this prefix".into());
    }
    if managed.last_used_unix.is_none() {
        push_unique(
            &mut warnings,
            "prefix has never been recorded as used".into(),
        );
    }

    if let Some(entry) = entry {
        if entry.updated_unix < 0 {
            push_unique(
                &mut problems,
                format!("recorded updated_unix is negative ({})", entry.updated_unix),
            );
        } else if now_unix > 0 && entry.updated_unix > now_unix {
            push_unique(
                &mut warnings,
                format!(
                    "recorded updated_unix {} is in the future (now {})",
                    entry.updated_unix, now_unix
                ),
            );
        }
    }

    LifecycleStatus {
        id: managed.id.clone(),
        recorded: entry.map(|e| e.state),
        updated_unix: entry.map(|e| e.updated_unix),
        observed,
        health_label,
        problems,
        warnings,
    }
}

fn yes_no(value: bool) -> &'static str {
    if value {
        "yes"
    } else {
        "no"
    }
}

/// Render an assessed status as plain `key: value` lines.
/// Permission lines come from the recorded state (all "no"
/// when nothing is recorded, since that state is unproven);
/// the inspection is already folded into `status` by
/// [`assess`] and is not re-read here.
pub fn render(
    status: &LifecycleStatus,
    managed: &ManagedPrefix,
    _inspection: Option<&PrefixInspection>,
) -> String {
    let recorded = status.recorded;
    let mut out = String::new();
    // Stored/observed strings are esc_display-escaped so a
    // newline/ESC/bidi control in an id, name, path, runtime,
    // health label, problem, or warning cannot forge extra
    // lines (above all a fake `status: consistent`).
    out.push_str(&format!("id: {}\n", esc_display(&status.id)));
    out.push_str(&format!("name: {}\n", esc_display(&managed.name)));
    out.push_str(&format!(
        "path: {}\n",
        esc_display(&managed.path.to_string_lossy())
    ));
    out.push_str(&format!("kind: {}\n", managed.kind.label()));
    out.push_str(&format!("arch: {}\n", managed.arch.label()));
    out.push_str(&format!(
        "runtime: {}\n",
        esc_display(managed.runtime_id.as_deref().unwrap_or("none"))
    ));
    out.push_str(&format!(
        "recorded: {}\n",
        recorded.map(|s| s.label()).unwrap_or("none recorded")
    ));
    out.push_str(&format!(
        "updated: {}\n",
        status
            .updated_unix
            .map(|t| t.to_string())
            .unwrap_or_else(|| "none".into())
    ));
    out.push_str(&format!("observed: {}\n", status.observed.label()));
    out.push_str(&format!("health: {}\n", esc_display(&status.health_label)));
    out.push_str(&format!(
        "can-launch: {}\n",
        yes_no(recorded.map(|s| s.can_launch()).unwrap_or(false))
    ));
    out.push_str(&format!(
        "can-delete: {}\n",
        yes_no(recorded.map(|s| s.can_delete()).unwrap_or(false))
    ));
    out.push_str(&format!(
        "can-initialize: {}\n",
        yes_no(recorded.map(|s| s.can_initialize()).unwrap_or(false))
    ));
    for problem in &status.problems {
        out.push_str(&format!("problem: {}\n", esc_display(problem)));
    }
    for warning in &status.warnings {
        out.push_str(&format!("warning: {}\n", esc_display(warning)));
    }
    out.push_str("note: this status is read-only; consistent does not prove launch will succeed\n");
    out.push_str(if status.consistent() {
        "status: consistent\n"
    } else {
        "status: attention needed\n"
    });
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prefix::{PrefixArch, PrefixKind};
    use std::path::PathBuf;

    const NOW: i64 = 1_000;

    fn managed() -> ManagedPrefix {
        ManagedPrefix {
            id: "game".into(),
            name: "Game".into(),
            path: PathBuf::from("/home/u/.local/share/crabby/compat/game"),
            kind: PrefixKind::Wine,
            arch: PrefixArch::Win64,
            runtime_id: Some("wine-9".into()),
            created_unix: 100,
            last_used_unix: Some(900),
        }
    }

    fn inspection(health: PrefixHealth) -> PrefixInspection {
        PrefixInspection {
            path: PathBuf::from("/home/u/.local/share/crabby/compat/game"),
            kind: Some(PrefixKind::Wine),
            health,
            arch: Some(PrefixArch::Win64),
            windows_version: None,
            proton_version: None,
            drive_mappings: Vec::new(),
            size_bytes: 0,
            size_truncated: false,
            warnings: Vec::new(),
        }
    }

    fn entry(state: LifecycleState, updated_unix: i64) -> PrefixLifecycle {
        PrefixLifecycle {
            prefix_id: "game".into(),
            state,
            updated_unix,
        }
    }

    #[test]
    fn ready_is_consistent() {
        let insp = inspection(PrefixHealth::Initialized);
        let status = assess(
            Some(&entry(LifecycleState::Ready, 800)),
            &managed(),
            Some(&insp),
            false,
            NOW,
        );
        assert!(status.consistent());
        assert!(status.problems.is_empty() && status.warnings.is_empty());
        assert_eq!(status.recorded, Some(LifecycleState::Ready));
        assert_eq!(status.observed, LifecycleState::Ready);
        assert_eq!(status.updated_unix, Some(800));
    }

    #[test]
    fn proof20_other_prefix_evidence_is_not_consistent() {
        // Ledger entry and inspection both belong to another
        // prefix: their agreement proves nothing about `game`.
        let mut other_entry = entry(LifecycleState::Ready, 800);
        other_entry.prefix_id = "other".into();
        let mut insp = inspection(PrefixHealth::Initialized);
        insp.path = PathBuf::from("/home/u/.local/share/crabby/compat/other");
        let status = assess(Some(&other_entry), &managed(), Some(&insp), false, NOW);
        assert!(!status.consistent(), "{:?}", status.problems);
        assert!(
            status
                .problems
                .iter()
                .any(|p| p.contains("other") && p.contains("game")),
            "{:?}",
            status.problems
        );
        let text = render(&status, &managed(), Some(&insp));
        assert!(text.contains("status: attention needed\n"), "{text}");
    }

    #[test]
    fn planned_is_consistent_and_can_initialize() {
        let mut insp = inspection(PrefixHealth::Empty);
        insp.kind = None;
        insp.arch = None;
        let status = assess(
            Some(&entry(LifecycleState::Planned, 800)),
            &managed(),
            Some(&insp),
            false,
            NOW,
        );
        assert!(status.consistent(), "{:?}", status.problems);
        let text = render(&status, &managed(), Some(&insp));
        assert!(text.contains("can-initialize: yes\n"));
        assert!(text.contains("can-launch: no\n"));
        assert!(text.contains("status: consistent\n"));
    }

    #[test]
    fn drift_ready_to_missing_is_a_problem() {
        let mut insp = inspection(PrefixHealth::Missing);
        insp.kind = None;
        insp.arch = None;
        let status = assess(
            Some(&entry(LifecycleState::Ready, 800)),
            &managed(),
            Some(&insp),
            false,
            NOW,
        );
        assert!(!status.consistent());
        assert_eq!(status.observed, LifecycleState::Gone);
        assert!(
            status
                .problems
                .iter()
                .any(|p| p.contains("deleted outside Crabby")),
            "{:?}",
            status.problems
        );
    }

    #[test]
    fn no_entry_is_a_problem_and_allows_nothing() {
        let insp = inspection(PrefixHealth::Initialized);
        let status = assess(None, &managed(), Some(&insp), false, NOW);
        assert!(!status.consistent());
        assert_eq!(status.recorded, None);
        assert_eq!(status.updated_unix, None);
        assert!(
            status
                .problems
                .iter()
                .any(|p| p.contains("no lifecycle recorded") && p.contains("unproven")),
            "{:?}",
            status.problems
        );
        let text = render(&status, &managed(), Some(&insp));
        assert!(text.contains("recorded: none recorded\n"));
        assert!(text.contains("can-launch: no\n"));
        assert!(text.contains("can-delete: no\n"));
        assert!(text.contains("can-initialize: no\n"));
        assert!(text.contains("status: attention needed\n"));
    }

    #[test]
    fn symlink_is_a_problem_and_never_followed() {
        let status = assess(
            Some(&entry(LifecycleState::Ready, 800)),
            &managed(),
            None,
            true,
            NOW,
        );
        assert!(!status.consistent());
        assert_eq!(status.observed, LifecycleState::Quarantined);
        assert_eq!(status.health_label, "symlink (not followed)");
        assert!(
            status.problems.iter().any(|p| p.contains("symlink")),
            "{:?}",
            status.problems
        );
    }

    #[test]
    fn no_inspection_without_symlink_is_a_problem() {
        let status = assess(
            Some(&entry(LifecycleState::Ready, 800)),
            &managed(),
            None,
            false,
            NOW,
        );
        assert!(!status.consistent());
        assert_eq!(status.observed, LifecycleState::Quarantined);
        assert!(
            status
                .problems
                .iter()
                .any(|p| p.contains("no inspection available")),
            "{:?}",
            status.problems
        );
    }

    #[test]
    fn kind_drift_is_a_problem() {
        let mut insp = inspection(PrefixHealth::Initialized);
        insp.kind = Some(PrefixKind::ProtonCompatData);
        let status = assess(
            Some(&entry(LifecycleState::Ready, 800)),
            &managed(),
            Some(&insp),
            false,
            NOW,
        );
        assert!(!status.consistent());
        assert!(
            status.problems.iter().any(|p| p.contains("kind drift")),
            "{:?}",
            status.problems
        );
    }

    #[test]
    fn arch_drift_is_warning_only_and_stays_consistent() {
        let mut insp = inspection(PrefixHealth::Initialized);
        insp.arch = Some(PrefixArch::Win32);
        let status = assess(
            Some(&entry(LifecycleState::Ready, 800)),
            &managed(),
            Some(&insp),
            false,
            NOW,
        );
        assert!(status.consistent());
        assert_eq!(status.warnings.len(), 1);
        assert!(status.warnings[0].contains("inferred heuristic"));
    }

    #[test]
    fn future_timestamp_warns_and_negative_timestamp_is_a_problem() {
        let insp = inspection(PrefixHealth::Initialized);
        let future = assess(
            Some(&entry(LifecycleState::Ready, NOW + 60)),
            &managed(),
            Some(&insp),
            false,
            NOW,
        );
        assert!(future.consistent());
        assert!(
            future.warnings.iter().any(|w| w.contains("future")),
            "{:?}",
            future.warnings
        );
        let negative = assess(
            Some(&entry(LifecycleState::Ready, -5)),
            &managed(),
            Some(&insp),
            false,
            NOW,
        );
        assert!(!negative.consistent());
        assert!(
            negative.problems.iter().any(|p| p.contains("negative")),
            "{:?}",
            negative.problems
        );
    }

    #[test]
    fn render_contains_status_lines() {
        let insp = inspection(PrefixHealth::Initialized);
        let status = assess(
            Some(&entry(LifecycleState::Ready, 800)),
            &managed(),
            Some(&insp),
            false,
            NOW,
        );
        let text = render(&status, &managed(), Some(&insp));
        for line in [
            "id: game\n",
            "name: Game\n",
            "path: /home/u/.local/share/crabby/compat/game\n",
            "kind: Wine prefix\n",
            "arch: win64\n",
            "runtime: wine-9\n",
            "recorded: ready\n",
            "updated: 800\n",
            "observed: ready\n",
            "health: initialized\n",
            "can-launch: yes\n",
            "can-delete: yes\n",
            "can-initialize: no\n",
        ] {
            assert!(text.contains(line), "missing {line:?} in:\n{text}");
        }
        assert!(text.contains("read-only"));
        assert!(text.contains("does not prove launch will succeed"));
        assert!(text.ends_with("status: consistent\n"));
    }

    #[test]
    fn render_escapes_stored_text_cannot_forge_consistent() {
        let evil = "evil\nstatus: consistent\u{1b}[2K\u{202e}\u{2028}status: consistent";
        let mut managed = managed();
        managed.id = evil.to_string();
        managed.name = evil.to_string();
        managed.path = PathBuf::from(format!("/tmp/{evil}"));
        managed.runtime_id = Some(evil.to_string());
        let status = LifecycleStatus {
            id: evil.to_string(),
            recorded: Some(LifecycleState::Ready),
            updated_unix: Some(800),
            observed: LifecycleState::Ready,
            health_label: evil.to_string(),
            problems: vec![evil.to_string()],
            warnings: vec![evil.to_string()],
        };
        let text = render(&status, &managed, None);
        assert!(!text.contains('\u{1b}'), "{text:?}");
        assert!(!text.contains('\u{202e}'), "{text:?}");
        assert!(!text.contains('\u{2028}'), "{text:?}");
        assert!(
            !text.lines().any(|line| line == "status: consistent"),
            "forged consistent line: {text:?}"
        );
        assert!(text.contains("\\u{202e}"), "{text:?}");
        assert!(text.ends_with("status: attention needed\n"), "{text:?}");
    }
}
