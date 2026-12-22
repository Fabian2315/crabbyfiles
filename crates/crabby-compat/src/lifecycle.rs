//! Prefix lifecycle state machine.
//!
//! [`crate::prefix`] can inspect a directory ([`PrefixHealth`]),
//! plan creation/deletion, and persist a registry of managed
//! prefixes — but nothing tied those together over time: a prefix
//! whose `wineboot` was interrupted, one deleted behind Crabby's
//! back, and one ready to launch were indistinguishable in the
//! registry, and no rule said which operations each situation
//! allows. This module is that missing layer.
//!
//! Two kinds of movement, kept distinct on purpose:
//! - *User-driven transitions* ([`PrefixLifecycle::transition`]):
//!   the operations Crabby itself performs (begin init, mark
//!   verified-ready, begin delete, ...). Illegal jumps are refused,
//!   and reaching `Ready`/`Gone` requires inspection evidence, so a
//!   half-created prefix can never be recorded as initialized on
//!   optimism alone.
//! - *Reconciliation* ([`PrefixLifecycle::reconcile`] /
//!   [`PrefixLifecycle::adopt_observed`]): reality drifted from the
//!   ledger (deleted externally, initialized by Steam, replaced by
//!   the user's documents folder). Reconcile reports the drift;
//!   adopting the observed state is a separate, explicit step.
//!
//! Nothing here executes Wine/Proton or deletes anything; states
//! gate the *plans* in [`crate::prefix`] and [`crate::launch`].

use crate::prefix::{inspect_prefix, PrefixHealth, PrefixInspection, PrefixRegistry};
use crate::textfmt::{esc, open_store_file, refuse_symlinked_store_parent, unesc_strict};

/// Where a managed prefix is in its life, as recorded by Crabby.
/// Distinct from [`PrefixHealth`], which is what one inspection of
/// the directory shows right now; [`observed_state`] maps between
/// them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LifecycleState {
    /// Registered/allocated, directory missing or empty. Safe to
    /// initialize into; not launchable.
    Planned,
    /// Creation plan is being executed by a future backend
    /// (`wineboot --init` running, or Proton first launch). A
    /// partial directory is *expected* in this state.
    Initializing,
    /// Inspection verified all structural markers. Launchable.
    Ready,
    /// Was (or should be) a prefix but inspection shows it partial:
    /// interrupted init, partial copy, marker deleted. Repair or
    /// delete; never launch into it silently.
    Degraded,
    /// Deletion confirmed and in progress. Not launchable, and a
    /// second delete must not be planned against it.
    Deleting,
    /// Directory confirmed gone (or the plan was cancelled before
    /// creation). The id may be reused for a fresh prefix.
    Gone,
    /// The path now holds something that is not a prefix (foreign
    /// directory or a plain file). Crabby must not initialize into,
    /// launch into, or delete it; the only exits are unregistering
    /// (`Gone`, directory untouched) or the path becoming empty.
    Quarantined,
}

impl LifecycleState {
    pub fn label(self) -> &'static str {
        match self {
            Self::Planned => "planned (not initialized)",
            Self::Initializing => "initializing",
            Self::Ready => "ready",
            Self::Degraded => "degraded (partial prefix)",
            Self::Deleting => "deleting",
            Self::Gone => "gone",
            Self::Quarantined => "quarantined (not a prefix)",
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Planned => "planned",
            Self::Initializing => "initializing",
            Self::Ready => "ready",
            Self::Degraded => "degraded",
            Self::Deleting => "deleting",
            Self::Gone => "gone",
            Self::Quarantined => "quarantined",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "planned" => Self::Planned,
            "initializing" => Self::Initializing,
            "ready" => Self::Ready,
            "degraded" => Self::Degraded,
            "deleting" => Self::Deleting,
            "gone" => Self::Gone,
            "quarantined" => Self::Quarantined,
            _ => return None,
        })
    }

    /// Only a verified-initialized prefix may be launched into.
    pub fn can_launch(self) -> bool {
        self == Self::Ready
    }
    /// A delete plan may be offered for prefixes Crabby owns and
    /// that are not mid-operation. Quarantined paths are excluded:
    /// that directory is probably the user's own files.
    pub fn can_delete(self) -> bool {
        matches!(self, Self::Planned | Self::Ready | Self::Degraded)
    }
    /// Re-running initialization (repair) is meaningful only for a
    /// partial prefix or one never started.
    pub fn can_initialize(self) -> bool {
        matches!(self, Self::Planned | Self::Degraded)
    }
}

/// The lifecycle state one inspection, taken alone, supports.
/// `Initializing` and `Deleting` are never observed — they are
/// Crabby-side operations, not directory facts.
pub fn observed_state(health: &PrefixHealth) -> LifecycleState {
    match health {
        PrefixHealth::Missing => LifecycleState::Gone,
        PrefixHealth::Empty => LifecycleState::Planned,
        PrefixHealth::Initialized => LifecycleState::Ready,
        PrefixHealth::Partial { .. } => LifecycleState::Degraded,
        PrefixHealth::Foreign | PrefixHealth::NotADirectory => LifecycleState::Quarantined,
    }
}

/// Recorded lifecycle for one managed prefix id.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrefixLifecycle {
    pub prefix_id: String,
    pub state: LifecycleState,
    /// Unix seconds of the last recorded transition (caller-supplied).
    pub updated_unix: i64,
}

/// Outcome of comparing the ledger against one inspection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReconcileReport {
    pub recorded: LifecycleState,
    pub observed: LifecycleState,
    /// `None` when ledger and disk agree (including the expected
    /// mid-operation sights: partial while initializing, gone
    /// while deleting). Otherwise a human-readable drift note.
    pub drift: Option<String>,
}

impl PrefixLifecycle {
    pub fn new(prefix_id: &str, at_unix: i64) -> Self {
        Self {
            prefix_id: prefix_id.to_string(),
            state: LifecycleState::Planned,
            updated_unix: at_unix,
        }
    }

    /// User-driven transition. `evidence` is a fresh inspection and
    /// is required where the claim is about the disk: `Ready` needs
    /// `Initialized`, `Gone` via `Deleting` needs `Missing`, and
    /// entering `Quarantined` needs `Foreign`/`NotADirectory`.
    /// Returns the previous state on success.
    pub fn transition(
        &mut self,
        to: LifecycleState,
        evidence: Option<&PrefixInspection>,
        at_unix: i64,
    ) -> Result<LifecycleState, String> {
        use LifecycleState::*;
        if to == self.state {
            return Err(format!("prefix is already {}", to.label()));
        }
        let health = evidence.map(|e| &e.health);
        let need = |want: &str, ok: bool| -> Result<(), String> {
            if ok {
                Ok(())
            } else {
                Err(format!(
                    "cannot record {} without inspection evidence of {want} (saw {})",
                    to.label(),
                    health.map(|h| h.label()).unwrap_or_else(|| "none".into())
                ))
            }
        };
        let legal = match (self.state, to) {
            // Begin (or retry/repair) initialization.
            (Planned | Degraded, Initializing) => true,
            // Init finished: only on verified markers.
            (Initializing | Degraded, Ready) => {
                need(
                    "an initialized prefix",
                    health == Some(&PrefixHealth::Initialized),
                )?;
                true
            }
            // Init interrupted / health regressed.
            (Initializing | Ready, Degraded) => true,
            // Delete may start only where can_delete() allows.
            (Planned | Ready | Degraded, Deleting) => true,
            // Delete finished: directory really gone.
            (Deleting, Gone) => {
                need(
                    "a missing directory",
                    health == Some(&PrefixHealth::Missing),
                )?;
                true
            }
            // Delete aborted, prefix verified intact again.
            (Deleting, Ready) => {
                need(
                    "an initialized prefix",
                    health == Some(&PrefixHealth::Initialized),
                )?;
                true
            }
            // Cancel a never-created plan; unregister a quarantined
            // path (directory untouched — that is the point).
            (Planned | Quarantined, Gone) => true,
            // Reuse the id after confirmed deletion.
            (Gone, Planned) => true,
            // Quarantined path was emptied/removed by the user.
            (Quarantined, Planned) => {
                need(
                    "an empty or missing directory",
                    matches!(health, Some(PrefixHealth::Empty | PrefixHealth::Missing)),
                )?;
                true
            }
            // Anything can turn out to be foreign on inspection.
            (_, Quarantined) => {
                need(
                    "a foreign directory or plain file",
                    matches!(
                        health,
                        Some(PrefixHealth::Foreign | PrefixHealth::NotADirectory)
                    ),
                )?;
                true
            }
            _ => false,
        };
        if !legal {
            return Err(format!(
                "illegal prefix lifecycle transition {} -> {}",
                self.state.label(),
                to.label()
            ));
        }
        let from = std::mem::replace(&mut self.state, to);
        self.updated_unix = at_unix;
        Ok(from)
    }

    /// Compare the ledger with one inspection; never mutates.
    pub fn reconcile(&self, inspection: &PrefixInspection) -> ReconcileReport {
        use LifecycleState::*;
        let observed = observed_state(&inspection.health);
        let drift = match (self.state, observed) {
            (a, b) if a == b => None,
            // Expected sights mid-operation, not drift.
            (Initializing, Degraded | Planned) => None,
            (Deleting, Degraded | Ready) => None,
            (Ready, Gone) => {
                Some("prefix directory was deleted outside Crabby; saves inside it are gone".into())
            }
            (Planned, Ready) => Some(
                "prefix was initialized outside Crabby's plan (e.g. by Steam or Wine directly)"
                    .into(),
            ),
            (Planned, Degraded) => {
                Some("a partial prefix appeared where an empty directory was planned".into())
            }
            (_, Quarantined) => Some(format!(
                "path now holds {} — not a prefix; Crabby will not touch it",
                inspection.health.label()
            )),
            (Gone, _) => Some(format!(
                "directory reappeared ({}) after the prefix was recorded gone",
                inspection.health.label()
            )),
            (Ready, Degraded) => Some(format!(
                "prefix degraded since it was verified ready: {}",
                inspection.health.label()
            )),
            _ => Some(format!(
                "recorded {} but inspection shows {}",
                self.state.label(),
                inspection.health.label()
            )),
        };
        ReconcileReport {
            recorded: self.state,
            observed,
            drift,
        }
    }

    /// Adopt the observed state after drift. Deliberately separate
    /// from [`Self::transition`]: this records what reality did,
    /// not an operation Crabby performed, and it is the only way
    /// e.g. `Ready -> Gone` (external deletion) is recorded.
    /// Returns the report that justified the adoption.
    pub fn adopt_observed(
        &mut self,
        inspection: &PrefixInspection,
        at_unix: i64,
    ) -> ReconcileReport {
        let report = self.reconcile(inspection);
        if report.drift.is_some() {
            self.state = report.observed;
            self.updated_unix = at_unix;
        }
        report
    }
}

/// Ledger of lifecycles keyed by managed-prefix id, persisted as
/// local text like the other compat stores.
#[derive(Clone, Debug, Default)]
pub struct LifecycleLedger {
    entries: Vec<PrefixLifecycle>,
}

impl LifecycleLedger {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn entries(&self) -> &[PrefixLifecycle] {
        &self.entries
    }

    pub fn get(&self, prefix_id: &str) -> Option<&PrefixLifecycle> {
        self.entries.iter().find(|e| e.prefix_id == prefix_id)
    }

    pub fn get_mut(&mut self, prefix_id: &str) -> Option<&mut PrefixLifecycle> {
        self.entries.iter_mut().find(|e| e.prefix_id == prefix_id)
    }

    /// Insert a fresh `Planned` entry; refuses duplicate ids so one
    /// prefix can never carry two competing histories.
    pub fn register(&mut self, prefix_id: &str, at_unix: i64) -> Result<(), String> {
        if self.get(prefix_id).is_some() {
            return Err(format!("lifecycle for {prefix_id:?} already exists"));
        }
        self.entries.push(PrefixLifecycle::new(prefix_id, at_unix));
        Ok(())
    }

    pub fn remove(&mut self, prefix_id: &str) -> Option<PrefixLifecycle> {
        let pos = self.entries.iter().position(|e| e.prefix_id == prefix_id)?;
        Some(self.entries.remove(pos))
    }

    /// Reconcile every registered prefix that has a lifecycle
    /// entry against the real filesystem. Registry entries without
    /// a lifecycle (created before this ledger existed) are
    /// reported as drift with observed state, so the caller can
    /// register+adopt them instead of silently assuming `Ready`.
    pub fn reconcile_registry(&self, registry: &PrefixRegistry) -> Vec<(String, ReconcileReport)> {
        registry
            .prefixes()
            .iter()
            .map(|p| {
                let inspection = inspect_prefix(&p.path);
                let report = match self.get(&p.id) {
                    Some(entry) => entry.reconcile(&inspection),
                    None => ReconcileReport {
                        recorded: LifecycleState::Planned,
                        observed: observed_state(&inspection.health),
                        drift: Some(
                            "no lifecycle recorded for this prefix; state is unproven".into(),
                        ),
                    },
                };
                (p.id.clone(), report)
            })
            .collect()
    }

    pub fn to_text(&self) -> String {
        let mut out = String::from("# crabby-compat prefix lifecycle v1\n");
        for e in &self.entries {
            out.push_str(&format!(
                "L\t{}\t{}\t{}\n",
                esc(&e.prefix_id),
                e.state.as_str(),
                e.updated_unix
            ));
        }
        out
    }

    /// Parse, skipping (and counting) corrupt or duplicate lines.
    pub fn parse(text: &str) -> (Self, usize) {
        let mut ledger = Self::new();
        let mut skipped = 0usize;
        for line in text.lines() {
            let line = line.trim_end_matches('\r');
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let f: Vec<&str> = line.split('\t').collect();
            let parsed = match f.as_slice() {
                ["L", id, state, at] => match (
                    unesc_strict(id),
                    LifecycleState::parse(state),
                    at.parse::<i64>(),
                ) {
                    (Some(prefix_id), Some(state), Ok(updated_unix)) => Some(PrefixLifecycle {
                        prefix_id,
                        state,
                        updated_unix,
                    }),
                    _ => None,
                },
                _ => None,
            };
            match parsed {
                Some(entry) if ledger.get(&entry.prefix_id).is_none() => ledger.entries.push(entry),
                _ => skipped += 1,
            }
        }
        (ledger, skipped)
    }
}

/// Cap on a lifecycle ledger file, mirroring the registries.
pub const MAX_LEDGER_BYTES: u64 = 1024 * 1024;

/// Load a ledger file. Missing = empty with `existed == false`;
/// oversized or non-UTF-8 is an error, never a partial parse.
pub fn load_ledger_file(path: &std::path::Path) -> std::io::Result<(LifecycleLedger, usize, bool)> {
    use std::io::Read;
    let file = match open_store_file(path, "lifecycle ledger") {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok((LifecycleLedger::new(), 0, false));
        }
        Err(e) => return Err(e),
    };
    let mut bytes = Vec::new();
    file.take(MAX_LEDGER_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_LEDGER_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "lifecycle ledger exceeds size cap; refusing to parse",
        ));
    }
    let text = String::from_utf8(bytes).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "lifecycle ledger is not UTF-8",
        )
    })?;
    let (ledger, skipped) = LifecycleLedger::parse(&text);
    Ok((ledger, skipped, true))
}

/// Save a ledger atomically (temp + rename, 0600 on Unix); a
/// symlinked or non-file target is refused, like the registries.
pub fn save_ledger_file(path: &std::path::Path, ledger: &LifecycleLedger) -> std::io::Result<()> {
    refuse_symlinked_store_parent(path, "lifecycle ledger")?;
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "refusing to write lifecycle ledger through a symlink",
            ));
        }
        if !meta.is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "lifecycle ledger path exists and is not a file",
            ));
        }
    }
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
    let dir = parent.unwrap_or_else(|| std::path::Path::new("."));
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "ledger".to_string());
    let tmp = dir.join(format!(".{name}.tmp-{}", std::process::id()));
    // Only remove the temp file if we created it: if create_new
    // failed because something already sat at the predictable
    // temp path, that pre-existing file is not ours to delete.
    let mut created = false;
    let write = (|| -> std::io::Result<()> {
        use std::io::Write;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp)?;
        created = true;
        file.write_all(ledger.to_text().as_bytes())?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp, path)
    })();
    if write.is_err() && created {
        let _ = std::fs::remove_file(&tmp);
    }
    write
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detection::testutil::fixture_dir;
    use crate::prefix::{ManagedPrefix, PrefixArch, PrefixKind};
    use std::path::PathBuf;

    fn inspection(health: PrefixHealth) -> PrefixInspection {
        PrefixInspection {
            path: PathBuf::from("/home/u/.local/share/crabby/compat/game"),
            kind: None,
            health,
            arch: None,
            windows_version: None,
            proton_version: None,
            drive_mappings: Vec::new(),
            size_bytes: 0,
            size_truncated: false,
            warnings: Vec::new(),
        }
    }

    #[test]
    fn happy_path_requires_evidence_for_ready_and_gone() {
        let mut lc = PrefixLifecycle::new("game", 100);
        assert!(!lc.state.can_launch());
        assert!(lc.state.can_initialize());
        lc.transition(LifecycleState::Initializing, None, 110)
            .unwrap();
        // Optimism is not evidence: partial markers cannot be Ready.
        let partial = inspection(PrefixHealth::Partial {
            missing: vec!["user.reg"],
        });
        assert!(lc
            .transition(LifecycleState::Ready, Some(&partial), 120)
            .is_err());
        assert!(lc.transition(LifecycleState::Ready, None, 120).is_err());
        assert_eq!(lc.state, LifecycleState::Initializing);
        let ready = inspection(PrefixHealth::Initialized);
        lc.transition(LifecycleState::Ready, Some(&ready), 130)
            .unwrap();
        assert!(lc.state.can_launch());
        assert!(lc.state.can_delete());
        // No re-init or same-state jumps from Ready.
        assert!(lc
            .transition(LifecycleState::Initializing, None, 140)
            .is_err());
        assert!(lc
            .transition(LifecycleState::Ready, Some(&ready), 140)
            .is_err());
        lc.transition(LifecycleState::Deleting, None, 150).unwrap();
        assert!(!lc.state.can_delete());
        // Still on disk: cannot record Gone.
        assert!(lc
            .transition(LifecycleState::Gone, Some(&ready), 160)
            .is_err());
        let gone = inspection(PrefixHealth::Missing);
        lc.transition(LifecycleState::Gone, Some(&gone), 170)
            .unwrap();
        // Id reuse goes through Planned, not straight to Ready.
        assert!(lc
            .transition(LifecycleState::Ready, Some(&ready), 180)
            .is_err());
        lc.transition(LifecycleState::Planned, None, 180).unwrap();
    }

    #[test]
    fn degraded_repairs_and_quarantine_never_deletes() {
        let mut lc = PrefixLifecycle::new("game", 0);
        lc.transition(LifecycleState::Initializing, None, 1)
            .unwrap();
        lc.transition(LifecycleState::Degraded, None, 2).unwrap();
        assert!(!lc.state.can_launch());
        assert!(lc.state.can_initialize() && lc.state.can_delete());
        lc.transition(LifecycleState::Initializing, None, 3)
            .unwrap();
        // Path replaced by the user's documents: quarantine, and
        // from there no delete/initialize/launch is offered.
        let foreign = inspection(PrefixHealth::Foreign);
        lc.transition(LifecycleState::Quarantined, Some(&foreign), 4)
            .unwrap();
        assert!(!lc.state.can_launch());
        assert!(!lc.state.can_delete());
        assert!(!lc.state.can_initialize());
        assert!(lc.transition(LifecycleState::Deleting, None, 5).is_err());
        assert!(lc
            .transition(LifecycleState::Initializing, None, 5)
            .is_err());
        // Only unregister (directory untouched) or user empties it.
        lc.transition(LifecycleState::Gone, None, 6).unwrap();
    }

    #[test]
    fn reconcile_reports_drift_and_adoption_is_explicit() {
        let mut lc = PrefixLifecycle::new("game", 0);
        lc.state = LifecycleState::Ready;
        let gone = inspection(PrefixHealth::Missing);
        let report = lc.reconcile(&gone);
        assert_eq!(report.observed, LifecycleState::Gone);
        assert!(report.drift.unwrap().contains("deleted outside Crabby"));
        // Reconcile alone never rewrites the ledger.
        assert_eq!(lc.state, LifecycleState::Ready);
        // Ready -> Gone is not a user transition, only adoption.
        assert!(lc
            .transition(LifecycleState::Gone, Some(&gone), 10)
            .is_err());
        lc.adopt_observed(&gone, 10);
        assert_eq!(lc.state, LifecycleState::Gone);
        assert_eq!(lc.updated_unix, 10);
        // Mid-init partial is expected, not drift.
        let mut lc = PrefixLifecycle::new("game", 0);
        lc.state = LifecycleState::Initializing;
        let partial = inspection(PrefixHealth::Partial {
            missing: vec!["system.reg"],
        });
        assert!(lc.reconcile(&partial).drift.is_none());
    }

    #[test]
    fn ledger_round_trips_and_reconciles_registry_on_disk() {
        let home = fixture_dir("lifecycle");
        let pfx = home.join("game");
        std::fs::create_dir_all(pfx.join("drive_c/windows/system32")).unwrap();
        std::fs::write(pfx.join("system.reg"), "WINE REGISTRY\n").unwrap();
        std::fs::write(pfx.join("user.reg"), "WINE REGISTRY\n").unwrap();
        std::fs::create_dir_all(pfx.join("dosdevices")).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("../drive_c", pfx.join("dosdevices/c:")).unwrap();
        let mut registry = PrefixRegistry::new();
        registry
            .add(ManagedPrefix {
                id: "game".into(),
                name: "Game".into(),
                path: pfx,
                kind: PrefixKind::Wine,
                arch: PrefixArch::Win64,
                runtime_id: None,
                created_unix: 0,
                last_used_unix: None,
            })
            .unwrap();
        // No lifecycle entry: unproven, never assumed Ready.
        let mut ledger = LifecycleLedger::new();
        let reports = ledger.reconcile_registry(&registry);
        assert_eq!(reports[0].1.observed, LifecycleState::Ready);
        assert!(reports[0].1.drift.is_some());
        ledger.register("game", 5).unwrap();
        assert!(ledger.register("game", 6).is_err());
        // Planned on disk-initialized: drift (Steam got there first).
        let reports = ledger.reconcile_registry(&registry);
        assert!(reports[0]
            .1
            .drift
            .as_ref()
            .unwrap()
            .contains("outside Crabby"));
        let (back, skipped) =
            LifecycleLedger::parse(&format!("{}garbage\nL\tgame\tready\t9\n", ledger.to_text()));
        assert_eq!(skipped, 2); // garbage + duplicate id
        assert_eq!(back.entries(), ledger.entries());
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn ledger_file_round_trip_and_refusals() {
        let dir = fixture_dir("lifecycle-ledger-file");
        let file = dir.join("ledger.txt");
        let (ledger, skipped, existed) = load_ledger_file(&file).unwrap();
        assert!(!existed && skipped == 0 && ledger.entries().is_empty());
        let mut ledger = LifecycleLedger::new();
        ledger.register("game", 100).unwrap();
        save_ledger_file(&file, &ledger).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        let (back, skipped, existed) = load_ledger_file(&file).unwrap();
        assert!(existed && skipped == 0);
        assert_eq!(back.get("game").unwrap().state, LifecycleState::Planned);
        // Non-UTF-8 and directory targets are refused.
        std::fs::write(&file, [0xff, 0xfe]).unwrap();
        assert!(load_ledger_file(&file).is_err());
        assert!(save_ledger_file(&dir, &ledger).is_err());
        #[cfg(unix)]
        {
            let link = dir.join("link.txt");
            std::os::unix::fs::symlink(&file, &link).unwrap();
            assert!(save_ledger_file(&link, &ledger).is_err());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn save_never_deletes_preexisting_temp_file() {
        let dir = fixture_dir("ledger-foreign-tmp");
        let file = dir.join("ledger.txt");
        // A foreign file already sits at the predictable temp
        // path: the save fails (create_new) and must leave that
        // file exactly as it was, writing nothing.
        let tmp = dir.join(format!(".ledger.txt.tmp-{}", std::process::id()));
        std::fs::write(&tmp, "foreign sentinel").unwrap();
        let ledger = LifecycleLedger::new();
        assert!(save_ledger_file(&file, &ledger).is_err());
        assert_eq!(std::fs::read_to_string(&tmp).unwrap(), "foreign sentinel");
        assert!(!file.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn proof31_unknown_escape_skips_not_rewrites_prefix_id() {
        let (ledger, skipped) =
            LifecycleLedger::parse("L\tpfx\\q1\tready\t7\nL\tpfx-1\tready\t7\n");
        assert_eq!(skipped, 1);
        assert!(ledger.get("pfxq1").is_none());
        assert!(ledger.get("pfx-1").is_some());
    }
}
