//! On-disk batch uninstall execution (Leap-23).
//!
//! Leap-22 planned dependency-aware removal and the agent
//! executed it against the state machine, but nothing removed
//! the batch's artifacts from disk: the GUI single uninstall
//! was the only on-disk path, one app at a time, with no
//! journal — a crash between artifact removal and state save
//! left the state claiming an install whose bytes were gone.
//!
//! This module executes a whole [`plan_uninstall`] batch
//! against a real store home:
//! - The plan is computed from the persisted state (never a
//!   caller-invented installed set), with signed + caller
//!   relations merged by the caller exactly as `--uninstall-plan`
//!   does. Blockers refuse before anything is touched.
//! - Preflight refuses the whole batch when any target
//!   artifact directory is symlinked or holds files this store
//!   did not write (unknown files are never deleted), when an
//!   install transaction is pending, or when a previous
//!   uninstall journal is still present (recover first).
//! - A journal (`uninstall-txn.txt`, atomic write + fsync)
//!   records the exact ordered removal set before the first
//!   deletion. Artifacts are removed dependents-first via
//!   [`uninstall_artifact`] (artifact + marker only), records
//!   dropped, state saved once, journal cleared last. A
//!   failure mid-batch keeps the journal and names the app;
//!   [`recover_uninstalls`] rolls forward (finish deletions +
//!   state) or refuses, journal kept, when the recorded
//!   version no longer matches the state (someone reinstalled
//!   a different version meanwhile — never delete that).
//! - Superseded versions and staged copies of removed apps
//!   are kept and counted in the report; reclaiming them is
//!   the library audit's explicit job, not a side effect.
//! Nothing here executes an installer or uninstaller binary.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::deps::{plan_uninstall, AppRelations, UninstallPlan, UninstallPolicy};
use crate::library::{audit_library, ArtifactRole};
use crate::remote::uninstall_artifact;
use crate::state::{load_state, save_state, valid_app_id, StoreState};
use crate::version_range::RangedRelation;
use crate::{hex_encode, Version};

pub const UNINSTALL_TXN_FILE: &str = "uninstall-txn.txt";
const HEADER: &str = "crabby-store-uninstall-txn v1";
pub const MAX_UNINSTALL_BATCH: usize = 256;
const MAX_JOURNAL_BYTES: u64 = 64 * 1024;

pub fn uninstall_txn_path(home: &Path) -> PathBuf {
    home.join(UNINSTALL_TXN_FILE)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UninstallTxn {
    pub started_unix: i64,
    /// (app id, version) in removal order, dependents first.
    pub removals: Vec<(String, Version)>,
}

impl UninstallTxn {
    pub fn fingerprint(&self) -> String {
        // Bind started-unix as well as the removal set: editing
        // any journal field must break the fingerprint.
        let mut canonical = format!("started-unix\t{}\n", self.started_unix);
        for (app, version) in &self.removals {
            canonical.push_str(&format!("{app}\t{}\n", version.raw));
        }
        hex_encode(&foundation::crypto::sha256(canonical.as_bytes()))
    }
    pub fn encode(&self) -> String {
        let mut out = format!(
            "{HEADER}\nstarted-unix\t{}\nfingerprint\t{}\n",
            self.started_unix,
            self.fingerprint()
        );
        for (app, version) in &self.removals {
            out.push_str(&format!("remove\t{app}\t{}\n", version.raw));
        }
        out
    }
    pub fn decode(text: &str) -> Result<Self, String> {
        // Canonical shape only, exactly as encode() writes it:
        // LF endings, a trailing newline, no blank lines, and
        // header / started-unix / fingerprint / removals in
        // order. Anything else is torn or tampered, never a
        // lenient re-parse of a journal that deletes files.
        if !text.ends_with('\n') || text.contains('\r') {
            return Err("uninstall journal is not canonical LF text".into());
        }
        let mut lines = text[..text.len() - 1].split('\n');
        if lines.next() != Some(HEADER) {
            return Err("uninstall journal header is not v1".into());
        }
        let started_field = lines
            .next()
            .and_then(|l| l.strip_prefix("started-unix\t"))
            .ok_or("uninstall journal missing started-unix")?;
        let started_unix: i64 = started_field
            .parse()
            .map_err(|_| "uninstall journal started-unix is not a number")?;
        if started_unix < 0 || started_unix.to_string() != started_field {
            return Err("uninstall journal started-unix is not canonical".into());
        }
        let fingerprint = lines
            .next()
            .and_then(|l| l.strip_prefix("fingerprint\t"))
            .ok_or("uninstall journal missing fingerprint")?
            .to_string();
        let mut removals: Vec<(String, Version)> = Vec::new();
        for line in lines {
            let fields: Vec<&str> = line.split('\t').collect();
            match fields.as_slice() {
                ["remove", app, version] => {
                    if !valid_app_id(app) {
                        return Err(format!("uninstall journal bad app id {app:?}"));
                    }
                    // Case-insensitive: app ids become directory
                    // names, and case variants are one app on
                    // case-insensitive filesystems.
                    if removals.iter().any(|(a, _)| a.eq_ignore_ascii_case(app)) {
                        return Err(format!("uninstall journal repeats {app:?}"));
                    }
                    let version = Version::parse(version)
                        .filter(|v| v.raw == *version)
                        .ok_or_else(|| format!("uninstall journal bad version {version:?}"))?;
                    removals.push((app.to_string(), version));
                }
                _ => return Err(format!("bad uninstall journal line {line:?}")),
            }
        }
        let txn = Self {
            started_unix,
            removals,
        };
        if txn.removals.is_empty() || txn.removals.len() > MAX_UNINSTALL_BATCH {
            return Err("uninstall journal removal count out of range".into());
        }
        if fingerprint != txn.fingerprint() {
            return Err("uninstall journal fingerprint mismatch (tampered or torn)".into());
        }
        Ok(txn)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemovedApp {
    pub app_id: String,
    pub version: Version,
    /// Artifact bytes were on disk and were removed.
    pub artifact_removed: bool,
    /// A persisted installed record was dropped.
    pub record_removed: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UninstallExecReport {
    pub removed: Vec<RemovedApp>,
    pub warnings: Vec<String>,
    pub kept_orphans: Vec<String>,
    /// Superseded-version artifacts of removed apps left for
    /// the library reclaim decision.
    pub kept_superseded: usize,
    /// Staged copies of removed apps left in place.
    pub kept_staged: usize,
    /// True when this report came from journal recovery.
    pub recovered: bool,
}

impl UninstallExecReport {
    pub fn summary(&self) -> String {
        format!(
            "{} app(s) uninstalled{}; {} warning(s), {} orphan(s) kept, \
             {} superseded + {} staged artifact(s) left for library reclaim",
            self.removed.len(),
            if self.recovered { " (recovered)" } else { "" },
            self.warnings.len(),
            self.kept_orphans.len(),
            self.kept_superseded,
            self.kept_staged
        )
    }
    pub fn report_text(&self) -> String {
        let mut out = String::new();
        for r in &self.removed {
            out.push_str(&format!(
                "removed {} v{} ({})\n",
                r.app_id,
                r.version.raw,
                match (r.artifact_removed, r.record_removed) {
                    (true, true) => "artifact + record",
                    (true, false) => "artifact only, no record was present",
                    (false, true) => "record only, no artifact was on disk",
                    (false, false) => "nothing was present",
                }
            ));
        }
        for w in &self.warnings {
            out.push_str(&format!("warning: {w}\n"));
        }
        if !self.kept_orphans.is_empty() {
            out.push_str(&format!(
                "orphaned dependencies kept: {}\n",
                self.kept_orphans.join(", ")
            ));
        }
        out.push_str(&format!("{}\n", self.summary()));
        out
    }
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    crate::txn::write_atomic_unique(path, bytes)
}

fn read_journal(home: &Path) -> Result<Option<UninstallTxn>, String> {
    let path = uninstall_txn_path(home);
    // Only absence is no journal. A permission/IO error must
    // not read as "clean": a fresh batch or a recovery no-op
    // on that basis would strand or double-run a pending txn.
    let meta = match fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("uninstall journal {}: {e}", path.display())),
        Ok(m) => m,
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "uninstall journal {} is not a regular file; refusing",
            path.display()
        ));
    }
    let mut bytes = Vec::new();
    fs::File::open(&path)
        .and_then(|f| f.take(MAX_JOURNAL_BYTES + 1).read_to_end(&mut bytes))
        .map_err(|e| e.to_string())?;
    if bytes.len() as u64 > MAX_JOURNAL_BYTES {
        return Err("uninstall journal is oversized; refusing".into());
    }
    let text = String::from_utf8(bytes).map_err(|_| "uninstall journal is not UTF-8")?;
    UninstallTxn::decode(&text).map(Some)
}

/// Preflight one target directory: symlinks and unknown files
/// refuse the whole batch before anything is deleted.
fn preflight_target(home: &Path, app_id: &str, version: &Version) -> Result<(), String> {
    // The install root itself is an ancestor component inside
    // the store home: a planted home/install symlink must not
    // redirect the batch outside, even when the app/version
    // directories inside the target look real.
    for dir in [
        home.join("install"),
        home.join("install").join(app_id),
        home.join("install").join(app_id).join(&version.raw),
    ] {
        match fs::symlink_metadata(&dir) {
            Ok(m) if m.file_type().is_symlink() || !m.is_dir() => {
                return Err(format!(
                    "refusing batch: {} is not a real directory",
                    dir.display()
                ));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(()); // nothing on disk for this app
            }
            Err(e) => return Err(format!("refusing batch: {}: {e}", dir.display())),
        }
    }
    let dir = home.join("install").join(app_id).join(&version.raw);
    let entries = fs::read_dir(&dir).map_err(|e| e.to_string())?;
    for entry in entries {
        let entry = entry.map_err(|e| e.to_string())?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name != "artifact.bin" && name != "installed.txt" {
            return Err(format!(
                "refusing batch: {} holds unknown file {name:?} this store did not write; \
                 remove it deliberately first",
                dir.display()
            ));
        }
        let meta = entry.metadata().map_err(|e| e.to_string())?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "refusing batch: {} is not a regular file",
                entry.path().display()
            ));
        }
    }
    Ok(())
}

fn kept_counts(home: &Path, state: &StoreState, removed: &[(String, Version)]) -> (usize, usize) {
    let audit = audit_library(home, state, None);
    let mut superseded = 0;
    let mut staged = 0;
    for f in &audit.findings {
        if !removed.iter().any(|(a, _)| a == &f.app_id) {
            continue;
        }
        match f.role {
            ArtifactRole::Superseded | ArtifactRole::Orphan => superseded += 1,
            ArtifactRole::StagedPending
            | ArtifactRole::StagedRedundant
            | ArtifactRole::StagedUnusable => staged += 1,
            _ => {}
        }
    }
    (superseded, staged)
}

fn execute_removals(
    home: &Path,
    state: &mut StoreState,
    removals: &[(String, Version)],
    now_unix: i64,
) -> Result<Vec<RemovedApp>, String> {
    let mut removed = Vec::new();
    for (app_id, version) in removals {
        let artifact_removed =
            uninstall_artifact(&home.join("install"), app_id, version).map_err(|e| {
                format!("uninstall of {app_id} failed ({e}); journal kept — run recovery")
            })?;
        let record_removed = state.record_uninstall_at(app_id, now_unix).is_some();
        removed.push(RemovedApp {
            app_id: app_id.clone(),
            version: version.clone(),
            artifact_removed,
            record_removed,
        });
    }
    Ok(removed)
}

/// Execute a dependency-aware batch uninstall on disk.
/// `relations`/`ranged` are the already-merged signed+caller
/// relations (same merge `--uninstall-plan` performs).
pub fn execute_uninstall_batch(
    home: &Path,
    requested: &[String],
    relations: &[AppRelations],
    ranged: &[RangedRelation],
    policy: &UninstallPolicy,
    now_unix: i64,
) -> Result<UninstallExecReport, String> {
    if read_journal(home)?.is_some() {
        return Err(
            "a previous uninstall journal is pending; run --recover-uninstalls first".into(),
        );
    }
    if crate::txn::pending_txn(home)?.is_some() {
        return Err("an install transaction is pending; run --recover-installs first".into());
    }
    let mut state = load_state(home)?
        .ok_or_else(|| format!("no store state in {}; nothing is installed", home.display()))?;
    let installed: Vec<(String, Version)> = state
        .installed
        .iter()
        .map(|(id, v)| (id.clone(), v.clone()))
        .collect();
    let plan: UninstallPlan = plan_uninstall(requested, &installed, relations, ranged, policy);
    if !plan.can_proceed() {
        return Err(format!("uninstall blocked: {}", plan.summary()));
    }
    if plan.ordered.len() > MAX_UNINSTALL_BATCH {
        return Err(format!(
            "batch of {} exceeds the {MAX_UNINSTALL_BATCH}-app bound",
            plan.ordered.len()
        ));
    }
    let removals: Vec<(String, Version)> = plan
        .ordered
        .iter()
        .map(|p| (p.app_id.clone(), p.version.clone()))
        .collect();
    for (app_id, version) in &removals {
        preflight_target(home, app_id, version)?;
    }
    let (kept_superseded, kept_staged) = kept_counts(home, &state, &removals);
    let txn = UninstallTxn {
        started_unix: now_unix,
        removals: removals.clone(),
    };
    write_atomic(&uninstall_txn_path(home), txn.encode().as_bytes())?;
    let removed = execute_removals(home, &mut state, &removals, now_unix)?;
    save_state(home, &state)?;
    fs::remove_file(uninstall_txn_path(home))
        .map_err(|e| format!("uninstalled and state saved, but journal removal failed: {e}"))?;
    Ok(UninstallExecReport {
        removed,
        warnings: plan.warnings.clone(),
        kept_orphans: plan.kept_orphans.clone(),
        kept_superseded,
        kept_staged,
        recovered: false,
    })
}

/// Roll a pending uninstall journal forward. No journal is a
/// clean no-op report. A malformed journal, or a state whose
/// installed version differs from the journal's (reinstalled
/// meanwhile), refuses with the journal kept.
pub fn recover_uninstalls(home: &Path, now_unix: i64) -> Result<UninstallExecReport, String> {
    let Some(txn) = read_journal(home)? else {
        return Ok(UninstallExecReport::default());
    };
    let mut state = load_state(home)?.unwrap_or_default();
    for (app_id, version) in &txn.removals {
        if let Some(current) = state.installed.get(app_id) {
            // Exact spelling too: "1.0" and "1.0.0" are one
            // version semantically but two directories; deleting
            // by the journal's spelling could drop the record
            // while the real artifact stays behind.
            if current != version || current.raw != version.raw {
                return Err(format!(
                    "recovery refused: {app_id} is now installed at v{} but the journal \
                     removes v{}; journal kept for a human decision",
                    current.raw, version.raw
                ));
            }
        }
        preflight_target(home, app_id, version)?;
    }
    let (kept_superseded, kept_staged) = kept_counts(home, &state, &txn.removals);
    let removed = execute_removals(home, &mut state, &txn.removals, now_unix)?;
    save_state(home, &state)?;
    fs::remove_file(uninstall_txn_path(home))
        .map_err(|e| format!("recovered and state saved, but journal removal failed: {e}"))?;
    Ok(UninstallExecReport {
        removed,
        warnings: Vec::new(),
        kept_orphans: Vec::new(),
        kept_superseded,
        kept_staged,
        recovered: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::deps::{AppRelations, Dependency};

    fn temp_home(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "crabby-store-uninstall-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn install_fixture(home: &Path, app: &str, version: &str) {
        let dir = home.join("install").join(app).join(version);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("artifact.bin"), format!("bytes-{app}-{version}")).unwrap();
        fs::write(dir.join("installed.txt"), "crabby-store-installed v1\n").unwrap();
    }

    fn state_with(home: &Path, apps: &[(&str, &str)]) {
        let mut state = StoreState::default();
        for (app, version) in apps {
            install_fixture(home, app, version);
            state.record_install(app, Version::parse(version).unwrap(), 100);
        }
        save_state(home, &state).unwrap();
    }

    fn relations() -> Vec<AppRelations> {
        // app.b requires app.a
        vec![AppRelations {
            app_id: "app.b".into(),
            depends_on: vec![Dependency {
                app_id: "app.a".into(),
                min_version: None,
            }],
            conflicts_with: Vec::new(),
        }]
    }

    #[test]
    fn batch_uninstall_removes_artifacts_and_records_dependents_first() {
        let home = temp_home("batch");
        state_with(
            &home,
            &[("app.a", "1.0.0"), ("app.b", "2.0.0"), ("app.c", "1.0.0")],
        );
        // Superseded copy of app.a stays for reclaim.
        install_fixture(&home, "app.a", "0.9.0");
        let report = execute_uninstall_batch(
            &home,
            &["app.a".into()],
            &relations(),
            &[],
            &UninstallPolicy {
                cascade_dependents: true,
                remove_orphans: false,
            },
            200,
        )
        .unwrap();
        assert_eq!(report.removed.len(), 2);
        assert_eq!(report.removed[0].app_id, "app.b");
        assert_eq!(report.removed[1].app_id, "app.a");
        assert!(report
            .removed
            .iter()
            .all(|r| r.artifact_removed && r.record_removed));
        assert_eq!(report.kept_superseded, 1);
        assert!(!home.join("install/app.a/1.0.0").exists());
        assert!(home.join("install/app.a/0.9.0/artifact.bin").exists());
        assert!(home.join("install/app.c/1.0.0/artifact.bin").exists());
        let state = load_state(&home).unwrap().unwrap();
        assert_eq!(state.installed.len(), 1);
        assert!(state.installed.contains_key("app.c"));
        assert!(!uninstall_txn_path(&home).exists());
        let _ = fs::remove_dir_all(home);
    }

    #[test]
    fn blocked_batch_touches_nothing() {
        let home = temp_home("blocked");
        state_with(&home, &[("app.a", "1.0.0"), ("app.b", "2.0.0")]);
        let err = execute_uninstall_batch(
            &home,
            &["app.a".into()],
            &relations(),
            &[],
            &UninstallPolicy::default(),
            200,
        )
        .unwrap_err();
        assert!(err.contains("blocked"), "{err}");
        assert!(home.join("install/app.a/1.0.0/artifact.bin").exists());
        assert!(!uninstall_txn_path(&home).exists());
        let _ = fs::remove_dir_all(home);
    }

    #[test]
    fn unknown_file_refuses_whole_batch() {
        let home = temp_home("unknown");
        state_with(&home, &[("app.a", "1.0.0"), ("app.b", "2.0.0")]);
        fs::write(home.join("install/app.b/2.0.0/notes.txt"), "mine").unwrap();
        let err = execute_uninstall_batch(
            &home,
            &["app.a".into()],
            &relations(),
            &[],
            &UninstallPolicy {
                cascade_dependents: true,
                remove_orphans: false,
            },
            200,
        )
        .unwrap_err();
        assert!(err.contains("unknown file"), "{err}");
        // Neither app was touched (preflight before journal).
        assert!(home.join("install/app.a/1.0.0/artifact.bin").exists());
        assert!(home.join("install/app.b/2.0.0/artifact.bin").exists());
        assert!(!uninstall_txn_path(&home).exists());
        let _ = fs::remove_dir_all(home);
    }

    #[test]
    fn recovery_rolls_forward_and_refuses_version_drift() {
        let home = temp_home("recover");
        state_with(&home, &[("app.a", "1.0.0"), ("app.b", "2.0.0")]);
        // Simulate a crash after journal + first deletion.
        let txn = UninstallTxn {
            started_unix: 150,
            removals: vec![
                ("app.b".into(), Version::parse("2.0.0").unwrap()),
                ("app.a".into(), Version::parse("1.0.0").unwrap()),
            ],
        };
        write_atomic(&uninstall_txn_path(&home), txn.encode().as_bytes()).unwrap();
        fs::remove_dir_all(home.join("install/app.b/2.0.0")).unwrap();
        let report = recover_uninstalls(&home, 200).unwrap();
        assert!(report.recovered);
        assert_eq!(report.removed.len(), 2);
        assert!(!report.removed[0].artifact_removed);
        assert!(report.removed[1].artifact_removed);
        assert!(load_state(&home).unwrap().unwrap().installed.is_empty());
        assert!(!uninstall_txn_path(&home).exists());
        // No journal: clean no-op.
        assert_eq!(recover_uninstalls(&home, 201).unwrap().removed.len(), 0);
        // Version drift refuses, journal kept.
        state_with(&home, &[("app.a", "3.0.0")]);
        let txn = UninstallTxn {
            started_unix: 150,
            removals: vec![("app.a".into(), Version::parse("1.0.0").unwrap())],
        };
        write_atomic(&uninstall_txn_path(&home), txn.encode().as_bytes()).unwrap();
        let err = recover_uninstalls(&home, 200).unwrap_err();
        assert!(err.contains("recovery refused"), "{err}");
        assert!(uninstall_txn_path(&home).exists());
        assert!(home.join("install/app.a/3.0.0/artifact.bin").exists());
        // A pending journal also blocks a fresh batch.
        let err = execute_uninstall_batch(
            &home,
            &["app.a".into()],
            &[],
            &[],
            &UninstallPolicy::default(),
            200,
        )
        .unwrap_err();
        assert!(err.contains("recover"), "{err}");
        let _ = fs::remove_dir_all(home);
    }

    #[test]
    fn journal_round_trips_and_rejects_tamper() {
        let txn = UninstallTxn {
            started_unix: 42,
            removals: vec![("app.a".into(), Version::parse("1.0.0").unwrap())],
        };
        assert_eq!(UninstallTxn::decode(&txn.encode()).unwrap(), txn);
        assert!(UninstallTxn::decode(&txn.encode().replace("1.0.0", "9.9.9")).is_err());
        assert!(UninstallTxn::decode("junk\n").is_err());
    }

    #[test]
    fn missing_artifact_still_drops_record() {
        let home = temp_home("missing");
        let mut state = StoreState::default();
        state.record_install("app.a", Version::parse("1.0.0").unwrap(), 100);
        save_state(&home, &state).unwrap();
        let report = execute_uninstall_batch(
            &home,
            &["app.a".into()],
            &[],
            &[],
            &UninstallPolicy::default(),
            200,
        )
        .unwrap();
        assert!(!report.removed[0].artifact_removed);
        assert!(report.removed[0].record_removed);
        let _ = fs::remove_dir_all(home);
    }

    #[test]
    fn proof56_journal_integrity_canonical_and_bound() {
        let txn = UninstallTxn {
            started_unix: 42,
            removals: vec![("app.a".into(), Version::parse("1.0.0").unwrap())],
        };
        let text = txn.encode();
        // started-unix is bound by the fingerprint.
        assert!(
            UninstallTxn::decode(&text.replace("started-unix\t42", "started-unix\t43")).is_err()
        );
        assert!(
            UninstallTxn::decode(&text.replace("started-unix\t42", "started-unix\t+42")).is_err()
        );
        // Canonical shape only: no blank lines, no CRLF, exact
        // line order, trailing newline required.
        assert!(UninstallTxn::decode(&text.replace("fingerprint", "\nfingerprint")).is_err());
        assert!(UninstallTxn::decode(&text.replace('\n', "\r\n")).is_err());
        assert!(UninstallTxn::decode(text.trim_end()).is_err());
        let lines: Vec<&str> = text.lines().collect();
        let reordered = format!("{}\n{}\n{}\n{}\n", lines[0], lines[3], lines[1], lines[2]);
        assert!(UninstallTxn::decode(&reordered).is_err());
        // Negative start and case-variant duplicate removals
        // refuse even with a self-consistent fingerprint.
        let negative = UninstallTxn {
            started_unix: -5,
            ..txn.clone()
        };
        assert!(UninstallTxn::decode(&negative.encode()).is_err());
        let dup = UninstallTxn {
            started_unix: 42,
            removals: vec![
                ("app.a".into(), Version::parse("1.0.0").unwrap()),
                ("APP.A".into(), Version::parse("1.0.0").unwrap()),
            ],
        };
        assert!(UninstallTxn::decode(&dup.encode()).is_err());

        // Recovery must not drop the record when the journal's
        // version spelling names a different directory than the
        // installed record's ("1.0" vs "1.0.0" are one version
        // semantically, two directories on disk).
        let home = temp_home("raw56");
        state_with(&home, &[("app.a", "1.0.0")]);
        let txn = UninstallTxn {
            started_unix: 150,
            removals: vec![("app.a".into(), Version::parse("1.0").unwrap())],
        };
        write_atomic(&uninstall_txn_path(&home), txn.encode().as_bytes()).unwrap();
        assert!(recover_uninstalls(&home, 200).is_err());
        assert!(home.join("install/app.a/1.0.0/artifact.bin").exists());
        assert!(uninstall_txn_path(&home).exists());
        assert!(load_state(&home)
            .unwrap()
            .unwrap()
            .installed
            .contains_key("app.a"));
        let _ = fs::remove_dir_all(&home);
    }

    #[cfg(unix)]
    #[test]
    fn proof56_ancestor_install_symlink_refused() {
        // home/install itself is a planted symlink to outside:
        // the batch must refuse before deleting through it.
        let home = temp_home("ancestor56");
        let outside = temp_home("outside56");
        let dir = outside.join("app.a").join("1.0.0");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("artifact.bin"), "outside-bytes").unwrap();
        fs::write(dir.join("installed.txt"), "crabby-store-installed v1\n").unwrap();
        let mut state = StoreState::default();
        state.record_install("app.a", Version::parse("1.0.0").unwrap(), 100);
        save_state(&home, &state).unwrap();
        std::os::unix::fs::symlink(&outside, home.join("install")).unwrap();
        let err = execute_uninstall_batch(
            &home,
            &["app.a".into()],
            &[],
            &[],
            &UninstallPolicy::default(),
            200,
        )
        .unwrap_err();
        assert!(err.contains("not a real directory"), "{err}");
        assert!(dir.join("artifact.bin").exists());
        assert!(!uninstall_txn_path(&home).exists());
        let _ = fs::remove_dir_all(&home);
        let _ = fs::remove_dir_all(&outside);
    }
}
