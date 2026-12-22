//! On-disk batch install execution (Leap-24).
//!
//! Leap-21 executed the unified resolution plan against the
//! agent state machine and Leap-23 executed batch uninstall
//! against a real store home, but installing a batch on disk
//! was still one app at a time through the GUI verified-
//! download path: a crash mid-batch left some artifacts
//! installed, state claiming none of them, and no journal
//! naming the intended set.
//!
//! This module executes a whole [`resolve_install_full`]
//! batch against a real store home from local artifact files
//! (the offline-bundle receiving side: bytes already on this
//! machine, pinned by the signature-verified manifest the
//! caller loaded):
//! - The plan is computed from the persisted state (never a
//!   caller-invented installed set) with signed + caller
//!   relations merged by the caller exactly as
//!   `--resolve-install` does. Blockers refuse before
//!   anything is touched.
//! - The whole batch is preflighted before the journal is
//!   written: exactly one artifact file per app to install
//!   (missing/duplicate/extra refuse), each a regular file
//!   whose size + SHA-256 verify against the signed entry
//!   (streaming re-hash, so a bad artifact late in the order
//!   cannot strand earlier installs), no symlinked target
//!   directories, no unknown files in a target directory, no
//!   mismatched bytes already sitting at a target, and a
//!   known disk-space shortfall refuses. A pending single-
//!   install, batch-install, or batch-uninstall journal
//!   refuses: recover first.
//! - A journal (`install-batch-txn.txt`, fingerprint-checked,
//!   atomic + fsynced) records the exact ordered install set
//!   (app, from/to versions, pinned SHA-256/size) before the
//!   first artifact moves. Execution stages + installs
//!   dependencies first through the existing verified paths
//!   ([`stage_artifact_bytes`] + [`install_staged`], which
//!   re-verify against the signed entry), records each
//!   install in memory, saves state once, clears the journal
//!   last. Already-satisfied apps need no artifact and are
//!   named in the report; skipped recommendations/optionals
//!   ride along with their reasons.
//! - [`recover_install_batch`] reconciles a surviving
//!   journal at batch granularity, mirroring the single-
//!   install journal: when every item is recorded or its
//!   installed artifact verifies against the pinned hash, it
//!   rolls forward (record the rest, save, clear). Otherwise
//!   it rolls back the unrecorded items' to-version
//!   artifacts (recorded items stay; the batch lands whole
//!   or not at all) and clears the journal. A malformed
//!   journal, a recorded version that is neither from nor
//!   to, a recorded item whose artifact no longer verifies,
//!   or unknown files in a rollback target refuse with the
//!   journal kept for a human decision.
//!
//! Nothing here downloads or executes an installer; the
//! agent facade still drives the state machine only (it has
//! no store home), and GUI batch install + bus registration
//! are still owed.

use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::deps::{resolve_install_full, AppRelations, ResolveAction};
use crate::preflight::available_space_bytes;
use crate::remote::{discard_staged, install_staged, stage_artifact_bytes, uninstall_artifact};
use crate::state::{load_state, save_state, valid_app_id, StoreState};
use crate::version_range::{OptionalPolicy, RangedRelation, SkippedApp};
use crate::{hex_encode, Manifest, ManifestEntry, Version, MAX_ARTIFACT_BYTES};

pub const INSTALL_BATCH_TXN_FILE: &str = "install-batch-txn.txt";
const HEADER: &str = "crabby-store-install-batch-txn v1";
pub const MAX_INSTALL_BATCH: usize = 256;
const MAX_JOURNAL_BYTES: u64 = 256 * 1024;

pub fn install_batch_txn_path(home: &Path) -> PathBuf {
    home.join(INSTALL_BATCH_TXN_FILE)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BatchInstallItem {
    pub app_id: String,
    pub from_version: Option<Version>,
    pub to_version: Version,
    pub sha256_hex: String,
    pub size_bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstallBatchTxn {
    pub started_unix: i64,
    /// Install order, dependencies first.
    pub items: Vec<BatchInstallItem>,
}

impl InstallBatchTxn {
    pub fn fingerprint(&self) -> String {
        // Bind started-unix as well as the item set (parity
        // with the uninstall journal): editing any journal
        // field must break the fingerprint. A journal written
        // before this binding fails recovery as tampered and
        // is kept for a human decision, never leniently read.
        let mut canonical = format!("started-unix\t{}\n", self.started_unix);
        for item in &self.items {
            canonical.push_str(&format!(
                "{}\t{}\t{}\t{}\t{}\n",
                item.app_id,
                item.from_version
                    .as_ref()
                    .map(|v| v.raw.as_str())
                    .unwrap_or("-"),
                item.to_version.raw,
                item.sha256_hex,
                item.size_bytes
            ));
        }
        hex_encode(&foundation::crypto::sha256(canonical.as_bytes()))
    }
    pub fn encode(&self) -> String {
        let mut out = format!(
            "{HEADER}\nstarted-unix\t{}\nfingerprint\t{}\n",
            self.started_unix,
            self.fingerprint()
        );
        for item in &self.items {
            out.push_str(&format!(
                "install\t{}\t{}\t{}\t{}\t{}\n",
                item.app_id,
                item.from_version
                    .as_ref()
                    .map(|v| v.raw.as_str())
                    .unwrap_or("-"),
                item.to_version.raw,
                item.sha256_hex,
                item.size_bytes
            ));
        }
        out
    }
    pub fn decode(text: &str) -> Result<Self, String> {
        // Canonical shape only, exactly as encode() writes it
        // (parity with the uninstall journal): LF endings, a
        // trailing newline, no blank lines, and header /
        // started-unix / fingerprint / installs in order.
        // Anything else is torn or tampered, never a lenient
        // re-parse of a journal that places and deletes files
        // on recovery.
        if !text.ends_with('\n') || text.contains('\r') {
            return Err("install batch journal is not canonical LF text".into());
        }
        let mut lines = text[..text.len() - 1].split('\n');
        if lines.next() != Some(HEADER) {
            return Err("install batch journal header is not v1".into());
        }
        let started_field = lines
            .next()
            .and_then(|l| l.strip_prefix("started-unix\t"))
            .ok_or("install batch journal missing started-unix")?;
        let started_unix: i64 = started_field
            .parse()
            .map_err(|_| "install batch journal started-unix is not a number")?;
        if started_unix < 0 || started_unix.to_string() != started_field {
            return Err("install batch journal started-unix is not canonical".into());
        }
        let fingerprint = lines
            .next()
            .and_then(|l| l.strip_prefix("fingerprint\t"))
            .ok_or("install batch journal missing fingerprint")?
            .to_string();
        let mut items: Vec<BatchInstallItem> = Vec::new();
        for line in lines {
            let fields: Vec<&str> = line.split('\t').collect();
            match fields.as_slice() {
                ["install", app, from, to, sha, size] => {
                    if !valid_app_id(app) {
                        return Err(format!("install batch journal bad app id {app:?}"));
                    }
                    // Case-insensitive: app ids become directory
                    // names, and case variants are one app on
                    // case-insensitive filesystems.
                    if items.iter().any(|i| i.app_id.eq_ignore_ascii_case(app)) {
                        return Err(format!("install batch journal repeats {app:?}"));
                    }
                    let from_version =
                        if *from == "-" {
                            None
                        } else {
                            Some(Version::parse(from).filter(|v| v.raw == *from).ok_or_else(
                                || format!("install batch journal bad version {from:?}"),
                            )?)
                        };
                    let to_version = Version::parse(to)
                        .filter(|v| v.raw == *to)
                        .ok_or_else(|| format!("install batch journal bad version {to:?}"))?;
                    if from_version.as_ref() == Some(&to_version) {
                        return Err("install batch journal from == to".into());
                    }
                    if sha.len() != 64
                        || !sha
                            .bytes()
                            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                    {
                        return Err(
                            "install batch journal sha256 not canonical lowercase hex".into()
                        );
                    }
                    let size_bytes: u64 = size
                        .parse()
                        .map_err(|_| "install batch journal size is not a number")?;
                    if size_bytes.to_string() != *size {
                        return Err("install batch journal size is not canonical".into());
                    }
                    if size_bytes > MAX_ARTIFACT_BYTES {
                        return Err("install batch journal size over cap".into());
                    }
                    items.push(BatchInstallItem {
                        app_id: app.to_string(),
                        from_version,
                        to_version,
                        sha256_hex: sha.to_string(),
                        size_bytes,
                    });
                }
                _ => return Err(format!("bad install batch journal line {line:?}")),
            }
        }
        let txn = Self {
            started_unix,
            items,
        };
        if txn.items.is_empty() || txn.items.len() > MAX_INSTALL_BATCH {
            return Err("install batch journal item count out of range".into());
        }
        if fingerprint != txn.fingerprint() {
            return Err("install batch journal fingerprint mismatch (tampered or torn)".into());
        }
        Ok(txn)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstalledBatchApp {
    pub app_id: String,
    pub version: Version,
    pub action: ResolveAction,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InstallBatchReport {
    pub installed: Vec<InstalledBatchApp>,
    /// Apps the plan found already satisfied (no artifact).
    pub already_satisfied: Vec<String>,
    pub skipped: Vec<SkippedApp>,
    /// Unrecorded items rolled back by recovery.
    pub rolled_back: Vec<String>,
    /// True when this report came from journal recovery.
    pub recovered: bool,
}

impl InstallBatchReport {
    pub fn summary(&self) -> String {
        format!(
            "{} app(s) installed{}, {} already satisfied, {} skipped, {} rolled back",
            self.installed.len(),
            if self.recovered { " (recovered)" } else { "" },
            self.already_satisfied.len(),
            self.skipped.len(),
            self.rolled_back.len()
        )
    }
    pub fn report_text(&self) -> String {
        let mut out = String::new();
        for app in &self.installed {
            out.push_str(&format!(
                "installed {} v{} ({})\n",
                app.app_id,
                app.version.raw,
                app.action.label()
            ));
        }
        for app in &self.already_satisfied {
            out.push_str(&format!("already satisfied: {app}\n"));
        }
        for skipped in &self.skipped {
            out.push_str(&format!(
                "skipped: {} {} ({})\n",
                skipped.kind.label(),
                skipped.app_id,
                skipped.reason
            ));
        }
        for app in &self.rolled_back {
            out.push_str(&format!("rolled back: {app}\n"));
        }
        out.push_str(&format!("{}\n", self.summary()));
        out
    }
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    crate::txn::write_atomic_unique(path, bytes)
}

fn read_journal(home: &Path) -> Result<Option<InstallBatchTxn>, String> {
    let path = install_batch_txn_path(home);
    let meta = match fs::symlink_metadata(&path) {
        Err(_) => return Ok(None),
        Ok(m) => m,
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "install batch journal {} is not a regular file; refusing",
            path.display()
        ));
    }
    let mut bytes = Vec::new();
    fs::File::open(&path)
        .and_then(|f| f.take(MAX_JOURNAL_BYTES + 1).read_to_end(&mut bytes))
        .map_err(|e| e.to_string())?;
    if bytes.len() as u64 > MAX_JOURNAL_BYTES {
        return Err("install batch journal is oversized; refusing".into());
    }
    let text = String::from_utf8(bytes).map_err(|_| "install batch journal is not UTF-8")?;
    InstallBatchTxn::decode(&text).map(Some)
}

/// Streaming size + SHA-256 verification of one file.
fn verify_file(path: &Path, sha256_hex: &str, size: u64) -> Result<(), String> {
    let meta =
        fs::symlink_metadata(path).map_err(|e| format!("artifact {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "artifact {} is not a regular file (symlinks refused)",
            path.display()
        ));
    }
    let mut file = fs::File::open(path).map_err(|e| e.to_string())?;
    let mut hasher = foundation::crypto::Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut len = 0u64;
    loop {
        let n = file.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        len = len.saturating_add(n as u64);
        if len > MAX_ARTIFACT_BYTES {
            return Err(format!("artifact {} exceeds the size cap", path.display()));
        }
    }
    if len != size {
        return Err(format!(
            "artifact {} is {len} bytes, signed entry pins {size}",
            path.display()
        ));
    }
    let actual = hex_encode(&hasher.finalize());
    if actual != sha256_hex.to_ascii_lowercase() {
        return Err(format!(
            "artifact {} hashes to {actual}, signed entry pins {}",
            path.display(),
            sha256_hex.to_ascii_lowercase()
        ));
    }
    Ok(())
}

/// Preflight one target directory: symlinks, unknown files,
/// and mismatched bytes already at the target refuse the
/// whole batch before anything moves. Identical bytes
/// already there (a previous verified install of the same
/// build) are fine: install overwrites them atomically.
fn preflight_target(
    home: &Path,
    app_id: &str,
    version: &Version,
    sha256_hex: &str,
    size: u64,
) -> Result<(), String> {
    // home/install itself is an ancestor component: a planted
    // symlink there must refuse before the journal, not after.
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
            Err(_) => return Ok(()),
        }
    }
    let dir = home.join("install").join(app_id).join(&version.raw);
    for entry in fs::read_dir(&dir).map_err(|e| e.to_string())? {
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
    let artifact = dir.join("artifact.bin");
    if artifact.exists() {
        verify_file(&artifact, sha256_hex, size).map_err(|e| {
            format!("refusing batch: bytes already at the target do not verify ({e})")
        })?;
    }
    Ok(())
}

fn refuse_pending_journals(home: &Path) -> Result<(), String> {
    if read_journal(home)?.is_some() {
        return Err(
            "a previous install batch journal is pending; run --recover-install-batch first".into(),
        );
    }
    if crate::txn::pending_txn(home)?.is_some() {
        return Err("an install transaction is pending; run --recover-installs first".into());
    }
    if crate::uninstall_exec::uninstall_txn_path(home).exists() {
        return Err("an uninstall journal is pending; run --recover-uninstalls first".into());
    }
    Ok(())
}

/// Execute a dependency-aware batch install on disk from
/// local artifact files. `manifest` must be signature-
/// verified by the caller; `relations`/`ranged` are the
/// already-merged signed+caller relations (same merge
/// `--resolve-install` performs); `artifacts` maps app id to
/// the local file holding that app's signed artifact bytes.
#[allow(clippy::too_many_arguments)]
pub fn execute_install_batch(
    home: &Path,
    requested: &[String],
    manifest: &Manifest,
    relations: &[AppRelations],
    ranged: &[RangedRelation],
    policy: &OptionalPolicy,
    artifacts: &[(String, PathBuf)],
    now_unix: i64,
) -> Result<InstallBatchReport, String> {
    refuse_pending_journals(home)?;
    let mut state: StoreState = load_state(home)?.unwrap_or_default();
    let installed: Vec<(String, Version)> = state
        .installed
        .iter()
        .map(|(id, v)| (id.clone(), v.clone()))
        .collect();
    let full = resolve_install_full(
        requested,
        relations,
        ranged,
        &manifest.entries,
        &installed,
        policy,
    );
    if !full.can_proceed() {
        let blockers = if full.plan.blockers.is_empty() {
            "nothing to install".to_string()
        } else {
            full.plan.blockers.join("; ")
        };
        return Err(format!("install batch blocked: {blockers}"));
    }
    let already_satisfied: Vec<String> = full
        .plan
        .ordered
        .iter()
        .filter(|a| a.action == ResolveAction::AlreadySatisfied)
        .map(|a| a.app_id.clone())
        .collect();
    let to_install: Vec<_> = full
        .plan
        .ordered
        .iter()
        .filter(|a| a.action != ResolveAction::AlreadySatisfied)
        .collect();
    if to_install.len() > MAX_INSTALL_BATCH {
        return Err(format!(
            "batch of {} exceeds the {MAX_INSTALL_BATCH}-app bound",
            to_install.len()
        ));
    }
    if to_install.is_empty() {
        return Ok(InstallBatchReport {
            already_satisfied,
            skipped: full.skipped.clone(),
            ..Default::default()
        });
    }
    // Exactly one artifact per app to install.
    let mut artifact_map: BTreeMap<&str, &Path> = BTreeMap::new();
    for (app_id, path) in artifacts {
        if artifact_map.insert(app_id.as_str(), path).is_some() {
            return Err(format!("duplicate artifact for {app_id}"));
        }
        if !to_install.iter().any(|a| &a.app_id == app_id) {
            return Err(format!(
                "artifact for {app_id} is not part of this batch (extra artifacts refuse)"
            ));
        }
    }
    // Preflight everything before the journal: entries,
    // artifact bytes, target directories, disk space.
    let mut entries: Vec<&ManifestEntry> = Vec::new();
    for app in &to_install {
        let entry = manifest
            .entries
            .iter()
            .find(|e| e.app_id == app.app_id && e.version == app.version)
            .ok_or_else(|| format!("no signed entry for {} v{}", app.app_id, app.version.raw))?;
        let path = artifact_map.get(app.app_id.as_str()).ok_or_else(|| {
            format!(
                "missing artifact for {} v{} (batch refuses whole)",
                app.app_id, app.version.raw
            )
        })?;
        verify_file(path, &entry.sha256_hex, entry.size_bytes)?;
        preflight_target(
            home,
            &app.app_id,
            &app.version,
            &entry.sha256_hex,
            entry.size_bytes,
        )?;
        entries.push(entry);
    }
    // home/stage is likewise an ancestor component: refuse a
    // planted symlink before the journal is written.
    match fs::symlink_metadata(home.join("stage")) {
        Ok(m) if m.file_type().is_symlink() || !m.is_dir() => {
            return Err(format!(
                "refusing batch: {} is not a real directory",
                home.join("stage").display()
            ));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("refusing batch: stage: {e}")),
    }
    let probe = if home.exists() {
        home.to_path_buf()
    } else {
        home.ancestors()
            .find(|a| a.exists())
            .map(|a| a.to_path_buf())
            .unwrap_or_else(|| PathBuf::from("."))
    };
    let verdict = full.plan.space_verdict(available_space_bytes(&probe));
    if verdict.blocks() {
        return Err(format!("install batch blocked: {}", verdict.detail()));
    }
    fs::create_dir_all(home).map_err(|e| e.to_string())?;
    let txn = InstallBatchTxn {
        started_unix: now_unix,
        items: to_install
            .iter()
            .zip(&entries)
            .map(|(app, entry)| BatchInstallItem {
                app_id: app.app_id.clone(),
                from_version: state.installed.get(&app.app_id).cloned(),
                to_version: app.version.clone(),
                sha256_hex: entry.sha256_hex.to_ascii_lowercase(),
                size_bytes: entry.size_bytes,
            })
            .collect(),
    };
    write_atomic(&install_batch_txn_path(home), txn.encode().as_bytes())?;
    let mut installed_apps = Vec::new();
    for (app, entry) in to_install.iter().zip(&entries) {
        let path = artifact_map[app.app_id.as_str()];
        let step = (|| -> Result<(), String> {
            let mut bytes = Vec::new();
            fs::File::open(path)
                .and_then(|f| f.take(MAX_ARTIFACT_BYTES + 1).read_to_end(&mut bytes))
                .map_err(|e| e.to_string())?;
            stage_artifact_bytes(entry, &bytes, &home.join("stage"), "batch-install")
                .map_err(|e| e.to_string())?;
            install_staged(&home.join("stage"), &home.join("install"), entry)
                .map_err(|e| e.to_string())?;
            Ok(())
        })();
        if let Err(e) = step {
            return Err(format!(
                "install of {} failed ({e}); {} app(s) already landed, journal kept — \
                 run --recover-install-batch",
                app.app_id,
                installed_apps.len()
            ));
        }
        state.record_install(&app.app_id, app.version.clone(), now_unix);
        installed_apps.push(InstalledBatchApp {
            app_id: app.app_id.clone(),
            version: app.version.clone(),
            action: app.action,
        });
    }
    save_state(home, &state)?;
    fs::remove_file(install_batch_txn_path(home))
        .map_err(|e| format!("installed and state saved, but journal removal failed: {e}"))?;
    Ok(InstallBatchReport {
        installed: installed_apps,
        already_satisfied,
        skipped: full.skipped.clone(),
        rolled_back: Vec::new(),
        recovered: false,
    })
}

/// Reconcile a pending install batch journal. No journal is
/// a clean no-op report. See the module docs for the
/// roll-forward / roll-back / refuse rules.
pub fn recover_install_batch(home: &Path, now_unix: i64) -> Result<InstallBatchReport, String> {
    let Some(txn) = read_journal(home)? else {
        return Ok(InstallBatchReport::default());
    };
    let mut state: StoreState = load_state(home)?.unwrap_or_default();
    // Classify each item; drift refuses with journal kept.
    let mut recorded: Vec<bool> = Vec::new();
    let mut artifact_verified: Vec<bool> = Vec::new();
    for item in &txn.items {
        let current = state.installed.get(&item.app_id);
        let is_recorded = current == Some(&item.to_version);
        if !is_recorded {
            match (&item.from_version, current) {
                (Some(from), Some(cur)) if cur == from => {}
                (None, None) => {}
                _ => {
                    return Err(format!(
                        "recovery refused: {} is recorded at {} but the journal installs \
                         v{} from {}; journal kept for a human decision",
                        item.app_id,
                        current
                            .map(|v| format!("v{}", v.raw))
                            .unwrap_or_else(|| "nothing".into()),
                        item.to_version.raw,
                        item.from_version
                            .as_ref()
                            .map(|v| format!("v{}", v.raw))
                            .unwrap_or_else(|| "nothing".into())
                    ));
                }
            }
        }
        let artifact = home
            .join("install")
            .join(&item.app_id)
            .join(&item.to_version.raw)
            .join("artifact.bin");
        let verified =
            artifact.exists() && verify_file(&artifact, &item.sha256_hex, item.size_bytes).is_ok();
        if is_recorded && !verified {
            return Err(format!(
                "recovery refused: {} v{} is recorded installed but its artifact does not \
                 verify against the journal pin; journal kept",
                item.app_id, item.to_version.raw
            ));
        }
        recorded.push(is_recorded);
        artifact_verified.push(verified);
    }
    let all_present = recorded
        .iter()
        .zip(&artifact_verified)
        .all(|(r, v)| *r || *v);
    if all_present {
        // Roll forward: record what landed, save once, clear.
        let mut installed = Vec::new();
        let mut already = Vec::new();
        for (item, is_recorded) in txn.items.iter().zip(&recorded) {
            if *is_recorded {
                already.push(item.app_id.clone());
            } else {
                state.record_install(&item.app_id, item.to_version.clone(), now_unix);
                installed.push(InstalledBatchApp {
                    app_id: item.app_id.clone(),
                    version: item.to_version.clone(),
                    action: if item.from_version.is_some() {
                        ResolveAction::Update
                    } else {
                        ResolveAction::Install
                    },
                });
            }
        }
        save_state(home, &state)?;
        fs::remove_file(install_batch_txn_path(home))
            .map_err(|e| format!("recovered and state saved, but journal removal failed: {e}"))?;
        return Ok(InstallBatchReport {
            installed,
            already_satisfied: already,
            skipped: Vec::new(),
            rolled_back: Vec::new(),
            recovered: true,
        });
    }
    // Roll back unrecorded items: the batch lands whole or
    // not at all. Unknown files in a target refuse first.
    for (item, is_recorded) in txn.items.iter().zip(&recorded) {
        if !is_recorded {
            preflight_target_rollback(home, item)?;
        }
    }
    let mut rolled_back = Vec::new();
    let mut already = Vec::new();
    for (item, is_recorded) in txn.items.iter().zip(&recorded) {
        if *is_recorded {
            already.push(item.app_id.clone());
            continue;
        }
        uninstall_artifact(&home.join("install"), &item.app_id, &item.to_version)
            .map_err(|e| format!("rollback of {} failed ({e}); journal kept", item.app_id))?;
        let _ = discard_staged(&home.join("stage"), &item.app_id, &item.to_version);
        rolled_back.push(item.app_id.clone());
    }
    fs::remove_file(install_batch_txn_path(home))
        .map_err(|e| format!("rolled back, but journal removal failed: {e}"))?;
    Ok(InstallBatchReport {
        installed: Vec::new(),
        already_satisfied: already,
        skipped: Vec::new(),
        rolled_back,
        recovered: true,
    })
}

/// Rollback target check: unknown files / symlinks refuse,
/// but mismatched artifact bytes are exactly what rollback
/// removes, so they do not refuse here.
fn preflight_target_rollback(home: &Path, item: &BatchInstallItem) -> Result<(), String> {
    for dir in [
        home.join("install"),
        home.join("install").join(&item.app_id),
        home.join("install")
            .join(&item.app_id)
            .join(&item.to_version.raw),
    ] {
        match fs::symlink_metadata(&dir) {
            Ok(m) if m.file_type().is_symlink() || !m.is_dir() => {
                return Err(format!(
                    "recovery refused: {} is not a real directory; journal kept",
                    dir.display()
                ));
            }
            Ok(_) => {}
            Err(_) => return Ok(()),
        }
    }
    let dir = home
        .join("install")
        .join(&item.app_id)
        .join(&item.to_version.raw);
    for entry in fs::read_dir(&dir).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name != "artifact.bin" && name != "installed.txt" {
            return Err(format!(
                "recovery refused: {} holds unknown file {name:?}; journal kept",
                dir.display()
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::deps::{relations_from_manifest, Dependency};

    fn temp_home(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "crabby-store-install-batch-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn entry(app: &str, version: &str, bytes: &[u8], depends: &[&str]) -> ManifestEntry {
        ManifestEntry {
            app_id: app.into(),
            version: Version::parse(version).unwrap(),
            size_bytes: bytes.len() as u64,
            sha256_hex: hex_encode(&foundation::crypto::sha256(bytes)),
            url: format!("{app}.bin"),
            release_notes: String::new(),
            deltas: Vec::new(),
            security_floor: None,
            revoked: Vec::new(),
            depends_on: depends
                .iter()
                .map(|d| Dependency {
                    app_id: d.to_string(),
                    min_version: None,
                })
                .collect(),
            conflicts_with: Vec::new(),
            range_relations: Vec::new(),
        }
    }

    fn manifest() -> Manifest {
        Manifest {
            channel: "stable".into(),
            generated_at: "2026-12-18T00:00:00Z".into(),
            expires_at: None,
            rollout_percent: None,
            entries: vec![
                entry("app.a", "1.0.0", b"bytes-a", &[]),
                entry("app.b", "2.0.0", b"bytes-b", &["app.a"]),
                entry("app.c", "1.0.0", b"bytes-c", &[]),
            ],
        }
    }

    fn artifact_files(root: &Path) -> Vec<(String, PathBuf)> {
        [
            ("app.a", &b"bytes-a"[..]),
            ("app.b", b"bytes-b"),
            ("app.c", b"bytes-c"),
        ]
        .iter()
        .map(|(app, bytes)| {
            let path = root.join(format!("{app}.bin"));
            fs::write(&path, bytes).unwrap();
            (app.to_string(), path)
        })
        .collect()
    }

    fn run_batch(
        home: &Path,
        root: &Path,
        requested: &[&str],
    ) -> Result<InstallBatchReport, String> {
        let manifest = manifest();
        let relations = relations_from_manifest(&manifest);
        let artifacts: Vec<(String, PathBuf)> = artifact_files(root)
            .into_iter()
            .filter(|(app, _)| {
                requested.contains(&app.as_str())
                    || (app == "app.a" && requested.contains(&"app.b"))
            })
            .collect();
        execute_install_batch(
            home,
            &requested.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
            &manifest,
            &relations,
            &[],
            &OptionalPolicy::new(),
            &artifacts,
            200,
        )
    }

    #[test]
    fn proof60_install_journal_decode_parity_with_uninstall() {
        // The uninstall journal is canonical-only; the install
        // journal (which also drives file placement/deletion on
        // recovery) must not leniently re-parse torn/tampered
        // spellings, and its fingerprint must bind every field.
        let txn = InstallBatchTxn {
            started_unix: 200,
            items: vec![BatchInstallItem {
                app_id: "app.a".into(),
                from_version: None,
                to_version: Version::parse("1.0.0").unwrap(),
                sha256_hex: "a".repeat(64),
                size_bytes: 7,
            }],
        };
        let good = txn.encode();
        assert_eq!(InstallBatchTxn::decode(&good).unwrap(), txn);
        let cases: Vec<String> = vec![
            good.replace('\n', "\r\n"),
            good.trim_end_matches('\n').to_string(),
            good.replace("fingerprint\t", "\nfingerprint\t"),
            // started-unix tampered: fingerprint must bind it.
            good.replace("started-unix\t200", "started-unix\t201"),
            good.replace("started-unix\t200", "started-unix\t-1"),
            good.replace("started-unix\t200", "started-unix\t+200"),
            good.replace("started-unix\t200", "started-unix\t0200"),
            // Non-canonical size / version spellings.
            good.replace("\t7\n", "\t+7\n"),
            good.replace("\t7\n", "\t07\n"),
            good.replace("\t1.0.0\t", "\tv1.0.0\t"),
            good.replace("\t1.0.0\t", "\t 1.0.0\t"),
            // Reordered header fields.
            {
                let mut lines: Vec<&str> = good.lines().collect();
                lines.swap(1, 2);
                format!("{}\n", lines.join("\n"))
            },
            // Case-variant duplicate app id (one dir on
            // case-insensitive filesystems).
            {
                let mut dup = txn.clone();
                dup.items.push(BatchInstallItem {
                    app_id: "APP.A".into(),
                    ..txn.items[0].clone()
                });
                dup.encode()
            },
        ];
        for (i, case) in cases.iter().enumerate() {
            assert!(
                InstallBatchTxn::decode(case).is_err(),
                "case {i} must refuse: {case:?}"
            );
        }
    }

    #[test]
    fn batch_install_lands_dependencies_first_and_records_state() {
        let root = temp_home("batch");
        let home = root.join("home");
        let report = run_batch(&home, &root, &["app.b"]).unwrap();
        assert_eq!(report.installed.len(), 2);
        assert_eq!(report.installed[0].app_id, "app.a");
        assert_eq!(report.installed[1].app_id, "app.b");
        assert_eq!(
            fs::read(home.join("install/app.a/1.0.0/artifact.bin")).unwrap(),
            b"bytes-a"
        );
        assert_eq!(
            fs::read(home.join("install/app.b/2.0.0/artifact.bin")).unwrap(),
            b"bytes-b"
        );
        let state = load_state(&home).unwrap().unwrap();
        assert_eq!(state.installed.len(), 2);
        assert!(!install_batch_txn_path(&home).exists());
        // A second batch for an unrelated app leaves the first.
        let report = run_batch(&home, &root, &["app.c"]).unwrap();
        assert_eq!(report.installed.len(), 1);
        assert_eq!(load_state(&home).unwrap().unwrap().installed.len(), 3);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn bad_late_artifact_refuses_whole_batch_before_journal() {
        let root = temp_home("badlate");
        let home = root.join("home");
        let manifest = manifest();
        let relations = relations_from_manifest(&manifest);
        let mut artifacts = artifact_files(&root);
        artifacts.retain(|(app, _)| app != "app.c");
        // Corrupt the dependency's bytes (same length).
        fs::write(root.join("app.a.bin"), b"bytes-X").unwrap();
        let err = execute_install_batch(
            &home,
            &["app.b".into()],
            &manifest,
            &relations,
            &[],
            &OptionalPolicy::new(),
            &artifacts,
            200,
        )
        .unwrap_err();
        assert!(err.contains("hashes to"), "{err}");
        assert!(!home.join("install").exists());
        assert!(!install_batch_txn_path(&home).exists());
        // Missing and extra artifacts refuse the same way.
        fs::write(root.join("app.a.bin"), b"bytes-a").unwrap();
        let err = execute_install_batch(
            &home,
            &["app.b".into()],
            &manifest,
            &relations,
            &[],
            &OptionalPolicy::new(),
            &artifacts[..1],
            200,
        )
        .unwrap_err();
        assert!(err.contains("missing artifact"), "{err}");
        let mut extra = artifact_files(&root);
        let err = execute_install_batch(
            &home,
            &["app.b".into()],
            &manifest,
            &relations,
            &[],
            &OptionalPolicy::new(),
            &extra,
            200,
        )
        .unwrap_err();
        assert!(err.contains("extra"), "{err}");
        extra.retain(|(app, _)| app != "app.c");
        extra.push(("app.b".into(), root.join("app.b.bin")));
        let err = execute_install_batch(
            &home,
            &["app.b".into()],
            &manifest,
            &relations,
            &[],
            &OptionalPolicy::new(),
            &extra,
            200,
        )
        .unwrap_err();
        assert!(err.contains("duplicate"), "{err}");
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn blocked_resolution_touches_nothing() {
        let root = temp_home("blocked");
        let home = root.join("home");
        let mut manifest = manifest();
        manifest.entries.retain(|e| e.app_id != "app.a");
        let relations = relations_from_manifest(&manifest);
        let err = execute_install_batch(
            &home,
            &["app.b".into()],
            &manifest,
            &relations,
            &[],
            &OptionalPolicy::new(),
            &[],
            200,
        )
        .unwrap_err();
        assert!(err.contains("blocked"), "{err}");
        assert!(!home.exists());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn recovery_rolls_forward_when_all_artifacts_landed() {
        let root = temp_home("rollforward");
        let home = root.join("home");
        // Simulate a crash after artifacts landed, before the
        // state save: journal + installed bytes, no state.
        let manifest = manifest();
        let items: Vec<BatchInstallItem> = manifest
            .entries
            .iter()
            .take(2)
            .map(|e| BatchInstallItem {
                app_id: e.app_id.clone(),
                from_version: None,
                to_version: e.version.clone(),
                sha256_hex: e.sha256_hex.clone(),
                size_bytes: e.size_bytes,
            })
            .collect();
        for (item, bytes) in items.iter().zip([&b"bytes-a"[..], b"bytes-b"]) {
            let dir = home
                .join("install")
                .join(&item.app_id)
                .join(&item.to_version.raw);
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("artifact.bin"), bytes).unwrap();
            fs::write(dir.join("installed.txt"), "crabby-store-installed v1\n").unwrap();
        }
        let txn = InstallBatchTxn {
            started_unix: 150,
            items,
        };
        write_atomic(&install_batch_txn_path(&home), txn.encode().as_bytes()).unwrap();
        let report = recover_install_batch(&home, 200).unwrap();
        assert!(report.recovered);
        assert_eq!(report.installed.len(), 2);
        assert_eq!(load_state(&home).unwrap().unwrap().installed.len(), 2);
        assert!(!install_batch_txn_path(&home).exists());
        // No journal: clean no-op.
        assert_eq!(
            recover_install_batch(&home, 201).unwrap().installed.len(),
            0
        );
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn recovery_rolls_back_partial_batch() {
        let root = temp_home("rollback");
        let home = root.join("home");
        let manifest = manifest();
        let items: Vec<BatchInstallItem> = manifest
            .entries
            .iter()
            .take(2)
            .map(|e| BatchInstallItem {
                app_id: e.app_id.clone(),
                from_version: None,
                to_version: e.version.clone(),
                sha256_hex: e.sha256_hex.clone(),
                size_bytes: e.size_bytes,
            })
            .collect();
        // Only the first artifact landed.
        let dir = home.join("install/app.a/1.0.0");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("artifact.bin"), b"bytes-a").unwrap();
        fs::write(dir.join("installed.txt"), "crabby-store-installed v1\n").unwrap();
        let txn = InstallBatchTxn {
            started_unix: 150,
            items,
        };
        write_atomic(&install_batch_txn_path(&home), txn.encode().as_bytes()).unwrap();
        let report = recover_install_batch(&home, 200).unwrap();
        assert!(report.recovered);
        assert_eq!(report.rolled_back, vec!["app.a", "app.b"]);
        assert!(!home.join("install/app.a/1.0.0/artifact.bin").exists());
        assert!(load_state(&home).unwrap().is_none());
        assert!(!install_batch_txn_path(&home).exists());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn recovery_refuses_version_drift_and_tampered_journal() {
        let root = temp_home("drift");
        let home = root.join("home");
        run_batch(&home, &root, &["app.c"]).unwrap();
        let manifest = manifest();
        let e = &manifest.entries[0];
        let txn = InstallBatchTxn {
            started_unix: 150,
            items: vec![BatchInstallItem {
                app_id: "app.c".into(),
                from_version: None,
                to_version: Version::parse("1.0.0").unwrap(),
                sha256_hex: e.sha256_hex.clone(),
                size_bytes: e.size_bytes,
            }],
        };
        // app.c is recorded at the to-version but its artifact
        // is app.c bytes, not the pinned app.a hash: refuse.
        write_atomic(&install_batch_txn_path(&home), txn.encode().as_bytes()).unwrap();
        let err = recover_install_batch(&home, 200).unwrap_err();
        assert!(err.contains("recovery refused"), "{err}");
        assert!(install_batch_txn_path(&home).exists());
        // A pending journal also blocks a fresh batch.
        let err = run_batch(&home, &root, &["app.b"]).unwrap_err();
        assert!(err.contains("recover-install-batch"), "{err}");
        // Tampered journal text refuses decode.
        assert!(InstallBatchTxn::decode(&txn.encode().replace("1.0.0", "9.9.9")).is_err());
        assert!(InstallBatchTxn::decode("junk\n").is_err());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn update_batch_and_unknown_target_file_refusal() {
        let root = temp_home("update");
        let home = root.join("home");
        run_batch(&home, &root, &["app.a"]).unwrap();
        // Unknown file at the update target refuses whole.
        let dir = home.join("install/app.a/2.0.0");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("notes.txt"), "mine").unwrap();
        let mut manifest = manifest();
        manifest.entries[0] = entry("app.a", "2.0.0", b"bytes-a2", &[]);
        let relations = relations_from_manifest(&manifest);
        fs::write(root.join("app.a.bin"), b"bytes-a2").unwrap();
        let artifacts = vec![("app.a".to_string(), root.join("app.a.bin"))];
        let err = execute_install_batch(
            &home,
            &["app.a".into()],
            &manifest,
            &relations,
            &[],
            &OptionalPolicy::new(),
            &artifacts,
            300,
        )
        .unwrap_err();
        assert!(err.contains("unknown file"), "{err}");
        fs::remove_file(dir.join("notes.txt")).unwrap();
        let report = execute_install_batch(
            &home,
            &["app.a".into()],
            &manifest,
            &relations,
            &[],
            &OptionalPolicy::new(),
            &artifacts,
            300,
        )
        .unwrap();
        assert_eq!(report.installed[0].action, ResolveAction::Update);
        let state = load_state(&home).unwrap().unwrap();
        assert_eq!(
            state.installed.get("app.a").map(|v| v.raw.as_str()),
            Some("2.0.0")
        );
        // The replaced version stays on disk for rollback.
        assert!(home.join("install/app.a/1.0.0/artifact.bin").exists());
        let _ = fs::remove_dir_all(root);
    }
}
