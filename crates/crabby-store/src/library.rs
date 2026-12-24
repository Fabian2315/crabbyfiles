//! Installed-library integrity audit + safe space reclaim.
//!
//! The store home accumulates bytes over time: every update leaves
//! the previous version's artifact under `install/<app>/<version>/`
//! (rollback re-downloads the signed artifact, it never reads the
//! old directory), staged downloads sit under `stage/`, and a crash
//! or a tampered file can leave the persisted state claiming an
//! install whose bytes are missing or corrupt. Until now nothing
//! ever looked: the state file was trusted, old versions were kept
//! forever, and corruption surfaced only as a failed delta base or
//! a failed rollback.
//!
//! [`audit_library`] scans both roots and classifies every
//! app/version directory against the persisted [`StoreState`] and,
//! when the caller has one, a signature-verified [`Manifest`]:
//!
//! - **Current** installed artifact: re-hashed (streaming) and
//!   compared with its marker, and with the signed manifest entry
//!   for that exact app+version when present. Without a manifest
//!   entry the verdict is explicitly *self-consistent only* — the
//!   marker is unsigned, so marker+bytes agreeing proves the bytes
//!   were not changed since install, not that they are genuine.
//!   With a manifest entry, marker or bytes disagreeing with the
//!   signed size/SHA-256 is a manifest mismatch (the planted
//!   artifact + self-consistent marker case `install_staged`
//!   already refuses at install time).
//! - **Superseded** (a non-current installed version) and
//!   **orphan** (app not in the persisted installed set) artifacts
//!   are reclaimable: nothing reads them — delta bases and
//!   rollbacks use the current version or a fresh verified
//!   download, and version history lives in the state file.
//! - **Staged** artifacts are kept while they are a usable pending
//!   install; a staged copy of the already-current version is
//!   redundant, and a corrupt/incomplete stage is unusable
//!   (`install_staged` would refuse it), so both are reclaimable.
//! - A persisted install with no artifact directory at all is
//!   reported as missing, never silently trusted.
//! - Symlinked roots/app/version directories, unparseable version
//!   directories, and unknown files are reported and **never**
//!   deleted or followed.
//!
//! [`reclaim_library`] re-audits from disk (a stale report is never
//! trusted for deletion) and removes only `artifact.bin` + the
//! marker of reclaimable findings, then the version/app directory
//! if it became empty. The current install is never reclaimable,
//! even when corrupt — repairing that is an explicit
//! reinstall/uninstall decision, not a cleanup side effect.
//! Nothing here executes anything, and no telemetry is involved.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::state::StoreState;
use crate::{format_bytes, hex_encode, Manifest, Version, MAX_ARTIFACT_BYTES};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArtifactLocation {
    Installed,
    Staged,
}

impl ArtifactLocation {
    pub fn label(self) -> &'static str {
        match self {
            ArtifactLocation::Installed => "installed",
            ArtifactLocation::Staged => "staged",
        }
    }
    fn root_name(self) -> &'static str {
        match self {
            ArtifactLocation::Installed => "install",
            ArtifactLocation::Staged => "stage",
        }
    }
    fn marker_name(self) -> &'static str {
        match self {
            ArtifactLocation::Installed => "installed.txt",
            ArtifactLocation::Staged => "staged.txt",
        }
    }
    fn marker_header(self) -> &'static str {
        match self {
            ArtifactLocation::Installed => "crabby-store-installed v1",
            ArtifactLocation::Staged => "crabby-store-staged v1",
        }
    }
}

/// What a finding is relative to the persisted installed set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArtifactRole {
    /// The version the state file says is installed.
    Current,
    /// Installed directory for a version that is not current.
    Superseded,
    /// Installed directory for an app the state file does not
    /// list as installed.
    Orphan,
    /// Usable staged download awaiting install; kept.
    StagedPending,
    /// Staged copy of the already-current version.
    StagedRedundant,
    /// Staged download that can never install (corrupt/incomplete).
    StagedUnusable,
    /// State claims this install; no artifact directory exists.
    MissingCurrent,
    /// Not a store artifact directory at all (symlink, unknown
    /// name, unreadable); reported, never touched.
    Unknown,
}

impl ArtifactRole {
    pub fn label(self) -> &'static str {
        match self {
            ArtifactRole::Current => "current",
            ArtifactRole::Superseded => "superseded",
            ArtifactRole::Orphan => "orphan",
            ArtifactRole::StagedPending => "staged, pending install",
            ArtifactRole::StagedRedundant => "staged copy of current version",
            ArtifactRole::StagedUnusable => "staged, unusable",
            ArtifactRole::MissingCurrent => "missing",
            ArtifactRole::Unknown => "unknown",
        }
    }
}

/// Integrity verdict for one artifact directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Integrity {
    /// Bytes + marker match the signed manifest entry exactly.
    VerifiedManifest,
    /// Bytes match the (unsigned) marker; no signed manifest entry
    /// for this app+version was available to check against.
    SelfConsistent,
    /// Bytes do not match the marker size/SHA-256.
    Corrupt(String),
    /// Marker or bytes disagree with the signed manifest entry.
    ManifestMismatch(String),
    MissingArtifact,
    MissingMarker,
    BadMarker(String),
    /// A symlink where a real directory/file belongs; not followed.
    SymlinkRefused,
    /// Unreadable or not a store artifact directory.
    Unknown(String),
}

impl Integrity {
    pub fn label(&self) -> String {
        match self {
            Integrity::VerifiedManifest => "verified against signed manifest".into(),
            Integrity::SelfConsistent => {
                "self-consistent (unsigned marker only, no signed entry to check)".into()
            }
            Integrity::Corrupt(why) => format!("corrupt: {why}"),
            Integrity::ManifestMismatch(why) => {
                format!("does not match signed manifest: {why}")
            }
            Integrity::MissingArtifact => "artifact.bin missing".into(),
            Integrity::MissingMarker => "marker missing".into(),
            Integrity::BadMarker(why) => format!("bad marker: {why}"),
            Integrity::SymlinkRefused => "symlink refused (not followed)".into(),
            Integrity::Unknown(why) => format!("unknown: {why}"),
        }
    }
    fn is_ok(&self) -> bool {
        matches!(
            self,
            Integrity::VerifiedManifest | Integrity::SelfConsistent
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LibraryFinding {
    pub location: ArtifactLocation,
    pub app_id: String,
    /// `None` only for unknown entries whose name is not a version.
    pub version: Option<Version>,
    /// Directory name as found on disk (the version string, or the
    /// unknown entry's name).
    pub entry_name: String,
    pub path: PathBuf,
    /// `artifact.bin` length on disk (0 when missing/refused).
    pub size_bytes: u64,
    pub role: ArtifactRole,
    pub integrity: Integrity,
    /// Safe for [`reclaim_library`] to remove (artifact + marker
    /// only). Never true for the current install or unknowns.
    pub reclaimable: bool,
    /// Files in the directory this module did not write; preserved
    /// by reclaim, which then leaves the directory in place.
    pub unknown_files: Vec<String>,
}

impl LibraryFinding {
    /// One honest line for CLI/GUI display.
    pub fn label(&self) -> String {
        let mut s = format!(
            "{} {} v{}: {} — {}",
            self.location.label(),
            self.app_id,
            self.entry_name,
            self.role.label(),
            self.integrity.label()
        );
        if self.size_bytes > 0 {
            s.push_str(&format!(" ({})", format_bytes(self.size_bytes)));
        }
        if self.reclaimable {
            s.push_str(" [reclaimable]");
        }
        if !self.unknown_files.is_empty() {
            s.push_str(&format!(
                " [unknown files kept: {}]",
                self.unknown_files.join(", ")
            ));
        }
        s
    }

    /// Needs a human decision: the current install is missing,
    /// corrupt, or disagrees with the signed manifest, or something
    /// unknown/symlinked sits in the store home. Reclaimable
    /// leftovers alone do not need attention.
    pub fn needs_attention(&self) -> bool {
        match self.role {
            ArtifactRole::Current | ArtifactRole::MissingCurrent => !self.integrity.is_ok(),
            ArtifactRole::Unknown => true,
            _ => matches!(self.integrity, Integrity::SymlinkRefused),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LibraryAudit {
    pub findings: Vec<LibraryFinding>,
    pub total_bytes: u64,
    pub reclaimable_bytes: u64,
}

impl LibraryAudit {
    pub fn attention_count(&self) -> usize {
        self.findings.iter().filter(|f| f.needs_attention()).count()
    }
    pub fn reclaimable_count(&self) -> usize {
        self.findings.iter().filter(|f| f.reclaimable).count()
    }
    pub fn current_count(&self) -> usize {
        self.findings
            .iter()
            .filter(|f| f.role == ArtifactRole::Current && f.integrity.is_ok())
            .count()
    }
    pub fn summary(&self) -> String {
        format!(
            "{} artifact(s), {} on disk; {} current verified/self-consistent, \
             {} reclaimable ({}), {} need(s) attention",
            self.findings.len(),
            format_bytes(self.total_bytes),
            self.current_count(),
            self.reclaimable_count(),
            format_bytes(self.reclaimable_bytes),
            self.attention_count(),
        )
    }
}

fn safe_name(s: &str) -> bool {
    !s.is_empty()
        && s != "."
        && s != ".."
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._".contains(&b))
}

fn sorted_entries(dir: &Path) -> Result<Vec<(String, PathBuf)>, String> {
    let mut out = Vec::new();
    let read = fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    for entry in read {
        if out.len() >= 4096 {
            return Err(format!("{}: too many entries to audit", dir.display()));
        }
        let entry = entry.map_err(|e| e.to_string())?;
        out.push((
            entry.file_name().to_string_lossy().into_owned(),
            entry.path(),
        ));
    }
    out.sort();
    Ok(out)
}

fn unknown_finding(
    location: ArtifactLocation,
    app_id: &str,
    entry_name: &str,
    path: PathBuf,
    integrity: Integrity,
) -> LibraryFinding {
    LibraryFinding {
        location,
        app_id: app_id.to_string(),
        version: None,
        entry_name: entry_name.to_string(),
        path,
        size_bytes: 0,
        role: ArtifactRole::Unknown,
        integrity,
        reclaimable: false,
        unknown_files: Vec::new(),
    }
}

/// Strict marker parse (same format `remote` writes, same
/// strictness as its parser): exact header, each field at most
/// once, no unknown lines except `source:`, canonical
/// version/size/hash spellings, bounded size.
fn parse_marker(text: &str, header: &str) -> Result<(String, Version, String, u64), String> {
    let mut lines = text.lines();
    if lines.next() != Some(header) {
        return Err("bad header".into());
    }
    let (mut app, mut version, mut sha, mut size) = (None, None, None, None);
    for line in lines {
        let slot = if let Some(v) = line.strip_prefix("app: ") {
            app.replace(v.to_string()).map(|_| ())
        } else if let Some(v) = line.strip_prefix("version: ") {
            version
                .replace(
                    Version::parse(v)
                        .filter(|parsed| parsed.raw == v)
                        .ok_or("bad version")?,
                )
                .map(|_| ())
        } else if let Some(v) = line.strip_prefix("sha256: ") {
            if v != v.to_ascii_lowercase() {
                return Err("marker sha256 is not canonical".into());
            }
            sha.replace(v.to_string()).map(|_| ())
        } else if let Some(v) = line.strip_prefix("size: ") {
            size.replace(
                crate::parse_canonical_u64(v)
                    .filter(|n| *n <= MAX_ARTIFACT_BYTES)
                    .ok_or("bad size")?,
            )
            .map(|_| ())
        } else if line.starts_with("source: ") {
            None
        } else {
            return Err(format!("unknown line {line:?}"));
        };
        if slot.is_some() {
            return Err("duplicate field".into());
        }
    }
    match (app, version, sha, size) {
        (Some(a), Some(v), Some(s), Some(n))
            if crate::state::valid_app_id(&a)
                && s.len() == 64
                && s.bytes().all(|b| b.is_ascii_hexdigit()) =>
        {
            Ok((a, v, s, n))
        }
        _ => Err("incomplete marker".into()),
    }
}

/// Streaming SHA-256 + length, so auditing a 512 MiB artifact does
/// not load it into memory.
fn hash_file(path: &Path) -> Result<(String, u64), String> {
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
        len += n as u64;
    }
    Ok((hex_encode(&hasher.finalize()), len))
}

fn audit_version_dir(
    location: ArtifactLocation,
    app_id: &str,
    version: &Version,
    dir: &Path,
    state: &StoreState,
    manifest: Option<&Manifest>,
) -> LibraryFinding {
    let mut unknown_files = Vec::new();
    let mut artifact: Option<PathBuf> = None;
    let mut marker: Option<PathBuf> = None;
    let mut symlink = false;
    match sorted_entries(dir) {
        Ok(entries) => {
            for (name, path) in entries {
                let is_symlink = fs::symlink_metadata(&path)
                    .map(|m| m.file_type().is_symlink())
                    .unwrap_or(false);
                match name.as_str() {
                    "artifact.bin" => {
                        symlink |= is_symlink;
                        artifact = Some(path);
                    }
                    n if n == location.marker_name() => {
                        symlink |= is_symlink;
                        marker = Some(path);
                    }
                    _ => unknown_files.push(name),
                }
            }
        }
        Err(e) => {
            return LibraryFinding {
                location,
                app_id: app_id.into(),
                version: Some(version.clone()),
                entry_name: version.raw.clone(),
                path: dir.to_path_buf(),
                size_bytes: 0,
                role: ArtifactRole::Unknown,
                integrity: Integrity::Unknown(e),
                reclaimable: false,
                unknown_files,
            };
        }
    }

    let size_bytes = artifact
        .as_ref()
        .and_then(|p| fs::symlink_metadata(p).ok())
        .filter(|m| m.is_file())
        .map(|m| m.len())
        .unwrap_or(0);

    let integrity = if symlink {
        Integrity::SymlinkRefused
    } else if artifact.is_none() {
        Integrity::MissingArtifact
    } else if marker.is_none() {
        Integrity::MissingMarker
    } else {
        let marker_path = marker.unwrap();
        let parsed = fs::symlink_metadata(&marker_path)
            .map_err(|e| e.to_string())
            .and_then(|m| {
                if m.len() > 64 * 1024 {
                    Err("marker too large".to_string())
                } else {
                    fs::read_to_string(&marker_path).map_err(|e| e.to_string())
                }
            })
            .and_then(|text| parse_marker(&text, location.marker_header()));
        match parsed {
            Err(why) => Integrity::BadMarker(why),
            Ok((m_app, m_version, m_sha, m_size)) => {
                if m_app != app_id || m_version != *version {
                    Integrity::BadMarker(format!(
                        "marker is for {m_app} v{m_version}, directory is {app_id} v{version}"
                    ))
                } else if size_bytes > MAX_ARTIFACT_BYTES {
                    Integrity::Corrupt(format!(
                        "artifact is {} over the size cap; not hashed",
                        format_bytes(size_bytes)
                    ))
                } else {
                    match hash_file(artifact.as_ref().unwrap()) {
                        Err(e) => Integrity::Corrupt(format!("cannot read artifact: {e}")),
                        Ok((actual_sha, actual_size)) => {
                            let signed = manifest.and_then(|m| {
                                m.entries
                                    .iter()
                                    .find(|e| e.app_id == app_id && e.version == *version)
                            });
                            if actual_size != m_size || actual_sha != m_sha {
                                Integrity::Corrupt(format!(
                                    "marker says {} / {m_sha}, bytes are {} / {actual_sha}",
                                    format_bytes(m_size),
                                    format_bytes(actual_size)
                                ))
                            } else if let Some(entry) = signed {
                                if entry.size_bytes != actual_size
                                    || !entry.sha256_hex.eq_ignore_ascii_case(&actual_sha)
                                {
                                    Integrity::ManifestMismatch(format!(
                                        "signed entry says {} / {}, bytes are {} / {actual_sha}",
                                        format_bytes(entry.size_bytes),
                                        entry.sha256_hex.to_ascii_lowercase(),
                                        format_bytes(actual_size)
                                    ))
                                } else {
                                    Integrity::VerifiedManifest
                                }
                            } else {
                                Integrity::SelfConsistent
                            }
                        }
                    }
                }
            }
        }
    };

    let current = state.installed.get(app_id);
    let (role, reclaimable) = match location {
        ArtifactLocation::Installed => match current {
            Some(v) if v == version => (ArtifactRole::Current, false),
            Some(_) => (
                ArtifactRole::Superseded,
                integrity != Integrity::SymlinkRefused,
            ),
            None => (ArtifactRole::Orphan, integrity != Integrity::SymlinkRefused),
        },
        ArtifactLocation::Staged => {
            if current == Some(version) {
                (
                    ArtifactRole::StagedRedundant,
                    integrity != Integrity::SymlinkRefused,
                )
            } else if integrity.is_ok() {
                (ArtifactRole::StagedPending, false)
            } else if integrity == Integrity::SymlinkRefused {
                (ArtifactRole::StagedPending, false)
            } else {
                (ArtifactRole::StagedUnusable, true)
            }
        }
    };

    LibraryFinding {
        location,
        app_id: app_id.into(),
        version: Some(version.clone()),
        entry_name: version.raw.clone(),
        path: dir.to_path_buf(),
        size_bytes,
        role,
        integrity,
        reclaimable,
        unknown_files,
    }
}

/// Audit `<home>/install` and `<home>/stage` against the persisted
/// state and an optional signature-verified manifest. Read-only;
/// missing roots are simply empty (state-claimed installs under
/// them are still reported missing). Never follows symlinks.
pub fn audit_library(home: &Path, state: &StoreState, manifest: Option<&Manifest>) -> LibraryAudit {
    let mut findings = Vec::new();
    for location in [ArtifactLocation::Installed, ArtifactLocation::Staged] {
        let root = home.join(location.root_name());
        let Ok(root_meta) = fs::symlink_metadata(&root) else {
            continue; // no root yet: nothing on disk to audit
        };
        if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
            findings.push(unknown_finding(
                location,
                "-",
                location.root_name(),
                root,
                Integrity::SymlinkRefused,
            ));
            continue;
        }
        let apps = match sorted_entries(&root) {
            Ok(apps) => apps,
            Err(e) => {
                findings.push(unknown_finding(
                    location,
                    "-",
                    location.root_name(),
                    root,
                    Integrity::Unknown(e),
                ));
                continue;
            }
        };
        for (app_id, app_dir) in apps {
            let meta = fs::symlink_metadata(&app_dir).ok();
            if !safe_name(&app_id)
                || meta.as_ref().map(|m| m.file_type().is_symlink()) == Some(true)
                || meta.as_ref().map(|m| m.is_dir()) != Some(true)
            {
                findings.push(unknown_finding(
                    location,
                    &app_id,
                    &app_id,
                    app_dir,
                    if meta.map(|m| m.file_type().is_symlink()) == Some(true) {
                        Integrity::SymlinkRefused
                    } else {
                        Integrity::Unknown("not an app directory".into())
                    },
                ));
                continue;
            }
            let versions = match sorted_entries(&app_dir) {
                Ok(v) => v,
                Err(e) => {
                    findings.push(unknown_finding(
                        location,
                        &app_id,
                        &app_id,
                        app_dir,
                        Integrity::Unknown(e),
                    ));
                    continue;
                }
            };
            for (name, dir) in versions {
                let meta = fs::symlink_metadata(&dir).ok();
                if meta.as_ref().map(|m| m.file_type().is_symlink()) == Some(true)
                    || meta.as_ref().map(|m| m.is_dir()) != Some(true)
                {
                    findings.push(unknown_finding(
                        location,
                        &app_id,
                        &name,
                        dir,
                        if meta.map(|m| m.file_type().is_symlink()) == Some(true) {
                            Integrity::SymlinkRefused
                        } else {
                            Integrity::Unknown("not a version directory".into())
                        },
                    ));
                    continue;
                }
                // Empty version directories are residue of
                // discard_staged/uninstall (files removed, dir
                // left); they hold no bytes and are not findings.
                if sorted_entries(&dir).map(|e| e.is_empty()).unwrap_or(false) {
                    continue;
                }
                match Version::parse(&name).filter(|v| v.raw == name) {
                    Some(version) => findings.push(audit_version_dir(
                        location, &app_id, &version, &dir, state, manifest,
                    )),
                    None => findings.push(unknown_finding(
                        location,
                        &app_id,
                        &name,
                        dir,
                        Integrity::Unknown("directory name is not a version".into()),
                    )),
                }
            }
        }
    }

    // Persisted installs with no directory at all: the state file
    // claims bytes that are not there.
    for (app_id, version) in &state.installed {
        let present = findings.iter().any(|f| {
            f.location == ArtifactLocation::Installed
                && &f.app_id == app_id
                && f.version.as_ref() == Some(version)
        });
        if !present {
            findings.push(LibraryFinding {
                location: ArtifactLocation::Installed,
                app_id: app_id.clone(),
                version: Some(version.clone()),
                entry_name: version.raw.clone(),
                path: home.join("install").join(app_id).join(&version.raw),
                size_bytes: 0,
                role: ArtifactRole::MissingCurrent,
                integrity: Integrity::MissingArtifact,
                reclaimable: false,
                unknown_files: Vec::new(),
            });
        }
    }

    findings.sort_by(|a, b| {
        (a.location.label(), &a.app_id, &a.entry_name).cmp(&(
            b.location.label(),
            &b.app_id,
            &b.entry_name,
        ))
    });
    let total_bytes = findings
        .iter()
        .fold(0u64, |acc, f| acc.saturating_add(f.size_bytes));
    let reclaimable_bytes = findings
        .iter()
        .filter(|f| f.reclaimable)
        .fold(0u64, |acc, f| acc.saturating_add(f.size_bytes));
    LibraryAudit {
        findings,
        total_bytes,
        reclaimable_bytes,
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReclaimReport {
    /// `app vX (location)` lines actually removed.
    pub removed: Vec<String>,
    pub reclaimed_bytes: u64,
    /// Per-finding failures; reclaim continues past them and says so.
    pub failures: Vec<String>,
}

impl ReclaimReport {
    pub fn summary(&self) -> String {
        let mut s = format!(
            "reclaimed {} from {} artifact(s)",
            format_bytes(self.reclaimed_bytes),
            self.removed.len()
        );
        if !self.failures.is_empty() {
            s.push_str(&format!(
                "; {} failure(s): {}",
                self.failures.len(),
                self.failures.join("; ")
            ));
        }
        s
    }
}

/// Remove reclaimable artifacts (superseded/orphan installs,
/// redundant/unusable stages). Re-audits from disk first; removes
/// only `artifact.bin` + marker, never unknown files, symlinks, or
/// the current install. Directories are removed only when empty.
pub fn reclaim_library(
    home: &Path,
    state: &StoreState,
    manifest: Option<&Manifest>,
) -> ReclaimReport {
    let audit = audit_library(home, state, manifest);
    let mut report = ReclaimReport::default();
    for finding in audit.findings.iter().filter(|f| f.reclaimable) {
        let label = format!(
            "{} v{} ({})",
            finding.app_id,
            finding.entry_name,
            finding.location.label()
        );
        // Re-check the directory itself right before deleting: if
        // it became a symlink since the audit, refuse.
        match fs::symlink_metadata(&finding.path) {
            Ok(m) if m.is_dir() && !m.file_type().is_symlink() => {}
            _ => {
                report
                    .failures
                    .push(format!("{label}: directory changed, skipped"));
                continue;
            }
        }
        let mut removed_bytes = 0u64;
        let mut failed = false;
        for name in ["artifact.bin", finding.location.marker_name()] {
            let path = finding.path.join(name);
            match fs::symlink_metadata(&path) {
                Ok(m) if m.file_type().is_symlink() || !m.is_file() => {
                    report
                        .failures
                        .push(format!("{label}: {name} is not a regular file, skipped"));
                    failed = true;
                }
                Ok(m) => match fs::remove_file(&path) {
                    Ok(()) => {
                        if name == "artifact.bin" {
                            removed_bytes = m.len();
                        }
                    }
                    Err(e) => {
                        report.failures.push(format!("{label}: {name}: {e}"));
                        failed = true;
                    }
                },
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    report.failures.push(format!("{label}: {name}: {e}"));
                    failed = true;
                }
            }
        }
        if !failed {
            report.removed.push(label);
            report.reclaimed_bytes = report.reclaimed_bytes.saturating_add(removed_bytes);
            // Only succeeds when empty; unknown files keep it.
            let _ = fs::remove_dir(&finding.path);
            if let Some(app_dir) = finding.path.parent() {
                let _ = fs::remove_dir(app_dir);
            }
        }
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::remote::{install_staged, stage_artifact_bytes};
    use crate::ManifestEntry;

    fn v(s: &str) -> Version {
        Version::parse(s).unwrap()
    }

    fn entry(app: &str, version: &str, bytes: &[u8]) -> ManifestEntry {
        ManifestEntry {
            app_id: app.into(),
            version: v(version),
            size_bytes: bytes.len() as u64,
            sha256_hex: hex_encode(&foundation::crypto::sha256(bytes)),
            url: "artifacts/x.bin".into(),
            release_notes: String::new(),
            deltas: Vec::new(),
            security_floor: None,
            revoked: Vec::new(),
            depends_on: Vec::new(),
            conflicts_with: Vec::new(),
            range_relations: Vec::new(),
        }
    }

    fn home(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("crabby-store-library-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn install(home: &Path, e: &ManifestEntry, bytes: &[u8]) {
        stage_artifact_bytes(e, bytes, &home.join("stage"), "test").unwrap();
        install_staged(&home.join("stage"), &home.join("install"), e).unwrap();
    }

    fn manifest(entries: Vec<ManifestEntry>) -> Manifest {
        Manifest {
            channel: "stable".into(),
            generated_at: "2026-12-15T00:00:00Z".into(),
            expires_at: None,
            rollout_percent: None,
            entries,
        }
    }

    #[test]
    fn audit_classifies_current_superseded_orphan_staged_and_missing() {
        let home = home("classify");
        let app = "com.crabbyfiles.files";
        install(&home, &entry(app, "0.1.3", b"old-bytes"), b"old-bytes");
        install(&home, &entry(app, "0.1.4", b"new-bytes!"), b"new-bytes!");
        install(
            &home,
            &entry("com.crabbyfiles.notes", "1.0.0", b"orphan"),
            b"orphan",
        );
        // Usable pending stage for a future version: kept.
        stage_artifact_bytes(
            &entry(app, "0.1.5", b"pending"),
            b"pending",
            &home.join("stage"),
            "test",
        )
        .unwrap();
        // Redundant stage of the current version: reclaimable.
        stage_artifact_bytes(
            &entry(app, "0.1.4", b"new-bytes!"),
            b"new-bytes!",
            &home.join("stage"),
            "test",
        )
        .unwrap();

        let mut state = StoreState::default();
        state.record_install(app, v("0.1.4"), 100);
        state.record_install("com.crabbyfiles.mail", v("2.0.0"), 100);

        let signed = manifest(vec![entry(app, "0.1.4", b"new-bytes!")]);
        let audit = audit_library(&home, &state, Some(&signed));
        let find = |app: &str, ver: &str, loc: ArtifactLocation| {
            audit
                .findings
                .iter()
                .find(|f| f.app_id == app && f.entry_name == ver && f.location == loc)
                .unwrap_or_else(|| panic!("no finding {app} {ver} {loc:?}: {:?}", audit.findings))
        };
        let current = find(app, "0.1.4", ArtifactLocation::Installed);
        assert_eq!(current.role, ArtifactRole::Current);
        assert_eq!(current.integrity, Integrity::VerifiedManifest);
        assert!(!current.reclaimable);

        let old = find(app, "0.1.3", ArtifactLocation::Installed);
        assert_eq!(old.role, ArtifactRole::Superseded);
        assert_eq!(old.integrity, Integrity::SelfConsistent);
        assert!(old.reclaimable);

        let orphan = find(
            "com.crabbyfiles.notes",
            "1.0.0",
            ArtifactLocation::Installed,
        );
        assert_eq!(orphan.role, ArtifactRole::Orphan);
        assert!(orphan.reclaimable);

        let pending = find(app, "0.1.5", ArtifactLocation::Staged);
        assert_eq!(pending.role, ArtifactRole::StagedPending);
        assert!(!pending.reclaimable);

        let redundant = find(app, "0.1.4", ArtifactLocation::Staged);
        assert_eq!(redundant.role, ArtifactRole::StagedRedundant);
        assert!(redundant.reclaimable);

        let missing = find("com.crabbyfiles.mail", "2.0.0", ArtifactLocation::Installed);
        assert_eq!(missing.role, ArtifactRole::MissingCurrent);
        assert!(missing.needs_attention());
        assert_eq!(audit.attention_count(), 1);
        assert_eq!(
            audit.reclaimable_bytes,
            b"old-bytes".len() as u64 + b"orphan".len() as u64 + b"new-bytes!".len() as u64
        );

        // Reclaim removes exactly the reclaimable set.
        let report = reclaim_library(&home, &state, Some(&signed));
        assert_eq!(report.removed.len(), 3, "{report:?}");
        assert_eq!(report.reclaimed_bytes, audit.reclaimable_bytes);
        assert!(report.failures.is_empty());
        assert!(home
            .join("install")
            .join(app)
            .join("0.1.4/artifact.bin")
            .is_file());
        assert!(home
            .join("stage")
            .join(app)
            .join("0.1.5/artifact.bin")
            .is_file());
        assert!(!home.join("install").join(app).join("0.1.3").exists());
        assert!(!home.join("install/com.crabbyfiles.notes").exists());
        // Second reclaim is a no-op, not an error.
        let again = reclaim_library(&home, &state, Some(&signed));
        assert_eq!(again.removed.len(), 0);
        assert_eq!(again.reclaimed_bytes, 0);
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn corrupt_current_and_planted_artifact_need_attention_never_reclaimed() {
        let home = home("corrupt");
        let app = "com.crabbyfiles.files";
        install(&home, &entry(app, "0.1.4", b"genuine"), b"genuine");
        let mut state = StoreState::default();
        state.record_install(app, v("0.1.4"), 100);
        let signed = manifest(vec![entry(app, "0.1.4", b"genuine")]);

        // Tamper bytes in place: marker no longer matches.
        let artifact = home.join("install").join(app).join("0.1.4/artifact.bin");
        fs::write(&artifact, b"tampered!").unwrap();
        let audit = audit_library(&home, &state, Some(&signed));
        let f = &audit.findings[0];
        assert!(matches!(f.integrity, Integrity::Corrupt(_)), "{f:?}");
        assert!(f.needs_attention() && !f.reclaimable);

        // Planted artifact + self-consistent marker: passes the
        // unsigned check, fails the signed manifest.
        install(&home, &entry(app, "0.1.4", b"planted"), b"planted");
        let audit = audit_library(&home, &state, Some(&signed));
        let f = &audit.findings[0];
        assert!(
            matches!(f.integrity, Integrity::ManifestMismatch(_)),
            "{f:?}"
        );
        assert!(f.needs_attention() && !f.reclaimable);
        // Without the manifest it is honestly only self-consistent.
        let audit = audit_library(&home, &state, None);
        assert_eq!(audit.findings[0].integrity, Integrity::SelfConsistent);
        assert!(audit.findings[0].label().contains("unsigned marker only"));

        // Reclaim never touches the current install, corrupt or not.
        let report = reclaim_library(&home, &state, Some(&signed));
        assert!(report.removed.is_empty());
        assert!(artifact.is_file());
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn corrupt_stage_is_unusable_and_unknown_files_survive_reclaim() {
        let home = home("stage");
        let app = "com.crabbyfiles.files";
        install(&home, &entry(app, "0.1.3", b"old"), b"old");
        install(&home, &entry(app, "0.1.4", b"new"), b"new");
        stage_artifact_bytes(
            &entry(app, "0.1.5", b"pending"),
            b"pending",
            &home.join("stage"),
            "test",
        )
        .unwrap();
        // Corrupt the pending stage and drop an unknown file into
        // the superseded install directory.
        fs::write(
            home.join("stage").join(app).join("0.1.5/artifact.bin"),
            b"junk",
        )
        .unwrap();
        fs::write(
            home.join("install").join(app).join("0.1.3/keep-me.txt"),
            b"user data",
        )
        .unwrap();

        let mut state = StoreState::default();
        state.record_install(app, v("0.1.4"), 100);
        let audit = audit_library(&home, &state, None);
        let staged = audit
            .findings
            .iter()
            .find(|f| f.location == ArtifactLocation::Staged)
            .unwrap();
        assert_eq!(staged.role, ArtifactRole::StagedUnusable);
        assert!(staged.reclaimable);
        let old = audit
            .findings
            .iter()
            .find(|f| f.entry_name == "0.1.3")
            .unwrap();
        assert_eq!(old.unknown_files, vec!["keep-me.txt".to_string()]);

        let report = reclaim_library(&home, &state, None);
        assert_eq!(report.removed.len(), 2, "{report:?}");
        // Unknown file and its directory survive; our files are gone.
        let old_dir = home.join("install").join(app).join("0.1.3");
        assert!(old_dir.join("keep-me.txt").is_file());
        assert!(!old_dir.join("artifact.bin").exists());
        assert!(!home.join("stage").join(app).join("0.1.5").exists());
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn symlinks_and_unknown_entries_are_reported_never_deleted() {
        let home = home("links");
        let app = "com.crabbyfiles.files";
        install(&home, &entry(app, "0.1.4", b"new"), b"new");
        // Unknown version directory + stray file in the install root.
        fs::create_dir_all(home.join("install").join(app).join("not-a-version")).unwrap();
        fs::write(home.join("install/stray.txt"), b"stray").unwrap();
        #[cfg(unix)]
        {
            // Symlinked version dir pointing at the real current one.
            std::os::unix::fs::symlink(
                home.join("install").join(app).join("0.1.4"),
                home.join("install").join(app).join("9.9.9"),
            )
            .unwrap();
            // Symlinked app dir in the stage root.
            let _ = fs::remove_dir_all(home.join("stage").join(app));
            std::os::unix::fs::symlink(
                home.join("install").join(app),
                home.join("stage").join(app),
            )
            .unwrap();
        }
        let mut state = StoreState::default();
        state.record_install(app, v("0.1.4"), 100);
        let audit = audit_library(&home, &state, None);
        // Symlink findings only exist where symlinks were created (unix);
        // on Windows the stray file alone is the attention item.
        #[cfg(unix)]
        assert!(audit.attention_count() >= 2, "{audit:?}");
        #[cfg(not(unix))]
        assert!(audit.attention_count() >= 1, "{audit:?}");
        assert!(audit.findings.iter().all(|f| !f.reclaimable), "{audit:?}");
        let report = reclaim_library(&home, &state, None);
        assert!(report.removed.is_empty(), "{report:?}");
        assert!(home.join("install/stray.txt").is_file());
        assert!(home
            .join("install")
            .join(app)
            .join("0.1.4/artifact.bin")
            .is_file());
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn empty_home_audits_clean_and_missing_marker_is_named() {
        let home = home("empty");
        let state = StoreState::default();
        let audit = audit_library(&home, &state, None);
        assert!(audit.findings.is_empty());
        assert_eq!(audit.attention_count(), 0);

        let app = "com.crabbyfiles.files";
        install(&home, &entry(app, "0.1.4", b"new"), b"new");
        fs::remove_file(home.join("install").join(app).join("0.1.4/installed.txt")).unwrap();
        let mut state = StoreState::default();
        state.record_install(app, v("0.1.4"), 100);
        let audit = audit_library(&home, &state, None);
        assert_eq!(audit.findings[0].integrity, Integrity::MissingMarker);
        assert!(audit.findings[0].needs_attention());
        let _ = fs::remove_dir_all(&home);
    }
}
