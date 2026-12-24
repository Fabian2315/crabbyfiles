//! Runtime version probing, argv-only.
//!
//! Detection ([`crate::detection`]) never executes a candidate
//! binary, so a system Wine carries an empty version and every
//! other version is parsed from a directory name — a label, not a
//! measurement. This module closes that gap without weakening the
//! rule: it produces a *probe plan* (argv vector, env, timeout,
//! capture contract) for a future confirmed executor, and a pure
//! parser for the captured output. Nothing here spawns a process.
//!
//! Honesty constraints baked into the plans:
//! - Wine really supports `--version` (`wine-9.0 (Staging)`), and
//!   it does not initialize a prefix. That is the only argv probe.
//! - The Proton script has no `--version` verb (its verbs are
//!   `run`, `waitforexitandrun`, `getcompatpath`, `getnativepath`);
//!   inventing one would either error or, worse, be mistaken for a
//!   program path. Proton plans are refused with the reason, and
//!   the install's `version` file is offered as file evidence
//!   instead — read, never executed.
//! - A probed version that contradicts the directory label is
//!   reported as a mismatch and does **not** silently overwrite the
//!   detected label; only a missing label is filled in.

use crate::detection::{read_bounded_text, RuntimeInstall, RuntimeKind};
use std::path::PathBuf;

/// A dry-run plan for asking a runtime its version. Argv is a
/// vector end to end; no shell string exists to inject into.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VersionProbePlan {
    pub runtime_id: String,
    pub argv: Vec<String>,
    /// Environment the executor must set (on top of a minimal
    /// inherited environment). `WINEDEBUG=-all` keeps the version
    /// line the only stdout/stderr output.
    pub env: Vec<(String, String)>,
    /// Executor contract: kill the probe after this long. A version
    /// query that hangs is a broken install, not a slow one.
    pub timeout_secs: u32,
    pub notes: Vec<String>,
}

/// Why no argv probe exists for a runtime, plus the file evidence
/// to use instead when there is any.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProbeUnavailable {
    pub reason: String,
    /// Proton installs carry a `version` file next to the `proton`
    /// script; reading it is evidence, executing is not needed.
    pub version_file: Option<PathBuf>,
}

impl std::fmt::Display for ProbeUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.reason)
    }
}
impl std::error::Error for ProbeUnavailable {}

/// Plan a version probe for a detected runtime. Pure: builds argv
/// from the detected executable path, runs nothing.
pub fn plan_version_probe(install: &RuntimeInstall) -> Result<VersionProbePlan, ProbeUnavailable> {
    if install.kind.is_proton() {
        let version_file = install.executable.parent().map(|dir| dir.join("version"));
        return Err(ProbeUnavailable {
            reason: format!(
                "{} is Proton; the proton script has no --version verb, \
                 so no argv probe is planned (read its version file instead)",
                install.name
            ),
            version_file,
        });
    }
    Ok(VersionProbePlan {
        runtime_id: install.id.clone(),
        argv: vec![
            install.executable.to_string_lossy().into_owned(),
            "--version".into(),
        ],
        env: vec![("WINEDEBUG".into(), "-all".into())],
        timeout_secs: 5,
        notes: vec![
            "dry-run plan only; nothing has been executed".into(),
            "wine --version prints one line and does not initialize a prefix".into(),
            "executor must capture stdout, feed stdin from /dev/null, \
             and enforce the timeout"
                .into(),
        ],
    })
}

/// Read a Proton install's `version` file (the alternative
/// [`plan_version_probe`] points at). Same evidence rules as the
/// compatdata `version` file: a plain (non-symlink) regular file
/// carrying one plausible version token (`9.0-4`). Multi-line,
/// spaced, control-bearing, or symlinked contents are not
/// evidence — the value is printed as the install's version, so
/// accepting arbitrary text would forge that evidence (and
/// inject terminal escapes into operator output). `None` is an
/// honest "no evidence", never a guessed version.
pub fn read_proton_version_file(install: &RuntimeInstall) -> Option<String> {
    if !install.kind.is_proton() {
        return None;
    }
    let path = install.executable.parent()?.join("version");
    let meta = std::fs::symlink_metadata(&path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }
    let text = read_bounded_text(&path, 4096).ok()?;
    crate::prefix::valid_proton_version(&text)
}

/// A version parsed from captured probe output.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProbedVersion {
    /// First output line, trimmed, as captured.
    pub raw: String,
    /// Version label in detection's shape (`9.0`, `8.0.2`), so it
    /// can fill or be compared against [`RuntimeInstall::version`].
    pub version: String,
    /// True when the output self-identifies as a Staging build.
    pub staging: bool,
}

/// Parse captured `wine --version` output. Accepts the real shapes
/// (`wine-9.0`, `wine-9.0 (Staging)`, `wine-8.0.2`, `wine-9.22`)
/// and refuses anything else — a wrapper script printing a banner
/// must not become a version.
pub fn parse_version_output(stdout: &str) -> Option<ProbedVersion> {
    // Exactly one line, optionally LF-terminated: blank or
    // padded lines, CR, and extra lines after the version are
    // wrapper output, not the single line wine prints.
    let raw = stdout.strip_suffix('\n').unwrap_or(stdout);
    if raw.contains(['\n', '\r']) {
        return None;
    }
    let rest = raw.strip_prefix("wine-")?;
    // One ASCII space before `(Staging)` only: tab, doubled
    // spaces, NBSP or a line-separator are not wine output.
    let (version, tail) = match rest.split_once(' ') {
        Some((v, t)) => (v, Some(t)),
        None => (rest, None),
    };
    // Dotted numeric only: 9, 9.0, 8.0.2. No suffix guessing.
    // Components are canonical (no leading zeros) and bounded
    // in count and width: real wine versions have at most
    // three short components, and an unbounded one would
    // saturate the numeric version key into collisions.
    let parts: Vec<&str> = version.split('.').collect();
    if parts.len() > 3
        || !parts.iter().all(|part| {
            !part.is_empty()
                && part.len() <= 4
                && part.bytes().all(|b| b.is_ascii_digit())
                && (part.len() == 1 || !part.starts_with('0'))
        })
    {
        return None;
    }
    let staging = match tail {
        None => false,
        Some("(Staging)") => true,
        _ => return None,
    };
    Some(ProbedVersion {
        raw: raw.to_string(),
        version: version.to_string(),
        staging,
    })
}

/// How a probed version relates to the detected label.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VersionReconcile {
    /// Probe confirms the directory-name label.
    Match,
    /// Detection had no label (system Wine); the probe fills it.
    FillsMissing { version: String },
    /// Probe contradicts the label. The label is kept; a human (or
    /// a re-detection) decides which is lying — a renamed directory
    /// and a wrapper script look identical from here.
    Mismatch { detected: String, probed: String },
    /// Staging-ness contradicts the detected kind, whatever the
    /// numbers say.
    KindMismatch {
        detected: RuntimeKind,
        probed_staging: bool,
    },
}

/// Exact numeric components of a dotted version label, as
/// zero-stripped digit strings: unlike the saturating sort
/// key, two different huge components never compare equal.
fn exact_version_key(version: &str) -> Vec<String> {
    version
        .split(|c: char| !c.is_ascii_digit())
        .filter(|part| !part.is_empty())
        .map(|part| {
            let stripped = part.trim_start_matches('0');
            if stripped.is_empty() {
                "0".to_string()
            } else {
                stripped.to_string()
            }
        })
        .collect()
}

/// Compare a probed version against a detected install without
/// mutating it.
pub fn reconcile_version(install: &RuntimeInstall, probed: &ProbedVersion) -> VersionReconcile {
    // Detection claiming Staging while the binary denies it is a
    // contradiction. The reverse — plain `wine` on PATH that is
    // really Staging — is a discovery probing exists to make, and
    // apply_probed_version upgrades the kind for it.
    if install.kind == RuntimeKind::WineStaging && !probed.staging {
        return VersionReconcile::KindMismatch {
            detected: install.kind,
            probed_staging: probed.staging,
        };
    }
    if install.version.is_empty() {
        return VersionReconcile::FillsMissing {
            version: probed.version.clone(),
        };
    }
    if exact_version_key(&install.version) == exact_version_key(&probed.version) {
        VersionReconcile::Match
    } else {
        VersionReconcile::Mismatch {
            detected: install.version.clone(),
            probed: probed.version.clone(),
        }
    }
}

/// Apply a probed version: fills a missing label (and corrects a
/// plain-Wine kind to Staging when the binary says so), leaves a
/// contradicting label untouched. Returns what happened.
pub fn apply_probed_version(
    install: &mut RuntimeInstall,
    probed: &ProbedVersion,
) -> VersionReconcile {
    let outcome = reconcile_version(install, probed);
    match &outcome {
        VersionReconcile::FillsMissing { version } => {
            install.version = version.clone();
        }
        // Mismatches are reported, not silently resolved in either
        // direction.
        VersionReconcile::Mismatch { .. } | VersionReconcile::KindMismatch { .. } => {
            return outcome;
        }
        VersionReconcile::Match => {}
    }
    if probed.staging && install.kind == RuntimeKind::Wine {
        install.kind = RuntimeKind::WineStaging;
    }
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detection::testutil::fixture_dir;
    use crate::detection::RuntimeSource;

    fn install(kind: RuntimeKind, name: &str, version: &str, exe: &str) -> RuntimeInstall {
        RuntimeInstall {
            id: format!(
                "{}:{name}",
                if kind.is_proton() { "proton" } else { "wine" }
            ),
            kind,
            name: name.into(),
            version: version.into(),
            executable: PathBuf::from(exe),
            source: RuntimeSource::SystemPath,
            steam_root: None,
        }
    }

    #[test]
    fn wine_probe_is_argv_only_and_proton_probe_is_refused() {
        let wine = install(RuntimeKind::Wine, "wine", "", "/usr/bin/wine");
        let plan = plan_version_probe(&wine).unwrap();
        assert_eq!(plan.argv, vec!["/usr/bin/wine", "--version"]);
        assert!(plan.env.contains(&("WINEDEBUG".into(), "-all".into())));
        assert!(plan
            .notes
            .iter()
            .any(|n| n.contains("nothing has been executed")));

        let proton = install(
            RuntimeKind::Proton,
            "Proton 9.0",
            "9.0",
            "/steam/steamapps/common/Proton 9.0/proton",
        );
        let err = plan_version_probe(&proton).unwrap_err();
        assert!(err.reason.contains("no --version verb"), "{err}");
        assert_eq!(
            err.version_file.as_deref(),
            Some(std::path::Path::new(
                "/steam/steamapps/common/Proton 9.0/version"
            ))
        );
    }

    #[test]
    fn parses_real_wine_version_shapes_only() {
        let p = parse_version_output("wine-9.0\n").unwrap();
        assert_eq!(p.version, "9.0");
        assert!(!p.staging);
        let p = parse_version_output("wine-9.0 (Staging)\n").unwrap();
        assert!(p.staging);
        assert_eq!(parse_version_output("wine-8.0.2").unwrap().version, "8.0.2");
        assert_eq!(parse_version_output("wine-9.22").unwrap().version, "9.22");
        // Banners, garbage, and invented suffixes are not versions.
        assert!(parse_version_output("").is_none());
        assert!(parse_version_output("hello from a wrapper").is_none());
        assert!(parse_version_output("wine-9.0-rc1").is_none());
        assert!(parse_version_output("wine- (Staging)").is_none());
        assert!(parse_version_output("wine-9.0 (Custom Build)").is_none());
    }

    #[test]
    fn reconcile_fills_missing_but_never_overwrites_a_label() {
        // System Wine: no label, probe fills it (and the kind).
        let mut wine = install(RuntimeKind::Wine, "wine", "", "/usr/bin/wine");
        let probed = parse_version_output("wine-9.0 (Staging)").unwrap();
        assert_eq!(
            apply_probed_version(&mut wine, &probed),
            VersionReconcile::FillsMissing {
                version: "9.0".into()
            }
        );
        assert_eq!(wine.version, "9.0");
        // Plain `wine` that is really Staging: kind upgraded.
        assert_eq!(wine.kind, RuntimeKind::WineStaging);
        // The reverse contradiction is reported, not resolved.
        let probed = parse_version_output("wine-9.0").unwrap();
        assert!(matches!(
            apply_probed_version(&mut wine, &probed),
            VersionReconcile::KindMismatch { .. }
        ));
        assert_eq!(wine.kind, RuntimeKind::WineStaging);
        // Directory label vs probe: match is quiet, mismatch keeps
        // the label and says both numbers.
        let mut bottled = install(
            RuntimeKind::Wine,
            "wine-ge-8-26",
            "8-26",
            "/home/u/.local/share/bottles/runners/wine-ge-8-26/bin/wine",
        );
        let probed = parse_version_output("wine-8.26").unwrap();
        assert_eq!(
            apply_probed_version(&mut bottled, &probed),
            VersionReconcile::Match
        );
        let probed = parse_version_output("wine-9.0").unwrap();
        assert_eq!(
            apply_probed_version(&mut bottled, &probed),
            VersionReconcile::Mismatch {
                detected: "8-26".into(),
                probed: "9.0".into()
            }
        );
        assert_eq!(bottled.version, "8-26");
    }

    #[test]
    fn proton_version_file_is_read_not_executed() {
        let home = fixture_dir("probe");
        let dir = home.join("Proton 9.0");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("version"), "9.0-4\n").unwrap();
        let proton = install(
            RuntimeKind::Proton,
            "Proton 9.0",
            "9.0",
            &dir.join("proton").to_string_lossy(),
        );
        assert_eq!(read_proton_version_file(&proton).as_deref(), Some("9.0-4"));
        // Oversized version file: bounded read, honest None.
        std::fs::write(dir.join("version"), "9".repeat(8192)).unwrap();
        assert!(read_proton_version_file(&proton).is_none());
        // Missing file / Wine install: honest None.
        std::fs::remove_file(dir.join("version")).unwrap();
        assert!(read_proton_version_file(&proton).is_none());
        let wine = install(RuntimeKind::Wine, "wine", "", "/usr/bin/wine");
        assert!(read_proton_version_file(&wine).is_none());
        let _ = std::fs::remove_dir_all(&home);
    }
}

#[cfg(test)]
mod proof23_tests {
    use super::*;
    use crate::detection::{testutil::fixture_dir, RuntimeSource};

    fn proton_at(dir: &std::path::Path) -> RuntimeInstall {
        RuntimeInstall {
            id: "proton:Proton 9.0".into(),
            kind: RuntimeKind::Proton,
            name: "Proton 9.0".into(),
            version: "9.0".into(),
            executable: dir.join("proton"),
            source: RuntimeSource::Steam,
            steam_root: None,
        }
    }

    #[test]
    fn proof23_proton_version_file_must_be_a_plain_token() {
        // Seeded: the install-side version reader followed
        // symlinks and returned any trimmed text (multi-line,
        // control/ESC) as version evidence, printed raw —
        // unlike proof22's strict compatdata version rules.
        let home = fixture_dir("probe-proof23");
        let dir = home.join("Proton 9.0");
        std::fs::create_dir_all(&dir).unwrap();
        let install = proton_at(&dir);
        for bad in [
            "9.0\nstatus: ready\n",
            "9.0\u{1b}[2Kforged",
            "hello world",
            "9.0 4",
            "version-nine",
        ] {
            std::fs::write(dir.join("version"), bad).unwrap();
            assert_eq!(read_proton_version_file(&install), None, "{bad:?}");
        }
        // Symlinked version file: not this install's evidence.
        #[cfg(unix)]
        {
            std::fs::remove_file(dir.join("version")).unwrap();
            std::fs::write(home.join("elsewhere"), "9.0-4\n").unwrap();
            std::os::unix::fs::symlink(home.join("elsewhere"), dir.join("version")).unwrap();
            assert_eq!(read_proton_version_file(&install), None);
            std::fs::remove_file(dir.join("version")).unwrap();
        }
        // A real Proton version token still reads.
        std::fs::write(dir.join("version"), "9.0-4\n").unwrap();
        assert_eq!(read_proton_version_file(&install).as_deref(), Some("9.0-4"));
        let _ = std::fs::remove_dir_all(&home);
    }
}

#[cfg(test)]
mod proof89_tests {
    use super::*;
    #[test]
    fn proof89_version_output_canonical_components() {
        for bad in [
            "wine-09.0",
            "wine-9.0\u{a0}(Staging)",
            "wine-9.0\u{2028}(Staging)",
            "wine-99999999999.0",
            "wine-1.2.3.4.5",
            "wine-9.00",
        ] {
            assert!(parse_version_output(bad).is_none(), "{bad:?} accepted");
        }
        assert!(parse_version_output("wine-9.0 (Staging)").is_some());
        assert!(parse_version_output("wine-10.0").is_some());
    }
    #[test]
    fn proof89_reconcile_no_saturation_collision() {
        let install = RuntimeInstall {
            id: "wine:wine".into(),
            kind: RuntimeKind::Wine,
            name: "wine".into(),
            version: "99999999999".into(),
            executable: PathBuf::from("/usr/bin/wine"),
            source: crate::detection::RuntimeSource::SystemPath,
            steam_root: None,
        };
        let probed = ProbedVersion {
            raw: "wine-4294967295".into(),
            version: "4294967295".into(),
            staging: false,
        };
        assert!(matches!(
            reconcile_version(&install, &probed),
            VersionReconcile::Mismatch { .. }
        ));
    }
}

#[cfg(test)]
mod proof145_tests {
    use super::*;
    #[test]
    fn proof145_version_output_exact_single_line() {
        for bad in [
            "\nwine-9.0\n",
            " wine-9.0\n",
            "wine-9.0 \n",
            "wine-9.0\r\n",
            "wine-9.0\nextra\n",
            "wine-9.0\nwine-10.0\n",
            "wine-9.0\t(Staging)\n",
            "wine-9.0  (Staging)\n",
            "wine-9.0 (Staging) \n",
            "wine-9.0\n\n",
            "\u{a0}wine-9.0\n",
        ] {
            assert!(parse_version_output(bad).is_none(), "{bad:?} accepted");
        }
        assert_eq!(parse_version_output("wine-9.0\n").unwrap().version, "9.0");
        assert!(
            parse_version_output("wine-9.0 (Staging)\n")
                .unwrap()
                .staging
        );
        assert_eq!(parse_version_output("wine-8.0.2").unwrap().version, "8.0.2");
    }
}
