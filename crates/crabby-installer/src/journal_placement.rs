//! Canonical placement of the install crash-recovery journal.
//!
//! [`crate::install_journal`] defines what the journal says;
//! this module decides where it lives, so the wizard that
//! starts an install, the privileged helper that records job
//! phases, and a restarted installer after a crash all find
//! the same file without the operator having to name it.
//! The canonical home is a state directory on the live
//! system ([`CANONICAL_STATE_DIR`]), deliberately *not* on
//! the target disk: that disk is the thing being partitioned
//! and formatted, so a journal stored on it could be erased
//! by the very job it is meant to recover from, and could
//! not be read before the target filesystems exist.
//!
//! Placement precedence is explicit path, then the
//! [`JOURNAL_ENV`] environment override, then the canonical
//! path (whose state directory may be relocated with
//! [`STATE_DIR_ENV`], e.g. onto a persistence volume). A
//! selected override that is empty or whitespace is an
//! error, never a silent fallback: falling back could hide
//! a recorded install in the place the operator actually
//! named and make recovery look at an empty journal.
//! Explicit and environment paths may be relative — the
//! operator named them — but a relocated canonical state
//! directory must be absolute, because canonical placement
//! must not depend on the caller's working directory.
//! Values are used verbatim; this module takes them as
//! arguments rather than reading the environment itself, so
//! discovery stays pure and testable.
//!
//! Honest limit: on a live session the canonical state
//! directory may sit on tmpfs and vanish on reboot or power
//! loss unless the live medium has persistence enabled.
//! [`persistence_warning`] surfaces that for canonical
//! placement; recovery after a reboot is not guaranteed
//! without persistence. This module only resolves and
//! prepares the location — it neither reads nor writes the
//! journal, and it executes nothing: real install execution
//! remains gate-refused, with the QEMU install proof
//! (gate 3) and real-hardware proof (gate 5) still owed.

use std::path::{Path, PathBuf};

/// Canonical state directory for installer bookkeeping on
/// the live system (not on the target disk).
pub const CANONICAL_STATE_DIR: &str = "/var/lib/crabby-installer";
/// File name of the install journal inside a state
/// directory.
pub const JOURNAL_FILE_NAME: &str = "install-journal.txt";
/// Environment variable naming an explicit journal path,
/// overriding canonical placement.
pub const JOURNAL_ENV: &str = "CRABBY_INSTALL_JOURNAL";
/// Environment variable relocating the canonical state
/// directory (must be absolute when set).
pub const STATE_DIR_ENV: &str = "CRABBY_INSTALL_STATE_DIR";

/// How a journal path was chosen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JournalSource {
    /// Named directly by the operator/caller.
    Explicit,
    /// Named by the [`JOURNAL_ENV`] environment override.
    Environment,
    /// The canonical state-directory placement.
    Canonical,
}

impl JournalSource {
    /// Stable lowercase label for logs and surfaces.
    pub fn as_str(&self) -> &'static str {
        match self {
            JournalSource::Explicit => "explicit",
            JournalSource::Environment => "environment",
            JournalSource::Canonical => "canonical",
        }
    }
}

/// A resolved journal location and how it was chosen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalPlacement {
    pub path: PathBuf,
    pub source: JournalSource,
}

/// Canonical journal path: [`JOURNAL_FILE_NAME`] inside
/// `state_dir`, or inside [`CANONICAL_STATE_DIR`] when no
/// relocation is given. A relocated state directory must
/// be non-empty and absolute; a trailing slash is fine.
/// Control characters in a journal path would forge extra
/// lines in every log/notice that prints the path verbatim.
fn refuse_control_chars(what: &str, value: &str) -> Result<(), String> {
    if value.chars().any(|c| c.is_control()) {
        return Err(format!(
            "journal-placement: {what} contains control characters; refusing"
        ));
    }
    Ok(())
}

pub fn canonical_journal_path(state_dir: Option<&str>) -> Result<PathBuf, String> {
    let dir = match state_dir {
        None => CANONICAL_STATE_DIR,
        Some(dir) => {
            if dir.trim().is_empty() {
                return Err(format!(
                    "journal-placement: {STATE_DIR_ENV} is empty; refusing to guess a state directory"
                ));
            }
            refuse_control_chars(STATE_DIR_ENV, dir)?;
            if !Path::new(dir).has_root() {
                return Err(format!(
                    "journal-placement: {STATE_DIR_ENV} {dir:?} is relative; canonical placement must not depend on the working directory"
                ));
            }
            dir
        }
    };
    Ok(Path::new(dir).join(JOURNAL_FILE_NAME))
}

/// Resolve the journal path by precedence: `explicit`,
/// then `env_journal` (the [`JOURNAL_ENV`] value), then
/// the canonical path under `env_state_dir` (the
/// [`STATE_DIR_ENV`] value). A selected explicit or
/// environment value that is empty or whitespace is an
/// error, never a silent fallback to the next source.
/// Explicit and environment paths may be relative.
pub fn discover_journal_path(
    explicit: Option<&str>,
    env_journal: Option<&str>,
    env_state_dir: Option<&str>,
) -> Result<JournalPlacement, String> {
    if let Some(path) = explicit {
        refuse_control_chars("explicit journal path", path)?;
        if path.trim().is_empty() {
            return Err(
                "journal-placement: explicit journal path is empty; refusing to fall back"
                    .to_string(),
            );
        }
        return Ok(JournalPlacement {
            path: PathBuf::from(path),
            source: JournalSource::Explicit,
        });
    }
    if let Some(path) = env_journal {
        refuse_control_chars(JOURNAL_ENV, path)?;
        if path.trim().is_empty() {
            return Err(format!(
                "journal-placement: {JOURNAL_ENV} is empty; refusing to fall back to canonical placement"
            ));
        }
        return Ok(JournalPlacement {
            path: PathBuf::from(path),
            source: JournalSource::Environment,
        });
    }
    Ok(JournalPlacement {
        path: canonical_journal_path(env_state_dir)?,
        source: JournalSource::Canonical,
    })
}

/// macOS ships `/tmp`, `/var` and `/etc` as symlinks into
/// `/private`; those canonical links are exempt from the
/// symlinked-component refusal, as elsewhere in this crate.
fn is_canonical_macos_link(path: &Path) -> bool {
    cfg!(target_os = "macos")
        && matches!(path.to_str(), Some("/tmp" | "/var" | "/etc"))
        && std::fs::canonicalize(path)
            .map(|c| c.starts_with("/private/"))
            .unwrap_or(false)
}

/// Refuse one existing parent component that is a symlink
/// (canonical macOS links exempt) or not a directory.
fn check_existing_component(path: &Path, md: &std::fs::Metadata) -> Result<(), String> {
    if md.file_type().is_symlink() {
        if is_canonical_macos_link(path) {
            return Ok(());
        }
        return Err(format!(
            "journal-placement: refusing symlinked journal parent component {path:?}"
        ));
    }
    if !md.is_dir() {
        return Err(format!(
            "journal-placement: journal parent component {path:?} is not a directory"
        ));
    }
    Ok(())
}

/// Effective uid via `/proc/self/status` (the pattern the
/// helper already uses). `None` where unavailable
/// (non-Linux), in which case the owner pin is skipped and
/// the mode pin still applies.
#[cfg(unix)]
fn effective_uid() -> Option<u32> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = status.lines().find(|l| l.starts_with("Uid:"))?;
    line.split_whitespace().nth(2)?.parse().ok()
}

/// Pin for the journal's immediate parent directory: no
/// group/other permission bits, and owned by the effective
/// uid where that is knowable. A pre-existing loose or
/// foreign-owned state directory is refused, never silently
/// chmodded/chowned — repairing it could mask a planted
/// directory and would change state the operator may not
/// own. Pure over (mode, uid, euid) so it is unit-testable
/// without root.
#[cfg(unix)]
fn check_parent_pin(path: &Path, mode: u32, uid: u32, euid: Option<u32>) -> Result<(), String> {
    if mode & 0o077 != 0 {
        return Err(format!(
            "journal-placement: journal parent {path:?} has group/other permission bits (mode {:o}); refusing a loose state directory rather than repairing it",
            mode & 0o7777
        ));
    }
    if let Some(euid) = euid {
        if uid != euid {
            return Err(format!(
                "journal-placement: journal parent {path:?} is owned by uid {uid}, not the effective uid {euid}; refusing a foreign-owned state directory"
            ));
        }
    }
    Ok(())
}

/// Ensure the parent directory of `journal_path` exists so
/// the journal can be written there. Missing components
/// are created with mode 0700 on Unix; existing components
/// must be plain directories — a symlinked component
/// (canonical macOS `/tmp`, `/var`, `/etc` links exempt)
/// or a non-directory component is refused, and nothing is
/// ever created through a symlinked parent. The immediate
/// parent is additionally pinned (Unix): no group/other
/// permission bits and owned by the effective uid where
/// knowable, so a pre-planted loose or foreign-owned state
/// directory cannot host (or replace) the 0600 journal.
/// Ancestors above the state directory (e.g. `/var/lib`)
/// are system directories and are not pinned. Idempotent
/// when the parent already is a real, pinned directory.
pub fn prepare_journal_parent(journal_path: &Path) -> Result<(), String> {
    let parent = match journal_path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => {
            return Err(format!(
                "journal-placement: journal path {journal_path:?} has no parent directory"
            ))
        }
    };
    let mut current = PathBuf::new();
    for component in parent.components() {
        current.push(component.as_os_str());
        match std::fs::symlink_metadata(&current) {
            Ok(md) => check_existing_component(&current, &md)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let mut builder = std::fs::DirBuilder::new();
                #[cfg(unix)]
                {
                    use std::os::unix::fs::DirBuilderExt;
                    builder.mode(0o700);
                }
                match builder.create(&current) {
                    Ok(()) => {}
                    // Lost a race with another creator: accept
                    // only a plain directory, never a symlink
                    // or file planted in the meantime.
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                        let md = std::fs::symlink_metadata(&current)
                            .map_err(|e| format!("journal-placement: stat {current:?}: {e}"))?;
                        check_existing_component(&current, &md)?;
                    }
                    Err(e) => {
                        return Err(format!(
                            "journal-placement: create journal parent {current:?}: {e}"
                        ))
                    }
                }
            }
            Err(e) => {
                return Err(format!(
                    "journal-placement: stat journal parent component {current:?}: {e}"
                ))
            }
        }
    }
    // Final proof the parent itself is a plain directory
    // (or an exempt canonical macOS link), in case it was
    // swapped while components were being created.
    let md = std::fs::symlink_metadata(parent)
        .map_err(|e| format!("journal-placement: stat journal parent {parent:?}: {e}"))?;
    check_existing_component(parent, &md)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // A canonical macOS link parent is a system directory;
        // its target's mode/owner are the system's, not a
        // planted state dir, so the pin applies only to a
        // plain directory parent.
        if !md.file_type().is_symlink() {
            check_parent_pin(parent, md.mode(), md.uid(), effective_uid())?;
        }
    }
    Ok(())
}

/// Warning owed to the operator for a placement, if any.
/// Canonical placement on a live session may be tmpfs and
/// not survive reboot or power loss without persistence,
/// so recovery after a reboot is not guaranteed.
/// Explicit/environment placement is operator-chosen and
/// carries no warning here.
pub fn persistence_warning(source: JournalSource) -> Option<&'static str> {
    match source {
        JournalSource::Canonical => Some(
            "canonical journal placement is on the live session's state directory, which may be tmpfs and not survive reboot or power loss without persistence; recovery after a reboot is not guaranteed",
        ),
        JournalSource::Explicit | JournalSource::Environment => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(label: &str) -> PathBuf {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("crabby-jplace-{label}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn discovery_precedence_all_three_sources() {
        let explicit = discover_journal_path(
            Some("rel/explicit.txt"),
            Some("/env/journal.txt"),
            Some("/state"),
        )
        .unwrap();
        assert_eq!(explicit.path, PathBuf::from("rel/explicit.txt"));
        assert_eq!(explicit.source, JournalSource::Explicit);

        let environment = discover_journal_path(None, Some("rel/env.txt"), Some("/state")).unwrap();
        assert_eq!(environment.path, PathBuf::from("rel/env.txt"));
        assert_eq!(environment.source, JournalSource::Environment);

        let canonical = discover_journal_path(None, None, Some("/state")).unwrap();
        assert_eq!(canonical.path, PathBuf::from("/state/install-journal.txt"));
        assert_eq!(canonical.source, JournalSource::Canonical);

        assert_eq!(JournalSource::Explicit.as_str(), "explicit");
        assert_eq!(JournalSource::Environment.as_str(), "environment");
        assert_eq!(JournalSource::Canonical.as_str(), "canonical");
        assert_eq!(CANONICAL_STATE_DIR, "/var/lib/crabby-installer");
        assert_eq!(JOURNAL_FILE_NAME, "install-journal.txt");
        assert_eq!(JOURNAL_ENV, "CRABBY_INSTALL_JOURNAL");
        assert_eq!(STATE_DIR_ENV, "CRABBY_INSTALL_STATE_DIR");
    }

    #[test]
    fn empty_selected_values_error_without_fallback() {
        // Empty explicit must not fall through to env/canonical.
        assert!(discover_journal_path(Some("  "), Some("/env.txt"), None).is_err());
        assert!(discover_journal_path(Some(""), None, None).is_err());
        // Empty env journal must not fall through to canonical.
        assert!(discover_journal_path(None, Some(" \t"), Some("/state")).is_err());
        // Empty relocated state dir is an error too.
        assert!(discover_journal_path(None, None, Some(" ")).is_err());
        assert!(canonical_journal_path(Some("")).is_err());
        assert!(canonical_journal_path(Some("   ")).is_err());
    }

    #[test]
    fn relative_state_dir_refused() {
        assert!(canonical_journal_path(Some("var/lib/crabby-installer")).is_err());
        assert!(canonical_journal_path(Some("./state")).is_err());
        assert!(discover_journal_path(None, None, Some("relative/state")).is_err());
    }

    #[test]
    fn canonical_default_and_trailing_slash() {
        assert_eq!(
            canonical_journal_path(None).unwrap(),
            PathBuf::from("/var/lib/crabby-installer/install-journal.txt")
        );
        assert_eq!(
            canonical_journal_path(Some("/srv/state/")).unwrap(),
            PathBuf::from("/srv/state/install-journal.txt")
        );
        let discovered = discover_journal_path(None, None, None).unwrap();
        assert_eq!(
            discovered.path,
            PathBuf::from("/var/lib/crabby-installer/install-journal.txt")
        );
        assert_eq!(discovered.source, JournalSource::Canonical);
    }

    #[test]
    fn prepare_creates_nested_parent_0700() {
        let base = fixture("nested");
        let journal = base.join("state/nested/install-journal.txt");
        prepare_journal_parent(&journal).unwrap();
        assert!(base.join("state/nested").is_dir());
        // Preparing the parent never creates the journal itself.
        assert!(!journal.exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            for created in [base.join("state"), base.join("state/nested")] {
                let mode = std::fs::metadata(&created).unwrap().mode() & 0o777;
                assert_eq!(mode, 0o700, "{created:?}");
            }
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn prepare_idempotent_for_existing_parent() {
        let base = fixture("idem");
        let journal = base.join("state/install-journal.txt");
        prepare_journal_parent(&journal).unwrap();
        prepare_journal_parent(&journal).unwrap();
        // An already-real parent is accepted as-is when it
        // satisfies the pin (0700, own uid).
        let plain = base.join("plain/install-journal.txt");
        std::fs::create_dir_all(base.join("plain")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(base.join("plain"), std::fs::Permissions::from_mode(0o700))
                .unwrap();
        }
        prepare_journal_parent(&plain).unwrap();
        prepare_journal_parent(&plain).unwrap();
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn prepare_refuses_symlinked_parent_victim_intact() {
        let base = fixture("symlink");
        let victim = base.join("victim");
        std::fs::create_dir_all(&victim).unwrap();
        std::fs::write(victim.join("sentinel.txt"), "keep\n").unwrap();
        let link = base.join("link");
        std::os::unix::fs::symlink(&victim, &link).unwrap();

        // Symlink as an intermediate component: nothing may
        // be created through it inside the victim.
        let journal = link.join("sub/install-journal.txt");
        assert!(prepare_journal_parent(&journal).is_err());
        assert!(!victim.join("sub").exists());

        // Symlink as the final parent component.
        let journal = link.join("install-journal.txt");
        assert!(prepare_journal_parent(&journal).is_err());
        assert!(!victim.join("install-journal.txt").exists());
        assert_eq!(
            std::fs::read_to_string(victim.join("sentinel.txt")).unwrap(),
            "keep\n"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn prepare_refuses_file_as_parent() {
        let base = fixture("fileparent");
        let blocker = base.join("blocker");
        std::fs::write(&blocker, "not a dir\n").unwrap();
        assert!(prepare_journal_parent(&blocker.join("sub/install-journal.txt")).is_err());
        assert!(prepare_journal_parent(&blocker.join("install-journal.txt")).is_err());
        assert_eq!(std::fs::read_to_string(&blocker).unwrap(), "not a dir\n");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn prepare_refuses_no_parent() {
        assert!(prepare_journal_parent(Path::new("install-journal.txt")).is_err());
        assert!(prepare_journal_parent(Path::new("/")).is_err());
        assert!(prepare_journal_parent(Path::new("")).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn prepare_refuses_loose_existing_parent_victim_intact() {
        use std::os::unix::fs::PermissionsExt;
        let base = fixture("loose");
        let state = base.join("state");
        std::fs::create_dir_all(&state).unwrap();
        std::fs::write(state.join("sentinel.txt"), "keep\n").unwrap();
        for mode in [0o755, 0o770, 0o707, 0o777] {
            std::fs::set_permissions(&state, std::fs::Permissions::from_mode(mode)).unwrap();
            let journal = state.join("install-journal.txt");
            let err = prepare_journal_parent(&journal).unwrap_err();
            assert!(err.contains("group/other"), "{mode:o}: {err}");
            assert!(!journal.exists());
        }
        // Tightening to 0700 makes the same directory acceptable;
        // refusal never repaired the mode for us.
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
        prepare_journal_parent(&state.join("install-journal.txt")).unwrap();
        assert_eq!(
            std::fs::read_to_string(state.join("sentinel.txt")).unwrap(),
            "keep\n"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn parent_pin_pure_mode_and_owner() {
        let path = Path::new("/state");
        assert!(check_parent_pin(path, 0o40700, 1000, Some(1000)).is_ok());
        assert!(check_parent_pin(path, 0o40700, 1000, None).is_ok());
        assert!(check_parent_pin(path, 0o40750, 1000, Some(1000)).is_err());
        assert!(check_parent_pin(path, 0o40700, 0, Some(1000)).is_err());
        assert!(check_parent_pin(path, 0o40700, 1000, Some(0)).is_err());
    }

    #[test]
    fn persistence_warning_canonical_only() {
        let warning = persistence_warning(JournalSource::Canonical).unwrap();
        assert!(warning.contains("tmpfs"), "{warning}");
        assert!(warning.contains("reboot"), "{warning}");
        assert!(warning.contains("not guaranteed"), "{warning}");
        assert_eq!(persistence_warning(JournalSource::Explicit), None);
        assert_eq!(persistence_warning(JournalSource::Environment), None);
    }

    #[test]
    fn control_characters_in_journal_paths_refuse() {
        assert!(discover_journal_path(Some("/tmp/a\nforged"), None, None).is_err());
        assert!(discover_journal_path(None, Some("/tmp/a\tb"), None).is_err());
        assert!(canonical_journal_path(Some("/var/lib/a\nb")).is_err());
        assert!(discover_journal_path(Some("/tmp/plain"), None, None).is_ok());
    }
}
