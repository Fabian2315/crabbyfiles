//! Bridge between the managed-prefix registry and launching a
//! program inside a registered prefix.
//!
//! This module only *resolves and checks*: it finds a registry
//! entry by id, refuses paths that are unsafe or unusable as a
//! launch target (symlink, missing, not a directory), derives the
//! [`RuntimeChoice`] the entry implies, and reports launch
//! problems/warnings from a fresh [`PrefixInspection`]. It never
//! spawns a process, never follows a symlinked registered path,
//! and never modifies the registry or the prefix directory; the
//! CLI layer owns planning/execution on top of these answers.

use crate::launch::RuntimeChoice;
use crate::prefix::{ManagedPrefix, PrefixHealth, PrefixInspection, PrefixKind};
use crate::textfmt::esc_display;
use std::path::Path;

/// Find the registered prefix with exactly `id` and verify its
/// path is still a real directory that is safe to launch into.
///
/// Refusals (each names the id/path and a remedy):
/// - unknown id — points at `prefix registry list`;
/// - registered path is a symlink — checked with
///   `symlink_metadata`, never followed, target left untouched;
/// - registered path is missing — points at the registry
///   orphans/remove remedies;
/// - registered path exists but is not a directory.
pub fn resolve_registered_prefix(
    entries: &[ManagedPrefix],
    id: &str,
) -> Result<ManagedPrefix, String> {
    let Some(prefix) = entries.iter().find(|entry| entry.id == id) else {
        return Err(format!(
            "no registered prefix with id '{}'; run 'prefix registry list' to see registered prefixes",
            esc_display(id)
        ));
    };
    let meta = match std::fs::symlink_metadata(&prefix.path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(format!(
                "registered prefix '{}' path {} does not exist (missing); \
                 run 'prefix registry orphans' to review stale entries, then \
                 'prefix registry remove' to unregister it",
                esc_display(id),
                esc_display(&prefix.path.to_string_lossy())
            ));
        }
        Err(err) => {
            return Err(format!(
                "registered prefix '{}' path {} cannot be inspected: {}",
                esc_display(id),
                esc_display(&prefix.path.to_string_lossy()),
                esc_display(&err.to_string())
            ));
        }
    };
    if meta.file_type().is_symlink() {
        return Err(format!(
            "registered prefix '{}' path {} is a symlink; refusing to follow it \
             (target left untouched) — register the real directory instead",
            esc_display(id),
            esc_display(&prefix.path.to_string_lossy())
        ));
    }
    if !meta.is_dir() {
        return Err(format!(
            "registered prefix '{}' path {} is not a directory; refusing to launch into it",
            esc_display(id),
            esc_display(&prefix.path.to_string_lossy())
        ));
    }
    Ok(prefix.clone())
}

/// The runtime selection a registered prefix implies: its recorded
/// runtime id when it has one, otherwise the only runtime kind
/// that matches the prefix kind (Proton for compatdata, Wine for a
/// plain Wine prefix).
pub fn runtime_choice_for(prefix: &ManagedPrefix) -> RuntimeChoice {
    if let Some(runtime_id) = &prefix.runtime_id {
        if !runtime_id.is_empty() {
            return RuntimeChoice::ById(runtime_id.clone());
        }
    }
    match prefix.kind {
        PrefixKind::ProtonCompatData => RuntimeChoice::ProtonOnly,
        PrefixKind::Wine => RuntimeChoice::WineOnly,
    }
}

/// Hard launch blockers from a fresh inspection of the registered
/// prefix: anything other than fully initialized health, and kind
/// drift (the directory on disk no longer looks like the kind it
/// was registered as).
pub fn launch_problems(prefix: &ManagedPrefix, inspection: &PrefixInspection) -> Vec<String> {
    let mut problems = Vec::new();
    if inspection.health != PrefixHealth::Initialized {
        problems.push(format!(
            "prefix '{}' is not initialized: health is {}",
            esc_display(&prefix.id),
            esc_display(&inspection.health.label())
        ));
    }
    if let Some(found) = inspection.kind {
        if found != prefix.kind {
            problems.push(format!(
                "prefix '{}' kind drift: registered as {} but inspection found {}",
                esc_display(&prefix.id),
                prefix.kind.label(),
                found.label()
            ));
        }
    }
    problems
}

/// Non-blocking launch warnings from a fresh inspection. Arch is
/// inferred from prefix layout (a heuristic), so an arch mismatch
/// warns rather than blocks, and is labelled as inferred.
pub fn launch_warnings(prefix: &ManagedPrefix, inspection: &PrefixInspection) -> Vec<String> {
    let mut warnings = Vec::new();
    if let Some(found) = inspection.arch {
        if found != prefix.arch {
            warnings.push(format!(
                "prefix '{}' arch drift (heuristic/inferred): registered as {} \
                 but inspection inferred {}",
                esc_display(&prefix.id),
                prefix.arch.label(),
                found.label()
            ));
        }
    }
    warnings
}

/// Header lines the CLI prints verbatim before a launch plan:
///
/// ```text
/// prefix: <id> (<path>)
///   kind: <label>  arch: <label>  runtime: <id or (kind default)>
///   program: <path>
/// ```
pub fn render_header(prefix: &ManagedPrefix, program: &Path) -> String {
    let runtime = match &prefix.runtime_id {
        Some(runtime_id) if !runtime_id.is_empty() => runtime_id.as_str(),
        _ => "(kind default)",
    };
    // Stored/observed strings are esc_display-escaped so a
    // newline/ESC/bidi control in an id, path, runtime, or
    // program cannot forge extra header lines.
    format!(
        "prefix: {} ({})\n  kind: {}  arch: {}  runtime: {}\n  program: {}",
        esc_display(&prefix.id),
        esc_display(&prefix.path.to_string_lossy()),
        prefix.kind.label(),
        prefix.arch.label(),
        esc_display(runtime),
        esc_display(&program.to_string_lossy())
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detection::testutil::fixture_dir;
    use crate::prefix::PrefixArch;
    use std::path::PathBuf;

    fn entry(id: &str, path: PathBuf) -> ManagedPrefix {
        ManagedPrefix {
            id: id.into(),
            name: id.into(),
            path,
            kind: PrefixKind::Wine,
            arch: PrefixArch::Win64,
            runtime_id: None,
            created_unix: 0,
            last_used_unix: None,
        }
    }

    fn inspection(prefix: &ManagedPrefix) -> PrefixInspection {
        PrefixInspection {
            path: prefix.path.clone(),
            kind: Some(prefix.kind),
            health: PrefixHealth::Initialized,
            arch: Some(prefix.arch),
            windows_version: None,
            proton_version: None,
            drive_mappings: Vec::new(),
            size_bytes: 0,
            size_truncated: false,
            warnings: Vec::new(),
        }
    }

    #[test]
    fn unknown_id_names_id_and_list_remedy() {
        let home = fixture_dir("prefix-run-unknown");
        let entries = vec![entry("known", home.clone())];
        let err = resolve_registered_prefix(&entries, "nope").unwrap_err();
        assert!(err.contains("nope"), "{err}");
        assert!(err.contains("prefix registry list"), "{err}");
        // Exact-id match only: a prefix of a real id is unknown.
        assert!(resolve_registered_prefix(&entries, "know").is_err());
    }

    #[test]
    fn happy_resolve_returns_clone() {
        let home = fixture_dir("prefix-run-happy");
        let dir = home.join("pfx");
        std::fs::create_dir_all(&dir).unwrap();
        let entries = vec![entry("other", home.clone()), entry("game", dir.clone())];
        let got = resolve_registered_prefix(&entries, "game").unwrap();
        assert_eq!(got, entries[1]);
        assert_eq!(got.path, dir);
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_registered_path_refused_and_victim_intact() {
        let home = fixture_dir("prefix-run-symlink");
        let victim = home.join("victim");
        std::fs::create_dir_all(&victim).unwrap();
        std::fs::write(victim.join("keep.txt"), "keep me").unwrap();
        let link = home.join("linked-pfx");
        std::os::unix::fs::symlink(&victim, &link).unwrap();

        let entries = vec![entry("game", link.clone())];
        let err = resolve_registered_prefix(&entries, "game").unwrap_err();
        assert!(err.contains("symlink"), "{err}");
        assert!(err.contains(&link.display().to_string()), "{err}");
        // Target untouched: contents intact, link still a link.
        assert_eq!(
            std::fs::read_to_string(victim.join("keep.txt")).unwrap(),
            "keep me"
        );
        assert!(link.symlink_metadata().unwrap().file_type().is_symlink());
    }

    #[test]
    fn missing_path_refused_with_orphans_remove_remedy() {
        let home = fixture_dir("prefix-run-missing");
        let entries = vec![entry("gone", home.join("gone"))];
        let err = resolve_registered_prefix(&entries, "gone").unwrap_err();
        assert!(err.contains("does not exist"), "{err}");
        assert!(err.contains("orphans"), "{err}");
        assert!(err.contains("remove"), "{err}");
    }

    #[test]
    fn non_directory_path_refused() {
        let home = fixture_dir("prefix-run-nondir");
        let file = home.join("a-file");
        std::fs::write(&file, "not a prefix").unwrap();
        let entries = vec![entry("game", file)];
        let err = resolve_registered_prefix(&entries, "game").unwrap_err();
        assert!(err.contains("not a directory"), "{err}");
    }

    #[test]
    fn runtime_choice_matrix() {
        let home = fixture_dir("prefix-run-runtime");
        let mut prefix = entry("game", home.clone());

        // Recorded runtime id wins over kind.
        prefix.runtime_id = Some("proton-9".into());
        assert_eq!(
            runtime_choice_for(&prefix),
            RuntimeChoice::ById("proton-9".into())
        );
        prefix.kind = PrefixKind::ProtonCompatData;
        assert_eq!(
            runtime_choice_for(&prefix),
            RuntimeChoice::ById("proton-9".into())
        );

        // No runtime id: kind default.
        prefix.runtime_id = None;
        assert_eq!(runtime_choice_for(&prefix), RuntimeChoice::ProtonOnly);
        prefix.kind = PrefixKind::Wine;
        assert_eq!(runtime_choice_for(&prefix), RuntimeChoice::WineOnly);

        // Empty runtime id counts as none.
        prefix.runtime_id = Some(String::new());
        assert_eq!(runtime_choice_for(&prefix), RuntimeChoice::WineOnly);
        prefix.kind = PrefixKind::ProtonCompatData;
        assert_eq!(runtime_choice_for(&prefix), RuntimeChoice::ProtonOnly);
    }

    #[test]
    fn launch_problems_health_and_kind_drift() {
        let home = fixture_dir("prefix-run-problems");
        let prefix = entry("game", home);

        // Clean inspection: no problems.
        assert!(launch_problems(&prefix, &inspection(&prefix)).is_empty());

        // Partial health blocks and names the health.
        let mut partial = inspection(&prefix);
        partial.health = PrefixHealth::Partial {
            missing: vec!["system.reg"],
        };
        let problems = launch_problems(&prefix, &partial);
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(problems[0].contains("partial"), "{problems:?}");
        assert!(problems[0].contains("system.reg"), "{problems:?}");

        // Kind drift blocks and names both labels.
        let mut drifted = inspection(&prefix);
        drifted.kind = Some(PrefixKind::ProtonCompatData);
        let problems = launch_problems(&prefix, &drifted);
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(problems[0].contains("Wine prefix"), "{problems:?}");
        assert!(problems[0].contains("Proton compatdata"), "{problems:?}");

        // Unknown inspected kind is not drift by itself.
        let mut unknown_kind = inspection(&prefix);
        unknown_kind.kind = None;
        assert!(launch_problems(&prefix, &unknown_kind).is_empty());
    }

    #[test]
    fn launch_warnings_arch_drift_is_heuristic() {
        let home = fixture_dir("prefix-run-warnings");
        let prefix = entry("game", home);

        assert!(launch_warnings(&prefix, &inspection(&prefix)).is_empty());

        let mut drifted = inspection(&prefix);
        drifted.arch = Some(PrefixArch::Win32);
        let warnings = launch_warnings(&prefix, &drifted);
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains("win64"), "{warnings:?}");
        assert!(warnings[0].contains("win32"), "{warnings:?}");
        assert!(warnings[0].contains("heuristic"), "{warnings:?}");
        assert!(warnings[0].contains("inferred"), "{warnings:?}");

        // Unknown inspected arch warns about nothing.
        let mut unknown_arch = inspection(&prefix);
        unknown_arch.arch = None;
        assert!(launch_warnings(&prefix, &unknown_arch).is_empty());
    }

    #[test]
    fn render_header_contents() {
        let home = fixture_dir("prefix-run-header");
        let mut prefix = entry("game", home.join("pfx"));
        let program = home.join("Game.exe");

        let header = render_header(&prefix, &program);
        let lines: Vec<&str> = header.lines().collect();
        assert_eq!(lines.len(), 3, "{header}");
        // Rendered paths are esc_display-escaped (backslashes
        // doubled) so stored text cannot forge lines.
        let shown = |p: &Path| p.display().to_string().replace('\\', "\\\\");
        assert_eq!(lines[0], format!("prefix: game ({})", shown(&prefix.path)));
        assert_eq!(
            lines[1],
            "  kind: Wine prefix  arch: win64  runtime: (kind default)"
        );
        assert_eq!(lines[2], format!("  program: {}", shown(&program)));

        prefix.runtime_id = Some("proton-9".into());
        prefix.kind = PrefixKind::ProtonCompatData;
        prefix.arch = PrefixArch::Win32;
        let header = render_header(&prefix, &program);
        assert!(
            header.contains("kind: Proton compatdata  arch: win32  runtime: proton-9"),
            "{header}"
        );
    }

    #[test]
    fn header_and_problems_escape_stored_text() {
        let evil = "evil\n  program: /bin/evil\u{1b}[2K\u{202e}";
        let mut prefix = entry(evil, PathBuf::from(format!("/tmp/{evil}")));
        prefix.runtime_id = Some(evil.to_string());
        let rendered = render_header(&prefix, Path::new(&format!("/games/{evil}.exe")));
        assert!(!rendered.contains('\u{1b}'), "{rendered:?}");
        assert!(!rendered.contains('\u{202e}'), "{rendered:?}");
        assert_eq!(rendered.lines().count(), 3, "{rendered:?}");
        assert!(
            !rendered.lines().any(|line| line == "  program: /bin/evil"),
            "forged program line: {rendered:?}"
        );
        // Launch problems/warnings are printed verbatim by the
        // CLI, so the id is escaped there too.
        let mut insp = inspection(&prefix);
        insp.health = PrefixHealth::Missing;
        let problems = launch_problems(&prefix, &insp);
        assert_eq!(problems.len(), 1);
        assert!(!problems[0].contains('\n'), "{problems:?}");
        assert!(!problems[0].contains('\u{202e}'), "{problems:?}");
        let err = resolve_registered_prefix(&[prefix], evil).unwrap_err();
        assert!(
            !err.contains('\u{1b}') && !err.contains('\u{202e}'),
            "{err:?}"
        );
    }
}
