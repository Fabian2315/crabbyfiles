//! Read-only readiness assessment for one registered prefix.
//!
//! [`assess_prefix`] joins a [`ManagedPrefix`] registry entry with
//! a live [`inspect_prefix`] probe and splits the findings into
//! problems (the prefix is not ready to use as registered) and
//! warnings (usable, but worth telling the user). It is
//! metadata/inspection only: nothing is created, modified, or
//! deleted, and no runtime is spawned.
//!
//! A registered path that is itself a symlink is never trusted
//! silently: it is a problem, even when the link target looks
//! like a healthy prefix. `inspect_prefix` is still run for the
//! report; it stats the root with `symlink_metadata`, so a
//! symlinked root reports `NotADirectory` without traversing (or
//! touching) the target. In that case the health-derived problem
//! is suppressed, since the symlink problem already names the
//! root cause and double-counting it would inflate the count.
//! This is an advisory snapshot, not a security gate: a path can
//! change between assessment and any later action, so executors
//! must keep their own checks.

use crate::prefix::{inspect_prefix, ManagedPrefix, PrefixHealth, PrefixInspection};
use crate::textfmt::esc_display;

/// A registered prefix, its live inspection, and the assessed
/// problems/warnings. Ready means exactly "no problems";
/// warnings never block readiness.
#[derive(Clone, Debug)]
pub struct PrefixStatus {
    pub prefix: ManagedPrefix,
    pub inspection: PrefixInspection,
    pub problems: Vec<String>,
    pub warnings: Vec<String>,
}

/// Assess `prefix` against the filesystem as it is right now.
/// Read-only; see the module docs for the symlink rule.
pub fn assess_prefix(prefix: &ManagedPrefix) -> PrefixStatus {
    let mut problems = Vec::new();
    let mut warnings = Vec::new();

    let registered_is_symlink = std::fs::symlink_metadata(&prefix.path)
        .map(|meta| meta.file_type().is_symlink())
        .unwrap_or(false);
    if registered_is_symlink {
        problems.push(
            "registered path is a symlink; refusing to trust it as the prefix directory"
                .to_string(),
        );
    }

    // Still inspected for the report. For a symlinked root this
    // does not follow the link (see module docs), and the
    // resulting health is not re-reported as a second problem.
    let inspection = inspect_prefix(&prefix.path);

    if !registered_is_symlink && inspection.health != PrefixHealth::Initialized {
        problems.push(format!(
            "prefix health is {}; not initialized",
            inspection.health.label()
        ));
    }
    if let Some(observed) = inspection.kind {
        if observed != prefix.kind {
            problems.push(format!(
                "registered kind is {} but observed kind is {}",
                prefix.kind.label(),
                observed.label()
            ));
        }
    }

    if let Some(observed) = inspection.arch {
        if observed != prefix.arch {
            warnings.push(format!(
                "registered arch is {} but observed arch is {} \
                 (inferred heuristic; the inference may be wrong)",
                prefix.arch.label(),
                observed.label()
            ));
        }
    }
    for mapping in &inspection.drive_mappings {
        if !mapping.target_exists {
            push_warning(
                &mut warnings,
                format!(
                    "drive {}: points at {} which does not exist",
                    mapping.letter,
                    mapping.target.display()
                ),
            );
        }
    }
    // Inspection warnings are carried through as-is. Exact
    // duplicates (inspection already names dangling drives in
    // the same words) are reported once, not twice.
    for warning in &inspection.warnings {
        push_warning(&mut warnings, warning.clone());
    }

    PrefixStatus {
        prefix: prefix.clone(),
        inspection,
        problems,
        warnings,
    }
}

fn push_warning(warnings: &mut Vec<String>, warning: String) {
    if !warnings.contains(&warning) {
        warnings.push(warning);
    }
}

impl PrefixStatus {
    /// Ready to use as registered: no problems. Warnings (a
    /// dangling drive, an inferred-arch mismatch, ...) do not
    /// block readiness.
    pub fn is_ready(&self) -> bool {
        self.problems.is_empty()
    }

    /// Human-readable report, one fact per line, ending with a
    /// `status:` line and a trailing newline.
    pub fn render(&self) -> String {
        let prefix = &self.prefix;
        let inspection = &self.inspection;
        let mut out = String::new();
        // Every stored/observed string goes through esc_display:
        // a name, path, runtime, version, target, problem, or
        // warning carrying a newline/ESC/bidi control must not
        // forge extra lines (above all a fake `status: ready`).
        out.push_str(&format!(
            "prefix: {} ({})\n",
            esc_display(&prefix.id),
            esc_display(&prefix.name)
        ));
        out.push_str(&format!(
            "path: {}\n",
            esc_display(&prefix.path.to_string_lossy())
        ));
        out.push_str(&format!(
            "registered: kind={} arch={} runtime={} created_unix={} last_used_unix={}\n",
            prefix.kind.label(),
            prefix.arch.label(),
            esc_display(prefix.runtime_id.as_deref().unwrap_or("unknown")),
            prefix.created_unix,
            prefix
                .last_used_unix
                .map(|t| t.to_string())
                .unwrap_or_else(|| "never".to_string()),
        ));
        out.push_str(&format!(
            "health: {}\n",
            esc_display(&inspection.health.label())
        ));
        if let Some(kind) = inspection.kind {
            out.push_str(&format!("observed kind: {}\n", kind.label()));
        }
        if let Some(arch) = inspection.arch {
            out.push_str(&format!("observed arch (inferred): {}\n", arch.label()));
        }
        if let Some(version) = &inspection.windows_version {
            out.push_str(&format!("windows version: {}\n", esc_display(version)));
        }
        if let Some(version) = &inspection.proton_version {
            out.push_str(&format!("proton version: {}\n", esc_display(version)));
        }
        for mapping in &inspection.drive_mappings {
            out.push_str(&format!(
                "drive {}: -> {}{}\n",
                mapping.letter,
                esc_display(&mapping.target.to_string_lossy()),
                if mapping.target_exists {
                    ""
                } else {
                    " (dangling)"
                },
            ));
        }
        out.push_str(&format!(
            "size: {} MiB{}\n",
            inspection.size_bytes / (1024 * 1024),
            if inspection.size_truncated {
                " (at least)"
            } else {
                ""
            },
        ));
        for problem in &self.problems {
            out.push_str(&format!("problem: {}\n", esc_display(problem)));
        }
        for warning in &self.warnings {
            out.push_str(&format!("warning: {}\n", esc_display(warning)));
        }
        if self.is_ready() {
            out.push_str("status: ready\n");
        } else {
            out.push_str(&format!(
                "status: not-ready ({} problem(s), {} warning(s))\n",
                self.problems.len(),
                self.warnings.len()
            ));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prefix::{PrefixArch, PrefixKind};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    /// Unique temp directory, removed on drop (symlinks inside
    /// are unlinked by `remove_dir_all`, never followed).
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(test: &str) -> Self {
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let path = std::env::temp_dir().join(format!(
                "crabby-prefix-status-{test}-{}-{n}-{nanos}",
                std::process::id()
            ));
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn registered(path: &Path, kind: PrefixKind, arch: PrefixArch) -> ManagedPrefix {
        ManagedPrefix {
            id: "test-prefix".to_string(),
            name: "Test Prefix".to_string(),
            path: path.to_path_buf(),
            kind,
            arch,
            runtime_id: Some("wine-test".to_string()),
            created_unix: 123,
            last_used_unix: Some(456),
        }
    }

    /// Minimal markers `inspect_prefix` requires for an
    /// initialized win64 Wine tree rooted at `root`:
    /// `drive_c/` (with `windows/syswow64`, the win64 arch
    /// heuristic), `system.reg`, `user.reg`, `dosdevices/`.
    fn make_initialized_wine_tree(root: &Path) {
        std::fs::create_dir_all(root.join("drive_c/windows/syswow64")).unwrap();
        std::fs::create_dir_all(root.join("dosdevices")).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("../drive_c", root.join("dosdevices/c:")).unwrap();
        std::fs::write(root.join("system.reg"), "WINE REGISTRY Version 2\n").unwrap();
        std::fs::write(
            root.join("user.reg"),
            "WINE REGISTRY Version 2\n\n[Software\\\\Wine]\n\"Version\"=\"win10\"\n",
        )
        .unwrap();
    }

    #[test]
    fn initialized_wine_prefix_is_ready() {
        let tmp = TempDir::new("ready");
        let root = tmp.path().join("prefix");
        make_initialized_wine_tree(&root);

        let status = assess_prefix(&registered(&root, PrefixKind::Wine, PrefixArch::Win64));

        assert!(status.is_ready(), "problems: {:?}", status.problems);
        assert!(status.problems.is_empty());
        assert!(
            status.warnings.is_empty(),
            "warnings: {:?}",
            status.warnings
        );
        let rendered = status.render();
        assert!(rendered.starts_with("prefix: test-prefix (Test Prefix)\n"));
        assert!(rendered.contains(&format!(
            "path: {}\n",
            root.display().to_string().replace('\\', "\\\\")
        )));
        assert!(rendered.contains(
            "registered: kind=Wine prefix arch=win64 runtime=wine-test \
             created_unix=123 last_used_unix=456\n"
        ));
        assert!(rendered.contains("health: initialized\n"));
        assert!(rendered.contains("observed kind: Wine prefix\n"));
        assert!(rendered.contains("observed arch (inferred): win64\n"));
        assert!(rendered.contains("windows version: win10\n"));
        assert!(rendered.contains("size: 0 MiB\n"));
        assert!(rendered.ends_with("status: ready\n"));
    }

    #[test]
    fn initialized_proton_compatdata_is_ready() {
        let tmp = TempDir::new("proton");
        let root = tmp.path().join("compatdata");
        make_initialized_wine_tree(&root.join("pfx"));
        std::fs::write(root.join("version"), "9.0\n").unwrap();

        let status = assess_prefix(&registered(
            &root,
            PrefixKind::ProtonCompatData,
            PrefixArch::Win64,
        ));

        assert!(status.is_ready(), "problems: {:?}", status.problems);
        let rendered = status.render();
        assert!(rendered.contains("observed kind: Proton compatdata\n"));
        assert!(rendered.contains("proton version: 9.0\n"));
        assert!(rendered.ends_with("status: ready\n"));
    }

    #[test]
    fn proof22_empty_marker_prefix_is_not_ready() {
        // Seeded false-ready: all four markers exist but are
        // empty (no windows tree, zero-byte registries, no c:).
        let tmp = TempDir::new("empty-markers");
        let root = tmp.path().join("hollow");
        std::fs::create_dir_all(root.join("drive_c")).unwrap();
        std::fs::create_dir_all(root.join("dosdevices")).unwrap();
        std::fs::write(root.join("system.reg"), "").unwrap();
        std::fs::write(root.join("user.reg"), "").unwrap();

        let status = assess_prefix(&registered(&root, PrefixKind::Wine, PrefixArch::Win64));

        assert!(!status.is_ready(), "problems: {:?}", status.problems);
        assert!(status.render().contains("status: not-ready ("));
        assert!(!status.render().lines().any(|l| l == "status: ready"));
    }

    #[test]
    fn missing_path_is_a_problem() {
        let tmp = TempDir::new("missing");
        let root = tmp.path().join("gone");
        let mut prefix = registered(&root, PrefixKind::Wine, PrefixArch::Win64);
        prefix.runtime_id = None;
        prefix.last_used_unix = None;

        let status = assess_prefix(&prefix);

        assert!(!status.is_ready());
        assert_eq!(status.inspection.health, PrefixHealth::Missing);
        assert!(
            status.problems.iter().any(|p| p.contains("missing")),
            "problems: {:?}",
            status.problems
        );
        let rendered = status.render();
        assert!(rendered.contains("runtime=unknown"));
        assert!(rendered.contains("last_used_unix=never"));
        assert!(rendered.contains("health: missing\n"));
        assert!(rendered.contains("status: not-ready (1 problem(s), 0 warning(s))\n"));
        assert!(!root.exists(), "assessment must not create the path");
    }

    #[test]
    fn foreign_directory_is_a_problem() {
        let tmp = TempDir::new("foreign");
        let root = tmp.path().join("documents");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("notes.txt"), "the user's own files\n").unwrap();

        let status = assess_prefix(&registered(&root, PrefixKind::Wine, PrefixArch::Win64));

        assert!(!status.is_ready());
        assert_eq!(status.inspection.health, PrefixHealth::Foreign);
        assert!(
            status
                .problems
                .iter()
                .any(|p| p.contains("not a prefix (foreign directory)")),
            "problems: {:?}",
            status.problems
        );
        assert!(status.render().contains("status: not-ready ("));
        // Untouched.
        assert_eq!(
            std::fs::read_to_string(root.join("notes.txt")).unwrap(),
            "the user's own files\n"
        );
    }

    #[test]
    fn kind_mismatch_is_a_problem() {
        let tmp = TempDir::new("kind-mismatch");
        let root = tmp.path().join("prefix");
        make_initialized_wine_tree(&root);

        // Registered as Proton compatdata; on disk it is a plain
        // Wine prefix.
        let status = assess_prefix(&registered(
            &root,
            PrefixKind::ProtonCompatData,
            PrefixArch::Win64,
        ));

        assert!(!status.is_ready());
        assert_eq!(status.inspection.health, PrefixHealth::Initialized);
        assert_eq!(status.problems.len(), 1, "problems: {:?}", status.problems);
        assert!(status.problems[0].contains("registered kind is Proton compatdata"));
        assert!(status.problems[0].contains("observed kind is Wine prefix"));
    }

    #[test]
    fn arch_mismatch_is_a_warning_not_a_problem() {
        let tmp = TempDir::new("arch-mismatch");
        let root = tmp.path().join("prefix");
        // syswow64 present: inferred arch is win64.
        make_initialized_wine_tree(&root);

        let status = assess_prefix(&registered(&root, PrefixKind::Wine, PrefixArch::Win32));

        assert!(status.is_ready(), "problems: {:?}", status.problems);
        assert_eq!(status.warnings.len(), 1, "warnings: {:?}", status.warnings);
        assert!(status.warnings[0].contains("registered arch is win32"));
        assert!(status.warnings[0].contains("observed arch is win64"));
        assert!(status.warnings[0].contains("inferred heuristic"));
        assert!(status.render().ends_with("status: ready\n"));
    }

    #[cfg(unix)]
    #[test]
    fn dangling_drive_warns_but_stays_ready() {
        let tmp = TempDir::new("dangling-drive");
        let root = tmp.path().join("prefix");
        // The fixture already provides dosdevices/c: -> ../drive_c.
        make_initialized_wine_tree(&root);
        let gone = tmp.path().join("gone");
        std::os::unix::fs::symlink(&gone, root.join("dosdevices/d:")).unwrap();

        let status = assess_prefix(&registered(&root, PrefixKind::Wine, PrefixArch::Win64));

        assert!(status.is_ready(), "problems: {:?}", status.problems);
        // One warning for the dangling drive, not a duplicate
        // from both the drive check and inspection warnings.
        assert_eq!(status.warnings.len(), 1, "warnings: {:?}", status.warnings);
        assert!(status.warnings[0].contains("drive d:"));
        let rendered = status.render();
        assert!(rendered.contains("drive c: -> ../drive_c\n"));
        assert!(rendered.contains(&format!("drive d: -> {} (dangling)\n", gone.display())));
        assert!(rendered.ends_with("status: ready\n"));
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_registered_path_is_a_problem_and_target_intact() {
        let tmp = TempDir::new("symlink");
        let target = tmp.path().join("real-prefix");
        make_initialized_wine_tree(&target);
        let link = tmp.path().join("registered-prefix");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        let status = assess_prefix(&registered(&link, PrefixKind::Wine, PrefixArch::Win64));

        assert!(!status.is_ready());
        assert_eq!(status.problems.len(), 1, "problems: {:?}", status.problems);
        assert_eq!(
            status.problems[0],
            "registered path is a symlink; refusing to trust it as the prefix directory"
        );
        assert!(status.render().contains("status: not-ready (1 problem(s),"));
        // Neither the link nor its target was modified.
        assert!(link.symlink_metadata().unwrap().file_type().is_symlink());
        assert!(target.join("system.reg").is_file());
        assert!(target.join("drive_c/windows/syswow64").is_dir());
    }

    #[test]
    fn render_reports_truncated_size_and_counts() {
        let tmp = TempDir::new("render-counts");
        let status = PrefixStatus {
            prefix: registered(tmp.path(), PrefixKind::Wine, PrefixArch::Win64),
            inspection: PrefixInspection {
                path: tmp.path().to_path_buf(),
                kind: None,
                health: PrefixHealth::Partial {
                    missing: vec!["user.reg"],
                },
                arch: None,
                windows_version: None,
                proton_version: None,
                drive_mappings: Vec::new(),
                size_bytes: 3 * 1024 * 1024,
                size_truncated: true,
                warnings: Vec::new(),
            },
            problems: vec!["one".to_string(), "two".to_string()],
            warnings: vec!["careful".to_string()],
        };

        let rendered = status.render();
        assert!(rendered.contains("health: partial (missing user.reg)\n"));
        assert!(!rendered.contains("observed kind:"));
        assert!(rendered.contains("size: 3 MiB (at least)\n"));
        assert!(rendered.contains("problem: one\nproblem: two\n"));
        assert!(rendered.contains("warning: careful\n"));
        assert!(rendered.ends_with("status: not-ready (2 problem(s), 1 warning(s))\n"));
    }

    #[test]
    fn render_escapes_stored_text_cannot_forge_ready() {
        let evil = "evil\nstatus: ready\u{1b}[2K\u{202e}\u{2028}status: ready";
        let mut prefix = registered(Path::new("/tmp/pfx"), PrefixKind::Wine, PrefixArch::Win64);
        prefix.id = evil.to_string();
        prefix.name = evil.to_string();
        prefix.path = PathBuf::from(format!("/tmp/{evil}"));
        prefix.runtime_id = Some(evil.to_string());
        let status = PrefixStatus {
            prefix,
            inspection: PrefixInspection {
                path: PathBuf::from("/tmp/pfx"),
                kind: Some(PrefixKind::Wine),
                health: PrefixHealth::Partial {
                    missing: vec!["user.reg"],
                },
                arch: None,
                windows_version: Some(evil.to_string()),
                proton_version: Some(evil.to_string()),
                drive_mappings: vec![crate::prefix::DriveMapping {
                    letter: 'd',
                    target: PathBuf::from(format!("/tmp/{evil}")),
                    target_exists: false,
                }],
                size_bytes: 0,
                size_truncated: false,
                warnings: vec![evil.to_string()],
            },
            problems: vec![evil.to_string()],
            warnings: vec![evil.to_string()],
        };
        let rendered = status.render();
        assert!(!rendered.contains('\u{1b}'), "{rendered:?}");
        assert!(!rendered.contains('\u{202e}'), "{rendered:?}");
        assert!(!rendered.contains('\u{2028}'), "{rendered:?}");
        assert!(
            !rendered.lines().any(|line| line == "status: ready"),
            "forged ready line: {rendered:?}"
        );
        assert!(rendered.contains("\\u{202e}"), "{rendered:?}");
        assert!(
            rendered.contains("status: not-ready (1 problem(s), 1 warning(s))\n"),
            "{rendered:?}"
        );
    }
}
