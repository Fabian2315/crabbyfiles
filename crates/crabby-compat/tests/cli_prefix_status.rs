//! `prefix status <registry.txt> <id>` managed-readiness
//! contract: the id is resolved through the prefix registry,
//! the registered directory is assessed read-only, and the
//! exit code is 0 only when the prefix is ready. Fixture
//! prefixes only — no Wine/Proton is run.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_crabby-compat"))
        .args(args)
        .output()
        .expect("spawn crabby-compat")
}

fn code(out: &Output) -> i32 {
    out.status.code().expect("exit code")
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn fixture_dir(tag: &str) -> PathBuf {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static SEQ: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "crabby-prefix-status-test-{}-{}-{tag}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Minimal initialized Wine prefix: the four structural
/// markers `inspect_prefix` requires (`drive_c`, `system.reg`,
/// `user.reg`, `dosdevices`), plus `syswow64` so the inferred
/// arch is win64, matching the registry entry below.
fn make_initialized_prefix(dir: &Path) {
    std::fs::create_dir_all(dir.join("drive_c/windows/syswow64")).unwrap();
    std::fs::create_dir_all(dir.join("drive_c/windows/system32")).unwrap();
    std::fs::create_dir_all(dir.join("dosdevices")).unwrap();
    std::fs::write(dir.join("system.reg"), "WINE REGISTRY Version 2\n").unwrap();
    std::fs::write(dir.join("user.reg"), "WINE REGISTRY Version 2\n").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink("../drive_c", dir.join("dosdevices/c:")).unwrap();
}

/// Write a registry file in the on-disk text format
/// (`PrefixRegistry::to_text`): header plus one tab-separated
/// `P` line per entry — id, name, path, kind, arch, runtime,
/// created, last-used. Written by hand so entries can point
/// at missing/foreign directories that `registry add` would
/// refuse to register.
fn write_registry(dir: &Path, entries: &[(&str, &Path)]) -> String {
    let mut text = String::from("# crabby-compat prefix registry v1\n");
    for (id, path) in entries {
        text.push_str(&format!(
            "P\t{id}\t{id}\t{}\twine\twin64\t-\t0\t-\n",
            // Registry fields are backslash-escaped on disk.
            path.display().to_string().replace('\\', "\\\\")
        ));
    }
    let registry = dir.join("registry.txt");
    std::fs::write(&registry, text).unwrap();
    registry.to_str().unwrap().to_string()
}

#[test]
fn initialized_registered_prefix_is_ready() {
    let dir = fixture_dir("ready");
    let prefix = dir.join("game");
    make_initialized_prefix(&prefix);
    let registry = write_registry(&dir, &[("game", &prefix)]);
    let before = std::fs::read_to_string(&registry).unwrap();

    let out = run(&["prefix", "status", &registry, "game"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("status: ready"), "{text}");
    assert!(!text.contains("not-ready"), "{text}");
    // Read-only: the registry file is untouched.
    assert_eq!(std::fs::read_to_string(&registry).unwrap(), before);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn missing_registered_prefix_is_not_ready() {
    let dir = fixture_dir("missing");
    let prefix = dir.join("gone");
    let registry = write_registry(&dir, &[("gone", &prefix)]);

    let out = run(&["prefix", "status", &registry, "gone"]);
    assert_eq!(code(&out), 1, "{}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("status: not-ready"), "{text}");
    assert!(!text.contains("status: ready"), "{text}");
    assert!(!prefix.exists(), "status must not create the prefix");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn foreign_directory_is_not_ready() {
    let dir = fixture_dir("foreign");
    let prefix = dir.join("documents");
    std::fs::create_dir_all(&prefix).unwrap();
    std::fs::write(prefix.join("notes.txt"), b"the user's own files").unwrap();
    let registry = write_registry(&dir, &[("documents", &prefix)]);

    let out = run(&["prefix", "status", &registry, "documents"]);
    assert_eq!(code(&out), 1, "{}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("status: not-ready"), "{text}");
    assert!(!text.contains("status: ready"), "{text}");
    assert_eq!(
        std::fs::read(prefix.join("notes.txt")).unwrap(),
        b"the user's own files",
        "foreign directory must be left untouched"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn unknown_id_is_refused() {
    let dir = fixture_dir("unknown");
    let prefix = dir.join("game");
    make_initialized_prefix(&prefix);
    let registry = write_registry(&dir, &[("game", &prefix)]);

    let out = run(&["prefix", "status", &registry, "nope"]);
    assert_eq!(code(&out), 1, "{}", stdout(&out));
    assert!(stderr(&out).contains("refused:"), "{}", stderr(&out));
    assert!(stderr(&out).contains("nope"), "{}", stderr(&out));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn corrupt_registry_lines_warn_but_do_not_block() {
    let dir = fixture_dir("corrupt");
    let prefix = dir.join("game");
    make_initialized_prefix(&prefix);
    let registry = write_registry(&dir, &[("game", &prefix)]);
    let mut text = std::fs::read_to_string(&registry).unwrap();
    text.push_str("this is not a registry line\n");
    std::fs::write(&registry, text).unwrap();

    let out = run(&["prefix", "status", &registry, "game"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert!(stdout(&out).contains("status: ready"), "{}", stdout(&out));
    assert!(
        stderr(&out).contains("corrupt registry line(s) skipped"),
        "{}",
        stderr(&out)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn strict_args_are_usage_before_registry_is_read() {
    // A nonexistent registry proves validation happens
    // first: reading it would resolve no id and exit 1,
    // never usage rc2.
    let missing_registry = "/nonexistent-crabby-prefix-status-registry/registry.txt";
    for args in [
        // Missing id.
        vec!["prefix", "status", missing_registry],
        // Extra argument.
        vec!["prefix", "status", missing_registry, "game", "extra"],
        // Flag-like id.
        vec!["prefix", "status", missing_registry, "--bogus"],
        // Flag-like registry.
        vec!["prefix", "status", "--bogus", "game"],
        // Empty id / empty registry.
        vec!["prefix", "status", missing_registry, ""],
        vec!["prefix", "status", "", "game"],
        // Missing both.
        vec!["prefix", "status"],
    ] {
        let out = run(&args);
        assert_eq!(code(&out), 2, "{args:?}: {}", stderr(&out));
        assert!(stderr(&out).contains("usage:"), "{args:?}");
        assert!(
            stderr(&out).contains("prefix status <registry.txt> <id>"),
            "{args:?}: {}",
            stderr(&out)
        );
    }
    // The one accepted form passes validation and only then
    // reads the registry: no entry resolves, so rc1 naming
    // the id, not usage.
    let out = run(&["prefix", "status", missing_registry, "game"]);
    assert_eq!(code(&out), 1, "{}", stderr(&out));
    assert!(stderr(&out).contains("game"), "{}", stderr(&out));
    assert!(!stderr(&out).contains("usage:"), "{}", stderr(&out));
}
