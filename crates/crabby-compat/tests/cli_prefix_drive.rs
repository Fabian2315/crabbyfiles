//! `prefix drive` CLI contract: the legacy raw form
//! (`list|add|remove <prefix-dir> ...`) is unchanged, and the
//! managed form (`<registry.txt> <id> list|add|remove ...`)
//! resolves the prefix through the registry, refusing unknown
//! ids and symlinked/missing/non-directory registered paths.
//! Add/remove are dry-run unless `--execute`. Fixture prefixes
//! only — no real Wine prefix is touched.

use std::path::PathBuf;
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

struct Fixture {
    dir: PathBuf,
    prefix: PathBuf,
    registry: PathBuf,
    shared: PathBuf,
}

fn make_prefix(root: &PathBuf) {
    std::fs::create_dir_all(root.join("drive_c/windows/system32")).unwrap();
    std::fs::create_dir_all(root.join("drive_c/windows/syswow64")).unwrap();
    std::fs::write(root.join("system.reg"), "WINE REGISTRY\n").unwrap();
    std::fs::write(root.join("user.reg"), "WINE REGISTRY\n").unwrap();
    std::fs::create_dir_all(root.join("dosdevices")).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink("../drive_c", root.join("dosdevices/c:")).unwrap();
}

fn fixture() -> Fixture {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static SEQ: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "crabby-prefix-drive-test-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let prefix = dir.join("game-pfx");
    make_prefix(&prefix);
    let shared = dir.join("shared");
    std::fs::create_dir_all(&shared).unwrap();
    std::fs::write(shared.join("keep.txt"), "keep me").unwrap();
    let registry = dir.join("prefixes.txt");
    Fixture {
        dir,
        prefix,
        registry,
        shared,
    }
}

impl Fixture {
    fn register(&self, path: &PathBuf, name: &str) {
        let out = run(&[
            "prefix",
            "registry",
            "add",
            self.registry.to_str().unwrap(),
            path.to_str().unwrap(),
            "--name",
            name,
        ]);
        assert_eq!(code(&out), 0, "register: {}", stderr(&out));
    }

    /// Managed-form invocation for the `game` prefix.
    fn managed(&self, rest: &[&str]) -> Output {
        let mut args = vec!["prefix", "drive", self.registry.to_str().unwrap(), "game"];
        args.extend_from_slice(rest);
        run(&args)
    }

    fn link(&self, letter: char) -> PathBuf {
        self.prefix.join(format!("dosdevices/{letter}:"))
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[cfg(unix)]
#[test]
fn managed_list_shows_c_mapping_and_raw_form_unchanged() {
    let fx = fixture();
    fx.register(&fx.prefix, "Game");

    let out = fx.managed(&["list"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("game"), "{text}");
    assert!(text.contains(fx.prefix.to_str().unwrap()), "{text}");
    assert!(text.contains("c:"), "{text}");

    // Legacy raw form still lists the same prefix directly.
    let raw = run(&["prefix", "drive", "list", fx.prefix.to_str().unwrap()]);
    assert_eq!(code(&raw), 0, "{}", stderr(&raw));
    assert!(stdout(&raw).contains("c:"), "{}", stdout(&raw));

    // A corrupt registry line is warned about on stderr, like the
    // registry subcommand, and does not fail the list.
    let mut text = std::fs::read_to_string(&fx.registry).unwrap();
    text.push_str("this is not a registry line\n");
    std::fs::write(&fx.registry, text).unwrap();
    let out = fx.managed(&["list"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert!(stderr(&out).contains("corrupt"), "{}", stderr(&out));
}

#[cfg(unix)]
#[test]
fn managed_add_dry_run_creates_nothing_then_execute_maps() {
    let fx = fixture();
    fx.register(&fx.prefix, "Game");
    let shared = fx.shared.to_str().unwrap();

    // c: parses, then the plan refuses it (rc1), like the raw form.
    let out = fx.managed(&["add", "c:", shared]);
    assert_eq!(code(&out), 1, "{}", stdout(&out));
    assert!(stderr(&out).contains("refused"), "{}", stderr(&out));

    let out = fx.managed(&["add", "d", shared]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let text = stdout(&out);
    assert!(
        text.starts_with(&format!("prefix: game ({})", fx.prefix.to_str().unwrap())),
        "{text}"
    );
    assert!(text.contains("nothing created"), "{text}");
    assert!(fx.link('d').symlink_metadata().is_err());

    let out = fx.managed(&["add", "d:", shared, "--execute"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("added drive d:"), "{text}");
    assert_eq!(std::fs::read_link(fx.link('d')).unwrap(), fx.shared);

    let out = fx.managed(&["list"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("d:"), "{text}");
    assert!(text.contains(shared), "{text}");
}

#[cfg(unix)]
#[test]
fn managed_remove_dry_run_keeps_then_execute_unlinks_only() {
    let fx = fixture();
    fx.register(&fx.prefix, "Game");
    let shared = fx.shared.to_str().unwrap();
    let out = fx.managed(&["add", "d", shared, "--execute"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));

    let out = fx.managed(&["remove", "d"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let text = stdout(&out);
    assert!(
        text.starts_with(&format!("prefix: game ({})", fx.prefix.to_str().unwrap())),
        "{text}"
    );
    assert!(text.contains("nothing removed"), "{text}");
    assert_eq!(std::fs::read_link(fx.link('d')).unwrap(), fx.shared);

    let out = fx.managed(&["remove", "d", "--execute"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert!(
        stdout(&out).contains("removed drive d:"),
        "{}",
        stdout(&out)
    );
    assert!(fx.link('d').symlink_metadata().is_err());
    // The mapping target is untouched.
    assert_eq!(
        std::fs::read_to_string(fx.shared.join("keep.txt")).unwrap(),
        "keep me"
    );
    // c: survives.
    assert!(fx.link('c').symlink_metadata().is_ok());
}

#[test]
fn managed_unknown_id_refused() {
    let fx = fixture();
    fx.register(&fx.prefix, "Game");
    let out = run(&[
        "prefix",
        "drive",
        fx.registry.to_str().unwrap(),
        "nope",
        "list",
    ]);
    assert_eq!(code(&out), 1, "{}", stdout(&out));
    assert!(stderr(&out).contains("refused"), "{}", stderr(&out));
}

#[cfg(unix)]
#[test]
fn managed_symlinked_registered_path_refused_victim_intact() {
    let fx = fixture();
    let victim = fx.dir.join("victim-pfx");
    make_prefix(&victim);
    fx.register(&fx.prefix, "Game");
    // Swap the registered directory for a symlink to the victim:
    // resolution must refuse rather than map drives in the victim.
    std::fs::remove_dir_all(&fx.prefix).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&victim, &fx.prefix).unwrap();

    let out = fx.managed(&["list"]);
    assert_eq!(code(&out), 1, "{}", stdout(&out));
    assert!(stderr(&out).contains("refused"), "{}", stderr(&out));

    let out = fx.managed(&["add", "d", fx.shared.to_str().unwrap(), "--execute"]);
    assert_eq!(code(&out), 1, "{}", stdout(&out));
    assert!(stderr(&out).contains("refused"), "{}", stderr(&out));
    assert!(victim.join("dosdevices/d:").symlink_metadata().is_err());
    assert!(victim.join("dosdevices/c:").symlink_metadata().is_ok());
    assert!(victim.join("system.reg").exists());
}

#[test]
fn managed_missing_registry_refused_and_not_created() {
    let fx = fixture();
    // Valid shape, but the registry file does not exist: rc1
    // naming it, and it is never created.
    let out = fx.managed(&["list"]);
    assert_eq!(code(&out), 1, "{}", stdout(&out));
    assert!(
        stderr(&out).contains(fx.registry.to_str().unwrap()),
        "{}",
        stderr(&out)
    );
    assert!(!fx.registry.exists());

    let out = fx.managed(&["add", "d", fx.shared.to_str().unwrap(), "--execute"]);
    assert_eq!(code(&out), 1, "{}", stdout(&out));
    assert!(!fx.registry.exists());
    assert!(fx.link('d').symlink_metadata().is_err());
}

#[test]
fn managed_strict_args_validated_before_registry_read() {
    let fx = fixture();
    // Deliberately nonexistent: every case below must fail with
    // rc2 on shape alone, before any registry read, and the file
    // must still not exist afterwards.
    let missing = fx.dir.join("missing-registry.txt");
    let reg = missing.to_str().unwrap();
    let shared = fx.shared.to_str().unwrap();
    for args in [
        vec!["prefix", "drive", reg],
        vec!["prefix", "drive", reg, "game"],
        vec!["prefix", "drive", reg, "", "list"],
        vec!["prefix", "drive", "", "game", "list"],
        vec!["prefix", "drive", reg, "game", "frobnicate"],
        vec!["prefix", "drive", reg, "game", "list", "extra"],
        vec!["prefix", "drive", reg, "game", "list", "--execute"],
        vec!["prefix", "drive", reg, "game", "add"],
        vec!["prefix", "drive", reg, "game", "add", "d"],
        vec!["prefix", "drive", reg, "game", "add", "1", shared],
        vec!["prefix", "drive", reg, "game", "add", "dd", shared],
        vec!["prefix", "drive", reg, "game", "add", "d", "--execute"],
        vec!["prefix", "drive", reg, "game", "add", "d", shared, "extra"],
        vec![
            "prefix", "drive", reg, "game", "add", "d", shared, "--force",
        ],
        vec![
            "prefix",
            "drive",
            reg,
            "game",
            "add",
            "d",
            shared,
            "--execute",
            "--execute",
        ],
        vec!["prefix", "drive", reg, "game", "remove"],
        vec!["prefix", "drive", reg, "game", "remove", "?"],
        vec!["prefix", "drive", reg, "game", "remove", "d", "extra"],
        vec!["prefix", "drive", reg, "game", "remove", "d", "--force"],
        vec![
            "prefix",
            "drive",
            reg,
            "game",
            "remove",
            "d",
            "--execute",
            "--execute",
        ],
    ] {
        let out = run(&args);
        assert_eq!(code(&out), 2, "{args:?}: {}", stdout(&out));
    }
    assert!(!missing.exists());
}
