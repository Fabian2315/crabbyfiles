//! `prefix delete` CLI contract: plan-only without `--confirm
//! NAME` (the directory's own name), guarded recursive delete
//! with it, and `--registry FILE` removing the matching entry
//! only after a successful delete. Fixture prefixes only — no
//! real Wine prefix is touched.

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
        "crabby-prefix-delete-test-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let prefix = dir.join("game-pfx");
    make_prefix(&prefix);
    std::fs::write(prefix.join("drive_c/save.dat"), b"12345").unwrap();
    let registry = dir.join("prefixes.txt");
    Fixture {
        dir,
        prefix,
        registry,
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

    fn cleanup(&self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn delete_without_confirm_is_plan_only() {
    let fx = fixture();
    fx.register(&fx.prefix, "Game");
    let out = run(&[
        "prefix",
        "delete",
        fx.prefix.to_str().unwrap(),
        "--registry",
        fx.registry.to_str().unwrap(),
    ]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("nothing deleted"), "{text}");
    assert!(text.contains("entry game"), "{text}");
    assert!(fx.prefix.join("drive_c/save.dat").exists());
    // Registry untouched by the dry run.
    let list = run(&["prefix", "registry", "list", fx.registry.to_str().unwrap()]);
    assert!(stdout(&list).contains("game"), "{}", stdout(&list));
    fx.cleanup();
}

#[test]
fn delete_with_confirm_removes_tree_and_registry_entry() {
    let fx = fixture();
    // A second registered prefix must survive both the delete and
    // the registry rewrite.
    let other = fx.dir.join("other-pfx");
    make_prefix(&other);
    fx.register(&fx.prefix, "Game");
    fx.register(&other, "Other");
    // Symlink inside the tree pointing outside: unlinked, never
    // followed.
    let outside = fx.dir.join("outside.txt");
    std::fs::write(&outside, "keep me").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&outside, fx.prefix.join("drive_c/outside-link")).unwrap();

    // Wrong confirmation: refused, tree and registry intact.
    let out = run(&[
        "prefix",
        "delete",
        fx.prefix.to_str().unwrap(),
        "--confirm",
        "yes",
        "--registry",
        fx.registry.to_str().unwrap(),
    ]);
    assert_eq!(code(&out), 1, "{}", stdout(&out));
    assert!(fx.prefix.join("drive_c/save.dat").exists());

    let out = run(&[
        "prefix",
        "delete",
        fx.prefix.to_str().unwrap(),
        "--registry",
        fx.registry.to_str().unwrap(),
        "--confirm",
        "game-pfx",
    ]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("deleted"), "{text}");
    assert!(text.contains("registry: removed entry game"), "{text}");
    assert!(!fx.prefix.exists());
    assert!(outside.exists());
    assert!(other.join("system.reg").exists());
    let list = run(&["prefix", "registry", "list", fx.registry.to_str().unwrap()]);
    let listed = stdout(&list);
    assert!(listed.contains("other"), "{listed}");
    assert!(!listed.contains("game-pfx"), "{listed}");
    fx.cleanup();
}

#[test]
fn delete_refuses_corrupt_registry_before_deleting() {
    let fx = fixture();
    fx.register(&fx.prefix, "Game");
    // Append a corrupt line: the post-delete rewrite would drop
    // it silently, so the delete must refuse up front.
    let mut text = std::fs::read_to_string(&fx.registry).unwrap();
    text.push_str("this is not a registry line\n");
    std::fs::write(&fx.registry, text).unwrap();
    let out = run(&[
        "prefix",
        "delete",
        fx.prefix.to_str().unwrap(),
        "--confirm",
        "game-pfx",
        "--registry",
        fx.registry.to_str().unwrap(),
    ]);
    assert_eq!(code(&out), 1, "{}", stdout(&out));
    assert!(stderr(&out).contains("corrupt"), "{}", stderr(&out));
    assert!(fx.prefix.join("drive_c/save.dat").exists());
    fx.cleanup();
}

#[test]
fn delete_strict_args() {
    let fx = fixture();
    let dir = fx.prefix.to_str().unwrap();
    for args in [
        vec!["prefix", "delete"],
        vec!["prefix", "delete", dir, "--confirm"],
        vec!["prefix", "delete", dir, "--confirm", "a", "--confirm", "b"],
        vec![
            "prefix",
            "delete",
            dir,
            "--registry",
            "x",
            "--registry",
            "y",
        ],
        vec!["prefix", "delete", dir, "--execute"],
        vec!["prefix", "delete", dir, "extra"],
    ] {
        let out = run(&args);
        assert_eq!(code(&out), 2, "{args:?}: {}", stdout(&out));
    }
    assert!(fx.prefix.join("drive_c/save.dat").exists());
    fx.cleanup();
}
