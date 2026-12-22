//! `profile show` CLI contract: read-only readiness for one
//! stored profile. Strict argument validation happens before
//! either file is read; a missing store/registry exits 1 and is
//! never created; exit 0 only when the profile is ready.
//! Fixtures use `runtime auto` with no prefix where a ready
//! verdict is needed, so results do not depend on which
//! runtimes the host happens to have installed (auto with zero
//! detected runtimes is warning-only).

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
    store: PathBuf,
}

fn fixture() -> Fixture {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static SEQ: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "crabby-profile-show-test-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let store = dir.join("profiles.txt");
    Fixture { dir, store }
}

impl Fixture {
    /// Write a store file in the profile.rs text format: a `G`
    /// global header, then one `A` profile header followed by
    /// its setting lines.
    fn write_store(&self, setting_lines: &str) {
        std::fs::write(
            &self.store,
            format!(
                "# crabby-compat profiles v1\nG\n\
                 A\tgame\tGame\tname\tgame.exe\t\n{setting_lines}"
            ),
        )
        .unwrap();
    }

    fn show(&self, extra: &[&str]) -> Output {
        let mut args = vec!["profile", "show", self.store.to_str().unwrap(), "game"];
        args.extend_from_slice(extra);
        run(&args)
    }

    fn cleanup(&self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn ready_profile_exits_zero() {
    let fx = fixture();
    fx.write_store("K\truntime\tauto\n");
    let out = fx.show(&[]);
    assert_eq!(
        code(&out),
        0,
        "stdout: {} stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    let text = stdout(&out);
    assert!(text.contains("game"), "{text}");
    assert!(text.trim_end().ends_with("ready: yes"), "{text}");
    fx.cleanup();
}

#[test]
fn unknown_id_exits_one_with_list_remedy() {
    let fx = fixture();
    fx.write_store("K\truntime\tauto\n");
    let out = run(&[
        "profile",
        "show",
        fx.store.to_str().unwrap(),
        "no-such-profile",
    ]);
    assert_eq!(code(&out), 1, "{}", stdout(&out));
    let err = stderr(&out);
    assert!(
        err.contains(&format!("profile list {}", fx.store.display())),
        "{err}"
    );
    fx.cleanup();
}

#[test]
fn missing_store_exits_one_and_is_not_created() {
    let fx = fixture();
    let out = fx.show(&[]);
    assert_eq!(code(&out), 1, "{}", stdout(&out));
    assert!(!fx.store.exists(), "profile show created the store");
    fx.cleanup();
}

#[test]
fn strict_args_validated_before_reading_store() {
    let fx = fixture();
    // The store does not exist: every malformed invocation must
    // still exit 2 (usage), proving validation precedes the
    // store/registry read, and neither file may be created.
    let store = fx.store.to_str().unwrap();
    let registry = fx.dir.join("prefixes.txt");
    let registry = registry.to_str().unwrap();
    let cases: Vec<Vec<&str>> = vec![
        vec![],
        vec![store],
        vec![store, "game", "extra"],
        vec![store, "game", "extra", "more"],
        vec![store, "game", "--bogus"],
        vec![store, "game", "--bogus", "x"],
        vec!["--bogus", store, "game"],
        vec![store, "game", "--execute"],
        vec![store, "game", "--"],
        vec![store, "game", "--prefix-registry"],
        vec![store, "game", "--prefix-registry", "--bogus"],
        vec![store, "game", "--prefix-registry", "--prefix-registry"],
        vec![
            store,
            "game",
            "--prefix-registry",
            registry,
            "--prefix-registry",
            registry,
        ],
        vec![store, "game", "--prefix-registry=registry.txt"],
        vec!["--prefix-registry", registry],
        vec!["--prefix-registry", registry, store],
        vec![store, "--prefix-registry", registry, "game", "extra"],
        vec![store, "game", registry, "--prefix-registry"],
    ];
    assert!(cases.len() >= 15);
    for case in &cases {
        let mut args = vec!["profile", "show"];
        args.extend_from_slice(case);
        let out = run(&args);
        assert_eq!(code(&out), 2, "{args:?}: {}", stdout(&out));
        assert!(
            stderr(&out).contains("profile show"),
            "{args:?}: usage line missing: {}",
            stderr(&out)
        );
    }
    assert!(!fx.store.exists(), "strict validation created the store");
    assert!(
        !fx.dir.join("prefixes.txt").exists(),
        "strict validation created the registry"
    );
    fx.cleanup();
}

#[test]
fn pinned_missing_runtime_is_not_ready() {
    let fx = fixture();
    fx.write_store("K\truntime\tid:proton:DefinitelyNotInstalled-xyz\n");
    let out = fx.show(&[]);
    assert_eq!(code(&out), 1, "{}", stdout(&out));
    assert!(
        stdout(&out).trim_end().ends_with("ready: no"),
        "{}",
        stdout(&out)
    );
    fx.cleanup();
}

#[test]
fn prefix_missing_from_registry_is_not_ready() {
    let fx = fixture();
    fx.write_store("K\truntime\tauto\nK\tprefix\tghost-pfx\n");
    let registry = fx.dir.join("prefixes.txt");
    std::fs::write(&registry, "# crabby-compat prefix registry v1\n").unwrap();
    let out = fx.show(&["--prefix-registry", registry.to_str().unwrap()]);
    assert_eq!(code(&out), 1, "{}", stdout(&out));
    assert!(
        stdout(&out).trim_end().ends_with("ready: no"),
        "{}",
        stdout(&out)
    );
    fx.cleanup();
}

#[test]
fn prefix_found_in_registry_is_ready() {
    let fx = fixture();
    fx.write_store("K\truntime\tauto\nK\tprefix\tgame-pfx\n");
    // Structurally initialized fixture prefix (markers only).
    let prefix = fx.dir.join("game-pfx");
    std::fs::create_dir_all(prefix.join("drive_c/windows/system32")).unwrap();
    std::fs::create_dir_all(prefix.join("drive_c/windows/syswow64")).unwrap();
    std::fs::write(prefix.join("system.reg"), "WINE REGISTRY\n").unwrap();
    std::fs::write(prefix.join("user.reg"), "WINE REGISTRY\n").unwrap();
    std::fs::create_dir_all(prefix.join("dosdevices")).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink("../drive_c", prefix.join("dosdevices/c:")).unwrap();
    let registry = fx.dir.join("prefixes.txt");
    std::fs::write(
        &registry,
        format!(
            "# crabby-compat prefix registry v1\n\
             P\tgame-pfx\tGame\t{}\twine\twin64\t-\t0\t-\n",
            prefix.display().to_string().replace('\\', "\\\\")
        ),
    )
    .unwrap();
    let out = fx.show(&["--prefix-registry", registry.to_str().unwrap()]);
    assert_eq!(
        code(&out),
        0,
        "stdout: {} stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    assert!(
        stdout(&out).trim_end().ends_with("ready: yes"),
        "{}",
        stdout(&out)
    );
    fx.cleanup();
}

#[test]
fn missing_registry_exits_one_and_is_not_created() {
    let fx = fixture();
    fx.write_store("K\truntime\tauto\n");
    let registry = fx.dir.join("prefixes.txt");
    let out = fx.show(&["--prefix-registry", registry.to_str().unwrap()]);
    assert_eq!(code(&out), 1, "{}", stdout(&out));
    assert!(!registry.exists(), "profile show created the registry");
    fx.cleanup();
}

#[test]
fn corrupt_store_lines_are_warned_and_skipped() {
    let fx = fixture();
    fx.write_store("K\truntime\tauto\nthis is not a profile line\n");
    let out = fx.show(&[]);
    assert_eq!(
        code(&out),
        0,
        "stdout: {} stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    assert!(stderr(&out).contains("corrupt"), "{}", stderr(&out));
    assert!(
        stdout(&out).trim_end().ends_with("ready: yes"),
        "{}",
        stdout(&out)
    );
    fx.cleanup();
}

#[test]
fn env_value_is_never_printed() {
    let fx = fixture();
    fx.write_store("K\truntime\tauto\nE\tDXVK_HUD\ts3cr3t-env-value-xyz\n");
    let out = fx.show(&[]);
    assert_eq!(
        code(&out),
        0,
        "stdout: {} stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    let combined = format!("{}{}", stdout(&out), stderr(&out));
    assert!(
        !combined.contains("s3cr3t-env-value-xyz"),
        "env value leaked: {combined}"
    );
    fx.cleanup();
}
