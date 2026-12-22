//! `prefix lifecycle status` CLI contract: a read-only single-id
//! join of the lifecycle ledger, the prefix registry, and a fresh
//! inspection. Consistent recorded-vs-observed state exits 0;
//! drift, a missing ledger entry, an unknown id, missing input
//! files, and a symlinked registered path exit 1; malformed argv
//! exits 2 before any file is loaded. Nothing is ever created or
//! written. Fixture prefixes only — no real Wine prefix is
//! touched, and "consistent" here is structural evidence only,
//! not proof a launch would succeed.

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

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Minimal initialized Wine prefix: the four structural markers
/// `inspect_prefix` requires (`drive_c`, `system.reg`, `user.reg`,
/// `dosdevices`).
fn make_prefix(root: &PathBuf) {
    std::fs::create_dir_all(root.join("drive_c/windows/system32")).unwrap();
    std::fs::create_dir_all(root.join("drive_c/windows/syswow64")).unwrap();
    std::fs::write(root.join("system.reg"), "WINE REGISTRY\n").unwrap();
    std::fs::write(root.join("user.reg"), "WINE REGISTRY\n").unwrap();
    std::fs::create_dir_all(root.join("dosdevices")).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink("../drive_c", root.join("dosdevices/c:")).unwrap();
}

struct Fixture {
    dir: PathBuf,
    prefix: PathBuf,
    ledger: PathBuf,
    registry: PathBuf,
}

fn fixture() -> Fixture {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static SEQ: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "crabby-prefix-lifecycle-status-test-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    Fixture {
        prefix: dir.join("game-pfx"),
        ledger: dir.join("ledger.txt"),
        registry: dir.join("registry.txt"),
        dir,
    }
}

impl Fixture {
    /// Registry text in the `PrefixRegistry::to_text` format:
    /// `P\t<id>\t<name>\t<path>\t<kind>\t<arch>\t<runtime>\t<created>\t<last-used>`.
    fn write_registry(&self, id: &str, path: &PathBuf) {
        std::fs::write(
            &self.registry,
            format!(
                "# crabby-compat prefix registry v1\nP\t{id}\tGame\t{}\twine\twin64\t-\t{}\t-\n",
                path.to_string_lossy().replace('\\', "\\\\"),
                now_unix()
            ),
        )
        .unwrap();
    }

    /// Ledger text in the `LifecycleLedger::to_text` format:
    /// `L\t<id>\t<state>\t<updated-unix>`. `None` writes a header
    /// only (an existing ledger with no entry for the id).
    fn write_ledger(&self, entry: Option<(&str, &str)>) {
        let mut text = String::from("# crabby-compat prefix lifecycle v1\n");
        if let Some((id, state)) = entry {
            text.push_str(&format!("L\t{id}\t{state}\t{}\n", now_unix()));
        }
        std::fs::write(&self.ledger, text).unwrap();
    }

    fn status(&self, id: &str) -> Output {
        run(&[
            "prefix",
            "lifecycle",
            "status",
            self.ledger.to_str().unwrap(),
            self.registry.to_str().unwrap(),
            id,
        ])
    }

    fn cleanup(&self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn ready_and_initialized_is_consistent() {
    let fx = fixture();
    make_prefix(&fx.prefix);
    fx.write_registry("game", &fx.prefix);
    fx.write_ledger(Some(("game", "ready")));
    let ledger_before = std::fs::read_to_string(&fx.ledger).unwrap();
    let registry_before = std::fs::read_to_string(&fx.registry).unwrap();
    let out = fx.status("game");
    assert_eq!(
        code(&out),
        0,
        "stdout: {} stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    let text = stdout(&out);
    assert!(text.contains("game"), "{text}");
    assert!(text.contains("ready"), "{text}");
    // Read-only: neither input file changed.
    assert_eq!(std::fs::read_to_string(&fx.ledger).unwrap(), ledger_before);
    assert_eq!(
        std::fs::read_to_string(&fx.registry).unwrap(),
        registry_before
    );
    fx.cleanup();
}

#[test]
fn recorded_ready_but_directory_missing_is_drift() {
    let fx = fixture();
    // Registered path never created on disk.
    fx.write_registry("game", &fx.prefix);
    fx.write_ledger(Some(("game", "ready")));
    let out = fx.status("game");
    assert_eq!(
        code(&out),
        1,
        "stdout: {} stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    let text = stdout(&out);
    assert!(text.contains("game"), "{text}");
    assert!(!fx.prefix.exists(), "status must not create the prefix");
    fx.cleanup();
}

#[test]
fn no_ledger_entry_is_inconsistent() {
    let fx = fixture();
    make_prefix(&fx.prefix);
    fx.write_registry("game", &fx.prefix);
    fx.write_ledger(None);
    let out = fx.status("game");
    assert_eq!(
        code(&out),
        1,
        "stdout: {} stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    assert!(stdout(&out).contains("game"), "{}", stdout(&out));
    fx.cleanup();
}

#[test]
fn unknown_id_is_refused_even_if_ledger_has_it() {
    let fx = fixture();
    make_prefix(&fx.prefix);
    fx.write_registry("game", &fx.prefix);
    fx.write_ledger(Some(("ghost", "ready")));
    let out = fx.status("ghost");
    assert_eq!(
        code(&out),
        1,
        "stdout: {} stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    assert!(stderr(&out).contains("ghost"), "{}", stderr(&out));
    fx.cleanup();
}

#[test]
fn missing_ledger_or_registry_is_refused_and_never_created() {
    let fx = fixture();
    make_prefix(&fx.prefix);
    // Registry present, ledger missing.
    fx.write_registry("game", &fx.prefix);
    let out = fx.status("game");
    assert_eq!(
        code(&out),
        1,
        "stdout: {} stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    assert!(!fx.ledger.exists(), "missing ledger must not be created");
    // Ledger present, registry missing.
    std::fs::remove_file(&fx.registry).unwrap();
    fx.write_ledger(Some(("game", "ready")));
    let out = fx.status("game");
    assert_eq!(
        code(&out),
        1,
        "stdout: {} stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    assert!(
        !fx.registry.exists(),
        "missing registry must not be created"
    );
    fx.cleanup();
}

#[cfg(unix)]
#[test]
fn symlinked_registered_path_is_refused_and_victim_intact() {
    let fx = fixture();
    // The victim is a real initialized prefix that the registered
    // path merely points at through a symlink; status must not
    // inspect through the link or touch the target.
    let victim = fx.dir.join("victim-pfx");
    make_prefix(&victim);
    std::fs::write(victim.join("drive_c/save.dat"), b"keep me").unwrap();
    std::os::unix::fs::symlink(&victim, &fx.prefix).unwrap();
    fx.write_registry("game", &fx.prefix);
    fx.write_ledger(Some(("game", "ready")));
    let out = fx.status("game");
    assert_eq!(
        code(&out),
        1,
        "stdout: {} stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    assert!(
        stdout(&out).to_lowercase().contains("symlink"),
        "{}",
        stdout(&out)
    );
    assert_eq!(
        std::fs::read(victim.join("drive_c/save.dat")).unwrap(),
        b"keep me"
    );
    assert!(fx
        .prefix
        .symlink_metadata()
        .unwrap()
        .file_type()
        .is_symlink());
    fx.cleanup();
}

#[test]
fn strict_args_exit_2_before_loading() {
    let fx = fixture();
    make_prefix(&fx.prefix);
    fx.write_registry("game", &fx.prefix);
    fx.write_ledger(Some(("game", "ready")));
    let ledger = fx.ledger.to_str().unwrap();
    let registry = fx.registry.to_str().unwrap();
    for args in [
        // Missing id.
        vec!["prefix", "lifecycle", "status", ledger, registry],
        // Extra argument.
        vec![
            "prefix",
            "lifecycle",
            "status",
            ledger,
            registry,
            "game",
            "extra",
        ],
        // Flag-shaped id.
        vec!["prefix", "lifecycle", "status", ledger, registry, "--force"],
        // Flag-shaped ledger / registry paths.
        vec![
            "prefix",
            "lifecycle",
            "status",
            "--ledger",
            registry,
            "game",
        ],
        vec![
            "prefix",
            "lifecycle",
            "status",
            ledger,
            "--registry",
            "game",
        ],
    ] {
        let out = run(&args);
        assert_eq!(code(&out), 2, "{args:?}: {}", stdout(&out));
    }
    fx.cleanup();
}

#[test]
fn planned_and_empty_is_consistent_and_can_initialize() {
    let fx = fixture();
    std::fs::create_dir_all(&fx.prefix).unwrap();
    fx.write_registry("game", &fx.prefix);
    fx.write_ledger(Some(("game", "planned")));
    let out = fx.status("game");
    assert_eq!(
        code(&out),
        0,
        "stdout: {} stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    let text = stdout(&out);
    assert!(text.contains("can-initialize: yes"), "{text}");
    fx.cleanup();
}
