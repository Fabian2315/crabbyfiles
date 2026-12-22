//! `vm status` aggregate probe contract: a registered VM's
//! every configured seam (disk, firmware, QMP/guest-agent/
//! SPICE/TPM sockets, looking-glass shm) is reported from
//! filesystem metadata only — nothing is connected to —
//! and exit 0 requires every configured seam present.
//! Fixture files only — no QEMU is spawned.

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
    dir: std::path::PathBuf,
    registry: String,
    disk: std::path::PathBuf,
}

fn fixture(extra: &[&str]) -> Fixture {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static SEQ: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "crabby-vm-status-test-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let disk = dir.join("disk.qcow2");
    std::fs::write(&disk, b"fixture").unwrap();
    let registry = dir.join("vms.txt");
    let mut args = vec![
        "vm",
        "registry",
        "add",
        registry.to_str().unwrap(),
        "win",
        "--disk",
        disk.to_str().unwrap(),
    ];
    args.extend_from_slice(extra);
    let out = run(&args);
    assert_eq!(code(&out), 0, "registry add: {}", stderr(&out));
    Fixture {
        dir,
        registry: registry.to_str().unwrap().to_string(),
        disk,
    }
}

#[test]
fn disk_only_present_exits_zero_with_summary() {
    let fx = fixture(&[]);
    let out = run(&["vm", "status", &fx.registry, "win"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("vm: win"), "{text}");
    assert!(text.contains("disk: present"), "{text}");
    assert!(
        text.contains(&fx.disk.to_str().unwrap().replace('\\', "\\\\")),
        "{text}"
    );
    // Every seam is reported, unconfigured ones as such.
    for seam in [
        "firmware-code: not-configured",
        "firmware-vars: not-configured",
        "qmp-socket: not-configured",
        "guest-agent-socket: not-configured",
        "spice-socket: not-configured",
        "tpm-socket: not-configured",
        "looking-glass-shm: not-configured",
    ] {
        assert!(text.contains(seam), "{seam} missing: {text}");
    }
    assert!(
        text.contains("summary: 1 configured, 1 present, 0 absent, 0 refused"),
        "{text}"
    );
    assert!(text.contains("nothing was connected to"), "{text}");
    assert!(text.contains("may be stale"), "{text}");
    let _ = std::fs::remove_dir_all(&fx.dir);
}

#[test]
fn configured_but_absent_qmp_socket_exits_one() {
    // The socket path is only known once the fixture dir
    // exists, so register by hand instead of via `fixture`.
    let fx = fixture(&[]);
    let socket = fx.dir.join("qmp.sock");
    let socket_arg = socket.to_str().unwrap().to_string();
    let registry2 = fx.dir.join("vms2.txt");
    let registry2_arg = registry2.to_str().unwrap().to_string();
    let out = run(&[
        "vm",
        "registry",
        "add",
        &registry2_arg,
        "win",
        "--disk",
        fx.disk.to_str().unwrap(),
        "--qmp-socket",
        &socket_arg,
    ]);
    assert_eq!(code(&out), 0, "registry add: {}", stderr(&out));

    let out = run(&["vm", "status", &registry2_arg, "win"]);
    assert_eq!(code(&out), 1, "{}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("disk: present"), "{text}");
    assert!(text.contains("qmp-socket: absent"), "{text}");
    assert!(text.contains(&socket_arg.replace('\\', "\\\\")), "{text}");
    assert!(
        text.contains("summary: 2 configured, 1 present, 1 absent, 0 refused"),
        "{text}"
    );
    assert!(!socket.exists(), "status must not create the socket");
    let _ = std::fs::remove_dir_all(&fx.dir);
}

#[cfg(unix)]
#[test]
fn symlinked_disk_is_refused_and_victim_intact() {
    let fx = fixture(&[]);
    // Swap the registered disk for a symlink after
    // registration: the probe must refuse it, not follow it.
    let victim = fx.dir.join("victim");
    std::fs::write(&victim, b"victim").unwrap();
    std::fs::remove_file(&fx.disk).unwrap();
    std::os::unix::fs::symlink(&victim, &fx.disk).unwrap();

    let out = run(&["vm", "status", &fx.registry, "win"]);
    assert_eq!(code(&out), 1, "{}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("disk: refused"), "{text}");
    assert!(
        text.contains("summary: 1 configured, 0 present, 0 absent, 1 refused"),
        "{text}"
    );
    assert_eq!(std::fs::read(&victim).unwrap(), b"victim");
    assert!(
        fx.disk.symlink_metadata().unwrap().file_type().is_symlink(),
        "status must not replace the symlink"
    );
    let _ = std::fs::remove_dir_all(&fx.dir);
}

#[test]
fn unknown_name_exits_one() {
    let fx = fixture(&[]);
    let out = run(&["vm", "status", &fx.registry, "nope"]);
    assert_eq!(code(&out), 1);
    assert!(stderr(&out).contains("no VM named"), "{}", stderr(&out));
    let _ = std::fs::remove_dir_all(&fx.dir);
}

#[test]
fn strict_args_are_usage_errors_before_registry_read() {
    // A nonexistent registry proves validation happens
    // first: reading it would be rc1, never rc2.
    let missing_registry = "/nonexistent-crabby-vm-status-registry/vms.txt";
    for args in [
        vec!["vm", "status", missing_registry, "win", "extra"],
        vec!["vm", "status", missing_registry, "win", "--execute"],
        vec!["vm", "status", missing_registry, "--bogus"],
        vec!["vm", "status", "--bogus", "win"],
        vec!["vm", "status", missing_registry],
        vec!["vm", "status"],
    ] {
        let out = run(&args);
        assert_eq!(code(&out), 2, "{args:?}: {}", stderr(&out));
        assert!(stderr(&out).contains("usage:"), "{args:?}");
        assert!(
            stderr(&out).contains("vm status <registry.txt> <name>"),
            "{args:?}: {}",
            stderr(&out)
        );
    }
}

#[test]
fn missing_registry_file_exits_one() {
    let fx = fixture(&[]);
    let missing = fx.dir.join("no-such-registry.txt");
    let out = run(&["vm", "status", missing.to_str().unwrap(), "win"]);
    assert_eq!(code(&out), 1, "{}", stderr(&out));
    assert!(stderr(&out).contains("refused:"), "{}", stderr(&out));
    assert!(!missing.exists(), "status must not create the registry");
    let _ = std::fs::remove_dir_all(&fx.dir);
}
