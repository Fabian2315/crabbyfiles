//! `vm clone` contract: a registered spec is cloned under a
//! new name pointing at a new disk. Spec only — the disk
//! image is never copied, dry run writes nothing, and
//! `--execute` only registers the clone spec. Fixture
//! registry only; no QEMU is spawned.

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
    disk: String,
    clone_disk: String,
    qmp_socket: String,
}

fn fixture(with_qmp_socket: bool) -> Fixture {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static SEQ: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "crabby-vm-clone-test-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let disk = dir.join("disk.qcow2");
    std::fs::write(&disk, b"fixture").unwrap();
    let registry = dir.join("vms.txt");
    let qmp_socket = dir.join("qmp.sock");
    let mut args = vec![
        "vm",
        "registry",
        "add",
        registry.to_str().unwrap(),
        "win",
        "--disk",
        disk.to_str().unwrap(),
    ];
    let socket_arg;
    if with_qmp_socket {
        socket_arg = qmp_socket.to_str().unwrap().to_string();
        args.push("--qmp-socket");
        args.push(&socket_arg);
    }
    let out = run(&args);
    assert_eq!(code(&out), 0, "registry add: {}", stderr(&out));
    Fixture {
        clone_disk: dir.join("clone.qcow2").to_str().unwrap().to_string(),
        disk: disk.to_str().unwrap().to_string(),
        registry: registry.to_str().unwrap().to_string(),
        qmp_socket: qmp_socket.to_str().unwrap().to_string(),
        dir,
    }
}

fn registry_bytes(fx: &Fixture) -> Vec<u8> {
    std::fs::read(&fx.registry).unwrap()
}

#[test]
fn dry_run_clones_nothing_and_writes_nothing() {
    let fx = fixture(false);
    let before = registry_bytes(&fx);
    let out = run(&[
        "vm",
        "clone",
        &fx.registry,
        "win",
        "win2",
        "--disk",
        &fx.clone_disk,
    ]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("win2"), "{text}");
    assert!(
        text.contains(&fx.clone_disk.replace('\\', "\\\\")),
        "{text}"
    );
    assert_eq!(
        registry_bytes(&fx),
        before,
        "dry run must leave the registry byte-for-byte unchanged"
    );
    let _ = std::fs::remove_dir_all(&fx.dir);
}

#[test]
fn execute_registers_clone_with_new_disk() {
    let fx = fixture(false);
    let out = run(&[
        "vm",
        "clone",
        &fx.registry,
        "win",
        "win2",
        "--disk",
        &fx.clone_disk,
        "--execute",
    ]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert!(stdout(&out).contains("win2"), "{}", stdout(&out));

    let out = run(&["vm", "registry", "list", &fx.registry]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("win2"), "{text}");
    // Registry list prints the plain path (unlike the clone
    // dry-run render, which escapes backslashes).
    assert!(text.contains(&fx.clone_disk), "{text}");
    assert!(text.contains("2 VM(s)"), "{text}");

    let out = run(&["vm", "registry", "show", &fx.registry, "win2"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("name: win2"), "{text}");
    assert!(text.contains(&format!("disk: {}", fx.clone_disk)), "{text}");

    // The source spec is untouched.
    let out = run(&["vm", "registry", "show", &fx.registry, "win"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert!(
        stdout(&out).contains(&format!("disk: {}", fx.disk)),
        "{}",
        stdout(&out)
    );
    let _ = std::fs::remove_dir_all(&fx.dir);
}

#[test]
fn refusals_same_disk_duplicate_unknown_and_missing() {
    let fx = fixture(false);
    let before = registry_bytes(&fx);

    // Same disk as the source: refused dry and executed.
    for extra in [&[][..], &["--execute"][..]] {
        let mut args = vec![
            "vm",
            "clone",
            &fx.registry,
            "win",
            "win2",
            "--disk",
            &fx.disk,
        ];
        args.extend_from_slice(extra);
        let out = run(&args);
        assert_eq!(code(&out), 1, "{args:?}: {}", stdout(&out));
        assert_eq!(registry_bytes(&fx), before, "{args:?} wrote the registry");
    }

    // Duplicate new name: refused dry and executed, before
    // anything is written.
    for extra in [&[][..], &["--execute"][..]] {
        let mut args = vec![
            "vm",
            "clone",
            &fx.registry,
            "win",
            "win",
            "--disk",
            &fx.clone_disk,
        ];
        args.extend_from_slice(extra);
        let out = run(&args);
        assert_eq!(code(&out), 1, "{args:?}: {}", stdout(&out));
        assert!(
            stderr(&out).contains("already registered"),
            "{}",
            stderr(&out)
        );
        assert_eq!(registry_bytes(&fx), before, "{args:?} wrote the registry");
    }

    // Unknown source name, with the list remedy.
    let out = run(&[
        "vm",
        "clone",
        &fx.registry,
        "nope",
        "win2",
        "--disk",
        &fx.clone_disk,
    ]);
    assert_eq!(code(&out), 1);
    assert!(stderr(&out).contains("no VM named"), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("vm registry list"),
        "{}",
        stderr(&out)
    );
    assert_eq!(registry_bytes(&fx), before);
    let _ = std::fs::remove_dir_all(&fx.dir);

    // Missing registry: refused, never created, dry or not.
    let fx = fixture(false);
    std::fs::remove_file(&fx.registry).unwrap();
    for extra in [&[][..], &["--execute"][..]] {
        let mut args = vec![
            "vm",
            "clone",
            &fx.registry,
            "win",
            "win2",
            "--disk",
            &fx.clone_disk,
        ];
        args.extend_from_slice(extra);
        let out = run(&args);
        assert_eq!(code(&out), 1, "{args:?}: {}", stdout(&out));
        assert!(
            !std::path::Path::new(&fx.registry).exists(),
            "{args:?} created the registry"
        );
    }
    let _ = std::fs::remove_dir_all(&fx.dir);
}

#[test]
fn unique_resources_refused_until_strip_unique() {
    let fx = fixture(true);
    let before = registry_bytes(&fx);

    // The source carries a QMP socket only it may own:
    // cloning it verbatim is refused.
    let out = run(&[
        "vm",
        "clone",
        &fx.registry,
        "win",
        "win2",
        "--disk",
        &fx.clone_disk,
    ]);
    assert_eq!(code(&out), 1, "{}", stdout(&out));
    assert_eq!(registry_bytes(&fx), before);

    // --strip-unique dry-runs and says what was stripped.
    let out = run(&[
        "vm",
        "clone",
        &fx.registry,
        "win",
        "win2",
        "--disk",
        &fx.clone_disk,
        "--strip-unique",
    ]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert!(
        stdout(&out).to_lowercase().contains("strip"),
        "{}",
        stdout(&out)
    );
    assert_eq!(registry_bytes(&fx), before, "dry run wrote the registry");

    // Executed with stripping, the clone carries no QMP
    // socket of its own.
    let out = run(&[
        "vm",
        "clone",
        &fx.registry,
        "win",
        "win2",
        "--disk",
        &fx.clone_disk,
        "--strip-unique",
        "--execute",
    ]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let out = run(&["vm", "registry", "show", &fx.registry, "win2"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert!(
        !stdout(&out).contains(&fx.qmp_socket),
        "clone kept the source QMP socket: {}",
        stdout(&out)
    );
    let _ = std::fs::remove_dir_all(&fx.dir);
}

#[test]
fn strict_args_exit_2_before_registry_is_read() {
    // Every case runs against a nonexistent registry: rc2
    // (not rc1) and no file created prove the arguments are
    // validated before the registry is opened.
    let dir = std::env::temp_dir().join(format!("crabby-vm-clone-strict-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let registry = dir.join("missing.txt").to_str().unwrap().to_string();
    let disk = dir.join("clone.qcow2").to_str().unwrap().to_string();
    let reg = registry.as_str();
    let dsk = disk.as_str();
    let cases: Vec<Vec<&str>> = vec![
        // Missing --disk.
        vec!["vm", "clone", reg, "win", "win2"],
        // Duplicate --disk.
        vec![
            "vm", "clone", reg, "win", "win2", "--disk", dsk, "--disk", dsk,
        ],
        // Duplicate --execute.
        vec![
            "vm",
            "clone",
            reg,
            "win",
            "win2",
            "--disk",
            dsk,
            "--execute",
            "--execute",
        ],
        // Duplicate --strip-unique.
        vec![
            "vm",
            "clone",
            reg,
            "win",
            "win2",
            "--disk",
            dsk,
            "--strip-unique",
            "--strip-unique",
        ],
        // Unknown flag.
        vec!["vm", "clone", reg, "win", "win2", "--disk", dsk, "--bogus"],
        // Extra positional.
        vec!["vm", "clone", reg, "win", "win2", "extra", "--disk", dsk],
        // Missing new-name positional.
        vec!["vm", "clone", reg, "win", "--disk", dsk],
        // Missing all positionals.
        vec!["vm", "clone", "--disk", dsk],
        // --disk without a value.
        vec!["vm", "clone", reg, "win", "win2", "--disk"],
        // --disk value swallowed by the next flag.
        vec!["vm", "clone", reg, "win", "win2", "--disk", "--execute"],
        vec![
            "vm",
            "clone",
            reg,
            "win",
            "win2",
            "--disk",
            "--strip-unique",
        ],
        // Empty --disk value.
        vec!["vm", "clone", reg, "win", "win2", "--disk", ""],
        // `--` separator is not special-cased.
        vec!["vm", "clone", reg, "win", "win2", "--", "--disk", dsk],
        // `--disk=FILE` form is not accepted.
        vec!["vm", "clone", reg, "win", "win2", "--disk=/tmp/clone.qcow2"],
        // Single-dash flag lands as a fourth positional.
        vec!["vm", "clone", reg, "win", "win2", "-execute", "--disk", dsk],
    ];
    for args in &cases {
        let out = run(args);
        assert_eq!(code(&out), 2, "{args:?}: {}", stderr(&out));
        assert!(
            !std::path::Path::new(reg).exists(),
            "{args:?} created the registry"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}
