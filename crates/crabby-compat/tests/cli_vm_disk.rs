//! `vm disk` managed disk-bridge contract: a registered
//! VM is resolved to its saved disk path; plan/status/
//! inspect are read-only probes, mutating actions require
//! an exact-path image-registry entry plus the operator's
//! `--state stopped` assertion and are dry-run unless
//! `--execute`. Fixture disk/registries and a fake
//! `qemu-img` on PATH only — no QEMU is spawned and no
//! real qemu-img runs.

use std::process::{Command, Output};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_crabby-compat"))
        .args(args)
        .output()
        .expect("spawn crabby-compat")
}

fn run_with_path(args: &[&str], path: &std::ffi::OsStr) -> Output {
    Command::new(env!("CARGO_BIN_EXE_crabby-compat"))
        .args(args)
        .env("PATH", path)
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

/// Structurally valid qcow2 (version 3, 64 KiB clusters):
/// header, refcount table + block (every cluster
/// refcounted once), L1 table covering the virtual size,
/// snapshot table with a private L1 table per snapshot.
fn qcow2_bytes(virtual_gib: u64) -> Vec<u8> {
    let cluster = 65536u64;
    let virtual_bytes = virtual_gib * 1024 * 1024 * 1024;
    let snapshots = 0u32;
    let l1_size = ((virtual_bytes + (1 << 29) - 1) / (1 << 29)).max(1) as u32;
    let l1_clusters = (l1_size as u64 * 8 + cluster - 1) / cluster;
    let snap_off = if snapshots > 0 {
        (3 + l1_clusters) * cluster
    } else {
        0
    };
    let total = 3
        + l1_clusters
        + if snapshots > 0 {
            1 + snapshots as u64 * l1_clusters
        } else {
            0
        };
    let mut b = vec![0u8; (total * cluster) as usize];
    b[0..4].copy_from_slice(b"QFI\xfb");
    b[4..8].copy_from_slice(&3u32.to_be_bytes());
    b[20..24].copy_from_slice(&16u32.to_be_bytes()); // cluster_bits
    b[24..32].copy_from_slice(&virtual_bytes.to_be_bytes());
    b[36..40].copy_from_slice(&l1_size.to_be_bytes());
    b[40..48].copy_from_slice(&(3 * cluster).to_be_bytes()); // l1_table_offset
    b[48..56].copy_from_slice(&cluster.to_be_bytes()); // refcount_table_offset
    b[56..60].copy_from_slice(&1u32.to_be_bytes()); // refcount_table_clusters
    b[60..64].copy_from_slice(&snapshots.to_be_bytes()); // nb_snapshots
    b[64..72].copy_from_slice(&snap_off.to_be_bytes()); // snapshots_offset
    b[96..100].copy_from_slice(&4u32.to_be_bytes()); // refcount_order
    b[100..104].copy_from_slice(&104u32.to_be_bytes()); // header_length
    b[cluster as usize..cluster as usize + 8].copy_from_slice(&(2 * cluster).to_be_bytes()); // refcount block
    for c in 0..total as usize {
        let at = 2 * cluster as usize + c * 2;
        b[at..at + 2].copy_from_slice(&1u16.to_be_bytes());
    }
    for s in 0..snapshots as u64 {
        let e = (snap_off + s * 48) as usize;
        let snap_l1 = snap_off + cluster + s * l1_clusters * cluster;
        b[e..e + 8].copy_from_slice(&snap_l1.to_be_bytes());
        b[e + 8..e + 12].copy_from_slice(&l1_size.to_be_bytes());
        b[e + 12..e + 14].copy_from_slice(&2u16.to_be_bytes()); // id size
        b[e + 14..e + 16].copy_from_slice(&4u16.to_be_bytes()); // name size
        b[e + 40..e + 42].copy_from_slice(format!("s{s}").as_bytes());
        b[e + 42..e + 46].copy_from_slice(b"snap");
    }
    b
}

struct Fixture {
    dir: std::path::PathBuf,
    registry: String,
    disk: std::path::PathBuf,
}

fn fixture() -> Fixture {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static SEQ: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "crabby-vm-disk-test-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let disk = dir.join("disk.qcow2");
    std::fs::write(&disk, qcow2_bytes(20)).unwrap();
    let registry = dir.join("vms.txt");
    let out = run(&[
        "vm",
        "registry",
        "add",
        registry.to_str().unwrap(),
        "win",
        "--disk",
        disk.to_str().unwrap(),
    ]);
    assert_eq!(code(&out), 0, "registry add: {}", stderr(&out));
    Fixture {
        dir,
        registry: registry.to_str().unwrap().to_string(),
        disk,
    }
}

/// A fake `qemu-img` so the tool probe succeeds; dry runs
/// never execute it.
fn fake_qemu_img_path(dir: &std::path::Path) -> std::ffi::OsString {
    let bin = dir.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let tool = bin.join("qemu-img");
    std::fs::write(&tool, "#!/bin/sh\nexit 0\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let mut paths = vec![bin];
    if let Some(existing) = std::env::var_os("PATH") {
        paths.extend(std::env::split_paths(&existing));
    }
    std::env::join_paths(paths).unwrap()
}

#[test]
fn plan_status_inspect_ready_and_missing() {
    let fx = fixture();
    let disk_arg = fx.disk.to_str().unwrap().replace('\\', "\\\\");

    let out = run(&["vm", "disk", &fx.registry, "win", "plan"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert!(stdout(&out).contains(&disk_arg), "{}", stdout(&out));

    let out = run(&["vm", "disk", &fx.registry, "win", "status"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert!(stdout(&out).contains(&disk_arg), "{}", stdout(&out));

    let out = run(&["vm", "disk", &fx.registry, "win", "inspect"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains(&disk_arg), "{text}");
    assert!(text.contains("qcow2"), "{text}");

    // Missing disk: plan still renders (rc0), status and
    // inspect report not-ready (rc1), nothing recreated.
    std::fs::remove_file(&fx.disk).unwrap();
    let out = run(&["vm", "disk", &fx.registry, "win", "plan"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert!(stdout(&out).contains(&disk_arg), "{}", stdout(&out));
    for action in ["status", "inspect"] {
        let out = run(&["vm", "disk", &fx.registry, "win", action]);
        assert_eq!(code(&out), 1, "{action}: {}", stdout(&out));
    }
    assert!(!fx.disk.exists(), "read-only actions create nothing");
    let _ = std::fs::remove_dir_all(&fx.dir);
}

#[cfg(unix)]
#[test]
fn symlink_disk_status_refused_victim_intact() {
    let fx = fixture();
    std::fs::remove_file(&fx.disk).unwrap();
    let victim = fx.dir.join("victim.qcow2");
    std::fs::write(&victim, qcow2_bytes(20)).unwrap();
    let before = std::fs::read(&victim).unwrap();
    std::os::unix::fs::symlink(&victim, &fx.disk).unwrap();

    let out = run(&["vm", "disk", &fx.registry, "win", "status"]);
    assert_eq!(code(&out), 1, "{}", stdout(&out));
    assert_eq!(std::fs::read(&victim).unwrap(), before, "victim intact");
    let _ = std::fs::remove_dir_all(&fx.dir);
}

#[test]
fn snapshot_create_dry_run_via_exact_path_image_entry() {
    let fx = fixture();
    let images = fx.dir.join("images.txt");
    let images_arg = images.to_str().unwrap().to_string();
    let out = run(&[
        "image",
        "registry",
        "add",
        &images_arg,
        fx.disk.to_str().unwrap(),
    ]);
    assert_eq!(code(&out), 0, "image registry add: {}", stderr(&out));
    let registry_before = std::fs::read(&images).unwrap();
    let disk_before = std::fs::read(&fx.disk).unwrap();

    let path = fake_qemu_img_path(&fx.dir);
    let out = run_with_path(
        &[
            "vm",
            "disk",
            &fx.registry,
            "win",
            "snapshot-create",
            "before-update",
            "--image-registry",
            &images_arg,
            "--state",
            "stopped",
        ],
        &path,
    );
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("step:"), "{text}");
    assert!(text.contains("dry run"), "{text}");
    assert_eq!(
        std::fs::read(&images).unwrap(),
        registry_before,
        "dry run must not update the image registry"
    );
    assert_eq!(std::fs::read(&fx.disk).unwrap(), disk_before);
    let _ = std::fs::remove_dir_all(&fx.dir);
}

#[test]
fn no_image_entry_refused_with_remedy() {
    let fx = fixture();
    // An image registry that exists but holds no entry for
    // the spec's exact disk path.
    let images = fx.dir.join("images.txt");
    std::fs::write(&images, "").unwrap();
    let images_arg = images.to_str().unwrap().to_string();

    let out = run(&[
        "vm",
        "disk",
        &fx.registry,
        "win",
        "snapshot-create",
        "before-update",
        "--image-registry",
        &images_arg,
        "--state",
        "stopped",
    ]);
    assert_eq!(code(&out), 1, "{}", stdout(&out));
    let err = stderr(&out);
    assert!(err.contains("refused:"), "{err}");
    assert!(
        err.contains(&fx.disk.to_str().unwrap().replace('\\', "\\\\")),
        "remedy names the unregistered disk path: {err}"
    );
    let _ = std::fs::remove_dir_all(&fx.dir);
}

#[test]
fn unknown_vm_refused() {
    let fx = fixture();
    let out = run(&["vm", "disk", &fx.registry, "nope", "status"]);
    assert_eq!(code(&out), 1);
    assert!(stderr(&out).contains("no VM named"), "{}", stderr(&out));
    let _ = std::fs::remove_dir_all(&fx.dir);
}

#[test]
fn strict_args_validated_before_registry_read() {
    // A nonexistent registry proves validation happens
    // first: reading it would be rc1, never rc2.
    let missing = "/nonexistent-crabby-vm-disk-registry/vms.txt";
    for args in [
        // Unknown action / missing pieces.
        vec!["vm", "disk", missing, "win", "bogus"],
        vec!["vm", "disk", missing, "win"],
        vec!["vm", "disk", missing],
        // Mutating flags on read-only actions.
        vec!["vm", "disk", missing, "win", "plan", "--execute"],
        vec![
            "vm",
            "disk",
            missing,
            "win",
            "status",
            "--image-registry",
            "images.txt",
        ],
        vec![
            "vm", "disk", missing, "win", "inspect", "--state", "stopped",
        ],
        // Extra operand on read-only, missing/extra operand
        // on mutating.
        vec!["vm", "disk", missing, "win", "plan", "extra"],
        vec![
            "vm",
            "disk",
            missing,
            "win",
            "clone",
            "--image-registry",
            "images.txt",
            "--state",
            "stopped",
        ],
        vec![
            "vm",
            "disk",
            missing,
            "win",
            "clone",
            "a.qcow2",
            "b.qcow2",
            "--image-registry",
            "images.txt",
            "--state",
            "stopped",
        ],
        // Missing required mutating flags.
        vec![
            "vm",
            "disk",
            missing,
            "win",
            "snapshot-create",
            "snap",
            "--state",
            "stopped",
        ],
        vec![
            "vm",
            "disk",
            missing,
            "win",
            "snapshot-create",
            "snap",
            "--image-registry",
            "images.txt",
        ],
        // --state must be exactly `stopped`.
        vec![
            "vm",
            "disk",
            missing,
            "win",
            "resize",
            "40",
            "--image-registry",
            "images.txt",
            "--state",
            "running",
        ],
        vec![
            "vm",
            "disk",
            missing,
            "win",
            "resize",
            "40",
            "--image-registry",
            "images.txt",
            "--state",
            "failed",
        ],
        // Repeated and unknown flags, missing flag values.
        vec![
            "vm",
            "disk",
            missing,
            "win",
            "clone",
            "a.qcow2",
            "--image-registry",
            "images.txt",
            "--image-registry",
            "other.txt",
            "--state",
            "stopped",
        ],
        vec![
            "vm",
            "disk",
            missing,
            "win",
            "clone",
            "a.qcow2",
            "--image-registry",
            "images.txt",
            "--state",
            "stopped",
            "--execute",
            "--execute",
        ],
        vec!["vm", "disk", missing, "win", "status", "--bogus"],
        vec![
            "vm",
            "disk",
            missing,
            "win",
            "clone",
            "a.qcow2",
            "--image-registry",
        ],
        vec![
            "vm",
            "disk",
            missing,
            "win",
            "clone",
            "a.qcow2",
            "--image-registry",
            "--state",
            "stopped",
        ],
        // Invalid snapshot name and non-canonical resize.
        vec![
            "vm",
            "disk",
            missing,
            "win",
            "snapshot-create",
            "bad/name",
            "--image-registry",
            "images.txt",
            "--state",
            "stopped",
        ],
        vec![
            "vm",
            "disk",
            missing,
            "win",
            "resize",
            "0",
            "--image-registry",
            "images.txt",
            "--state",
            "stopped",
        ],
        vec![
            "vm",
            "disk",
            missing,
            "win",
            "resize",
            "040",
            "--image-registry",
            "images.txt",
            "--state",
            "stopped",
        ],
        vec![
            "vm",
            "disk",
            missing,
            "win",
            "resize",
            "+40",
            "--image-registry",
            "images.txt",
            "--state",
            "stopped",
        ],
    ] {
        let out = run(&args);
        assert_eq!(code(&out), 2, "{args:?}: {}", stderr(&out));
        assert!(stderr(&out).contains("usage:"), "{args:?}");
        assert!(stderr(&out).contains("vm disk"), "{args:?}");
    }
    // A well-formed mutating invocation passes validation
    // and only then reads the registry (rc1, not usage).
    let out = run(&[
        "vm",
        "disk",
        missing,
        "win",
        "snapshot-create",
        "snap",
        "--image-registry",
        "images.txt",
        "--state",
        "stopped",
    ]);
    assert_eq!(code(&out), 1, "{}", stderr(&out));
}
