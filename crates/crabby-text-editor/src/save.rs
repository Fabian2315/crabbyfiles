//! Atomic document writes shared by the GUI and the agent
//! facade: the one destructive-filesystem path in the editor,
//! so it lives in one audited place with its own tests.

use std::path::Path;

/// Write `bytes` to `path` atomically: a `create_new` temp
/// file in the same directory (never follows a planted
/// symlink), synced, then renamed over the destination, so a
/// crash or write failure leaves the previous file intact.
/// Existing permissions are carried over, and the temp is
/// created owner-only (0600 on Unix) when overwriting, so new
/// contents of a restricted file are never briefly readable
/// at default mode; a brand-new file keeps the usual
/// umask-default mode. A destination that is itself a
/// symlink is resolved and the target written atomically,
/// preserving the link the user set up (rename would replace
/// it with a regular file); a dangling symlink is an error,
/// never a reason to create whatever it points at.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    if std::fs::symlink_metadata(path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        let target = std::fs::canonicalize(path).map_err(|e| {
            std::io::Error::new(
                e.kind(),
                format!("cannot save through symlink {}: {e}", path.display()),
            )
        })?;
        return write_atomic(&target, bytes);
    }
    let existing = std::fs::metadata(path).ok();
    if let Some(meta) = &existing {
        if !meta.is_file() {
            // FIFO/device/socket: rename would destroy it and
            // report success. Refuse explicitly.
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "path exists and is not a regular file",
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if meta.nlink() > 1 {
                // Rename replaces the inode, silently splitting
                // the hardlink (the other name keeps old text).
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "file has multiple hard links; atomic replace would split them",
                ));
            }
        }
        if meta.is_dir() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "path is a directory",
            ));
        }
        // Rename would replace even a read-only file when the
        // directory is writable; a direct write would have
        // been refused, so keep that guard.
        if meta.permissions().readonly() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "file is read-only",
            ));
        }
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "document".into());
    // Keep the temp name well under NAME_MAX even when the
    // document name itself is near the limit. Truncate by
    // bytes, not chars: 64 four-byte chars is 256 bytes, so
    // the temp name itself exceeded NAME_MAX and a valid long
    // multibyte filename could never save.
    let mut cut = name.len().min(64);
    while cut > 0 && !name.is_char_boundary(cut) {
        cut -= 1;
    }
    let name = &name[..cut];
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let mut last_err = None;
    for _ in 0..16 {
        let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let tmp = parent.join(format!(".{name}.crabby-tmp-{}-{n}", std::process::id()));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        if existing.is_some() {
            // Overwriting: owner-only from creation, so the
            // contents are never exposed at default mode
            // before the preserved permissions are applied.
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = match opts.open(&tmp) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                last_err = Some(e);
                continue;
            }
            Err(e) => return Err(e),
        };
        let result = (|| {
            file.write_all(bytes)?;
            if let Some(meta) = &existing {
                // On the handle, before sync, errors
                // propagated: silently landing with the
                // temp's mode would widen (or narrow) access
                // without anyone noticing.
                file.set_permissions(meta.permissions())?;
            }
            file.sync_all()?;
            drop(file);
            std::fs::rename(&tmp, path)
        })();
        match result {
            Ok(()) => {
                #[cfg(unix)]
                if let Ok(dir) = std::fs::File::open(parent) {
                    let _ = dir.sync_all();
                }
                return Ok(());
            }
            Err(e) => {
                let _ = std::fs::remove_file(&tmp);
                return Err(e);
            }
        }
    }
    Err(last_err.unwrap_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::AlreadyExists, "temp file collision")
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(tag: &str) -> std::path::PathBuf {
        let d =
            std::env::temp_dir().join(format!("crabby-editor-save-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn atomic_write_creates_and_overwrites_without_temp_leftovers() {
        let d = dir("basic");
        let f = d.join("a.txt");
        write_atomic(&f, b"one").unwrap();
        assert_eq!(std::fs::read(&f).unwrap(), b"one");
        write_atomic(&f, b"two-two").unwrap();
        assert_eq!(std::fs::read(&f).unwrap(), b"two-two");
        let names: Vec<_> = std::fs::read_dir(&d)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec!["a.txt".to_string()]);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[cfg(unix)]
    #[test]
    fn atomic_write_preserves_permissions_and_writes_through_symlink() {
        use std::os::unix::fs::PermissionsExt;
        let d = dir("perms");
        let f = d.join("a.txt");
        std::fs::write(&f, b"old").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o640)).unwrap();
        write_atomic(&f, b"new").unwrap();
        let mode = std::fs::metadata(&f).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o640);
        // A symlinked destination keeps the link; the target is
        // updated instead of the link being replaced by a file.
        let target = d.join("target.txt");
        std::fs::write(&target, b"old").unwrap();
        let link = d.join("link.txt");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        write_atomic(&link, b"through").unwrap();
        assert!(std::fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(std::fs::read(&target).unwrap(), b"through");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[cfg(unix)]
    #[test]
    fn atomic_write_restricted_file_stays_restricted_and_dangling_link_refused() {
        use std::os::unix::fs::PermissionsExt;
        let d = dir("restricted");
        // 0600 source: contents must land 0600 (the temp is
        // created 0600 too, so there is no default-mode
        // exposure window; that part is structural).
        let f = d.join("secret.txt");
        std::fs::write(&f, b"old").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
        write_atomic(&f, b"new secret").unwrap();
        let mode = std::fs::metadata(&f).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(std::fs::read(&f).unwrap(), b"new secret");
        // Symlink to a restricted target: target updated
        // atomically, its mode preserved, link intact.
        let link = d.join("link.txt");
        std::os::unix::fs::symlink(&f, &link).unwrap();
        write_atomic(&link, b"via link").unwrap();
        assert_eq!(std::fs::read(&f).unwrap(), b"via link");
        let mode = std::fs::metadata(&f).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        // Dangling symlink: refused, and the pointed-at file
        // is not created.
        let missing_target = d.join("missing.txt");
        let dangling = d.join("dangling.txt");
        std::os::unix::fs::symlink(&missing_target, &dangling).unwrap();
        assert!(write_atomic(&dangling, b"nope").is_err());
        assert!(!missing_target.exists());
        // Read-only target behind a symlink is refused too
        // (the old write-through path had no such guard).
        let ro = d.join("ro.txt");
        std::fs::write(&ro, b"keep").unwrap();
        std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(0o444)).unwrap();
        let ro_link = d.join("ro-link.txt");
        std::os::unix::fs::symlink(&ro, &ro_link).unwrap();
        assert!(write_atomic(&ro_link, b"clobber").is_err());
        assert_eq!(std::fs::read(&ro).unwrap(), b"keep");
        std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(0o644)).unwrap();
        let _ = std::fs::remove_dir_all(&d);
    }

    #[cfg(unix)]
    #[test]
    fn atomic_write_refuses_readonly_and_missing_parent() {
        use std::os::unix::fs::PermissionsExt;
        let d = dir("refuse");
        let f = d.join("ro.txt");
        std::fs::write(&f, b"keep").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o444)).unwrap();
        assert!(write_atomic(&f, b"clobber").is_err());
        assert_eq!(std::fs::read(&f).unwrap(), b"keep");
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).unwrap();
        let missing = d.join("nope").join("a.txt");
        assert!(write_atomic(&missing, b"x").is_err());
        assert!(!missing.exists());
        // A directory destination is refused by name.
        assert!(write_atomic(&d, b"x").is_err());
        let _ = std::fs::remove_dir_all(&d);
    }
    #[test]
    fn proof4_refuses_fifo_hardlink_and_long_names() {
        let d = dir("proof4");
        // Hardlinked file: rename would silently split the link.
        let a = d.join("a.txt");
        let b = d.join("b.txt");
        std::fs::write(&a, b"old").unwrap();
        std::fs::hard_link(&a, &b).unwrap();
        assert!(write_atomic(&a, b"new").is_err());
        assert_eq!(std::fs::read(&b).unwrap(), b"old");
        // Very long (but valid) filename still saves.
        let long = d.join("n".repeat(240));
        write_atomic(&long, b"data").unwrap();
        assert_eq!(std::fs::read(&long).unwrap(), b"data");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn proof10_long_multibyte_name_saves() {
        // The temp name truncated the document name to 64
        // *chars*: 64 four-byte chars is 256 bytes, so the temp
        // name itself exceeded NAME_MAX and a valid long
        // multibyte filename could never save.
        let d = dir("proof10");
        let name = "\u{1f600}".repeat(60); // 240 bytes, valid
        let f = d.join(&name);
        write_atomic(&f, b"data").unwrap();
        assert_eq!(std::fs::read(&f).unwrap(), b"data");
        write_atomic(&f, b"data2").unwrap();
        assert_eq!(std::fs::read(&f).unwrap(), b"data2");
        let _ = std::fs::remove_dir_all(&d);
    }
}
