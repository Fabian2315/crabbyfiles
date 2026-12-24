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
/// never a reason to create whatever it points at. On Unix
/// the replacement inode also inherits the original's
/// `user.*` extended attributes and POSIX ACLs, and its
/// ownership; if those cannot be carried over (other than
/// a group the saver cannot restore, see
/// `restore_ownership`), the save is refused rather than
/// silently dropping them.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    // An empty path (or one with no file name: `/`, `..`)
    // is never a document. It used to fall through to a
    // `./document` write in the current directory (proof24).
    if path.file_name().is_none() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "path has no file name",
        ));
    }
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
    // Capture extended attributes / ACLs from the original
    // before creating the temp: rename swaps in a new inode
    // carrying only mode bits, so without this user xattrs
    // and ACLs silently died while Ok was returned
    // (proof24). A capture failure refuses the save with
    // the original untouched.
    #[cfg(unix)]
    let preserved_xattrs = if existing.is_some() {
        capture_xattrs(path)?
    } else {
        Vec::new()
    };
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    // File name presence was checked at entry.
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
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
            #[cfg(unix)]
            if let Some(meta) = &existing {
                // Ownership first (chown clears setuid/setgid
                // bits), then xattrs/ACLs, then permissions
                // below restore the exact mode. Any failure
                // here removes the temp and refuses the save
                // rather than landing without them.
                restore_ownership(&file, meta)?;
                apply_xattrs(&file, &preserved_xattrs)?;
            }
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

// --- Ownership / xattr preservation (Unix) -------------------
//
// No new dependencies: the few libc calls are declared
// locally. Signatures differ between Linux/Android and the
// Apple platforms, so each wrapper is cfg'd; other Unix
// platforms (the BSDs use extattr_*) currently preserve
// ownership only and do not copy xattrs.

/// Most xattrs carried across a save; beyond this the save
/// is refused rather than dropping the excess silently.
#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "tvos",
    target_os = "watchos"
))]
const MAX_PRESERVED_XATTRS: usize = 256;
/// Total xattr value bytes carried across a save.
#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "tvos",
    target_os = "watchos"
))]
const MAX_PRESERVED_XATTR_BYTES: usize = 1024 * 1024;
/// Cap on the raw NUL-separated xattr name list.
#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "tvos",
    target_os = "watchos"
))]
const MAX_XATTR_NAME_LIST_BYTES: usize = 64 * 1024;

#[cfg(unix)]
extern "C" {
    fn fchown(fd: i32, uid: u32, gid: u32) -> i32;
}

#[cfg(any(target_os = "linux", target_os = "android"))]
extern "C" {
    fn listxattr(path: *const std::ffi::c_char, list: *mut std::ffi::c_char, size: usize) -> isize;
    fn getxattr(
        path: *const std::ffi::c_char,
        name: *const std::ffi::c_char,
        value: *mut std::ffi::c_void,
        size: usize,
    ) -> isize;
    fn fsetxattr(
        fd: i32,
        name: *const std::ffi::c_char,
        value: *const std::ffi::c_void,
        size: usize,
        flags: i32,
    ) -> i32;
}

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "tvos",
    target_os = "watchos"
))]
extern "C" {
    fn listxattr(
        path: *const std::ffi::c_char,
        list: *mut std::ffi::c_char,
        size: usize,
        options: i32,
    ) -> isize;
    fn getxattr(
        path: *const std::ffi::c_char,
        name: *const std::ffi::c_char,
        value: *mut std::ffi::c_void,
        size: usize,
        position: u32,
        options: i32,
    ) -> isize;
    fn fsetxattr(
        fd: i32,
        name: *const std::ffi::c_char,
        value: *const std::ffi::c_void,
        size: usize,
        position: u32,
        options: i32,
    ) -> i32;
}

/// Restore the original owner/group on the temp file.
/// Decision (chief-call, proof24): if the uid differs and
/// cannot be restored, refuse the save — landing with a
/// different owner is a silent ownership change. If only
/// the gid differs and restoring it is not permitted (the
/// saver is not a member of the original group, e.g. a
/// setgid directory), proceed with the temp's group:
/// refusing would make such files unsavable, and group
/// inheritance from the directory is a recognised policy.
#[cfg(unix)]
fn restore_ownership(file: &std::fs::File, meta: &std::fs::Metadata) -> std::io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::io::AsRawFd;
    let (uid, gid) = (meta.uid(), meta.gid());
    let temp = file.metadata()?;
    if temp.uid() == uid && temp.gid() == gid {
        return Ok(());
    }
    // SAFETY: fchown on a live fd with plain integer ids.
    let rc = unsafe { fchown(file.as_raw_fd(), uid, gid) };
    if rc == 0 {
        return Ok(());
    }
    let err = std::io::Error::last_os_error();
    if temp.uid() == uid && err.raw_os_error() == Some(1) {
        // EPERM on the group only; see decision above.
        return Ok(());
    }
    Err(std::io::Error::new(
        err.kind(),
        format!(
            "cannot restore file ownership {uid}:{gid} ({err}); refusing to save with changed ownership"
        ),
    ))
}

/// Which xattrs are carried over. Linux: `user.*` plus the
/// POSIX ACLs (raw copy). `security.*` (SELinux labels,
/// capabilities) and `trusted.*` are deliberately skipped:
/// they are assigned by policy / require privilege, and
/// trying to copy them would break ordinary saves on
/// labelled systems. Apple platforms have no namespaces;
/// third-party names are carried, `com.apple.*` (quarantine,
/// provenance, …) is system-managed and skipped.
#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "tvos",
    target_os = "watchos"
))]
fn xattr_name_preserved(name: &[u8]) -> bool {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        name.starts_with(b"user.")
            || name == b"system.posix_acl_access"
            || name == b"system.posix_acl_default"
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos"
    ))]
    {
        !name.starts_with(b"com.apple.")
    }
}

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "tvos",
    target_os = "watchos"
))]
fn raw_listxattr(path: &std::ffi::CString, buf: *mut u8, size: usize) -> isize {
    // SAFETY: caller passes a valid C string and either a
    // null buffer with size 0 or a writable buffer of
    // `size` bytes.
    unsafe {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            listxattr(path.as_ptr(), buf as *mut std::ffi::c_char, size)
        }
        #[cfg(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "tvos",
            target_os = "watchos"
        ))]
        {
            listxattr(path.as_ptr(), buf as *mut std::ffi::c_char, size, 0)
        }
    }
}

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "tvos",
    target_os = "watchos"
))]
fn raw_getxattr(
    path: &std::ffi::CString,
    name: &std::ffi::CString,
    buf: *mut u8,
    size: usize,
) -> isize {
    // SAFETY: as raw_listxattr.
    unsafe {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            getxattr(
                path.as_ptr(),
                name.as_ptr(),
                buf as *mut std::ffi::c_void,
                size,
            )
        }
        #[cfg(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "tvos",
            target_os = "watchos"
        ))]
        {
            getxattr(
                path.as_ptr(),
                name.as_ptr(),
                buf as *mut std::ffi::c_void,
                size,
                0,
                0,
            )
        }
    }
}

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "tvos",
    target_os = "watchos"
))]
fn raw_fsetxattr(fd: i32, name: &std::ffi::CString, value: &[u8]) -> i32 {
    // SAFETY: live fd, valid C string, readable value slice
    // (a zero-length value may pass a dangling pointer with
    // size 0, which the syscall does not dereference).
    unsafe {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            fsetxattr(
                fd,
                name.as_ptr(),
                value.as_ptr() as *const std::ffi::c_void,
                value.len(),
                0,
            )
        }
        #[cfg(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "tvos",
            target_os = "watchos"
        ))]
        {
            fsetxattr(
                fd,
                name.as_ptr(),
                value.as_ptr() as *const std::ffi::c_void,
                value.len(),
                0,
                0,
            )
        }
    }
}

/// errno is ENOTSUP/EOPNOTSUPP: the filesystem has no xattr
/// support, so there is nothing to preserve.
#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "tvos",
    target_os = "watchos"
))]
fn errno_is_enotsup(err: &std::io::Error) -> bool {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        err.raw_os_error() == Some(95)
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos"
    ))]
    {
        err.raw_os_error() == Some(45)
    }
}

/// errno is ENODATA/ENOATTR: the attribute vanished between
/// listing and reading, so there is nothing left to copy.
#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "tvos",
    target_os = "watchos"
))]
fn errno_is_enodata(err: &std::io::Error) -> bool {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        err.raw_os_error() == Some(61)
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos"
    ))]
    {
        err.raw_os_error() == Some(93)
    }
}

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "tvos",
    target_os = "watchos"
))]
fn capture_xattrs(path: &Path) -> std::io::Result<Vec<(Vec<u8>, Vec<u8>)>> {
    use std::os::unix::ffi::OsStrExt;
    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "path contains a NUL byte")
    })?;
    // List names, retrying if the list grows between the
    // size query and the fill (ERANGE = 34 on both).
    let mut name_list: Vec<u8> = Vec::new();
    let mut listed: Option<usize> = None;
    for _ in 0..4 {
        let needed = raw_listxattr(&c_path, std::ptr::null_mut(), 0);
        if needed < 0 {
            let err = std::io::Error::last_os_error();
            if errno_is_enotsup(&err) {
                return Ok(Vec::new());
            }
            return Err(std::io::Error::new(
                err.kind(),
                format!("cannot list extended attributes to preserve them: {err}"),
            ));
        }
        if needed == 0 {
            return Ok(Vec::new());
        }
        if needed as usize > MAX_XATTR_NAME_LIST_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "too many extended attributes to preserve; refusing to save and drop them",
            ));
        }
        name_list = vec![0u8; needed as usize];
        let got = raw_listxattr(&c_path, name_list.as_mut_ptr(), name_list.len());
        if got < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(34) {
                continue;
            }
            if errno_is_enotsup(&err) {
                return Ok(Vec::new());
            }
            return Err(std::io::Error::new(
                err.kind(),
                format!("cannot list extended attributes to preserve them: {err}"),
            ));
        }
        listed = Some(got as usize);
        break;
    }
    // A list that shrank to empty between query and fill is
    // simply empty; only exhausting the retries is an error.
    let Some(listed) = listed else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "extended attribute list kept changing; refusing to save",
        ));
    };
    let names: Vec<&[u8]> = name_list[..listed]
        .split(|&b| b == 0)
        .filter(|name| !name.is_empty() && xattr_name_preserved(name))
        .collect();
    if names.len() > MAX_PRESERVED_XATTRS {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "too many extended attributes to preserve; refusing to save and drop them",
        ));
    }
    let mut out: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(names.len());
    let mut total_bytes = 0usize;
    'names: for name in names {
        // Names came from a NUL-separated list, so no
        // interior NUL is possible.
        let c_name = std::ffi::CString::new(name).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid xattr name")
        })?;
        for _ in 0..4 {
            let needed = raw_getxattr(&c_path, &c_name, std::ptr::null_mut(), 0);
            if needed < 0 {
                let err = std::io::Error::last_os_error();
                if errno_is_enodata(&err) {
                    continue 'names;
                }
                return Err(std::io::Error::new(
                    err.kind(),
                    format!(
                        "cannot read extended attribute {} to preserve it: {err}",
                        display_xattr_name(name)
                    ),
                ));
            }
            if needed as usize > MAX_PRESERVED_XATTR_BYTES - total_bytes {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "extended attributes too large to preserve; refusing to save and drop them",
                ));
            }
            let mut value = vec![0u8; needed as usize];
            let got = raw_getxattr(&c_path, &c_name, value.as_mut_ptr(), value.len());
            if got < 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(34) {
                    continue;
                }
                if errno_is_enodata(&err) {
                    continue 'names;
                }
                return Err(std::io::Error::new(
                    err.kind(),
                    format!(
                        "cannot read extended attribute {} to preserve it: {err}",
                        display_xattr_name(name)
                    ),
                ));
            }
            value.truncate(got as usize);
            total_bytes += value.len();
            out.push((name.to_vec(), value));
            continue 'names;
        }
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "extended attribute kept changing; refusing to save",
        ));
    }
    Ok(out)
}

/// Other Unix platforms: no xattr copy (see module note).
#[cfg(all(
    unix,
    not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos"
    ))
))]
fn capture_xattrs(_path: &Path) -> std::io::Result<Vec<(Vec<u8>, Vec<u8>)>> {
    Ok(Vec::new())
}

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "tvos",
    target_os = "watchos"
))]
fn display_xattr_name(name: &[u8]) -> String {
    String::from_utf8_lossy(name)
        .chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "tvos",
    target_os = "watchos"
))]
fn apply_xattrs(file: &std::fs::File, xattrs: &[(Vec<u8>, Vec<u8>)]) -> std::io::Result<()> {
    use std::os::unix::io::AsRawFd;
    for (name, value) in xattrs {
        let c_name = std::ffi::CString::new(name.as_slice()).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid xattr name")
        })?;
        let rc = raw_fsetxattr(file.as_raw_fd(), &c_name, value);
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            return Err(std::io::Error::new(
                err.kind(),
                format!(
                    "cannot restore extended attribute {} ({err}); refusing to save and drop it",
                    display_xattr_name(name)
                ),
            ));
        }
    }
    Ok(())
}

/// Other Unix platforms: nothing was captured.
#[cfg(all(
    unix,
    not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos"
    ))
))]
fn apply_xattrs(_file: &std::fs::File, _xattrs: &[(Vec<u8>, Vec<u8>)]) -> std::io::Result<()> {
    Ok(())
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

    #[cfg(target_os = "linux")]
    #[test]
    fn proof24_xattrs_and_posix_acl_survive_save() {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::PermissionsExt;
        // Rename swaps inodes: user xattrs and the POSIX ACL
        // must be carried to the replacement, with the mode.
        let d = dir("xattr-acl");
        let f = d.join("a.txt");
        std::fs::write(&f, b"old").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o640)).unwrap();
        let c_path = std::ffi::CString::new(f.as_os_str().as_bytes()).unwrap();
        let set = |name: &str, value: &[u8]| -> bool {
            let c_name = std::ffi::CString::new(name).unwrap();
            // SAFETY: valid C strings and value slice.
            unsafe {
                setxattr(
                    c_path.as_ptr(),
                    c_name.as_ptr(),
                    value.as_ptr() as *const std::ffi::c_void,
                    value.len(),
                    0,
                ) == 0
            }
        };
        // posix_acl_xattr: version 2, then (tag, perm, id)
        // entries: user_obj rw-, named user 1000 r--,
        // group_obj r--, mask r--, other ---.
        let mut acl = 2u32.to_le_bytes().to_vec();
        for (tag, perm, id) in [
            (1u16, 6u16, u32::MAX),
            (2, 4, 1000),
            (4, 4, u32::MAX),
            (16, 4, u32::MAX),
            (32, 0, u32::MAX),
        ] {
            acl.extend(tag.to_le_bytes());
            acl.extend(perm.to_le_bytes());
            acl.extend(id.to_le_bytes());
        }
        if !set("user.crabby", b"keep")
            || !set("user.empty", b"")
            || !set("system.posix_acl_access", &acl)
        {
            // Filesystem without xattr/ACL support: nothing
            // to preserve, nothing to assert.
            let _ = std::fs::remove_dir_all(&d);
            return;
        }
        write_atomic(&f, b"new").unwrap();
        assert_eq!(std::fs::read(&f).unwrap(), b"new");
        let mode = std::fs::metadata(&f).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o640);
        let carried = capture_xattrs(&f).unwrap();
        assert!(carried.contains(&(b"user.crabby".to_vec(), b"keep".to_vec())));
        assert!(carried.contains(&(b"user.empty".to_vec(), Vec::new())));
        assert!(
            carried.contains(&(b"system.posix_acl_access".to_vec(), acl)),
            "ACL not carried: {carried:?}"
        );
        let _ = std::fs::remove_dir_all(&d);

        extern "C" {
            fn setxattr(
                path: *const std::ffi::c_char,
                name: *const std::ffi::c_char,
                value: *const std::ffi::c_void,
                size: usize,
                flags: i32,
            ) -> i32;
        }
    }
}
