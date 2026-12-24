//! Bounded reads and atomic, symlink-refusing writes for files
//! the viewer touches in untrusted folders (photo sidecars) and
//! its own prefs/recents. A planted symlink at a sidecar path
//! must never be followed/truncated; oversized inputs are
//! refused whole, never partially applied or clobbered.
//!
//! Leap-4: capped reads open `O_NONBLOCK` (a FIFO swapped in
//! after any metadata check cannot block the viewer) and sidecar
//! reads add `O_NOFOLLOW`, with an fstat regular-file re-check on
//! the opened handle. User-chosen image/prefs paths still follow
//! symlinks (a symlinked photo or dotfiles-managed prefs file is
//! legitimate), but must resolve to a regular file. Writes refuse
//! contents past the load cap, so a save can never persist a file
//! the next load would reject whole.

use std::fs::OpenOptions;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// Image file cap, matching Archive's 512 MiB. This bounds
/// resident bytes only; decoder pixel caps (render/viewer)
/// are what stop small crafted headers.
pub const MAX_IMAGE_BYTES: u64 = 512 * 1024 * 1024;
pub const MAX_LIBRARY_SIDECAR_BYTES: u64 = 4 * 1024 * 1024;
pub const MAX_EDIT_SIDECAR_BYTES: u64 = 64 * 1024;
pub const MAX_PREFS_BYTES: u64 = 64 * 1024;

/// Path text for error messages: filesystem-controlled
/// names must not inject control/bidi bytes into logs or
/// panels through an error string.
pub(crate) fn display_sanitized(path: &Path) -> String {
    path.display()
        .to_string()
        .chars()
        .filter(|c| {
            !c.is_control()
                && !matches!(c, '\u{61C}' | '\u{200b}' | '\u{2060}' | '\u{00ad}' | '\u{200E}' | '\u{200F}' | '\u{2028}' | '\u{2029}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}')
        })
        .take(512)
        .collect()
}

fn too_large(what: &str, cap: u64) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("{what} exceeds {cap}-byte cap"),
    )
}

/// Open a regular file without a metadata/open race: on Unix
/// `O_NONBLOCK` makes opening a swapped-in FIFO return instead
/// of blocking, `O_NOFOLLOW` (when `follow` is false) refuses a
/// swapped-in symlink at open time, and the opened handle is
/// re-checked with fstat. Harmless for regular files.
fn open_regular(path: &Path, follow: bool, what: &str) -> io::Result<std::fs::File> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NONBLOCK | O_NOFOLLOW values differ by OS family.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let (nonblock, nofollow) = (0o4000, 0o400000);
        #[cfg(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "netbsd",
            target_os = "openbsd"
        ))]
        let (nonblock, nofollow) = (0x0004, 0x0100);
        #[cfg(not(any(
            target_os = "linux",
            target_os = "android",
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "netbsd",
            target_os = "openbsd"
        )))]
        let (nonblock, nofollow) = (0, 0);
        opts.custom_flags(if follow {
            nonblock
        } else {
            nonblock | nofollow
        });
    }
    #[cfg(not(unix))]
    let _ = follow;
    let file = opts.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{what} {} is not a regular file", display_sanitized(path)),
        ));
    }
    Ok(file)
}

fn read_capped(path: &Path, cap: u64, what: &str, follow: bool) -> io::Result<Vec<u8>> {
    let file = open_regular(path, follow, what)?;
    // fstat on the opened handle (no path race): refuse oversized
    // before allocating, then take(cap+1) so a growing file
    // cannot bypass the cap either.
    if file.metadata()?.len() > cap {
        return Err(too_large(what, cap));
    }
    let mut buf = Vec::new();
    file.take(cap.saturating_add(1)).read_to_end(&mut buf)?;
    if buf.len() as u64 > cap {
        return Err(too_large(what, cap));
    }
    Ok(buf)
}

/// Read at most `cap` bytes; refuse (named error) if the file
/// is larger or not a regular file. Symlinks are followed:
/// use for user-chosen paths (photos, own prefs).
pub fn read_bounded(path: &Path, cap: u64, what: &str) -> io::Result<Vec<u8>> {
    read_capped(path, cap, what, true)
}

/// Like [`read_bounded`] but a symlink at `path` is refused:
/// use for sidecars in untrusted photo folders, where a planted
/// link must not redirect the read.
pub fn read_bounded_nofollow(path: &Path, cap: u64, what: &str) -> io::Result<Vec<u8>> {
    read_capped(path, cap, what, false)
}

/// Read up to `cap` bytes of a regular file (header prefixes);
/// a larger file is truncated, not refused. Non-regular files
/// (FIFO/device/dir) are refused without blocking.
pub fn read_prefix_bounded(path: &Path, cap: u64, what: &str) -> io::Result<Vec<u8>> {
    let file = open_regular(path, true, what)?;
    let mut buf = Vec::new();
    file.take(cap).read_to_end(&mut buf)?;
    Ok(buf)
}

pub fn read_text_bounded(path: &Path, cap: u64, what: &str) -> io::Result<String> {
    let bytes = read_bounded(path, cap, what)?;
    String::from_utf8(bytes).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

pub fn read_text_bounded_nofollow(path: &Path, cap: u64, what: &str) -> io::Result<String> {
    let bytes = read_bounded_nofollow(path, cap, what)?;
    String::from_utf8(bytes).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// `~/.config/crabby/<file>` for the viewer's own state files.
/// An empty (or unset) HOME yields `None`: a relative path would
/// scatter prefs/recents/settings into whatever directory the
/// app happened to be launched from (Leap-2 review; prefs had
/// the guard, recents/slideshow did not).
pub fn home_config_path(file: &str) -> Option<PathBuf> {
    home_config_path_from(std::env::var_os("HOME"), file)
}

fn home_config_path_from(home: Option<std::ffi::OsString>, file: &str) -> Option<PathBuf> {
    let home = home.filter(|h| !h.is_empty())?;
    // Relative HOME scatters config under the launch CWD,
    // the same failure empty HOME was refused for.
    if !Path::new(&home).is_absolute() {
        return None;
    }
    // `file` must be a bare file name: a separator or `..`
    // would escape the config directory entirely.
    if file.is_empty()
        || file.contains('/')
        || file.contains('\\')
        || file == "."
        || file == ".."
        || file.chars().any(|c| {
            c.is_control()
                || matches!(c, '\u{61C}' | '\u{200b}' | '\u{2060}' | '\u{00ad}' | '\u{200E}' | '\u{200F}' | '\u{2028}' | '\u{2029}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}')
        })
    {
        return None;
    }
    Some(PathBuf::from(home).join(".config/crabby").join(file))
}

/// Copy extended attributes from `from` to `to` (the temp
/// about to be renamed over it). Any failure refuses the
/// save: silently dropping xattrs/ACLs while reporting
/// success was the false-ready shape. Linux and macOS
/// listxattr/getxattr/setxattr via libc symbols directly
/// (no new dependency); other platforms have no xattr
/// surface wired and keep the previous behaviour.
#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
fn copy_xattrs(from: &Path, to: &Path, what: &str) -> io::Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    extern "C" {
        fn listxattr(path: *const u8, list: *mut u8, size: usize) -> isize;
        fn getxattr(path: *const u8, name: *const u8, value: *mut u8, size: usize) -> isize;
        fn setxattr(
            path: *const u8,
            name: *const u8,
            value: *const u8,
            size: usize,
            flags: i32,
        ) -> i32;
    }
    #[cfg(target_os = "macos")]
    extern "C" {
        fn listxattr(path: *const u8, list: *mut u8, size: usize, options: i32) -> isize;
        fn getxattr(
            path: *const u8,
            name: *const u8,
            value: *mut u8,
            size: usize,
            position: u32,
            options: i32,
        ) -> isize;
        fn setxattr(
            path: *const u8,
            name: *const u8,
            value: *const u8,
            size: usize,
            position: u32,
            options: i32,
        ) -> i32;
    }
    let cfrom = CString::new(from.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL"))?;
    let cto = CString::new(to.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL"))?;
    let list_len = unsafe {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            listxattr(cfrom.as_ptr() as *const u8, std::ptr::null_mut(), 0)
        }
        #[cfg(target_os = "macos")]
        {
            listxattr(cfrom.as_ptr() as *const u8, std::ptr::null_mut(), 0, 0)
        }
    };
    if list_len < 0 {
        // ENOTSUP and friends: the filesystem has no xattr
        // surface, so nothing can be lost.
        let err = io::Error::last_os_error();
        if matches!(err.raw_os_error(), Some(95) | Some(45) | Some(93)) {
            return Ok(());
        }
        return Err(err);
    }
    if list_len == 0 {
        return Ok(());
    }
    if list_len > 64 * 1024 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{what}: refusing to replace file with an oversized xattr name list"),
        ));
    }
    let mut names = vec![0u8; list_len as usize];
    let got = unsafe {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            listxattr(cfrom.as_ptr() as *const u8, names.as_mut_ptr(), names.len())
        }
        #[cfg(target_os = "macos")]
        {
            listxattr(
                cfrom.as_ptr() as *const u8,
                names.as_mut_ptr(),
                names.len(),
                0,
            )
        }
    };
    if got < 0 {
        return Err(io::Error::last_os_error());
    }
    names.truncate(got as usize);
    for name in names.split(|&b| b == 0).filter(|n| !n.is_empty()) {
        let cname = CString::new(name)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "xattr name contains NUL"))?;
        let value_len = unsafe {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            {
                getxattr(
                    cfrom.as_ptr() as *const u8,
                    cname.as_ptr() as *const u8,
                    std::ptr::null_mut(),
                    0,
                )
            }
            #[cfg(target_os = "macos")]
            {
                getxattr(
                    cfrom.as_ptr() as *const u8,
                    cname.as_ptr() as *const u8,
                    std::ptr::null_mut(),
                    0,
                    0,
                    0,
                )
            }
        };
        if value_len < 0 {
            return Err(io::Error::last_os_error());
        }
        if value_len > 1024 * 1024 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{what}: refusing to replace file with an oversized xattr value"),
            ));
        }
        let mut value = vec![0u8; value_len as usize];
        let got = unsafe {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            {
                getxattr(
                    cfrom.as_ptr() as *const u8,
                    cname.as_ptr() as *const u8,
                    value.as_mut_ptr(),
                    value.len(),
                )
            }
            #[cfg(target_os = "macos")]
            {
                getxattr(
                    cfrom.as_ptr() as *const u8,
                    cname.as_ptr() as *const u8,
                    value.as_mut_ptr(),
                    value.len(),
                    0,
                    0,
                )
            }
        };
        if got < 0 {
            return Err(io::Error::last_os_error());
        }
        value.truncate(got as usize);
        let rc = unsafe {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            {
                setxattr(
                    cto.as_ptr() as *const u8,
                    cname.as_ptr() as *const u8,
                    value.as_ptr(),
                    value.len(),
                    0,
                )
            }
            #[cfg(target_os = "macos")]
            {
                setxattr(
                    cto.as_ptr() as *const u8,
                    cname.as_ptr() as *const u8,
                    value.as_ptr(),
                    value.len(),
                    0,
                    0,
                )
            }
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
fn copy_xattrs(_from: &Path, _to: &Path, _what: &str) -> io::Result<()> {
    Ok(())
}

/// Atomic private write: refuse a symlink at `path` (planted
/// in an untrusted photo folder), refuse to clobber an
/// existing file larger than `max_existing` (oversized/corrupt
/// originals are preserved), else temp `create_new` 0600 on
/// Unix in the same directory + fsync + rename + dir fsync.
/// Rename replaces the directory entry itself, never follows
/// a link.
pub fn write_atomic_private(
    path: &Path,
    contents: &[u8],
    max_existing: u64,
    what: &str,
) -> io::Result<()> {
    // Save-refuses-unloadable: never persist contents the
    // bounded load would reject whole on next launch.
    if contents.len() as u64 > max_existing {
        return Err(too_large(
            &format!("{what}: refusing to save unloadable contents; it"),
            max_existing,
        ));
    }
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "{what}: refusing to write through symlink {}",
                    display_sanitized(path)
                ),
            ));
        }
        if !meta.is_file() {
            // A directory/FIFO/device at the target is not ours
            // to replace: rename would silently destroy the
            // directory entry (a planted FIFO sidecar included).
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "{what}: refusing to replace non-regular file {}",
                    display_sanitized(path)
                ),
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            if meta.permissions().mode() & 0o222 == 0 {
                // A read-only target is a deliberate
                // state: rename would silently replace it
                // (directory write permission is all rename
                // needs) while save reports success.
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "{what}: refusing to replace read-only file {}",
                        display_sanitized(path)
                    ),
                ));
            }
            if meta.nlink() > 1 {
                // Rename would silently break the hardlink:
                // the other name keeps stale contents while
                // save reports success.
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "{what}: refusing to replace hardlinked file {}",
                        display_sanitized(path)
                    ),
                ));
            }
        }
        if meta.len() > max_existing {
            return Err(too_large(
                &format!("{what}: existing file not clobbered; it"),
                max_existing,
            ));
        }
    }
    let dir: PathBuf = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));
    // Fixed short temp name: embedding the target name
    // pushed a valid 255-byte sidecar name past the
    // component limit, so it could never be saved.
    // Preserve an existing file's permission bits
    // (special bits included): the temp is created 0600,
    // and renaming it over a 0644 sidecar silently
    // tightened access for other readers, or dropped a
    // setuid/setgid bit outright. New files stay 0600.
    // Ownership/xattrs do not survive a rename of a fresh
    // temp: xattrs are copied onto the temp before rename
    // (failure refuses the save, original intact), and an
    // owner change refuses outright.
    #[cfg(unix)]
    let existing_mode = std::fs::symlink_metadata(path).ok().and_then(|meta| {
        use std::os::unix::fs::PermissionsExt;
        meta.is_file().then(|| meta.permissions().mode() & 0o7777)
    });
    let mut last_err = None;
    for _ in 0..16 {
        let n = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp = dir.join(format!(".crabby-tmp-{}-{n}", std::process::id()));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&tmp) {
            Ok(mut file) => {
                let result = (|| -> io::Result<()> {
                    file.write_all(contents)?;
                    #[cfg(unix)]
                    if let Some(mode) = existing_mode {
                        use std::os::unix::fs::PermissionsExt;
                        file.set_permissions(std::fs::Permissions::from_mode(mode))?;
                    }
                    #[cfg(unix)]
                    if existing_mode.is_some() {
                        // Owner must not change silently: the
                        // temp is owned by us, so replacing a
                        // file owned by someone else (writable
                        // via group/other) would transfer it.
                        use std::os::unix::fs::MetadataExt;
                        let old = std::fs::symlink_metadata(path)?;
                        let new = file.metadata()?;
                        if old.uid() != new.uid() || old.gid() != new.gid() {
                            return Err(io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                format!(
                                    "{what}: refusing to replace file owned by {}:{} (save would change ownership)",
                                    old.uid(),
                                    old.gid()
                                ),
                            ));
                        }
                        copy_xattrs(path, &tmp, what)?;
                    }
                    file.sync_all()?;
                    drop(file);
                    std::fs::rename(&tmp, path)?;
                    // Durability: a directory fsync failure
                    // after rename means the new name may
                    // not survive a crash; reporting Ok
                    // was a false durability claim. (The
                    // rename already happened, so a caller
                    // retry is idempotent.)
                    #[cfg(unix)]
                    {
                        std::fs::File::open(&dir)?.sync_all()?;
                    }
                    Ok(())
                })();
                if result.is_err() {
                    let _ = std::fs::remove_file(&tmp);
                }
                return result;
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                last_err = Some(e);
                continue;
            }
            Err(e) => return Err(e),
        }
    }
    Err(last_err.unwrap_or_else(|| io::Error::new(io::ErrorKind::AlreadyExists, "temp name clash")))
}

/// Sidecar write (`.crabby-library` / `.crabby-duplicates`):
/// atomic, symlink-refusing; an existing oversized sidecar
/// (> library cap) is not clobbered, and oversized new contents
/// are refused rather than persisted unloadable.
pub fn write_sidecar_atomic(path: &Path, text: &str) -> io::Result<()> {
    write_atomic_private(path, text.as_bytes(), MAX_LIBRARY_SIDECAR_BYTES, "sidecar")
}

/// Edit-sidecar write: same, with the tighter 64 KiB bound the
/// edit-sidecar load enforces.
pub fn write_edit_sidecar_atomic(path: &Path, text: &str) -> io::Result<()> {
    write_atomic_private(
        path,
        text.as_bytes(),
        MAX_EDIT_SIDECAR_BYTES,
        "edit sidecar",
    )
}

/// Prefs/recents/settings write: same, with the 64 KiB
/// no-clobber bound matching the bounded load. Unlike
/// sidecars in untrusted folders, the user's own config
/// path may legitimately be a dotfiles symlink: it loaded
/// through the link but could never save, silently. Resolve
/// the link and write atomically over its target (the link
/// itself is preserved; a target swapped for a symlink or
/// non-regular file is still refused by the atomic write).
pub fn write_prefs_atomic(path: &Path, text: &str) -> io::Result<()> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            // Dangling dotfiles link (target not created
            // yet): canonicalize fails and prefs could
            // never save. Resolve the link text against
            // its parent and write the target into being;
            // write_atomic_private still refuses a target
            // that is itself a symlink/non-regular. A
            // chain of dangling links resolves hop by hop
            // (bounded, so a loop errors instead of
            // spinning); every link is preserved.
            let mut target = path.to_path_buf();
            for _ in 0..16 {
                match std::fs::symlink_metadata(&target) {
                    Ok(meta) if meta.file_type().is_symlink() => {
                        if let Ok(resolved) = std::fs::canonicalize(&target) {
                            target = resolved;
                            break;
                        }
                        let link = std::fs::read_link(&target)?;
                        target = if link.is_absolute() {
                            link
                        } else {
                            target
                                .parent()
                                .filter(|p| !p.as_os_str().is_empty())
                                .map(|p| p.join(&link))
                                .unwrap_or(link)
                        };
                    }
                    _ => break,
                }
            }
            // The resolved target may sit in a directory
            // that does not exist yet (dangling link into
            // a new dotfiles subdir): create it, as save()
            // does for the link's own parent, or the temp
            // file can never be created and prefs can
            // never save. The link itself is preserved.
            if let Some(parent) = target.parent().filter(|p| !p.as_os_str().is_empty()) {
                std::fs::create_dir_all(parent)?;
            }
            return write_atomic_private(&target, text.as_bytes(), MAX_PREFS_BYTES, "prefs");
        }
    }
    write_atomic_private(path, text.as_bytes(), MAX_PREFS_BYTES, "prefs")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "crabby-safeio-{tag}-{}-{}",
            std::process::id(),
            TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn home_config_path_rejects_empty_home() {
        assert_eq!(home_config_path_from(None, "x.txt"), None);
        assert_eq!(
            home_config_path_from(Some(std::ffi::OsString::new()), "x.txt"),
            None
        );
        assert_eq!(
            home_config_path_from(Some("/home/u".into()), "x.txt"),
            Some(PathBuf::from("/home/u/.config/crabby/x.txt"))
        );
    }

    #[test]
    fn bounded_read_refuses_oversized() {
        let dir = temp_dir("read");
        let p = dir.join("big.bin");
        std::fs::write(&p, vec![7u8; 100]).unwrap();
        assert_eq!(read_bounded(&p, 100, "image").unwrap().len(), 100);
        let err = read_bounded(&p, 99, "image").unwrap_err();
        assert!(err.to_string().contains("exceeds 99-byte cap"), "{err}");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn atomic_write_round_trip_and_no_clobber_oversized() {
        let dir = temp_dir("write");
        let p = dir.join("prefs.txt");
        write_prefs_atomic(&p, "a=1\n").unwrap();
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "a=1\n");
        write_prefs_atomic(&p, "a=2\n").unwrap();
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "a=2\n");
        // Oversized existing file is preserved, not clobbered.
        let big = vec![b'x'; (MAX_PREFS_BYTES + 1) as usize];
        std::fs::write(&p, &big).unwrap();
        assert!(write_prefs_atomic(&p, "a=3\n").is_err());
        assert_eq!(std::fs::read(&p).unwrap(), big);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let p2 = dir.join("mode.txt");
            write_prefs_atomic(&p2, "x").unwrap();
            let mode = std::fs::metadata(&p2).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    #[cfg(unix)]
    #[test]
    fn planted_symlink_target_unchanged() {
        let dir = temp_dir("link");
        let target = dir.join("victim.txt");
        std::fs::write(&target, "precious").unwrap();
        let sidecar = dir.join("photo.jpg.crabbyedit");
        std::os::unix::fs::symlink(&target, &sidecar).unwrap();
        let err = write_sidecar_atomic(&sidecar, "crabby-edit 1\n").unwrap_err();
        assert!(err.to_string().contains("symlink"), "{err}");
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "precious");
        // Library sidecar name likewise.
        let lib = dir.join(".crabby-library");
        std::os::unix::fs::symlink(&target, &lib).unwrap();
        assert!(write_sidecar_atomic(&lib, "x").is_err());
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "precious");
        std::fs::remove_dir_all(&dir).ok();
    }
    #[test]
    fn atomic_write_refuses_directory_target() {
        let dir = temp_dir("dirtarget");
        let target = dir.join("prefs.txt");
        std::fs::create_dir_all(&target).unwrap();
        assert!(write_prefs_atomic(&target, "a=1\n").is_err());
        assert!(target.is_dir(), "directory entry preserved");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn save_refuses_unloadable_contents() {
        let dir = temp_dir("unloadable");
        let p = dir.join("prefs.txt");
        write_prefs_atomic(&p, "a=1\n").unwrap();
        let big = "x".repeat((MAX_PREFS_BYTES + 1) as usize);
        assert!(write_prefs_atomic(&p, &big).is_err());
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "a=1\n");
        let edit = dir.join("photo.jpg.crabbyedit");
        let big_edit = "x".repeat((MAX_EDIT_SIDECAR_BYTES + 1) as usize);
        assert!(write_edit_sidecar_atomic(&edit, &big_edit).is_err());
        assert!(!edit.exists());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[cfg(unix)]
    #[test]
    fn nofollow_read_refuses_symlink_and_fifo() {
        let dir = temp_dir("nofollow");
        let target = dir.join("victim.txt");
        std::fs::write(&target, "precious").unwrap();
        let link = dir.join("photo.jpg.crabbyedit");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(read_text_bounded_nofollow(&link, MAX_EDIT_SIDECAR_BYTES, "edit sidecar").is_err());
        // The follow variant (user-chosen path) still reads it.
        assert_eq!(
            read_text_bounded(&link, MAX_EDIT_SIDECAR_BYTES, "edit sidecar").unwrap(),
            "precious"
        );
        // A FIFO must be refused, never block the open.
        let fifo = dir.join("pipe.png");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(status.success());
        assert!(read_bounded(&fifo, MAX_IMAGE_BYTES, "image file").is_err());
        assert!(read_prefix_bounded(&fifo, 1024, "image file").is_err());
        // Directory likewise.
        assert!(read_bounded(&dir, MAX_IMAGE_BYTES, "image file").is_err());
        std::fs::remove_dir_all(&dir).ok();
    }
}

#[cfg(test)]
mod chunk4_tests {
    use super::*;

    #[test]
    fn home_config_path_rejects_traversal() {
        let home = Some(std::ffi::OsString::from("/home/u"));
        assert_eq!(home_config_path_from(home.clone(), "../evil"), None);
        assert_eq!(home_config_path_from(home.clone(), "sub/evil"), None);
        assert_eq!(home_config_path_from(home.clone(), ".."), None);
        assert!(home_config_path_from(home, "prefs.txt").is_some());
    }
}
