//! Guest install-probe token marker writer (Leap 6).
//!
//! The guest half lives in `crabby-boot-smoke`
//! (`crabby.installprobe=verify`): after an install-to-disk
//! run, the guest verifies it booted the installed system and
//! that `/var/lib/crabby/install-probe-token` contains the
//! harness token. This module is the writer side: it places
//! that marker into a mounted target root, fail-closed.
//!
//! Refusals (nothing is written): bad token charset, target
//! root missing/not a directory/symlink, target root is the
//! running root `/`, no `etc/os-release` with `ID=crabby`
//! (not an installed Crabby root), or any symlink component
//! in `var/lib/crabby` inside the target (traversal guard).

use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

pub const MARKER_REL: &str = "var/lib/crabby/install-probe-token";

pub fn valid_token(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= 128
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

#[cfg(unix)]
#[cfg(target_os = "linux")]
const O_NOFOLLOW_NONBLOCK: i32 = 0o400000 | 0o4000;
#[cfg(unix)]
#[cfg(target_os = "macos")]
const O_NOFOLLOW_NONBLOCK: i32 = 0x0100 | 0x0004;
#[cfg(unix)]
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
const O_NOFOLLOW_NONBLOCK: i32 = 0x0004;

/// Open without following a final-component symlink and
/// without blocking on a fifo swapped in after a stat check.
fn open_nofollow(path: &Path, write: bool, create: bool) -> std::io::Result<fs::File> {
    let mut opts = fs::OpenOptions::new();
    opts.read(!write).write(write).create(create);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(O_NOFOLLOW_NONBLOCK);
    }
    opts.open(path)
}

/// Exactly one `ID=` assignment, exactly `crabby`, no control
/// characters. Duplicate ID lines are laundering: parsers
/// disagree on first-vs-last wins, so `ID=debian` + `ID=crabby`
/// (in either order) must not validate a foreign root. The
/// spelling must be the canonical line itself: the guest
/// verifier is `grep -qx "ID=crabby"`, so a lenient spelling
/// (` ID=crabby`, `ID =crabby`, trailing space/CR, NBSP) the
/// verifier rejects must not validate here either — the writer
/// would mark a root the verifier then fails.
fn os_release_is_crabby(text: &str) -> bool {
    if text.chars().any(|c| {
        (c.is_control() && !matches!(c, '\n' | '\t'))
            || matches!(c, '\u{00ad}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2064}' | '\u{feff}')
    }) {
        return false;
    }
    let mut seen = 0usize;
    // split('\n'), not lines(): lines() strips a trailing CR,
    // laundering a CRLF `ID=crabby\r` into the canonical line.
    for line in text.split('\n') {
        if let Some((key, _)) = line.trim().split_once('=') {
            if key.trim() == "ID" {
                seen += 1;
                if line != "ID=crabby" {
                    return false;
                }
            }
        }
    }
    seen == 1
}

/// True when the opened file has more than one hard link.
/// Unix reads `nlink`; Windows asks the handle
/// (`GetFileInformationByHandle`), since std metadata does
/// not expose the count there.
fn has_multiple_links(file: &fs::File) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        file.metadata().map(|m| m.nlink() > 1).unwrap_or(true)
    }
    #[cfg(windows)]
    {
        use std::ffi::c_void;
        use std::os::windows::io::AsRawHandle;
        #[repr(C)]
        #[derive(Default)]
        struct ByHandleFileInformation {
            file_attributes: u32,
            creation_time: [u32; 2],
            last_access_time: [u32; 2],
            last_write_time: [u32; 2],
            volume_serial_number: u32,
            file_size_high: u32,
            file_size_low: u32,
            number_of_links: u32,
            file_index_high: u32,
            file_index_low: u32,
        }
        #[link(name = "kernel32")]
        extern "system" {
            fn GetFileInformationByHandle(
                file: *mut c_void,
                information: *mut ByHandleFileInformation,
            ) -> i32;
        }
        let mut info = ByHandleFileInformation::default();
        let ok =
            unsafe { GetFileInformationByHandle(file.as_raw_handle() as *mut c_void, &mut info) };
        ok == 0 || info.number_of_links > 1
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = file;
        false
    }
}

/// Read the canonical os-release through a no-follow handle
/// whose identity matches the stat that was containment-
/// checked, bounded, refusing hard links (a hard-linked host
/// os-release inside a foreign root would validate it).
fn read_os_release(path: &Path) -> Result<String, String> {
    const MAX_OS_RELEASE_BYTES: u64 = 64 * 1024;
    let meta = fs::metadata(path).map_err(|_| "target-root-no-os-release".to_string())?;
    if !meta.is_file() {
        return Err("target-root-no-os-release".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.nlink() > 1 {
            return Err("target-root-not-crabby".into());
        }
    }
    let file =
        open_nofollow(path, false, false).map_err(|_| "target-root-no-os-release".to_string())?;
    let opened = file
        .metadata()
        .map_err(|_| "target-root-no-os-release".to_string())?;
    if !opened.is_file() {
        return Err("target-root-no-os-release".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if opened.dev() != meta.dev() || opened.ino() != meta.ino() {
            return Err("target-root-not-crabby".into());
        }
    }
    if has_multiple_links(&file) {
        return Err("target-root-not-crabby".into());
    }
    let mut bytes = Vec::new();
    file.take(MAX_OS_RELEASE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "target-root-no-os-release".to_string())?;
    if bytes.len() as u64 > MAX_OS_RELEASE_BYTES {
        return Err("target-root-no-os-release".into());
    }
    String::from_utf8(bytes).map_err(|_| "target-root-no-os-release".to_string())
}

/// Create-or-validate one marker directory component,
/// returning an error string in the established vocabulary.
fn ensure_component(child: &Path, logical: &Path) -> Result<(), String> {
    match fs::symlink_metadata(child) {
        Ok(m) if m.file_type().is_symlink() => {
            Err(format!("symlink-component:{}", logical.display()))
        }
        Ok(m) if !m.is_dir() => Err(format!("not-a-directory:{}", logical.display())),
        Ok(_) => Ok(()),
        Err(_) => match fs::create_dir(child) {
            Ok(()) => Ok(()),
            // Lost a creation race: re-validate what appeared
            // instead of trusting or blindly failing.
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                match fs::symlink_metadata(child) {
                    Ok(m) if m.is_dir() && !m.file_type().is_symlink() => Ok(()),
                    Ok(m) if m.file_type().is_symlink() => {
                        Err(format!("symlink-component:{}", logical.display()))
                    }
                    _ => Err(format!("not-a-directory:{}", logical.display())),
                }
            }
            Err(e) => Err(format!("mkdir:{}:{e}", logical.display())),
        },
    }
}

/// Open the marker file (creating it if needed, never
/// truncating here: the caller fstat-checks regular-file and
/// link count before any destructive length change).
#[cfg(target_os = "linux")]
fn open_marker(canon: &Path) -> Result<fs::File, String> {
    use std::os::unix::io::AsRawFd;
    // Directory-fd-relative traversal via /proc/self/fd: each
    // component is opened O_NOFOLLOW|O_DIRECTORY and the next
    // is addressed through that held fd, so swapping a checked
    // component for a symlink afterwards cannot redirect the
    // marker write outside the target root.
    const O_DIRECTORY: i32 = 0o200000;
    let open_dir = |path: &Path| -> Result<fs::File, String> {
        let mut opts = fs::OpenOptions::new();
        opts.read(true);
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(O_NOFOLLOW_NONBLOCK | O_DIRECTORY);
        }
        opts.open(path)
            .map_err(|_| "target-root-not-a-real-directory".to_string())
    };
    let root = open_dir(canon)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let (opened, stated) = (root.metadata(), fs::metadata(canon));
        match (opened, stated) {
            (Ok(a), Ok(b)) if a.dev() == b.dev() && a.ino() == b.ino() && a.is_dir() => {}
            _ => return Err("target-root-not-a-real-directory".into()),
        }
    }
    let mut dirs = vec![root];
    let mut logical = canon.to_path_buf();
    for part in ["var", "lib", "crabby"] {
        logical.push(part);
        let Some(parent) = dirs.last() else {
            return Err("target-root-not-a-real-directory".into());
        };
        let fd = parent.as_raw_fd();
        let child = PathBuf::from(format!("/proc/self/fd/{fd}/{part}"));
        ensure_component(&child, &logical)?;
        let dir = open_dir(&child).map_err(|_| format!("not-a-directory:{}", logical.display()))?;
        dirs.push(dir);
    }
    let Some(parent) = dirs.last() else {
        return Err("target-root-not-a-real-directory".into());
    };
    let fd = parent.as_raw_fd();
    let marker = PathBuf::from(format!("/proc/self/fd/{fd}/install-probe-token"));
    open_nofollow(&marker, true, true).map_err(|_| "marker-not-a-regular-file".to_string())
}

#[cfg(not(target_os = "linux"))]
fn open_marker(canon: &Path) -> Result<fs::File, String> {
    let mut dir = canon.to_path_buf();
    for part in ["var", "lib", "crabby"] {
        dir.push(part);
        ensure_component(&dir, &dir)?;
    }
    open_nofollow(&canon.join(MARKER_REL), true, true)
        .map_err(|_| "marker-not-a-regular-file".to_string())
}

/// Write the probe token marker into `target_root`.
/// Returns the marker path on success.
pub fn write_install_probe_token(target_root: &Path, token: &str) -> Result<PathBuf, String> {
    if !valid_token(token) {
        return Err("bad-token".into());
    }
    let meta = fs::symlink_metadata(target_root).map_err(|_| "target-root-missing".to_string())?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err("target-root-not-a-real-directory".into());
    }
    let canon = target_root
        .canonicalize()
        .map_err(|_| "target-root-missing".to_string())?;
    // Bare root in any spelling ("/", "C:\\", canonical
    // "\\\\?\\C:\\"): no normal component below the root.
    if canon.components().all(|c| {
        matches!(
            c,
            std::path::Component::Prefix(_) | std::path::Component::RootDir
        )
    }) {
        return Err("target-root-is-running-root".into());
    }
    // A bind mount of the running root at another path is the
    // running root however it is spelled: same dev+inode.
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let (Ok(a), Ok(b)) = (fs::metadata(&canon), fs::metadata("/")) {
            if a.dev() == b.dev() && a.ino() == b.ino() {
                return Err("target-root-is-running-root".into());
            }
        }
    }
    // The os-release identity must come from inside the
    // target root: an absolute symlink (or symlinked etc/)
    // to a host file claiming ID=crabby must not validate a
    // foreign root. A relative link staying inside the root
    // (Debian-style ../usr/lib/os-release) still resolves
    // contained and is accepted.
    let os_release_path = canon
        .join("etc/os-release")
        .canonicalize()
        .map_err(|_| "target-root-no-os-release".to_string())?;
    if !os_release_path.starts_with(&canon) {
        return Err("target-root-not-crabby".into());
    }
    let os_release = read_os_release(&os_release_path)?;
    if !os_release_is_crabby(&os_release) {
        return Err("target-root-not-crabby".into());
    }
    // No symlink components below the target root, opened
    // fd-relative on Linux so a post-check swap cannot
    // redirect the write (see open_marker).
    let marker = canon.join(MARKER_REL);
    let mut file = open_marker(&canon)?;
    // Fstat before truncating: a marker hard-linked to another
    // file (or swapped for a fifo/device) refuses with that
    // file's contents still intact. Truncate-at-open destroyed
    // the linked file before any check could run.
    let opened = file
        .metadata()
        .map_err(|_| "marker-not-a-regular-file".to_string())?;
    if !opened.is_file() {
        return Err("marker-not-a-regular-file".into());
    }
    if has_multiple_links(&file) {
        return Err("marker-not-a-regular-file".into());
    }
    // Token marker is root-verifier data: a pre-planted
    // world-writable marker must not stay tamperable after
    // the write (0600 via the held handle, before truncate).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("write-marker:{e}"))?;
    }
    file.set_len(0).map_err(|e| format!("write-marker:{e}"))?;
    file.write_all(format!("{token}\n").as_bytes())
        .map_err(|e| format!("write-marker:{e}"))?;
    file.sync_all().map_err(|e| format!("write-marker:{e}"))?;
    Ok(marker)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::os::unix::fs::symlink;

    fn fixture_root(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "crabby-installprobe-{}-{}",
            std::process::id(),
            name
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("etc")).unwrap();
        fs::write(dir.join("etc/os-release"), "ID=crabby\n").unwrap();
        dir
    }

    #[test]
    fn writes_marker_into_installed_root() {
        let root = fixture_root("ok");
        let marker = write_install_probe_token(&root, "tok-9").unwrap();
        assert_eq!(fs::read_to_string(marker).unwrap(), "tok-9\n");
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn refuses_bad_tokens_and_writes_nothing() {
        let root = fixture_root("badtoken");
        for bad in ["", "has space", "a/b", "../x", "tok;rm"] {
            assert_eq!(
                write_install_probe_token(&root, bad).unwrap_err(),
                "bad-token"
            );
        }
        assert!(!root.join(MARKER_REL).exists());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn refuses_non_crabby_and_missing_roots() {
        let root = fixture_root("notcrabby");
        fs::write(root.join("etc/os-release"), "ID=debian\n").unwrap();
        assert_eq!(
            write_install_probe_token(&root, "tok-1").unwrap_err(),
            "target-root-not-crabby"
        );
        assert_eq!(
            write_install_probe_token(Path::new("/nonexistent-crabby-root"), "tok-1").unwrap_err(),
            "target-root-missing"
        );
        assert_eq!(
            write_install_probe_token(Path::new("/"), "tok-1").unwrap_err(),
            "target-root-is-running-root"
        );
        let _ = fs::remove_dir_all(root);
    }

    #[cfg(unix)]
    #[test]
    fn refuses_symlink_root_and_components() {
        let root = fixture_root("symlink");
        let link = root.with_extension("link");
        let _ = fs::remove_file(&link);
        symlink(&root, &link).unwrap();
        assert_eq!(
            write_install_probe_token(&link, "tok-1").unwrap_err(),
            "target-root-not-a-real-directory"
        );
        fs::create_dir_all(root.join("var/lib")).unwrap();
        symlink("/tmp", root.join("var/lib/crabby")).unwrap();
        assert!(write_install_probe_token(&root, "tok-1")
            .unwrap_err()
            .starts_with("symlink-component:"));
        assert!(!Path::new("/tmp/install-probe-token").exists());
        let _ = fs::remove_file(link);
        let _ = fs::remove_dir_all(root);
    }

    #[cfg(unix)]
    #[test]
    fn refuses_external_os_release_symlink_and_marker_symlink() {
        // Host file claiming ID=crabby outside the root must
        // not validate a foreign target root.
        let root = fixture_root("extlink");
        let outside = root.with_extension("host-os-release");
        fs::write(&outside, "ID=crabby\n").unwrap();
        fs::remove_file(root.join("etc/os-release")).unwrap();
        symlink(&outside, root.join("etc/os-release")).unwrap();
        assert_eq!(
            write_install_probe_token(&root, "tok-1").unwrap_err(),
            "target-root-not-crabby"
        );
        assert!(!root.join(MARKER_REL).exists());
        // Relative link staying inside the root is fine.
        fs::create_dir_all(root.join("usr/lib")).unwrap();
        fs::write(root.join("usr/lib/os-release"), "ID=crabby\n").unwrap();
        fs::remove_file(root.join("etc/os-release")).unwrap();
        symlink("../usr/lib/os-release", root.join("etc/os-release")).unwrap();
        let marker = write_install_probe_token(&root, "tok-2").unwrap();
        // Marker swapped for a symlink refuses, target untouched.
        fs::remove_file(&marker).unwrap();
        symlink(&outside, &marker).unwrap();
        assert_eq!(
            write_install_probe_token(&root, "tok-3").unwrap_err(),
            "marker-not-a-regular-file"
        );
        assert_eq!(fs::read_to_string(&outside).unwrap(), "ID=crabby\n");
        let _ = fs::remove_file(outside);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn refuses_duplicate_or_malformed_id_lines() {
        // Duplicate-key laundering: first-vs-last-wins parsers
        // disagree, so neither order validates the root.
        for (name, content) in [
            ("dup1", "ID=debian\nID=crabby\n"),
            ("dup2", "ID=crabby\nID=debian\n"),
            ("dup3", "ID=crabby\nID=crabby\n"),
            ("quoted", "ID=\"crabby\"\n"),
            ("spaced", "ID= crabby\n"),
            // The guest verifier is `grep -qx "ID=crabby"`:
            // spellings it rejects must not validate here, or
            // the writer marks a root the verifier then fails
            // (false-ready), however a lenient parser reads them.
            ("lead-space", " ID=crabby\n"),
            ("key-space", "ID =crabby\n"),
            ("trail-space", "ID=crabby \n"),
            ("crlf", "ID=crabby\r\n"),
            ("nbsp", "\u{a0}ID=crabby\n"),
            ("ctrl", "ID=crabby\u{0}\n"),
        ] {
            let root = fixture_root(name);
            fs::write(root.join("etc/os-release"), content).unwrap();
            assert_eq!(
                write_install_probe_token(&root, "tok-1").unwrap_err(),
                "target-root-not-crabby",
                "{name}"
            );
            assert!(!root.join(MARKER_REL).exists(), "{name}");
            let _ = fs::remove_dir_all(root);
        }
        assert!(os_release_is_crabby(
            "NAME=Crabby\nID=crabby\nID_LIKE=debian\n"
        ));
    }

    #[test]
    fn refuses_hardlinked_marker_and_os_release_without_touching_them() {
        let root = fixture_root("hardlink");
        let marker = write_install_probe_token(&root, "tok-1").unwrap();
        // Overwriting a longer previous marker truncates cleanly.
        fs::write(&marker, "a-much-longer-previous-token\n").unwrap();
        write_install_probe_token(&root, "tok-2").unwrap();
        assert_eq!(fs::read_to_string(&marker).unwrap(), "tok-2\n");
        // Hard-linked marker: refuse before truncating, so the
        // other name's contents survive byte-identical.
        let outside = root.with_extension("linked-file");
        fs::write(&outside, "precious\n").unwrap();
        fs::remove_file(&marker).unwrap();
        fs::hard_link(&outside, &marker).unwrap();
        assert_eq!(
            write_install_probe_token(&root, "tok-3").unwrap_err(),
            "marker-not-a-regular-file"
        );
        assert_eq!(fs::read_to_string(&outside).unwrap(), "precious\n");
        let _ = fs::remove_file(&outside);
        let _ = fs::remove_dir_all(&root);

        // Hard-linked host os-release inside a foreign root.
        let root = fixture_root("hardlink-os");
        let host = root.with_extension("host-os");
        fs::write(&host, "ID=crabby\n").unwrap();
        fs::remove_file(root.join("etc/os-release")).unwrap();
        fs::hard_link(&host, root.join("etc/os-release")).unwrap();
        assert_eq!(
            write_install_probe_token(&root, "tok-1").unwrap_err(),
            "target-root-not-crabby"
        );
        assert!(!root.join(MARKER_REL).exists());
        let _ = fs::remove_file(&host);
        let _ = fs::remove_dir_all(root);
    }

    #[cfg(unix)]
    #[test]
    fn proof50_marker_tightened_and_format_os_release_refused() {
        use std::os::unix::fs::PermissionsExt;
        let root = fixture_root("proof50perms");
        let marker = write_install_probe_token(&root, "tok-1").unwrap();
        fs::set_permissions(&marker, fs::Permissions::from_mode(0o666)).unwrap();
        write_install_probe_token(&root, "tok-2").unwrap();
        assert_eq!(
            fs::metadata(&marker).unwrap().permissions().mode() & 0o777,
            0o600
        );
        fs::write(
            root.join("etc/os-release"),
            "NAME=Crabby\u{202e}\nID=crabby\n",
        )
        .unwrap();
        assert_eq!(
            write_install_probe_token(&root, "tok-3").unwrap_err(),
            "target-root-not-crabby"
        );
        assert_eq!(fs::read_to_string(&marker).unwrap(), "tok-2\n");
        let _ = fs::remove_dir_all(root);
    }
}
