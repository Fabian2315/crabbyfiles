//! Freedesktop Trash specification implementation.
//!
//! Home trash at `$XDG_DATA_HOME/Trash` (default `~/.local/share/Trash`)
//! with `files/` + `info/` subdirectories; each trashed item gets a
//! `<name>.trashinfo` file recording the percent-encoded original absolute
//! path and deletion date. This interoperates with GNOME/KDE file managers:
//! items trashed here appear in their trash and vice versa.
//!
//! Augments the plain fallback in [`crate::ops`]; new code should use this.

use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::ops::{move_path, unique_destination, ConflictPolicy};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrashItem {
    /// Name inside the trash (unique; may differ from the original name).
    pub name: String,
    /// Where the item lives now (`<trash>/files/<name>`).
    pub trashed_path: PathBuf,
    /// Original absolute path it was deleted from.
    pub original_path: PathBuf,
    /// Deletion timestamp string from the .trashinfo (ISO local time).
    pub deletion_date: String,
    pub is_dir: bool,
}

#[derive(Debug, Clone)]
pub struct Trash {
    root: PathBuf,
}

impl Trash {
    /// Trash rooted at an explicit directory (tests, per-volume trash).
    pub fn at(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// The freedesktop home trash directory.
    pub fn home() -> Self {
        let root = if let Some(xdg) = std::env::var_os("XDG_DATA_HOME") {
            PathBuf::from(xdg).join("Trash")
        } else if let Some(home) = crate::entry::home_dir() {
            home.join(".local").join("share").join("Trash")
        } else {
            PathBuf::from(".local/share/Trash")
        };
        Self { root }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }
    pub(crate) fn files_dir(&self) -> PathBuf {
        self.root.join("files")
    }
    pub(crate) fn info_dir(&self) -> PathBuf {
        self.root.join("info")
    }

    pub(crate) fn ensure_dirs(&self) -> io::Result<()> {
        fs::create_dir_all(self.files_dir())?;
        fs::create_dir_all(self.info_dir())?;
        Ok(())
    }

    /// A trash name is a single bare file name, never a path: a
    /// crafted `../../x` (or `.`/`..`, or a name with a separator)
    /// must not let restore/delete/empty reach outside the trash.
    pub(crate) fn validate_name(name: &str) -> io::Result<()> {
        let path = Path::new(name);
        let ok = !name.is_empty()
            && name != "."
            && name != ".."
            && !name.contains('/')
            && !name.contains('\\')
            && !name.contains('\0')
            && path.file_name().is_some_and(|n| n == name)
            && path.components().count() == 1;
        if ok {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid trash item name: {name:?}"),
            ))
        }
    }

    pub(crate) fn occupied(path: &Path) -> bool {
        // symlink_metadata, not exists(): a broken symlink occupies
        // its name, and writing/moving through it would follow it.
        fs::symlink_metadata(path).is_ok()
    }

    /// Move `path` into the trash. Returns the resulting item.
    pub fn trash(&self, path: &Path) -> io::Result<TrashItem> {
        let original = absolute(path)?;
        if original.parent().is_none() || original.file_name().is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "refusing to trash a filesystem root: {}",
                    original.display()
                ),
            ));
        }
        if fs::symlink_metadata(&original).is_err() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("{} not found", original.display()),
            ));
        }
        self.ensure_dirs()?;
        let base = original
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "item".to_string());
        // Pick a name free in both files/ and info/.
        let mut name = base.clone();
        let mut counter = 1;
        while Self::occupied(&self.files_dir().join(&name))
            || Self::occupied(&self.info_dir().join(format!("{name}.trashinfo")))
        {
            counter += 1;
            name = format!("{base}.{counter}");
        }
        let deletion_date = deletion_date_now();
        // Write info first (spec order), roll back on move failure.
        let info_path = self.info_dir().join(format!("{name}.trashinfo"));
        // Exclusive create, owner-only on Unix: a pre-planted file
        // or symlink at the info path must never be truncated or
        // written through (it records where restore will write).
        {
            let mut opts = fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut info = opts.open(&info_path)?;
            info.write_all(
                format!(
                    "[Trash Info]\nPath={}\nDeletionDate={}\n",
                    percent_encode_path(&original),
                    deletion_date
                )
                .as_bytes(),
            )?;
            info.sync_all()?;
        }
        let dest = self.files_dir().join(&name);
        let cancel = AtomicBool::new(false);
        match move_path(&original, &dest, ConflictPolicy::Fail, &cancel, &mut |_| {}) {
            Ok(Some(_)) => {}
            Ok(None) | Err(_) => {
                let _ = fs::remove_file(&info_path);
                return Err(io::Error::new(
                    io::ErrorKind::Other,
                    "could not move item to trash",
                ));
            }
        }
        let is_dir =
            fs::symlink_metadata(&dest).is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink());
        Ok(TrashItem {
            name,
            trashed_path: dest,
            original_path: original,
            deletion_date,
            is_dir,
        })
    }

    /// All items currently in the trash (from info files).
    pub fn list(&self) -> io::Result<Vec<TrashItem>> {
        let mut items = Vec::new();
        let entries = match fs::read_dir(self.info_dir()) {
            Ok(e) => e,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(items),
            Err(e) => return Err(e),
        };
        for entry in entries.flatten() {
            let file_name = entry.file_name().to_string_lossy().into_owned();
            let Some(name) = file_name.strip_suffix(".trashinfo") else {
                continue;
            };
            if Self::validate_name(name).is_err() {
                continue;
            }
            // Bounded read: a hostile or corrupt multi-GB
            // .trashinfo must not be loaded whole. Real entries
            // are a few hundred bytes; 64 KiB is generous.
            let Ok(mut file) = fs::File::open(entry.path()) else {
                continue;
            };
            let mut bytes = Vec::new();
            if std::io::Read::by_ref(&mut file)
                .take(64 * 1024 + 1)
                .read_to_end(&mut bytes)
                .is_err()
                || bytes.len() > 64 * 1024
            {
                continue;
            }
            let content = String::from_utf8_lossy(&bytes);
            let (mut original, mut date) = (None, String::new());
            for line in content.lines() {
                if let Some(v) = line.strip_prefix("Path=") {
                    original = Some(percent_decode_path(v.trim()));
                } else if let Some(v) = line.strip_prefix("DeletionDate=") {
                    date = v.trim().to_string();
                }
            }
            // Spec: Path is absolute. A relative or root path in
            // a crafted info file would make restore write to a
            // caller-relative (or whole-filesystem) location.
            if let Some(original_path) =
                original.filter(|p| p.is_absolute() && p.file_name().is_some())
            {
                let trashed_path = self.files_dir().join(name);
                items.push(TrashItem {
                    name: name.to_string(),
                    is_dir: fs::symlink_metadata(&trashed_path)
                        .is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink()),
                    trashed_path,
                    original_path,
                    deletion_date: date,
                });
            }
        }
        items.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(items)
    }

    /// Restore an item (by trash name) to its original location.
    /// If something already exists there, restores to a unique sibling name.
    pub fn restore(&self, name: &str) -> io::Result<PathBuf> {
        Self::validate_name(name)?;
        let item = self
            .list()?
            .into_iter()
            .find(|i| i.name == name)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotFound, format!("{name} not in trash"))
            })?;
        if let Some(parent) = item.original_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let dest = if Self::occupied(&item.original_path) {
            unique_destination(&item.original_path)
        } else {
            item.original_path.clone()
        };
        let cancel = AtomicBool::new(false);
        move_path(
            &item.trashed_path,
            &dest,
            ConflictPolicy::Fail,
            &cancel,
            &mut |_| {},
        )
        .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?
        .ok_or_else(|| io::Error::new(io::ErrorKind::Other, "restore skipped"))?;
        let _ = fs::remove_file(self.info_dir().join(format!("{name}.trashinfo")));
        Ok(dest)
    }

    /// Permanently delete one item from the trash.
    pub fn delete_item(&self, name: &str) -> io::Result<()> {
        Self::validate_name(name)?;
        let path = self.files_dir().join(name);
        // symlink_metadata: a symlink to a directory is removed
        // as a link, never recursed into its target.
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => {
                fs::remove_dir_all(&path)?;
            }
            Ok(_) => fs::remove_file(&path)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let _ = fs::remove_file(self.info_dir().join(format!("{name}.trashinfo")));
        Ok(())
    }

    /// Permanently delete everything in the trash. Returns items removed.
    pub fn empty(&self) -> io::Result<usize> {
        let items = self.list()?;
        let count = items.len();
        for item in items {
            self.delete_item(&item.name)?;
        }
        // Sweep orphaned files without info entries too.
        if let Ok(entries) = fs::read_dir(self.files_dir()) {
            for entry in entries.flatten() {
                let p = entry.path();
                match fs::symlink_metadata(&p) {
                    Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => {
                        let _ = fs::remove_dir_all(&p);
                    }
                    Ok(_) => {
                        let _ = fs::remove_file(&p);
                    }
                    Err(_) => {}
                }
            }
        }
        Ok(count)
    }
}

fn absolute(path: &Path) -> io::Result<PathBuf> {
    if path.is_absolute() {
        Ok(path.to_path_buf())
    } else {
        Ok(std::env::current_dir()?.join(path))
    }
}

/// Percent-encode a path per the trash spec (keep `/` and unreserved chars).
pub fn percent_encode_path(path: &Path) -> String {
    let mut out = String::new();
    for &b in path.to_string_lossy().as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

pub fn percent_decode_path(s: &str) -> PathBuf {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    PathBuf::from(String::from_utf8_lossy(&out).into_owned())
}

/// `YYYY-MM-DDTHH:MM:SS` in UTC (spec wants local time; UTC is a valid
/// ISO timestamp and avoids a tz database dependency for now).
fn deletion_date_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    format_datetime(secs)
}

pub fn format_datetime(unix: i64) -> String {
    let days = unix.div_euclid(86_400);
    let tod = unix.rem_euclid(86_400);
    let (h, m, s) = (tod / 3600, (tod % 3600) / 60, tod % 60);
    let date = crate::entry::format_date_utc(unix);
    let _ = days;
    format!("{date}T{h:02}:{m:02}:{s:02}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("crabby-trash-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn trash_list_restore_roundtrip() {
        let base = temp_dir("roundtrip");
        let trash = Trash::at(base.join("Trash"));
        let work = base.join("work");
        fs::create_dir_all(&work).unwrap();
        let file = work.join("my file #1.txt");
        fs::write(&file, b"hello").unwrap();

        let item = trash.trash(&file).unwrap();
        assert!(!file.exists());
        assert!(item.trashed_path.exists());
        // .trashinfo written with percent-encoded path.
        let info = fs::read_to_string(
            base.join("Trash/info")
                .join(format!("{}.trashinfo", item.name)),
        )
        .unwrap();
        assert!(info.contains("[Trash Info]"));
        assert!(info.contains("my%20file%20%231.txt"), "info: {info}");
        assert!(info.contains("DeletionDate="));

        let listed = trash.list().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].original_path, file);

        let restored = trash.restore(&item.name).unwrap();
        assert_eq!(restored, file);
        assert_eq!(fs::read(&file).unwrap(), b"hello");
        assert!(trash.list().unwrap().is_empty());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn trash_name_collisions_and_empty() {
        let base = temp_dir("collide");
        let trash = Trash::at(base.join("Trash"));
        for sub in ["a", "b"] {
            let dir = base.join(sub);
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("same.txt"), sub.as_bytes()).unwrap();
            trash.trash(&dir.join("same.txt")).unwrap();
        }
        let listed = trash.list().unwrap();
        assert_eq!(listed.len(), 2);
        assert_ne!(listed[0].name, listed[1].name);
        assert_eq!(trash.empty().unwrap(), 2);
        assert!(trash.list().unwrap().is_empty());
        assert_eq!(fs::read_dir(base.join("Trash/files")).unwrap().count(), 0);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn trash_directory_and_restore_conflict() {
        let base = temp_dir("dir");
        let trash = Trash::at(base.join("Trash"));
        let dir = base.join("folder");
        fs::create_dir_all(dir.join("inner")).unwrap();
        fs::write(dir.join("inner/x.txt"), b"x").unwrap();
        let item = trash.trash(&dir).unwrap();
        assert!(item.is_dir);
        // Recreate something at the original location; restore must not clobber.
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("keep.txt"), b"keep").unwrap();
        let restored = trash.restore(&item.name).unwrap();
        assert_ne!(restored, dir);
        assert!(restored.join("inner/x.txt").exists());
        assert!(dir.join("keep.txt").exists());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn percent_codec() {
        let p = PathBuf::from("/home/user/My Docs/ünïcode #2.txt");
        let encoded = percent_encode_path(&p);
        assert!(!encoded.contains(' '));
        assert_eq!(percent_decode_path(&encoded), p);
        assert_eq!(format_datetime(0), "1970-01-01T00:00:00");
        assert_eq!(format_datetime(1_700_000_000), "2023-11-14T22:13:20");
    }

    #[test]
    fn delete_and_restore_reject_traversal_names() {
        let base = temp_dir("traversal");
        let trash = Trash::at(base.join("Trash"));
        let victim = base.join("victim.txt");
        fs::write(&victim, b"keep").unwrap();
        for bad in ["../victim.txt", "..", ".", "a/b", "", "a\\b"] {
            assert!(trash.delete_item(bad).is_err(), "{bad:?}");
            assert!(trash.restore(bad).is_err(), "{bad:?}");
        }
        assert_eq!(fs::read(&victim).unwrap(), b"keep");
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn list_skips_crafted_info_entries() {
        let base = temp_dir("crafted");
        let trash = Trash::at(base.join("Trash"));
        fs::create_dir_all(base.join("Trash/info")).unwrap();
        fs::create_dir_all(base.join("Trash/files")).unwrap();
        // Relative original path: restore would be caller-relative.
        fs::write(
            base.join("Trash/info/rel.trashinfo"),
            "[Trash Info]\nPath=relative/x.txt\nDeletionDate=2026-01-01T00:00:00\n",
        )
        .unwrap();
        // Oversized info file: bounded read skips it.
        let big = format!("[Trash Info]\nPath=/tmp/x\n{}", "A".repeat(200_000));
        fs::write(base.join("Trash/info/big.trashinfo"), big).unwrap();
        // One honest entry still lists. The original path
        // must be absolute in the host's spelling: `/tmp/...`
        // is only rooted, not absolute, on Windows.
        #[cfg(not(windows))]
        let ok_path = "/tmp/ok.txt";
        #[cfg(windows)]
        let ok_path = "C:/tmp/ok.txt";
        fs::write(
            base.join("Trash/info/ok.trashinfo"),
            format!("[Trash Info]\nPath={ok_path}\nDeletionDate=2026-01-01T00:00:00\n"),
        )
        .unwrap();
        let listed = trash.list().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].name, "ok");
        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn empty_removes_symlink_not_its_target() {
        let base = temp_dir("emptylink");
        let trash = Trash::at(base.join("Trash"));
        let outside = base.join("outside");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("keep.txt"), b"keep").unwrap();
        fs::create_dir_all(base.join("Trash/files")).unwrap();
        fs::create_dir_all(base.join("Trash/info")).unwrap();
        std::os::unix::fs::symlink(&outside, base.join("Trash/files/link")).unwrap();
        trash.empty().unwrap();
        assert_eq!(fs::read(outside.join("keep.txt")).unwrap(), b"keep");
        assert!(fs::symlink_metadata(base.join("Trash/files/link")).is_err());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn trash_refuses_root() {
        let base = temp_dir("root");
        let trash = Trash::at(base.join("Trash"));
        assert!(trash.trash(Path::new("/")).is_err());
        let _ = fs::remove_dir_all(&base);
    }
}
