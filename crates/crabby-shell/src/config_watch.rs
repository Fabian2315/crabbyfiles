//! Live reload of the shared settings document.
//!
//! `settings.toml` is shared: the explorer, the extension
//! settings modules, agents, and a user with a text editor
//! all write it while the shell runs. Before this module
//! the shell only re-read it after its *own* writes, so an
//! external edit (theme, density, multitasking Alt-Tab
//! prefs, ...) landed on restart and looked ignored.
//!
//! [`ConfigWatcher`] polls the file on the shell's existing
//! loop cadence (no new thread, no OS watcher to leak):
//!
//! - **Content fingerprint, not mtime**: length + FNV-1a
//!   hash of the bytes, so an edit inside one mtime tick
//!   still lands and a touch that changes nothing does not
//!   trigger a reload.
//! - **Debounced**: a new fingerprint must stay stable for
//!   [`CONFIG_DEBOUNCE_MS`] before it is reported, so a
//!   half-written file (editor truncating, then writing)
//!   is never parsed mid-save. Atomic temp+rename writers
//!   (our own) simply look stable immediately after the
//!   quiet period.
//! - **Corrupt is reported once and kept out**: a present
//!   but unparseable/oversized/non-UTF-8 file yields
//!   [`ConfigReload::Corrupt`] once per distinct content;
//!   the shell keeps its current settings and never
//!   overwrites the file. Fixing the file is a new
//!   fingerprint and reloads normally.
//! - **Deleted is not a reset**: [`ConfigReload::Deleted`]
//!   is reported once; live settings stay as they are and
//!   the next save recreates the file. Recreating it (even
//!   with identical content) reloads.
//! - **Deferrable**: while a confirmation dialog is open
//!   the shell polls with `defer = true`; a ready change
//!   waits instead of yanking values out from under the
//!   dialog, then applies on the next undeferred poll.
//!
//! The shell diffs a [`ConfigReload::Changed`] document
//! against live state before announcing it, so the shell's
//! own saves (which change the file but not the values)
//! reload silently. No telemetry; the file is only read.

use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use foundation::Config;

/// How often the shell polls the settings file. Bounded
/// read (see [`MAX_CONFIG_BYTES`]); the file is normally a
/// few KB.
pub const CONFIG_POLL_MS: u64 = 500;
/// Quiet period a new fingerprint must survive before it
/// is reported as a reload.
pub const CONFIG_DEBOUNCE_MS: u64 = 350;
/// Same bound as the checked whole-document loader: a
/// larger file is refused, never partially applied.
pub const MAX_CONFIG_BYTES: u64 = 2 * 1024 * 1024;

/// One debounced external change to the settings file.
#[derive(Debug)]
pub enum ConfigReload {
    /// New parseable document. The shell diffs it against
    /// live state; identical values mean the change was the
    /// shell's own save and apply silently.
    Changed(Config),
    /// Present but unusable (corrupt, oversized, or not
    /// UTF-8). Keep current settings; do not overwrite.
    Corrupt { detail: String },
    /// The file was deleted. Keep current settings; the
    /// next save recreates it.
    Deleted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fingerprint {
    Missing,
    Present {
        len: u64,
        hash: u64,
    },
    /// Present but over the size bound; fingerprinted by
    /// length plus a head/tail hash (never read whole), so
    /// a same-length replacement is distinct content and
    /// re-reports Corrupt (proof20).
    Oversized {
        len: u64,
        hash: u64,
    },
    /// Present but unreadable (directory, FIFO/device,
    /// permission, transient I/O). Distinct from `Missing`:
    /// reporting it as Deleted would be a false "the file
    /// was deleted" for a file that is right there.
    Unreadable,
}

fn fnv1a(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in bytes {
        hash ^= u64::from(*b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

struct Snapshot {
    fingerprint: Fingerprint,
    bytes: Option<Vec<u8>>,
}

fn snapshot(path: &Path) -> Snapshot {
    let unreadable = Snapshot {
        fingerprint: Fingerprint::Unreadable,
        bytes: None,
    };
    // O_NONBLOCK + fstat regular-file check: a FIFO or
    // device planted at the settings path must refuse
    // promptly, never block the shell loop on open/read
    // (a symlink to /dev/zero would otherwise be read in
    // full every poll). Symlinks to regular files (dotfile
    // setups) still work.
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let flags = 0o4000; // O_NONBLOCK
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let flags = 0x0004;
        options.custom_flags(flags);
    }
    let mut file = match options.open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Snapshot {
                fingerprint: Fingerprint::Missing,
                bytes: None,
            }
        }
        Err(_) => return unreadable,
    };
    match file.metadata() {
        Ok(meta) if meta.is_file() => {
            if meta.len() > MAX_CONFIG_BYTES {
                let len = meta.len();
                let mut head = vec![0u8; 8192];
                let head_len = match file.read(&mut head) {
                    Ok(n) => n,
                    Err(_) => return unreadable,
                };
                head.truncate(head_len);
                let mut tail = vec![0u8; 8192];
                let tail_len = if file
                    .seek(SeekFrom::Start(len.saturating_sub(8192)))
                    .is_err()
                {
                    return unreadable;
                } else {
                    match file.read(&mut tail) {
                        Ok(n) => n,
                        Err(_) => return unreadable,
                    }
                };
                tail.truncate(tail_len);
                let mut hash = fnv1a(&len.to_le_bytes());
                for b in head.iter().chain(tail.iter()) {
                    hash ^= u64::from(*b);
                    hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
                }
                return Snapshot {
                    fingerprint: Fingerprint::Oversized { len, hash },
                    bytes: None,
                };
            }
        }
        _ => return unreadable,
    }
    let mut bytes = Vec::new();
    if file
        .by_ref()
        .take(MAX_CONFIG_BYTES + 1)
        .read_to_end(&mut bytes)
        .is_err()
    {
        return unreadable;
    }
    if bytes.len() as u64 > MAX_CONFIG_BYTES {
        let len = bytes.len() as u64;
        let head = &bytes[..bytes.len().min(8192)];
        let tail = &bytes[bytes.len().saturating_sub(8192)..];
        let mut hash = fnv1a(&len.to_le_bytes());
        for b in head.iter().chain(tail.iter()) {
            hash ^= u64::from(*b);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
        return Snapshot {
            fingerprint: Fingerprint::Oversized { len, hash },
            bytes: None,
        };
    }
    Snapshot {
        fingerprint: Fingerprint::Present {
            len: bytes.len() as u64,
            hash: fnv1a(&bytes),
        },
        bytes: Some(bytes),
    }
}

/// Polling watcher over one settings file. `now_ms` is
/// injected so debounce behaviour is unit-tested without
/// sleeping; the shell passes its loop clock.
pub struct ConfigWatcher {
    path: PathBuf,
    known: Fingerprint,
    pending: Option<(Fingerprint, u64)>,
}

impl ConfigWatcher {
    /// Start watching; the file's current state is the
    /// baseline and produces no event.
    pub fn new(path: PathBuf) -> Self {
        let known = snapshot(&path).fingerprint;
        Self {
            path,
            known,
            pending: None,
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Adopt the file's current state as known without an
    /// event (after a whole-document write the shell has
    /// already applied, e.g. profile apply).
    pub fn note_current(&mut self) {
        self.known = snapshot(&self.path).fingerprint;
        self.pending = None;
    }

    /// Poll once. Returns a reload event only when a new
    /// fingerprint has been stable for the debounce period
    /// and `defer` is false.
    pub fn poll(&mut self, now_ms: u64, defer: bool) -> Option<ConfigReload> {
        let snap = snapshot(&self.path);
        if snap.fingerprint == self.known {
            self.pending = None;
            return None;
        }
        match self.pending {
            Some((fp, since)) if fp == snap.fingerprint => {
                if now_ms < since {
                    // Clock stepped back past the arming time:
                    // re-arm from now instead of wedging the
                    // debounce until wall time catches up.
                    self.pending = Some((fp, now_ms));
                    return None;
                }
                if now_ms.saturating_sub(since) < CONFIG_DEBOUNCE_MS || defer {
                    return None;
                }
            }
            _ => {
                self.pending = Some((snap.fingerprint, now_ms));
                return None;
            }
        }
        // Stable past the debounce and not deferred: consume.
        self.pending = None;
        self.known = snap.fingerprint;
        Some(match snap.fingerprint {
            Fingerprint::Missing => ConfigReload::Deleted,
            Fingerprint::Unreadable => ConfigReload::Corrupt {
                detail: format!(
                    "{} is present but unreadable (not a regular file, or no permission); keeping current settings",
                    self.path.display()
                ),
            },
            Fingerprint::Oversized { len, .. } => ConfigReload::Corrupt {
                detail: format!(
                    "{} exceeds {MAX_CONFIG_BYTES} bytes ({len}); keeping current settings",
                    self.path.display()
                ),
            },
            Fingerprint::Present { .. } => {
                let bytes = snap.bytes.unwrap_or_default();
                match String::from_utf8(bytes) {
                    Err(_) => ConfigReload::Corrupt {
                        detail: format!(
                            "{} is not valid UTF-8; keeping current settings",
                            self.path.display()
                        ),
                    },
                    Ok(text) => match Config::parse(&text) {
                        Ok(cfg) => ConfigReload::Changed(cfg),
                        Err(e) => ConfigReload::Corrupt {
                            detail: format!(
                                "{} changed on disk but is corrupt ({e}); \
                                 keeping current settings",
                                self.path.display()
                            ),
                        },
                    },
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn proof8_clock_step_back_does_not_wedge_debounce() {
        let path = temp_path("clockback");
        std::fs::write(&path, "[personalization]\ntheme = \"dark\"\n").unwrap();
        let mut w = ConfigWatcher::new(path.clone());
        std::fs::write(&path, "[personalization]\ntheme = \"light\"\n").unwrap();
        // Arm the debounce at a far-future clock reading, then
        // the loop clock steps back (restart / correction).
        assert!(w.poll(1_000_000, false).is_none());
        assert!(w.poll(2_000, false).is_none());
        match w.poll(2_000 + CONFIG_DEBOUNCE_MS, false) {
            Some(ConfigReload::Changed(cfg)) => {
                assert_eq!(cfg.get_string("personalization.theme"), Some("light"));
            }
            other => panic!("expected Changed after clock step back, got {other:?}"),
        }
    }
    use super::*;

    fn temp_path(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("crabby-config-watch-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("settings.toml")
    }

    fn poll_until(w: &mut ConfigWatcher, start: u64) -> Option<ConfigReload> {
        // First poll arms the debounce, second (past it) fires.
        let _ = w.poll(start, false);
        w.poll(start + CONFIG_DEBOUNCE_MS + 1, false)
    }

    #[test]
    fn external_edit_reloads_after_debounce() {
        let path = temp_path("edit");
        std::fs::write(&path, "[personalization]\ntheme = \"dark\"\n").unwrap();
        let mut w = ConfigWatcher::new(path.clone());
        // Baseline: no event.
        assert!(w.poll(1_000, false).is_none());
        std::fs::write(&path, "[personalization]\ntheme = \"light\"\n").unwrap();
        // Inside the debounce window: nothing yet.
        assert!(w.poll(2_000, false).is_none());
        assert!(w.poll(2_000 + CONFIG_DEBOUNCE_MS - 1, false).is_none());
        match w.poll(2_000 + CONFIG_DEBOUNCE_MS, false) {
            Some(ConfigReload::Changed(cfg)) => {
                assert_eq!(cfg.get_string("personalization.theme"), Some("light"));
            }
            other => panic!("expected Changed, got {other:?}"),
        }
        // Consumed: no repeat event for the same content.
        assert!(w.poll(9_000, false).is_none());
        // A touch with identical content is not a reload.
        std::fs::write(&path, "[personalization]\ntheme = \"light\"\n").unwrap();
        assert!(poll_until(&mut w, 10_000).is_none());
    }

    #[test]
    fn half_written_file_is_never_parsed() {
        let path = temp_path("half");
        std::fs::write(&path, "[personalization]\ntheme = \"dark\"\n").unwrap();
        let mut w = ConfigWatcher::new(path.clone());
        // Editor truncates, then writes the real content
        // inside the debounce window.
        std::fs::write(&path, "").unwrap();
        assert!(w.poll(1_000, false).is_none());
        std::fs::write(&path, "[personalization]\ntheme = \"glass\"\n").unwrap();
        assert!(w.poll(1_100, false).is_none());
        match w.poll(1_100 + CONFIG_DEBOUNCE_MS, false) {
            Some(ConfigReload::Changed(cfg)) => {
                assert_eq!(cfg.get_string("personalization.theme"), Some("glass"));
            }
            other => panic!("expected Changed(glass), got {other:?}"),
        }
    }

    #[test]
    fn corrupt_reported_once_then_fix_reloads() {
        let path = temp_path("corrupt");
        std::fs::write(&path, "[personalization]\ntheme = \"dark\"\n").unwrap();
        let mut w = ConfigWatcher::new(path.clone());
        std::fs::write(&path, "this is [not toml").unwrap();
        match poll_until(&mut w, 1_000) {
            Some(ConfigReload::Corrupt { detail }) => {
                assert!(detail.contains("keeping current settings"), "{detail}");
            }
            other => panic!("expected Corrupt, got {other:?}"),
        }
        // Same corrupt content does not re-report.
        assert!(poll_until(&mut w, 5_000).is_none());
        // Fixing the file reloads.
        std::fs::write(&path, "[personalization]\ntheme = \"light\"\n").unwrap();
        assert!(matches!(
            poll_until(&mut w, 9_000),
            Some(ConfigReload::Changed(_))
        ));
    }

    #[test]
    fn deleted_is_reported_once_and_recreate_reloads() {
        let path = temp_path("deleted");
        std::fs::write(&path, "[personalization]\ntheme = \"dark\"\n").unwrap();
        let mut w = ConfigWatcher::new(path.clone());
        std::fs::remove_file(&path).unwrap();
        assert!(matches!(
            poll_until(&mut w, 1_000),
            Some(ConfigReload::Deleted)
        ));
        assert!(poll_until(&mut w, 5_000).is_none());
        // Recreated with the identical content: still a
        // reload (the shell kept live state meanwhile).
        std::fs::write(&path, "[personalization]\ntheme = \"dark\"\n").unwrap();
        assert!(matches!(
            poll_until(&mut w, 9_000),
            Some(ConfigReload::Changed(_))
        ));
    }

    #[test]
    fn deferred_change_waits_for_dialog() {
        let path = temp_path("defer");
        std::fs::write(&path, "[personalization]\ntheme = \"dark\"\n").unwrap();
        let mut w = ConfigWatcher::new(path.clone());
        std::fs::write(&path, "[personalization]\ntheme = \"light\"\n").unwrap();
        assert!(w.poll(1_000, true).is_none());
        // Past debounce but deferred: still held.
        assert!(w.poll(1_000 + CONFIG_DEBOUNCE_MS + 500, true).is_none());
        // Dialog closed: applies immediately, no new debounce.
        assert!(matches!(
            w.poll(1_000 + CONFIG_DEBOUNCE_MS + 600, false),
            Some(ConfigReload::Changed(_))
        ));
    }

    #[test]
    fn created_file_and_note_current() {
        let path = temp_path("created");
        let mut w = ConfigWatcher::new(path.clone());
        assert!(w.poll(1_000, false).is_none());
        std::fs::write(&path, "[personalization]\ntheme = \"dark\"\n").unwrap();
        assert!(matches!(
            poll_until(&mut w, 2_000),
            Some(ConfigReload::Changed(_))
        ));
        // Own whole-document write adopted via note_current
        // produces no event.
        std::fs::write(&path, "[personalization]\ntheme = \"glass\"\n").unwrap();
        w.note_current();
        assert!(poll_until(&mut w, 9_000).is_none());
    }
}

#[cfg(test)]
mod proof3_tests {
    use super::*;
    fn temp_path(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "crabby-config-watch-p3-{name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("settings.toml")
    }
    fn poll_until(w: &mut ConfigWatcher, start: u64) -> Option<ConfigReload> {
        let _ = w.poll(start, false);
        w.poll(start + CONFIG_DEBOUNCE_MS + 1, false)
    }
    #[test]
    fn fifo_and_directory_are_corrupt_never_deleted_or_hang() {
        // Directory in place of the settings file.
        let path = temp_path("dir-as-file");
        std::fs::create_dir_all(&path).unwrap();
        let mut w = ConfigWatcher::new(path.clone());
        // Baseline is unreadable; replacing with a real file reloads.
        std::fs::remove_dir_all(&path).unwrap();
        std::fs::write(&path, "[personalization]\ntheme = \"dark\"\n").unwrap();
        assert!(matches!(
            poll_until(&mut w, 1_000),
            Some(ConfigReload::Changed(_))
        ));
        // Now replace the file with a directory: Corrupt, not Deleted.
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir_all(&path).unwrap();
        match poll_until(&mut w, 5_000) {
            Some(ConfigReload::Corrupt { .. }) => {}
            other => panic!("expected Corrupt for directory, got {other:?}"),
        }
        #[cfg(unix)]
        {
            // FIFO: snapshot must return promptly, not block on open.
            let fifo = temp_path("fifo");
            let c = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
            assert_eq!(unsafe { libc_mkfifo(c.as_ptr()) }, 0);
            let mut w = ConfigWatcher::new(fifo.clone());
            match poll_until(&mut w, 9_000) {
                None | Some(ConfigReload::Corrupt { .. }) => {}
                other => panic!("expected no Deleted for FIFO, got {other:?}"),
            }
        }
    }
    #[cfg(unix)]
    unsafe fn libc_mkfifo(path: *const std::os::raw::c_char) -> i32 {
        extern "C" {
            fn mkfifo(path: *const std::os::raw::c_char, mode: u32) -> i32;
        }
        unsafe { mkfifo(path, 0o644) }
    }
}

#[cfg(test)]
mod proof20_tests {
    use super::*;
    #[test]
    fn proof20_config_same_len_oversized_replacement_recorrupts() {
        let dir = std::env::temp_dir().join(format!("crabby-proof20-cfg-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("settings.toml");
        std::fs::write(&path, "x = 1\n").unwrap();
        let mut w = ConfigWatcher::new(path.clone());
        let big = (MAX_CONFIG_BYTES as usize) + 10;
        std::fs::write(&path, vec![b'a'; big]).unwrap();
        assert!(w.poll(0, false).is_none());
        assert!(matches!(
            w.poll(1_000, false),
            Some(ConfigReload::Corrupt { .. })
        ));
        std::fs::write(&path, vec![b'b'; big]).unwrap();
        assert!(w.poll(2_000, false).is_none());
        let second = w.poll(3_000, false);
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            matches!(second, Some(ConfigReload::Corrupt { .. })),
            "same-length distinct oversized content never re-reported"
        );
    }
}
