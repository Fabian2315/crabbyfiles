//! Real foreground-app producer for the shell's
//! foreground-app seam, fed by the EWMH snapshot.
//!
//! `crabby-shell`'s `foreground_app` module defines the seam
//! a producer publishes and the session services re-read:
//!
//! ```text
//! crabby-foreground-app 1
//! app<TAB><name|none>
//! writer-pid<TAB><N>
//! updated-epoch-secs<TAB><N>
//! ```
//!
//! Identity rules (duplicated here on purpose: `crabby-shell`
//! depends on `crabby-wm`, so depending back would cycle —
//! keep this copy in sync with
//! `crates/crabby-shell/src/foreground_app.rs`): non-empty,
//! at most 96 bytes, control-free (tab/newline included,
//! which keeps the line format safe), and not the reserved
//! `none`. Readers fail closed on a stamp older than 600s,
//! so a producer must refresh at least every 120s while an
//! app stays foregrounded; [`should_publish`] refreshes at
//! [`REFRESH_SECS`], well inside that.
//!
//! The identity is the active window's `WM_CLASS` class
//! ([`EwmhWindow::app`]), never its title: a title is
//! arbitrary app-chosen text (a web page can title itself
//! anything), so falling back to it would let content claim
//! another app's identity. Anything short of a supported
//! snapshot with a present, non-minimized active window
//! carrying a valid class publishes the explicit `none` —
//! an honest unknown the family gate treats as unchecked,
//! never a guessed or last-known identity.
//!
//! Honest limits: `WM_CLASS` is itself app-asserted — any X
//! client can set any class — so this identity is only as
//! trustworthy as the X session/account boundary around it,
//! same as the seam file. This module is the X11/EWMH half;
//! on a Wayland session the producer instead reads a
//! toplevel's `app_id` via
//! `zwlr_foreign_toplevel_manager_v1` (activated toplevel),
//! falling back to `ext_foreign_toplevel_list_v1` where
//! only that is offered (sole mapped toplevel only — it
//! carries no activation state)
//! ([`crate::foreground_wayland`], same seam, same
//! fail-closed `none` where neither global is offered or
//! the readout is ambiguous), unless `--display` pins the
//! X11 readout.
//! Auto-start is the packaged opt-in systemd user unit
//! `packaging/linux/systemd/crabby-foreground-app.service`
//! (packaging enables nothing; an operator enables it
//! explicitly), supervised by `crabby-shell
//! foreground-producer --plan|--status`; an operator or
//! session component may also run `crabby-wm
//! --publish-foreground-app FILE [--watch-secs N]` directly.

use std::path::{Path, PathBuf};

use crate::ewmh::EwmhSnapshot;

/// Largest legal identity, mirroring the shell seam reader.
pub const MAX_IDENTITY_BYTES: usize = 96;

/// Republish an unchanged identity once its stamp is this
/// old. The seam contract is refresh at least every 120s,
/// readers fail closed past 600s; 60s leaves a full missed
/// cycle of headroom.
pub const REFRESH_SECS: u64 = 60;

/// Normalize and validate a raw app identity (`WM_CLASS`
/// class): exact form only, no trim repair (proof170), then the seam
/// rules apply — non-empty, at most [`MAX_IDENTITY_BYTES`]
/// bytes, no control or invisible/format characters (a
/// format-spoofed `none\u{200b}` or look-alike app id is not
/// an identity), not the reserved `none`
/// (exact, lower-case; `None` is a distinct legal identity,
/// as the reader treats it). Anything else is `None`, the
/// explicit unknown, never a repaired guess.
pub fn normalize_identity(raw: &str) -> Option<String> {
    if raw.is_empty()
        || raw.trim() != raw
        || raw.len() > MAX_IDENTITY_BYTES
        || raw == "none"
        || raw.chars().any(|c| {
            c.is_control() || crate::rules::is_format_char(c) || (c.is_whitespace() && c != ' ')
        })
        || !crate::shell::is_clean_label(raw, MAX_IDENTITY_BYTES)
    {
        return None;
    }
    Some(raw.to_string())
}

/// The foreground identity an EWMH snapshot establishes, or
/// `None` (publish explicit `none`) when it establishes
/// none: unsupported snapshot (no EWMH WM answered), no
/// active window, an active id absent from the client list,
/// a minimized active window, or an invalid `WM_CLASS`
/// class. The window title is never consulted.
pub fn identity_from_snapshot(snap: &EwmhSnapshot) -> Option<String> {
    if !snap.supported {
        return None;
    }
    let active = snap.active_window.filter(|id| *id != 0)?;
    // Duplicate client-list entries for the active id are
    // ambiguous evidence: first-wins would let a planted twin
    // claim the foreground identity (proof13).
    let mut matches = snap.windows.iter().filter(|w| w.id == active);
    let window = matches.next()?;
    if matches.next().is_some() {
        return None;
    }
    if window.minimized {
        return None;
    }
    // An active window on another desktop is not the
    // foreground app here (proof22); sticky (None) is.
    if let (Some(current), Some(desktop)) = (snap.current_desktop, window.desktop) {
        if desktop != current {
            return None;
        }
    }
    normalize_identity(&window.app)
}

/// Render the seam text exactly as the shell reader parses
/// it (fixed key order, tabs, trailing newline). A `Some`
/// identity is normalized first and refused when invalid, so
/// this producer cannot publish a file its own reader would
/// reject or a padded identity that would not match an
/// allowed-apps entry.
pub fn render(
    app: Option<&str>,
    writer_pid: u32,
    updated_epoch_secs: u64,
) -> Result<String, String> {
    let identity = match app {
        None => None,
        Some(raw) => {
            Some(normalize_identity(raw).ok_or_else(|| format!("invalid app identity: {raw:?}"))?)
        }
    };
    if writer_pid == 0 {
        return Err("invalid writer-pid: 0".into());
    }
    Ok(format!(
        "crabby-foreground-app 1\napp\t{}\nwriter-pid\t{writer_pid}\nupdated-epoch-secs\t{updated_epoch_secs}\n",
        identity.as_deref().unwrap_or("none")
    ))
}

/// What this producer last published, for [`should_publish`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Published {
    pub app: Option<String>,
    pub epoch_secs: u64,
}

/// Pure refresh decision for a watching producer: publish
/// when nothing has been published yet, when the identity
/// changed (including to or from explicit `none`), when the
/// last stamp is at least [`REFRESH_SECS`] old, or when the
/// clock moved backwards past the last stamp (that stamp is
/// no longer trustworthy). `current` is normalized before
/// comparison, so an invalid identity counts as `none`.
pub fn should_publish(
    previous: Option<&Published>,
    current: Option<&str>,
    now_epoch_secs: u64,
) -> bool {
    let Some(previous) = previous else {
        return true;
    };
    let current = current.and_then(normalize_identity);
    if previous.app != current {
        return true;
    }
    now_epoch_secs < previous.epoch_secs || now_epoch_secs - previous.epoch_secs >= REFRESH_SECS
}

/// Publish `app` (or explicit `none`) to the seam at `path`:
/// guarded atomic owner-only write, mirroring the shell's
/// applet-state writer with one deliberate difference — the
/// parent directory must already exist. The seam lives in a
/// session-owned directory the shell creates; silently
/// creating directories here would mask a misconfigured
/// path by publishing somewhere nobody reads.
///
/// Refuses: a symlinked parent component or target, a
/// `..` component (the shell reader refuses those too, so
/// publishing through one would write an unreadable seam),
/// a non-directory parent component, and a non-regular
/// existing target. The temp file is `create_new` 0600 in
/// the same directory, fsynced, then renamed over the
/// target (rename replaces a swapped-in symlink itself,
/// never its victim), and the directory is fsynced after.
///
/// The checks are not a defence against a same-account
/// attacker racing the rename; the seam's trust boundary is
/// the account, as documented in the shell module.
pub fn publish(
    path: &Path,
    app: Option<&str>,
    writer_pid: u32,
    updated_epoch_secs: u64,
) -> Result<PathBuf, String> {
    let text = render(app, writer_pid, updated_epoch_secs)?;
    if path.file_name().is_none() {
        return Err(format!("{} has no file name; refusing", path.display()));
    }
    let dir = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    refuse_unsafe_parent(dir)?;
    match std::fs::symlink_metadata(path) {
        Ok(md) => {
            if md.file_type().is_symlink() {
                return Err(format!(
                    "{} is a symlink; refusing to write through it",
                    path.display()
                ));
            }
            if !md.is_file() {
                return Err(format!(
                    "{} is not a regular file; refusing",
                    path.display()
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("could not stat {}: {e}", path.display())),
    }
    write_atomic_0600(dir, path, &text)?;
    Ok(path.to_path_buf())
}

/// Every component of `dir` must already exist as a plain
/// directory: no symlinks, no `..`, nothing created.
fn refuse_unsafe_parent(dir: &Path) -> Result<(), String> {
    let mut cur = PathBuf::new();
    for comp in dir.components() {
        if comp == std::path::Component::ParentDir {
            return Err(format!(
                "{} contains a parent-directory component; refusing",
                dir.display()
            ));
        }
        cur.push(comp.as_os_str());
        match std::fs::symlink_metadata(&cur) {
            Ok(md) => {
                if md.file_type().is_symlink() {
                    return Err(format!("{} is a symlink; refusing", cur.display()));
                }
                if !md.is_dir() {
                    return Err(format!("{} is not a directory; refusing", cur.display()));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(format!(
                    "parent directory {} does not exist; refusing to create it",
                    dir.display()
                ));
            }
            Err(e) => return Err(format!("could not stat {}: {e}", cur.display())),
        }
    }
    Ok(())
}

fn write_atomic_0600(dir: &Path, path: &Path, text: &str) -> Result<(), String> {
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    // Temp name carries pid + a process-wide counter + a
    // time nonce, and creation is create_new with retry on
    // collision: a colliding temp belongs to another writer
    // and is never deleted or truncated by us. Only a temp
    // we created is ever removed, and only on our failure.
    let mut last_err: Option<std::io::Error> = None;
    for _ in 0..16 {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp = dir.join(format!(
            ".crabby-foreground-app.tmp-{}-{}-{nonce}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = match opts.open(&tmp) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                last_err = Some(e);
                continue;
            }
            Err(e) => return Err(format!("could not write {}: {e}", tmp.display())),
        };
        let write_result = (|| -> std::io::Result<()> {
            // Pin 0600 after open as well: mode() is masked
            // by umask on some paths.
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
            }
            f.write_all(text.as_bytes())?;
            f.sync_all()
        })();
        if let Err(e) = write_result {
            let _ = std::fs::remove_file(&tmp);
            return Err(format!("could not write {}: {e}", tmp.display()));
        }
        drop(f);
        return match std::fs::rename(&tmp, path) {
            Ok(()) => {
                // Fsync the parent so the rename itself is
                // durable, not just the file contents.
                #[cfg(unix)]
                {
                    if let Ok(d) = std::fs::File::open(dir) {
                        let _ = d.sync_all();
                    }
                }
                Ok(())
            }
            Err(e) => {
                let _ = std::fs::remove_file(&tmp);
                Err(format!("could not rename onto {}: {e}", path.display()))
            }
        };
    }
    Err(format!(
        "could not create a temp file in {}: {}",
        dir.display(),
        last_err.map(|e| e.to_string()).unwrap_or_default()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ewmh::EwmhWindow;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TempDir {
        base: PathBuf,
    }

    impl TempDir {
        fn new(tag: &str) -> TempDir {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let base = std::env::temp_dir().join(format!(
                "crabby-wm-foreground-{tag}-{}-{}-{}",
                std::process::id(),
                COUNTER.fetch_add(1, Ordering::Relaxed),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0)
            ));
            std::fs::create_dir_all(&base).unwrap();
            TempDir { base }
        }

        fn seam(&self) -> PathBuf {
            self.base.join("foreground-app.txt")
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.base);
        }
    }

    fn window(id: u64, app: &str, minimized: bool) -> EwmhWindow {
        EwmhWindow {
            id,
            // A title that names a different, allowed-looking
            // app: identity must never come from here.
            title: "Firefox".into(),
            app: app.into(),
            desktop: Some(0),
            pid: Some(42),
            rect: None,
            minimized,
            maximized: false,
            fullscreen: false,
            always_on_top: false,
            urgent: false,
            state_atoms: vec![],
        }
    }

    fn snap(windows: Vec<EwmhWindow>, active: Option<u64>) -> EwmhSnapshot {
        EwmhSnapshot {
            display: ":99".into(),
            supported: true,
            wm_name: Some("Openbox".into()),
            active_window: active,
            current_desktop: Some(0),
            desktop_count: 1,
            desktop_names: vec![],
            workareas: vec![],
            windows,
        }
    }

    #[test]
    fn identity_matrix() {
        for (raw, want) in [
            ("Firefox", Some("Firefox")),
            ("  Firefox  ", None), // proof170: no trim repair
            ("\tReader: Kids\n", None),
            ("None", Some("None")),
            ("NONE", Some("NONE")),
            ("", None),
            ("   ", None),
            ("none", None),
            (" none ", None),
            ("a\tb", None),
            ("a\nb", None),
            ("a\rb", None),
            ("a\u{7}b", None),
            ("a\u{7f}b", None),
            ("a\u{85}b", None),
        ] {
            assert_eq!(normalize_identity(raw).as_deref(), want, "{raw:?}");
        }
        // Byte bound, not char bound: 96 bytes passes, 97 fails.
        assert_eq!(
            normalize_identity(&"P".repeat(96)).map(|s| s.len()),
            Some(96)
        );
        assert_eq!(normalize_identity(&"P".repeat(97)), None);
        assert_eq!(
            normalize_identity(&"é".repeat(48)).map(|s| s.len()),
            Some(96)
        );
        assert_eq!(normalize_identity(&"é".repeat(49)), None);
        // Padding is refused, not trimmed (proof170).
        assert_eq!(normalize_identity(&format!("  {}  ", "P".repeat(96))), None);
    }

    #[test]
    fn snapshot_matrix_never_uses_title() {
        let good = snap(
            vec![
                window(0x100, "Paint", false),
                window(0x200, "Browser", false),
            ],
            Some(0x200),
        );
        assert_eq!(identity_from_snapshot(&good).as_deref(), Some("Browser"));
        // Padded class is not repaired (proof170).
        let padded = snap(vec![window(0x200, " Browser ", false)], Some(0x200));
        assert_eq!(identity_from_snapshot(&padded), None);

        let mut unsupported = good.clone();
        unsupported.supported = false;
        assert_eq!(identity_from_snapshot(&unsupported), None);
        // No active window.
        assert_eq!(
            identity_from_snapshot(&snap(vec![window(0x200, "Browser", false)], None)),
            None
        );
        // Active id 0 / absent from the client list.
        assert_eq!(
            identity_from_snapshot(&snap(vec![window(0x200, "Browser", false)], Some(0))),
            None
        );
        assert_eq!(
            identity_from_snapshot(&snap(vec![window(0x200, "Browser", false)], Some(0x999))),
            None
        );
        // Minimized active window, even with a valid class.
        assert_eq!(
            identity_from_snapshot(&snap(vec![window(0x200, "Browser", true)], Some(0x200))),
            None
        );
        // Invalid class: explicit none, never the title
        // ("Firefox" in every fixture) and never another
        // window's identity.
        for bad in ["", "none", "a\tb", &"P".repeat(97)] {
            let s = snap(
                vec![window(0x100, "Paint", false), window(0x200, bad, false)],
                Some(0x200),
            );
            assert_eq!(identity_from_snapshot(&s), None, "{bad:?}");
        }
    }

    #[test]
    fn render_is_exact_and_validates() {
        assert_eq!(
            render(Some("Firefox"), 4242, 1_000_000).unwrap(),
            "crabby-foreground-app 1\napp\tFirefox\nwriter-pid\t4242\nupdated-epoch-secs\t1000000\n"
        );
        assert_eq!(
            render(None, 4242, 1_000_000).unwrap(),
            "crabby-foreground-app 1\napp\tnone\nwriter-pid\t4242\nupdated-epoch-secs\t1000000\n"
        );
        // Padded identity is refused (proof170).
        assert!(render(Some(" Firefox "), 7, 1).is_err());
        for bad in ["", "none", "a\tb", "a\nb"] {
            assert!(render(Some(bad), 7, 1).is_err(), "{bad:?}");
        }
        assert!(render(Some(&"P".repeat(97)), 7, 1).is_err());
        assert!(render(Some("Paint"), 0, 1).is_err());
        assert!(render(None, 0, 1).is_err());
    }

    #[test]
    fn refresh_decision() {
        let firefox = Published {
            app: Some("Firefox".into()),
            epoch_secs: 1_000,
        };
        let none = Published {
            app: None,
            epoch_secs: 1_000,
        };
        // Never published.
        assert!(should_publish(None, Some("Firefox"), 1_000));
        assert!(should_publish(None, None, 1_000));
        // Unchanged and young: hold. At the refresh bound: go.
        assert!(!should_publish(Some(&firefox), Some("Firefox"), 1_000));
        assert!(!should_publish(
            Some(&firefox),
            Some("Firefox"),
            1_000 + REFRESH_SECS - 1
        ));
        assert!(should_publish(
            Some(&firefox),
            Some("Firefox"),
            1_000 + REFRESH_SECS
        ));
        assert!(!should_publish(Some(&none), None, 1_000 + REFRESH_SECS - 1));
        assert!(should_publish(Some(&none), None, 1_000 + REFRESH_SECS));
        // Any identity change publishes immediately.
        assert!(should_publish(Some(&firefox), Some("Paint"), 1_001));
        assert!(should_publish(Some(&firefox), None, 1_001));
        assert!(should_publish(Some(&none), Some("Firefox"), 1_001));
        // Invalid current counts as none; padding is invalid
        // (proof170), so it publishes as a change to none.
        assert!(should_publish(Some(&firefox), Some("none"), 1_001));
        assert!(should_publish(Some(&firefox), Some(" Firefox "), 1_001));
        // Clock moved backwards past the stamp: republish.
        assert!(should_publish(Some(&firefox), Some("Firefox"), 999));
    }

    #[test]
    fn publish_writes_exact_seam_and_replaces() {
        let temp = TempDir::new("publish");
        let path = temp.seam();
        let written = publish(&path, Some("Firefox"), 4242, 1_000_000).unwrap();
        assert_eq!(written, path);
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "crabby-foreground-app 1\napp\tFirefox\nwriter-pid\t4242\nupdated-epoch-secs\t1000000\n"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "seam is owner-only");
        }
        // Replace with explicit none; no temp litter either time.
        publish(&path, None, 4242, 1_000_060).unwrap();
        assert!(std::fs::read_to_string(&path)
            .unwrap()
            .contains("app\tnone\n"));
        let entries: Vec<_> = std::fs::read_dir(&temp.base)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(entries.len(), 1, "no temp files left: {entries:?}");
        // Invalid identity publishes nothing.
        let other = temp.base.join("other.txt");
        assert!(publish(&other, Some("none"), 7, 1).is_err());
        assert!(!other.exists());
    }

    #[test]
    fn publish_requires_existing_parent_and_regular_target() {
        let temp = TempDir::new("parent");
        // Missing parent: error, and the directory is NOT created.
        let missing = temp.base.join("nope").join("foreground-app.txt");
        let err = publish(&missing, Some("Firefox"), 7, 1).unwrap_err();
        assert!(err.contains("does not exist"), "{err}");
        assert!(!temp.base.join("nope").exists());
        // Parent component is a regular file.
        let file_parent = temp.base.join("a-file");
        std::fs::write(&file_parent, "x").unwrap();
        assert!(publish(&file_parent.join("foreground-app.txt"), None, 7, 1).is_err());
        // Existing target is a directory.
        let dir_target = temp.base.join("a-dir");
        std::fs::create_dir_all(&dir_target).unwrap();
        assert!(publish(&dir_target, None, 7, 1).is_err());
        // `..` component refused even though it resolves inside.
        let dotdot = temp.base.join("..").join("foreground-app.txt");
        let err = publish(&dotdot, None, 7, 1).unwrap_err();
        assert!(err.contains("parent-directory"), "{err}");
        // No file name at all.
        assert!(publish(Path::new("/"), None, 7, 1).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn publish_refuses_symlinked_target_and_parent() {
        let temp = TempDir::new("symlink");
        // Symlinked target: refused, victim intact.
        let victim = temp.base.join("victim.txt");
        publish(&victim, Some("Browser"), 7, 1_000_000).unwrap();
        let link = temp.seam();
        std::os::unix::fs::symlink(&victim, &link).unwrap();
        let err = publish(&link, Some("Paint"), 7, 1_000_060).unwrap_err();
        assert!(err.contains("symlink"), "{err}");
        assert!(std::fs::read_to_string(&victim)
            .unwrap()
            .contains("app\tBrowser\n"));
        // Symlinked parent component: refused, nothing written
        // into the real directory through the link.
        let real_dir = temp.base.join("real");
        std::fs::create_dir_all(&real_dir).unwrap();
        let linked_dir = temp.base.join("linked");
        std::os::unix::fs::symlink(&real_dir, &linked_dir).unwrap();
        let err = publish(&linked_dir.join("foreground-app.txt"), None, 7, 1).unwrap_err();
        assert!(err.contains("symlink"), "{err}");
        assert!(!real_dir.join("foreground-app.txt").exists());
    }
}

#[cfg(test)]
mod proof13_tests {
    use super::*;
    use crate::ewmh::EwmhWindow;

    #[test]
    fn proof13_foreground_identity_spoof_and_duplicate_active_refused() {
        for bad in [
            "Fire\u{202e}fox",
            "Fire\u{200b}fox",
            "none\u{200b}",
            "Fire\u{fe0f}fox",
        ] {
            assert_eq!(normalize_identity(bad), None, "{bad:?}");
        }
        let win = |app: &str, minimized: bool| EwmhWindow {
            id: 7,
            title: "t".into(),
            app: app.into(),
            desktop: Some(0),
            pid: None,
            rect: None,
            minimized,
            maximized: false,
            fullscreen: false,
            always_on_top: false,
            urgent: false,
            state_atoms: vec![],
        };
        let snap = EwmhSnapshot {
            display: ":99".into(),
            supported: true,
            wm_name: None,
            active_window: Some(7),
            current_desktop: Some(0),
            desktop_count: 1,
            desktop_names: vec![],
            workareas: vec![],
            windows: vec![win("Firefox", false), win("Reader", true)],
        };
        assert_eq!(
            identity_from_snapshot(&snap),
            None,
            "duplicate active id first-won"
        );
    }
}

#[cfg(test)]
mod proof22_tests {
    use super::*;
    use crate::ewmh::{EwmhSnapshot, EwmhWindow};
    #[test]
    fn proof22_active_window_on_other_desktop_is_not_foreground() {
        let snap = EwmhSnapshot {
            display: ":0".into(),
            supported: true,
            wm_name: None,
            active_window: Some(7),
            current_desktop: Some(0),
            desktop_count: 2,
            desktop_names: vec![],
            workareas: vec![],
            windows: vec![EwmhWindow {
                id: 7,
                title: "t".into(),
                app: "Firefox".into(),
                desktop: Some(1),
                pid: None,
                rect: None,
                minimized: false,
                maximized: false,
                fullscreen: false,
                always_on_top: false,
                urgent: false,
                state_atoms: vec![],
            }],
        };
        assert_eq!(identity_from_snapshot(&snap), None);
    }
}

#[cfg(test)]
mod proof105_tests {
    use super::*;
    #[test]
    fn proof105_identity_format_spoof_refused() {
        for bad in [
            "none\u{200b}",
            "org\u{115f}x",
            "a\u{e0041}b",
            "Fire\u{1d173}fox",
        ] {
            assert_eq!(normalize_identity(bad), None, "{bad:?}");
        }
        assert_eq!(normalize_identity("Firefox").as_deref(), Some("Firefox"));
    }
}

#[cfg(test)]
mod proof170_tests {
    use super::*;
    #[test]
    fn proof170_identity_no_trim_or_nbsp_repair() {
        for bad in [
            " Firefox",
            "Firefox ",
            "\tFirefox\n",
            "Fire\u{a0}fox",
            "none ",
        ] {
            assert_eq!(normalize_identity(bad), None, "{bad:?}");
        }
        assert_eq!(
            normalize_identity("Reader: Kids").as_deref(),
            Some("Reader: Kids")
        );
    }
}
