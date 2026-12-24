//! Drag-and-drop seam bridge (Leap 8): produce and consume
//! the name-list files the guest-agent daemon's drag-drop
//! seam syncs (`--drag-drop-dir DIR`, containing `outbox`
//! and `inbox`), the drag-drop analogue of the windows-feed
//! producer in [`crate::window_feed`] and the clipboard
//! bridge in [`crate::clipboard_bridge`].
//!
//! The protocol carries file *names* only, never paths and
//! never file contents ([`crate::guest_agent::DragDropOffer`]
//! is base names, validated by the same rule at encode,
//! decode, and here). The seam keeps that honesty end to
//! end:
//!
//! - Outbox (guest -> host): an operator bridge writes one
//!   base name per line to `DIR/outbox` when the guest user
//!   starts a drag the host should see; the daemon announces
//!   it as a `DragDropOffer`. [`write_drag_outbox`] is the
//!   producer: names are validated against exactly what the
//!   daemon will announce (protocol name rule, duplicate
//!   refusal, [`MAX_DRAG_FILES`] cap) and written atomically
//!   at 0600, so an offer the daemon would skip and count
//!   as a seam error is refused here instead.
//! - Inbox (host -> guest): the daemon records inbound host
//!   offers to `DIR/inbox`, one base name per line, and
//!   never materializes files. [`read_drag_inbox`] is the
//!   consumer: it returns the recorded names for an operator
//!   bridge to act on (fetch the real files through a
//!   shared folder, prompt the user, …). Nothing here
//!   creates, copies, or opens the named files.
//!
//! Watched-directory bridge: [`scan_drop_dir`] lists a
//! directory the guest user drops files into (base names
//! only, dotfiles and symlinks skipped, hostile or
//! over-cap listings refused whole), and [`sync_drop_dir`]
//! mirrors that listing into the outbox — writing only on
//! change, so an empty drop directory clears the offer —
//! and mirrors a non-empty inbox into `received.names`
//! next to the seam for an operator/file-manager bridge.
//! Sync still carries names only: it never creates,
//! copies, or opens the named files.
//!
//! An empty outbox means "no current offer": the protocol
//! has no retract message, so clearing the outbox stops
//! future announcements but does not unsend an offer the
//! host already saw — the host treats an offer as a
//! point-in-time drag start, matching how a real drag
//! either drops or is cancelled host-side.

use crate::guest_agent::validate_drag_names;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Seam file names inside the drag-drop directory.
pub const DRAG_OUTBOX_FILE: &str = "outbox";
pub const DRAG_INBOX_FILE: &str = "inbox";

/// Where [`sync_drop_dir`] mirrors a non-empty inbox for
/// an operator/file-manager bridge, next to the seam
/// files. Names only; the named files are never created.
pub const DRAG_RECEIVED_FILE: &str = "received.names";

/// Bound on entries [`scan_drop_dir`] will list before
/// refusing the whole scan. Well above the
/// [`crate::guest_agent::MAX_DRAG_FILES`] offer cap so a
/// drop directory with skipped dotfiles/symlinks still
/// scans, but a huge directory is refused instead of
/// being walked unboundedly on every sync.
pub const MAX_DROP_DIR_ENTRIES: usize = 256;

/// Byte cap for a seam name list: [`crate::guest_agent::MAX_DRAG_FILES`]
/// names of at most [`crate::guest_agent::MAX_NAME_BYTES`]
/// bytes plus a newline each fits well inside 16 KiB.
pub const MAX_DRAG_SEAM_BYTES: u64 = 16 * 1024;

pub fn drag_outbox_path(dir: &Path) -> PathBuf {
    dir.join(DRAG_OUTBOX_FILE)
}

pub fn drag_inbox_path(dir: &Path) -> PathBuf {
    dir.join(DRAG_INBOX_FILE)
}

pub fn drag_received_path(dir: &Path) -> PathBuf {
    dir.join(DRAG_RECEIVED_FILE)
}

/// Parse a seam name list: one base name per LF-terminated
/// line, exact writer grammar. A name starting with `#`
/// is a real file name, not a comment, so there is no
/// comment syntax. Every name must pass the protocol
/// drag-drop name rule; duplicates and lists over the
/// protocol cap refuse whole — a torn or hostile list is
/// never partially announced.
pub fn parse_drag_names(text: &str) -> Result<Vec<String>, String> {
    // Exact writer grammar (`format_drag_names`: one name per
    // LF-terminated line, empty file = no offer). Blank lines,
    // CRLF, and a torn unterminated final line refuse whole
    // instead of being repaired into an offer.
    if text.is_empty() {
        return Ok(Vec::new());
    }
    if !text.ends_with('\n') {
        return Err("drag-drop seam list is not LF-terminated; refusing whole".into());
    }
    let mut names: Vec<String> = Vec::new();
    for (index, line) in text[..text.len() - 1].split('\n').enumerate() {
        if line.is_empty() || line.contains('\r') {
            return Err(format!(
                "drag-drop seam line {}: blank or CR-carrying line; refusing whole",
                index + 1
            ));
        }
        if names.iter().any(|n| n == line) {
            return Err(format!(
                "drag-drop seam line {}: duplicate file name {line:?}",
                index + 1
            ));
        }
        names.push(line.to_string());
    }
    validate_drag_names(&names)?;
    Ok(names)
}

/// Format a name list for the seam, validating first so a
/// producer can never write a list the daemon would refuse.
/// Empty formats as an empty file ("no current offer").
pub fn format_drag_names(names: &[String]) -> Result<String, String> {
    validate_drag_names(names)?;
    let mut seen: Vec<&String> = Vec::new();
    for name in names {
        if seen.contains(&name) {
            return Err(format!("duplicate drag-drop file name {name:?}"));
        }
        seen.push(name);
    }
    let mut out = String::new();
    for name in names {
        out.push_str(name);
        out.push('\n');
    }
    Ok(out)
}

/// Read and parse a seam name-list file: bounded,
/// regular-file-only, symlink-refusing (the crate's store
/// reader), UTF-8 required. A missing file is an error
/// here; callers that treat absence as "no offer" check
/// existence first, matching the daemon.
pub fn read_drag_names(path: &Path) -> Result<Vec<String>, String> {
    let file = crate::textfmt::open_store_file(path, "drag-drop seam")
        .map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(MAX_DRAG_SEAM_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if buf.len() as u64 > MAX_DRAG_SEAM_BYTES {
        return Err(format!(
            "{} is over the {MAX_DRAG_SEAM_BYTES}-byte seam cap; refusing whole",
            path.display()
        ));
    }
    let text =
        String::from_utf8(buf).map_err(|_| format!("{} is not valid UTF-8", path.display()))?;
    parse_drag_names(&text)
}

/// Recorded host->guest offer names from `DIR/inbox`, for
/// an operator bridge to act on. A missing inbox is an
/// empty list (no offer recorded yet), not an error.
pub fn read_drag_inbox(dir: &Path) -> Result<Vec<String>, String> {
    let path = drag_inbox_path(dir);
    if !path.exists() {
        return Ok(Vec::new());
    }
    read_drag_names(&path)
}

/// Atomically replace a seam name-list file: unique temp
/// file in the same directory, 0600 on Unix, rename over.
/// A symlinked parent component or a symlinked seam file
/// itself is refused, matching the other seam writers, so
/// a planted link cannot redirect the write or be followed
/// into a victim file.
pub fn write_drag_names(path: &Path, names: &[String]) -> Result<(), String> {
    let text = format_drag_names(names)?;
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "refusing to write drag-drop seam through symlink {}",
                path.display()
            ));
        }
        if !meta.is_file() {
            return Err(format!("{} exists and is not a file", path.display()));
        }
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    crate::detection::refuse_symlinked_dir_components(parent, "drag-drop seam parent directory")?;
    let file_name = path
        .file_name()
        .ok_or_else(|| format!("{} has no file name", path.display()))?
        .to_string_lossy()
        .into_owned();
    static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);
    let mut last_collision = String::new();
    for _ in 0..16 {
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp = parent.join(format!(
            ".{file_name}.crabby-tmp-{}-{nanos}-{seq}",
            std::process::id()
        ));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = match opts.open(&tmp) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                last_collision = format!("cannot create {}: {e}", tmp.display());
                continue;
            }
            Err(e) => return Err(format!("cannot create {}: {e}", tmp.display())),
        };
        use std::io::Write;
        let written = file
            .write_all(text.as_bytes())
            .and_then(|()| file.sync_all())
            .map_err(|e| format!("cannot write {}: {e}", tmp.display()));
        drop(file);
        if let Err(e) = written {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        return std::fs::rename(&tmp, path).map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            format!("cannot replace {}: {e}", path.display())
        });
    }
    Err(format!(
        "cannot create a unique drag-drop temp file next to {}: {last_collision}",
        path.display()
    ))
}

/// Producer side: record `names` as the current guest->host
/// offer in `DIR/outbox`. The directory must already exist
/// as a plain directory (no symlinked components); it is
/// never created implicitly, so a typo cannot scatter seam
/// files. An empty list clears the offer.
pub fn write_drag_outbox(dir: &Path, names: &[String]) -> Result<(), String> {
    crate::detection::refuse_symlinked_dir_components(dir, "drag-drop directory")?;
    write_drag_names(&drag_outbox_path(dir), names)
}

/// Result of scanning a watched drop directory: the
/// offerable base names, sorted, and how many entries
/// were skipped (dotfiles, symlinks, and non-regular
/// non-directory entries such as sockets or devices).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DropScan {
    pub names: Vec<String>,
    pub skipped: usize,
}

/// Scan a watched drop directory for offerable names.
///
/// The directory must already exist as a plain directory
/// with no symlinked components; it is never created.
/// Listing is bounded at [`MAX_DROP_DIR_ENTRIES`] entries
/// and a larger directory refuses whole. Dotfiles are
/// skipped, as are symlinks (never followed) and entries
/// that are neither regular files nor directories; each
/// skip is counted. Regular files and directories
/// contribute their base names, sorted. A non-UTF-8 name,
/// a name the protocol rule refuses, or more names than
/// [`crate::guest_agent::MAX_DRAG_FILES`] refuses the
/// whole scan — a partial offer is never produced.
pub fn scan_drop_dir(drop_dir: &Path) -> Result<DropScan, String> {
    crate::detection::refuse_symlinked_dir_components(drop_dir, "drag-drop drop directory")?;
    let entries = std::fs::read_dir(drop_dir)
        .map_err(|e| format!("cannot list {}: {e}", drop_dir.display()))?;
    let mut names: Vec<String> = Vec::new();
    let mut skipped = 0usize;
    let mut seen = 0usize;
    for entry in entries {
        seen += 1;
        if seen > MAX_DROP_DIR_ENTRIES {
            return Err(format!(
                "{} has over {MAX_DROP_DIR_ENTRIES} entries; refusing whole scan",
                drop_dir.display()
            ));
        }
        let entry = entry.map_err(|e| format!("cannot list {}: {e}", drop_dir.display()))?;
        let name = entry.file_name().into_string().map_err(|_| {
            format!(
                "{} contains a non-UTF-8 file name; refusing whole scan",
                drop_dir.display()
            )
        })?;
        if name.starts_with('.') {
            skipped += 1;
            continue;
        }
        // `file_type` does not follow symlinks, so a link
        // is seen as a link and skipped, never resolved.
        let file_type = entry
            .file_type()
            .map_err(|e| format!("cannot inspect {}: {e}", entry.path().display()))?;
        if file_type.is_file() || file_type.is_dir() {
            names.push(name);
        } else {
            skipped += 1;
        }
    }
    names.sort();
    validate_drag_names(&names)?;
    Ok(DropScan { names, skipped })
}

/// Outcome of a watched-directory sync (or, from
/// [`plan_drop_sync`], what a sync would do): how many
/// names the drop directory offers, how many entries the
/// scan skipped, whether the outbox changed, and the
/// inbound mirror's received count and change flag.
/// Counts and flags only, never file contents.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DropSyncReport {
    pub offered: usize,
    pub skipped: usize,
    pub changed: bool,
    pub received: usize,
    pub received_changed: bool,
}

/// A validated sync plan: the scan, the inbound names,
/// and the report a sync would produce. Computed before
/// any write so a torn or hostile seam file refuses the
/// whole sync with everything left untouched.
struct DropSyncPlan {
    scan: DropScan,
    inbox: Vec<String>,
    report: DropSyncReport,
}

/// Read a seam name list that may not exist yet: missing
/// is an empty list, but a present file (including a
/// symlink) must parse whole or the sync refuses.
fn read_optional_drag_names(path: &Path) -> Result<Vec<String>, String> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => read_drag_names(path),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(format!("cannot inspect {}: {e}", path.display())),
    }
}

fn plan_drop_sync_inner(seam_dir: &Path, drop_dir: &Path) -> Result<DropSyncPlan, String> {
    let scan = scan_drop_dir(drop_dir)?;
    crate::detection::refuse_symlinked_dir_components(seam_dir, "drag-drop directory")?;
    let current = read_optional_drag_names(&drag_outbox_path(seam_dir))?;
    let inbox = read_optional_drag_names(&drag_inbox_path(seam_dir))?;
    let received_current = read_optional_drag_names(&drag_received_path(seam_dir))?;
    let report = DropSyncReport {
        offered: scan.names.len(),
        skipped: scan.skipped,
        changed: current != scan.names,
        received: inbox.len(),
        // An empty inbox never clears `received.names`:
        // the mirror records the last host offer seen,
        // and only a newer non-empty offer replaces it.
        received_changed: !inbox.is_empty() && inbox != received_current,
    };
    Ok(DropSyncPlan {
        scan,
        inbox,
        report,
    })
}

/// Validate a watched-directory sync and report what it
/// would do, writing nothing. This is the dry-run half
/// of [`sync_drop_dir`]; both share the same plan so a
/// dry run cannot promise what an execute would refuse
/// (scan refusal, torn/hostile seam files, symlinked
/// directories all fail here first).
pub fn plan_drop_sync(seam_dir: &Path, drop_dir: &Path) -> Result<DropSyncReport, String> {
    Ok(plan_drop_sync_inner(seam_dir, drop_dir)?.report)
}

/// Sync a watched drop directory with the drag-drop seam.
///
/// Outbound: the drop directory scan becomes the current
/// offer in `seam_dir/outbox`, written atomically at 0600
/// only when it differs from the current outbox (a
/// missing outbox counts as empty, and an empty scan
/// clears the offer). A torn or hostile existing outbox
/// is an error and is left untouched, never overwritten
/// blind. Inbound: a non-empty inbox that differs from
/// `seam_dir/received.names` is mirrored there atomically
/// at 0600 for an operator/file-manager bridge; an empty
/// inbox leaves the mirror as the last offer seen. The
/// named files are never created, copied, or opened.
pub fn sync_drop_dir(seam_dir: &Path, drop_dir: &Path) -> Result<DropSyncReport, String> {
    let plan = plan_drop_sync_inner(seam_dir, drop_dir)?;
    if plan.report.changed {
        write_drag_outbox(seam_dir, &plan.scan.names)?;
    }
    if plan.report.received_changed {
        write_drag_names(&drag_received_path(seam_dir), &plan.inbox)?;
    }
    Ok(plan.report)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn parse_and_format_round_trip() {
        let list = names(&["report.pdf", "#notes.txt", "photo 1.png"]);
        let text = format_drag_names(&list).unwrap();
        assert_eq!(text, "report.pdf\n#notes.txt\nphoto 1.png\n");
        assert_eq!(parse_drag_names(&text).unwrap(), list);
        assert_eq!(parse_drag_names("").unwrap().len(), 0);
        // proof162: blank/CRLF lines are not repaired (see
        // proof162_drag_names_exact_writer_grammar).
        assert_eq!(format_drag_names(&[]).unwrap(), "");
    }

    #[test]
    fn parse_refuses_hostile_names() {
        for bad in [
            "dir/file.txt\n",
            "dir\\file.txt\n",
            "../secret\n",
            "a.txt:stream\n",
            "CON.txt\n",
            "trailing. \n",
            "dup.txt\ndup.txt\n",
        ] {
            assert!(parse_drag_names(bad).is_err(), "must refuse {bad:?}");
        }
        let over: Vec<String> = (0..=crate::guest_agent::MAX_DRAG_FILES)
            .map(|i| format!("f{i}.txt"))
            .collect();
        assert!(format_drag_names(&over).is_err(), "over the file cap");
        assert!(
            format_drag_names(&names(&["a.txt", "a.txt"])).is_err(),
            "duplicate"
        );
    }

    #[cfg(unix)]
    #[test]
    fn seam_write_is_atomic_0600_and_refuses_symlinks() {
        use std::os::unix::fs::PermissionsExt;
        let dir =
            std::env::temp_dir().join(format!("crabby-drag-drop-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        write_drag_outbox(&dir, &names(&["a.txt", "b.png"])).unwrap();
        let outbox = drag_outbox_path(&dir);
        assert_eq!(std::fs::read_to_string(&outbox).unwrap(), "a.txt\nb.png\n");
        assert_eq!(
            std::fs::metadata(&outbox).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            read_drag_names(&outbox).unwrap(),
            names(&["a.txt", "b.png"])
        );

        // Missing inbox is empty, not an error.
        assert_eq!(read_drag_inbox(&dir).unwrap().len(), 0);
        write_drag_names(&drag_inbox_path(&dir), &names(&["from-host.txt"])).unwrap();
        assert_eq!(read_drag_inbox(&dir).unwrap(), names(&["from-host.txt"]));

        // Symlinked seam target refused, victim intact.
        let victim = dir.join("victim.txt");
        std::fs::write(&victim, "victim").unwrap();
        let link = dir.join("link-outbox");
        std::os::unix::fs::symlink(&victim, &link).unwrap();
        assert!(write_drag_names(&link, &names(&["x.txt"])).is_err());
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "victim");

        // Symlinked seam directory refused.
        let dir_link = dir.join("dir-link");
        std::os::unix::fs::symlink(&dir, &dir_link).unwrap();
        assert!(write_drag_outbox(&dir_link, &names(&["x.txt"])).is_err());

        // Missing directory refused, never created.
        let missing = dir.join("nope");
        assert!(write_drag_outbox(&missing, &names(&["x.txt"])).is_err());
        assert!(!missing.exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Unique temp root per test (distinct suffix, not
    /// just the pid) so parallel tests cannot collide.
    fn test_root(suffix: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("crabby-drag-drop-{suffix}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[cfg(unix)]
    #[test]
    fn scan_sorts_and_skips_dotfiles_symlinks_and_specials() {
        let root = test_root("scan-skip");
        let drop = root.join("drop");
        std::fs::create_dir_all(drop.join("subdir")).unwrap();
        std::fs::write(drop.join("b.txt"), "b").unwrap();
        std::fs::write(drop.join("a.png"), "a").unwrap();
        std::fs::write(drop.join(".hidden"), "h").unwrap();
        std::os::unix::fs::symlink(drop.join("a.png"), drop.join("link.txt")).unwrap();
        std::os::unix::fs::symlink(drop.join("subdir"), drop.join("dir-link")).unwrap();
        // A socket is neither a regular file nor a
        // directory: skipped and counted, never opened.
        let _listener = std::os::unix::net::UnixListener::bind(drop.join("sock")).unwrap();

        let scan = scan_drop_dir(&drop).unwrap();
        assert_eq!(scan.names, names(&["a.png", "b.txt", "subdir"]));
        assert_eq!(scan.skipped, 4, "dotfile, two symlinks, socket");

        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn scan_refuses_over_cap_hostile_and_non_utf8() {
        let root = test_root("scan-refuse");

        // Over the protocol offer cap: refuse whole.
        let over = root.join("over");
        std::fs::create_dir_all(&over).unwrap();
        for i in 0..=crate::guest_agent::MAX_DRAG_FILES {
            std::fs::write(over.join(format!("f{i}.txt")), "x").unwrap();
        }
        assert!(scan_drop_dir(&over).is_err(), "over the file cap");

        // Over the listing bound, even with every entry
        // skippable: refuse whole instead of walking on.
        let huge = root.join("huge");
        std::fs::create_dir_all(&huge).unwrap();
        for i in 0..=MAX_DROP_DIR_ENTRIES {
            std::fs::write(huge.join(format!(".dot{i}")), "x").unwrap();
        }
        assert!(scan_drop_dir(&huge).is_err(), "over the entry bound");

        // A hostile name poisons the whole scan, even
        // next to a good file: nothing is offered.
        let hostile = root.join("hostile");
        std::fs::create_dir_all(&hostile).unwrap();
        std::fs::write(hostile.join("good.txt"), "x").unwrap();
        std::fs::write(hostile.join("CON.txt"), "x").unwrap();
        assert!(scan_drop_dir(&hostile).is_err(), "reserved device name");

        // Non-UTF-8 name refuses whole. Not constructible on
        // macOS: APFS rejects invalid UTF-8 names at create
        // time (EILSEQ), so the scan can never meet one there.
        #[cfg(not(target_os = "macos"))]
        {
            let non_utf8 = root.join("non-utf8");
            std::fs::create_dir_all(&non_utf8).unwrap();
            {
                use std::os::unix::ffi::OsStrExt;
                let bad = std::ffi::OsStr::from_bytes(b"bad-\xff.txt");
                std::fs::write(non_utf8.join(bad), "x").unwrap();
            }
            assert!(scan_drop_dir(&non_utf8).is_err(), "non-UTF-8 name");
        }

        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn scan_refuses_missing_symlinked_and_file_dirs() {
        let root = test_root("scan-dir");
        let drop = root.join("drop");
        std::fs::create_dir_all(&drop).unwrap();
        std::fs::write(drop.join("a.txt"), "a").unwrap();

        let missing = root.join("nope");
        assert!(scan_drop_dir(&missing).is_err(), "missing drop dir");
        assert!(!missing.exists(), "never created implicitly");

        let link = root.join("drop-link");
        std::os::unix::fs::symlink(&drop, &link).unwrap();
        assert!(scan_drop_dir(&link).is_err(), "symlinked drop dir");

        let file = root.join("plain.txt");
        std::fs::write(&file, "x").unwrap();
        assert!(scan_drop_dir(&file).is_err(), "drop path is a file");

        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn sync_change_no_change_clear_and_received_mirror() {
        use std::os::unix::fs::MetadataExt;
        let root = test_root("sync");
        let seam = root.join("seam");
        let drop = root.join("drop");
        std::fs::create_dir_all(&seam).unwrap();
        std::fs::create_dir_all(&drop).unwrap();
        std::fs::write(drop.join("b.txt"), "b").unwrap();
        std::fs::write(drop.join("a.txt"), "a").unwrap();
        std::fs::write(drop.join(".hidden"), "h").unwrap();
        write_drag_names(&drag_inbox_path(&seam), &names(&["from-host.txt"])).unwrap();

        // Plan writes nothing.
        let plan = plan_drop_sync(&seam, &drop).unwrap();
        assert_eq!(
            plan,
            DropSyncReport {
                offered: 2,
                skipped: 1,
                changed: true,
                received: 1,
                received_changed: true,
            }
        );
        assert!(!drag_outbox_path(&seam).exists(), "plan wrote outbox");
        assert!(!drag_received_path(&seam).exists(), "plan wrote mirror");

        // First sync offers the sorted scan and mirrors
        // the inbox; named files are not materialized in
        // the seam directory.
        let report = sync_drop_dir(&seam, &drop).unwrap();
        assert_eq!(report, plan);
        assert_eq!(
            std::fs::read_to_string(drag_outbox_path(&seam)).unwrap(),
            "a.txt\nb.txt\n"
        );
        assert_eq!(
            std::fs::read_to_string(drag_received_path(&seam)).unwrap(),
            "from-host.txt\n"
        );
        assert!(!seam.join("from-host.txt").exists(), "names only");
        let outbox_ino = std::fs::metadata(drag_outbox_path(&seam)).unwrap().ino();
        let received_ino = std::fs::metadata(drag_received_path(&seam)).unwrap().ino();

        // No change: neither file is rewritten (same
        // inode proves no atomic-replace happened).
        let report = sync_drop_dir(&seam, &drop).unwrap();
        assert!(!report.changed && !report.received_changed);
        assert_eq!(
            std::fs::metadata(drag_outbox_path(&seam)).unwrap().ino(),
            outbox_ino
        );
        assert_eq!(
            std::fs::metadata(drag_received_path(&seam)).unwrap().ino(),
            received_ino
        );

        // New drop file + new host offer: both update.
        std::fs::write(drop.join("c.txt"), "c").unwrap();
        write_drag_names(&drag_inbox_path(&seam), &names(&["newer.txt"])).unwrap();
        let report = sync_drop_dir(&seam, &drop).unwrap();
        assert_eq!(report.offered, 3);
        assert!(report.changed && report.received_changed);
        assert_eq!(
            std::fs::read_to_string(drag_received_path(&seam)).unwrap(),
            "newer.txt\n"
        );

        // Emptying the drop directory clears the offer;
        // an emptied inbox does not clear the mirror.
        for name in ["a.txt", "b.txt", "c.txt"] {
            std::fs::remove_file(drop.join(name)).unwrap();
        }
        write_drag_names(&drag_inbox_path(&seam), &[]).unwrap();
        let report = sync_drop_dir(&seam, &drop).unwrap();
        assert_eq!(report.offered, 0);
        assert!(report.changed, "empty scan clears");
        assert_eq!(report.received, 0);
        assert!(!report.received_changed, "empty inbox keeps mirror");
        assert_eq!(
            std::fs::read_to_string(drag_outbox_path(&seam)).unwrap(),
            ""
        );
        assert_eq!(
            std::fs::read_to_string(drag_received_path(&seam)).unwrap(),
            "newer.txt\n"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn sync_torn_outbox_refuses_and_leaves_everything_untouched() {
        let root = test_root("sync-torn");
        let seam = root.join("seam");
        let drop = root.join("drop");
        std::fs::create_dir_all(&seam).unwrap();
        std::fs::create_dir_all(&drop).unwrap();
        std::fs::write(drop.join("a.txt"), "a").unwrap();
        // Torn/hostile existing outbox, plus an inbox
        // that would update the mirror if the sync got
        // that far: neither may be touched.
        std::fs::write(drag_outbox_path(&seam), "dir/evil.txt\n").unwrap();
        write_drag_names(&drag_inbox_path(&seam), &names(&["from-host.txt"])).unwrap();
        write_drag_names(&drag_received_path(&seam), &names(&["older.txt"])).unwrap();

        assert!(plan_drop_sync(&seam, &drop).is_err(), "torn outbox");
        assert!(sync_drop_dir(&seam, &drop).is_err(), "torn outbox");
        assert_eq!(
            std::fs::read_to_string(drag_outbox_path(&seam)).unwrap(),
            "dir/evil.txt\n",
            "torn outbox untouched"
        );
        assert_eq!(
            std::fs::read_to_string(drag_received_path(&seam)).unwrap(),
            "older.txt\n",
            "no partial mirror write"
        );

        // A torn inbox likewise refuses before the
        // outbox is rewritten.
        write_drag_outbox(&seam, &names(&["stale.txt"])).unwrap();
        std::fs::write(drag_inbox_path(&seam), "../evil\n").unwrap();
        assert!(sync_drop_dir(&seam, &drop).is_err(), "torn inbox");
        assert_eq!(
            std::fs::read_to_string(drag_outbox_path(&seam)).unwrap(),
            "stale.txt\n",
            "no partial outbox write"
        );

        // Missing seam directory refused, never created.
        let missing_seam = root.join("no-seam");
        assert!(sync_drop_dir(&missing_seam, &drop).is_err());
        assert!(!missing_seam.exists());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn proof162_drag_names_exact_writer_grammar() {
        for bad in [
            "\n\na.txt\n",
            "a.txt\r\n",
            "a.txt\r\r\n",
            "a.txt",
            "a.txt\n\n",
            "a.txt\nb.txt",
        ] {
            assert!(parse_drag_names(bad).is_err(), "must refuse {bad:?}");
        }
        assert_eq!(parse_drag_names("").unwrap().len(), 0);
        assert_eq!(parse_drag_names("a.txt\n").unwrap(), names(&["a.txt"]));
    }
}
