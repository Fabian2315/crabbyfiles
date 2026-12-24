//! File operations: copy / move / delete with progress reporting,
//! cancellation, conflict policies, and an undo stack.
//!
//! Delete-to-trash routes each item to its own volume's
//! freedesktop trash (home trash on the home volume), so deletes
//! are undoable and visible in the Trash browser; an explicit
//! `$CRABBY_TRASH_DIR` override keeps the flat-directory
//! semantics for hosts/tests that pin a trash folder.
//!
//! Replace is atomic and undoable through the queue / undo-stack
//! paths: the item being replaced (or, for a folder merge, each
//! overwritten child) is staged in a sibling `.crabby-replaced-*`
//! stash before anything is overwritten. An incomplete replace
//! rolls the destination back to its pre-operation state; a
//! completed one records the stash in its [`UndoAction`], so undo
//! restores the replaced item exactly and redo swaps it back.
//! The stash is retained while the action is undoable (like a
//! trashed item); there is no automatic stash garbage collection
//! yet, and folder metadata (mode/mtime) changed by a merge is
//! not restored by undo. Direct `copy_path`/`move_path` calls
//! with [`ConflictPolicy::Overwrite`] keep their lower-level
//! semantics (move stages only until the replacement lands).

use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

/// What to do when the destination already exists.
///
/// Folder-into-folder is a merge, not a conflict (Explorer's
/// model): copying a folder onto an existing real folder merges
/// under every policy except [`ConflictPolicy::Rename`], which
/// keeps both trees side by side. The policy then decides each
/// conflicting non-folder item inside the merge. A type mismatch
/// (folder onto file/link, file onto folder) is a conflict under
/// every policy. Move is stricter: its top-level destination is
/// one item, so Skip/Fail/Rename/Overwrite-replace apply to the
/// whole item and a moved folder never silently merges.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConflictPolicy {
    /// Fail the conflicting item with [`OpError::Conflict`]
    /// (inside a folder merge: record it, copy the rest).
    Fail,
    /// Replace the destination item (folders merge, same-named
    /// children are replaced, extra destination children stay).
    Overwrite,
    /// Leave the conflicting item alone; report as skipped
    /// (inside a folder merge: new items still copy).
    Skip,
    /// Pick a free name like `file (1).txt` (folders keep both).
    Rename,
}

/// Progress snapshot passed to the progress callback.
#[derive(Debug, Clone)]
pub struct OpProgress {
    pub current_file: PathBuf,
    pub files_done: u64,
    pub files_total: u64,
    pub bytes_done: u64,
    pub bytes_total: u64,
}

impl OpProgress {
    pub fn fraction(&self) -> f64 {
        if self.bytes_total == 0 {
            if self.files_total == 0 {
                1.0
            } else {
                self.files_done as f64 / self.files_total as f64
            }
        } else {
            self.bytes_done as f64 / self.bytes_total as f64
        }
        .clamp(0.0, 1.0)
    }
}

/// One item inside a tree operation that failed while its
/// siblings were still attempted (see [`CopyReport`] /
/// [`DeleteReport`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpFailure {
    pub path: PathBuf,
    pub message: String,
}

/// Cap on individually recorded [`OpFailure`]s per operation.
/// `total_failures` on the report/error keeps counting past the
/// cap, so a tree with 100k failures cannot grow an unbounded
/// report, and the truncation is never silent.
pub const MAX_RECORDED_FAILURES: usize = 1000;

fn record_failure(failures: &mut Vec<OpFailure>, total: &mut u64, path: &Path, message: String) {
    *total += 1;
    if failures.len() < MAX_RECORDED_FAILURES {
        failures.push(OpFailure {
            path: path.to_path_buf(),
            message,
        });
    }
}

#[derive(Debug)]
pub enum OpError {
    Io(io::Error),
    Cancelled,
    Conflict(PathBuf),
    NotFound(PathBuf),
    InvalidInput(String),
    /// A tree operation attempted every item it could, but some
    /// failed. The successes stay in place; `failures` names the
    /// first [`MAX_RECORDED_FAILURES`] of `total_failures`.
    Partial {
        failures: Vec<OpFailure>,
        total_failures: u64,
    },
}

/// Outcome of [`copy_path_report`]: what landed, and every item
/// that did not. `destination` is `None` only when the conflict
/// policy skipped the copy or nothing was created.
#[derive(Debug, Clone)]
pub struct CopyReport {
    pub destination: Option<PathBuf>,
    pub files_copied: u64,
    pub bytes_copied: u64,
    pub failures: Vec<OpFailure>,
    pub total_failures: u64,
}

impl CopyReport {
    pub fn is_complete(&self) -> bool {
        self.total_failures == 0
    }
    pub fn summary(&self) -> String {
        if self.is_complete() {
            format!(
                "copied {} file(s), {} byte(s)",
                self.files_copied, self.bytes_copied
            )
        } else {
            format!(
                "copied {} file(s); {} item(s) failed",
                self.files_copied, self.total_failures
            )
        }
    }
}

/// Outcome of [`delete_path_report`].
#[derive(Debug, Clone)]
pub struct DeleteReport {
    /// Files, links, and folders actually removed.
    pub removed: u64,
    pub failures: Vec<OpFailure>,
    pub total_failures: u64,
}

impl DeleteReport {
    pub fn is_complete(&self) -> bool {
        self.total_failures == 0
    }
}

impl std::fmt::Display for OpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OpError::Io(e) => write!(f, "{e}"),
            OpError::Cancelled => write!(f, "operation cancelled"),
            OpError::Conflict(p) => write!(f, "destination already exists: {}", p.display()),
            OpError::NotFound(p) => write!(f, "not found: {}", p.display()),
            OpError::InvalidInput(m) => write!(f, "invalid input: {m}"),
            OpError::Partial {
                failures,
                total_failures,
            } => {
                write!(f, "{total_failures} item(s) failed")?;
                if let Some(first) = failures.first() {
                    write!(f, "; first: {}: {}", first.path.display(), first.message)?;
                }
                Ok(())
            }
        }
    }
}

impl std::error::Error for OpError {}

impl From<io::Error> for OpError {
    fn from(e: io::Error) -> Self {
        OpError::Io(e)
    }
}

pub type OpResult<T> = Result<T, OpError>;

/// Shared cancellation flag; clone into the UI to cancel from another thread.
pub type CancelFlag = Arc<AtomicBool>;

pub fn new_cancel_flag() -> CancelFlag {
    Arc::new(AtomicBool::new(false))
}

fn check_cancel(cancel: &AtomicBool) -> OpResult<()> {
    if cancel.load(Ordering::SeqCst) {
        Err(OpError::Cancelled)
    } else {
        Ok(())
    }
}

/// Find a free destination name: `name (1).ext`, `name (2).ext`, ...
/// A broken symlink at `dest` (or at a candidate) is occupied:
/// `exists()` follows links and would hand back the link's own
/// path, so keep-both would clobber the link. An existing
/// trailing ` (n)` counter increments (`file (1).txt` keeps both
/// as `file (2).txt`, Explorer-style) instead of stacking.
pub fn unique_destination(dest: &Path) -> PathBuf {
    if fs::symlink_metadata(dest).is_err() {
        return dest.to_path_buf();
    }
    let parent = dest.parent().unwrap_or_else(|| Path::new("."));
    let stem = dest
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "item".to_string());
    let mut ext = dest
        .extension()
        .map(|e| format!(".{}", e.to_string_lossy()))
        .unwrap_or_default();
    // A pathological extension must not mint an uncreatable
    // >255-byte name on its own: keep a recognizable prefix.
    while ext.len() > 100 {
        ext.pop();
        while !ext.is_empty() && !ext.is_char_boundary(ext.len()) {
            ext.pop();
        }
    }
    let (base, mut n) = match stem.rsplit_once(" (") {
        Some((base, tail)) if tail.ends_with(')') && !base.is_empty() => {
            match tail[..tail.len() - 1].parse::<u64>() {
                Ok(n) if n >= 1 => (base.to_string(), n + 1),
                _ => (stem.clone(), 1),
            }
        }
        _ => (stem.clone(), 1),
    };
    loop {
        // Keep the whole name within the 255-byte component limit
        // every target filesystem enforces: shrink the stem (on a
        // char boundary) rather than minting a name creation will
        // always refuse.
        let suffix = format!(" ({n}){ext}");
        let budget = 255usize.saturating_sub(suffix.len());
        let mut stem_fit = base.as_str();
        while stem_fit.len() > budget {
            stem_fit = &stem_fit[..stem_fit.len() - 1];
            while !stem_fit.is_empty() && !base.is_char_boundary(stem_fit.len()) {
                stem_fit = &stem_fit[..stem_fit.len() - 1];
            }
        }
        let stem_fit = if stem_fit.is_empty() {
            "item"
        } else {
            stem_fit
        };
        let candidate = parent.join(format!("{stem_fit}{suffix}"));
        // symlink_metadata, not exists(): a broken symlink candidate is
        // occupied, and writing through it would follow it outside.
        if fs::symlink_metadata(&candidate).is_err() {
            return candidate;
        }
        n += 1;
    }
}

/// Resolve a destination against the conflict policy.
/// Returns `None` when the policy says to skip.
fn resolve_conflict(dest: &Path, policy: ConflictPolicy) -> OpResult<Option<PathBuf>> {
    if !dest.exists() && fs::symlink_metadata(dest).is_err() {
        return Ok(Some(dest.to_path_buf()));
    }
    match policy {
        ConflictPolicy::Fail => Err(OpError::Conflict(dest.to_path_buf())),
        ConflictPolicy::Skip => Ok(None),
        ConflictPolicy::Rename => Ok(Some(unique_destination(dest))),
        ConflictPolicy::Overwrite => Ok(Some(dest.to_path_buf())),
    }
}

/// Lexically normalized absolute form of `path`, resolving the
/// longest existing prefix through the filesystem (so symlinked
/// parents compare equal) and `.`/`..` in the not-yet-existing
/// tail lexically. Used only for safety comparisons, never as a
/// destination to write to.
pub(crate) fn normalized_absolute(path: &Path) -> PathBuf {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(path)
    };
    // Canonicalize the longest existing ancestor, keep the tail.
    let mut ancestor = abs.as_path();
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    let base = loop {
        if let Ok(canon) = fs::canonicalize(ancestor) {
            break canon;
        }
        match ancestor.file_name() {
            Some(name) => {
                tail.push(name.to_os_string());
                match ancestor.parent() {
                    Some(parent) => ancestor = parent,
                    None => break PathBuf::from(std::path::MAIN_SEPARATOR.to_string()),
                }
            }
            None => break ancestor.to_path_buf(),
        }
    };
    let mut out = base;
    for part in tail.iter().rev() {
        if part == ".." {
            out.pop();
        } else if part != "." {
            out.push(part);
        }
    }
    out
}

/// Refuse copy/move of an item onto itself or into its own
/// subtree. Without this, copy recurses into the folder it is
/// creating until the path is too long, and the move fallback
/// (copy + delete) can then delete the source. Comparison uses
/// normalized absolute paths so `a/../a`, symlinked parents, and
/// relative spellings cannot slip past.
fn guard_not_self_or_descendant(src: &Path, dest: &Path, verb: &str) -> OpResult<()> {
    let src_norm = normalized_absolute(src);
    let dest_norm = normalized_absolute(dest);
    if dest_norm == src_norm {
        return Err(OpError::InvalidInput(format!(
            "cannot {verb} {} onto itself",
            src.display()
        )));
    }
    if dest_norm.starts_with(&src_norm) {
        return Err(OpError::InvalidInput(format!(
            "cannot {verb} {} into its own subfolder {}",
            src.display(),
            dest.display()
        )));
    }
    Ok(())
}

/// True when `path` is `ancestor` itself or inside it, comparing
/// normalized absolute forms (symlinked parents, `.`/`..`).
pub(crate) fn is_same_or_descendant(path: &Path, ancestor: &Path) -> bool {
    normalized_absolute(path).starts_with(normalized_absolute(ancestor))
}

static PARTIAL_SEQ: AtomicU64 = AtomicU64::new(0);

/// Sibling temp path for an in-progress file copy. The partial
/// file never carries the destination name, so a cancelled or
/// failed copy cannot be mistaken for a complete one, and an
/// overwrite keeps the old destination until the new bytes are
/// fully written.
fn partial_path(dest: &Path) -> PathBuf {
    let seq = PARTIAL_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let name = format!(".crabby-partial-{}-{seq}-{nanos}", std::process::id());
    match dest.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(name),
        _ => PathBuf::from(name),
    }
}

/// Create the partial-copy temp exclusively (a pre-planted file
/// or symlink at a guessed name must never be written through)
/// and owner-only on Unix until the source permissions are
/// applied, so copied bytes are never briefly world-readable.
fn create_partial(dest: &Path) -> OpResult<(PathBuf, fs::File)> {
    for _ in 0..16 {
        let partial = partial_path(dest);
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&partial) {
            Ok(file) => return Ok((partial, file)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Err(OpError::InvalidInput(
        "could not create a unique partial-copy temp file".into(),
    ))
}

struct Totals {
    files: u64,
    bytes: u64,
}

/// Progress totals for a copy. Directory symlinks are followed
/// (the copy dereferences them into real trees) but only down a
/// canonical-ancestor chain: a link back to an ancestor, or
/// nesting past the copy depth bound, contributes zero instead
/// of recursing forever. The previous walk followed links via
/// `DirEntry::metadata` with no cycle check, so copying a tree
/// containing a link loop hung in measurement before the copy
/// (which had the ancestor guard) ever started.
fn measure(path: &Path) -> Totals {
    measure_mode(path, false)
}

fn measure_mode(path: &Path, preserve_links: bool) -> Totals {
    measure_inner(path, &mut Vec::new(), preserve_links)
}

fn measure_inner(path: &Path, ancestors: &mut Vec<PathBuf>, preserve_links: bool) -> Totals {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(_) => return Totals { files: 0, bytes: 0 },
    };
    if meta.file_type().is_symlink() {
        if preserve_links {
            // Recreated as a link: one item, no bytes move.
            return Totals { files: 1, bytes: 0 };
        }
        return match fs::metadata(path) {
            Ok(target) if target.is_dir() => measure_dir(path, ancestors, preserve_links),
            Ok(target) => Totals {
                files: 1,
                bytes: target.len(),
            },
            // Broken link: recreated as a link, no bytes move.
            Err(_) => Totals { files: 1, bytes: 0 },
        };
    }
    if meta.is_dir() {
        measure_dir(path, ancestors, preserve_links)
    } else {
        Totals {
            files: 1,
            bytes: meta.len(),
        }
    }
}

fn measure_dir(path: &Path, ancestors: &mut Vec<PathBuf>, preserve_links: bool) -> Totals {
    if ancestors.len() > MAX_TREE_DEPTH {
        return Totals { files: 0, bytes: 0 };
    }
    let canon = fs::canonicalize(path).unwrap_or_else(|_| normalized_absolute(path));
    if ancestors.contains(&canon) {
        return Totals { files: 0, bytes: 0 };
    }
    ancestors.push(canon);
    let (mut files, mut bytes) = (0u64, 0u64);
    // Collect before recursing: holding the ReadDir iterator
    // (a large find-data buffer on Windows) in every frame
    // multiplies stack use per level.
    let children: Vec<PathBuf> = fs::read_dir(path)
        .map(|read| read.flatten().map(|item| item.path()).collect())
        .unwrap_or_default();
    for child_path in &children {
        let child = measure_inner(child_path, ancestors, preserve_links);
        files = files.saturating_add(child.files);
        bytes = bytes.saturating_add(child.bytes);
    }
    ancestors.pop();
    Totals { files, bytes }
}

/// Deepest folder nesting a tree copy/delete/measure will walk.
/// Bounds recursion (stack) on adversarial or pathological
/// trees; deeper items are reported as failures, not crashed on.
/// 64, not deeper: the walk recurses per level and a Windows
/// thread's default 1 MiB stack overflowed (STATUS_STACK_OVERFLOW)
/// at 256 levels of debug frames before this bound could fire.
pub const MAX_TREE_DEPTH: usize = 64;

struct ProgressState<'a> {
    totals: Totals,
    /// Progress counters: advance for copied, skipped, and
    /// in-flight items alike, so the bar reaches the total.
    files_done: u64,
    bytes_done: u64,
    /// Landed counters for the report: only items whose bytes
    /// (or link) actually arrived. Skipped items and the partial
    /// bytes of a failed/cancelled file never count here.
    files_copied: u64,
    bytes_copied: u64,
    /// Move-fallback mode: recreate symlinks as links instead of
    /// dereferencing them, so a cross-volume move preserves what
    /// a same-volume rename would have.
    preserve_links: bool,
    /// First landed destination per source hardlink identity
    /// (device, inode), so later links to the same file are
    /// recreated as hardlinks instead of independent copies.
    hardlinks: std::collections::HashMap<(u64, u64), PathBuf>,
    callback: &'a mut dyn FnMut(&OpProgress),
    cancel: &'a AtomicBool,
    failures: Vec<OpFailure>,
    total_failures: u64,
}

impl ProgressState<'_> {
    fn record(&mut self, path: &Path, err: &OpError) {
        record_failure(
            &mut self.failures,
            &mut self.total_failures,
            path,
            err.to_string(),
        );
    }
    /// Error signalling "children failed and are already recorded
    /// in this state" so ancestors do not record them again.
    fn partial(&self) -> OpError {
        OpError::Partial {
            failures: self.failures.clone(),
            total_failures: self.total_failures,
        }
    }
}

impl ProgressState<'_> {
    fn report(&mut self, current: &Path) {
        (self.callback)(&OpProgress {
            current_file: current.to_path_buf(),
            files_done: self.files_done,
            files_total: self.totals.files,
            bytes_done: self.bytes_done,
            bytes_total: self.totals.bytes,
        });
    }
}

fn copy_file(src: &Path, dest: &Path, overwrite: bool, state: &mut ProgressState) -> OpResult<()> {
    check_cancel(state.cancel)?;
    if let Ok(meta) = fs::symlink_metadata(dest) {
        if meta.is_dir() && !meta.file_type().is_symlink() {
            return Err(OpError::InvalidInput(format!(
                "destination is a folder: {}",
                dest.display()
            )));
        }
        if !overwrite {
            return Err(OpError::Conflict(dest.to_path_buf()));
        }
    }
    // Refuse fifos/sockets/devices before opening: opening a
    // fifo for reading blocks until a writer appears, which
    // would hang the whole operation on one stray special file.
    let src_meta = fs::metadata(src)?;
    if !src_meta.is_file() {
        return Err(OpError::InvalidInput(format!(
            "unsupported special file: {}",
            src.display()
        )));
    }
    // Hardlink identity (Unix): overwriting another link to the
    // same inode is a no-op that must keep the link relationship
    // (partial+rename would silently break it); a later tree
    // entry hardlinked to an already-copied file is recreated as
    // a hardlink to the first destination, not an independent
    // copy that would diverge on the next edit. If the
    // destination filesystem cannot hardlink (FAT, some network
    // mounts), fall through to a byte copy instead of failing.
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if src_meta.nlink() > 1 {
            let key = (src_meta.dev(), src_meta.ino());
            if overwrite {
                if let Ok(dest_meta) = fs::symlink_metadata(dest) {
                    if dest_meta.is_file() && dest_meta.dev() == key.0 && dest_meta.ino() == key.1 {
                        state
                            .hardlinks
                            .entry(key)
                            .or_insert_with(|| dest.to_path_buf());
                        state.files_done += 1;
                        state.files_copied += 1;
                        state.bytes_done = state.bytes_done.saturating_add(src_meta.len());
                        state.bytes_copied = state.bytes_copied.saturating_add(src_meta.len());
                        state.report(src);
                        return Ok(());
                    }
                }
            }
            if let Some(first) = state.hardlinks.get(&key).cloned() {
                if first != dest && fs::symlink_metadata(&first).is_ok() {
                    // Link under a partial sibling name, then rename
                    // over the destination: an existing destination
                    // survives until the link is known-good, and a
                    // destination symlink is replaced, never followed.
                    let mut linked = false;
                    for _ in 0..16 {
                        let partial = partial_path(dest);
                        match fs::hard_link(&first, &partial) {
                            Ok(()) => {
                                match fs::rename(&partial, dest) {
                                    Ok(()) => linked = true,
                                    Err(_) => {
                                        let _ = fs::remove_file(&partial);
                                    }
                                }
                                break;
                            }
                            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                            Err(_) => break, // cannot hardlink here: byte copy
                        }
                    }
                    if linked {
                        state.files_done += 1;
                        state.files_copied += 1;
                        state.bytes_done = state.bytes_done.saturating_add(src_meta.len());
                        state.bytes_copied = state.bytes_copied.saturating_add(src_meta.len());
                        state.report(src);
                        return Ok(());
                    }
                }
            }
        }
    }
    let mut input = fs::File::open(src)?;
    let src_meta = Some(src_meta);
    let (partial, mut output) = create_partial(dest)?;
    let mut written: u64 = 0;
    let result = (|| -> OpResult<()> {
        let mut buf = [0u8; 128 * 1024];
        loop {
            check_cancel(state.cancel)?;
            let n = input.read(&mut buf)?;
            if n == 0 {
                break;
            }
            output.write_all(&buf[..n])?;
            written = written.saturating_add(n as u64);
            state.bytes_done = state.bytes_done.saturating_add(n as u64);
            state.report(src);
        }
        output.flush()?;
        // Preserve permissions and modification time best-effort
        // (a filesystem that cannot store them still gets the
        // bytes; the copy is not failed for metadata alone).
        if let Some(meta) = &src_meta {
            let _ = output.set_permissions(meta.permissions());
            if let Ok(modified) = meta.modified() {
                let _ = output.set_modified(modified);
            }
        }
        drop(output);
        // Replace only now that the new file is complete. Rename
        // over a symlink replaces the link itself, never writes
        // through it to a target outside the destination folder.
        fs::rename(&partial, dest)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&partial);
    }
    result?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let Some(meta) = &src_meta {
            if meta.nlink() > 1 {
                state
                    .hardlinks
                    .entry((meta.dev(), meta.ino()))
                    .or_insert_with(|| dest.to_path_buf());
            }
        }
    }
    state.files_done += 1;
    state.files_copied += 1;
    state.bytes_copied = state.bytes_copied.saturating_add(written);
    state.report(src);
    Ok(())
}

fn copy_recursive(
    src: &Path,
    dest: &Path,
    policy: ConflictPolicy,
    state: &mut ProgressState,
    ancestors: &mut Vec<PathBuf>,
) -> OpResult<()> {
    check_cancel(state.cancel)?;
    if ancestors.len() > MAX_TREE_DEPTH {
        return Err(OpError::InvalidInput(format!(
            "folder nesting too deep to copy safely: {}",
            src.display()
        )));
    }
    let meta = fs::symlink_metadata(src)?;
    if meta.file_type().is_symlink() && state.preserve_links {
        // Move fallback: a link moves as a link (file, folder, or
        // broken), exactly as a same-volume rename would keep it.
        return copy_link(src, dest, policy, state);
    }
    if meta.file_type().is_symlink() {
        // Copy the link target's contents for files; a directory
        // link is copied as a real tree, but a link back to an
        // ancestor folder would recurse forever, so the canonical
        // ancestor chain is checked in copy_dir. A broken link
        // has no contents to copy: recreate the link itself
        // (Unix) instead of failing the whole tree for it.
        match fs::metadata(src) {
            Ok(target_meta) if target_meta.is_dir() => {
                return copy_dir(src, dest, policy, state, ancestors)
            }
            Ok(target_meta) if target_meta.is_file() => {
                return copy_file(src, dest, policy == ConflictPolicy::Overwrite, state)
            }
            Ok(_) => {
                return Err(OpError::InvalidInput(format!(
                    "unsupported special file: {}",
                    src.display()
                )))
            }
            Err(_) => return copy_link(src, dest, policy, state),
        }
    }
    if meta.is_dir() {
        copy_dir(src, dest, policy, state, ancestors)
    } else if meta.is_file() {
        copy_file(src, dest, policy == ConflictPolicy::Overwrite, state)
    } else {
        Err(OpError::InvalidInput(format!(
            "unsupported special file: {}",
            src.display()
        )))
    }
}

/// Recreate a symlink at the destination with its exact target
/// text (broken links in copy mode; every link in move-fallback
/// preserve mode). Only Unix can do this unprivileged and
/// type-agnostically; Windows needs the file/folder link type,
/// taken from the target when it exists, and a broken link there
/// is an honest per-item failure, never a silent skip.
#[cfg(unix)]
fn copy_link(
    src: &Path,
    dest: &Path,
    policy: ConflictPolicy,
    state: &mut ProgressState,
) -> OpResult<()> {
    let target = fs::read_link(src)?;
    if let Ok(meta) = fs::symlink_metadata(dest) {
        if meta.is_dir() && !meta.file_type().is_symlink() {
            return Err(OpError::InvalidInput(format!(
                "destination is a folder: {}",
                dest.display()
            )));
        }
        if policy != ConflictPolicy::Overwrite {
            return Err(OpError::Conflict(dest.to_path_buf()));
        }
        fs::remove_file(dest)?;
    }
    std::os::unix::fs::symlink(&target, dest)?;
    state.files_done += 1;
    state.files_copied += 1;
    state.report(src);
    Ok(())
}

#[cfg(not(unix))]
fn copy_link(
    src: &Path,
    dest: &Path,
    policy: ConflictPolicy,
    state: &mut ProgressState,
) -> OpResult<()> {
    let target = fs::read_link(src)?;
    if let Ok(meta) = fs::symlink_metadata(dest) {
        if meta.is_dir() && !meta.file_type().is_symlink() {
            return Err(OpError::InvalidInput(format!(
                "destination is a folder: {}",
                dest.display()
            )));
        }
        if policy != ConflictPolicy::Overwrite {
            return Err(OpError::Conflict(dest.to_path_buf()));
        }
        fs::remove_file(dest)?;
    }
    #[cfg(windows)]
    {
        // Windows links are typed; a broken link's type is
        // unknowable, so only links with a live target recreate.
        match fs::metadata(src) {
            Ok(meta) if meta.is_dir() => std::os::windows::fs::symlink_dir(&target, dest)?,
            Ok(_) => std::os::windows::fs::symlink_file(&target, dest)?,
            Err(_) => {
                return Err(OpError::InvalidInput(format!(
                    "broken link cannot be recreated on this platform: {}",
                    src.display()
                )))
            }
        }
        state.files_done += 1;
        state.files_copied += 1;
        state.report(src);
        return Ok(());
    }
    #[cfg(not(windows))]
    {
        let _ = (target, state);
        Err(OpError::InvalidInput(format!(
            "link cannot be recreated on this platform: {}",
            src.display()
        )))
    }
}

fn copy_dir(
    src: &Path,
    dest: &Path,
    policy: ConflictPolicy,
    state: &mut ProgressState,
    ancestors: &mut Vec<PathBuf>,
) -> OpResult<()> {
    let canon = fs::canonicalize(src).unwrap_or_else(|_| normalized_absolute(src));
    if ancestors.contains(&canon) {
        return Err(OpError::InvalidInput(format!(
            "cannot copy {}: it links back to an ancestor folder",
            src.display()
        )));
    }
    // Merging into an existing real folder is the Explorer
    // behaviour; merging through a symlink or onto a file is
    // not: the first writes outside the chosen destination,
    // the second can only fail cryptically inside create_dir_all.
    if let Ok(meta) = fs::symlink_metadata(dest) {
        if meta.file_type().is_symlink() {
            return Err(OpError::InvalidInput(format!(
                "destination is a link, refusing to copy a folder through it: {}",
                dest.display()
            )));
        }
        if !meta.is_dir() {
            return Err(OpError::InvalidInput(format!(
                "destination is a file: {}",
                dest.display()
            )));
        }
    }
    fs::create_dir_all(dest)?;
    ancestors.push(canon);
    // Continue past per-child failures: one unreadable, special,
    // or conflicting item must not abandon the rest of the tree.
    // Failures are recorded in the state and surfaced once, at
    // the top, as a Partial/report. Cancellation still stops
    // immediately.
    let failures_before = state.total_failures;
    let mut result = Ok(());
    // Collect entry names before recursing (see measure_dir:
    // the live ReadDir iterator inflates every stack frame).
    let entries: io::Result<Vec<io::Result<(PathBuf, std::ffi::OsString)>>> = fs::read_dir(src)
        .map(|read| {
            read.map(|item| item.map(|item| (item.path(), item.file_name())))
                .collect()
        });
    match entries {
        Ok(entries) => {
            for entry in entries {
                let (child_src, file_name) = match entry {
                    Ok(pair) => pair,
                    Err(e) => {
                        state.record(src, &OpError::Io(e));
                        continue;
                    }
                };
                if let Err(e) = check_cancel(state.cancel) {
                    result = Err(e);
                    break;
                }
                let child_dest = dest.join(&file_name);
                // Folder-into-folder merges under every policy
                // except Rename (keep both trees): Skip/Fail then
                // decide the conflicting files inside, instead of
                // abandoning the whole subtree including its
                // non-conflicting new files. Type mismatches
                // (folder onto file/link) still resolve as
                // conflicts below.
                let child_is_dir = match fs::symlink_metadata(&child_src) {
                    Ok(m) if m.file_type().is_symlink() => {
                        !state.preserve_links
                            && fs::metadata(&child_src)
                                .map(|t| t.is_dir())
                                .unwrap_or(false)
                    }
                    Ok(m) => m.is_dir(),
                    Err(_) => false,
                };
                let dest_is_real_dir = fs::symlink_metadata(&child_dest)
                    .map(|m| m.is_dir() && !m.file_type().is_symlink())
                    .unwrap_or(false);
                let step = if child_is_dir && dest_is_real_dir && policy != ConflictPolicy::Rename {
                    copy_recursive(&child_src, &child_dest, policy, state, ancestors)
                } else {
                    match resolve_conflict(&child_dest, policy) {
                        Ok(Some(resolved)) => {
                            copy_recursive(&child_src, &resolved, policy, state, ancestors)
                        }
                        Ok(None) => {
                            let skipped = measure_mode(&child_src, state.preserve_links);
                            state.files_done += skipped.files;
                            state.bytes_done = state.bytes_done.saturating_add(skipped.bytes);
                            state.report(&child_src);
                            Ok(())
                        }
                        Err(e) => Err(e),
                    }
                };
                match step {
                    Ok(()) => {}
                    Err(OpError::Cancelled) => {
                        result = Err(OpError::Cancelled);
                        break;
                    }
                    // Already recorded by the nested copy_dir.
                    Err(OpError::Partial { .. }) => {}
                    Err(e) => state.record(&child_src, &e),
                }
            }
        }
        Err(e) => result = Err(e.into()),
    }
    if result.is_ok() && state.total_failures > failures_before {
        result = Err(state.partial());
    }
    ancestors.pop();
    // Folder mtime/permissions after children (writing children
    // bumps the folder time, so stamp last), best-effort.
    if let Ok(meta) = fs::metadata(src) {
        let _ = fs::set_permissions(dest, meta.permissions());
        if let Ok(modified) = meta.modified() {
            // Windows needs a write handle for set_modified;
            // Unix cannot open a directory for writing, so fall
            // back to a read handle there.
            let dir = fs::OpenOptions::new()
                .write(true)
                .open(dest)
                .or_else(|_| fs::File::open(dest));
            if let Ok(dir) = dir {
                let _ = dir.set_modified(modified);
            }
        }
    }
    result
}

/// Copy a file or folder tree to `dest` (the full destination path,
/// including the new name), attempting every item in the tree.
/// Per-item failures (unreadable, special file, link cycle,
/// conflict under `Fail`, too-deep nesting) are aggregated into
/// the returned [`CopyReport`] while siblings still copy;
/// cancellation and top-level problems (missing source, skip
/// resolution) are errors. [`copy_path`] is the strict wrapper.
pub fn copy_path_report(
    src: &Path,
    dest: &Path,
    policy: ConflictPolicy,
    cancel: &AtomicBool,
    progress: &mut dyn FnMut(&OpProgress),
) -> OpResult<CopyReport> {
    copy_path_report_mode(src, dest, policy, cancel, progress, false)
}

fn copy_path_report_mode(
    src: &Path,
    dest: &Path,
    policy: ConflictPolicy,
    cancel: &AtomicBool,
    progress: &mut dyn FnMut(&OpProgress),
    preserve_links: bool,
) -> OpResult<CopyReport> {
    if fs::symlink_metadata(src).is_err() {
        return Err(OpError::NotFound(src.to_path_buf()));
    }
    // Folder-into-folder merge (see ConflictPolicy): Skip/Fail
    // decide conflicting files inside the merge, they do not
    // abandon the whole tree. Rename keeps both trees.
    let src_is_dir = match fs::symlink_metadata(src) {
        Ok(m) if m.file_type().is_symlink() => {
            !preserve_links && fs::metadata(src).map(|t| t.is_dir()).unwrap_or(false)
        }
        Ok(m) => m.is_dir(),
        Err(_) => false,
    };
    let dest_is_real_dir = fs::symlink_metadata(dest)
        .map(|m| m.is_dir() && !m.file_type().is_symlink())
        .unwrap_or(false);
    let resolved = if src_is_dir && dest_is_real_dir && policy != ConflictPolicy::Rename {
        dest.to_path_buf()
    } else {
        match resolve_conflict(dest, policy)? {
            Some(p) => p,
            None => {
                return Ok(CopyReport {
                    destination: None,
                    files_copied: 0,
                    bytes_copied: 0,
                    failures: Vec::new(),
                    total_failures: 0,
                })
            }
        }
    };
    // Guard before creating anything: a refused self-copy must
    // not leave freshly created folders inside the source.
    guard_not_self_or_descendant(src, &resolved, "copy")?;
    if let Some(parent) = resolved.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let mut state = ProgressState {
        totals: measure_mode(src, preserve_links),
        files_done: 0,
        bytes_done: 0,
        files_copied: 0,
        bytes_copied: 0,
        preserve_links,
        hardlinks: std::collections::HashMap::new(),
        callback: progress,
        cancel,
        failures: Vec::new(),
        total_failures: 0,
    };
    state.report(src);
    match copy_recursive(src, &resolved, policy, &mut state, &mut Vec::new()) {
        Ok(()) | Err(OpError::Partial { .. }) => {}
        Err(OpError::Cancelled) => return Err(OpError::Cancelled),
        Err(e) => state.record(src, &e),
    }
    Ok(CopyReport {
        destination: if fs::symlink_metadata(&resolved).is_ok() {
            Some(resolved)
        } else {
            None
        },
        files_copied: state.files_copied,
        bytes_copied: state.bytes_copied,
        failures: state.failures,
        total_failures: state.total_failures,
    })
}

/// Strict [`copy_path_report`]: any per-item failure becomes
/// [`OpError::Partial`] (successes stay in place). Returns the
/// actual destination used, or `None` if skipped due to
/// [`ConflictPolicy::Skip`].
pub fn copy_path(
    src: &Path,
    dest: &Path,
    policy: ConflictPolicy,
    cancel: &AtomicBool,
    progress: &mut dyn FnMut(&OpProgress),
) -> OpResult<Option<PathBuf>> {
    copy_path_mode(src, dest, policy, cancel, progress, false)
}

fn copy_path_mode(
    src: &Path,
    dest: &Path,
    policy: ConflictPolicy,
    cancel: &AtomicBool,
    progress: &mut dyn FnMut(&OpProgress),
    preserve_links: bool,
) -> OpResult<Option<PathBuf>> {
    let report = copy_path_report_mode(src, dest, policy, cancel, progress, preserve_links)?;
    if report.is_complete() {
        Ok(report.destination)
    } else {
        Err(OpError::Partial {
            failures: report.failures,
            total_failures: report.total_failures,
        })
    }
}

/// Move a file or folder. Uses rename when possible; falls back to
/// copy + delete across filesystems. Returns the actual destination,
/// or `None` if skipped.
pub fn move_path(
    src: &Path,
    dest: &Path,
    policy: ConflictPolicy,
    cancel: &AtomicBool,
    progress: &mut dyn FnMut(&OpProgress),
) -> OpResult<Option<PathBuf>> {
    if fs::symlink_metadata(src).is_err() {
        return Err(OpError::NotFound(src.to_path_buf()));
    }
    check_cancel(cancel)?;
    // Moving onto itself is a no-op success (Explorer keeps the
    // item); into its own subtree is refused before rename can
    // fail and the copy+delete fallback can do damage.
    if normalized_absolute(src) == normalized_absolute(dest) {
        return Ok(Some(dest.to_path_buf()));
    }
    guard_not_self_or_descendant(src, dest, "move")?;
    let resolved = match resolve_conflict(dest, policy)? {
        Some(p) => p,
        None => return Ok(None),
    };
    guard_not_self_or_descendant(src, &resolved, "move")?;
    if let Some(parent) = resolved.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    // Overwrite must never destroy the old destination before the
    // replacement is known-good: a cancelled or failed cross-device
    // copy previously left neither old nor new item. Stage the old
    // item aside under a unique sibling name, land the move, and
    // only then delete the staged copy; on any failure remove the
    // partial replacement and put the old item back.
    let mut staged: Option<PathBuf> = None;
    if policy == ConflictPolicy::Overwrite
        && fs::symlink_metadata(&resolved).is_ok()
        && normalized_absolute(&resolved) != normalized_absolute(src)
    {
        let backup = loop {
            let candidate = partial_path(&resolved);
            if fs::symlink_metadata(&candidate).is_err() {
                break candidate;
            }
        };
        fs::rename(&resolved, &backup)?;
        staged = Some(backup);
    }
    let landed = (|| -> OpResult<PathBuf> {
        match fs::rename(src, &resolved) {
            Ok(()) => {
                let totals = measure(&resolved);
                progress(&OpProgress {
                    current_file: src.to_path_buf(),
                    files_done: totals.files,
                    files_total: totals.files,
                    bytes_done: totals.bytes,
                    bytes_total: totals.bytes,
                });
                Ok(resolved.clone())
            }
            Err(_) => {
                // Cross-device or other rename failure: copy then
                // delete. Fail (not Overwrite) so an item that raced
                // into the destination is never clobbered. Links
                // are preserved as links: a move must not turn a
                // symlink into a real file/tree just because it
                // crossed a volume.
                let copied =
                    copy_path_mode(src, &resolved, ConflictPolicy::Fail, cancel, progress, true)?
                        .ok_or_else(|| OpError::InvalidInput("move copy was skipped".into()))?;
                remove_any(src)?;
                Ok(copied)
            }
        }
    })();
    match landed {
        Ok(actual) => {
            if let Some(backup) = staged {
                // The replacement is in place; deleting the staged
                // old item is the point of no return. If that
                // deletion fails the move itself still succeeded,
                // so name the leftover instead of pretending the
                // whole move failed (a retry would then be wrong).
                if let Err(e) = remove_any(&backup) {
                    return Err(OpError::InvalidInput(format!(
                        "moved to {}, but the replaced item could not be removed and remains at {}: {e}",
                        actual.display(),
                        backup.display()
                    )));
                }
            }
            Ok(Some(actual))
        }
        Err(e) => {
            if let Some(backup) = staged {
                // Drop any partial replacement, restore the old item.
                if fs::symlink_metadata(&resolved).is_ok() {
                    let _ = remove_any(&resolved);
                }
                if let Err(restore) = fs::rename(&backup, &resolved) {
                    return Err(OpError::InvalidInput(format!(
                        "{e}; restoring the replaced item also failed ({restore}); it remains at {}",
                        backup.display()
                    )));
                }
            }
            Err(e)
        }
    }
}

/// Permanently delete a file or folder tree, attempting every
/// item: failures are aggregated into [`DeleteReport`] while
/// siblings still delete. Symlinks are removed as links, never
/// followed. Folders inside the tree that lack owner write
/// permission get it added (best-effort, only within the tree
/// being deleted) so a copied read-only tree can still be
/// removed; the tree root's parent is never modified.
/// Cancellation stops between items and is an error, with the
/// already-deleted prefix honestly gone.
pub fn delete_path_report(path: &Path, cancel: &AtomicBool) -> OpResult<DeleteReport> {
    guard_not_root(path, "delete")?;
    delete_impl(path, cancel, None)
}

/// [`delete_path_report`] reporting each removed item, so a
/// queue UI can pause between items (the callback blocks while
/// paused) and show real progress instead of one start event.
/// Totals are counted up front (links counted, never followed);
/// cancellation is honoured during the count and between items,
/// with the already-deleted prefix honestly gone.
pub fn delete_path_report_progress(
    path: &Path,
    cancel: &AtomicBool,
    progress: &mut dyn FnMut(&OpProgress),
) -> OpResult<DeleteReport> {
    guard_not_root(path, "delete")?;
    delete_impl(path, cancel, Some(progress))
}

/// Strict [`delete_path_report`]: any per-item failure becomes
/// [`OpError::Partial`].
pub fn delete_path(path: &Path, cancel: &AtomicBool) -> OpResult<()> {
    guard_not_root(path, "delete")?;
    let report = delete_impl(path, cancel, None)?;
    if report.is_complete() {
        Ok(())
    } else {
        Err(OpError::Partial {
            failures: report.failures,
            total_failures: report.total_failures,
        })
    }
}

fn delete_impl(
    path: &Path,
    cancel: &AtomicBool,
    mut progress: Option<&mut dyn FnMut(&OpProgress)>,
) -> OpResult<DeleteReport> {
    if fs::symlink_metadata(path).is_err() {
        return Err(OpError::NotFound(path.to_path_buf()));
    }
    check_cancel(cancel)?;
    // Entry total for progress (files, links, folders; links are
    // counted as entries, never followed). Raced/vanished entries
    // simply make the total approximate; removed is exact.
    let mut entries_total: u64 = 0;
    if progress.is_some() {
        let mut stack = vec![path.to_path_buf()];
        while let Some(item) = stack.pop() {
            entries_total = entries_total.saturating_add(1);
            if entries_total % 1024 == 0 {
                check_cancel(cancel)?;
            }
            if let Ok(meta) = fs::symlink_metadata(&item) {
                if meta.is_dir() && !meta.file_type().is_symlink() {
                    if let Ok(read) = fs::read_dir(&item) {
                        for child in read.flatten() {
                            stack.push(child.path());
                        }
                    }
                }
            }
        }
    }
    let mut report = DeleteReport {
        removed: 0,
        failures: Vec::new(),
        total_failures: 0,
    };
    // Iterative post-order: recursion depth is not bounded by
    // tree depth, and a failure in one branch cannot strand
    // the rest of the stack.
    let mut stack: Vec<(PathBuf, bool)> = vec![(path.to_path_buf(), false)];
    while let Some((item, expanded)) = stack.pop() {
        check_cancel(cancel)?;
        let meta = match fs::symlink_metadata(&item) {
            Ok(m) => m,
            // Raced with another deleter: already gone is the
            // requested end state.
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                report.removed += 1;
                if let Some(callback) = progress.as_deref_mut() {
                    callback(&OpProgress {
                        current_file: item.clone(),
                        files_done: report.removed,
                        files_total: entries_total.max(report.removed),
                        bytes_done: 0,
                        bytes_total: 0,
                    });
                }
                continue;
            }
            Err(e) => {
                record_failure(
                    &mut report.failures,
                    &mut report.total_failures,
                    &item,
                    e.to_string(),
                );
                if let Some(callback) = progress.as_deref_mut() {
                    callback(&OpProgress {
                        current_file: item.clone(),
                        files_done: report.removed,
                        files_total: entries_total.max(report.removed),
                        bytes_done: 0,
                        bytes_total: 0,
                    });
                }
                continue;
            }
        };
        if meta.is_dir() && !meta.file_type().is_symlink() {
            if !expanded {
                make_owner_writable(&item);
                stack.push((item.clone(), true));
                match fs::read_dir(&item) {
                    Ok(read) => {
                        for child in read {
                            match child {
                                Ok(child) => stack.push((child.path(), false)),
                                Err(e) => record_failure(
                                    &mut report.failures,
                                    &mut report.total_failures,
                                    &item,
                                    e.to_string(),
                                ),
                            }
                        }
                    }
                    Err(e) => record_failure(
                        &mut report.failures,
                        &mut report.total_failures,
                        &item,
                        e.to_string(),
                    ),
                }
            } else {
                match fs::remove_dir(&item) {
                    Ok(()) => report.removed += 1,
                    Err(e) => record_failure(
                        &mut report.failures,
                        &mut report.total_failures,
                        &item,
                        e.to_string(),
                    ),
                }
            }
        } else {
            match remove_file_retry(&item) {
                Ok(()) => report.removed += 1,
                Err(e) => record_failure(
                    &mut report.failures,
                    &mut report.total_failures,
                    &item,
                    e.to_string(),
                ),
            }
        }
        if let Some(callback) = progress.as_deref_mut() {
            callback(&OpProgress {
                current_file: item.clone(),
                files_done: report.removed,
                files_total: entries_total.max(report.removed),
                bytes_done: 0,
                bytes_total: 0,
            });
        }
    }
    Ok(report)
}

/// Add owner rwx to a folder inside a tree being deleted, only
/// when missing, best-effort (a folder owned by someone else
/// keeps its mode and its children fail into the report).
#[cfg(unix)]
fn make_owner_writable(dir: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(meta) = fs::metadata(dir) {
        let mode = meta.permissions().mode();
        if mode & 0o700 != 0o700 {
            let _ = fs::set_permissions(dir, fs::Permissions::from_mode(mode | 0o700));
        }
    }
}

#[cfg(not(unix))]
fn make_owner_writable(_dir: &Path) {}

fn remove_file_retry(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) => {
            // Windows refuses to delete read-only files; clearing
            // the attribute on a file being deleted is the
            // Explorer behaviour. Elsewhere the error stands.
            #[cfg(windows)]
            {
                if let Ok(meta) = fs::metadata(path) {
                    let mut perms = meta.permissions();
                    if perms.readonly() {
                        perms.set_readonly(false);
                        if fs::set_permissions(path, perms).is_ok() {
                            return fs::remove_file(path);
                        }
                    }
                }
            }
            Err(e)
        }
    }
}

/// Refuse whole-filesystem targets: a path with no file name and
/// no parent (`/`, a Windows drive root) is never a legitimate
/// delete/trash operand, and `remove_dir_all` on it would be
/// catastrophic if a caller ever passed one through.
fn guard_not_root(path: &Path, verb: &str) -> OpResult<()> {
    let has_dotdot = path.components().any(|c| {
        matches!(
            c,
            std::path::Component::ParentDir | std::path::Component::CurDir
        )
    });
    if path.parent().is_none()
        || has_dotdot
        || path.file_name().is_none() && path.parent() == Some(Path::new(""))
    {
        return Err(OpError::InvalidInput(format!(
            "refusing to {verb} a filesystem root: {}",
            path.display()
        )));
    }
    Ok(())
}

fn remove_any(path: &Path) -> OpResult<()> {
    let cancel = AtomicBool::new(false);
    let report = delete_impl(path, &cancel, None)?;
    if report.is_complete() {
        Ok(())
    } else {
        Err(OpError::Partial {
            failures: report.failures,
            total_failures: report.total_failures,
        })
    }
}

/// Whether two paths name the same filesystem object (the
/// case-only-rename occupant check). Identity is (device,
/// inode) on Unix; elsewhere canonical paths compared
/// case-insensitively, matching default Windows/macOS volumes.
fn same_file(a: &Path, b: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        match (fs::metadata(a), fs::metadata(b)) {
            (Ok(ma), Ok(mb)) => ma.dev() == mb.dev() && ma.ino() == mb.ino(),
            _ => false,
        }
    }
    #[cfg(not(unix))]
    {
        match (fs::canonicalize(a), fs::canonicalize(b)) {
            (Ok(ca), Ok(cb)) => {
                ca.to_string_lossy().to_lowercase() == cb.to_string_lossy().to_lowercase()
            }
            _ => false,
        }
    }
}

/// Rename in place (same directory). Returns the new path.
pub fn rename_path(path: &Path, new_name: &str) -> OpResult<PathBuf> {
    // Same union of POSIX + Windows/Explorer name rules as batch
    // rename, so a name accepted here is legal on every platform
    // (reserved device names, trailing dot/space, forbidden
    // characters, 255-byte cap included).
    crate::rename::validate_new_name(new_name)
        .map_err(|why| OpError::InvalidInput(format!("bad name {new_name:?}: {why}")))?;
    if fs::symlink_metadata(path).is_err() {
        return Err(OpError::NotFound(path.to_path_buf()));
    }
    let dest = path
        .parent()
        .map(|p| p.join(new_name))
        .unwrap_or_else(|| PathBuf::from(new_name));
    if dest == path {
        return Ok(dest);
    }
    // symlink_metadata, not exists(): a broken symlink at the
    // destination is occupied. A case-only rename (a.txt -> A.txt)
    // is allowed even where the filesystem folds case: the only
    // occupant is the item itself.
    let case_only = path
        .file_name()
        .map(|n| n.to_string_lossy().to_lowercase() == new_name.to_lowercase())
        .unwrap_or(false);
    if fs::symlink_metadata(&dest).is_ok() && !(case_only && same_file(path, &dest)) {
        // On a case-sensitive filesystem a distinct file that
        // differs only by case is a real occupant: renaming
        // onto it would silently destroy it.
        return Err(OpError::Conflict(dest));
    }
    fs::rename(path, &dest)?;
    Ok(dest)
}

// ---------------------------------------------------------------------------
// Trash + undo
// ---------------------------------------------------------------------------

/// Explicit flat trash directory override (`$CRABBY_TRASH_DIR`),
/// when set and non-empty. An override pins every delete to
/// that one directory (hosts/tests); without it deletes route
/// per-volume (see [`move_to_trash`]).
pub fn trash_override_dir() -> Option<PathBuf> {
    std::env::var_os("CRABBY_TRASH_DIR")
        .filter(|dir| !dir.is_empty())
        .map(PathBuf::from)
}

/// Legacy flat fallback trash directory: `$CRABBY_TRASH_DIR`,
/// else `.crabby-trash` under home, else `./.trash`. Kept for
/// journal recovery callers that still name a flat folder;
/// new delete paths route per-volume instead.
pub fn trash_dir() -> PathBuf {
    if let Some(dir) = trash_override_dir() {
        return dir;
    }
    if let Some(home) = crate::entry::home_dir() {
        return home.join(".crabby-trash");
    }
    PathBuf::from(".trash")
}

/// Move an item into its own volume's trash (home trash on the
/// home volume, the volume's `.Trash/<uid>` / `.Trash-<uid>`
/// elsewhere, home fallback when the volume cannot be
/// established safely). Returns where it landed
/// (`<trash-root>/files/<name>`), so the item is visible in
/// the Trash browser and undoable. An explicit
/// `$CRABBY_TRASH_DIR` override keeps the flat-directory
/// semantics instead.
pub fn move_to_trash(path: &Path) -> OpResult<PathBuf> {
    let cancel = AtomicBool::new(false);
    move_to_trash_progress_routed(
        path,
        &mut crate::trash_service::TrashRouter::per_volume(),
        &cancel,
        &mut |_| {},
    )
}

/// [`move_to_trash`] through a shared [`crate::trash_service::TrashRouter`]
/// so a batch job resolves each parent folder's volume once.
pub(crate) fn move_to_trash_progress_routed(
    path: &Path,
    router: &mut crate::trash_service::TrashRouter,
    cancel: &AtomicBool,
    progress: &mut dyn FnMut(&OpProgress),
) -> OpResult<PathBuf> {
    if let Some(dir) = trash_override_dir() {
        return move_to_trash_in_mode(path, &dir, cancel, progress);
    }
    guard_not_root(path, "trash")?;
    if fs::symlink_metadata(path).is_err() {
        return Err(OpError::NotFound(path.to_path_buf()));
    }
    match router
        .route(path)
        .trash_with_progress(path, cancel, progress)
    {
        Ok(item) => Ok(item.trashed_path),
        Err(_) if cancel.load(Ordering::Relaxed) => Err(OpError::Cancelled),
        Err(e) => Err(OpError::Io(e)),
    }
}

pub fn move_to_trash_in(path: &Path, trash: &Path) -> OpResult<PathBuf> {
    let cancel = AtomicBool::new(false);
    move_to_trash_in_mode(path, trash, &cancel, &mut |_| {})
}

fn move_to_trash_in_mode(
    path: &Path,
    trash: &Path,
    cancel: &AtomicBool,
    progress: &mut dyn FnMut(&OpProgress),
) -> OpResult<PathBuf> {
    guard_not_root(path, "trash")?;
    if fs::symlink_metadata(path).is_err() {
        return Err(OpError::NotFound(path.to_path_buf()));
    }
    if is_same_or_descendant(trash, path) {
        return Err(OpError::InvalidInput(format!(
            "trash directory {} is inside the item being trashed {}",
            trash.display(),
            path.display()
        )));
    }
    fs::create_dir_all(trash)?;
    let name = path
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_else(|| "item".into());
    let dest = unique_destination(&trash.join(name));
    move_path(path, &dest, ConflictPolicy::Fail, cancel, progress)?
        .ok_or_else(|| OpError::InvalidInput("trash move skipped".into()))
}

/// A prepared Replace: the destination item(s) that would be
/// overwritten are already staged aside, so the copy/move that
/// follows writes into absent names (or merges into a folder
/// whose conflicting children are staged). Complete the
/// operation and record [`ReplacePlan::undo_action`], or call
/// [`ReplacePlan::rollback`] to restore the destination exactly
/// as it was. Dropping a plan without either leaves the stash
/// in place, named `.crabby-replaced-*` next to the destination,
/// so the replaced item is recoverable by hand.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ReplacePlan {
    /// Destination did not exist; nothing staged.
    None,
    /// Whole destination item staged at `<stash>/before`.
    Whole { stash: PathBuf },
    /// Folder merge: overwritten children staged under
    /// `<stash>/before/<relative path>`; `added`/`replaced`
    /// are destination paths (topmost entries only).
    Merge {
        stash: PathBuf,
        added: Vec<PathBuf>,
        replaced: Vec<PathBuf>,
    },
}

impl ReplacePlan {
    /// The undo record for a completed copy/move under this plan.
    pub(crate) fn undo_action(&self, is_move: bool, from: &Path, to: &Path) -> UndoAction {
        match self {
            ReplacePlan::None => {
                if is_move {
                    UndoAction::Move {
                        from: from.to_path_buf(),
                        to: to.to_path_buf(),
                        replaced: None,
                    }
                } else {
                    UndoAction::Copy {
                        from: from.to_path_buf(),
                        to: to.to_path_buf(),
                        replaced: None,
                    }
                }
            }
            ReplacePlan::Whole { stash } => {
                if is_move {
                    UndoAction::Move {
                        from: from.to_path_buf(),
                        to: to.to_path_buf(),
                        replaced: Some(stash.clone()),
                    }
                } else {
                    UndoAction::Copy {
                        from: from.to_path_buf(),
                        to: to.to_path_buf(),
                        replaced: Some(stash.clone()),
                    }
                }
            }
            ReplacePlan::Merge {
                stash,
                added,
                replaced,
            } => UndoAction::CopyMerge {
                from: from.to_path_buf(),
                to: to.to_path_buf(),
                added: added.clone(),
                replaced: replaced.clone(),
                stash: stash.clone(),
            },
        }
    }

    /// Restore the destination to its pre-operation state after
    /// an incomplete replace: remove what landed at `dest`
    /// (whole plan) or the merge's added entries, then move the
    /// staged item(s) back. Every step is attempted; failures
    /// name the stash so nothing is silently lost.
    pub(crate) fn rollback(&self, dest: &Path) -> OpResult<()> {
        match self {
            ReplacePlan::None => Ok(()),
            ReplacePlan::Whole { stash } => {
                check_stash_root(stash)?;
                if fs::symlink_metadata(dest).is_ok() {
                    remove_any(dest)?;
                }
                let before = stash.join("before");
                if fs::symlink_metadata(&before).is_ok() {
                    if let Some(parent) = dest.parent() {
                        if !parent.as_os_str().is_empty() {
                            fs::create_dir_all(parent)?;
                        }
                    }
                    fs::rename(&before, dest).map_err(|e| {
                        OpError::InvalidInput(format!(
                            "replaced item could not be restored to {} and remains at {}: {e}",
                            dest.display(),
                            before.display()
                        ))
                    })?;
                }
                let _ = fs::remove_dir(stash);
                Ok(())
            }
            ReplacePlan::Merge {
                stash,
                added,
                replaced,
            } => {
                check_stash_root(stash)?;
                let mut failures: Vec<String> = Vec::new();
                for path in added.iter().rev() {
                    if fs::symlink_metadata(path).is_ok() {
                        if let Err(e) = remove_any(path) {
                            failures.push(format!("{}: {e}", path.display()));
                        }
                    }
                }
                for path in replaced {
                    let Ok(rel) = path.strip_prefix(dest) else {
                        failures.push(format!("{}: outside merge destination", path.display()));
                        continue;
                    };
                    let staged = stash.join("before").join(rel);
                    if fs::symlink_metadata(&staged).is_err() {
                        continue; // already restored (retry)
                    }
                    if fs::symlink_metadata(path).is_ok() {
                        if let Err(e) = remove_any(path) {
                            failures.push(format!("{}: {e}", path.display()));
                            continue;
                        }
                    }
                    if let Some(parent) = path.parent() {
                        let _ = fs::create_dir_all(parent);
                    }
                    if let Err(e) = fs::rename(&staged, path) {
                        failures.push(format!(
                            "replaced item remains at {}: {e}",
                            staged.display()
                        ));
                    }
                }
                if failures.is_empty() {
                    let _ = fs::remove_dir_all(stash);
                    Ok(())
                } else {
                    Err(OpError::InvalidInput(format!(
                        "rollback incomplete (stash {}): {}",
                        stash.display(),
                        failures.join("; ")
                    )))
                }
            }
        }
    }
}

/// The stash root must be a real directory we created, never a
/// symlink someone planted at a guessed name: swaps rename
/// through it, and following a link would move items outside
/// the destination folder.
fn check_stash_root(stash: &Path) -> OpResult<()> {
    match fs::symlink_metadata(stash) {
        Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => Ok(()),
        Ok(_) => Err(OpError::InvalidInput(format!(
            "replaced-item stash {} is not a real folder; refusing to use it",
            stash.display()
        ))),
        Err(_) => Err(OpError::InvalidInput(format!(
            "replaced-item stash {} is missing",
            stash.display()
        ))),
    }
}

fn new_stash_root(dest: &Path) -> OpResult<PathBuf> {
    for _ in 0..16 {
        let seq = PARTIAL_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0);
        let name = format!(".crabby-replaced-{}-{seq}-{nanos}", std::process::id());
        let candidate = match dest.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent.join(name),
            _ => PathBuf::from(name),
        };
        match fs::create_dir(&candidate) {
            Ok(()) => return Ok(candidate),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Err(OpError::InvalidInput(
        "could not create a unique replaced-item stash".into(),
    ))
}

fn src_is_dir_deref(src: &Path) -> bool {
    match fs::symlink_metadata(src) {
        Ok(m) if m.file_type().is_symlink() => {
            fs::metadata(src).map(|t| t.is_dir()).unwrap_or(false)
        }
        Ok(m) => m.is_dir(),
        Err(_) => false,
    }
}

fn dest_is_real_dir(dest: &Path) -> bool {
    fs::symlink_metadata(dest)
        .map(|m| m.is_dir() && !m.file_type().is_symlink())
        .unwrap_or(false)
}

/// Same hardlinked file on both sides (Unix): a merge copy
/// leaves it untouched, so it is neither added nor replaced.
fn same_hardlink(src: &Path, dest: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        match (fs::metadata(src), fs::symlink_metadata(dest)) {
            (Ok(a), Ok(b)) => {
                a.is_file() && b.is_file() && a.dev() == b.dev() && a.ino() == b.ino()
            }
            _ => false,
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (src, dest);
        false
    }
}

/// Walk a folder merge without staging anything: topmost added
/// entries (destination absent; descendants ride along) and
/// overwritten leaf children (destination present and the copy
/// would overwrite it). Type mismatches the copy refuses
/// (folder onto file/link, file onto folder) are neither:
/// they stay in place and the copy reports them, after which
/// the caller rolls the whole merge back. Bounded depth and
/// ancestor-cycle checked like the copy itself.
fn plan_merge(
    src: &Path,
    dest: &Path,
    depth: usize,
    ancestors: &mut Vec<PathBuf>,
    added: &mut Vec<PathBuf>,
    replaced: &mut Vec<PathBuf>,
) -> OpResult<()> {
    if depth > MAX_TREE_DEPTH {
        return Err(OpError::InvalidInput(format!(
            "folder nesting too deep to copy safely: {}",
            src.display()
        )));
    }
    let canon = fs::canonicalize(src).unwrap_or_else(|_| normalized_absolute(src));
    if ancestors.contains(&canon) {
        return Err(OpError::InvalidInput(format!(
            "cannot copy {}: it links back to an ancestor folder",
            src.display()
        )));
    }
    ancestors.push(canon);
    let result = (|| -> OpResult<()> {
        let mut entries: Vec<(PathBuf, std::ffi::OsString)> = Vec::new();
        for entry in fs::read_dir(src)? {
            let entry = entry?;
            entries.push((entry.path(), entry.file_name()));
        }
        entries.sort_by(|a, b| a.1.cmp(&b.1));
        for (child_src, name) in entries {
            let child_dest = dest.join(&name);
            if fs::symlink_metadata(&child_dest).is_err() {
                added.push(child_dest);
                continue;
            }
            if same_hardlink(&child_src, &child_dest) {
                continue;
            }
            if src_is_dir_deref(&child_src) && dest_is_real_dir(&child_dest) {
                plan_merge(
                    &child_src,
                    &child_dest,
                    depth + 1,
                    ancestors,
                    added,
                    replaced,
                )?;
            } else if src_is_dir_deref(&child_src) || dest_is_real_dir(&child_dest) {
                // Type mismatch: copy refuses this child; leave
                // the destination child exactly where it is.
                continue;
            } else {
                replaced.push(child_dest);
            }
        }
        Ok(())
    })();
    ancestors.pop();
    result
}

/// Stage whatever a Replace of `dest` by `src` would overwrite.
/// Moves never merge (whole item); copies merge folder into
/// folder. Call only after the user/policy chose Replace (or
/// the destination is known absent, which stages nothing).
pub(crate) fn prepare_replace(src: &Path, dest: &Path, is_move: bool) -> OpResult<ReplacePlan> {
    if fs::symlink_metadata(dest).is_err() {
        return Ok(ReplacePlan::None);
    }
    if !is_move && src_is_dir_deref(src) && dest_is_real_dir(dest) {
        let mut added = Vec::new();
        let mut replaced = Vec::new();
        plan_merge(src, dest, 0, &mut Vec::new(), &mut added, &mut replaced)?;
        let stash = new_stash_root(dest)?;
        // Stage overwritten children; on any failure put back
        // the ones already staged and report, destination
        // untouched overall.
        let mut staged: Vec<PathBuf> = Vec::new();
        for path in &replaced {
            let rel = path.strip_prefix(dest).unwrap_or(path.as_path());
            let slot = stash.join("before").join(rel);
            let step = (|| -> OpResult<()> {
                if let Some(parent) = slot.parent() {
                    fs::create_dir_all(parent)?;
                }
                fs::rename(path, &slot)?;
                Ok(())
            })();
            if let Err(e) = step {
                let plan = ReplacePlan::Merge {
                    stash: stash.clone(),
                    added: Vec::new(),
                    replaced: staged,
                };
                let _ = plan.rollback(dest);
                return Err(e);
            }
            staged.push(path.clone());
        }
        return Ok(ReplacePlan::Merge {
            stash,
            added,
            replaced,
        });
    }
    let stash = new_stash_root(dest)?;
    if let Err(e) = fs::rename(dest, stash.join("before")) {
        let _ = fs::remove_dir(&stash);
        return Err(e.into());
    }
    Ok(ReplacePlan::Whole { stash })
}

/// Swap `dest` with a stash slot (`before`/`after`), creating
/// the slot's parent. Refuses when the slot is already occupied
/// (a tampered or half-swapped stash must never overwrite).
fn swap_with_slot(dest: &Path, slot: &Path) -> OpResult<()> {
    if fs::symlink_metadata(slot).is_ok() {
        return Err(OpError::InvalidInput(format!(
            "replaced-item stash slot {} is already occupied",
            slot.display()
        )));
    }
    if let Some(parent) = slot.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::rename(dest, slot)?;
    Ok(())
}

/// One undoable action.
#[derive(Debug, Clone)]
pub enum UndoAction {
    Rename {
        from: PathBuf,
        to: PathBuf,
    },
    Move {
        from: PathBuf,
        to: PathBuf,
        /// Stash root holding the replaced destination item at
        /// `<stash>/before` while applied, when the move replaced
        /// an existing item. Undo moves `to` back to `from` and
        /// restores the replaced item; redo swaps again.
        replaced: Option<PathBuf>,
    },
    /// A copy created `to` from `from`; undo removes the copy.
    /// When the copy replaced an existing item, `replaced` is
    /// the stash root (`<stash>/before` = replaced item while
    /// applied, `<stash>/after` = the copy while undone) and
    /// undo/redo swap the two exactly instead of deleting.
    Copy {
        from: PathBuf,
        to: PathBuf,
        replaced: Option<PathBuf>,
    },
    /// A copy merged folder `from` into existing folder `to`.
    /// `added` are the topmost destination entries the merge
    /// created, `replaced` the destination children it
    /// overwrote (staged under `<stash>/before/<relative path>`
    /// while applied; added entries park under
    /// `<stash>/after/<relative path>` while undone). Extra
    /// pre-existing destination children are never touched by
    /// undo/redo. Folder mode/mtime changes from the merge are
    /// not restored.
    CopyMerge {
        from: PathBuf,
        to: PathBuf,
        added: Vec<PathBuf>,
        replaced: Vec<PathBuf>,
        stash: PathBuf,
    },
    Trash {
        original: PathBuf,
        trashed: PathBuf,
    },
    /// A Unix mode change on `path` from `from` to `to` (the modes
    /// actually read back, so undo restores the real prior state).
    Chmod {
        path: PathBuf,
        from: u32,
        to: u32,
    },
    /// A multi-selection chmod applied as one step: per-item
    /// read-back modes, so undo restores each item's own prior
    /// mode (the selection may have been mixed) and redo reapplies
    /// each item's own resulting mode.
    ChmodBatch {
        changes: Vec<crate::permissions::ChmodChange>,
    },
    /// A batch of in-place renames applied as one step (name-audit
    /// fix-all): undo renames every item back in reverse order,
    /// redo reapplies in order; partial failures keep the record.
    RenameBatch {
        renames: Vec<(PathBuf, PathBuf)>,
    },
}

impl UndoAction {
    pub fn describe(&self) -> String {
        match self {
            UndoAction::Rename { from, to } => format!(
                "Rename {} → {}",
                from.file_name().unwrap_or_default().to_string_lossy(),
                to.file_name().unwrap_or_default().to_string_lossy()
            ),
            UndoAction::Move { from, to, .. } => {
                format!("Move {} → {}", from.display(), to.display())
            }
            UndoAction::Copy { from, to, .. } | UndoAction::CopyMerge { from, to, .. } => {
                format!("Copy {} → {}", from.display(), to.display())
            }
            UndoAction::Trash { original, .. } => {
                format!("Delete {}", original.display())
            }
            UndoAction::Chmod { path, from, to } => format!(
                "Permissions {}: {from:04o} \u{2192} {to:04o}",
                path.display()
            ),
            UndoAction::ChmodBatch { changes } => {
                format!("Permissions {} items", changes.len())
            }
            UndoAction::RenameBatch { renames } => {
                format!("Rename {} items", renames.len())
            }
        }
    }

    fn undo(&self) -> OpResult<()> {
        let cancel = AtomicBool::new(false);
        match self {
            UndoAction::Rename { from, to } => {
                move_path(to, from, ConflictPolicy::Fail, &cancel, &mut |_| {})?;
            }
            UndoAction::Move {
                from,
                to,
                replaced: None,
            } => {
                move_path(to, from, ConflictPolicy::Fail, &cancel, &mut |_| {})?;
            }
            UndoAction::Move {
                from,
                to,
                replaced: Some(stash),
            } => {
                check_stash_root(stash)?;
                let before = stash.join("before");
                // Retry-safe: a half-finished undo may already
                // have moved `to` back to `from`.
                if fs::symlink_metadata(to).is_ok() {
                    if let Some(parent) = from.parent() {
                        if !parent.as_os_str().is_empty() {
                            fs::create_dir_all(parent)?;
                        }
                    }
                    move_path(to, from, ConflictPolicy::Fail, &cancel, &mut |_| {})?;
                }
                if fs::symlink_metadata(&before).is_ok() {
                    if fs::symlink_metadata(to).is_ok() {
                        return Err(OpError::InvalidInput(format!(
                            "cannot restore replaced item: {} is occupied again (stash {})",
                            to.display(),
                            stash.display()
                        )));
                    }
                    fs::rename(&before, to).map_err(|e| {
                        OpError::InvalidInput(format!(
                            "replaced item remains at {}: {e}",
                            before.display()
                        ))
                    })?;
                }
            }
            UndoAction::Copy {
                to, replaced: None, ..
            } => {
                // Remove the copy (to trash, so a mistaken undo is
                // itself recoverable).
                move_to_trash(to)?;
            }
            UndoAction::Copy {
                to,
                replaced: Some(stash),
                ..
            } => {
                check_stash_root(stash)?;
                let before = stash.join("before");
                let after = stash.join("after");
                if fs::symlink_metadata(&before).is_ok() {
                    // Applied state (or retry after parking the
                    // copy): park the copy, restore the replaced.
                    if fs::symlink_metadata(to).is_ok() {
                        swap_with_slot(to, &after)?;
                    }
                    fs::rename(&before, to).map_err(|e| {
                        OpError::InvalidInput(format!(
                            "replaced item remains at {}: {e}",
                            before.display()
                        ))
                    })?;
                } else if fs::symlink_metadata(&after).is_err() {
                    return Err(OpError::InvalidInput(format!(
                        "replaced-item stash {} holds neither the replaced item nor the copy",
                        stash.display()
                    )));
                }
            }
            UndoAction::CopyMerge {
                to,
                added,
                replaced,
                stash,
                ..
            } => {
                check_stash_root(stash)?;
                let mut failures: Vec<String> = Vec::new();
                // Park added entries (deepest recorded first is
                // unnecessary: added are topmost, independent).
                for path in added {
                    let Ok(rel) = path.strip_prefix(to) else {
                        failures.push(format!("{}: outside merge destination", path.display()));
                        continue;
                    };
                    let slot = stash.join("after").join(rel);
                    if fs::symlink_metadata(path).is_ok() && fs::symlink_metadata(&slot).is_err() {
                        if let Err(e) = swap_with_slot(path, &slot) {
                            failures.push(format!("{}: {e}", path.display()));
                        }
                    }
                }
                for path in replaced {
                    let Ok(rel) = path.strip_prefix(to) else {
                        failures.push(format!("{}: outside merge destination", path.display()));
                        continue;
                    };
                    let staged = stash.join("before").join(rel);
                    if fs::symlink_metadata(&staged).is_err() {
                        continue; // already restored (retry)
                    }
                    // Park the merged copy in the after slot so
                    // redo swaps it back exactly.
                    let slot = stash.join("after").join(rel);
                    if fs::symlink_metadata(path).is_ok() {
                        if fs::symlink_metadata(&slot).is_ok() {
                            failures.push(format!(
                                "{} occupied and stash slot {} already filled; replaced item remains at {}",
                                path.display(),
                                slot.display(),
                                staged.display()
                            ));
                            continue;
                        }
                        if let Err(e) = swap_with_slot(path, &slot) {
                            failures.push(format!("{}: {e}", path.display()));
                            continue;
                        }
                    }
                    if let Some(parent) = path.parent() {
                        let _ = fs::create_dir_all(parent);
                    }
                    if let Err(e) = fs::rename(&staged, path) {
                        failures.push(format!(
                            "replaced item remains at {}: {e}",
                            staged.display()
                        ));
                    }
                }
                if !failures.is_empty() {
                    return Err(OpError::InvalidInput(format!(
                        "merge undo incomplete (stash {}): {}",
                        stash.display(),
                        failures.join("; ")
                    )));
                }
            }
            UndoAction::Chmod { path, from, .. } => {
                crate::permissions::set_unix_mode(path, *from)
                    .map_err(|e| OpError::InvalidInput(e.to_string()))?;
            }
            UndoAction::ChmodBatch { changes } => {
                // Reverse order, every item attempted: one failure
                // must not strand the rest in the applied state.
                let requests: Vec<(PathBuf, u32)> = changes
                    .iter()
                    .rev()
                    .map(|c| (c.path.clone(), c.from))
                    .collect();
                chmod_batch_or_error(&requests)?;
            }
            UndoAction::RenameBatch { renames } => {
                rename_batch_or_error(
                    &renames
                        .iter()
                        .rev()
                        .map(|(from, to)| (to.clone(), from.clone()))
                        .collect::<Vec<_>>(),
                )?;
            }
            UndoAction::Trash { original, trashed } => {
                if let Some(parent) = original.parent() {
                    fs::create_dir_all(parent)?;
                }
                move_path(
                    trashed,
                    original,
                    ConflictPolicy::Fail,
                    &cancel,
                    &mut |_| {},
                )?;
                // The payload left the trash; its .trashinfo
                // must not linger as an orphan. Best-effort: the
                // restore already succeeded, and health/purge
                // report a leftover honestly.
                let _ = crate::trash::Trash::remove_info_for_payload(trashed);
            }
        }
        Ok(())
    }

    fn redo(&self) -> OpResult<()> {
        let cancel = AtomicBool::new(false);
        match self {
            UndoAction::Rename { from, to } => {
                move_path(from, to, ConflictPolicy::Fail, &cancel, &mut |_| {})?;
            }
            UndoAction::Move {
                from,
                to,
                replaced: None,
            } => {
                move_path(from, to, ConflictPolicy::Fail, &cancel, &mut |_| {})?;
            }
            UndoAction::Move {
                from,
                to,
                replaced: Some(stash),
            } => {
                check_stash_root(stash)?;
                let before = stash.join("before");
                // Retry-safe: a half-finished redo may already
                // have staged the restored item aside again.
                if fs::symlink_metadata(to).is_ok()
                    && fs::symlink_metadata(&before).is_err()
                    && fs::symlink_metadata(from).is_ok()
                {
                    swap_with_slot(to, &before)?;
                }
                if fs::symlink_metadata(from).is_ok() {
                    move_path(from, to, ConflictPolicy::Fail, &cancel, &mut |_| {})?;
                } else if fs::symlink_metadata(to).is_err() {
                    return Err(OpError::InvalidInput(format!(
                        "cannot redo move: neither {} nor {} exists (stash {})",
                        from.display(),
                        to.display(),
                        stash.display()
                    )));
                }
            }
            UndoAction::Copy {
                from,
                to,
                replaced: None,
            } => {
                copy_path(from, to, ConflictPolicy::Fail, &cancel, &mut |_| {})?;
            }
            UndoAction::Copy {
                to,
                replaced: Some(stash),
                ..
            } => {
                check_stash_root(stash)?;
                let before = stash.join("before");
                let after = stash.join("after");
                if fs::symlink_metadata(&after).is_ok() {
                    if fs::symlink_metadata(to).is_ok() {
                        swap_with_slot(to, &before)?;
                    }
                    fs::rename(&after, to).map_err(|e| {
                        OpError::InvalidInput(format!(
                            "undone copy remains at {}: {e}",
                            after.display()
                        ))
                    })?;
                } else if fs::symlink_metadata(&before).is_err() {
                    return Err(OpError::InvalidInput(format!(
                        "replaced-item stash {} holds neither the replaced item nor the copy",
                        stash.display()
                    )));
                }
            }
            UndoAction::CopyMerge {
                to,
                added,
                replaced,
                stash,
                ..
            } => {
                check_stash_root(stash)?;
                let mut failures: Vec<String> = Vec::new();
                for path in replaced {
                    let Ok(rel) = path.strip_prefix(to) else {
                        failures.push(format!("{}: outside merge destination", path.display()));
                        continue;
                    };
                    let slot = stash.join("before").join(rel);
                    if fs::symlink_metadata(path).is_ok() && fs::symlink_metadata(&slot).is_err() {
                        if let Err(e) = swap_with_slot(path, &slot) {
                            failures.push(format!("{}: {e}", path.display()));
                        }
                    }
                }
                // Swap the parked merged copies back over the
                // restored originals (now staged in before/).
                for path in replaced {
                    let Ok(rel) = path.strip_prefix(to) else {
                        continue;
                    };
                    let slot = stash.join("after").join(rel);
                    if fs::symlink_metadata(&slot).is_ok() && fs::symlink_metadata(path).is_err() {
                        if let Some(parent) = path.parent() {
                            let _ = fs::create_dir_all(parent);
                        }
                        if let Err(e) = fs::rename(&slot, path) {
                            failures
                                .push(format!("merged copy remains at {}: {e}", slot.display()));
                        }
                    }
                }
                // Added entries swap back exactly from the stash.
                for path in added {
                    let Ok(rel) = path.strip_prefix(to) else {
                        failures.push(format!("{}: outside merge destination", path.display()));
                        continue;
                    };
                    let slot = stash.join("after").join(rel);
                    if fs::symlink_metadata(&slot).is_ok() && fs::symlink_metadata(path).is_err() {
                        if let Some(parent) = path.parent() {
                            let _ = fs::create_dir_all(parent);
                        }
                        if let Err(e) = fs::rename(&slot, path) {
                            failures.push(format!("added item remains at {}: {e}", slot.display()));
                        }
                    }
                }
                if !failures.is_empty() {
                    return Err(OpError::InvalidInput(format!(
                        "merge redo incomplete (stash {}): {}",
                        stash.display(),
                        failures.join("; ")
                    )));
                }
            }
            UndoAction::Chmod { path, to, .. } => {
                crate::permissions::set_unix_mode(path, *to)
                    .map_err(|e| OpError::InvalidInput(e.to_string()))?;
            }
            UndoAction::ChmodBatch { changes } => {
                let requests: Vec<(PathBuf, u32)> =
                    changes.iter().map(|c| (c.path.clone(), c.to)).collect();
                chmod_batch_or_error(&requests)?;
            }
            UndoAction::RenameBatch { renames } => {
                rename_batch_or_error(renames)?;
            }
            UndoAction::Trash { original, trashed } => {
                move_path(
                    original,
                    trashed,
                    ConflictPolicy::Fail,
                    &cancel,
                    &mut |_| {},
                )?;
                // Undo removed the .trashinfo; recreate it so
                // the re-trashed payload is visible in the
                // Trash browser again. Best-effort for the
                // same reason as undo.
                let _ = crate::trash::Trash::ensure_info_for_payload(trashed, original);
            }
        }
        Ok(())
    }
}

/// Apply a batch chmod for undo/redo, collapsing per-item
/// failures into one error that names how many items failed and
/// the first failure. Succeeded items stay applied; the caller
/// keeps the undo record so the batch can be retried.
fn chmod_batch_or_error(requests: &[(PathBuf, u32)]) -> OpResult<()> {
    let report = crate::permissions::apply_mode_batch(requests)
        .map_err(|e| OpError::InvalidInput(e.to_string()))?;
    if report.all_succeeded() {
        return Ok(());
    }
    let first = report
        .items
        .iter()
        .find(|i| !i.succeeded())
        .map(|i| {
            format!(
                "{}: {}",
                i.path.display(),
                i.error.as_deref().unwrap_or("unknown error")
            )
        })
        .unwrap_or_default();
    Err(OpError::InvalidInput(format!(
        "permissions batch: {} of {} items failed (first: {first})",
        report.failed(),
        report.items.len()
    )))
}

/// Apply a batch rename for undo/redo: every item attempted
/// (one failure must not strand the rest), never overwriting an
/// existing destination; failures collapse into one error naming
/// the count and first failure, succeeded items stay applied.
fn rename_batch_or_error(renames: &[(PathBuf, PathBuf)]) -> OpResult<()> {
    let cancel = AtomicBool::new(false);
    let mut failed = 0usize;
    let mut first = String::new();
    for (from, to) in renames {
        if let Err(e) = move_path(from, to, ConflictPolicy::Fail, &cancel, &mut |_| {}) {
            failed += 1;
            if first.is_empty() {
                first = format!("{}: {e}", from.display());
            }
        }
    }
    if failed == 0 {
        Ok(())
    } else {
        Err(OpError::InvalidInput(format!(
            "rename batch: {failed} of {} items failed (first: {first})",
            renames.len()
        )))
    }
}

/// Cap on retained undo actions (see [`UndoStack::push`]).
pub const MAX_UNDO_ACTIONS: usize = 200;

/// Undo/redo stack for rename, move, and delete-to-trash.
#[derive(Debug, Default)]
pub struct UndoStack {
    undo: Vec<UndoAction>,
    redo: Vec<UndoAction>,
}

impl UndoStack {
    pub fn new() -> UndoStack {
        UndoStack::default()
    }

    pub fn push(&mut self, action: UndoAction) {
        self.undo.push(action);
        // Bounded history: a long session must not retain an
        // unbounded record list (paths only, but still). Oldest
        // actions fall off; they simply stop being undoable.
        if self.undo.len() > MAX_UNDO_ACTIONS {
            let excess = self.undo.len() - MAX_UNDO_ACTIONS;
            self.undo.drain(..excess);
        }
        self.redo.clear();
    }

    pub fn undo_depth(&self) -> usize {
        self.undo.len()
    }

    pub fn redo_depth(&self) -> usize {
        self.redo.len()
    }

    pub fn peek_redo(&self) -> Option<&UndoAction> {
        self.redo.last()
    }

    pub fn can_undo(&self) -> bool {
        !self.undo.is_empty()
    }

    pub fn can_redo(&self) -> bool {
        !self.redo.is_empty()
    }

    pub fn peek_undo(&self) -> Option<&UndoAction> {
        self.undo.last()
    }

    pub fn undo(&mut self) -> OpResult<Option<UndoAction>> {
        // Peek first: a failed (possibly partial) undo keeps its
        // record so it can be retried instead of being lost.
        let Some(action) = self.undo.last().cloned() else {
            return Ok(None);
        };
        action.undo()?;
        self.undo.pop();
        self.redo.push(action.clone());
        Ok(Some(action))
    }

    pub fn redo(&mut self) -> OpResult<Option<UndoAction>> {
        let Some(action) = self.redo.last().cloned() else {
            return Ok(None);
        };
        action.redo()?;
        self.redo.pop();
        self.undo.push(action.clone());
        Ok(Some(action))
    }

    // Convenience wrappers that perform + record in one call.

    pub fn rename(&mut self, path: &Path, new_name: &str) -> OpResult<PathBuf> {
        let dest = rename_path(path, new_name)?;
        self.push(UndoAction::Rename {
            from: path.to_path_buf(),
            to: dest.clone(),
        });
        Ok(dest)
    }

    pub fn move_item(
        &mut self,
        src: &Path,
        dest: &Path,
        policy: ConflictPolicy,
        cancel: &AtomicBool,
        progress: &mut dyn FnMut(&OpProgress),
    ) -> OpResult<Option<PathBuf>> {
        // Overwrite preserves the replaced item for undo, like
        // the queue path; other policies never overwrite.
        let plan = if policy == ConflictPolicy::Overwrite {
            prepare_replace(src, dest, true)?
        } else {
            ReplacePlan::None
        };
        let result = move_path(src, dest, policy, cancel, progress);
        match result {
            Ok(Some(actual)) => {
                self.push(plan.undo_action(true, src, &actual));
                Ok(Some(actual))
            }
            Ok(None) => {
                let _ = plan.rollback(dest);
                Ok(None)
            }
            Err(e) => {
                if let Err(rollback) = plan.rollback(dest) {
                    return Err(OpError::InvalidInput(format!(
                        "{e}; rollback also failed: {rollback}"
                    )));
                }
                Err(e)
            }
        }
    }

    pub fn trash(&mut self, path: &Path, trash: &Path) -> OpResult<PathBuf> {
        let trashed = move_to_trash_in(path, trash)?;
        self.push(UndoAction::Trash {
            original: path.to_path_buf(),
            trashed: trashed.clone(),
        });
        Ok(trashed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entry::testutil::TempDir;

    fn no_cancel() -> AtomicBool {
        AtomicBool::new(false)
    }

    #[test]
    fn copy_file_with_progress() {
        let dir = TempDir::new("copy");
        let src = dir.write("a.txt", &[b'x'; 300_000]);
        let dest = dir.path().join("b.txt");
        let mut reports = Vec::new();
        let result = copy_path(&src, &dest, ConflictPolicy::Fail, &no_cancel(), &mut |p| {
            reports.push((p.bytes_done, p.bytes_total, p.fraction()))
        })
        .unwrap();
        assert_eq!(result.as_deref(), Some(dest.as_path()));
        assert_eq!(fs::read(&dest).unwrap().len(), 300_000);
        assert!(!reports.is_empty());
        let last = reports.last().unwrap();
        assert_eq!(last.0, 300_000);
        assert_eq!(last.1, 300_000);
        assert!((last.2 - 1.0).abs() < f64::EPSILON);
    }

    #[test]
    fn copy_folder_tree() {
        let dir = TempDir::new("copytree");
        dir.write("src/one.txt", b"1");
        dir.write("src/sub/two.txt", b"22");
        let dest = dir.path().join("dst");
        copy_path(
            &dir.path().join("src"),
            &dest,
            ConflictPolicy::Fail,
            &no_cancel(),
            &mut |_| {},
        )
        .unwrap();
        assert_eq!(fs::read(dest.join("one.txt")).unwrap(), b"1");
        assert_eq!(fs::read(dest.join("sub/two.txt")).unwrap(), b"22");
    }

    #[test]
    fn conflict_policies() {
        let dir = TempDir::new("conflict");
        let src = dir.write("a.txt", b"new");
        let dest = dir.write("b.txt", b"old");

        // Fail
        assert!(matches!(
            copy_path(&src, &dest, ConflictPolicy::Fail, &no_cancel(), &mut |_| {}),
            Err(OpError::Conflict(_))
        ));
        // Skip
        assert_eq!(
            copy_path(&src, &dest, ConflictPolicy::Skip, &no_cancel(), &mut |_| {}).unwrap(),
            None
        );
        assert_eq!(fs::read(&dest).unwrap(), b"old");
        // Rename
        let renamed = copy_path(
            &src,
            &dest,
            ConflictPolicy::Rename,
            &no_cancel(),
            &mut |_| {},
        )
        .unwrap()
        .unwrap();
        assert_eq!(renamed.file_name().unwrap(), "b (1).txt");
        assert_eq!(fs::read(&renamed).unwrap(), b"new");
        // Overwrite
        copy_path(
            &src,
            &dest,
            ConflictPolicy::Overwrite,
            &no_cancel(),
            &mut |_| {},
        )
        .unwrap();
        assert_eq!(fs::read(&dest).unwrap(), b"new");
    }

    #[test]
    fn cancellation_stops_copy() {
        let dir = TempDir::new("cancel");
        let src = dir.write("big.bin", &[7u8; 1_000_000]);
        let dest = dir.path().join("out.bin");
        let cancel = AtomicBool::new(true);
        assert!(matches!(
            copy_path(&src, &dest, ConflictPolicy::Fail, &cancel, &mut |_| {}),
            Err(OpError::Cancelled)
        ));
    }

    #[test]
    fn move_and_delete() {
        let dir = TempDir::new("move");
        let src = dir.write("a.txt", b"data");
        let dest = dir.path().join("sub/b.txt");
        let moved = move_path(&src, &dest, ConflictPolicy::Fail, &no_cancel(), &mut |_| {})
            .unwrap()
            .unwrap();
        assert!(!src.exists());
        assert_eq!(fs::read(&moved).unwrap(), b"data");

        delete_path(&moved, &no_cancel()).unwrap();
        assert!(!moved.exists());
        assert!(matches!(
            delete_path(&moved, &no_cancel()),
            Err(OpError::NotFound(_))
        ));
    }

    #[test]
    fn rename_validation() {
        let dir = TempDir::new("rename");
        let src = dir.write("a.txt", b"x");
        assert!(rename_path(&src, "bad/name.txt").is_err());
        assert!(rename_path(&src, "").is_err());
        let dest = rename_path(&src, "renamed.txt").unwrap();
        assert!(dest.exists() && !src.exists());
        dir.write("other.txt", b"y");
        assert!(matches!(
            rename_path(&dest, "other.txt"),
            Err(OpError::Conflict(_))
        ));
    }

    #[test]
    fn chief1341_undo_redo_trashinfo_consistency() {
        let dir = TempDir::new("chief1341-undo-info");
        let trash = crate::trash::Trash::at(dir.path().join("Trash"));
        let file = dir.write("note.txt", b"body");
        let item = trash.trash(&file).unwrap();
        assert_eq!(trash.list().unwrap().len(), 1);
        let mut stack = UndoStack::new();
        stack.push(UndoAction::Trash {
            original: file.clone(),
            trashed: item.trashed_path.clone(),
        });
        // Undo restores the file and removes the .trashinfo —
        // no orphan left for health to report.
        stack.undo().unwrap();
        assert_eq!(fs::read(&file).unwrap(), b"body");
        assert!(trash.list().unwrap().is_empty());
        assert!(!dir.path().join("Trash/info/note.txt.trashinfo").exists());
        // Redo re-trashes and recreates the info, so the item
        // is listed again with its original path.
        stack.redo().unwrap();
        assert!(!file.exists());
        let listed = trash.list().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].original_path, file);
    }

    #[test]
    fn undo_redo_rename_move_trash() {
        let dir = TempDir::new("undo");
        let trash = dir.mkdir("trash");
        let mut stack = UndoStack::new();
        assert!(!stack.can_undo());

        // Rename + undo + redo
        let a = dir.write("a.txt", b"hello");
        let b = stack.rename(&a, "b.txt").unwrap();
        assert!(b.exists() && !a.exists());
        stack.undo().unwrap();
        assert!(a.exists() && !b.exists());
        stack.redo().unwrap();
        assert!(b.exists() && !a.exists());

        // Move + undo
        let dest = dir.path().join("elsewhere/b.txt");
        stack
            .move_item(&b, &dest, ConflictPolicy::Fail, &no_cancel(), &mut |_| {})
            .unwrap();
        assert!(dest.exists());
        stack.undo().unwrap();
        assert!(b.exists() && !dest.exists());

        // Trash + undo restores original location and contents
        let trashed = stack.trash(&b, &trash).unwrap();
        assert!(!b.exists() && trashed.exists());
        stack.undo().unwrap();
        assert_eq!(fs::read(&b).unwrap(), b"hello");
        assert!(stack.can_redo());
        stack.redo().unwrap();
        assert!(!b.exists());
    }

    #[test]
    fn trash_name_collisions_get_unique_names() {
        let dir = TempDir::new("trashcollide");
        let trash = dir.mkdir("trash");
        let one = dir.write("same.txt", b"1");
        let first = move_to_trash_in(&one, &trash).unwrap();
        let two = dir.write("same.txt", b"2");
        let second = move_to_trash_in(&two, &trash).unwrap();
        assert_ne!(first, second);
        assert_eq!(fs::read(&first).unwrap(), b"1");
        assert_eq!(fs::read(&second).unwrap(), b"2");
    }

    #[cfg(unix)]
    #[test]
    fn chmod_undo_redo_restores_modes() {
        use crate::permissions::{set_unix_mode, unix_mode};
        let dir = TempDir::new("chmod-undo");
        let file = dir.write("a.txt", b"x");
        set_unix_mode(&file, 0o644).unwrap();
        let mut stack = UndoStack::new();
        let actual = set_unix_mode(&file, 0o600).unwrap();
        stack.push(UndoAction::Chmod {
            path: file.clone(),
            from: 0o644,
            to: actual,
        });
        assert!(stack.peek_undo().unwrap().describe().contains("0644"));
        stack.undo().unwrap();
        assert_eq!(unix_mode(&file).unwrap(), Some(0o644));
        stack.redo().unwrap();
        assert_eq!(unix_mode(&file).unwrap(), Some(0o600));
        set_unix_mode(&file, 0o644).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn chmod_batch_undo_redo_is_one_step_restoring_mixed_modes() {
        use crate::permissions::{apply_uniform_mode, set_unix_mode, unix_mode};
        let dir = TempDir::new("chmod-batch-undo");
        let a = dir.write("a.txt", b"a");
        let b = dir.write("b.txt", b"b");
        let sub = dir.mkdir("sub");
        set_unix_mode(&a, 0o644).unwrap();
        set_unix_mode(&b, 0o600).unwrap();
        set_unix_mode(&sub, 0o755).unwrap();
        // One batch to a uniform mode, recorded as one undo step.
        let report = apply_uniform_mode(&[a.clone(), b.clone(), sub.clone()], 0o640).unwrap();
        let mut stack = UndoStack::new();
        stack.push(UndoAction::ChmodBatch {
            changes: report.undo_changes(),
        });
        assert!(stack.peek_undo().unwrap().describe().contains("3 items"));
        stack.undo().unwrap();
        assert_eq!(unix_mode(&a).unwrap(), Some(0o644), "own prior mode");
        assert_eq!(unix_mode(&b).unwrap(), Some(0o600), "own prior mode");
        assert_eq!(unix_mode(&sub).unwrap(), Some(0o755), "own prior mode");
        assert!(!stack.can_undo(), "whole batch was one step");
        stack.redo().unwrap();
        for path in [&a, &b, &sub] {
            assert_eq!(unix_mode(path).unwrap(), Some(0o640));
        }
        set_unix_mode(&sub, 0o755).unwrap();
        set_unix_mode(&a, 0o644).unwrap();
        set_unix_mode(&b, 0o644).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn chmod_batch_partial_undo_failure_keeps_record() {
        use crate::permissions::{set_unix_mode, unix_mode, ChmodChange};
        let dir = TempDir::new("chmod-batch-partial-undo");
        let a = dir.write("a.txt", b"a");
        set_unix_mode(&a, 0o600).unwrap();
        let missing = dir.path().join("gone.txt");
        let mut stack = UndoStack::new();
        stack.push(UndoAction::ChmodBatch {
            changes: vec![
                ChmodChange {
                    path: a.clone(),
                    from: 0o644,
                    to: 0o600,
                },
                ChmodChange {
                    path: missing,
                    from: 0o644,
                    to: 0o600,
                },
            ],
        });
        let err = stack.undo().unwrap_err();
        assert!(format!("{err:?}").contains("1 of 2"), "{err:?}");
        assert_eq!(unix_mode(&a).unwrap(), Some(0o644), "good item restored");
        assert!(stack.can_undo(), "record kept for retry");
        assert!(!stack.can_redo());
        set_unix_mode(&a, 0o644).unwrap();
    }

    #[test]
    fn copy_move_into_own_subtree_refused() {
        let dir = TempDir::new("selfcopy");
        dir.write("src/one.txt", b"1");
        let src = dir.path().join("src");
        for dest in [src.clone(), src.join("nested"), src.join("a/../nested")] {
            assert!(
                matches!(
                    copy_path(
                        &src,
                        &dest,
                        ConflictPolicy::Overwrite,
                        &no_cancel(),
                        &mut |_| {}
                    ),
                    Err(OpError::InvalidInput(_))
                ),
                "copy to {dest:?}"
            );
            assert!(
                matches!(
                    move_path(
                        &src,
                        &dest,
                        ConflictPolicy::Overwrite,
                        &no_cancel(),
                        &mut |_| {}
                    ),
                    Err(OpError::InvalidInput(_)) | Ok(Some(_))
                ),
                "move to {dest:?}"
            );
        }
        // Source intact, no nested copy created.
        assert_eq!(fs::read(src.join("one.txt")).unwrap(), b"1");
        assert!(!src.join("nested").exists());
        // File onto itself with Overwrite must not delete it.
        let file = dir.write("f.txt", b"keep");
        assert!(copy_path(
            &file,
            &file,
            ConflictPolicy::Overwrite,
            &no_cancel(),
            &mut |_| {}
        )
        .is_err());
        assert_eq!(fs::read(&file).unwrap(), b"keep");
        // Move onto itself is a no-op success.
        assert_eq!(
            move_path(
                &file,
                &file,
                ConflictPolicy::Fail,
                &no_cancel(),
                &mut |_| {}
            )
            .unwrap(),
            Some(file.clone())
        );
        assert_eq!(fs::read(&file).unwrap(), b"keep");
    }

    #[test]
    fn cancelled_overwrite_keeps_old_destination_and_no_partial() {
        let dir = TempDir::new("canceloverwrite");
        let src = dir.write("a.bin", &[7u8; 300_000]);
        let dest = dir.write("b.bin", b"old");
        let cancel = AtomicBool::new(true);
        assert!(matches!(
            copy_path(&src, &dest, ConflictPolicy::Overwrite, &cancel, &mut |_| {}),
            Err(OpError::Cancelled)
        ));
        assert_eq!(fs::read(&dest).unwrap(), b"old");
        let leftovers: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains("crabby-partial"))
            .collect();
        assert!(leftovers.is_empty(), "partial temp left behind");
    }

    #[test]
    fn copy_preserves_mtime() {
        let dir = TempDir::new("copymtime");
        let src = dir.write("a.txt", b"x");
        let when = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_234_567_890);
        // Write access: Windows refuses set_modified on a
        // read-only handle (PermissionDenied).
        fs::OpenOptions::new()
            .write(true)
            .open(&src)
            .unwrap()
            .set_modified(when)
            .unwrap();
        let dest = dir.path().join("b.txt");
        copy_path(&src, &dest, ConflictPolicy::Fail, &no_cancel(), &mut |_| {}).unwrap();
        let got = fs::metadata(&dest).unwrap().modified().unwrap();
        assert_eq!(
            got.duration_since(std::time::UNIX_EPOCH).unwrap().as_secs(),
            1_234_567_890
        );
    }

    #[test]
    fn rename_rejects_windows_names_and_broken_symlink_dest() {
        let dir = TempDir::new("renamewin");
        let src = dir.write("a.txt", b"x");
        for bad in ["CON.txt", "nul", "name.", "name ", "a:b", "a?b"] {
            assert!(rename_path(&src, bad).is_err(), "{bad:?}");
        }
        assert!(src.exists());
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(dir.path().join("gone"), dir.path().join("link.txt"))
                .unwrap();
            assert!(matches!(
                rename_path(&src, "link.txt"),
                Err(OpError::Conflict(_))
            ));
        }
        // Case-only rename succeeds.
        let dest = rename_path(&src, "A.txt").unwrap();
        assert!(dest.exists());
    }

    #[cfg(unix)]
    #[test]
    fn case_only_rename_onto_distinct_file_conflicts() {
        use std::os::unix::fs::MetadataExt;
        // On a case-sensitive filesystem a.txt and A.txt are two
        // files; renaming one onto the other must not destroy it.
        let dir = TempDir::new("renamecaseclobber");
        let src = dir.write("a.txt", b"lower");
        let other = dir.write("A.txt", b"upper");
        if fs::metadata(&src).unwrap().ino() == fs::metadata(&other).unwrap().ino() {
            return; // case-insensitive filesystem: same file
        }
        assert!(matches!(
            rename_path(&src, "A.txt"),
            Err(OpError::Conflict(_))
        ));
        assert_eq!(fs::read(&other).unwrap(), b"upper");
        assert_eq!(fs::read(&src).unwrap(), b"lower");
    }

    #[cfg(unix)]
    #[test]
    fn copy_dir_symlink_cycle_refused() {
        let dir = TempDir::new("copycycle");
        dir.write("src/one.txt", b"1");
        std::os::unix::fs::symlink(dir.path().join("src"), dir.path().join("src/loop")).unwrap();
        let dest = dir.path().join("dst");
        let err = copy_path(
            &dir.path().join("src"),
            &dest,
            ConflictPolicy::Fail,
            &no_cancel(),
            &mut |_| {},
        )
        .unwrap_err();
        assert!(format!("{err}").contains("ancestor"), "{err}");
    }

    #[test]
    fn move_overwrite_replaces_and_leaves_no_staging() {
        let dir = TempDir::new("moveoverwrite");
        let src = dir.write("src.txt", b"new");
        let dest = dir.write("dest.txt", b"old contents here");
        let moved = move_path(
            &src,
            &dest,
            ConflictPolicy::Overwrite,
            &no_cancel(),
            &mut |_| {},
        )
        .unwrap()
        .unwrap();
        assert_eq!(moved, dest);
        assert_eq!(fs::read(&dest).unwrap(), b"new");
        assert!(!src.exists());
        // No .crabby-partial staging sibling remains.
        let leftovers: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .flatten()
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with(".crabby-partial")
            })
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
    }

    #[test]
    fn move_overwrite_cancelled_keeps_old_destination() {
        // Cancellation is checked before staging, so the old item
        // must be untouched and the source still present.
        let dir = TempDir::new("moveovercancel");
        let src = dir.write("src.txt", b"new");
        let dest = dir.write("dest.txt", b"old");
        let cancel = AtomicBool::new(true);
        assert!(matches!(
            move_path(&src, &dest, ConflictPolicy::Overwrite, &cancel, &mut |_| {}),
            Err(OpError::Cancelled)
        ));
        assert_eq!(fs::read(&dest).unwrap(), b"old");
        assert_eq!(fs::read(&src).unwrap(), b"new");
    }

    #[test]
    fn move_overwrite_dir_replaces_tree() {
        let dir = TempDir::new("moveoverdir");
        dir.write("src/keep.txt", b"k");
        dir.write("dest/stale.txt", b"s");
        let moved = move_path(
            &dir.path().join("src"),
            &dir.path().join("dest"),
            ConflictPolicy::Overwrite,
            &no_cancel(),
            &mut |_| {},
        )
        .unwrap()
        .unwrap();
        assert_eq!(fs::read(moved.join("keep.txt")).unwrap(), b"k");
        assert!(!moved.join("stale.txt").exists());
    }

    #[test]
    fn delete_and_trash_refuse_root_and_dotdot() {
        assert!(delete_path(Path::new("/"), &no_cancel()).is_err());
        assert!(delete_path(Path::new(".."), &no_cancel()).is_err());
        assert!(delete_path(Path::new("."), &no_cancel()).is_err());
        let dir = TempDir::new("trashroot");
        assert!(move_to_trash_in(Path::new("/"), &dir.path().join("trash")).is_err());
    }

    #[test]
    fn undo_stack_is_bounded() {
        let mut stack = UndoStack::new();
        for n in 0..(MAX_UNDO_ACTIONS + 25) {
            stack.push(UndoAction::Rename {
                from: PathBuf::from(format!("a{n}")),
                to: PathBuf::from(format!("b{n}")),
            });
        }
        assert_eq!(stack.undo_depth(), MAX_UNDO_ACTIONS);
        assert!(stack
            .peek_undo()
            .unwrap()
            .describe()
            .contains(&format!("b{}", MAX_UNDO_ACTIONS + 24)));
        assert_eq!(stack.redo_depth(), 0);
        assert!(stack.peek_redo().is_none());
    }

    #[cfg(unix)]
    #[test]
    fn copy_tree_aggregates_special_file_failure_and_copies_siblings() {
        let dir = TempDir::new("copyaggregate");
        dir.write("src/good1.txt", b"one");
        dir.write("src/sub/good2.txt", b"two");
        // A unix socket is a special file: copying must report it,
        // not hang opening it or abandon the rest of the tree.
        let _sock = std::os::unix::net::UnixListener::bind(dir.path().join("src/sock")).unwrap();
        let dest = dir.path().join("dst");
        let report = copy_path_report(
            &dir.path().join("src"),
            &dest,
            ConflictPolicy::Fail,
            &no_cancel(),
            &mut |_| {},
        )
        .unwrap();
        assert!(!report.is_complete());
        assert_eq!(report.total_failures, 1, "{:?}", report.failures);
        assert!(report.failures[0].path.ends_with("sock"));
        assert!(report.failures[0].message.contains("special file"));
        assert_eq!(report.files_copied, 2);
        assert_eq!(fs::read(dest.join("good1.txt")).unwrap(), b"one");
        assert_eq!(fs::read(dest.join("sub/good2.txt")).unwrap(), b"two");
        // Strict wrapper surfaces the same aggregation as Partial.
        let dest2 = dir.path().join("dst2");
        match copy_path(
            &dir.path().join("src"),
            &dest2,
            ConflictPolicy::Fail,
            &no_cancel(),
            &mut |_| {},
        ) {
            Err(OpError::Partial { total_failures, .. }) => assert_eq!(total_failures, 1),
            other => panic!("expected Partial, got {other:?}"),
        }
        assert!(dest2.join("good1.txt").exists(), "siblings still copied");
    }

    #[cfg(unix)]
    #[test]
    fn copy_broken_symlink_recreates_link_and_siblings() {
        let dir = TempDir::new("copybrokenlink");
        dir.write("src/good.txt", b"g");
        std::os::unix::fs::symlink("no/such/target", dir.path().join("src/dangling")).unwrap();
        let dest = dir.path().join("dst");
        let report = copy_path_report(
            &dir.path().join("src"),
            &dest,
            ConflictPolicy::Fail,
            &no_cancel(),
            &mut |_| {},
        )
        .unwrap();
        assert!(report.is_complete(), "{:?}", report.failures);
        assert_eq!(
            fs::read_link(dest.join("dangling")).unwrap(),
            PathBuf::from("no/such/target")
        );
        assert_eq!(fs::read(dest.join("good.txt")).unwrap(), b"g");
    }

    #[cfg(unix)]
    #[test]
    fn copy_link_cycle_copies_rest_and_reports_cycle() {
        // Regression: measurement used to follow the loop forever
        // before the copy's ancestor guard could run.
        let dir = TempDir::new("copycycleaggregate");
        dir.write("src/one.txt", b"1");
        dir.write("src/sub/two.txt", b"2");
        std::os::unix::fs::symlink(dir.path().join("src"), dir.path().join("src/loop")).unwrap();
        let dest = dir.path().join("dst");
        let mut totals = Vec::new();
        let report = copy_path_report(
            &dir.path().join("src"),
            &dest,
            ConflictPolicy::Fail,
            &no_cancel(),
            &mut |p| totals.push(p.files_total),
        )
        .unwrap();
        assert_eq!(report.total_failures, 1, "{:?}", report.failures);
        assert!(report.failures[0].message.contains("ancestor"));
        assert_eq!(fs::read(dest.join("one.txt")).unwrap(), b"1");
        assert_eq!(fs::read(dest.join("sub/two.txt")).unwrap(), b"2");
        assert!(
            totals.iter().all(|t| *t <= 3),
            "measured totals must stay finite: {totals:?}"
        );
    }

    #[test]
    fn copy_too_deep_tree_reports_once_not_per_level() {
        let dir = TempDir::new("copydeep");
        let mut deep = dir.path().join("src");
        for _ in 0..(MAX_TREE_DEPTH + 8) {
            deep = deep.join("d");
        }
        fs::create_dir_all(&deep).unwrap();
        fs::write(deep.join("bottom.txt"), b"b").unwrap();
        dir.write("src/top.txt", b"t");
        let dest = dir.path().join("dst");
        let report = copy_path_report(
            &dir.path().join("src"),
            &dest,
            ConflictPolicy::Fail,
            &no_cancel(),
            &mut |_| {},
        )
        .unwrap();
        assert_eq!(report.total_failures, 1, "{:?}", report.failures);
        assert!(report.failures[0].message.contains("too deep"));
        assert_eq!(fs::read(dest.join("top.txt")).unwrap(), b"t");
    }

    #[test]
    fn copy_dir_onto_file_and_through_link_refused() {
        let dir = TempDir::new("copydironto");
        dir.write("src/one.txt", b"1");
        let file_dest = dir.write("afile", b"x");
        let report = copy_path_report(
            &dir.path().join("src"),
            &file_dest,
            ConflictPolicy::Overwrite,
            &no_cancel(),
            &mut |_| {},
        )
        .unwrap();
        assert_eq!(report.total_failures, 1);
        assert!(report.failures[0].message.contains("destination is a file"));
        assert_eq!(fs::read(&file_dest).unwrap(), b"x", "file untouched");
        #[cfg(unix)]
        {
            let real = dir.mkdir("real");
            std::os::unix::fs::symlink(&real, dir.path().join("linkdest")).unwrap();
            let report = copy_path_report(
                &dir.path().join("src"),
                &dir.path().join("linkdest"),
                ConflictPolicy::Overwrite,
                &no_cancel(),
                &mut |_| {},
            )
            .unwrap();
            assert_eq!(report.total_failures, 1);
            assert!(report.failures[0].message.contains("destination is a link"));
            assert!(
                !real.join("one.txt").exists(),
                "nothing written through link"
            );
        }
    }

    #[test]
    fn delete_report_counts_and_removes_tree_with_link() {
        let dir = TempDir::new("deletereport");
        dir.write("tree/a.txt", b"a");
        dir.write("tree/sub/b.txt", b"b");
        #[cfg(unix)]
        std::os::unix::fs::symlink(dir.path().join("tree/a.txt"), dir.path().join("tree/link"))
            .unwrap();
        let report = delete_path_report(&dir.path().join("tree"), &no_cancel()).unwrap();
        assert!(report.is_complete(), "{:?}", report.failures);
        // a.txt, b.txt, sub, tree (+ link on unix)
        assert!(report.removed >= 4, "removed={}", report.removed);
        assert!(!dir.path().join("tree").exists());
    }

    #[cfg(unix)]
    #[test]
    fn delete_readonly_tree_succeeds() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new("deletereadonly");
        dir.write("tree/sub/file.txt", b"x");
        for rel in ["tree/sub", "tree"] {
            fs::set_permissions(dir.path().join(rel), fs::Permissions::from_mode(0o555)).unwrap();
        }
        let report = delete_path_report(&dir.path().join("tree"), &no_cancel()).unwrap();
        assert!(report.is_complete(), "{:?}", report.failures);
        assert!(!dir.path().join("tree").exists());
    }

    #[test]
    fn delete_cancelled_before_start_removes_nothing() {
        let dir = TempDir::new("deletecancel");
        dir.write("tree/a.txt", b"a");
        let cancel = AtomicBool::new(true);
        assert!(matches!(
            delete_path_report(&dir.path().join("tree"), &cancel),
            Err(OpError::Cancelled)
        ));
        assert!(dir.path().join("tree/a.txt").exists());
    }

    #[test]
    fn rename_batch_undo_redo_one_step_partial_keeps_record() {
        let dir = TempDir::new("renamebatch");
        dir.write("a.txt", b"a");
        dir.write("b.txt", b"b");
        let renames = vec![
            (dir.path().join("a.txt"), dir.path().join("a2.txt")),
            (dir.path().join("b.txt"), dir.path().join("b2.txt")),
        ];
        for (from, to) in &renames {
            fs::rename(from, to).unwrap();
        }
        let mut stack = UndoStack::new();
        stack.push(UndoAction::RenameBatch { renames });
        stack.undo().unwrap();
        assert!(dir.path().join("a.txt").exists());
        assert!(dir.path().join("b.txt").exists());
        stack.redo().unwrap();
        assert!(dir.path().join("a2.txt").exists());
        // A destination recreated meanwhile blocks that item but
        // the other still undoes, and the record is kept.
        dir.write("a.txt", b"blocker");
        assert!(stack.undo().is_err());
        assert!(dir.path().join("b.txt").exists());
        assert_eq!(stack.undo_depth(), 1);
    }

    #[test]
    fn chief_lane1_copy_into_own_subfolder_creates_nothing() {
        let dir = TempDir::new("lane1-selfcopy");
        dir.write("src/a.txt", b"a");
        let src = dir.path().join("src");
        let dest = src.join("nested/copy");
        assert!(copy_path(&src, &dest, ConflictPolicy::Fail, &no_cancel(), &mut |_| {}).is_err());
        assert!(
            !src.join("nested").exists(),
            "guard must run before creating dest parent"
        );
    }
    #[test]
    fn chief_lane1_unique_destination_fits_255_bytes() {
        let dir = TempDir::new("lane1-unique255");
        let name = format!("{}.txt", "x".repeat(251));
        let dest = dir.write(&name, b"a");
        let cand = unique_destination(&dest);
        assert!(cand.file_name().unwrap().len() <= 255, "{cand:?}");
        assert_ne!(cand, dest);
    }
    #[test]
    fn chief_lane1_progress_fraction_clamped() {
        let p = OpProgress {
            current_file: PathBuf::new(),
            files_done: 5,
            files_total: 2,
            bytes_done: 9,
            bytes_total: 3,
        };
        assert_eq!(p.fraction(), 1.0);
    }
    #[cfg(unix)]
    #[test]
    fn chief_lane1_trash_inside_itself_refused_without_creating() {
        let dir = TempDir::new("lane1-trashself");
        dir.write("src/a.txt", b"a");
        let src = dir.path().join("src");
        let trash = src.join("trashbin");
        assert!(move_to_trash_in(&src, &trash).is_err());
        assert!(!trash.exists());
        assert!(src.join("a.txt").exists());
    }

    #[cfg(unix)]
    #[test]
    fn chief2041_keep_both_never_clobbers_broken_symlink_dest() {
        let dir = TempDir::new("lane2041-keepboth-broken");
        let src = dir.write("src.txt", b"new");
        let dest = dir.path().join("dest.txt");
        std::os::unix::fs::symlink("no/such/target", &dest).unwrap();
        assert_eq!(unique_destination(&dest), dir.path().join("dest (1).txt"));
        let landed = copy_path(
            &src,
            &dest,
            ConflictPolicy::Rename,
            &no_cancel(),
            &mut |_| {},
        )
        .unwrap()
        .unwrap();
        assert_eq!(landed, dir.path().join("dest (1).txt"));
        assert_eq!(
            fs::read_link(&dest).unwrap(),
            PathBuf::from("no/such/target")
        );
        assert_eq!(fs::read(&landed).unwrap(), b"new");
        // Move keep-both likewise must not replace the link.
        let src2 = dir.write("src2.txt", b"moved");
        let landed2 = move_path(
            &src2,
            &dest,
            ConflictPolicy::Rename,
            &no_cancel(),
            &mut |_| {},
        )
        .unwrap()
        .unwrap();
        assert_eq!(landed2, dir.path().join("dest (2).txt"));
        assert_eq!(
            fs::read_link(&dest).unwrap(),
            PathBuf::from("no/such/target")
        );
    }

    #[test]
    fn chief2041_merge_skip_and_fail_descend_into_existing_folder() {
        for policy in [ConflictPolicy::Skip, ConflictPolicy::Fail] {
            let dir = TempDir::new("lane2041-merge-descend");
            dir.write("src/sub/existing.txt", b"new");
            dir.write("src/sub/fresh.txt", b"fresh");
            dir.write("src/top.txt", b"top");
            dir.write("dst/sub/existing.txt", b"old");
            let report = copy_path_report(
                &dir.path().join("src"),
                &dir.path().join("dst"),
                policy,
                &no_cancel(),
                &mut |_| {},
            )
            .unwrap();
            // Folder merge: non-conflicting children land under both
            // policies; only the conflicting file is skipped/failed.
            assert_eq!(
                fs::read(dir.path().join("dst/sub/fresh.txt")).unwrap(),
                b"fresh",
                "{policy:?}"
            );
            assert_eq!(
                fs::read(dir.path().join("dst/top.txt")).unwrap(),
                b"top",
                "{policy:?}"
            );
            assert_eq!(
                fs::read(dir.path().join("dst/sub/existing.txt")).unwrap(),
                b"old",
                "{policy:?}"
            );
            assert_eq!(
                report.files_copied, 2,
                "{policy:?} report must exclude skipped/failed"
            );
            assert_eq!(report.bytes_copied, 8, "{policy:?}");
            if policy == ConflictPolicy::Fail {
                assert_eq!(report.total_failures, 1);
            } else {
                assert!(report.is_complete(), "{:?}", report.failures);
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn chief2041_hardlinks_preserved_and_same_inode_overwrite_is_noop() {
        use std::os::unix::fs::MetadataExt;
        let dir = TempDir::new("lane2041-hardlink");
        dir.write("src/a.txt", b"shared");
        fs::hard_link(dir.path().join("src/a.txt"), dir.path().join("src/b.txt")).unwrap();
        let dest = dir.path().join("dst");
        copy_path(
            &dir.path().join("src"),
            &dest,
            ConflictPolicy::Fail,
            &no_cancel(),
            &mut |_| {},
        )
        .unwrap();
        let ma = fs::metadata(dest.join("a.txt")).unwrap();
        let mb = fs::metadata(dest.join("b.txt")).unwrap();
        assert_eq!(
            (ma.dev(), ma.ino()),
            (mb.dev(), mb.ino()),
            "dest pair must stay hardlinked"
        );
        assert_eq!(ma.nlink(), 2);
        // Overwrite-copy onto another link to the same inode: no-op,
        // the link relationship survives.
        let report = copy_path_report(
            &dir.path().join("src/a.txt"),
            &dir.path().join("src/b.txt"),
            ConflictPolicy::Overwrite,
            &no_cancel(),
            &mut |_| {},
        )
        .unwrap();
        assert!(report.is_complete());
        assert_eq!(
            fs::metadata(dir.path().join("src/a.txt")).unwrap().nlink(),
            2
        );
    }

    #[cfg(unix)]
    #[test]
    fn chief2041_cross_volume_move_preserves_symlinks() {
        use std::os::unix::fs::MetadataExt;
        let shm = Path::new("/dev/shm");
        let dir = TempDir::new("lane2041-xvol-move");
        if !shm.is_dir()
            || fs::metadata(shm).map(|m| m.dev()).ok()
                == fs::metadata(dir.path()).map(|m| m.dev()).ok()
        {
            return; // no second volume on this host; rename path already preserves links
        }
        dir.write("src/real.txt", b"real");
        std::os::unix::fs::symlink("real.txt", dir.path().join("src/file-link")).unwrap();
        dir.mkdir("src/sub");
        std::os::unix::fs::symlink("sub", dir.path().join("src/dir-link")).unwrap();
        std::os::unix::fs::symlink("gone", dir.path().join("src/broken")).unwrap();
        let dest = shm.join(format!("crabby2041-{}-dst", std::process::id()));
        let _ = fs::remove_dir_all(&dest);
        let landed = move_path(
            &dir.path().join("src"),
            &dest,
            ConflictPolicy::Fail,
            &no_cancel(),
            &mut |_| {},
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            fs::read_link(landed.join("file-link")).unwrap(),
            PathBuf::from("real.txt")
        );
        assert_eq!(
            fs::read_link(landed.join("dir-link")).unwrap(),
            PathBuf::from("sub")
        );
        assert_eq!(
            fs::read_link(landed.join("broken")).unwrap(),
            PathBuf::from("gone")
        );
        assert!(!dir.path().join("src").exists());
        let _ = fs::remove_dir_all(&dest);
    }

    #[test]
    fn chief2041_cancel_mid_tree_leaves_consistent_state() {
        let dir = TempDir::new("lane2041-cancel-midtree");
        for n in 0..8 {
            dir.write(&format!("src/f{n}.txt"), &[b'x'; 300_000]);
        }
        let cancel = AtomicBool::new(false);
        let cancel_ref = &cancel;
        let mut seen = 0u64;
        let result = copy_path(
            &dir.path().join("src"),
            &dir.path().join("dst"),
            ConflictPolicy::Fail,
            &cancel,
            &mut |p| {
                if p.files_done >= 2 && seen == 0 {
                    seen = 1;
                    cancel_ref.store(true, Ordering::SeqCst);
                }
            },
        );
        assert!(matches!(result, Err(OpError::Cancelled)), "{result:?}");
        // Source intact; every landed dest file is whole; no partial temps.
        for n in 0..8 {
            assert_eq!(
                fs::metadata(dir.path().join(format!("src/f{n}.txt")))
                    .unwrap()
                    .len(),
                300_000
            );
        }
        for entry in fs::read_dir(dir.path().join("dst")).unwrap() {
            let entry = entry.unwrap();
            assert!(
                !entry
                    .file_name()
                    .to_string_lossy()
                    .contains("crabby-partial"),
                "{:?}",
                entry.path()
            );
            assert_eq!(
                entry.metadata().unwrap().len(),
                300_000,
                "torn file {:?}",
                entry.path()
            );
        }
    }

    #[test]
    fn chief2041_delete_progress_reports_entries_and_cancel_stops_mid_tree() {
        let dir = TempDir::new("lane2041-delete-progress");
        for n in 0..6 {
            dir.write(&format!("tree/f{n}.txt"), b"x");
        }
        let cancel = AtomicBool::new(false);
        let cancel_ref = &cancel;
        let mut totals = Vec::new();
        let result = delete_path_report_progress(&dir.path().join("tree"), &cancel, &mut |p| {
            totals.push((p.files_done, p.files_total));
            if p.files_done >= 2 {
                cancel_ref.store(true, Ordering::SeqCst);
            }
        });
        assert!(matches!(result, Err(OpError::Cancelled)), "{result:?}");
        assert!(
            totals.iter().all(|&(_, t)| t == 7),
            "6 files + folder: {totals:?}"
        );
        let remaining = fs::read_dir(dir.path().join("tree")).unwrap().count();
        assert!(
            remaining > 0 && remaining < 6,
            "partial delete: {remaining} left"
        );
    }
    // ---- Replace staging / merge undo (chief 0111 lane1) ----

    fn stash_dirs(parent: &Path) -> Vec<PathBuf> {
        let mut out: Vec<PathBuf> = fs::read_dir(parent)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .starts_with(".crabby-replaced-")
            })
            .collect();
        out.sort();
        out
    }

    #[test]
    fn replace_copy_undo_restores_replaced_and_redo_swaps_back() {
        let dir = TempDir::new("replace-copy-undo");
        let src = dir.write("src/a.txt", b"new");
        let dest = dir.write("dest/a.txt", b"old");
        let plan = prepare_replace(&src, &dest, false).unwrap();
        assert!(!dest.exists(), "replaced item staged before copy");
        copy_path(
            &src,
            &dest,
            ConflictPolicy::Overwrite,
            &no_cancel(),
            &mut |_| {},
        )
        .unwrap();
        assert_eq!(fs::read(&dest).unwrap(), b"new");
        let mut stack = UndoStack::new();
        stack.push(plan.undo_action(false, &src, &dest));
        stack.undo().unwrap();
        assert_eq!(fs::read(&dest).unwrap(), b"old", "undo restores replaced");
        assert_eq!(fs::read(&src).unwrap(), b"new", "source untouched");
        stack.redo().unwrap();
        assert_eq!(fs::read(&dest).unwrap(), b"new", "redo swaps copy back");
        stack.undo().unwrap();
        assert_eq!(fs::read(&dest).unwrap(), b"old", "second undo still exact");
    }

    #[test]
    fn replace_move_undo_restores_both_sides() {
        let dir = TempDir::new("replace-move-undo");
        let src = dir.write("src/a.txt", b"new");
        let dest = dir.write("dest/a.txt", b"old");
        let mut stack = UndoStack::new();
        stack
            .move_item(
                &src,
                &dest,
                ConflictPolicy::Overwrite,
                &no_cancel(),
                &mut |_| {},
            )
            .unwrap();
        assert!(!src.exists());
        assert_eq!(fs::read(&dest).unwrap(), b"new");
        stack.undo().unwrap();
        assert_eq!(fs::read(&src).unwrap(), b"new", "moved item back");
        assert_eq!(fs::read(&dest).unwrap(), b"old", "replaced item restored");
        stack.redo().unwrap();
        assert!(!src.exists());
        assert_eq!(fs::read(&dest).unwrap(), b"new");
    }

    #[test]
    fn merge_copy_undo_keeps_extras_and_restores_overwritten() {
        let dir = TempDir::new("merge-copy-undo");
        dir.write("src/tree/keep.txt", b"new-keep");
        dir.write("src/tree/sub/deep.txt", b"new-deep");
        dir.write("src/tree/added.txt", b"added");
        dir.write("src/tree/newdir/inner.txt", b"inner");
        let dest = dir.mkdir("dest/tree");
        dir.write("dest/tree/keep.txt", b"old-keep");
        dir.write("dest/tree/sub/deep.txt", b"old-deep");
        dir.write("dest/tree/extra.txt", b"extra");
        dir.write("dest/tree/sub/extra-deep.txt", b"extra-deep");
        let src = dir.path().join("src/tree");
        let plan = prepare_replace(&src, &dest, false).unwrap();
        assert!(matches!(plan, ReplacePlan::Merge { .. }), "{plan:?}");
        copy_path(
            &src,
            &dest,
            ConflictPolicy::Overwrite,
            &no_cancel(),
            &mut |_| {},
        )
        .unwrap();
        assert_eq!(fs::read(dest.join("keep.txt")).unwrap(), b"new-keep");
        assert_eq!(fs::read(dest.join("added.txt")).unwrap(), b"added");
        let mut stack = UndoStack::new();
        stack.push(plan.undo_action(false, &src, &dest));
        stack.undo().unwrap();
        assert_eq!(fs::read(dest.join("keep.txt")).unwrap(), b"old-keep");
        assert_eq!(fs::read(dest.join("sub/deep.txt")).unwrap(), b"old-deep");
        assert_eq!(
            fs::read(dest.join("extra.txt")).unwrap(),
            b"extra",
            "pre-existing extra survives undo"
        );
        assert_eq!(
            fs::read(dest.join("sub/extra-deep.txt")).unwrap(),
            b"extra-deep"
        );
        assert!(!dest.join("added.txt").exists(), "added entry removed");
        assert!(!dest.join("newdir").exists(), "added tree removed");
        stack.redo().unwrap();
        assert_eq!(fs::read(dest.join("keep.txt")).unwrap(), b"new-keep");
        assert_eq!(fs::read(dest.join("sub/deep.txt")).unwrap(), b"new-deep");
        assert_eq!(fs::read(dest.join("added.txt")).unwrap(), b"added");
        assert_eq!(fs::read(dest.join("newdir/inner.txt")).unwrap(), b"inner");
        assert_eq!(fs::read(dest.join("extra.txt")).unwrap(), b"extra");
    }

    #[test]
    fn merge_rollback_restores_destination_after_partial_failure() {
        let dir = TempDir::new("merge-rollback");
        dir.write("src/tree/keep.txt", b"new-keep");
        dir.write("src/tree/added.txt", b"added");
        let dest = dir.mkdir("dest/tree");
        dir.write("dest/tree/keep.txt", b"old-keep");
        dir.write("dest/tree/extra.txt", b"extra");
        let src = dir.path().join("src/tree");
        let plan = prepare_replace(&src, &dest, false).unwrap();
        // Simulate a partial merge: one added file landed, the
        // overwritten child landed, then the operation failed.
        fs::write(dest.join("added.txt"), b"added").unwrap();
        fs::write(dest.join("keep.txt"), b"new-keep").unwrap();
        plan.rollback(&dest).unwrap();
        assert_eq!(fs::read(dest.join("keep.txt")).unwrap(), b"old-keep");
        assert_eq!(fs::read(dest.join("extra.txt")).unwrap(), b"extra");
        assert!(!dest.join("added.txt").exists());
        assert!(
            stash_dirs(dest.parent().unwrap()).is_empty(),
            "rollback cleans the stash"
        );
    }

    #[test]
    fn whole_replace_rollback_and_type_mismatch_replace() {
        let dir = TempDir::new("replace-mismatch");
        // Folder onto an existing file: Replace stages the file
        // away so the folder can land (previously always failed).
        dir.write("src/tree/inner.txt", b"inner");
        let dest = dir.write("dest/tree", b"old-file");
        let src = dir.path().join("src/tree");
        let plan = prepare_replace(&src, &dest, false).unwrap();
        copy_path(
            &src,
            &dest,
            ConflictPolicy::Overwrite,
            &no_cancel(),
            &mut |_| {},
        )
        .unwrap();
        assert_eq!(fs::read(dest.join("inner.txt")).unwrap(), b"inner");
        let mut stack = UndoStack::new();
        stack.push(plan.undo_action(false, &src, &dest));
        stack.undo().unwrap();
        assert_eq!(fs::read(&dest).unwrap(), b"old-file");
        stack.redo().unwrap();
        assert_eq!(fs::read(dest.join("inner.txt")).unwrap(), b"inner");
        // Rollback of an incomplete whole replace.
        let src2 = dir.write("src2/b.txt", b"new");
        let dest2 = dir.write("dest2/b.txt", b"old");
        let plan2 = prepare_replace(&src2, &dest2, false).unwrap();
        fs::write(&dest2, b"partial").unwrap();
        plan2.rollback(&dest2).unwrap();
        assert_eq!(fs::read(&dest2).unwrap(), b"old");
    }

    #[cfg(unix)]
    #[test]
    fn replace_symlink_destination_restores_link_not_target() {
        let dir = TempDir::new("replace-symlink");
        let target = dir.write("elsewhere.txt", b"target-bytes");
        let src = dir.write("src/a.txt", b"new");
        let dest_dir = dir.mkdir("dest");
        let dest = dest_dir.join("a.txt");
        std::os::unix::fs::symlink(&target, &dest).unwrap();
        let plan = prepare_replace(&src, &dest, false).unwrap();
        copy_path(
            &src,
            &dest,
            ConflictPolicy::Overwrite,
            &no_cancel(),
            &mut |_| {},
        )
        .unwrap();
        assert_eq!(fs::read(&dest).unwrap(), b"new");
        assert_eq!(
            fs::read(&target).unwrap(),
            b"target-bytes",
            "link target never written through"
        );
        let mut stack = UndoStack::new();
        stack.push(plan.undo_action(false, &src, &dest));
        stack.undo().unwrap();
        assert_eq!(fs::read_link(&dest).unwrap(), target, "link restored");
        stack.redo().unwrap();
        assert_eq!(fs::read(&dest).unwrap(), b"new");
        assert!(!fs::symlink_metadata(&dest)
            .unwrap()
            .file_type()
            .is_symlink());
    }

    #[test]
    fn tampered_stash_refuses_undo_without_touching_destination() {
        let dir = TempDir::new("replace-tampered");
        let src = dir.write("src/a.txt", b"new");
        let dest = dir.write("dest/a.txt", b"old");
        let plan = prepare_replace(&src, &dest, false).unwrap();
        let ReplacePlan::Whole { stash } = &plan else {
            panic!("whole plan expected");
        };
        let stash = stash.clone();
        copy_path(
            &src,
            &dest,
            ConflictPolicy::Overwrite,
            &no_cancel(),
            &mut |_| {},
        )
        .unwrap();
        // Hostile: pre-plant the after slot.
        fs::write(stash.join("after"), b"planted").unwrap();
        let mut stack = UndoStack::new();
        stack.push(plan.undo_action(false, &src, &dest));
        assert!(stack.undo().is_err(), "occupied slot must refuse");
        assert_eq!(fs::read(&dest).unwrap(), b"new", "destination untouched");
        assert_eq!(
            fs::read(stash.join("before")).unwrap(),
            b"old",
            "replaced item still in stash"
        );
        // Record kept for retry once the plant is removed.
        fs::remove_file(stash.join("after")).unwrap();
        stack.undo().unwrap();
        assert_eq!(fs::read(&dest).unwrap(), b"old");
    }

    #[cfg(unix)]
    #[test]
    fn merge_same_hardlink_child_is_left_alone() {
        let dir = TempDir::new("merge-hardlink");
        let shared = dir.write("src/tree/shared.txt", b"shared");
        dir.write("src/tree/added.txt", b"added");
        let dest = dir.mkdir("dest/tree");
        fs::hard_link(&shared, dest.join("shared.txt")).unwrap();
        let src = dir.path().join("src/tree");
        let plan = prepare_replace(&src, &dest, false).unwrap();
        if let ReplacePlan::Merge { replaced, .. } = &plan {
            assert!(
                replaced.is_empty(),
                "same-inode child is not replaced: {replaced:?}"
            );
        } else {
            panic!("merge plan expected: {plan:?}");
        }
        copy_path(
            &src,
            &dest,
            ConflictPolicy::Overwrite,
            &no_cancel(),
            &mut |_| {},
        )
        .unwrap();
        let mut stack = UndoStack::new();
        stack.push(plan.undo_action(false, &src, &dest));
        stack.undo().unwrap();
        assert_eq!(fs::read(dest.join("shared.txt")).unwrap(), b"shared");
        assert!(!dest.join("added.txt").exists());
    }
}
