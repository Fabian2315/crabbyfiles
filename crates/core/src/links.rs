//! Explorer link services: symbolic links, hard links, and
//! shortcut files (`.desktop` Link entries, `.url` Internet
//! Shortcuts, and Windows `.lnk` Shell Links).
//!
//! This is the user-facing "create a link / shortcut" surface a
//! file manager needs, plus the maintenance side: inspecting a
//! link (raw target, resolved target, chain, loop and broken
//! detection, hard-link count), scanning a tree for broken or
//! looping links, finding repair candidates, and repointing a
//! link. Before this module the core could copy, move, trash,
//! and *follow* links, and the launcher could *parse* `.lnk`
//! files, but nothing in Explorer could create or repair one.
//!
//! Safety rules, applied everywhere:
//! - A conflict never silently destroys data. `ReplaceLinkOnly`
//!   replaces an existing *symlink* and refuses a real file or
//!   directory; there is deliberately no policy that deletes a
//!   real item to make room for a link.
//! - Broken-symlink destinations count as occupied (checked with
//!   `symlink_metadata`, never `exists()`, which follows links).
//! - Tree scans never descend into symlinked directories, are
//!   bounded by depth and entry caps, and report truncation
//!   instead of silently stopping.
//! - Shortcut-file writers refuse control characters and
//!   newlines in every field, so a crafted name or target cannot
//!   inject extra keys (in particular no `Exec=` line can be
//!   smuggled into a `.desktop` Link entry).
//! - Repointing is atomic on Unix (temp symlink + rename over
//!   the old link). On Windows, where rename cannot replace,
//!   it removes then recreates and says so in the outcome.
//!
//! Honest limits: creating a directory symlink on Windows may
//! require Developer Mode or elevation; the OS error is surfaced
//! verbatim, not hidden. Junction creation is not offered (it
//! needs reparse-point ioctls; a directory symlink covers the
//! Explorer use case). `.lnk` writing emits the documented
//! MS-SHLLINK subset the launcher parser reads (LinkInfo local
//! base path + Unicode StringData); it does not emit an IDList,
//! so Explorer on Windows resolves it from LinkInfo, which is
//! the normal fallback. Real-Windows proof is still owed.

use std::collections::HashSet;
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

/// Maximum symlink hops followed when resolving a chain. Matches
/// the usual kernel `MAXSYMLINKS` order of magnitude; a longer
/// chain is reported as a loop-class problem, not followed.
pub const MAX_LINK_CHAIN: usize = 40;
/// Default cap on entries examined by a tree scan.
pub const DEFAULT_SCAN_MAX_ENTRIES: usize = 100_000;
/// Default cap on scan recursion depth.
pub const DEFAULT_SCAN_MAX_DEPTH: usize = 32;
/// Cap on broken/looping links individually listed in a scan
/// report; totals keep counting past the cap.
pub const MAX_LISTED_PROBLEM_LINKS: usize = 1_000;
/// Cap on repair candidates returned for one broken link.
pub const MAX_REPAIR_CANDIDATES: usize = 32;
/// Cap on items in one batch link plan.
pub const MAX_BATCH_LINKS: usize = 10_000;
/// Cap on a shortcut file this module will parse.
pub const MAX_SHORTCUT_BYTES: usize = 256 * 1024;
/// Cap on any single shortcut field, in characters.
pub const MAX_SHORTCUT_FIELD_CHARS: usize = 32_768;

#[derive(Debug)]
pub enum LinkError {
    Io(io::Error),
    /// The link target does not exist and broken links were not
    /// explicitly allowed (or a hard link was requested, which
    /// can never be broken).
    TargetMissing(PathBuf),
    /// Something already occupies the link path.
    Conflict(PathBuf),
    /// Refused for a stated safety or validity reason.
    Refused(String),
    Cancelled,
}

impl std::fmt::Display for LinkError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LinkError::Io(e) => write!(f, "{e}"),
            LinkError::TargetMissing(p) => write!(f, "link target does not exist: {}", p.display()),
            LinkError::Conflict(p) => write!(f, "already exists: {}", p.display()),
            LinkError::Refused(m) => write!(f, "{m}"),
            LinkError::Cancelled => write!(f, "cancelled"),
        }
    }
}

impl std::error::Error for LinkError {}

impl From<io::Error> for LinkError {
    fn from(e: io::Error) -> Self {
        LinkError::Io(e)
    }
}

pub type LinkResult<T> = Result<T, LinkError>;

/// What kind of link to create.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkKind {
    /// Symbolic link to a file (or to anything, on Unix).
    SymlinkFile,
    /// Symbolic link to a directory. The distinction only
    /// matters on Windows, where the two are different objects;
    /// the kind is validated against the target when it exists.
    SymlinkDir,
    /// Hard link. Target must be an existing regular file.
    HardLink,
}

impl LinkKind {
    pub fn is_symlink(self) -> bool {
        matches!(self, LinkKind::SymlinkFile | LinkKind::SymlinkDir)
    }
    pub fn label(self) -> &'static str {
        match self {
            LinkKind::SymlinkFile => "symbolic link",
            LinkKind::SymlinkDir => "directory symbolic link",
            LinkKind::HardLink => "hard link",
        }
    }
}

/// How the stored symlink target text is derived.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetStyle {
    /// Store the target exactly as given.
    AsGiven,
    /// Store an absolute path (canonical when the target exists,
    /// lexical absolute otherwise).
    Absolute,
    /// Store a path relative to the link's directory, so the
    /// pair can be moved together. Falls back to absolute when
    /// no relative form exists (different roots/drives).
    Relative,
}

/// What to do when the link path is already occupied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkConflict {
    /// Fail with [`LinkError::Conflict`].
    Fail,
    /// Pick a free name: `name (1).ext`, `name (2).ext`, ...
    UniqueName,
    /// Replace the occupant only if it is itself a symlink.
    /// A real file or directory is never removed.
    ReplaceLinkOnly,
}

#[derive(Debug, Clone, Copy)]
pub struct CreateLinkOptions {
    pub kind: LinkKind,
    pub style: TargetStyle,
    pub conflict: LinkConflict,
    /// Allow creating a symlink whose target does not exist yet.
    pub allow_broken: bool,
}

impl Default for CreateLinkOptions {
    fn default() -> Self {
        CreateLinkOptions {
            kind: LinkKind::SymlinkFile,
            style: TargetStyle::Relative,
            conflict: LinkConflict::Fail,
            allow_broken: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkOutcome {
    /// Final link path (differs from the request under
    /// `UniqueName`).
    pub path: PathBuf,
    pub kind: LinkKind,
    /// Target text stored in the symlink; for a hard link, the
    /// target path itself.
    pub stored_target: PathBuf,
    /// An existing symlink was replaced.
    pub replaced_link: bool,
    /// The link sits inside the directory it (transitively)
    /// points at, so recursive walks that follow links would
    /// cycle. Creation is allowed; the caller should warn.
    pub cycle_risk: bool,
}

/// Lexically normalized absolute path: `.` dropped, `..` folded
/// where possible, no filesystem access, symlinks not resolved.
pub fn lexical_absolute(path: &Path) -> PathBuf {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(path)
    };
    let mut out = PathBuf::new();
    for comp in abs.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Relative path from directory `from_dir` to `target`, or
/// `None` when they share no root (different drives/prefixes).
/// Both inputs are made lexically absolute first. The result
/// never starts with `./`; an exact match yields `.`.
pub fn relative_target(from_dir: &Path, target: &Path) -> Option<PathBuf> {
    let from = lexical_absolute(from_dir);
    let to = lexical_absolute(target);
    let from_comps: Vec<_> = from.components().collect();
    let to_comps: Vec<_> = to.components().collect();
    // Prefix/root must match exactly, or no relative form exists.
    let root_len = |comps: &[Component]| {
        comps
            .iter()
            .take_while(|c| matches!(c, Component::Prefix(_) | Component::RootDir))
            .count()
    };
    let (fr, tr) = (root_len(&from_comps), root_len(&to_comps));
    if fr != tr || from_comps[..fr] != to_comps[..tr] {
        return None;
    }
    let mut common = fr;
    while common < from_comps.len()
        && common < to_comps.len()
        && from_comps[common] == to_comps[common]
    {
        common += 1;
    }
    let mut out = PathBuf::new();
    for _ in common..from_comps.len() {
        out.push("..");
    }
    for comp in &to_comps[common..] {
        out.push(comp.as_os_str());
    }
    if out.as_os_str().is_empty() {
        out.push(".");
    }
    Some(out)
}

/// A free sibling name for `dest`: `name (1).ext` etc. A broken
/// symlink counts as occupied.
pub fn unique_link_destination(dest: &Path) -> PathBuf {
    if fs::symlink_metadata(dest).is_err() {
        return dest.to_path_buf();
    }
    let parent = dest.parent().unwrap_or_else(|| Path::new("."));
    let stem = dest
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "link".to_string());
    let ext = dest
        .extension()
        .map(|e| format!(".{}", e.to_string_lossy()))
        .unwrap_or_default();
    for n in 1.. {
        let candidate = parent.join(format!("{stem} ({n}){ext}"));
        if fs::symlink_metadata(&candidate).is_err() {
            return candidate;
        }
    }
    unreachable!()
}

/// Suggested link/shortcut file name for a target, Explorer
/// style: `report - Shortcut.txt` for shortcut files,
/// `report.txt` for a plain link (collision handling adds the
/// `(1)` suffix). Directory targets keep their full name.
pub fn suggested_link_name(target: &Path, shortcut_file: bool) -> String {
    let name = target
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "item".to_string());
    if !shortcut_file {
        return name;
    }
    match name.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() && !ext.is_empty() => {
            format!("{stem} - Shortcut.{ext}")
        }
        _ => format!("{name} - Shortcut"),
    }
}

/// Absolute form of `target` with symlinked parent directories
/// resolved but a symlinked final component preserved, so a
/// link to a link stays a link to that link (chains are a
/// feature, not something creation silently collapses).
/// Strip the Windows verbatim prefix canonicalize() returns
/// (`\\\\?\\C:\\...` -> `C:\\...`, `\\\\?\\UNC\\srv\\share` ->
/// `\\\\srv\\share`). Verbatim spelling defeats prefix/relative
/// computation against ordinary paths and leaks into stored
/// symlink targets; the plain spelling names the same place.
fn de_verbatim(path: PathBuf) -> PathBuf {
    let text = path.to_string_lossy();
    if let Some(rest) = text.strip_prefix("\\\\?\\UNC\\") {
        return PathBuf::from(format!("\\\\{rest}"));
    }
    if let Some(rest) = text.strip_prefix("\\\\?\\") {
        return PathBuf::from(rest);
    }
    path
}

fn absolute_preserving_final(target: &Path) -> PathBuf {
    let abs = lexical_absolute(target);
    if let (Some(parent), Some(name)) = (abs.parent(), abs.file_name()) {
        if let Ok(real_parent) = fs::canonicalize(parent) {
            return de_verbatim(real_parent).join(name);
        }
    }
    abs
}

fn stored_target_text(target: &Path, link_path: &Path, style: TargetStyle) -> PathBuf {
    match style {
        TargetStyle::AsGiven => target.to_path_buf(),
        TargetStyle::Absolute => absolute_preserving_final(target),
        TargetStyle::Relative => {
            let dir = link_path.parent().unwrap_or_else(|| Path::new("."));
            let abs_target = absolute_preserving_final(target);
            // Compare like with like: abs_target's parent is
            // canonicalized (8.3 aliases and symlinks resolved),
            // so the link's directory must be too, or a
            // `RUNNER~1` vs `runneradmin` spelling mismatch
            // produces a walk-to-the-root relative target.
            // The real directory is also where a relative
            // target actually resolves from.
            let real_dir = fs::canonicalize(dir)
                .map(de_verbatim)
                .unwrap_or_else(|_| dir.to_path_buf());
            relative_target(&real_dir, &abs_target).unwrap_or(abs_target)
        }
    }
}

fn make_symlink(stored: &Path, link_path: &Path, kind: LinkKind) -> io::Result<()> {
    #[cfg(unix)]
    {
        let _ = kind;
        std::os::unix::fs::symlink(stored, link_path)
    }
    #[cfg(windows)]
    {
        match kind {
            LinkKind::SymlinkDir => std::os::windows::fs::symlink_dir(stored, link_path),
            _ => std::os::windows::fs::symlink_file(stored, link_path),
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (stored, link_path, kind);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "symbolic links are not supported on this platform",
        ))
    }
}

fn validate_link_path(link_path: &Path) -> LinkResult<()> {
    let name = link_path.file_name().ok_or_else(|| {
        LinkError::Refused(format!(
            "link path has no file name: {}",
            link_path.display()
        ))
    })?;
    if name == "." || name == ".." {
        return Err(LinkError::Refused(format!(
            "invalid link name: {}",
            link_path.display()
        )));
    }
    if let Some(parent) = link_path.parent() {
        if !parent.as_os_str().is_empty() {
            match fs::metadata(parent) {
                Ok(m) if m.is_dir() => {}
                Ok(_) => {
                    return Err(LinkError::Refused(format!(
                        "link parent is not a directory: {}",
                        parent.display()
                    )))
                }
                Err(e) => return Err(LinkError::Io(e)),
            }
        }
    }
    Ok(())
}

/// Create one link. See the module docs for the safety rules.
pub fn create_link(
    target: &Path,
    link_path: &Path,
    options: &CreateLinkOptions,
) -> LinkResult<LinkOutcome> {
    validate_link_path(link_path)?;

    // Target validation.
    let target_meta = fs::metadata(target).ok();
    match options.kind {
        LinkKind::HardLink => {
            let meta = target_meta
                .as_ref()
                .ok_or_else(|| LinkError::TargetMissing(target.to_path_buf()))?;
            if meta.is_dir() {
                return Err(LinkError::Refused(format!(
                    "hard links to directories are not supported: {}",
                    target.display()
                )));
            }
            if fs::symlink_metadata(target)
                .map(|m| m.file_type().is_symlink())
                .unwrap_or(false)
            {
                return Err(LinkError::Refused(format!(
                    "refusing to hard-link a symbolic link (platforms disagree on what it links): {}",
                    target.display()
                )));
            }
        }
        LinkKind::SymlinkFile | LinkKind::SymlinkDir => match &target_meta {
            None => {
                if !options.allow_broken {
                    return Err(LinkError::TargetMissing(target.to_path_buf()));
                }
            }
            Some(meta) => {
                if options.kind == LinkKind::SymlinkDir && !meta.is_dir() {
                    return Err(LinkError::Refused(format!(
                        "directory link target is not a directory: {}",
                        target.display()
                    )));
                }
                if options.kind == LinkKind::SymlinkFile && meta.is_dir() {
                    return Err(LinkError::Refused(format!(
                        "file link target is a directory; use a directory link: {}",
                        target.display()
                    )));
                }
            }
        },
    }

    // Conflict resolution. Occupancy is symlink_metadata-based
    // so a broken symlink is never written through.
    let mut final_path = link_path.to_path_buf();
    let mut replaced_link = false;
    if let Ok(existing) = fs::symlink_metadata(&final_path) {
        match options.conflict {
            LinkConflict::Fail => return Err(LinkError::Conflict(final_path)),
            LinkConflict::UniqueName => {
                final_path = unique_link_destination(&final_path);
            }
            LinkConflict::ReplaceLinkOnly => {
                if !existing.file_type().is_symlink() {
                    return Err(LinkError::Refused(format!(
                        "refusing to replace a real {} with a link: {}",
                        if existing.is_dir() {
                            "directory"
                        } else {
                            "file"
                        },
                        final_path.display()
                    )));
                }
                fs::remove_file(&final_path)?;
                replaced_link = true;
            }
        }
    }

    // A link must not be created at the target's own path, and a
    // directory link inside its own target is flagged.
    let abs_target = lexical_absolute(target);
    let abs_link = lexical_absolute(&final_path);
    if abs_target == abs_link {
        return Err(LinkError::Refused(
            "link path is the target itself".to_string(),
        ));
    }
    let cycle_risk = options.kind == LinkKind::SymlinkDir && abs_link.starts_with(&abs_target);

    let stored = if options.kind == LinkKind::HardLink {
        target.to_path_buf()
    } else {
        stored_target_text(target, &final_path, options.style)
    };

    let result = match options.kind {
        LinkKind::HardLink => fs::hard_link(target, &final_path),
        _ => make_symlink(&stored, &final_path, options.kind),
    };
    if let Err(e) = result {
        return Err(LinkError::Io(e));
    }

    Ok(LinkOutcome {
        path: final_path,
        kind: options.kind,
        stored_target: stored,
        replaced_link,
        cycle_risk,
    })
}

// ---------- inspection ----------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkState {
    /// Not a symlink (regular file, directory, or other).
    NotALink,
    /// Symlink whose final target exists.
    Ok,
    /// Symlink whose final target does not exist.
    Broken,
    /// Symlink chain loops, or exceeds [`MAX_LINK_CHAIN`] hops.
    Loop,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkInfo {
    pub path: PathBuf,
    pub state: LinkState,
    /// Raw stored target text of this link, if it is a symlink.
    pub stored_target: Option<PathBuf>,
    /// Stored target resolved against the link's directory
    /// (lexical, one hop).
    pub immediate_target: Option<PathBuf>,
    /// Final target after following the whole chain (lexical
    /// absolute). `None` for non-links and loops.
    pub final_target: Option<PathBuf>,
    /// Every hop visited, starting with `path` itself and
    /// ending with the final target (or the repeated link
    /// that closes a loop).
    pub chain: Vec<PathBuf>,
    /// Final target is a directory.
    pub target_is_dir: bool,
    /// Hard-link count of the item itself, where the platform
    /// reports it (Unix `nlink`); `None` elsewhere.
    pub hard_link_count: Option<u64>,
}

fn hard_link_count(meta: &fs::Metadata) -> Option<u64> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Some(meta.nlink())
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        None
    }
}

/// Inspect one path as a link. Never follows a chain past
/// [`MAX_LINK_CHAIN`] hops and never loops.
pub fn inspect_link(path: &Path) -> LinkResult<LinkInfo> {
    let meta = fs::symlink_metadata(path)?;
    let count = hard_link_count(&meta);
    if !meta.file_type().is_symlink() {
        return Ok(LinkInfo {
            path: path.to_path_buf(),
            state: LinkState::NotALink,
            stored_target: None,
            immediate_target: None,
            final_target: None,
            chain: vec![path.to_path_buf()],
            target_is_dir: meta.is_dir(),
            hard_link_count: count,
        });
    }
    let stored = fs::read_link(path)?;
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let immediate = if stored.is_absolute() {
        lexical_absolute(&stored)
    } else {
        lexical_absolute(&parent.join(&stored))
    };

    // Walk the chain manually so loops are detected by identity
    // of visited paths, not by an OS error after the fact.
    let mut chain = vec![lexical_absolute(path)];
    let mut seen: HashSet<PathBuf> = chain.iter().cloned().collect();
    let mut current = immediate.clone();
    let state;
    let final_target;
    loop {
        if chain.len() > MAX_LINK_CHAIN {
            state = LinkState::Loop;
            final_target = None;
            break;
        }
        match fs::symlink_metadata(&current) {
            Err(_) => {
                chain.push(current.clone());
                state = LinkState::Broken;
                final_target = Some(current.clone());
                break;
            }
            Ok(m) if m.file_type().is_symlink() => {
                if !seen.insert(current.clone()) {
                    chain.push(current.clone());
                    state = LinkState::Loop;
                    final_target = None;
                    break;
                }
                chain.push(current.clone());
                match fs::read_link(&current) {
                    Ok(next) => {
                        let dir = current.parent().unwrap_or_else(|| Path::new("."));
                        current = if next.is_absolute() {
                            lexical_absolute(&next)
                        } else {
                            lexical_absolute(&dir.join(&next))
                        };
                    }
                    Err(_) => {
                        state = LinkState::Broken;
                        final_target = Some(current.clone());
                        break;
                    }
                }
            }
            Ok(_) => {
                chain.push(current.clone());
                state = LinkState::Ok;
                final_target = Some(current.clone());
                break;
            }
        }
    }
    let target_is_dir = final_target
        .as_ref()
        .and_then(|p| fs::metadata(p).ok())
        .map(|m| m.is_dir())
        .unwrap_or(false);
    Ok(LinkInfo {
        path: path.to_path_buf(),
        state,
        stored_target: Some(stored),
        immediate_target: Some(immediate),
        final_target,
        chain,
        target_is_dir,
        hard_link_count: count,
    })
}

// ---------- tree scan for problem links ----------

#[derive(Debug, Clone, Copy)]
pub struct ScanOptions {
    pub max_depth: usize,
    pub max_entries: usize,
    /// Include the root itself if it is a link.
    pub include_root: bool,
}

impl Default for ScanOptions {
    fn default() -> Self {
        ScanOptions {
            max_depth: DEFAULT_SCAN_MAX_DEPTH,
            max_entries: DEFAULT_SCAN_MAX_ENTRIES,
            include_root: true,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LinkScanReport {
    pub entries_seen: usize,
    pub links_seen: usize,
    pub ok_links: usize,
    pub broken: Vec<LinkInfo>,
    pub looping: Vec<LinkInfo>,
    pub broken_total: usize,
    pub looping_total: usize,
    /// Entries that could not be read (permissions etc.).
    pub unreadable: usize,
    /// A cap was hit; the scan is incomplete and says so.
    pub truncated: bool,
}

impl LinkScanReport {
    pub fn problem_total(&self) -> usize {
        self.broken_total + self.looping_total
    }
    pub fn summary(&self) -> String {
        format!(
            "{} entries, {} links ({} ok, {} broken, {} looping){}",
            self.entries_seen,
            self.links_seen,
            self.ok_links,
            self.broken_total,
            self.looping_total,
            if self.truncated {
                ", truncated at cap"
            } else {
                ""
            }
        )
    }
}

/// Scan a tree for broken/looping symlinks. Symlinked
/// directories are reported as links but never descended into.
pub fn scan_links(
    root: &Path,
    options: &ScanOptions,
    cancel: &AtomicBool,
) -> LinkResult<LinkScanReport> {
    let mut report = LinkScanReport::default();
    // Explicit stack: (dir, depth). Sorted traversal keeps the
    // report deterministic.
    let mut stack: Vec<(PathBuf, usize)> = Vec::new();

    let root_meta = fs::symlink_metadata(root)?;
    if root_meta.file_type().is_symlink() {
        if options.include_root {
            record_link(root, &mut report);
        }
        return Ok(report);
    }
    if !root_meta.is_dir() {
        report.entries_seen = 1;
        return Ok(report);
    }
    stack.push((root.to_path_buf(), 0));

    while let Some((dir, depth)) = stack.pop() {
        if cancel.load(Ordering::Relaxed) {
            return Err(LinkError::Cancelled);
        }
        let read = match fs::read_dir(&dir) {
            Ok(r) => r,
            Err(_) => {
                report.unreadable += 1;
                continue;
            }
        };
        let mut entries: Vec<PathBuf> = Vec::new();
        for entry in read {
            match entry {
                Ok(e) => entries.push(e.path()),
                Err(_) => report.unreadable += 1,
            }
        }
        entries.sort();
        // Push subdirectories in reverse so pop order is sorted.
        let mut subdirs: Vec<PathBuf> = Vec::new();
        for path in entries {
            if report.entries_seen >= options.max_entries {
                report.truncated = true;
                return Ok(report);
            }
            report.entries_seen += 1;
            match fs::symlink_metadata(&path) {
                Ok(m) if m.file_type().is_symlink() => record_link(&path, &mut report),
                Ok(m) if m.is_dir() => {
                    if depth < options.max_depth {
                        subdirs.push(path);
                    } else {
                        report.truncated = true;
                    }
                }
                Ok(_) => {}
                Err(_) => report.unreadable += 1,
            }
        }
        for sub in subdirs.into_iter().rev() {
            stack.push((sub, depth + 1));
        }
    }
    Ok(report)
}

fn record_link(path: &Path, report: &mut LinkScanReport) {
    report.links_seen += 1;
    match inspect_link(path) {
        Ok(info) => match info.state {
            LinkState::Ok => report.ok_links += 1,
            LinkState::Broken => {
                report.broken_total += 1;
                if report.broken.len() < MAX_LISTED_PROBLEM_LINKS {
                    report.broken.push(info);
                }
            }
            LinkState::Loop => {
                report.looping_total += 1;
                if report.looping.len() < MAX_LISTED_PROBLEM_LINKS {
                    report.looping.push(info);
                }
            }
            LinkState::NotALink => {}
        },
        Err(_) => report.unreadable += 1,
    }
}

// ---------- repair ----------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepairCandidate {
    pub path: PathBuf,
    pub is_dir: bool,
    /// Lower is a better match: same parent-folder name as the
    /// missing target, then shallower, then lexicographic.
    pub rank: u32,
}

/// Find plausible new targets for a broken link: items under
/// `search_roots` with the same file name as the missing final
/// target. Bounded scan; symlinked dirs are not descended.
pub fn find_repair_candidates(
    broken: &LinkInfo,
    search_roots: &[PathBuf],
    options: &ScanOptions,
    cancel: &AtomicBool,
) -> LinkResult<Vec<RepairCandidate>> {
    let missing = broken
        .final_target
        .clone()
        .or_else(|| broken.immediate_target.clone())
        .ok_or_else(|| LinkError::Refused("link has no target to repair toward".into()))?;
    let wanted_name = missing
        .file_name()
        .map(|s| s.to_os_string())
        .ok_or_else(|| LinkError::Refused("missing target has no file name".into()))?;
    let wanted_parent = missing
        .parent()
        .and_then(|p| p.file_name())
        .map(|s| s.to_os_string());

    let mut found: Vec<RepairCandidate> = Vec::new();
    let mut seen_entries = 0usize;
    for root in search_roots {
        let mut stack: Vec<(PathBuf, usize)> = vec![(root.clone(), 0)];
        while let Some((dir, depth)) = stack.pop() {
            if cancel.load(Ordering::Relaxed) {
                return Err(LinkError::Cancelled);
            }
            if seen_entries >= options.max_entries {
                break;
            }
            let Ok(read) = fs::read_dir(&dir) else {
                continue;
            };
            let mut entries: Vec<PathBuf> = read.flatten().map(|e| e.path()).collect();
            entries.sort();
            let mut subdirs = Vec::new();
            for path in entries {
                seen_entries += 1;
                if seen_entries > options.max_entries {
                    break;
                }
                let Ok(m) = fs::symlink_metadata(&path) else {
                    continue;
                };
                if path.file_name() == Some(wanted_name.as_os_str()) && !m.file_type().is_symlink()
                {
                    let same_parent = wanted_parent.is_some()
                        && path.parent().and_then(|p| p.file_name()) == wanted_parent.as_deref();
                    let rank = (if same_parent { 0 } else { 1000 }) + (depth as u32).min(999);
                    found.push(RepairCandidate {
                        is_dir: m.is_dir(),
                        path: path.clone(),
                        rank,
                    });
                }
                if m.is_dir() && !m.file_type().is_symlink() && depth < options.max_depth {
                    subdirs.push(path);
                }
            }
            for sub in subdirs.into_iter().rev() {
                stack.push((sub, depth + 1));
            }
        }
    }
    found.sort_by(|a, b| a.rank.cmp(&b.rank).then_with(|| a.path.cmp(&b.path)));
    found.dedup_by(|a, b| a.path == b.path);
    found.truncate(MAX_REPAIR_CANDIDATES);
    Ok(found)
}

/// Point an existing symlink at a new target. The occupant must
/// be a symlink; a real file/directory is never replaced.
/// Atomic on Unix; remove+recreate on Windows (reported).
pub fn repoint_link(
    link_path: &Path,
    new_target: &Path,
    style: TargetStyle,
) -> LinkResult<LinkOutcome> {
    let meta = fs::symlink_metadata(link_path)?;
    if !meta.file_type().is_symlink() {
        return Err(LinkError::Refused(format!(
            "refusing to repoint a non-link: {}",
            link_path.display()
        )));
    }
    let target_meta =
        fs::metadata(new_target).map_err(|_| LinkError::TargetMissing(new_target.to_path_buf()))?;
    let kind = if target_meta.is_dir() {
        LinkKind::SymlinkDir
    } else {
        LinkKind::SymlinkFile
    };
    let stored = stored_target_text(new_target, link_path, style);

    #[cfg(unix)]
    {
        // Temp symlink in the same directory, then rename over
        // the old link: readers never see a missing link.
        let parent = link_path.parent().unwrap_or_else(|| Path::new("."));
        let mut attempt = 0u32;
        let temp = loop {
            let candidate =
                parent.join(format!(".crabby-repoint-{}-{attempt}", std::process::id()));
            if fs::symlink_metadata(&candidate).is_err() {
                break candidate;
            }
            attempt += 1;
            if attempt > 100 {
                return Err(LinkError::Refused(
                    "could not allocate a temporary link name".into(),
                ));
            }
        };
        make_symlink(&stored, &temp, kind)?;
        if let Err(e) = fs::rename(&temp, link_path) {
            let _ = fs::remove_file(&temp);
            return Err(LinkError::Io(e));
        }
    }
    #[cfg(not(unix))]
    {
        fs::remove_file(link_path)?;
        make_symlink(&stored, link_path, kind)?;
    }

    Ok(LinkOutcome {
        path: link_path.to_path_buf(),
        kind,
        stored_target: stored,
        replaced_link: true,
        cycle_risk: kind == LinkKind::SymlinkDir
            && lexical_absolute(link_path).starts_with(&lexical_absolute(new_target)),
    })
}

// ---------- batch ----------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BatchItemStatus {
    Ready,
    TargetMissing,
    DestinationOccupied,
    DuplicateDestination,
    Invalid(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchLinkItem {
    pub target: PathBuf,
    pub link_path: PathBuf,
    pub kind: LinkKind,
    pub status: BatchItemStatus,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchLinkPlan {
    pub dest_dir: PathBuf,
    pub items: Vec<BatchLinkItem>,
}

impl BatchLinkPlan {
    pub fn ready_count(&self) -> usize {
        self.items
            .iter()
            .filter(|i| i.status == BatchItemStatus::Ready)
            .count()
    }
}

/// Plan creating one link per source inside `dest_dir`, named
/// after the source. Pure inspection; touches nothing. Kind is
/// inferred per source (dir -> directory link) unless hard
/// links are requested for all.
pub fn plan_link_batch(
    sources: &[PathBuf],
    dest_dir: &Path,
    hard_links: bool,
) -> LinkResult<BatchLinkPlan> {
    if sources.len() > MAX_BATCH_LINKS {
        return Err(LinkError::Refused(format!(
            "batch of {} exceeds the {MAX_BATCH_LINKS} cap",
            sources.len()
        )));
    }
    match fs::metadata(dest_dir) {
        Ok(m) if m.is_dir() => {}
        Ok(_) => {
            return Err(LinkError::Refused(format!(
                "destination is not a directory: {}",
                dest_dir.display()
            )))
        }
        Err(e) => return Err(LinkError::Io(e)),
    }
    let mut items = Vec::with_capacity(sources.len());
    let mut claimed: HashSet<PathBuf> = HashSet::new();
    for source in sources {
        let name = source
            .file_name()
            .map(|s| s.to_os_string())
            .unwrap_or_else(|| "link".into());
        let link_path = dest_dir.join(&name);
        let (kind, status) = match fs::metadata(source) {
            Err(_) => (LinkKind::SymlinkFile, BatchItemStatus::TargetMissing),
            Ok(m) => {
                let kind = if hard_links {
                    LinkKind::HardLink
                } else if m.is_dir() {
                    LinkKind::SymlinkDir
                } else {
                    LinkKind::SymlinkFile
                };
                let status = if hard_links && m.is_dir() {
                    BatchItemStatus::Invalid("hard links to directories are not supported".into())
                } else if !claimed.insert(link_path.clone()) {
                    BatchItemStatus::DuplicateDestination
                } else if fs::symlink_metadata(&link_path).is_ok() {
                    BatchItemStatus::DestinationOccupied
                } else if lexical_absolute(source) == lexical_absolute(&link_path) {
                    BatchItemStatus::Invalid("link would replace its own target".into())
                } else {
                    BatchItemStatus::Ready
                };
                (kind, status)
            }
        };
        items.push(BatchLinkItem {
            target: source.clone(),
            link_path,
            kind,
            status,
        });
    }
    Ok(BatchLinkPlan {
        dest_dir: dest_dir.to_path_buf(),
        items,
    })
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BatchLinkReport {
    pub created: Vec<LinkOutcome>,
    /// (link path, reason) for items not created.
    pub skipped: Vec<(PathBuf, String)>,
    pub cancelled: bool,
}

impl BatchLinkReport {
    pub fn summary(&self) -> String {
        format!(
            "{} links created, {} skipped{}",
            self.created.len(),
            self.skipped.len(),
            if self.cancelled { ", cancelled" } else { "" }
        )
    }
}

/// Execute a batch plan. Every item is re-validated through
/// [`create_link`] at execution time, so a plan made stale by
/// filesystem changes fails per item instead of acting blindly.
/// Non-ready items are skipped with their planned reason.
pub fn execute_link_batch(
    plan: &BatchLinkPlan,
    style: TargetStyle,
    conflict: LinkConflict,
    cancel: &AtomicBool,
) -> BatchLinkReport {
    let mut report = BatchLinkReport::default();
    for item in &plan.items {
        if cancel.load(Ordering::Relaxed) {
            report.cancelled = true;
            break;
        }
        if item.status != BatchItemStatus::Ready {
            let reason = match &item.status {
                BatchItemStatus::TargetMissing => "target missing".to_string(),
                BatchItemStatus::DestinationOccupied => "destination occupied".to_string(),
                BatchItemStatus::DuplicateDestination => {
                    "duplicate destination in batch".to_string()
                }
                BatchItemStatus::Invalid(m) => m.clone(),
                BatchItemStatus::Ready => unreachable!(),
            };
            report.skipped.push((item.link_path.clone(), reason));
            continue;
        }
        let options = CreateLinkOptions {
            kind: item.kind,
            style,
            conflict,
            allow_broken: false,
        };
        match create_link(&item.target, &item.link_path, &options) {
            Ok(outcome) => report.created.push(outcome),
            Err(e) => report.skipped.push((item.link_path.clone(), e.to_string())),
        }
    }
    report
}

// ---------- shortcut files ----------

fn validate_shortcut_field(field: &str, value: &str) -> LinkResult<()> {
    if value.chars().count() > MAX_SHORTCUT_FIELD_CHARS {
        return Err(LinkError::Refused(format!(
            "shortcut {field} exceeds {MAX_SHORTCUT_FIELD_CHARS} characters"
        )));
    }
    if value.chars().any(|c| c.is_control() && c != '\t') {
        return Err(LinkError::Refused(format!(
            "shortcut {field} contains control characters"
        )));
    }
    Ok(())
}

/// Percent-encode a path for a `file://` URL (RFC 3986
/// unreserved + `/` kept; everything else `%XX`).
pub fn file_url_for_path(path: &Path) -> String {
    // Windows shapes: C:\\a b -> file:///C:/a%20b, UNC
    // \\\\srv\\share -> file://srv/share. A rooted Unix path
    // (/home/...) stays itself even on a Windows host instead
    // of being buried under the cwd. Anything else is made
    // lexically absolute first.
    let raw = path.to_string_lossy().into_owned();
    let normalized = if let Some(rest) = raw.strip_prefix("\\\\") {
        // UNC: authority form, no leading slash of its own.
        return format!(
            "file://{}",
            percent_encode_url_path(&rest.replace('\\', "/"))
        );
    } else if raw.len() >= 3
        && raw.as_bytes()[0].is_ascii_alphabetic()
        && raw.as_bytes()[1] == b':'
        && matches!(raw.as_bytes()[2], b'\\' | b'/')
    {
        format!("/{}", raw.replace('\\', "/"))
    } else if raw.starts_with('/') {
        raw
    } else {
        let abs = lexical_absolute(path);
        let text = abs.to_string_lossy().into_owned();
        if text.len() >= 3
            && text.as_bytes()[0].is_ascii_alphabetic()
            && text.as_bytes()[1] == b':'
            && matches!(text.as_bytes()[2], b'\\' | b'/')
        {
            format!("/{}", text.replace('\\', "/"))
        } else {
            text.replace('\\', "/")
        }
    };
    format!("file://{}", percent_encode_url_path(&normalized))
}

fn percent_encode_url_path(text: &str) -> String {
    let mut out = String::new();
    for byte in text.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b'/' | b':' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// Inverse of [`file_url_for_path`] for local URLs. Refuses
/// non-`file:` schemes and non-local hosts. Scheme and the
/// `localhost` authority are case-insensitive (parity with
/// `path_input`), but the authority must match exactly: a
/// `localhost` prefix (`localhost.evil.example`,
/// `localhost@evil.example`, `localhost:8080`) is a remote
/// host, not a local path, and neither is a decoded path opening
/// with two separators (`file:////host/share`,
/// `file:///%5C%5Chost%5Cshare`): that is a UNC form, however it
/// was spelled. Raw whitespace, query, and fragment
/// characters are refused; encoded `%3F`/`%23` stay filename
/// data.
pub fn path_from_file_url(url: &str) -> LinkResult<PathBuf> {
    if url
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '?' | '#'))
    {
        return Err(LinkError::Refused(format!(
            "file URL contains whitespace, query, or fragment: {url}"
        )));
    }
    let rest = url
        .get(..7)
        .filter(|scheme| scheme.eq_ignore_ascii_case("file://"))
        .map(|_| &url[7..])
        .ok_or_else(|| LinkError::Refused(format!("not a file URL: {url}")))?;
    // Authority is everything up to the first `/`; a URL with
    // no path at all (`file://`, `file://localhost`) names no
    // local file and is refused rather than yielding "".
    let Some(slash) = rest.find('/') else {
        return Err(LinkError::Refused(format!("file URL has no path: {url}")));
    };
    let (authority, path_part) = rest.split_at(slash);
    if !authority.is_empty() && !authority.eq_ignore_ascii_case("localhost") {
        return Err(LinkError::Refused(format!(
            "file URL host is not local: {url}"
        )));
    }
    let bytes = path_part.as_bytes();
    let mut decoded: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = path_part
                .get(i + 1..i + 3)
                .ok_or_else(|| LinkError::Refused(format!("truncated percent escape in {url}")))?;
            let value = u8::from_str_radix(hex, 16)
                .map_err(|_| LinkError::Refused(format!("bad percent escape in {url}")))?;
            decoded.push(value);
            i += 3;
        } else {
            decoded.push(bytes[i]);
            i += 1;
        }
    }
    let text = String::from_utf8(decoded)
        .map_err(|_| LinkError::Refused(format!("file URL is not valid UTF-8: {url}")))?;
    if text.chars().any(|c| c.is_control()) {
        return Err(LinkError::Refused(format!(
            "file URL decodes to control characters: {url}"
        )));
    }
    // A decoded path opening with two separators (`//host/share`,
    // `/\host\share`, or the percent-encoded spellings) is a UNC
    // remote-host form on Windows and implementation-defined on
    // POSIX. It must not slip past the non-local-host refusal
    // above just because the URL authority was empty/localhost:
    // refuse rather than guess which reader's meaning wins. A
    // backslash deeper in the path stays filename data.
    let tb = text.as_bytes();
    if tb.len() >= 2 && tb[0] == b'/' && matches!(tb[1], b'/' | b'\\') {
        return Err(LinkError::Refused(format!(
            "file URL path is a UNC/remote form, not a local path: {url}"
        )));
    }
    // /C:foo and /C|foo are drive-relative on Windows but a
    // plain folder name on Unix: ambiguous, refuse rather than
    // guess which reader's meaning wins.
    let b = text.as_bytes();
    if b.len() >= 3
        && b[0] == b'/'
        && b[1].is_ascii_alphabetic()
        && (b[2] == b':' || b[2] == b'|')
        && b.get(3) != Some(&b'/')
    {
        return Err(LinkError::Refused(format!(
            "file URL drive form is ambiguous: {url}"
        )));
    }
    // /C:/... is a Windows drive path in URL form.
    if b.len() >= 4
        && b[0] == b'/'
        && b[1].is_ascii_alphabetic()
        && (b[2] == b':' || b[2] == b'|')
        && b[3] == b'/'
    {
        return Ok(PathBuf::from(format!(
            "{}:{}",
            b[1] as char,
            text[3..].replace('/', "\\")
        )));
    }
    Ok(PathBuf::from(text))
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ShortcutFile {
    pub name: String,
    /// Target path (for `.url` web shortcuts, the URL text).
    pub target: String,
    pub working_directory: Option<String>,
    pub arguments: Option<String>,
    pub icon: Option<String>,
    pub comment: Option<String>,
}

fn desktop_escape(value: &str) -> String {
    // Desktop Entry string escaping: backslash first, then the
    // whitespace escapes the spec defines.
    value
        .replace('\\', "\\\\")
        .replace('\n', "\\n")
        .replace('\t', "\\t")
        .replace('\r', "\\r")
}

fn desktop_unescape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                Some('r') => out.push('\r'),
                Some('s') => out.push(' '),
                Some(other) => out.push(other),
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Render a freedesktop `.desktop` Link entry pointing at a
/// local path. `Type=Link` entries carry a URL and no `Exec`,
/// so opening one can never run a command line from the file.
pub fn render_desktop_link(shortcut: &ShortcutFile) -> LinkResult<String> {
    validate_shortcut_field("name", &shortcut.name)?;
    validate_shortcut_field("target", &shortcut.target)?;
    if shortcut.name.trim().is_empty() {
        return Err(LinkError::Refused("shortcut name is empty".into()));
    }
    let url = file_url_for_path(Path::new(&shortcut.target));
    let mut out = String::from("[Desktop Entry]\nType=Link\n");
    out.push_str(&format!("Name={}\n", desktop_escape(&shortcut.name)));
    out.push_str(&format!("URL={url}\n"));
    if let Some(icon) = &shortcut.icon {
        validate_shortcut_field("icon", icon)?;
        out.push_str(&format!("Icon={}\n", desktop_escape(icon)));
    }
    if let Some(comment) = &shortcut.comment {
        validate_shortcut_field("comment", comment)?;
        out.push_str(&format!("Comment={}\n", desktop_escape(comment)));
    }
    Ok(out)
}

/// Parse a `.desktop` file. Only `Type=Link` entries are
/// accepted as shortcuts; an `Exec=`/`TryExec=` line anywhere
/// (any group, localized `Exec[de]=`, before any group, any
/// case) makes the file refused, so Explorer never treats an
/// application entry as a passive link. Duplicate
/// `[Desktop Entry]` groups and duplicate canonical keys are
/// refused as ambiguous: other parsers take the first value,
/// so last-wins here would report a different shortcut than
/// the one another reader opens.
pub fn parse_desktop_link(text: &str) -> LinkResult<ShortcutFile> {
    if text.len() > MAX_SHORTCUT_BYTES {
        return Err(LinkError::Refused("shortcut file is too large".into()));
    }
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut in_entry = false;
    let mut seen_entry_group = false;
    let mut seen_keys: HashSet<&str> = HashSet::new();
    let mut kind = String::new();
    let mut out = ShortcutFile::default();
    let mut url = String::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') {
            if line == "[Desktop Entry]" {
                if seen_entry_group {
                    return Err(LinkError::Refused(
                        "desktop file has duplicate [Desktop Entry] groups".into(),
                    ));
                }
                seen_entry_group = true;
                in_entry = true;
            } else {
                in_entry = false;
            }
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        // Command keys are refused wherever they hide, including
        // action groups and localized spellings.
        let base_key = key.split('[').next().unwrap_or(key).trim();
        if base_key.eq_ignore_ascii_case("Exec") || base_key.eq_ignore_ascii_case("TryExec") {
            return Err(LinkError::Refused(
                "desktop entry carries an Exec command; not a passive link".into(),
            ));
        }
        if !in_entry {
            continue;
        }
        // Localized keys (Name[de]=...) are ignored; the plain
        // key is the canonical one for our purposes.
        if key.contains('[') {
            continue;
        }
        if key.eq_ignore_ascii_case("DBusActivatable") && value.trim().eq_ignore_ascii_case("true")
        {
            return Err(LinkError::Refused(
                "desktop entry is D-Bus activatable; not a passive link".into(),
            ));
        }
        if matches!(key, "Type" | "Name" | "URL" | "Icon" | "Comment")
            && !seen_keys.insert(match key {
                "Type" => "Type",
                "Name" => "Name",
                "URL" => "URL",
                "Icon" => "Icon",
                _ => "Comment",
            })
        {
            return Err(LinkError::Refused(format!(
                "desktop entry has duplicate {key} keys"
            )));
        }
        match key {
            "Type" => kind = value.trim().to_string(),
            "Name" => out.name = desktop_unescape(value.trim()),
            "URL" => url = value.trim().to_string(),
            "Icon" => out.icon = Some(desktop_unescape(value.trim())),
            "Comment" => out.comment = Some(desktop_unescape(value.trim())),
            _ => {}
        }
    }
    if kind != "Link" {
        return Err(LinkError::Refused(format!(
            "desktop entry Type is {kind:?}, not Link"
        )));
    }
    if url.is_empty() {
        return Err(LinkError::Refused("desktop Link entry has no URL".into()));
    }
    if out.name.trim().is_empty() {
        return Err(LinkError::Refused("desktop Link entry has no Name".into()));
    }
    validate_shortcut_field("url", &url)?;
    out.target = path_from_file_url(&url)?.to_string_lossy().into_owned();
    validate_shortcut_field("name", &out.name)?;
    if let Some(icon) = &out.icon {
        validate_shortcut_field("icon", icon)?;
    }
    if let Some(comment) = &out.comment {
        validate_shortcut_field("comment", comment)?;
    }
    Ok(out)
}

/// Render a Windows `.url` Internet Shortcut. The target may be
/// a web URL or a `file://` URL.
pub fn render_url_shortcut(url: &str) -> LinkResult<String> {
    validate_shortcut_field("url", url)?;
    if url.trim().is_empty() || url.contains(char::is_whitespace) {
        return Err(LinkError::Refused(format!("invalid shortcut URL: {url:?}")));
    }
    Ok(format!("[InternetShortcut]\r\nURL={url}\r\n"))
}

/// Parse a `.url` Internet Shortcut, returning its URL.
/// Duplicate `[InternetShortcut]` sections and duplicate `URL`
/// keys are refused as ambiguous (readers disagree on first
/// vs last), and a URL carrying whitespace/control characters
/// anywhere is refused, matching the writer: browsers strip
/// tabs/newlines inside a scheme, so `java\tscript:` must not
/// be reported as a harmless-looking target.
pub fn parse_url_shortcut(text: &str) -> LinkResult<String> {
    if text.len() > MAX_SHORTCUT_BYTES {
        return Err(LinkError::Refused("shortcut file is too large".into()));
    }
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut in_section = false;
    let mut seen_section = false;
    let mut found: Option<String> = None;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_section = line.eq_ignore_ascii_case("[InternetShortcut]");
            if in_section {
                if seen_section {
                    return Err(LinkError::Refused(
                        "shortcut has duplicate [InternetShortcut] sections".into(),
                    ));
                }
                seen_section = true;
            }
            continue;
        }
        if in_section {
            if let Some((key, value)) = line.split_once('=') {
                if key.trim().eq_ignore_ascii_case("URL") {
                    if found.is_some() {
                        return Err(LinkError::Refused("shortcut has duplicate URL keys".into()));
                    }
                    let url = value.trim().to_string();
                    validate_shortcut_field("url", &url)?;
                    if url.is_empty() || url.chars().any(|c| c.is_whitespace() || c.is_control()) {
                        return Err(LinkError::Refused(format!("invalid shortcut URL: {url:?}")));
                    }
                    found = Some(url);
                }
            }
        }
    }
    found.ok_or_else(|| LinkError::Refused("no URL in [InternetShortcut] section".into()))
}

// ---------- Windows .lnk (MS-SHLLINK) writer + reader ----------

const LNK_HEADER_SIZE: usize = 76;
const LNK_CLSID: [u8; 16] = [
    0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
];
const LNK_FLAG_HAS_LINK_INFO: u32 = 0x0000_0002;
const LNK_FLAG_HAS_NAME: u32 = 0x0000_0004;
const LNK_FLAG_HAS_RELATIVE_PATH: u32 = 0x0000_0008;
const LNK_FLAG_HAS_WORKING_DIR: u32 = 0x0000_0010;
const LNK_FLAG_HAS_ARGUMENTS: u32 = 0x0000_0020;
const LNK_FLAG_HAS_ICON_LOCATION: u32 = 0x0000_0040;
const LNK_FLAG_IS_UNICODE: u32 = 0x0000_0080;
/// FILE_ATTRIBUTE_DIRECTORY, set in the header when the target
/// is a folder so Explorer picks the right icon class.
const LNK_ATTR_DIRECTORY: u32 = 0x0000_0010;

fn push_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_le_bytes());
}
fn push_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}
fn utf16z(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity((s.len() + 1) * 2);
    for unit in s.encode_utf16().chain(std::iter::once(0)) {
        push_u16(&mut out, unit);
    }
    out
}

/// Build a `.lnk` Shell Link. `target` is stored verbatim in
/// LinkInfo (callers pass a Windows path such as
/// `C:\Users\me\report.txt` or a UNC path); `relative_path`,
/// when given, is stored as StringData so the shortcut keeps
/// working if the whole folder moves. All StringData is
/// Unicode. No IDList is emitted.
pub fn build_lnk_shortcut(
    shortcut: &ShortcutFile,
    relative_path: Option<&str>,
    target_is_dir: bool,
) -> LinkResult<Vec<u8>> {
    validate_shortcut_field("target", &shortcut.target)?;
    // The reader caps UTF-16 units, not chars: an astral-heavy
    // field within the char cap can still be unreadable (and a
    // StringData u16 count would wrap), so refuse it at write.
    if shortcut.target.encode_utf16().count() > MAX_SHORTCUT_FIELD_CHARS {
        return Err(LinkError::Refused(
            "shortcut target exceeds the .lnk UTF-16 length cap".into(),
        ));
    }
    if shortcut.target.trim().is_empty() {
        return Err(LinkError::Refused("shortcut target is empty".into()));
    }
    for (field, value) in [
        ("comment", shortcut.comment.as_deref()),
        ("working directory", shortcut.working_directory.as_deref()),
        ("arguments", shortcut.arguments.as_deref()),
        ("icon", shortcut.icon.as_deref()),
        ("relative path", relative_path),
    ] {
        if let Some(v) = value {
            validate_shortcut_field(field, v)?;
            if v.encode_utf16().count() > MAX_SHORTCUT_FIELD_CHARS {
                return Err(LinkError::Refused(format!(
                    "shortcut {field} exceeds the .lnk UTF-16 length cap"
                )));
            }
        }
    }

    let mut flags = LNK_FLAG_HAS_LINK_INFO | LNK_FLAG_IS_UNICODE;
    if shortcut.comment.is_some() {
        flags |= LNK_FLAG_HAS_NAME;
    }
    if relative_path.is_some() {
        flags |= LNK_FLAG_HAS_RELATIVE_PATH;
    }
    if shortcut.working_directory.is_some() {
        flags |= LNK_FLAG_HAS_WORKING_DIR;
    }
    if shortcut.arguments.is_some() {
        flags |= LNK_FLAG_HAS_ARGUMENTS;
    }
    if shortcut.icon.is_some() {
        flags |= LNK_FLAG_HAS_ICON_LOCATION;
    }

    let mut out = Vec::with_capacity(512);
    // ShellLinkHeader.
    push_u32(&mut out, LNK_HEADER_SIZE as u32);
    out.extend_from_slice(&LNK_CLSID);
    push_u32(&mut out, flags);
    push_u32(&mut out, if target_is_dir { LNK_ATTR_DIRECTORY } else { 0 });
    // Creation/access/write FILETIMEs: zero means unspecified.
    out.extend_from_slice(&[0u8; 24]);
    push_u32(&mut out, 0); // FileSize (unknown)
    push_u32(&mut out, 0); // IconIndex
    push_u32(&mut out, 1); // ShowCommand: SW_SHOWNORMAL
    push_u16(&mut out, 0); // HotKey
    push_u16(&mut out, 0); // Reserved1
    push_u32(&mut out, 0); // Reserved2
    push_u32(&mut out, 0); // Reserved3
    debug_assert_eq!(out.len(), LNK_HEADER_SIZE);

    // LinkInfo with a Unicode local base path (header 0x24).
    // ANSI fields point at an empty string; readers that honour
    // the Unicode offsets (ours and Explorer's) get the exact
    // path, and no lossy ANSI copy of a non-ANSI path is faked.
    let base_u = utf16z(&shortcut.target);
    let suffix_u = utf16z("");
    let header_size = 0x24usize;
    let empty_ansi_off = header_size;
    let base_u_off = empty_ansi_off + 1;
    let suffix_u_off = base_u_off + base_u.len();
    let link_info_size = suffix_u_off + suffix_u.len();
    push_u32(&mut out, link_info_size as u32);
    push_u32(&mut out, header_size as u32);
    push_u32(&mut out, 0x1); // LinkInfoFlags: VolumeIDAndLocalBasePath
    push_u32(&mut out, 0); // VolumeIDOffset (absent)
    push_u32(&mut out, empty_ansi_off as u32); // LocalBasePathOffset
    push_u32(&mut out, 0); // CommonNetworkRelativeLinkOffset
    push_u32(&mut out, empty_ansi_off as u32); // CommonPathSuffixOffset
    push_u32(&mut out, base_u_off as u32); // LocalBasePathOffsetUnicode
    push_u32(&mut out, suffix_u_off as u32); // CommonPathSuffixOffsetUnicode
    out.push(0); // empty ANSI string
    out.extend_from_slice(&base_u);
    out.extend_from_slice(&suffix_u);

    // StringData, in the fixed MS-SHLLINK order.
    let push_string_data = |out: &mut Vec<u8>, value: &str| {
        let units: Vec<u16> = value.encode_utf16().collect();
        push_u16(out, units.len() as u16);
        for unit in units {
            push_u16(out, unit);
        }
    };
    if let Some(comment) = &shortcut.comment {
        push_string_data(&mut out, comment);
    }
    if let Some(rel) = relative_path {
        push_string_data(&mut out, rel);
    }
    if let Some(dir) = &shortcut.working_directory {
        push_string_data(&mut out, dir);
    }
    if let Some(args) = &shortcut.arguments {
        push_string_data(&mut out, args);
    }
    if let Some(icon) = &shortcut.icon {
        push_string_data(&mut out, icon);
    }

    // ExtraData terminal block.
    push_u32(&mut out, 0);
    Ok(out)
}

fn lnk_u16(bytes: &[u8], off: usize) -> Option<u16> {
    let b = bytes.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([b[0], b[1]]))
}
fn lnk_u32(bytes: &[u8], off: usize) -> Option<u32> {
    let b = bytes.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}
fn lnk_utf16z(region: &[u8], off: usize) -> Option<String> {
    let rest = region.get(off..)?;
    let mut units = Vec::new();
    let mut i = 0;
    loop {
        let unit = lnk_u16(rest, i)?;
        if unit == 0 {
            break;
        }
        units.push(unit);
        i += 2;
        if units.len() > MAX_SHORTCUT_FIELD_CHARS {
            return None;
        }
    }
    String::from_utf16(&units).ok()
}
fn lnk_ansi_z(region: &[u8], off: usize) -> Option<String> {
    let rest = region.get(off..)?;
    let end = rest.iter().position(|&b| b == 0)?;
    if end > MAX_SHORTCUT_FIELD_CHARS {
        return None;
    }
    // ANSI fields written by other tools: accept ASCII exactly,
    // map the rest as Latin-1 so nothing is silently dropped.
    Some(rest[..end].iter().map(|&b| b as char).collect())
}

/// Parse a `.lnk` file into a [`ShortcutFile`]. Defensive:
/// every offset is bounds-checked, malformed input is refused
/// rather than partially guessed. This is the Explorer-side
/// reader (properties / repair); the launcher keeps its own
/// launch-oriented parser.
pub fn parse_lnk_shortcut(bytes: &[u8]) -> LinkResult<ShortcutFile> {
    let bad = |m: &str| LinkError::Refused(format!("malformed .lnk: {m}"));
    if bytes.len() < LNK_HEADER_SIZE || bytes.len() > 4 * 1024 * 1024 {
        return Err(bad("size out of range"));
    }
    if lnk_u32(bytes, 0) != Some(LNK_HEADER_SIZE as u32) || bytes.get(4..20) != Some(&LNK_CLSID[..])
    {
        return Err(bad("bad header or CLSID"));
    }
    let flags = lnk_u32(bytes, 20).ok_or_else(|| bad("truncated flags"))?;
    let unicode = flags & LNK_FLAG_IS_UNICODE != 0;
    let mut pos = LNK_HEADER_SIZE;

    if flags & 0x1 != 0 {
        // LinkTargetIDList: size excludes the size field itself.
        let size = usize::from(lnk_u16(bytes, pos).ok_or_else(|| bad("truncated IDList"))?);
        pos = pos
            .checked_add(2 + size)
            .filter(|&p| p <= bytes.len())
            .ok_or_else(|| bad("IDList overruns file"))?;
    }

    let mut target = String::new();
    if flags & LNK_FLAG_HAS_LINK_INFO != 0 {
        let size = lnk_u32(bytes, pos).ok_or_else(|| bad("truncated LinkInfo"))? as usize;
        let header = lnk_u32(bytes, pos + 4).ok_or_else(|| bad("truncated LinkInfo"))? as usize;
        if size < 0x1C || header < 0x1C || header > size || pos + size > bytes.len() {
            return Err(bad("LinkInfo size out of range"));
        }
        let region = &bytes[pos..pos + size];
        let local_off = lnk_u32(region, 16).unwrap_or(0) as usize;
        let suffix_off = lnk_u32(region, 24).unwrap_or(0) as usize;
        let (local_u, suffix_u) = if header >= 0x24 {
            (
                lnk_u32(region, 28).unwrap_or(0) as usize,
                lnk_u32(region, 32).unwrap_or(0) as usize,
            )
        } else {
            (0, 0)
        };
        // ANSI and Unicode spellings of the same field must
        // agree when both are present, non-empty, and the ANSI
        // spelling is plain ASCII: readers pick different
        // ones, so a disagreement is ambiguous. (A non-ASCII
        // ANSI spelling beside Unicode is the normal lossy
        // codepage copy; Unicode stays authoritative there.)
        // A present-but-undecodable spelling is malformed, not
        // a cue to fall back to the other one. (Our writer's
        // empty ANSI placeholder beside a Unicode value is the
        // one allowed asymmetry.)
        let pick = |ansi_off: usize, uni_off: usize| -> LinkResult<Option<String>> {
            if (ansi_off != 0 && ansi_off < header) || (uni_off != 0 && uni_off < header) {
                return Err(bad("LinkInfo string offset inside header"));
            }
            let ansi = if ansi_off != 0 {
                Some(lnk_ansi_z(region, ansi_off).ok_or_else(|| bad("bad ANSI LinkInfo string"))?)
            } else {
                None
            };
            let uni = if uni_off != 0 {
                Some(
                    lnk_utf16z(region, uni_off)
                        .ok_or_else(|| bad("bad Unicode LinkInfo string"))?,
                )
            } else {
                None
            };
            match (ansi, uni) {
                (Some(a), Some(u))
                    if !a.is_empty()
                        && !u.is_empty()
                        && a != u
                        && a.bytes().all(|b| (0x20..0x7f).contains(&b)) =>
                {
                    Err(bad("ANSI and Unicode LinkInfo strings disagree"))
                }
                (Some(a), Some(u)) => Ok(Some(if u.is_empty() { a } else { u })),
                (Some(a), None) => Ok(Some(a)),
                (None, Some(u)) => Ok(Some(u)),
                (None, None) => Ok(None),
            }
        };
        let base = pick(local_off, local_u)?;
        let suffix = pick(suffix_off, suffix_u)?.or_else(|| Some(String::new()));
        match (base, suffix) {
            (Some(base), Some(suffix)) if !base.is_empty() => {
                target = if suffix.is_empty() {
                    base
                } else if base.ends_with(['\\', '/']) {
                    format!("{base}{}", suffix.trim_start_matches(['\\', '/']))
                } else {
                    format!("{base}\\{suffix}")
                };
            }
            _ => {}
        }
        pos += size;
    }

    let read_string_data = |pos: &mut usize| -> LinkResult<Option<String>> {
        let count = usize::from(lnk_u16(bytes, *pos).ok_or_else(|| bad("truncated StringData"))?);
        if count > MAX_SHORTCUT_FIELD_CHARS {
            return Err(bad("StringData too long"));
        }
        let start = *pos + 2;
        let byte_len = if unicode { count * 2 } else { count };
        let raw = bytes
            .get(start..start + byte_len)
            .ok_or_else(|| bad("StringData overruns file"))?;
        *pos = start + byte_len;
        let text = if unicode {
            let units: Vec<u16> = raw
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            String::from_utf16(&units).map_err(|_| bad("StringData is not valid UTF-16"))?
        } else {
            raw.iter().map(|&b| b as char).collect()
        };
        let text = text.trim_end_matches('\0').to_string();
        if text.chars().any(|c| c.is_control() && c != '\t') {
            return Err(bad("StringData contains control characters"));
        }
        Ok(if text.is_empty() { None } else { Some(text) })
    };

    let mut out = ShortcutFile {
        target,
        ..ShortcutFile::default()
    };
    if flags & LNK_FLAG_HAS_NAME != 0 {
        out.comment = read_string_data(&mut pos)?;
    }
    let mut relative = None;
    if flags & LNK_FLAG_HAS_RELATIVE_PATH != 0 {
        relative = read_string_data(&mut pos)?;
    }
    if flags & LNK_FLAG_HAS_WORKING_DIR != 0 {
        out.working_directory = read_string_data(&mut pos)?;
    }
    if flags & LNK_FLAG_HAS_ARGUMENTS != 0 {
        out.arguments = read_string_data(&mut pos)?;
    }
    if flags & LNK_FLAG_HAS_ICON_LOCATION != 0 {
        out.icon = read_string_data(&mut pos)?;
    }
    if out.target.is_empty() {
        match relative {
            Some(rel) => out.target = rel,
            None => return Err(bad("no target in LinkInfo or relative path")),
        }
    }
    validate_shortcut_field("target", &out.target)?;
    Ok(out)
}

/// Which shortcut-file format a path names, by extension.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShortcutFormat {
    DesktopLink,
    Url,
    Lnk,
}

pub fn shortcut_format_for(path: &Path) -> Option<ShortcutFormat> {
    let ext = path.extension()?.to_string_lossy().to_ascii_lowercase();
    match ext.as_str() {
        "desktop" => Some(ShortcutFormat::DesktopLink),
        "url" => Some(ShortcutFormat::Url),
        "lnk" => Some(ShortcutFormat::Lnk),
        _ => None,
    }
}

/// Write a shortcut file for `shortcut` at `path`, choosing the
/// format from the extension. Refuses to overwrite a real file
/// unless `conflict` allows replacing a symlink; shortcut files
/// themselves are real files, so the default is `Fail` and
/// `UniqueName` is the usual Explorer behaviour.
pub fn write_shortcut_file(
    path: &Path,
    shortcut: &ShortcutFile,
    relative_path: Option<&str>,
    target_is_dir: bool,
    conflict: LinkConflict,
) -> LinkResult<PathBuf> {
    validate_link_path(path)?;
    let format = shortcut_format_for(path).ok_or_else(|| {
        LinkError::Refused(format!(
            "not a shortcut file name (.desktop/.url/.lnk): {}",
            path.display()
        ))
    })?;
    let bytes: Vec<u8> = match format {
        ShortcutFormat::DesktopLink => render_desktop_link(shortcut)?.into_bytes(),
        ShortcutFormat::Url => {
            // A local target becomes a file URL; a target that
            // already looks like a URL is stored as given.
            let url = if shortcut.target.contains("://") {
                shortcut.target.clone()
            } else {
                file_url_for_path(Path::new(&shortcut.target))
            };
            render_url_shortcut(&url)?.into_bytes()
        }
        ShortcutFormat::Lnk => build_lnk_shortcut(shortcut, relative_path, target_is_dir)?,
    };

    let mut final_path = path.to_path_buf();
    if let Ok(existing) = fs::symlink_metadata(&final_path) {
        match conflict {
            LinkConflict::Fail => return Err(LinkError::Conflict(final_path)),
            LinkConflict::UniqueName => final_path = unique_link_destination(&final_path),
            LinkConflict::ReplaceLinkOnly => {
                if !existing.file_type().is_symlink() {
                    return Err(LinkError::Refused(format!(
                        "refusing to replace a real file with a shortcut: {}",
                        final_path.display()
                    )));
                }
                fs::remove_file(&final_path)?;
            }
        }
    }
    // create_new: never write through a symlink that appeared
    // after the check above.
    use std::io::Write;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&final_path)?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    Ok(final_path)
}

/// Read and parse a shortcut file from disk, format by
/// extension, size-capped.
pub fn read_shortcut_file(path: &Path) -> LinkResult<ShortcutFile> {
    let format = shortcut_format_for(path)
        .ok_or_else(|| LinkError::Refused(format!("not a shortcut file: {}", path.display())))?;
    use std::io::Read;
    let mut buf = Vec::new();
    fs::File::open(path)?
        .take((MAX_SHORTCUT_BYTES + 1) as u64)
        .read_to_end(&mut buf)?;
    if buf.len() > MAX_SHORTCUT_BYTES && format != ShortcutFormat::Lnk {
        return Err(LinkError::Refused("shortcut file is too large".into()));
    }
    match format {
        ShortcutFormat::Lnk => parse_lnk_shortcut(&buf),
        ShortcutFormat::DesktopLink => {
            let text = String::from_utf8(buf)
                .map_err(|_| LinkError::Refused("shortcut file is not UTF-8".into()))?;
            parse_desktop_link(&text)
        }
        ShortcutFormat::Url => {
            let text = String::from_utf8(buf)
                .map_err(|_| LinkError::Refused("shortcut file is not UTF-8".into()))?;
            let url = parse_url_shortcut(&text)?;
            let target = if url
                .get(..7)
                .map(|scheme| scheme.eq_ignore_ascii_case("file://"))
                .unwrap_or(false)
            {
                path_from_file_url(&url)?.to_string_lossy().into_owned()
            } else {
                url
            };
            Ok(ShortcutFile {
                target,
                ..ShortcutFile::default()
            })
        }
    }
}

/// One-line human summary of a link for status bars / reports.
pub fn format_link_info(info: &LinkInfo) -> String {
    match info.state {
        LinkState::NotALink => format!("{}: not a link", info.path.display()),
        LinkState::Ok => format!(
            "{} -> {}",
            info.path.display(),
            info.final_target
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_default()
        ),
        LinkState::Broken => format!(
            "{} -> {} (broken)",
            info.path.display(),
            info.final_target
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_default()
        ),
        LinkState::Loop => format!("{}: link loop", info.path.display()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64;

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(tag: &str) -> TempDir {
            static N: AtomicU64 = AtomicU64::new(0);
            let n = N.fetch_add(1, Ordering::Relaxed);
            let dir =
                std::env::temp_dir().join(format!("crabby-links-{tag}-{}-{n}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            TempDir(dir)
        }
        fn path(&self) -> &Path {
            &self.0
        }
        fn write(&self, rel: &str, contents: &[u8]) -> PathBuf {
            // Join per component so the returned path carries
            // native separators (`docs/report.txt` as one
            // component keeps its `/` on Windows).
            let p = rel.split('/').fold(self.0.clone(), |p, c| p.join(c));
            if let Some(parent) = p.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(&p, contents).unwrap();
            p
        }
        fn mkdir(&self, rel: &str) -> PathBuf {
            let p = rel.split('/').fold(self.0.clone(), |p, c| p.join(c));
            fs::create_dir_all(&p).unwrap();
            p
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn opts(kind: LinkKind) -> CreateLinkOptions {
        CreateLinkOptions {
            kind,
            ..CreateLinkOptions::default()
        }
    }

    #[test]
    fn relative_target_math() {
        assert_eq!(
            relative_target(Path::new("/a/b/c"), Path::new("/a/b/d.txt")),
            Some(PathBuf::from("../d.txt"))
        );
        assert_eq!(
            relative_target(Path::new("/a/b"), Path::new("/a/b")),
            Some(PathBuf::from("."))
        );
        assert_eq!(
            relative_target(Path::new("/a"), Path::new("/x/y/z")),
            Some(PathBuf::from("../x/y/z"))
        );
        assert_eq!(
            relative_target(Path::new("/a/b"), Path::new("/a/b/c/d")),
            Some(PathBuf::from("c/d"))
        );
    }

    #[test]
    fn create_relative_symlink_and_inspect() {
        let dir = TempDir::new("rel");
        let target = dir.write("docs/report.txt", b"hello");
        let link = dir.path().join("links/report-link.txt");
        dir.mkdir("links");
        let outcome = create_link(&target, &link, &opts(LinkKind::SymlinkFile)).unwrap();
        assert_eq!(outcome.path, link);
        // Relative stored target: pair can move together.
        assert_eq!(outcome.stored_target, PathBuf::from("../docs/report.txt"));
        assert_eq!(fs::read(&link).unwrap(), b"hello");
        let info = inspect_link(&link).unwrap();
        assert_eq!(info.state, LinkState::Ok);
        assert_eq!(info.final_target, Some(lexical_absolute(&target)));
        assert!(!info.target_is_dir);
        assert!(format_link_info(&info).contains("report.txt"));
    }

    #[test]
    fn create_absolute_and_dir_links() {
        let dir = TempDir::new("abs");
        let sub = dir.mkdir("real-dir");
        dir.write("real-dir/inner.txt", b"x");
        let link = dir.path().join("dir-link");
        let mut o = opts(LinkKind::SymlinkDir);
        o.style = TargetStyle::Absolute;
        let outcome = create_link(&sub, &link, &o).unwrap();
        assert!(outcome.stored_target.is_absolute());
        assert!(link.join("inner.txt").exists());
        let info = inspect_link(&link).unwrap();
        assert!(info.target_is_dir);
        // Kind mismatch is refused both ways.
        let file = dir.write("f.txt", b"y");
        assert!(create_link(&file, &dir.path().join("bad1"), &opts(LinkKind::SymlinkDir)).is_err());
        assert!(create_link(&sub, &dir.path().join("bad2"), &opts(LinkKind::SymlinkFile)).is_err());
    }

    #[test]
    fn broken_link_requires_opt_in_and_is_detected() {
        let dir = TempDir::new("broken");
        let missing = dir.path().join("nope.txt");
        let link = dir.path().join("dangling");
        assert!(matches!(
            create_link(&missing, &link, &opts(LinkKind::SymlinkFile)),
            Err(LinkError::TargetMissing(_))
        ));
        let mut o = opts(LinkKind::SymlinkFile);
        o.allow_broken = true;
        o.style = TargetStyle::AsGiven;
        create_link(&missing, &link, &o).unwrap();
        let info = inspect_link(&link).unwrap();
        assert_eq!(info.state, LinkState::Broken);
        assert_eq!(info.final_target, Some(lexical_absolute(&missing)));
    }

    #[test]
    fn conflicts_never_destroy_real_files() {
        let dir = TempDir::new("conflict");
        let target = dir.write("target.txt", b"t");
        let occupant = dir.write("taken.txt", b"precious");
        // Fail
        assert!(matches!(
            create_link(&target, &occupant, &opts(LinkKind::SymlinkFile)),
            Err(LinkError::Conflict(_))
        ));
        // ReplaceLinkOnly refuses a real file, content intact.
        let mut o = opts(LinkKind::SymlinkFile);
        o.conflict = LinkConflict::ReplaceLinkOnly;
        assert!(create_link(&target, &occupant, &o).is_err());
        assert_eq!(fs::read(&occupant).unwrap(), b"precious");
        // UniqueName sidesteps.
        o.conflict = LinkConflict::UniqueName;
        let outcome = create_link(&target, &occupant, &o).unwrap();
        assert_eq!(outcome.path, dir.path().join("taken (1).txt"));
        // ReplaceLinkOnly does replace an existing symlink.
        let other = dir.write("other.txt", b"o");
        o.conflict = LinkConflict::ReplaceLinkOnly;
        let outcome = create_link(&other, &outcome.path, &o).unwrap();
        assert!(outcome.replaced_link);
        assert_eq!(fs::read(&outcome.path).unwrap(), b"o");
        // A broken symlink counts as occupied for UniqueName.
        let broken = dir.path().join("ghost.txt");
        let mut bo = opts(LinkKind::SymlinkFile);
        bo.allow_broken = true;
        create_link(&dir.path().join("gone.txt"), &broken, &bo).unwrap();
        o.conflict = LinkConflict::UniqueName;
        let outcome = create_link(&target, &broken, &o).unwrap();
        assert_eq!(outcome.path, dir.path().join("ghost (1).txt"));
    }

    #[test]
    fn hard_link_shares_content_and_counts() {
        let dir = TempDir::new("hard");
        let target = dir.write("orig.txt", b"shared");
        let link = dir.path().join("alias.txt");
        let outcome = create_link(&target, &link, &opts(LinkKind::HardLink)).unwrap();
        assert_eq!(outcome.kind, LinkKind::HardLink);
        fs::write(&link, b"changed").unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"changed");
        let info = inspect_link(&target).unwrap();
        assert_eq!(info.state, LinkState::NotALink);
        #[cfg(unix)]
        assert_eq!(info.hard_link_count, Some(2));
        // Directories and symlinks are refused as hard-link targets.
        let sub = dir.mkdir("d");
        assert!(create_link(&sub, &dir.path().join("h1"), &opts(LinkKind::HardLink)).is_err());
        let sym = dir.path().join("sym");
        create_link(&target, &sym, &opts(LinkKind::SymlinkFile)).unwrap();
        assert!(create_link(&sym, &dir.path().join("h2"), &opts(LinkKind::HardLink)).is_err());
    }

    #[test]
    fn chain_and_loop_detection() {
        let dir = TempDir::new("chain");
        let target = dir.write("real.txt", b"r");
        let a = dir.path().join("a");
        let b = dir.path().join("b");
        create_link(&target, &a, &opts(LinkKind::SymlinkFile)).unwrap();
        create_link(&a, &b, &opts(LinkKind::SymlinkFile)).unwrap();
        let info = inspect_link(&b).unwrap();
        assert_eq!(info.state, LinkState::Ok);
        assert_eq!(info.chain.len(), 3);
        assert_eq!(info.final_target, Some(lexical_absolute(&target)));

        // Self-loop and two-cycle.
        let x = dir.path().join("x");
        let y = dir.path().join("y");
        let mut o = opts(LinkKind::SymlinkFile);
        o.allow_broken = true;
        o.style = TargetStyle::AsGiven;
        create_link(&y, &x, &o).unwrap();
        create_link(&x, &y, &o).unwrap();
        assert_eq!(inspect_link(&x).unwrap().state, LinkState::Loop);
        assert_eq!(inspect_link(&y).unwrap().state, LinkState::Loop);
    }

    #[test]
    fn scan_finds_broken_and_looping_without_descending_links() {
        let dir = TempDir::new("scan");
        dir.write("keep/real.txt", b"r");
        let good = dir.path().join("keep/good");
        create_link(
            &dir.path().join("keep/real.txt"),
            &good,
            &opts(LinkKind::SymlinkFile),
        )
        .unwrap();
        let mut o = opts(LinkKind::SymlinkFile);
        o.allow_broken = true;
        create_link(
            &dir.path().join("gone.txt"),
            &dir.path().join("keep/bad"),
            &o,
        )
        .unwrap();
        create_link(&dir.path().join("loop2"), &dir.path().join("loop1"), &o).unwrap();
        create_link(&dir.path().join("loop1"), &dir.path().join("loop2"), &o).unwrap();
        // Symlinked dir must not be descended (would double-count).
        create_link(
            &dir.path().join("keep"),
            &dir.path().join("keep-alias"),
            &opts(LinkKind::SymlinkDir),
        )
        .unwrap();
        let cancel = AtomicBool::new(false);
        let report = scan_links(dir.path(), &ScanOptions::default(), &cancel).unwrap();
        assert_eq!(report.broken_total, 1);
        assert_eq!(report.looping_total, 2);
        assert_eq!(report.ok_links, 2);
        assert!(!report.truncated);
        assert!(report.summary().contains("1 broken"));

        // Caps truncate honestly.
        let capped = ScanOptions {
            max_entries: 2,
            ..ScanOptions::default()
        };
        let report = scan_links(dir.path(), &capped, &cancel).unwrap();
        assert!(report.truncated);
        // Cancellation is honoured.
        let cancelled = AtomicBool::new(true);
        assert!(matches!(
            scan_links(dir.path(), &ScanOptions::default(), &cancelled),
            Err(LinkError::Cancelled)
        ));
    }

    #[test]
    fn repair_candidates_and_repoint() {
        let dir = TempDir::new("repair");
        // Link pointed at old/docs/report.txt; file moved to
        // new/docs/report.txt (same parent name ranks first).
        let moved = dir.write("new/docs/report.txt", b"moved");
        dir.write("elsewhere/report.txt", b"decoy");
        let link = dir.path().join("report-link");
        let mut o = opts(LinkKind::SymlinkFile);
        o.allow_broken = true;
        create_link(&dir.path().join("old/docs/report.txt"), &link, &o).unwrap();
        let info = inspect_link(&link).unwrap();
        assert_eq!(info.state, LinkState::Broken);
        let cancel = AtomicBool::new(false);
        let candidates = find_repair_candidates(
            &info,
            &[dir.path().to_path_buf()],
            &ScanOptions::default(),
            &cancel,
        )
        .unwrap();
        assert_eq!(candidates.len(), 2);
        assert_eq!(candidates[0].path, moved);

        let outcome = repoint_link(&link, &candidates[0].path, TargetStyle::Relative).unwrap();
        assert!(outcome.replaced_link);
        assert_eq!(fs::read(&link).unwrap(), b"moved");
        assert_eq!(inspect_link(&link).unwrap().state, LinkState::Ok);
        // Repoint refuses non-links and missing targets.
        let real = dir.write("real.txt", b"r");
        assert!(repoint_link(&real, &moved, TargetStyle::Relative).is_err());
        assert!(matches!(
            repoint_link(&link, &dir.path().join("nope"), TargetStyle::Relative),
            Err(LinkError::TargetMissing(_))
        ));
        // The old target survived the failed repoint.
        assert_eq!(fs::read(&link).unwrap(), b"moved");
    }

    #[test]
    fn batch_plan_and_execute() {
        let dir = TempDir::new("batch");
        let f1 = dir.write("src/one.txt", b"1");
        let f2 = dir.write("src/two.txt", b"2");
        let sub = dir.mkdir("src/folder");
        let dest = dir.mkdir("dest");
        dir.write("dest/two.txt", b"occupant");
        let missing = dir.path().join("src/gone.txt");
        let sources = vec![f1.clone(), f2.clone(), sub.clone(), missing, f1.clone()];
        let plan = plan_link_batch(&sources, &dest, false).unwrap();
        assert_eq!(plan.ready_count(), 2);
        assert_eq!(plan.items[1].status, BatchItemStatus::DestinationOccupied);
        assert_eq!(plan.items[3].status, BatchItemStatus::TargetMissing);
        assert_eq!(plan.items[4].status, BatchItemStatus::DuplicateDestination);
        assert_eq!(plan.items[2].kind, LinkKind::SymlinkDir);

        let cancel = AtomicBool::new(false);
        let report = execute_link_batch(&plan, TargetStyle::Relative, LinkConflict::Fail, &cancel);
        assert_eq!(report.created.len(), 2);
        assert_eq!(report.skipped.len(), 3);
        assert_eq!(fs::read(dest.join("one.txt")).unwrap(), b"1");
        assert!(dest.join("folder").is_dir());
        // Occupant untouched.
        assert_eq!(fs::read(dest.join("two.txt")).unwrap(), b"occupant");
        assert!(report.summary().contains("2 links created"));
    }

    #[test]
    fn suggested_names() {
        assert_eq!(
            suggested_link_name(Path::new("/x/report.txt"), true),
            "report - Shortcut.txt"
        );
        assert_eq!(
            suggested_link_name(Path::new("/x/report.txt"), false),
            "report.txt"
        );
        assert_eq!(
            suggested_link_name(Path::new("/x/My Folder"), true),
            "My Folder - Shortcut"
        );
        assert_eq!(
            suggested_link_name(Path::new("/x/.hidden"), true),
            ".hidden - Shortcut"
        );
    }

    #[test]
    fn file_url_round_trip() {
        let path = Path::new("/home/me/My Docs/report #1 (final).txt");
        let url = file_url_for_path(path);
        assert!(url.starts_with("file:///home/me/My%20Docs/"));
        assert_eq!(path_from_file_url(&url).unwrap(), path);
        assert!(path_from_file_url("https://example.com/x").is_err());
        assert!(path_from_file_url("file://otherhost/x").is_err());
        assert_eq!(
            path_from_file_url("file://localhost/tmp/a").unwrap(),
            PathBuf::from("/tmp/a")
        );
    }

    #[test]
    fn desktop_link_round_trip_and_injection_refusal() {
        let shortcut = ShortcutFile {
            name: "Report".into(),
            target: "/home/me/My Docs/report.txt".into(),
            icon: Some("text-x-generic".into()),
            comment: Some("Quarterly report".into()),
            ..ShortcutFile::default()
        };
        let text = render_desktop_link(&shortcut).unwrap();
        assert!(text.contains("Type=Link"));
        assert!(!text.contains("Exec"));
        let parsed = parse_desktop_link(&text).unwrap();
        assert_eq!(parsed.name, "Report");
        assert_eq!(parsed.target, "/home/me/My Docs/report.txt");
        assert_eq!(parsed.icon.as_deref(), Some("text-x-generic"));

        // Newline injection into a field is refused at write.
        let evil = ShortcutFile {
            name: "x\nExec=rm -rf /".into(),
            target: "/tmp/x".into(),
            ..ShortcutFile::default()
        };
        assert!(render_desktop_link(&evil).is_err());
        // An application entry is refused at read.
        let app = "[Desktop Entry]\nType=Application\nName=X\nExec=/bin/true\nURL=file:///tmp/x\n";
        assert!(parse_desktop_link(app).is_err());
        let link_with_exec =
            "[Desktop Entry]\nType=Link\nName=X\nURL=file:///tmp/x\nExec=/bin/true\n";
        assert!(parse_desktop_link(link_with_exec).is_err());
    }

    #[test]
    fn url_shortcut_round_trip() {
        let text = render_url_shortcut("https://example.com/docs").unwrap();
        assert_eq!(
            parse_url_shortcut(&text).unwrap(),
            "https://example.com/docs"
        );
        assert!(render_url_shortcut("https://example.com/a b").is_err());
        assert!(render_url_shortcut("x\nURL=https://evil.example").is_err());
        assert!(parse_url_shortcut("[Other]\nURL=https://example.com\n").is_err());
    }

    #[test]
    fn lnk_round_trip() {
        let shortcut = ShortcutFile {
            target: "C:\\Users\\me\\My Docs\\report.txt".into(),
            working_directory: Some("C:\\Users\\me\\My Docs".into()),
            arguments: Some("--page 2".into()),
            icon: Some("C:\\Users\\me\\icon.ico".into()),
            comment: Some("Quarterly report".into()),
            ..ShortcutFile::default()
        };
        let bytes = build_lnk_shortcut(&shortcut, Some(".\\report.txt"), false).unwrap();
        assert_eq!(&bytes[0..4], &76u32.to_le_bytes());
        let parsed = parse_lnk_shortcut(&bytes).unwrap();
        assert_eq!(parsed.target, shortcut.target);
        assert_eq!(parsed.working_directory, shortcut.working_directory);
        assert_eq!(parsed.arguments.as_deref(), Some("--page 2"));
        assert_eq!(parsed.icon, shortcut.icon);
        assert_eq!(parsed.comment.as_deref(), Some("Quarterly report"));

        // Unicode target survives exactly.
        let unicode = ShortcutFile {
            target: "C:\\Users\\me\\rapport-été.txt".into(),
            ..ShortcutFile::default()
        };
        let bytes = build_lnk_shortcut(&unicode, None, false).unwrap();
        assert_eq!(parse_lnk_shortcut(&bytes).unwrap().target, unicode.target);

        // Malformed input is refused, never panics: every
        // truncation prefix of a valid file.
        for end in 0..bytes.len() {
            let _ = parse_lnk_shortcut(&bytes[..end]);
        }
        assert!(parse_lnk_shortcut(b"not a shortcut at all, just text......").is_err());
        let mut corrupted = bytes.clone();
        corrupted[4] ^= 0xFF; // CLSID
        assert!(parse_lnk_shortcut(&corrupted).is_err());
    }

    #[test]
    fn shortcut_files_on_disk() {
        let dir = TempDir::new("shortcut-files");
        let target = dir.write("docs/report.txt", b"r");
        let shortcut = ShortcutFile {
            name: "Report".into(),
            target: target.to_string_lossy().into_owned(),
            ..ShortcutFile::default()
        };
        for name in ["Report.desktop", "Report.url", "Report.lnk"] {
            let path = dir.path().join(name);
            let written =
                write_shortcut_file(&path, &shortcut, None, false, LinkConflict::Fail).unwrap();
            assert_eq!(written, path);
            let read = read_shortcut_file(&path).unwrap();
            assert_eq!(
                read.target,
                target.to_string_lossy().as_ref(),
                "{name} target round trip"
            );
            // Second write with Fail conflicts; UniqueName steps aside.
            assert!(matches!(
                write_shortcut_file(&path, &shortcut, None, false, LinkConflict::Fail),
                Err(LinkError::Conflict(_))
            ));
            let second =
                write_shortcut_file(&path, &shortcut, None, false, LinkConflict::UniqueName)
                    .unwrap();
            assert_ne!(second, path);
        }
        assert_eq!(
            shortcut_format_for(Path::new("x.LNK")),
            Some(ShortcutFormat::Lnk)
        );
        assert_eq!(shortcut_format_for(Path::new("x.txt")), None);
    }

    #[test]
    fn cycle_risk_flagged_for_dir_link_inside_target() {
        let dir = TempDir::new("cycle");
        let sub = dir.mkdir("tree");
        let link = sub.join("self-alias");
        let outcome = create_link(&sub, &link, &opts(LinkKind::SymlinkDir)).unwrap();
        assert!(outcome.cycle_risk);
        let outside = dir.path().join("tree-alias");
        let outcome = create_link(&sub, &outside, &opts(LinkKind::SymlinkDir)).unwrap();
        assert!(!outcome.cycle_risk);
    }

    #[test]
    fn seeded_desktop_link_exec_smuggling_and_duplicates_refused() {
        // Exec in an action group, localized Exec, TryExec, and
        // Exec before any group: the doc promises an Exec line
        // anywhere refuses, so none may parse as a passive link.
        for text in [
            "[Desktop Entry]\nType=Link\nName=X\nURL=file:///tmp/x\n[Desktop Action run]\nExec=/bin/true\n",
            "[Desktop Entry]\nType=Link\nName=X\nURL=file:///tmp/x\nExec[de]=/bin/true\n",
            "[Desktop Entry]\nType=Link\nName=X\nURL=file:///tmp/x\nTryExec=/bin/true\n",
            "Exec=/bin/true\n[Desktop Entry]\nType=Link\nName=X\nURL=file:///tmp/x\n",
            // Duplicate canonical keys / groups are ambiguous:
            // other parsers take the first, this one took the last.
            "[Desktop Entry]\nType=Application\nType=Link\nName=X\nURL=file:///tmp/x\n",
            "[Desktop Entry]\nType=Link\nName=X\nURL=file:///tmp/first\nURL=file:///tmp/second\n",
            "[Desktop Entry]\nType=Link\nName=X\nURL=file:///tmp/x\n[Desktop Entry]\nName=Y\n",
            // Escaped controls in fields other than Name, and a
            // missing/empty Name, are not a ready shortcut.
            "[Desktop Entry]\nType=Link\nName=X\nURL=file:///tmp/x\nIcon=a\\nb\n",
            "[Desktop Entry]\nType=Link\nURL=file:///tmp/x\n",
            "[Desktop Entry]\nType=Link\nName=\\s\nURL=file:///tmp/x\n",
        ] {
            assert!(parse_desktop_link(text).is_err(), "accepted: {text:?}");
        }
    }

    #[test]
    fn seeded_file_url_authority_is_exact_and_case_insensitive() {
        // Scheme and localhost are case-insensitive (parity with
        // path_input); a localhost *prefix* is a remote host.
        assert_eq!(
            path_from_file_url("FILE://LOCALHOST/tmp/a").unwrap(),
            PathBuf::from("/tmp/a")
        );
        for url in [
            "file://localhost.evil.example/tmp/a",
            "file://localhost@evil.example/tmp/a",
            "file://localhost:8080/tmp/a",
            "file://localhost",
            "file://",
            "file:///tmp/a b",
            "file:///tmp/a\tb",
            "file:///tmp/a?query",
            "file:///tmp/a#frag",
            "file:///C:foo",
            "file:///C|foo",
        ] {
            assert!(path_from_file_url(url).is_err(), "accepted: {url}");
        }
        // Encoded query/fragment characters stay filename data.
        assert_eq!(
            path_from_file_url("file:///tmp/a%3Fb%23c").unwrap(),
            PathBuf::from("/tmp/a?b#c")
        );
    }

    #[test]
    fn seeded_file_url_double_separator_is_not_a_local_path() {
        // A decoded path starting with two separators is a UNC
        // (remote-host) form on Windows and implementation-defined
        // on POSIX, so it must not slip past the non-local-host
        // refusal just because the URL authority was empty or
        // `localhost`. Raw, percent-encoded, and mixed `/` + `\`
        // spellings all name the same remote share.
        for url in [
            "file:////evil.example/share/x",
            "file://localhost//evil.example/share/x",
            "file:///%5C%5Cevil.example%5Cshare%5Cx",
            "file:///%5cevil.example%5cshare",
            "file:///\\evil.example\\share\\x",
        ] {
            assert!(path_from_file_url(url).is_err(), "accepted: {url}");
        }
        // A single leading separator stays a plain local path, and
        // an encoded backslash inside a component stays filename
        // data on POSIX.
        assert_eq!(
            path_from_file_url("file:///tmp/a%5Cb").unwrap(),
            PathBuf::from("/tmp/a\\b")
        );
    }

    #[test]
    fn seeded_url_shortcut_duplicates_and_whitespace_refused() {
        for text in [
            "[InternetShortcut]\nURL=https://first.example/\nURL=https://second.example/\n",
            "[InternetShortcut]\nURL=https://first.example/\n[InternetShortcut]\nURL=https://second.example/\n",
            "[InternetShortcut]\nURL=https://example.com/a b\n",
            "[InternetShortcut]\nURL=java\tscript:alert(1)\n",
            "[InternetShortcut]\nURL=\nURL=https://example.com/\n",
        ] {
            assert!(parse_url_shortcut(text).is_err(), "accepted: {text:?}");
        }
    }

    #[test]
    fn seeded_lnk_writer_and_duplicate_representations_fail_closed() {
        // 32,768 astral chars = 65,536 UTF-16 units: the u16
        // StringData count must not wrap to zero.
        let wide = ShortcutFile {
            target: "C:\\tmp\\x.txt".into(),
            comment: Some("\u{1F980}".repeat(MAX_SHORTCUT_FIELD_CHARS)),
            ..ShortcutFile::default()
        };
        assert!(build_lnk_shortcut(&wide, None, false).is_err());

        // ANSI and Unicode LinkInfo base paths that disagree are
        // ambiguous (readers pick different ones); refuse.
        let shortcut = ShortcutFile {
            target: "C:\\tmp\\real.txt".into(),
            ..ShortcutFile::default()
        };
        let mut bytes = build_lnk_shortcut(&shortcut, None, false).unwrap();
        // LinkInfo starts after the 76-byte header; its ANSI
        // LocalBasePathOffset field is at +16 and originally
        // points at the empty ANSI string at header end (0x24).
        // Point it at the Unicode bytes instead so the ANSI
        // reading differs from the Unicode reading.
        let link_info = LNK_HEADER_SIZE;
        let unicode_off =
            u32::from_le_bytes(bytes[link_info + 28..link_info + 32].try_into().unwrap());
        bytes[link_info + 16..link_info + 20].copy_from_slice(&unicode_off.to_le_bytes());
        assert!(parse_lnk_shortcut(&bytes).is_err());
    }
}
