//! Explorer Properties service: file/folder property snapshots,
//! multi-selection aggregates, an attributes editor (read-only,
//! timestamps, Unix mode) with undo, and embedded-metadata editors
//! for the formats Explorer's Details pane can edit.
//!
//! Read-only metadata extraction lives in [`crate::preview`]; this
//! module is the writable half:
//!
//! - [`properties_for`] / [`selection_properties`]: the General tab
//!   (kind, location, size incl. bounded recursive folder totals,
//!   on-disk usage, timestamps, attributes, link target, Unix
//!   mode/owner/inode where the platform exposes them) plus a plain
//!   text rendering for the details pane / "copy properties".
//! - [`apply_attribute_edits`] / [`undo_attribute_edits`]: batch
//!   read-only / modified+accessed time / Unix mode changes with a
//!   per-item report and captured before-values for undo. Nothing
//!   is silently chmodded to force a write: a read-only file whose
//!   edit does not clear read-only fails per-item, honestly.
//! - [`read_tags`] / [`edit_tags`] / [`batch_edit_tags`] /
//!   [`strip_metadata`]: embedded tag editing written from spec —
//!   ID3v2.2/v2.3/v2.4 text + comment frames (unknown frames
//!   preserved byte-exact, v2.2 frames mapped to their v2.3 ids on
//!   write, unsynchronisation decoded, extended headers skipped,
//!   v2.4 footers accounted for, tag created for bare MP3 frame
//!   streams), FLAC
//!   Vorbis comments (unknown keys and every other metadata block
//!   preserved, audio frames untouched), PNG `tEXt`/`iTXt`/`zTXt`
//!   text chunks (CRC-validated walk, writes as uncompressed
//!   `iTXt`), JPEG EXIF Details editing (Title/Artist/Year/
//!   Comment via the XP tags + legacy fallbacks, TIFF graph
//!   rebuilt with unmanaged entries, GPS and thumbnails
//!   preserved; Album/Track/Genre/Composer have no EXIF
//!   equivalent and refuse) plus privacy
//!   stripping of EXIF/XMP (`APP1`), Photoshop (`APP13`) and ICC
//!   (`APP2`) segments, and PDF document-information dictionaries
//!   (incremental-update append: original bytes are never touched,
//!   unknown info keys preserved, encrypted/signed PDFs refused),
//!   and Ogg Vorbis / Opus comment headers (packet-preserving
//!   repagination with granule positions kept, unknown entries and
//!   vendor byte-exact, multiplexed/chained/corrupt streams
//!   refused).
//!   Rewrites are atomic (temp file in the same folder + rename),
//!   preserve permissions, and can preserve the modification time.
//!   Unsupported shapes (ID3v2.2 whole-tag compression or frames
//!   with no v2.3 equivalent, corrupt PNG CRCs,
//!   BigTIFF/MakerNote/duplicate-EXIF JPEGs) are
//!   refused with a typed error, never guessed.
//!
//! Pure `std`, no new dependencies, no telemetry.

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::entry::{format_date_utc, format_size, Kind};
use crate::permissions::{self, ModeAggregate};

/// Largest file the tag editors will load for a rewrite. Tag edits
/// are whole-file rewrites; past this the honest answer is refusal
/// rather than an unbounded allocation.
pub const MAX_TAG_EDIT_BYTES: u64 = 1024 * 1024 * 1024;
/// Default cap on entries scanned for a recursive folder total.
pub const DEFAULT_FOLDER_SCAN_LIMIT: usize = 200_000;
/// Longest accepted tag value, in chars.
pub const MAX_TAG_VALUE_CHARS: usize = 4096;

#[derive(Debug)]
pub enum PropertiesError {
    Io(io::Error),
    NotFound(PathBuf),
    Invalid(String),
    Unsupported(String),
    TooLarge { size: u64, limit: u64 },
    ReadOnly(PathBuf),
}

impl fmt::Display for PropertiesError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PropertiesError::Io(e) => write!(f, "{e}"),
            PropertiesError::NotFound(p) => write!(f, "not found: {}", p.display()),
            PropertiesError::Invalid(m) => write!(f, "invalid: {m}"),
            PropertiesError::Unsupported(m) => write!(f, "unsupported: {m}"),
            PropertiesError::TooLarge { size, limit } => {
                write!(f, "file is {size} bytes, tag-edit limit is {limit}")
            }
            PropertiesError::ReadOnly(p) => {
                write!(f, "file is read-only: {}", p.display())
            }
        }
    }
}

impl std::error::Error for PropertiesError {}

impl From<io::Error> for PropertiesError {
    fn from(e: io::Error) -> Self {
        PropertiesError::Io(e)
    }
}

pub type PropertiesResult<T> = Result<T, PropertiesError>;

fn system_time_to_unix(t: SystemTime) -> i64 {
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_secs() as i64,
        Err(e) => -(e.duration().as_secs() as i64),
    }
}

fn unix_to_system_time(unix: i64) -> SystemTime {
    if unix >= 0 {
        UNIX_EPOCH + Duration::from_secs(unix as u64)
    } else {
        UNIX_EPOCH - Duration::from_secs(unix.unsigned_abs())
    }
}

// ---------------------------------------------------------------------------
// Property snapshots (General tab)
// ---------------------------------------------------------------------------

/// Recursive folder totals, bounded so Properties on a huge tree
/// stays responsive; `truncated` says the cap was hit.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FolderTotals {
    pub files: u64,
    pub folders: u64,
    pub symlinks: u64,
    pub bytes: u64,
    pub entries_scanned: usize,
    pub truncated: bool,
    pub unreadable: u64,
}

/// One item's property snapshot. Platform-specific fields are
/// `None` where the OS does not expose them (never fabricated).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileProperties {
    pub path: PathBuf,
    pub name: String,
    pub parent: Option<PathBuf>,
    pub extension: String,
    pub kind: Kind,
    pub kind_label: String,
    pub is_dir: bool,
    pub is_symlink: bool,
    /// Target of a symlink, as stored (may be relative/broken).
    pub link_target: Option<PathBuf>,
    pub link_broken: bool,
    /// File size; for folders the recursive total when scanned.
    pub size: u64,
    /// Allocated bytes on disk where the platform reports blocks.
    pub size_on_disk: Option<u64>,
    pub folder_totals: Option<FolderTotals>,
    pub created_unix: Option<i64>,
    pub modified_unix: Option<i64>,
    pub accessed_unix: Option<i64>,
    pub readonly: bool,
    pub hidden: bool,
    /// Unix permission bits (low 12) on Unix, else `None`.
    pub unix_mode: Option<u32>,
    pub unix_mode_symbolic: Option<String>,
    pub owner_uid: Option<u32>,
    pub owner_gid: Option<u32>,
    pub hard_links: Option<u64>,
    pub inode: Option<u64>,
    pub device: Option<u64>,
}

#[derive(Debug, Clone, Copy)]
pub struct PropertiesOptions {
    /// Recursively total folders (bounded by `folder_scan_limit`).
    pub scan_folder: bool,
    pub folder_scan_limit: usize,
}

impl Default for PropertiesOptions {
    fn default() -> Self {
        PropertiesOptions {
            scan_folder: true,
            folder_scan_limit: DEFAULT_FOLDER_SCAN_LIMIT,
        }
    }
}

fn is_hidden_name(name: &str) -> bool {
    name.starts_with('.') && name.len() > 1
}

#[cfg(windows)]
fn windows_hidden(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    meta.file_attributes() & 0x2 != 0 // FILE_ATTRIBUTE_HIDDEN
}
#[cfg(not(windows))]
fn windows_hidden(_meta: &fs::Metadata) -> bool {
    false
}

fn scan_folder(root: &Path, limit: usize) -> FolderTotals {
    let mut totals = FolderTotals::default();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(e) => e,
            Err(_) => {
                totals.unreadable += 1;
                continue;
            }
        };
        for entry in entries {
            if totals.entries_scanned >= limit {
                totals.truncated = true;
                return totals;
            }
            let entry = match entry {
                Ok(e) => e,
                Err(_) => {
                    totals.unreadable += 1;
                    continue;
                }
            };
            totals.entries_scanned += 1;
            let ft = match entry.file_type() {
                Ok(ft) => ft,
                Err(_) => {
                    totals.unreadable += 1;
                    continue;
                }
            };
            if ft.is_symlink() {
                totals.symlinks += 1;
            } else if ft.is_dir() {
                totals.folders += 1;
                stack.push(entry.path());
            } else {
                totals.files += 1;
                if let Ok(meta) = entry.metadata() {
                    totals.bytes = totals.bytes.saturating_add(meta.len());
                } else {
                    totals.unreadable += 1;
                }
            }
        }
    }
    totals
}

/// Property snapshot for one path (symlinks are described, not
/// followed, except that `link_broken` reports target existence).
pub fn properties_for(path: &Path) -> PropertiesResult<FileProperties> {
    properties_for_with_options(path, PropertiesOptions::default())
}

pub fn properties_for_with_options(
    path: &Path,
    options: PropertiesOptions,
) -> PropertiesResult<FileProperties> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(PropertiesError::NotFound(path.to_path_buf()));
        }
        Err(e) => return Err(e.into()),
    };
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.to_string_lossy().into_owned());
    let extension = match name.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() && !ext.is_empty() => ext.to_ascii_lowercase(),
        _ => String::new(),
    };
    let is_symlink = meta.file_type().is_symlink();
    let link_target = if is_symlink {
        fs::read_link(path).ok()
    } else {
        None
    };
    let link_broken = is_symlink && fs::metadata(path).is_err();
    let is_dir = if is_symlink {
        fs::metadata(path).map(|m| m.is_dir()).unwrap_or(false)
    } else {
        meta.is_dir()
    };
    let kind = if is_dir {
        Kind::Folder
    } else if is_symlink && extension.is_empty() {
        Kind::Link
    } else {
        Kind::from_extension(&extension)
    };
    let folder_totals = if is_dir && !is_symlink && options.scan_folder {
        Some(scan_folder(path, options.folder_scan_limit))
    } else {
        None
    };
    let size = if let Some(t) = &folder_totals {
        t.bytes
    } else if meta.is_dir() {
        0
    } else {
        meta.len()
    };

    #[cfg(unix)]
    let (unix_mode, owner_uid, owner_gid, hard_links, inode, device, size_on_disk) = {
        use std::os::unix::fs::MetadataExt;
        (
            Some(meta.mode() & 0o7777),
            Some(meta.uid()),
            Some(meta.gid()),
            Some(meta.nlink()),
            Some(meta.ino()),
            Some(meta.dev()),
            Some(meta.blocks().saturating_mul(512)),
        )
    };
    #[cfg(not(unix))]
    let (unix_mode, owner_uid, owner_gid, hard_links, inode, device, size_on_disk) =
        (None, None, None, None, None, None, None);

    Ok(FileProperties {
        parent: path.parent().map(|p| p.to_path_buf()),
        kind_label: kind.label().to_string(),
        hidden: is_hidden_name(&name) || windows_hidden(&meta),
        readonly: meta.permissions().readonly(),
        created_unix: meta.created().ok().map(system_time_to_unix),
        modified_unix: meta.modified().ok().map(system_time_to_unix),
        accessed_unix: meta.accessed().ok().map(system_time_to_unix),
        unix_mode_symbolic: unix_mode.map(|m| permissions::symbolic_mode(m, meta.is_dir())),
        path: path.to_path_buf(),
        name,
        extension,
        kind,
        is_dir,
        is_symlink,
        link_target,
        link_broken,
        size,
        size_on_disk,
        folder_totals,
        unix_mode,
        owner_uid,
        owner_gid,
        hard_links,
        inode,
        device,
    })
}

/// Aggregate properties for a multi-selection (Explorer shows one
/// Properties sheet for the whole selection).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectionProperties {
    pub items: usize,
    pub files: usize,
    pub folders: usize,
    pub symlinks: usize,
    pub missing: usize,
    /// Sum of file sizes plus recursive folder totals.
    pub total_bytes: u64,
    pub total_on_disk: Option<u64>,
    /// Deepest common parent directory of all existing items.
    pub common_parent: Option<PathBuf>,
    pub readonly_count: usize,
    pub hidden_count: usize,
    pub mode_aggregate: ModeAggregate,
    pub oldest_modified_unix: Option<i64>,
    pub newest_modified_unix: Option<i64>,
    /// Extension -> count, most common first (ties alphabetical).
    pub extensions: Vec<(String, usize)>,
    pub folder_scan_truncated: bool,
}

pub fn selection_properties(paths: &[PathBuf]) -> SelectionProperties {
    let mut out = SelectionProperties {
        items: paths.len(),
        files: 0,
        folders: 0,
        symlinks: 0,
        missing: 0,
        total_bytes: 0,
        total_on_disk: None,
        common_parent: None,
        readonly_count: 0,
        hidden_count: 0,
        mode_aggregate: permissions::aggregate_modes(&[]),
        oldest_modified_unix: None,
        newest_modified_unix: None,
        extensions: Vec::new(),
        folder_scan_truncated: false,
    };
    let mut modes: Vec<Option<u32>> = Vec::new();
    let mut ext_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut parents: Vec<PathBuf> = Vec::new();
    let mut on_disk_sum: u64 = 0;
    let mut on_disk_any = false;
    for path in paths {
        let props = match properties_for(path) {
            Ok(p) => p,
            Err(_) => {
                out.missing += 1;
                continue;
            }
        };
        if props.is_symlink {
            out.symlinks += 1;
        } else if props.is_dir {
            out.folders += 1;
        } else {
            out.files += 1;
        }
        out.total_bytes = out.total_bytes.saturating_add(props.size);
        if let Some(d) = props.size_on_disk {
            on_disk_sum = on_disk_sum.saturating_add(d);
            on_disk_any = true;
        }
        if props.readonly {
            out.readonly_count += 1;
        }
        if props.hidden {
            out.hidden_count += 1;
        }
        if let Some(t) = &props.folder_totals {
            out.folder_scan_truncated |= t.truncated;
        }
        if let Some(m) = props.modified_unix {
            out.oldest_modified_unix = Some(out.oldest_modified_unix.map_or(m, |o: i64| o.min(m)));
            out.newest_modified_unix = Some(out.newest_modified_unix.map_or(m, |n: i64| n.max(m)));
        }
        if !props.extension.is_empty() && !props.is_dir {
            *ext_counts.entry(props.extension.clone()).or_default() += 1;
        }
        modes.push(props.unix_mode);
        if let Some(parent) = props.parent {
            parents.push(parent);
        }
    }
    out.mode_aggregate = permissions::aggregate_modes(&modes);
    if on_disk_any {
        out.total_on_disk = Some(on_disk_sum);
    }
    out.common_parent = common_parent(&parents);
    let mut exts: Vec<(String, usize)> = ext_counts.into_iter().collect();
    exts.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    out.extensions = exts;
    out
}

fn common_parent(parents: &[PathBuf]) -> Option<PathBuf> {
    let first = parents.first()?;
    let mut common: Vec<std::ffi::OsString> = first
        .components()
        .map(|c| c.as_os_str().to_os_string())
        .collect();
    for parent in &parents[1..] {
        let comps: Vec<std::ffi::OsString> = parent
            .components()
            .map(|c| c.as_os_str().to_os_string())
            .collect();
        let mut keep = 0;
        while keep < common.len() && keep < comps.len() && common[keep] == comps[keep] {
            keep += 1;
        }
        common.truncate(keep);
        if common.is_empty() {
            return None;
        }
    }
    let mut out = PathBuf::new();
    for comp in common {
        out.push(comp);
    }
    Some(out)
}

/// Plain-text General-tab rendering (details pane / copy text).
pub fn format_properties_text(props: &FileProperties) -> String {
    let mut s = String::new();
    s.push_str(&format!("Name: {}\n", props.name));
    s.push_str(&format!("Type: {}\n", props.kind_label));
    if let Some(parent) = &props.parent {
        s.push_str(&format!("Location: {}\n", parent.display()));
    }
    s.push_str(&format!(
        "Size: {} ({} bytes)\n",
        format_size(props.size),
        props.size
    ));
    if let Some(disk) = props.size_on_disk {
        s.push_str(&format!(
            "Size on disk: {} ({} bytes)\n",
            format_size(disk),
            disk
        ));
    }
    if let Some(t) = &props.folder_totals {
        s.push_str(&format!(
            "Contains: {} files, {} folders, {} links{}\n",
            t.files,
            t.folders,
            t.symlinks,
            if t.truncated { " (scan truncated)" } else { "" }
        ));
    }
    if let Some(target) = &props.link_target {
        s.push_str(&format!(
            "Link target: {}{}\n",
            target.display(),
            if props.link_broken { " (broken)" } else { "" }
        ));
    }
    for (label, when) in [
        ("Created", props.created_unix),
        ("Modified", props.modified_unix),
        ("Accessed", props.accessed_unix),
    ] {
        if let Some(unix) = when {
            s.push_str(&format!("{label}: {}\n", format_date_utc(unix)));
        }
    }
    let mut attrs = Vec::new();
    if props.readonly {
        attrs.push("read-only");
    }
    if props.hidden {
        attrs.push("hidden");
    }
    if !attrs.is_empty() {
        s.push_str(&format!("Attributes: {}\n", attrs.join(", ")));
    }
    if let (Some(mode), Some(sym)) = (props.unix_mode, &props.unix_mode_symbolic) {
        s.push_str(&format!("Permissions: {sym} ({mode:o})\n"));
    }
    if let (Some(uid), Some(gid)) = (props.owner_uid, props.owner_gid) {
        s.push_str(&format!("Owner: uid {uid}, gid {gid}\n"));
    }
    if let Some(links) = props.hard_links {
        if links > 1 {
            s.push_str(&format!("Hard links: {links}\n"));
        }
    }
    s
}

/// Plain-text rendering of a selection aggregate.
pub fn format_selection_text(sel: &SelectionProperties) -> String {
    let mut s = String::new();
    s.push_str(&format!(
        "{} items: {} files, {} folders, {} links{}\n",
        sel.items,
        sel.files,
        sel.folders,
        sel.symlinks,
        if sel.missing > 0 {
            format!(", {} missing", sel.missing)
        } else {
            String::new()
        }
    ));
    if let Some(parent) = &sel.common_parent {
        s.push_str(&format!("Location: {}\n", parent.display()));
    }
    s.push_str(&format!(
        "Total size: {} ({} bytes){}\n",
        format_size(sel.total_bytes),
        sel.total_bytes,
        if sel.folder_scan_truncated {
            " (folder scan truncated)"
        } else {
            ""
        }
    ));
    if let Some(disk) = sel.total_on_disk {
        s.push_str(&format!(
            "Size on disk: {} ({} bytes)\n",
            format_size(disk),
            disk
        ));
    }
    if sel.readonly_count > 0 {
        s.push_str(&format!(
            "Read-only: {} of {}\n",
            sel.readonly_count, sel.items
        ));
    }
    if let (Some(old), Some(new)) = (sel.oldest_modified_unix, sel.newest_modified_unix) {
        s.push_str(&format!(
            "Modified: {} to {}\n",
            format_date_utc(old),
            format_date_utc(new)
        ));
    }
    if !sel.extensions.is_empty() {
        let list: Vec<String> = sel
            .extensions
            .iter()
            .take(8)
            .map(|(e, n)| format!(".{e} x{n}"))
            .collect();
        s.push_str(&format!("Types: {}\n", list.join(", ")));
    }
    s
}

// ---------------------------------------------------------------------------
// Attributes editor (read-only / timestamps / Unix mode) with undo
// ---------------------------------------------------------------------------

/// One batch attribute change; `None` fields are left alone.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AttributeEdit {
    pub readonly: Option<bool>,
    pub modified_unix: Option<i64>,
    pub accessed_unix: Option<i64>,
    /// Unix permission bits (low 12). Unix only; elsewhere the
    /// item fails honestly instead of pretending.
    pub unix_mode: Option<u32>,
}

impl AttributeEdit {
    pub fn is_empty(&self) -> bool {
        self.readonly.is_none()
            && self.modified_unix.is_none()
            && self.accessed_unix.is_none()
            && self.unix_mode.is_none()
    }
}

/// Before-values captured for one item, enough to undo the edit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttributeUndo {
    pub path: PathBuf,
    pub readonly: bool,
    pub modified_unix: Option<i64>,
    pub accessed_unix: Option<i64>,
    pub unix_mode: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttributeItemReport {
    pub path: PathBuf,
    pub applied: Vec<&'static str>,
    pub error: Option<String>,
}

impl AttributeItemReport {
    pub fn succeeded(&self) -> bool {
        self.error.is_none()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AttributeReport {
    pub items: Vec<AttributeItemReport>,
    pub undo: Vec<AttributeUndo>,
}

impl AttributeReport {
    pub fn succeeded(&self) -> usize {
        self.items.iter().filter(|i| i.succeeded()).count()
    }
    pub fn failed(&self) -> usize {
        self.items.len() - self.succeeded()
    }
}

fn set_times(path: &Path, modified: Option<i64>, accessed: Option<i64>) -> io::Result<()> {
    // Read current values first so an untouched field is rewritten
    // with its existing value (set_times has no "leave alone" for
    // a field we pass; FileTimes::set_* only marks passed fields,
    // so build it field by field).
    let mut times = fs::FileTimes::new();
    if let Some(m) = modified {
        times = times.set_modified(unix_to_system_time(m));
    }
    if let Some(a) = accessed {
        times = times.set_accessed(unix_to_system_time(a));
    }
    // Write access is required on Windows; on Unix opening a
    // directory read-only still allows futimens. Try write first,
    // fall back to read so directories work on Unix.
    let file = match fs::OpenOptions::new().write(true).open(path) {
        Ok(f) => f,
        Err(_) => fs::File::open(path)?,
    };
    file.set_times(times)
}

fn apply_one_attribute_edit(
    path: &Path,
    edit: &AttributeEdit,
) -> Result<(Vec<&'static str>, AttributeUndo), PropertiesError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(PropertiesError::NotFound(path.to_path_buf()));
        }
        Err(e) => return Err(e.into()),
    };
    if meta.file_type().is_symlink() {
        return Err(PropertiesError::Unsupported(format!(
            "refusing to edit attributes through a symlink: {}",
            path.display()
        )));
    }
    if let Some(mode) = edit.unix_mode {
        permissions::validate_mode(mode).map_err(|e| PropertiesError::Invalid(e.to_string()))?;
    }
    let undo = AttributeUndo {
        path: path.to_path_buf(),
        readonly: meta.permissions().readonly(),
        modified_unix: meta.modified().ok().map(system_time_to_unix),
        accessed_unix: meta.accessed().ok().map(system_time_to_unix),
        unix_mode: permissions::unix_mode(path).ok().flatten(),
    };
    let mut applied: Vec<&'static str> = Vec::new();

    // Clear read-only first when the edit asks for it, so the time
    // edit below can open the file for writing.
    if edit.readonly == Some(false) && undo.readonly {
        let mut perms = meta.permissions();
        perms.set_readonly(false);
        fs::set_permissions(path, perms)?;
        applied.push("readonly");
    }
    if edit.modified_unix.is_some() || edit.accessed_unix.is_some() {
        set_times(path, edit.modified_unix, edit.accessed_unix).map_err(|e| {
            if undo.readonly && edit.readonly != Some(false) {
                PropertiesError::ReadOnly(path.to_path_buf())
            } else {
                PropertiesError::Io(e)
            }
        })?;
        if edit.modified_unix.is_some() {
            applied.push("modified");
        }
        if edit.accessed_unix.is_some() {
            applied.push("accessed");
        }
    }
    if let Some(mode) = edit.unix_mode {
        #[cfg(unix)]
        {
            permissions::set_unix_mode(path, mode)
                .map_err(|e| PropertiesError::Invalid(e.to_string()))?;
            applied.push("unix_mode");
        }
        #[cfg(not(unix))]
        {
            let _ = mode;
            return Err(PropertiesError::Unsupported(
                "Unix mode editing is not available on this platform".to_string(),
            ));
        }
    }
    // Set read-only last so it cannot block the edits above.
    if edit.readonly == Some(true) && !undo.readonly {
        let mut perms = fs::metadata(path)?.permissions();
        perms.set_readonly(true);
        fs::set_permissions(path, perms)?;
        applied.push("readonly");
    } else if edit.readonly == Some(false) && !undo.readonly {
        // Already writable: record as applied (idempotent edit).
        if !applied.contains(&"readonly") {
            applied.push("readonly");
        }
    } else if edit.readonly == Some(true) && undo.readonly {
        applied.push("readonly");
    }
    Ok((applied, undo))
}

/// Apply one attribute edit to many paths. Per-item failures are
/// reported, never abort the batch; before-values for every
/// succeeded item are returned for [`undo_attribute_edits`].
pub fn apply_attribute_edits(paths: &[PathBuf], edit: &AttributeEdit) -> AttributeReport {
    let mut report = AttributeReport::default();
    if edit.is_empty() {
        for path in paths {
            report.items.push(AttributeItemReport {
                path: path.clone(),
                applied: Vec::new(),
                error: Some("empty attribute edit".to_string()),
            });
        }
        return report;
    }
    for path in paths {
        match apply_one_attribute_edit(path, edit) {
            Ok((applied, undo)) => {
                report.items.push(AttributeItemReport {
                    path: path.clone(),
                    applied,
                    error: None,
                });
                report.undo.push(undo);
            }
            Err(e) => report.items.push(AttributeItemReport {
                path: path.clone(),
                applied: Vec::new(),
                error: Some(e.to_string()),
            }),
        }
    }
    report
}

/// Restore before-values captured by [`apply_attribute_edits`].
pub fn undo_attribute_edits(undo: &[AttributeUndo]) -> AttributeReport {
    let mut report = AttributeReport::default();
    for item in undo {
        let edit = AttributeEdit {
            readonly: Some(item.readonly),
            modified_unix: item.modified_unix,
            accessed_unix: item.accessed_unix,
            unix_mode: item.unix_mode,
        };
        match apply_one_attribute_edit(&item.path, &edit) {
            Ok((applied, _)) => report.items.push(AttributeItemReport {
                path: item.path.clone(),
                applied,
                error: None,
            }),
            Err(e) => report.items.push(AttributeItemReport {
                path: item.path.clone(),
                applied: Vec::new(),
                error: Some(e.to_string()),
            }),
        }
    }
    report
}

// ---------------------------------------------------------------------------
// Embedded metadata (Details tab) editing
// ---------------------------------------------------------------------------

/// A Details-tab field editable across formats. Each format maps
/// it to its native key (ID3 frame / Vorbis key / PNG keyword /
/// EXIF tag); fields a format cannot represent (JPEG
/// Album/Track/Genre/Composer, PDF Album/Track/Composer) are
/// refused per-file rather than silently dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TagField {
    Title,
    Artist,
    Album,
    Year,
    Track,
    Genre,
    Composer,
    Comment,
}

impl TagField {
    pub fn label(self) -> &'static str {
        match self {
            TagField::Title => "Title",
            TagField::Artist => "Artist",
            TagField::Album => "Album",
            TagField::Year => "Year",
            TagField::Track => "Track",
            TagField::Genre => "Genre",
            TagField::Composer => "Composer",
            TagField::Comment => "Comment",
        }
    }
    fn id3_frame(self, major: u8) -> &'static [u8; 4] {
        match self {
            TagField::Title => b"TIT2",
            TagField::Artist => b"TPE1",
            TagField::Album => b"TALB",
            // v2.4 renamed TYER to TDRC.
            TagField::Year => {
                if major == 4 {
                    b"TDRC"
                } else {
                    b"TYER"
                }
            }
            TagField::Track => b"TRCK",
            TagField::Genre => b"TCON",
            TagField::Composer => b"TCOM",
            TagField::Comment => b"COMM",
        }
    }
    fn vorbis_key(self) -> &'static str {
        match self {
            TagField::Title => "TITLE",
            TagField::Artist => "ARTIST",
            TagField::Album => "ALBUM",
            TagField::Year => "DATE",
            TagField::Track => "TRACKNUMBER",
            TagField::Genre => "GENRE",
            TagField::Composer => "COMPOSER",
            TagField::Comment => "COMMENT",
        }
    }
    fn png_keyword(self) -> &'static str {
        match self {
            TagField::Title => "Title",
            TagField::Artist => "Author",
            TagField::Album => "Album",
            TagField::Year => "Creation Time",
            TagField::Track => "Track",
            TagField::Genre => "Genre",
            TagField::Composer => "Composer",
            TagField::Comment => "Comment",
        }
    }
    fn from_vorbis_key(key: &str) -> Option<TagField> {
        match key.to_ascii_uppercase().as_str() {
            "TITLE" => Some(TagField::Title),
            "ARTIST" => Some(TagField::Artist),
            "ALBUM" => Some(TagField::Album),
            "DATE" | "YEAR" => Some(TagField::Year),
            "TRACKNUMBER" => Some(TagField::Track),
            "GENRE" => Some(TagField::Genre),
            "COMPOSER" => Some(TagField::Composer),
            "COMMENT" | "DESCRIPTION" => Some(TagField::Comment),
            _ => None,
        }
    }
    fn from_png_keyword(keyword: &str) -> Option<TagField> {
        match keyword {
            "Title" => Some(TagField::Title),
            "Author" => Some(TagField::Artist),
            "Album" => Some(TagField::Album),
            "Creation Time" => Some(TagField::Year),
            "Track" => Some(TagField::Track),
            "Genre" => Some(TagField::Genre),
            "Composer" => Some(TagField::Composer),
            "Comment" | "Description" => Some(TagField::Comment),
            _ => None,
        }
    }
}

/// Which embedded format a file carries (by magic bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TagFormat {
    Id3v2,
    Flac,
    Png,
    Jpeg,
    /// Bare MP3 frame stream with no tag yet (a tag can be created).
    Mp3NoTag,
    /// PDF document-information dictionary (incremental update).
    Pdf,
    /// Ogg Vorbis comment header (second packet).
    OggVorbis,
    /// Ogg OpusTags header (second packet).
    OggOpus,
}

impl TagFormat {
    pub fn label(self) -> &'static str {
        match self {
            TagFormat::Id3v2 => "ID3v2",
            TagFormat::Flac => "FLAC Vorbis comment",
            TagFormat::Png => "PNG text chunks",
            TagFormat::Jpeg => "JPEG segments",
            TagFormat::Mp3NoTag => "MP3 (no tag yet)",
            TagFormat::Pdf => "PDF info dictionary",
            TagFormat::OggVorbis => "Ogg Vorbis comment",
            TagFormat::OggOpus => "Ogg Opus tags",
        }
    }
}

/// Current tag values, in field order, duplicates collapsed to the
/// first value (multi-value frames stay untouched on edit unless
/// their field is edited).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TagSet {
    pub format: TagFormat,
    pub fields: Vec<(TagField, String)>,
}

impl TagSet {
    pub fn get(&self, field: TagField) -> Option<&str> {
        self.fields
            .iter()
            .find(|(f, _)| *f == field)
            .map(|(_, v)| v.as_str())
    }
}

/// One field change: `Some(value)` sets, `None` removes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TagEdit {
    pub field: TagField,
    pub value: Option<String>,
}

impl TagEdit {
    pub fn set(field: TagField, value: impl Into<String>) -> TagEdit {
        TagEdit {
            field,
            value: Some(value.into()),
        }
    }
    pub fn remove(field: TagField) -> TagEdit {
        TagEdit { field, value: None }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct TagEditOptions {
    /// Restore the original modification time after the rewrite
    /// (Explorer's tag edit normally bumps it; batch retagging of
    /// an archive often must not).
    pub preserve_modified: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TagEditReport {
    pub path: PathBuf,
    pub format: TagFormat,
    pub fields_changed: Vec<TagField>,
    pub bytes_before: u64,
    pub bytes_after: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BatchTagReport {
    pub edited: Vec<TagEditReport>,
    pub failures: Vec<(PathBuf, String)>,
}

impl BatchTagReport {
    pub fn succeeded(&self) -> usize {
        self.edited.len()
    }
    pub fn failed(&self) -> usize {
        self.failures.len()
    }
}

/// Validate one tag value: non-empty after trim, bounded, no
/// control characters except none at all (tags are single-line in
/// every Details pane), year/track shapes checked loosely.
pub fn validate_tag_value(field: TagField, value: &str) -> PropertiesResult<String> {
    let value = value.trim();
    if value.is_empty() {
        return Err(PropertiesError::Invalid(format!(
            "{} must not be empty (remove the field instead)",
            field.label()
        )));
    }
    if value.chars().count() > MAX_TAG_VALUE_CHARS {
        return Err(PropertiesError::Invalid(format!(
            "{} exceeds {MAX_TAG_VALUE_CHARS} characters",
            field.label()
        )));
    }
    if value.chars().any(|c| c.is_control()) {
        return Err(PropertiesError::Invalid(format!(
            "{} contains control characters",
            field.label()
        )));
    }
    match field {
        TagField::Year => {
            // Accept YYYY, YYYY-MM, YYYY-MM-DD (ID3 TDRC / Vorbis DATE).
            let ok = value.len() >= 4
                && value[..4].bytes().all(|b| b.is_ascii_digit())
                && (value.len() == 4
                    || (value.as_bytes().get(4) == Some(&b'-')
                        && value[5..].bytes().all(|b| b.is_ascii_digit() || b == b'-')));
            if !ok {
                return Err(PropertiesError::Invalid(format!(
                    "Year must start with a 4-digit year, got {value:?}"
                )));
            }
        }
        TagField::Track => {
            // Accept N or N/M.
            let ok = value
                .split('/')
                .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
                && value.matches('/').count() <= 1;
            if !ok {
                return Err(PropertiesError::Invalid(format!(
                    "Track must be a number or N/M, got {value:?}"
                )));
            }
        }
        _ => {}
    }
    Ok(value.to_string())
}

fn validated_edits(edits: &[TagEdit]) -> PropertiesResult<Vec<TagEdit>> {
    let mut out: Vec<TagEdit> = Vec::new();
    for edit in edits {
        // Last edit for a field wins.
        out.retain(|e: &TagEdit| e.field != edit.field);
        let value = match &edit.value {
            Some(v) => Some(validate_tag_value(edit.field, v)?),
            None => None,
        };
        out.push(TagEdit {
            field: edit.field,
            value,
        });
    }
    if out.is_empty() {
        return Err(PropertiesError::Invalid("no tag edits given".to_string()));
    }
    Ok(out)
}

fn detect_tag_format(data: &[u8]) -> Option<TagFormat> {
    if data.starts_with(b"ID3") {
        Some(TagFormat::Id3v2)
    } else if data.starts_with(b"fLaC") {
        Some(TagFormat::Flac)
    } else if data.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some(TagFormat::Png)
    } else if data.starts_with(&[0xFF, 0xD8]) {
        Some(TagFormat::Jpeg)
    } else if data.starts_with(b"%PDF-") {
        Some(TagFormat::Pdf)
    } else if data.starts_with(b"OggS") && data.len() >= 27 {
        // Codec from the first packet, which starts right after
        // the first page's segment table.
        let payload = 27 + data[26] as usize;
        data.get(payload..).and_then(ogg_codec)
    } else if data.len() >= 2 && data[0] == 0xFF && data[1] & 0xE0 == 0xE0 {
        // MPEG audio frame sync.
        Some(TagFormat::Mp3NoTag)
    } else {
        None
    }
}

fn read_for_tag_edit(path: &Path) -> PropertiesResult<(Vec<u8>, fs::Metadata)> {
    let meta = match fs::metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(PropertiesError::NotFound(path.to_path_buf()));
        }
        Err(e) => return Err(e.into()),
    };
    if meta.is_dir() {
        return Err(PropertiesError::Invalid(format!(
            "not a file: {}",
            path.display()
        )));
    }
    if meta.permissions().readonly() {
        return Err(PropertiesError::ReadOnly(path.to_path_buf()));
    }
    if meta.len() > MAX_TAG_EDIT_BYTES {
        return Err(PropertiesError::TooLarge {
            size: meta.len(),
            limit: MAX_TAG_EDIT_BYTES,
        });
    }
    Ok((fs::read(path)?, meta))
}

/// Atomic whole-file rewrite: temp file beside the target, same
/// permissions, fsync, rename over. The original survives any
/// failure before the rename.
fn atomic_rewrite(
    path: &Path,
    data: &[u8],
    meta: &fs::Metadata,
    preserve_modified: bool,
) -> PropertiesResult<()> {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let tmp = parent.join(format!(".crabby-props-{}-{n}.tmp", std::process::id()));
    let result = (|| -> io::Result<()> {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(data)?;
        f.set_permissions(meta.permissions())?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, path)?;
        if preserve_modified {
            if let Ok(modified) = meta.modified() {
                let _ = set_times(path, Some(system_time_to_unix(modified)), None);
            }
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result.map_err(PropertiesError::from)
}

// --- ID3v2 -----------------------------------------------------------------

fn synchsafe(size: usize) -> [u8; 4] {
    [
        ((size >> 21) & 0x7F) as u8,
        ((size >> 14) & 0x7F) as u8,
        ((size >> 7) & 0x7F) as u8,
        (size & 0x7F) as u8,
    ]
}

fn read_synchsafe(b: &[u8]) -> usize {
    ((b[0] as usize & 0x7F) << 21)
        | ((b[1] as usize & 0x7F) << 14)
        | ((b[2] as usize & 0x7F) << 7)
        | (b[3] as usize & 0x7F)
}

fn decode_id3_text(body: &[u8]) -> String {
    if body.is_empty() {
        return String::new();
    }
    let (encoding, rest) = (body[0], &body[1..]);
    let text = match encoding {
        0 => rest.iter().map(|&b| b as char).collect::<String>(),
        3 => String::from_utf8_lossy(rest).into_owned(),
        1 | 2 => {
            let (big_endian, bytes) = if encoding == 1 {
                if rest.starts_with(&[0xFF, 0xFE]) {
                    (false, &rest[2..])
                } else if rest.starts_with(&[0xFE, 0xFF]) {
                    (true, &rest[2..])
                } else {
                    (true, rest)
                }
            } else {
                (true, rest)
            };
            let units: Vec<u16> = bytes
                .chunks_exact(2)
                .map(|c| {
                    if big_endian {
                        u16::from_be_bytes([c[0], c[1]])
                    } else {
                        u16::from_le_bytes([c[0], c[1]])
                    }
                })
                .collect();
            String::from_utf16_lossy(&units)
        }
        _ => String::from_utf8_lossy(rest).into_owned(),
    };
    text.trim_end_matches('\0').trim().to_string()
}

fn encode_id3_text(major: u8, value: &str) -> Vec<u8> {
    if major == 4 {
        let mut out = vec![3u8]; // UTF-8
        out.extend_from_slice(value.as_bytes());
        out
    } else {
        // v2.3 has no UTF-8 encoding byte; UTF-16LE with BOM.
        let mut out = vec![1u8, 0xFF, 0xFE];
        for unit in value.encode_utf16() {
            out.extend_from_slice(&unit.to_le_bytes());
        }
        out
    }
}

struct Id3Frame {
    id: [u8; 4],
    /// Frame flags, preserved on rewrite so compressed/encrypted/
    /// grouped frames are never silently reinterpreted as plain.
    /// (The v2.4 unsynchronisation bit is cleared once the body
    /// has been de-unsynchronised.)
    flags: [u8; 2],
    body: Vec<u8>,
}

struct Id3Tag {
    /// Major version as read (2, 3, or 4).
    major: u8,
    /// Frames normalized to four-character ids (v2.2 three-char
    /// ids mapped to their v2.3 equivalents, PIC/LNK bodies
    /// converted), in original order, padding dropped.
    frames: Vec<Id3Frame>,
    /// v2.2 frame ids with no v2.3 equivalent. Reads ignore them;
    /// a rewrite refuses by name rather than dropping them.
    unmappable: Vec<[u8; 3]>,
    /// Offset where audio data begins (past any v2.4 footer).
    audio_start: usize,
}

impl Id3Tag {
    /// Version written back: v2.2 upgrades to v2.3 (the first
    /// version with four-character frame ids), v2.3/v2.4 stay.
    fn write_major(&self) -> u8 {
        if self.major == 2 {
            3
        } else {
            self.major
        }
    }
    fn frame_count(&self) -> usize {
        self.frames.len() + self.unmappable.len()
    }
}

/// Remove ID3 unsynchronisation stuffing: every `FF 00` pair
/// written to keep an MPEG frame sync out of the tag becomes
/// `FF` again.
fn deunsynchronise(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        out.push(bytes[i]);
        if bytes[i] == 0xFF && bytes.get(i + 1) == Some(&0) {
            i += 1; // skip the stuffed zero
        }
        i += 1;
    }
    out
}

/// ID3v2.2 three-character frame id -> its ID3v2.3 four-character
/// equivalent, per the v2.2/v2.3 frame tables. `CRM` (encrypted
/// meta frame) and unknown/custom ids have no equivalent and
/// return `None`.
fn id3v22_frame_id(id: &[u8; 3]) -> Option<&'static [u8; 4]> {
    Some(match id {
        b"BUF" => b"RBUF",
        b"CNT" => b"PCNT",
        b"COM" => b"COMM",
        b"CRA" => b"AENC",
        b"ETC" => b"ETCO",
        b"EQU" => b"EQUA",
        b"GEO" => b"GEOB",
        b"IPL" => b"IPLS",
        b"LNK" => b"LINK",
        b"MCI" => b"MCDI",
        b"MLL" => b"MLLT",
        b"PIC" => b"APIC",
        b"POP" => b"POPM",
        b"REV" => b"RVRB",
        b"RVA" => b"RVAD",
        b"SLT" => b"SYLT",
        b"STC" => b"SYTC",
        b"TAL" => b"TALB",
        b"TBP" => b"TBPM",
        b"TCM" => b"TCOM",
        b"TCO" => b"TCON",
        b"TCR" => b"TCOP",
        b"TDA" => b"TDAT",
        b"TDY" => b"TDLY",
        b"TEN" => b"TENC",
        b"TFT" => b"TFLT",
        b"TIM" => b"TIME",
        b"TKE" => b"TKEY",
        b"TLA" => b"TLAN",
        b"TLE" => b"TLEN",
        b"TMT" => b"TMED",
        b"TOA" => b"TOPE",
        b"TOF" => b"TOFN",
        b"TOL" => b"TOLY",
        b"TOR" => b"TORY",
        b"TOT" => b"TOAL",
        b"TP1" => b"TPE1",
        b"TP2" => b"TPE2",
        b"TP3" => b"TPE3",
        b"TP4" => b"TPE4",
        b"TPA" => b"TPOS",
        b"TPB" => b"TPUB",
        b"TRC" => b"TSRC",
        b"TRD" => b"TRDA",
        b"TRK" => b"TRCK",
        b"TSI" => b"TSIZ",
        b"TSS" => b"TSSE",
        b"TT1" => b"TIT1",
        b"TT2" => b"TIT2",
        b"TT3" => b"TIT3",
        b"TXT" => b"TEXT",
        b"TXX" => b"TXXX",
        b"TYE" => b"TYER",
        b"UFI" => b"UFID",
        b"ULT" => b"USLT",
        b"WAF" => b"WOAF",
        b"WAR" => b"WOAR",
        b"WAS" => b"WOAS",
        b"WCM" => b"WCOM",
        b"WCP" => b"WCOP",
        b"WPB" => b"WPUB",
        b"WXX" => b"WXXX",
        _ => return None,
    })
}

/// Convert a v2.2 frame body whose layout changed in v2.3.
/// `PIC` carries a three-letter image format where `APIC`
/// carries a MIME type; `LNK` embeds a three-character frame
/// id where `LINK` embeds four. Every other mapped frame keeps
/// its body byte-exact. `None` means the body is malformed or
/// unconvertible, so the frame is treated as unmappable.
fn convert_id3v22_body(id: &[u8; 3], body: &[u8]) -> Option<Vec<u8>> {
    match id {
        b"PIC" => {
            // encoding(1) + format(3) + picture type(1) +
            // description (terminated) + image data.
            if body.len() < 5 {
                return None;
            }
            let mime: &[u8] = match &body[1..4] {
                b"JPG" => b"image/jpeg",
                b"PNG" => b"image/png",
                b"GIF" => b"image/gif",
                b"BMP" => b"image/bmp",
                b"-->" => b"-->",
                _ => return None,
            };
            let mut out = vec![body[0]];
            out.extend_from_slice(mime);
            out.push(0);
            out.extend_from_slice(&body[4..]);
            Some(out)
        }
        b"LNK" => {
            if body.len() < 3 {
                return None;
            }
            let target: [u8; 3] = body[..3].try_into().ok()?;
            let mut out = id3v22_frame_id(&target)?.to_vec();
            out.extend_from_slice(&body[3..]);
            Some(out)
        }
        _ => Some(body.to_vec()),
    }
}

fn parse_id3(data: &[u8]) -> PropertiesResult<Id3Tag> {
    parse_id3_inner(data, false)
}

/// Lenient variant for the preview pane, which reads only the
/// leading bytes of a file: a tag running past the buffer is
/// clamped instead of refused, and unsupported shapes yield
/// `None`. Returns normalized (id, body) frames.
pub(crate) fn id3_frames_lenient(data: &[u8]) -> Option<Vec<([u8; 4], Vec<u8>)>> {
    let tag = parse_id3_inner(data, true).ok()?;
    Some(tag.frames.into_iter().map(|f| (f.id, f.body)).collect())
}

fn parse_id3_inner(data: &[u8], lenient: bool) -> PropertiesResult<Id3Tag> {
    if !data.starts_with(b"ID3") || data.len() < 10 {
        return Err(PropertiesError::Invalid("not an ID3v2 tag".to_string()));
    }
    let major = data[3];
    if !(2..=4).contains(&major) {
        return Err(PropertiesError::Unsupported(format!(
            "ID3v2.{major} (only v2.2/v2.3/v2.4 are read)"
        )));
    }
    let flags = data[5];
    // Header flag bits per version: 0x80 unsynchronisation in
    // all three; 0x40 is whole-tag compression in v2.2 but the
    // extended header in v2.3/v2.4; 0x20 experimental (v2.3+);
    // 0x10 footer (v2.4 only). Anything else is refused by name
    // rather than dropped silently on rewrite.
    if major == 2 && flags & 0x40 != 0 {
        return Err(PropertiesError::Unsupported(
            "ID3v2.2 whole-tag compression".to_string(),
        ));
    }
    let known_flags = match major {
        2 => 0x80,
        3 => 0xE0,
        _ => 0xF0,
    };
    if flags & !known_flags != 0 {
        return Err(PropertiesError::Unsupported(format!(
            "ID3v2.{major} header flags {flags:#04x}"
        )));
    }
    let unsync = flags & 0x80 != 0;
    let tag_size = read_synchsafe(&data[6..10]);
    let body_end = 10usize.saturating_add(tag_size);
    if body_end > data.len() && !lenient {
        return Err(PropertiesError::Invalid(format!(
            "truncated ID3v2.{major} tag (declares {tag_size} bytes, file has {})",
            data.len() - 10
        )));
    }
    let mut audio_start = body_end.min(data.len());
    if major == 4 && flags & 0x10 != 0 {
        // Ten-byte "3DI" footer after the tag body; audio starts
        // past it, so strip/edit never eat or keep footer bytes
        // as if they were audio.
        let footer = data.get(body_end..body_end.saturating_add(10));
        match footer {
            Some(f) if f.starts_with(b"3DI") => {
                audio_start = body_end + 10;
            }
            _ if lenient => {}
            _ => {
                return Err(PropertiesError::Invalid(
                    "ID3v2.4 footer flag set but no 3DI footer follows the tag".to_string(),
                ));
            }
        }
    }
    let raw_body = &data[10..body_end.min(data.len())];
    // v2.2/v2.3 unsynchronisation covers the whole tag body
    // (frame sizes count the de-unsynchronised bytes); v2.4
    // applies it per frame, handled in the frame loop.
    let body_owned;
    let body: &[u8] = if unsync && major != 4 {
        body_owned = deunsynchronise(raw_body);
        &body_owned
    } else {
        raw_body
    };
    let mut pos = 0usize;
    if flags & 0x40 != 0 && major >= 3 {
        // Extended header before the first frame. v2.3: a plain
        // size counting the bytes after the size field itself
        // (6, or 10 with CRC). v2.4: a synchsafe size counting
        // the whole extended header including the size field.
        let skip = if major == 3 {
            let size = body
                .get(pos..pos + 4)
                .map(|b| u32::from_be_bytes(b.try_into().unwrap()) as usize);
            match size {
                Some(size) if size >= 6 => 4 + size,
                _ => {
                    return Err(PropertiesError::Invalid(
                        "malformed ID3v2.3 extended header".to_string(),
                    ));
                }
            }
        } else {
            let size = body.get(pos..pos + 4).map(read_synchsafe);
            match size {
                Some(size) if size >= 6 => size,
                _ => {
                    return Err(PropertiesError::Invalid(
                        "malformed ID3v2.4 extended header".to_string(),
                    ));
                }
            }
        };
        if pos + skip > body.len() {
            return Err(PropertiesError::Invalid(
                "ID3 extended header runs past the tag".to_string(),
            ));
        }
        pos += skip;
    }
    let mut frames = Vec::new();
    let mut unmappable = Vec::new();
    if major == 2 {
        // Six-byte frame headers: three-char id, three-byte size,
        // no frame flags.
        while pos + 6 <= body.len() {
            let id: [u8; 3] = body[pos..pos + 3].try_into().unwrap();
            if id[0] == 0 {
                break; // padding
            }
            if !id
                .iter()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
            {
                break; // corrupt tail: treat rest as padding
            }
            let size = ((body[pos + 3] as usize) << 16)
                | ((body[pos + 4] as usize) << 8)
                | body[pos + 5] as usize;
            let frame_body = match body.get(pos + 6..pos + 6 + size) {
                Some(b) => b,
                None => break,
            };
            match id3v22_frame_id(&id).and_then(|mapped| {
                convert_id3v22_body(&id, frame_body).map(|converted| (*mapped, converted))
            }) {
                Some((mapped, converted)) => frames.push(Id3Frame {
                    id: mapped,
                    flags: [0, 0],
                    body: converted,
                }),
                None => unmappable.push(id),
            }
            pos += 6 + size;
        }
    } else {
        while pos + 10 <= body.len() {
            let id: [u8; 4] = body[pos..pos + 4].try_into().unwrap();
            if id[0] == 0 {
                break; // padding
            }
            if !id
                .iter()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
            {
                break; // corrupt tail: treat rest as padding
            }
            let size = if major == 4 {
                read_synchsafe(&body[pos + 4..pos + 8])
            } else {
                u32::from_be_bytes(body[pos + 4..pos + 8].try_into().unwrap()) as usize
            };
            let frame_body = match body.get(pos + 10..pos + 10 + size) {
                Some(b) => b,
                None => break,
            };
            let mut frame_flags: [u8; 2] = body[pos + 8..pos + 10].try_into().unwrap();
            // v2.4: the header flag means every frame is
            // unsynchronised; a frame may also carry its own
            // unsynchronisation bit (second flag byte, 0x02).
            // Frame sizes count the stored (stuffed) bytes.
            let frame_body = if major == 4 && (unsync || frame_flags[1] & 0x02 != 0) {
                frame_flags[1] &= !0x02;
                deunsynchronise(frame_body)
            } else {
                frame_body.to_vec()
            };
            frames.push(Id3Frame {
                id,
                flags: frame_flags,
                body: frame_body,
            });
            pos += 10 + size;
        }
    }
    Ok(Id3Tag {
        major,
        frames,
        unmappable,
        audio_start,
    })
}

fn id3_field_of(id: &[u8; 4]) -> Option<TagField> {
    match id {
        b"TIT2" => Some(TagField::Title),
        b"TPE1" => Some(TagField::Artist),
        b"TALB" => Some(TagField::Album),
        b"TYER" | b"TDRC" => Some(TagField::Year),
        b"TRCK" => Some(TagField::Track),
        b"TCON" => Some(TagField::Genre),
        b"TCOM" => Some(TagField::Composer),
        b"COMM" => Some(TagField::Comment),
        _ => None,
    }
}

fn decode_comm(body: &[u8]) -> String {
    // encoding(1) + language(3) + descriptor(null-terminated) + text
    if body.len() < 5 {
        return String::new();
    }
    let encoding = body[0];
    let rest = &body[4..];
    let text_start = if encoding == 1 || encoding == 2 {
        let mut i = 0;
        while i + 1 < rest.len() && !(rest[i] == 0 && rest[i + 1] == 0) {
            i += 2;
        }
        (i + 2).min(rest.len())
    } else {
        match rest.iter().position(|&b| b == 0) {
            Some(i) => i + 1,
            None => return String::new(),
        }
    };
    let mut synthetic = vec![encoding];
    synthetic.extend_from_slice(&rest[text_start..]);
    decode_id3_text(&synthetic)
}

fn encode_comm(major: u8, value: &str) -> Vec<u8> {
    let text = encode_id3_text(major, value);
    let mut out = vec![text[0]];
    out.extend_from_slice(b"eng");
    // Empty descriptor, terminated per encoding width.
    if text[0] == 1 {
        out.extend_from_slice(&[0, 0]);
    } else {
        out.push(0);
    }
    out.extend_from_slice(&text[1..]);
    out
}

fn edit_id3(data: &[u8], edits: &[TagEdit]) -> PropertiesResult<Vec<u8>> {
    let (major, mut frames, audio): (u8, Vec<Id3Frame>, &[u8]) = if data.starts_with(b"ID3") {
        let tag = parse_id3(data)?;
        if !tag.unmappable.is_empty() {
            let names: Vec<String> = tag
                .unmappable
                .iter()
                .map(|id| String::from_utf8_lossy(id).into_owned())
                .collect();
            return Err(PropertiesError::Unsupported(format!(
                "ID3v2.2 frame(s) {} have no ID3v2.3 equivalent; \
                     refusing to rewrite and drop them",
                names.join(", ")
            )));
        }
        let audio = data.get(tag.audio_start..).unwrap_or(&[]);
        (tag.write_major(), tag.frames, audio)
    } else {
        (4, Vec::new(), data)
    };
    for edit in edits {
        let frame_id = *edit.field.id3_frame(major);
        // Drop every existing frame for the field (incl. the other
        // year's spelling) so no stale duplicate survives.
        frames.retain(|frame| id3_field_of(&frame.id) != Some(edit.field));
        if let Some(value) = &edit.value {
            let body = if edit.field == TagField::Comment {
                encode_comm(major, value)
            } else {
                encode_id3_text(major, value)
            };
            frames.push(Id3Frame {
                id: frame_id,
                flags: [0, 0],
                body,
            });
        }
    }
    let mut body = Vec::new();
    for frame in &frames {
        body.extend_from_slice(&frame.id);
        if major == 4 {
            body.extend_from_slice(&synchsafe(frame.body.len()));
        } else {
            body.extend_from_slice(&(frame.body.len() as u32).to_be_bytes());
        }
        body.extend_from_slice(&frame.flags);
        body.extend_from_slice(&frame.body);
    }
    body.resize(body.len() + 1024, 0); // padding for future edits
    let mut out = Vec::with_capacity(10 + body.len() + audio.len());
    out.extend_from_slice(b"ID3");
    out.extend_from_slice(&[major, 0, 0]);
    out.extend_from_slice(&synchsafe(body.len()));
    out.extend_from_slice(&body);
    out.extend_from_slice(audio);
    Ok(out)
}

fn read_id3_tags(data: &[u8]) -> PropertiesResult<TagSet> {
    if !data.starts_with(b"ID3") {
        return Ok(TagSet {
            format: TagFormat::Mp3NoTag,
            fields: Vec::new(),
        });
    }
    let tag = parse_id3(data)?;
    let mut fields: Vec<(TagField, String)> = Vec::new();
    for frame in &tag.frames {
        if let Some(field) = id3_field_of(&frame.id) {
            if fields.iter().any(|(f, _)| *f == field) {
                continue;
            }
            let value = if field == TagField::Comment {
                decode_comm(&frame.body)
            } else {
                decode_id3_text(&frame.body)
            };
            if !value.is_empty() {
                fields.push((field, value));
            }
        }
    }
    Ok(TagSet {
        format: TagFormat::Id3v2,
        fields,
    })
}

// --- FLAC ------------------------------------------------------------------

struct FlacBlock {
    block_type: u8,
    body: Vec<u8>,
}

fn parse_flac_blocks(data: &[u8]) -> PropertiesResult<(Vec<FlacBlock>, usize)> {
    if !data.starts_with(b"fLaC") {
        return Err(PropertiesError::Invalid("not a FLAC stream".to_string()));
    }
    let mut blocks = Vec::new();
    let mut pos = 4usize;
    loop {
        let header = *data
            .get(pos)
            .ok_or_else(|| PropertiesError::Invalid("truncated FLAC metadata".to_string()))?;
        let last = header & 0x80 != 0;
        let block_type = header & 0x7F;
        if block_type == 127 {
            return Err(PropertiesError::Invalid(
                "FLAC metadata block type 127 is invalid".to_string(),
            ));
        }
        let len = ((data.get(pos + 1).copied().unwrap_or(0) as usize) << 16)
            | ((data.get(pos + 2).copied().unwrap_or(0) as usize) << 8)
            | (data.get(pos + 3).copied().unwrap_or(0) as usize);
        let body = data
            .get(pos + 4..pos + 4 + len)
            .ok_or_else(|| PropertiesError::Invalid("truncated FLAC metadata block".to_string()))?
            .to_vec();
        blocks.push(FlacBlock { block_type, body });
        pos += 4 + len;
        if last {
            break;
        }
        if blocks.len() > 128 {
            return Err(PropertiesError::Invalid(
                "implausible FLAC metadata block count".to_string(),
            ));
        }
    }
    if blocks.first().map(|b| b.block_type) != Some(0) {
        return Err(PropertiesError::Invalid(
            "FLAC stream does not start with STREAMINFO".to_string(),
        ));
    }
    Ok((blocks, pos))
}

fn parse_vorbis_entries(body: &[u8]) -> PropertiesResult<(String, Vec<(String, String)>)> {
    let le32 = |off: usize| -> PropertiesResult<usize> {
        let s = body
            .get(off..off + 4)
            .ok_or_else(|| PropertiesError::Invalid("truncated Vorbis comment".to_string()))?;
        Ok(u32::from_le_bytes(s.try_into().unwrap()) as usize)
    };
    let vendor_len = le32(0)?;
    let vendor = body
        .get(4..4 + vendor_len)
        .ok_or_else(|| PropertiesError::Invalid("truncated Vorbis vendor".to_string()))?;
    let vendor = String::from_utf8_lossy(vendor).into_owned();
    let mut pos = 4 + vendor_len;
    let count = le32(pos)?;
    pos += 4;
    if count > 100_000 {
        return Err(PropertiesError::Invalid(
            "implausible Vorbis comment count".to_string(),
        ));
    }
    let mut entries = Vec::new();
    for _ in 0..count {
        let len = le32(pos)?;
        pos += 4;
        let raw = body
            .get(pos..pos + len)
            .ok_or_else(|| PropertiesError::Invalid("truncated Vorbis entry".to_string()))?;
        pos += len;
        let text = String::from_utf8_lossy(raw);
        if let Some((key, value)) = text.split_once('=') {
            entries.push((key.to_string(), value.to_string()));
        }
    }
    Ok((vendor, entries))
}

fn build_vorbis_body(vendor: &str, entries: &[(String, String)]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(vendor.len() as u32).to_le_bytes());
    out.extend_from_slice(vendor.as_bytes());
    out.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    for (key, value) in entries {
        let entry = format!("{key}={value}");
        out.extend_from_slice(&(entry.len() as u32).to_le_bytes());
        out.extend_from_slice(entry.as_bytes());
    }
    out
}

fn edit_flac(data: &[u8], edits: &[TagEdit]) -> PropertiesResult<Vec<u8>> {
    let (mut blocks, audio_start) = parse_flac_blocks(data)?;
    let original_meta_len = audio_start;
    let comment_idx = blocks.iter().position(|b| b.block_type == 4);
    let (vendor, mut entries) = match comment_idx {
        Some(i) => parse_vorbis_entries(&blocks[i].body)?,
        None => ("CrabbyFiles".to_string(), Vec::new()),
    };
    for edit in edits {
        let key = edit.field.vorbis_key();
        entries.retain(|(k, _)| TagField::from_vorbis_key(k) != Some(edit.field));
        if let Some(value) = &edit.value {
            entries.push((key.to_string(), value.clone()));
        }
    }
    let comment = FlacBlock {
        block_type: 4,
        body: build_vorbis_body(&vendor, &entries),
    };
    // Drop old comment + padding; padding is rebuilt below to keep
    // the total metadata size (and thus audio offset) stable when
    // the new comment fits in the old footprint.
    blocks.retain(|b| b.block_type != 4 && b.block_type != 1);
    blocks.insert(1.min(blocks.len()), comment);
    let new_meta_len: usize = 4 + blocks.iter().map(|b| 4 + b.body.len()).sum::<usize>();
    if new_meta_len + 4 <= original_meta_len {
        let pad = original_meta_len - new_meta_len - 4;
        blocks.push(FlacBlock {
            block_type: 1,
            body: vec![0u8; pad],
        });
    }
    let mut out = Vec::with_capacity(data.len());
    out.extend_from_slice(b"fLaC");
    let last = blocks.len() - 1;
    for (i, block) in blocks.iter().enumerate() {
        out.push(block.block_type | if i == last { 0x80 } else { 0 });
        let len = block.body.len();
        out.extend_from_slice(&[(len >> 16) as u8, (len >> 8) as u8, len as u8]);
        out.extend_from_slice(&block.body);
    }
    out.extend_from_slice(&data[audio_start..]);
    Ok(out)
}

fn read_flac_tags(data: &[u8]) -> PropertiesResult<TagSet> {
    let (blocks, _) = parse_flac_blocks(data)?;
    let mut fields: Vec<(TagField, String)> = Vec::new();
    if let Some(block) = blocks.iter().find(|b| b.block_type == 4) {
        let (_, entries) = parse_vorbis_entries(&block.body)?;
        for (key, value) in entries {
            if let Some(field) = TagField::from_vorbis_key(&key) {
                if !value.trim().is_empty() && !fields.iter().any(|(f, _)| *f == field) {
                    fields.push((field, value));
                }
            }
        }
    }
    Ok(TagSet {
        format: TagFormat::Flac,
        fields,
    })
}

// --- Ogg Vorbis / Opus -----------------------------------------------------
//
// Ogg is a paged packet container: the comment header is the second
// packet (Vorbis `\x03vorbis` + Vorbis comment + framing bit, Opus
// `OpusTags` + Vorbis comment). Editing therefore repaginates the
// single logical stream from its packets. Packet bytes, order, the
// stream serial, BOS/EOS and every page granule position that the
// original pagination made observable are preserved: a packet that
// was the last to complete on its original page carries that page's
// granule, and repagination flushes a page when such a packet
// completes, so audio pages keep their exact granule positions.
// Unknown comment entries (including Opus METADATA_BLOCK_PICTURE)
// and the vendor string are preserved byte-exact. Multiplexed or
// chained streams, sequence gaps, bad page CRCs and truncated
// packets refuse rewrites by name; reads and preview are lenient
// and surface the first stream's tags.

const OGG_CRC_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut r = (i as u32) << 24;
        let mut bit = 0;
        while bit < 8 {
            r = if r & 0x8000_0000 != 0 {
                (r << 1) ^ 0x04C1_1DB7
            } else {
                r << 1
            };
            bit += 1;
        }
        table[i] = r;
        i += 1;
    }
    table
};

fn ogg_crc(data: &[u8]) -> u32 {
    let mut crc = 0u32;
    for &b in data {
        crc = (crc << 8) ^ OGG_CRC_TABLE[(((crc >> 24) as u8) ^ b) as usize];
    }
    crc
}

struct OggPacket {
    data: Vec<u8>,
    /// Granule of the page this packet last completed on, when the
    /// original pagination made it observable.
    granule: Option<i64>,
}

struct OggStream {
    serial: u32,
    codec: TagFormat,
    packets: Vec<OggPacket>,
    eos: bool,
}

fn ogg_codec(first_packet: &[u8]) -> Option<TagFormat> {
    if first_packet.starts_with(b"\x01vorbis") {
        Some(TagFormat::OggVorbis)
    } else if first_packet.starts_with(b"OpusHead") {
        Some(TagFormat::OggOpus)
    } else {
        None
    }
}

fn ogg_invalid(msg: &str) -> PropertiesError {
    PropertiesError::Invalid(msg.to_string())
}

/// Walk Ogg pages into packets. `strict` (rewrites) refuses bad
/// CRCs, sequence gaps, multiplexed/chained streams, inconsistent
/// continuation flags and truncated tails; lenient (read/preview)
/// stops at the first such boundary and returns the complete
/// packets of the first stream seen so far.
fn parse_ogg(data: &[u8], strict: bool) -> PropertiesResult<OggStream> {
    let mut pos = 0usize;
    let mut serial: Option<u32> = None;
    let mut expected_seq: u32 = 0;
    let mut packets: Vec<OggPacket> = Vec::new();
    let mut current: Vec<u8> = Vec::new();
    let mut in_packet = false;
    let mut eos = false;
    let mut first_page = true;
    while pos < data.len() {
        if eos {
            if strict {
                return Err(ogg_invalid(
                    "chained Ogg stream (data after end-of-stream page); refusing to rewrite",
                ));
            }
            break;
        }
        let header = match data.get(pos..pos + 27) {
            Some(h) if h.starts_with(b"OggS") => h,
            _ => {
                if strict || first_page {
                    return Err(ogg_invalid(
                        "truncated or non-Ogg page where an Ogg page was expected",
                    ));
                }
                break;
            }
        };
        let version = header[4];
        let flags = header[5];
        let granule = i64::from_le_bytes(header[6..14].try_into().unwrap());
        let page_serial = u32::from_le_bytes(header[14..18].try_into().unwrap());
        let seq = u32::from_le_bytes(header[18..22].try_into().unwrap());
        let stored_crc = u32::from_le_bytes(header[22..26].try_into().unwrap());
        let nseg = header[26] as usize;
        let seg_table = match data.get(pos + 27..pos + 27 + nseg) {
            Some(s) => s,
            None => {
                if strict || first_page {
                    return Err(ogg_invalid("truncated Ogg segment table"));
                }
                break;
            }
        };
        let payload_len: usize = seg_table.iter().map(|&s| s as usize).sum();
        let page_end = pos + 27 + nseg + payload_len;
        let page = match data.get(pos..page_end) {
            Some(p) => p,
            None => {
                if strict || first_page {
                    return Err(ogg_invalid("truncated Ogg page payload"));
                }
                break;
            }
        };
        if version != 0 {
            if strict || first_page {
                return Err(ogg_invalid("unsupported Ogg page version"));
            }
            break;
        }
        match serial {
            None => {
                if flags & 0x02 == 0 {
                    return Err(ogg_invalid(
                        "first Ogg page is not a beginning-of-stream page",
                    ));
                }
                if strict && seq != 0 {
                    return Err(ogg_invalid(
                        "Ogg stream does not start at page sequence 0; refusing to rewrite",
                    ));
                }
                serial = Some(page_serial);
                expected_seq = seq;
            }
            Some(s) if s != page_serial => {
                if strict {
                    return Err(ogg_invalid(
                        "multiplexed Ogg stream (multiple logical streams); refusing to rewrite",
                    ));
                }
                break;
            }
            _ => {}
        }
        if strict {
            if flags & 0x02 != 0 && !first_page {
                return Err(ogg_invalid(
                    "chained Ogg stream (second beginning-of-stream page); refusing to rewrite",
                ));
            }
            if seq != expected_seq {
                return Err(ogg_invalid(
                    "Ogg page sequence gap (missing pages); refusing to rewrite",
                ));
            }
            if (flags & 0x01 != 0) != in_packet {
                return Err(ogg_invalid(
                    "Ogg continuation flag disagrees with packet boundaries; refusing to rewrite",
                ));
            }
            let mut crc_input = page.to_vec();
            crc_input[22..26].copy_from_slice(&[0, 0, 0, 0]);
            if ogg_crc(&crc_input) != stored_crc {
                return Err(ogg_invalid(
                    "Ogg page CRC mismatch; refusing to rewrite a corrupt stream",
                ));
            }
        }
        expected_seq = seq.wrapping_add(1);
        let mut offset = pos + 27 + nseg;
        let mut last_completed: Option<usize> = None;
        for &seg in seg_table {
            current.extend_from_slice(&data[offset..offset + seg as usize]);
            offset += seg as usize;
            if seg < 255 {
                packets.push(OggPacket {
                    data: std::mem::take(&mut current),
                    granule: None,
                });
                last_completed = Some(packets.len() - 1);
                in_packet = false;
            } else {
                in_packet = true;
            }
        }
        if let (Some(idx), true) = (last_completed, granule != -1) {
            packets[idx].granule = Some(granule);
        }
        if flags & 0x04 != 0 {
            eos = true;
        }
        first_page = false;
        pos = page_end;
    }
    if strict && in_packet {
        return Err(ogg_invalid(
            "Ogg stream ends mid-packet; refusing to rewrite",
        ));
    }
    let first = packets
        .first()
        .ok_or_else(|| ogg_invalid("Ogg stream carries no complete packet"))?;
    let codec = ogg_codec(&first.data).ok_or_else(|| {
        PropertiesError::Unsupported(
            "Ogg codec is not Vorbis or Opus (Theora/FLAC-in-Ogg/Speex tags are not editable)"
                .to_string(),
        )
    })?;
    Ok(OggStream {
        serial: serial.unwrap_or(0),
        codec,
        packets,
        eos,
    })
}

/// Repaginate a parsed stream. See the section comment for the
/// granule-preservation rule.
fn write_ogg(stream: &OggStream) -> Vec<u8> {
    struct Page {
        segments: Vec<u8>,
        payload: Vec<u8>,
        granule: i64,
        continued: bool,
    }
    let mut pages: Vec<Page> = Vec::new();
    let mut cur = Page {
        segments: Vec::new(),
        payload: Vec::new(),
        granule: -1,
        continued: false,
    };
    for packet in &stream.packets {
        let mut offset = 0usize;
        loop {
            let remaining = packet.data.len() - offset;
            let seg = remaining.min(255);
            if cur.segments.len() == 255 {
                pages.push(std::mem::replace(
                    &mut cur,
                    Page {
                        segments: Vec::new(),
                        payload: Vec::new(),
                        granule: -1,
                        continued: true,
                    },
                ));
            }
            cur.segments.push(seg as u8);
            cur.payload
                .extend_from_slice(&packet.data[offset..offset + seg]);
            offset += seg;
            if seg < 255 {
                break;
            }
            if offset == packet.data.len() {
                // Packet length is a multiple of 255: a zero-length
                // segment terminates it.
                if cur.segments.len() == 255 {
                    pages.push(std::mem::replace(
                        &mut cur,
                        Page {
                            segments: Vec::new(),
                            payload: Vec::new(),
                            granule: -1,
                            continued: true,
                        },
                    ));
                }
                cur.segments.push(0);
                break;
            }
        }
        if let Some(granule) = packet.granule {
            cur.granule = granule;
            pages.push(std::mem::replace(
                &mut cur,
                Page {
                    segments: Vec::new(),
                    payload: Vec::new(),
                    granule: -1,
                    continued: false,
                },
            ));
        }
    }
    if !cur.segments.is_empty() {
        pages.push(cur);
    }
    let mut out = Vec::new();
    let last = pages.len().saturating_sub(1);
    for (i, page) in pages.iter().enumerate() {
        let mut flags = 0u8;
        if page.continued {
            flags |= 0x01;
        }
        if i == 0 {
            flags |= 0x02;
        }
        if stream.eos && i == last {
            flags |= 0x04;
        }
        let start = out.len();
        out.extend_from_slice(b"OggS");
        out.push(0);
        out.push(flags);
        out.extend_from_slice(&page.granule.to_le_bytes());
        out.extend_from_slice(&stream.serial.to_le_bytes());
        out.extend_from_slice(&(i as u32).to_le_bytes());
        out.extend_from_slice(&[0, 0, 0, 0]); // CRC placeholder
        out.push(page.segments.len() as u8);
        out.extend_from_slice(&page.segments);
        out.extend_from_slice(&page.payload);
        let crc = ogg_crc(&out[start..]);
        out[start + 22..start + 26].copy_from_slice(&crc.to_le_bytes());
    }
    out
}

/// Split the comment packet into (vendor, raw entries, trailing
/// padding). Entries stay raw so unknown keys survive byte-exact.
fn ogg_comment_parts(
    codec: TagFormat,
    packet: &[u8],
) -> PropertiesResult<(Vec<u8>, Vec<Vec<u8>>, Vec<u8>)> {
    let body: &[u8] = match codec {
        TagFormat::OggVorbis => {
            if !packet.starts_with(b"\x03vorbis") {
                return Err(ogg_invalid(
                    "second Vorbis packet is not the comment header",
                ));
            }
            match packet.last() {
                Some(&1) => &packet[7..packet.len() - 1],
                _ => return Err(ogg_invalid("Vorbis comment header lacks its framing bit")),
            }
        }
        TagFormat::OggOpus => {
            if !packet.starts_with(b"OpusTags") {
                return Err(ogg_invalid("second Opus packet is not OpusTags"));
            }
            &packet[8..]
        }
        _ => return Err(ogg_invalid("not an Ogg comment packet")),
    };
    let le32 = |off: usize| -> PropertiesResult<usize> {
        let s = body
            .get(off..off + 4)
            .ok_or_else(|| ogg_invalid("truncated Ogg comment header"))?;
        Ok(u32::from_le_bytes(s.try_into().unwrap()) as usize)
    };
    let vendor_len = le32(0)?;
    let vendor = body
        .get(4..4 + vendor_len)
        .ok_or_else(|| ogg_invalid("truncated Ogg comment vendor"))?
        .to_vec();
    let mut pos = 4 + vendor_len;
    let count = le32(pos)?;
    pos += 4;
    if count > 100_000 {
        return Err(ogg_invalid("implausible Ogg comment count"));
    }
    let mut entries = Vec::new();
    for _ in 0..count {
        let len = le32(pos)?;
        pos += 4;
        let raw = body
            .get(pos..pos + len)
            .ok_or_else(|| ogg_invalid("truncated Ogg comment entry"))?;
        entries.push(raw.to_vec());
        pos += len;
    }
    // OpusTags may carry trailing padding for in-place edits; keep
    // it. Vorbis has no such allowance, but preserving trailing
    // bytes is safer than refusing a readable stream.
    let trailing = body[pos..].to_vec();
    Ok((vendor, entries, trailing))
}

fn build_ogg_comment(
    codec: TagFormat,
    vendor: &[u8],
    entries: &[Vec<u8>],
    trailing: &[u8],
) -> Vec<u8> {
    let mut out = Vec::new();
    match codec {
        TagFormat::OggVorbis => out.extend_from_slice(b"\x03vorbis"),
        _ => out.extend_from_slice(b"OpusTags"),
    }
    out.extend_from_slice(&(vendor.len() as u32).to_le_bytes());
    out.extend_from_slice(vendor);
    out.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    for entry in entries {
        out.extend_from_slice(&(entry.len() as u32).to_le_bytes());
        out.extend_from_slice(entry);
    }
    out.extend_from_slice(trailing);
    if codec == TagFormat::OggVorbis {
        out.push(1); // framing bit
    }
    out
}

fn ogg_entry_field(raw: &[u8]) -> Option<TagField> {
    let eq = raw.iter().position(|&b| b == b'=')?;
    let key = std::str::from_utf8(&raw[..eq]).ok()?;
    TagField::from_vorbis_key(key)
}

fn ogg_fields_from_entries(entries: &[Vec<u8>]) -> Vec<(TagField, String)> {
    let mut fields: Vec<(TagField, String)> = Vec::new();
    for raw in entries {
        if let Some(field) = ogg_entry_field(raw) {
            let eq = raw.iter().position(|&b| b == b'=').unwrap();
            let value = String::from_utf8_lossy(&raw[eq + 1..]).into_owned();
            if !value.trim().is_empty() && !fields.iter().any(|(f, _)| *f == field) {
                fields.push((field, value));
            }
        }
    }
    fields
}

fn read_ogg_tags(data: &[u8]) -> PropertiesResult<TagSet> {
    let stream = parse_ogg(data, false)?;
    let packet = stream
        .packets
        .get(1)
        .ok_or_else(|| ogg_invalid("Ogg stream has no comment header packet"))?;
    let (_, entries, _) = ogg_comment_parts(stream.codec, &packet.data)?;
    Ok(TagSet {
        format: stream.codec,
        fields: ogg_fields_from_entries(&entries),
    })
}

/// Lenient comment fields for the preview pane: complete packets
/// from a bounded head scan only, never an error.
pub(crate) fn ogg_comment_fields(data: &[u8]) -> Vec<(TagField, String)> {
    let head = &data[..data.len().min(2 * 1024 * 1024)];
    let Ok(stream) = parse_ogg(head, false) else {
        return Vec::new();
    };
    let Some(packet) = stream.packets.get(1) else {
        return Vec::new();
    };
    match ogg_comment_parts(stream.codec, &packet.data) {
        Ok((_, entries, _)) => ogg_fields_from_entries(&entries),
        Err(_) => Vec::new(),
    }
}

fn edit_ogg(data: &[u8], edits: &[TagEdit]) -> PropertiesResult<Vec<u8>> {
    let mut stream = parse_ogg(data, true)?;
    if stream.packets.len() < 2 {
        return Err(ogg_invalid("Ogg stream has no comment header packet"));
    }
    let (vendor, mut entries, trailing) = ogg_comment_parts(stream.codec, &stream.packets[1].data)?;
    for edit in edits {
        entries.retain(|raw| ogg_entry_field(raw) != Some(edit.field));
        if let Some(value) = &edit.value {
            entries.push(format!("{}={value}", edit.field.vorbis_key()).into_bytes());
        }
    }
    stream.packets[1].data = build_ogg_comment(stream.codec, &vendor, &entries, &trailing);
    Ok(write_ogg(&stream))
}

fn strip_ogg(
    data: &[u8],
    options: StripOptions,
    removed: &mut Vec<String>,
) -> PropertiesResult<Vec<u8>> {
    if !options.all_tags && !options.comments {
        // EXIF does not live in an Ogg comment; honest no-op.
        return Ok(data.to_vec());
    }
    let mut stream = parse_ogg(data, true)?;
    if stream.packets.len() < 2 {
        return Err(ogg_invalid("Ogg stream has no comment header packet"));
    }
    let (vendor, entries, trailing) = ogg_comment_parts(stream.codec, &stream.packets[1].data)?;
    let kept: Vec<Vec<u8>> = if options.all_tags {
        if !entries.is_empty() {
            removed.push(format!(
                "{} comment entries ({})",
                stream.codec.label(),
                entries.len()
            ));
        }
        Vec::new()
    } else {
        let kept: Vec<Vec<u8>> = entries
            .iter()
            .filter(|raw| ogg_entry_field(raw) != Some(TagField::Comment))
            .cloned()
            .collect();
        if kept.len() != entries.len() {
            removed.push(format!("{} COMMENT", stream.codec.label()));
        }
        kept
    };
    if kept.len() == entries.len() && !options.all_tags {
        return Ok(data.to_vec());
    }
    stream.packets[1].data = build_ogg_comment(stream.codec, &vendor, &kept, &trailing);
    Ok(write_ogg(&stream))
}

// --- PNG -------------------------------------------------------------------

struct PngChunk {
    chunk_type: [u8; 4],
    body: Vec<u8>,
}

fn parse_png_chunks(data: &[u8]) -> PropertiesResult<Vec<PngChunk>> {
    if !data.starts_with(b"\x89PNG\r\n\x1a\n") {
        return Err(PropertiesError::Invalid("not a PNG image".to_string()));
    }
    let mut chunks = Vec::new();
    let mut pos = 8usize;
    loop {
        let header = data
            .get(pos..pos + 8)
            .ok_or_else(|| PropertiesError::Invalid("truncated PNG chunk".to_string()))?;
        let len = u32::from_be_bytes(header[..4].try_into().unwrap()) as usize;
        let chunk_type: [u8; 4] = header[4..8].try_into().unwrap();
        let body = data
            .get(pos + 8..pos + 8 + len)
            .ok_or_else(|| PropertiesError::Invalid("truncated PNG chunk body".to_string()))?;
        let crc_bytes = data
            .get(pos + 8 + len..pos + 12 + len)
            .ok_or_else(|| PropertiesError::Invalid("truncated PNG CRC".to_string()))?;
        let stored_crc = u32::from_be_bytes(crc_bytes.try_into().unwrap());
        let mut crc_input = Vec::with_capacity(4 + len);
        crc_input.extend_from_slice(&chunk_type);
        crc_input.extend_from_slice(body);
        if crate::archive::crc32(&crc_input) != stored_crc {
            return Err(PropertiesError::Invalid(format!(
                "PNG chunk {} has a bad CRC; refusing to rewrite",
                String::from_utf8_lossy(&chunk_type)
            )));
        }
        let is_iend = &chunk_type == b"IEND";
        chunks.push(PngChunk {
            chunk_type,
            body: body.to_vec(),
        });
        pos += 12 + len;
        if is_iend {
            break;
        }
        if chunks.len() > 100_000 {
            return Err(PropertiesError::Invalid(
                "implausible PNG chunk count".to_string(),
            ));
        }
    }
    if chunks.first().map(|c| &c.chunk_type) != Some(b"IHDR") {
        return Err(PropertiesError::Invalid(
            "PNG does not start with IHDR".to_string(),
        ));
    }
    Ok(chunks)
}

fn write_png(chunks: &[PngChunk]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    for chunk in chunks {
        out.extend_from_slice(&(chunk.body.len() as u32).to_be_bytes());
        out.extend_from_slice(&chunk.chunk_type);
        out.extend_from_slice(&chunk.body);
        let mut crc_input = Vec::with_capacity(4 + chunk.body.len());
        crc_input.extend_from_slice(&chunk.chunk_type);
        crc_input.extend_from_slice(&chunk.body);
        out.extend_from_slice(&crate::archive::crc32(&crc_input).to_be_bytes());
    }
    out
}

/// (keyword, value) of a text chunk, if it is one and decodes.
fn png_text_entry(chunk: &PngChunk) -> Option<(String, String)> {
    if !matches!(&chunk.chunk_type, b"tEXt" | b"iTXt" | b"zTXt") {
        return None;
    }
    let body = &chunk.body;
    let nul = body.iter().position(|&b| b == 0)?;
    let keyword = String::from_utf8_lossy(&body[..nul]).into_owned();
    let value = match &chunk.chunk_type {
        b"tEXt" => body[nul + 1..].iter().map(|&b| b as char).collect(),
        b"zTXt" => {
            // keyword\0 compression-method(0=deflate) compressed text
            let compressed = body.get(nul + 2..)?;
            let raw = crate::archive::inflate(compressed).ok()?;
            raw.iter().map(|&b| b as char).collect()
        }
        b"iTXt" => {
            // keyword\0 compflag compmethod language\0 translated\0 text
            let mut rest = body.get(nul + 1..)?;
            let comp_flag = *rest.first()?;
            rest = rest.get(2..)?; // flag + method
            let lang_end = rest.iter().position(|&b| b == 0)?;
            rest = rest.get(lang_end + 1..)?;
            let trans_end = rest.iter().position(|&b| b == 0)?;
            let text = rest.get(trans_end + 1..)?;
            if comp_flag == 1 {
                let raw = crate::archive::inflate(text).ok()?;
                String::from_utf8_lossy(&raw).into_owned()
            } else {
                String::from_utf8_lossy(text).into_owned()
            }
        }
        _ => return None,
    };
    Some((keyword, value.trim().to_string()))
}

fn build_itxt(keyword: &str, value: &str) -> PngChunk {
    let mut body = Vec::new();
    body.extend_from_slice(keyword.as_bytes());
    body.push(0);
    body.push(0); // not compressed
    body.push(0); // compression method
    body.push(0); // empty language tag
    body.push(0); // empty translated keyword
    body.extend_from_slice(value.as_bytes());
    PngChunk {
        chunk_type: *b"iTXt",
        body,
    }
}

fn edit_png(data: &[u8], edits: &[TagEdit]) -> PropertiesResult<Vec<u8>> {
    let mut chunks = parse_png_chunks(data)?;
    for edit in edits {
        let keyword = edit.field.png_keyword();
        chunks.retain(|chunk| match png_text_entry(chunk) {
            Some((k, _)) => TagField::from_png_keyword(&k) != Some(edit.field),
            None => true,
        });
        if let Some(value) = &edit.value {
            let insert_at = chunks
                .iter()
                .position(|c| &c.chunk_type == b"IDAT")
                .unwrap_or(chunks.len().saturating_sub(1));
            chunks.insert(insert_at, build_itxt(keyword, value));
        }
    }
    Ok(write_png(&chunks))
}

fn read_png_tags(data: &[u8]) -> PropertiesResult<TagSet> {
    let chunks = parse_png_chunks(data)?;
    let mut fields: Vec<(TagField, String)> = Vec::new();
    for chunk in &chunks {
        if let Some((keyword, value)) = png_text_entry(chunk) {
            if let Some(field) = TagField::from_png_keyword(&keyword) {
                if !value.is_empty() && !fields.iter().any(|(f, _)| *f == field) {
                    fields.push((field, value));
                }
            }
        }
    }
    Ok(TagSet {
        format: TagFormat::Png,
        fields,
    })
}

// --- JPEG ------------------------------------------------------------------

struct JpegSegment {
    marker: u8,
    /// Segment payload (without marker/length); empty for
    /// standalone markers. `None` marks the SOS tail (scan data
    /// through EOF, kept verbatim).
    body: Option<Vec<u8>>,
}

fn parse_jpeg_segments(data: &[u8]) -> PropertiesResult<Vec<JpegSegment>> {
    if !data.starts_with(&[0xFF, 0xD8]) {
        return Err(PropertiesError::Invalid("not a JPEG image".to_string()));
    }
    let mut segments = Vec::new();
    let mut pos = 2usize;
    loop {
        // Find marker prefix, skipping fill 0xFF bytes.
        if data.get(pos) != Some(&0xFF) {
            return Err(PropertiesError::Invalid(format!(
                "corrupt JPEG: expected marker at offset {pos}"
            )));
        }
        while data.get(pos) == Some(&0xFF) && data.get(pos + 1) == Some(&0xFF) {
            pos += 1;
        }
        let marker = *data
            .get(pos + 1)
            .ok_or_else(|| PropertiesError::Invalid("truncated JPEG marker".to_string()))?;
        if marker == 0xDA {
            // SOS: header + entropy-coded data + EOI, verbatim tail.
            segments.push(JpegSegment { marker, body: None });
            // Stash the tail offset in a trailing pseudo-segment is
            // unnecessary: caller keeps `data[pos..]` via tail fn.
            segments.push(JpegSegment {
                marker: 0,
                body: Some(data[pos..].to_vec()),
            });
            return Ok(segments);
        }
        if marker == 0xD9 {
            segments.push(JpegSegment {
                marker,
                body: Some(Vec::new()),
            });
            return Ok(segments);
        }
        if (0xD0..=0xD7).contains(&marker) || marker == 0x01 {
            segments.push(JpegSegment {
                marker,
                body: Some(Vec::new()),
            });
            pos += 2;
            continue;
        }
        let len_bytes = data
            .get(pos + 2..pos + 4)
            .ok_or_else(|| PropertiesError::Invalid("truncated JPEG segment".to_string()))?;
        let len = u16::from_be_bytes(len_bytes.try_into().unwrap()) as usize;
        if len < 2 {
            return Err(PropertiesError::Invalid(
                "corrupt JPEG segment length".to_string(),
            ));
        }
        let body = data
            .get(pos + 4..pos + 2 + len)
            .ok_or_else(|| PropertiesError::Invalid("truncated JPEG segment body".to_string()))?
            .to_vec();
        segments.push(JpegSegment {
            marker,
            body: Some(body),
        });
        pos += 2 + len;
        if segments.len() > 4096 {
            return Err(PropertiesError::Invalid(
                "implausible JPEG segment count".to_string(),
            ));
        }
    }
}

fn write_jpeg(segments: &[JpegSegment]) -> Vec<u8> {
    let mut out = vec![0xFF, 0xD8];
    for seg in segments {
        match (&seg.body, seg.marker) {
            (None, _) => {} // SOS marker itself is in the tail
            (Some(tail), 0) => out.extend_from_slice(tail),
            (Some(body), marker) => {
                out.push(0xFF);
                out.push(marker);
                if !body.is_empty() || !(0xD0..=0xD9).contains(&marker) && marker != 0x01 {
                    out.extend_from_slice(&((body.len() + 2) as u16).to_be_bytes());
                    out.extend_from_slice(body);
                }
            }
        }
    }
    out
}

// --- JPEG EXIF (APP1 TIFF) -------------------------------------------------
//
// Details-tab fields with a real EXIF home: Title (`XPTitle`
// 0x9C9B, legacy `ImageDescription` 0x010E), Artist (`XPAuthor`
// 0x9C9D, legacy `Artist` 0x013B), Year (`DateTimeOriginal`
// 0x9003 in the Exif IFD; `CreateDate` 0x9004 is read as a
// fallback and removed with it — IFD0 `DateTime` is a
// modification stamp, not a capture year, so it is neither read
// nor written as Year), and Comment (`XPComment` 0x9C9C,
// `UserComment` 0x9286 read fallback, COM segment kept in sync).
// Album/Track/Genre/Composer have no EXIF equivalent and are
// refused per-file, never mapped onto keywords or other tags.
//
// Editing rebuilds the TIFF directory graph (IFD0 chain, Exif /
// GPS / Interop sub-IFDs, `SubIFDs`, thumbnail and strip/tile
// blobs) with recomputed offsets; every unmanaged entry value is
// copied byte-exact. Shapes that cannot be preserved honestly —
// BigTIFF, MakerNote (internal offsets), unknown field types,
// pointer/blob tags without their counts, cycles or shared IFDs,
// duplicate EXIF APP1 segments, a rebuilt segment past the JPEG
// APP1 size limit — are refused before anything is written. A
// corrupt EXIF segment does not block a Comment-only edit (COM
// still updates, the segment is left untouched) and reads fall
// back to COM, matching the pre-EXIF behaviour.

const EXIF_TAG_IMAGE_DESCRIPTION: u16 = 0x010E;
const EXIF_TAG_ARTIST: u16 = 0x013B;
const EXIF_TAG_XP_TITLE: u16 = 0x9C9B;
const EXIF_TAG_XP_COMMENT: u16 = 0x9C9C;
const EXIF_TAG_XP_AUTHOR: u16 = 0x9C9D;
const EXIF_TAG_DATE_TIME_ORIGINAL: u16 = 0x9003;
const EXIF_TAG_CREATE_DATE: u16 = 0x9004;
const EXIF_TAG_USER_COMMENT: u16 = 0x9286;
const EXIF_TAG_EXIF_IFD: u16 = 0x8769;
/// Largest EXIF TIFF payload that fits a JPEG APP1 segment
/// (64 KiB length field minus length bytes and `Exif\0\0`).
const MAX_EXIF_TIFF_BYTES: usize = 65_533 - 6;

fn tiff_type_size(ty: u16) -> Option<usize> {
    match ty {
        1 | 2 | 6 | 7 => Some(1), // BYTE ASCII SBYTE UNDEFINED
        3 | 8 => Some(2),         // SHORT SSHORT
        4 | 9 | 11 => Some(4),    // LONG SLONG FLOAT
        5 | 10 | 12 => Some(8),   // RATIONAL SRATIONAL DOUBLE
        13 => Some(4),            // IFD
        _ => None,
    }
}

fn tiff_u16(data: &[u8], off: usize, little: bool) -> Option<u16> {
    let b = data.get(off..off + 2)?;
    Some(if little {
        u16::from_le_bytes([b[0], b[1]])
    } else {
        u16::from_be_bytes([b[0], b[1]])
    })
}

fn tiff_u32(data: &[u8], off: usize, little: bool) -> Option<u32> {
    let b = data.get(off..off + 4)?;
    Some(if little {
        u32::from_le_bytes([b[0], b[1], b[2], b[3]])
    } else {
        u32::from_be_bytes([b[0], b[1], b[2], b[3]])
    })
}

fn tiff_put_u16(out: &mut [u8], off: usize, v: u16, little: bool) {
    let b = if little {
        v.to_le_bytes()
    } else {
        v.to_be_bytes()
    };
    out[off..off + 2].copy_from_slice(&b);
}

fn tiff_put_u32(out: &mut [u8], off: usize, v: u32, little: bool) {
    let b = if little {
        v.to_le_bytes()
    } else {
        v.to_be_bytes()
    };
    out[off..off + 4].copy_from_slice(&b);
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TiffData {
    /// Raw value bytes (`count * type_size` long), copied verbatim.
    Value(Vec<u8>),
    /// Sub-IFD pointer(s): indices into `TiffDoc::ifds`.
    Pointers(Vec<usize>),
    /// Offset-to-blob entry (thumbnail / strips / tiles): the
    /// blob bytes, relocated on write. The paired byte-count
    /// entry stays a plain `Value`.
    Blobs(Vec<Vec<u8>>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TiffEntry {
    tag: u16,
    ty: u16,
    count: u32,
    data: TiffData,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct TiffIfd {
    entries: Vec<TiffEntry>,
    next: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TiffDoc {
    little: bool,
    /// `ifds[0]` is IFD0; sub-IFDs and chain IFDs follow.
    ifds: Vec<TiffIfd>,
}

impl TiffDoc {
    fn exif_ifd_index(&self) -> Option<usize> {
        self.ifds.first()?.entries.iter().find_map(|e| {
            if e.tag == EXIF_TAG_EXIF_IFD {
                if let TiffData::Pointers(targets) = &e.data {
                    return targets.first().copied();
                }
            }
            None
        })
    }

    fn ensure_exif_ifd(&mut self) -> usize {
        if let Some(idx) = self.exif_ifd_index() {
            return idx;
        }
        self.ifds.push(TiffIfd::default());
        let idx = self.ifds.len() - 1;
        tiff_set_entry(
            &mut self.ifds[0],
            TiffEntry {
                tag: EXIF_TAG_EXIF_IFD,
                ty: 4,
                count: 1,
                data: TiffData::Pointers(vec![idx]),
            },
        );
        idx
    }
}

fn tiff_entry<'a>(ifd: &'a TiffIfd, tag: u16) -> Option<&'a TiffEntry> {
    ifd.entries.iter().find(|e| e.tag == tag)
}

fn tiff_set_entry(ifd: &mut TiffIfd, entry: TiffEntry) {
    ifd.entries.retain(|e| e.tag != entry.tag);
    ifd.entries.push(entry);
}

fn tiff_remove_entry(ifd: &mut TiffIfd, tag: u16) {
    ifd.entries.retain(|e| e.tag != tag);
}

struct TiffParser<'a> {
    data: &'a [u8],
    little: bool,
    visited: Vec<usize>,
    ifds: Vec<TiffIfd>,
}

impl TiffParser<'_> {
    fn invalid(&self, what: &str) -> PropertiesError {
        PropertiesError::Invalid(format!("corrupt EXIF: {what}"))
    }

    /// Decode a SHORT/LONG entry's raw bytes into integers.
    fn decode_ints(&self, ty: u16, bytes: &[u8]) -> PropertiesResult<Vec<u64>> {
        let mut out = Vec::new();
        match ty {
            3 => {
                for pair in bytes.chunks_exact(2) {
                    out.push(if self.little {
                        u16::from_le_bytes([pair[0], pair[1]]) as u64
                    } else {
                        u16::from_be_bytes([pair[0], pair[1]]) as u64
                    });
                }
            }
            4 => {
                for quad in bytes.chunks_exact(4) {
                    out.push(if self.little {
                        u32::from_le_bytes([quad[0], quad[1], quad[2], quad[3]]) as u64
                    } else {
                        u32::from_be_bytes([quad[0], quad[1], quad[2], quad[3]]) as u64
                    });
                }
            }
            _ => {
                return Err(self.invalid("offset entry is not SHORT/LONG"));
            }
        }
        Ok(out)
    }

    /// Parse one IFD plus its sub-IFDs; returns (index, next offset).
    fn parse_ifd(&mut self, offset: usize, depth: usize) -> PropertiesResult<(usize, usize)> {
        if depth > 8 {
            return Err(self.invalid("sub-IFD nesting too deep"));
        }
        if offset < 8 || offset >= self.data.len() {
            return Err(self.invalid("IFD offset out of bounds"));
        }
        if self.visited.contains(&offset) {
            return Err(self.invalid("IFD cycle or shared IFD"));
        }
        if self.ifds.len() >= 32 {
            return Err(self.invalid("too many IFDs"));
        }
        self.visited.push(offset);
        let count = tiff_u16(self.data, offset, self.little)
            .ok_or_else(|| self.invalid("truncated IFD"))? as usize;
        if count > 1024 {
            return Err(self.invalid("implausible IFD entry count"));
        }
        let entries_at = offset + 2;
        let next_at = entries_at + count * 12;
        let next_offset = tiff_u32(self.data, next_at, self.little)
            .ok_or_else(|| self.invalid("truncated IFD"))? as usize;

        // Raw entries with resolved value bytes first, so blob
        // pairs can find their byte-count entry in any order.
        struct Raw {
            tag: u16,
            ty: u16,
            count: u32,
            bytes: Vec<u8>,
        }
        let mut raw: Vec<Raw> = Vec::with_capacity(count);
        for i in 0..count {
            let at = entries_at + i * 12;
            let tag = tiff_u16(self.data, at, self.little).unwrap();
            let ty = tiff_u16(self.data, at + 2, self.little).unwrap();
            let n = tiff_u32(self.data, at + 4, self.little).unwrap();
            if tag == 0x927C {
                return Err(PropertiesError::Unsupported(
                    "JPEG EXIF MakerNote (internal offsets cannot be preserved); \
                     refusing to rewrite EXIF"
                        .to_string(),
                ));
            }
            let unit = tiff_type_size(ty).ok_or_else(|| {
                PropertiesError::Unsupported(format!(
                    "JPEG EXIF field type {ty} (tag 0x{tag:04X}); refusing to rewrite EXIF"
                ))
            })?;
            let total = (n as usize)
                .checked_mul(unit)
                .filter(|t| *t <= self.data.len())
                .ok_or_else(|| self.invalid("entry value size out of bounds"))?;
            let bytes = if total <= 4 {
                self.data[at + 8..at + 8 + total].to_vec()
            } else {
                let value_at = tiff_u32(self.data, at + 8, self.little).unwrap() as usize;
                if value_at < 8 {
                    return Err(self.invalid("entry value offset inside TIFF header"));
                }
                self.data
                    .get(value_at..value_at + total)
                    .ok_or_else(|| self.invalid("entry value out of bounds"))?
                    .to_vec()
            };
            raw.push(Raw {
                tag,
                ty,
                count: n,
                bytes,
            });
        }

        // Reserve this IFD's slot before recursing into sub-IFDs.
        self.ifds.push(TiffIfd::default());
        let index = self.ifds.len() - 1;

        const POINTER_TAGS: [u16; 4] = [0x8769, 0x8825, 0xA005, 0x014A];
        const BLOB_PAIRS: [(u16, u16); 3] = [(0x0201, 0x0202), (0x0111, 0x0117), (0x0144, 0x0145)];
        let mut entries: Vec<TiffEntry> = Vec::with_capacity(count);
        let mut seen_structural: Vec<u16> = Vec::new();
        for entry in &raw {
            if POINTER_TAGS.contains(&entry.tag)
                || BLOB_PAIRS.iter().any(|(off_tag, _)| *off_tag == entry.tag)
            {
                if seen_structural.contains(&entry.tag) {
                    return Err(self.invalid("duplicate pointer/blob entry"));
                }
                seen_structural.push(entry.tag);
            }
            if POINTER_TAGS.contains(&entry.tag) {
                if entry.ty != 4 {
                    return Err(self.invalid("sub-IFD pointer is not LONG"));
                }
                let offsets = self.decode_ints(entry.ty, &entry.bytes)?;
                if entry.tag != 0x014A && offsets.len() != 1 {
                    return Err(self.invalid("sub-IFD pointer count is not 1"));
                }
                let mut targets = Vec::new();
                for off in offsets {
                    if off == 0 {
                        continue; // zero pointer: no sub-IFD
                    }
                    let (target, chain_next) = self.parse_ifd(off as usize, depth + 1)?;
                    targets.push(target);
                    // A sub-IFD with a chain: keep following it.
                    let mut prev = target;
                    let mut next = chain_next;
                    while next != 0 {
                        let (chained, following) = self.parse_ifd(next, depth + 1)?;
                        self.ifds[prev].next = Some(chained);
                        prev = chained;
                        next = following;
                    }
                }
                if !targets.is_empty() {
                    entries.push(TiffEntry {
                        tag: entry.tag,
                        ty: 4,
                        count: targets.len() as u32,
                        data: TiffData::Pointers(targets),
                    });
                }
            } else if let Some((_, counts_tag)) =
                BLOB_PAIRS.iter().find(|(off_tag, _)| *off_tag == entry.tag)
            {
                let counts_entry = raw
                    .iter()
                    .find(|r| r.tag == *counts_tag)
                    .ok_or_else(|| self.invalid("blob offsets without byte counts"))?;
                let offsets = self.decode_ints(entry.ty, &entry.bytes)?;
                let sizes = self.decode_ints(counts_entry.ty, &counts_entry.bytes)?;
                if offsets.len() != sizes.len() || offsets.is_empty() {
                    return Err(self.invalid("blob offset/count mismatch"));
                }
                let mut blobs = Vec::with_capacity(offsets.len());
                for (off, size) in offsets.iter().zip(&sizes) {
                    let (off, size) = (*off as usize, *size as usize);
                    if off < 8 {
                        return Err(self.invalid("blob offset inside TIFF header"));
                    }
                    let blob = self
                        .data
                        .get(off..off + size)
                        .ok_or_else(|| self.invalid("blob out of bounds"))?;
                    blobs.push(blob.to_vec());
                }
                entries.push(TiffEntry {
                    tag: entry.tag,
                    ty: entry.ty,
                    count: blobs.len() as u32,
                    data: TiffData::Blobs(blobs),
                });
            } else {
                entries.push(TiffEntry {
                    tag: entry.tag,
                    ty: entry.ty,
                    count: entry.count,
                    data: TiffData::Value(entry.bytes.clone()),
                });
            }
        }
        self.ifds[index].entries = entries;
        Ok((index, next_offset))
    }

    fn parse_chain(&mut self, mut offset: usize) -> PropertiesResult<usize> {
        let (first, mut next) = self.parse_ifd(offset, 0)?;
        let mut prev = first;
        while next != 0 {
            offset = next;
            let (chained, following) = self.parse_ifd(offset, 0)?;
            self.ifds[prev].next = Some(chained);
            prev = chained;
            next = following;
        }
        Ok(first)
    }
}

fn parse_tiff(data: &[u8]) -> PropertiesResult<TiffDoc> {
    if data.len() < 8 {
        return Err(PropertiesError::Invalid(
            "corrupt EXIF: truncated TIFF header".to_string(),
        ));
    }
    let little = match &data[0..2] {
        b"II" => true,
        b"MM" => false,
        _ => {
            return Err(PropertiesError::Invalid(
                "corrupt EXIF: bad TIFF byte order".to_string(),
            ))
        }
    };
    match tiff_u16(data, 2, little) {
        Some(42) => {}
        Some(43) => {
            return Err(PropertiesError::Unsupported(
                "BigTIFF EXIF; refusing to rewrite EXIF".to_string(),
            ))
        }
        _ => {
            return Err(PropertiesError::Invalid(
                "corrupt EXIF: bad TIFF magic".to_string(),
            ))
        }
    }
    let ifd0_at = tiff_u32(data, 4, little).unwrap() as usize;
    if ifd0_at == 0 {
        return Ok(TiffDoc {
            little,
            ifds: vec![TiffIfd::default()],
        });
    }
    let mut parser = TiffParser {
        data,
        little,
        visited: Vec::new(),
        ifds: Vec::new(),
    };
    parser.parse_chain(ifd0_at)?;
    Ok(TiffDoc {
        little,
        ifds: parser.ifds,
    })
}

fn serialize_tiff(doc: &TiffDoc) -> PropertiesResult<Vec<u8>> {
    let little = doc.little;
    // Entries sorted by tag (TIFF order), stable for duplicates.
    let mut ifds: Vec<TiffIfd> = doc.ifds.clone();
    for ifd in &mut ifds {
        ifd.entries.sort_by_key(|e| e.tag);
    }
    let align = |off: usize| off + (off % 2);
    let encoded_len = |entry: &TiffEntry| -> usize {
        match &entry.data {
            TiffData::Value(bytes) => bytes.len(),
            TiffData::Pointers(targets) => targets.len() * 4,
            TiffData::Blobs(blobs) => blobs.len() * tiff_type_size(entry.ty).unwrap_or(4),
        }
    };
    // Layout: header, then each IFD followed by its external
    // value data and blobs, all word-aligned.
    let mut ifd_offsets: Vec<usize> = Vec::with_capacity(ifds.len());
    let mut data_offsets: Vec<Vec<Option<usize>>> = Vec::with_capacity(ifds.len());
    let mut blob_offsets: Vec<Vec<Vec<usize>>> = Vec::with_capacity(ifds.len());
    let mut offset = 8usize;
    for ifd in &ifds {
        offset = align(offset);
        ifd_offsets.push(offset);
        offset += 2 + ifd.entries.len() * 12 + 4;
        let mut entry_data = Vec::with_capacity(ifd.entries.len());
        let mut entry_blobs = Vec::with_capacity(ifd.entries.len());
        for entry in &ifd.entries {
            if encoded_len(entry) > 4 {
                offset = align(offset);
                entry_data.push(Some(offset));
                offset += encoded_len(entry);
            } else {
                entry_data.push(None);
            }
            let mut blobs_at = Vec::new();
            if let TiffData::Blobs(blobs) = &entry.data {
                for blob in blobs {
                    offset = align(offset);
                    blobs_at.push(offset);
                    offset += blob.len();
                }
            }
            entry_blobs.push(blobs_at);
        }
        data_offsets.push(entry_data);
        blob_offsets.push(entry_blobs);
    }
    if offset > MAX_EXIF_TIFF_BYTES {
        return Err(PropertiesError::Unsupported(format!(
            "JPEG EXIF would grow to {offset} bytes, past the APP1 segment limit"
        )));
    }
    let mut out = vec![0u8; offset];
    out[0..2].copy_from_slice(if little { b"II" } else { b"MM" });
    tiff_put_u16(&mut out, 2, 42, little);
    tiff_put_u32(&mut out, 4, ifd_offsets[0] as u32, little);
    for (i, ifd) in ifds.iter().enumerate() {
        let at = ifd_offsets[i];
        tiff_put_u16(&mut out, at, ifd.entries.len() as u16, little);
        for (j, entry) in ifd.entries.iter().enumerate() {
            let entry_at = at + 2 + j * 12;
            let count = match &entry.data {
                TiffData::Value(bytes) => {
                    (bytes.len() / tiff_type_size(entry.ty).unwrap_or(1)) as u32
                }
                TiffData::Pointers(targets) => targets.len() as u32,
                TiffData::Blobs(blobs) => blobs.len() as u32,
            };
            tiff_put_u16(&mut out, entry_at, entry.tag, little);
            tiff_put_u16(&mut out, entry_at + 2, entry.ty, little);
            tiff_put_u32(&mut out, entry_at + 4, count, little);
            // Encoded value bytes (offsets resolved).
            let mut encoded: Vec<u8> = Vec::with_capacity(encoded_len(entry));
            match &entry.data {
                TiffData::Value(bytes) => encoded.extend_from_slice(bytes),
                TiffData::Pointers(targets) => {
                    for target in targets {
                        let v = ifd_offsets[*target] as u32;
                        encoded.extend_from_slice(&if little {
                            v.to_le_bytes()
                        } else {
                            v.to_be_bytes()
                        });
                    }
                }
                TiffData::Blobs(_) => {
                    for blob_at in &blob_offsets[i][j] {
                        if entry.ty == 3 {
                            let v = *blob_at as u16;
                            encoded.extend_from_slice(&if little {
                                v.to_le_bytes()
                            } else {
                                v.to_be_bytes()
                            });
                        } else {
                            let v = *blob_at as u32;
                            encoded.extend_from_slice(&if little {
                                v.to_le_bytes()
                            } else {
                                v.to_be_bytes()
                            });
                        }
                    }
                }
            }
            match data_offsets[i][j] {
                None => {
                    out[entry_at + 8..entry_at + 8 + encoded.len()].copy_from_slice(&encoded);
                }
                Some(data_at) => {
                    tiff_put_u32(&mut out, entry_at + 8, data_at as u32, little);
                    out[data_at..data_at + encoded.len()].copy_from_slice(&encoded);
                }
            }
            if let TiffData::Blobs(blobs) = &entry.data {
                for (blob, blob_at) in blobs.iter().zip(&blob_offsets[i][j]) {
                    out[*blob_at..*blob_at + blob.len()].copy_from_slice(blob);
                }
            }
        }
        let next = ifd.next.map(|n| ifd_offsets[n] as u32).unwrap_or(0);
        tiff_put_u32(&mut out, at + 2 + ifd.entries.len() * 12, next, little);
    }
    Ok(out)
}

fn tiff_ascii_value(entry: &TiffEntry) -> Option<String> {
    if entry.ty != 2 {
        return None;
    }
    if let TiffData::Value(bytes) = &entry.data {
        let end = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
        let text: String = bytes[..end].iter().map(|b| *b as char).collect();
        let text = text.trim().to_string();
        if !text.is_empty() {
            return Some(text);
        }
    }
    None
}

fn tiff_xp_value(entry: &TiffEntry) -> Option<String> {
    if entry.ty != 1 && entry.ty != 7 {
        return None;
    }
    if let TiffData::Value(bytes) = &entry.data {
        let units: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .take_while(|u| *u != 0)
            .collect();
        let text = String::from_utf16_lossy(&units).trim().to_string();
        if !text.is_empty() {
            return Some(text);
        }
    }
    None
}

fn tiff_user_comment_value(entry: &TiffEntry) -> Option<String> {
    if entry.ty != 7 {
        return None;
    }
    if let TiffData::Value(bytes) = &entry.data {
        if bytes.len() < 8 {
            return None;
        }
        let (charset, rest) = bytes.split_at(8);
        let text = if charset == b"ASCII\0\0\0" {
            rest.iter()
                .take_while(|b| **b != 0)
                .map(|b| *b as char)
                .collect::<String>()
        } else if charset == b"UNICODE\0" {
            let units: Vec<u16> = rest
                .chunks_exact(2)
                .map(|c| u16::from_be_bytes([c[0], c[1]]))
                .take_while(|u| *u != 0)
                .collect();
            String::from_utf16_lossy(&units)
        } else {
            return None; // JIS / undefined charset: not guessed
        };
        let text = text.trim().to_string();
        if !text.is_empty() {
            return Some(text);
        }
    }
    None
}

fn tiff_ascii_entry(tag: u16, value: &str) -> TiffEntry {
    let mut bytes = value.as_bytes().to_vec();
    bytes.push(0);
    TiffEntry {
        tag,
        ty: 2,
        count: bytes.len() as u32,
        data: TiffData::Value(bytes),
    }
}

fn tiff_xp_entry(tag: u16, value: &str) -> TiffEntry {
    let mut bytes = Vec::with_capacity(value.len() * 2 + 2);
    for unit in value.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    bytes.extend_from_slice(&[0, 0]);
    TiffEntry {
        tag,
        ty: 1,
        count: bytes.len() as u32,
        data: TiffData::Value(bytes),
    }
}

fn exif_days_in_month(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Parse an EXIF `YYYY:MM:DD HH:MM:SS` stamp. Returns
/// (year, month, day, hour, minute, second) with invalid
/// month/day/time components zeroed rather than guessed.
fn parse_exif_stamp(text: &str) -> Option<(u32, u32, u32, u32, u32, u32)> {
    let b = text.as_bytes();
    if b.len() < 10 || b[4] != b':' || b[7] != b':' {
        return None;
    }
    let num = |from: usize, to: usize| -> Option<u32> {
        let slice = text.get(from..to)?;
        if slice.bytes().all(|c| c.is_ascii_digit()) {
            slice.parse().ok()
        } else {
            None
        }
    };
    let year = num(0, 4)?;
    if year == 0 {
        return None; // 0000:... placeholder stamp
    }
    let month = num(5, 7).unwrap_or(0);
    let day = num(8, 10).unwrap_or(0);
    let (month, day) =
        if (1..=12).contains(&month) && day >= 1 && day <= exif_days_in_month(year, month) {
            (month, day)
        } else {
            (0, 0)
        };
    let (hour, minute, second) = if b.len() >= 19 && b[13] == b':' && b[16] == b':' {
        let h = num(11, 13).unwrap_or(0);
        let m = num(14, 16).unwrap_or(0);
        let s = num(17, 19).unwrap_or(0);
        if h < 24 && m < 60 && s < 60 {
            (h, m, s)
        } else {
            (0, 0, 0)
        }
    } else {
        (0, 0, 0)
    };
    Some((year, month, day, hour, minute, second))
}

fn exif_year_value(doc: &TiffDoc) -> Option<String> {
    let exif = &doc.ifds[doc.exif_ifd_index()?];
    for tag in [EXIF_TAG_DATE_TIME_ORIGINAL, EXIF_TAG_CREATE_DATE] {
        if let Some(stamp) = tiff_entry(exif, tag).and_then(tiff_ascii_value) {
            if let Some((year, month, day, ..)) = parse_exif_stamp(&stamp) {
                return Some(if month == 0 {
                    format!("{year:04}")
                } else {
                    format!("{year:04}-{month:02}-{day:02}")
                });
            }
        }
    }
    None
}

/// Apply Title/Artist/Year/Comment edits to a parsed EXIF doc.
fn apply_exif_edits(doc: &mut TiffDoc, edits: &[TagEdit]) -> PropertiesResult<()> {
    for edit in edits {
        match (edit.field, &edit.value) {
            (TagField::Title, Some(value)) => {
                let ifd0 = &mut doc.ifds[0];
                tiff_set_entry(ifd0, tiff_xp_entry(EXIF_TAG_XP_TITLE, value));
                if value.is_ascii() {
                    tiff_set_entry(ifd0, tiff_ascii_entry(EXIF_TAG_IMAGE_DESCRIPTION, value));
                } else {
                    // No ASCII legacy form: drop the stale one
                    // rather than leave a conflicting title.
                    tiff_remove_entry(ifd0, EXIF_TAG_IMAGE_DESCRIPTION);
                }
            }
            (TagField::Title, None) => {
                let ifd0 = &mut doc.ifds[0];
                tiff_remove_entry(ifd0, EXIF_TAG_XP_TITLE);
                tiff_remove_entry(ifd0, EXIF_TAG_IMAGE_DESCRIPTION);
            }
            (TagField::Artist, Some(value)) => {
                let ifd0 = &mut doc.ifds[0];
                tiff_set_entry(ifd0, tiff_xp_entry(EXIF_TAG_XP_AUTHOR, value));
                if value.is_ascii() {
                    tiff_set_entry(ifd0, tiff_ascii_entry(EXIF_TAG_ARTIST, value));
                } else {
                    tiff_remove_entry(ifd0, EXIF_TAG_ARTIST);
                }
            }
            (TagField::Artist, None) => {
                let ifd0 = &mut doc.ifds[0];
                tiff_remove_entry(ifd0, EXIF_TAG_XP_AUTHOR);
                tiff_remove_entry(ifd0, EXIF_TAG_ARTIST);
            }
            (TagField::Comment, Some(value)) => {
                tiff_set_entry(&mut doc.ifds[0], tiff_xp_entry(EXIF_TAG_XP_COMMENT, value));
                if let Some(exif) = doc.exif_ifd_index() {
                    // Drop the stale fallback so it cannot shadow
                    // or resurrect the comment.
                    tiff_remove_entry(&mut doc.ifds[exif], EXIF_TAG_USER_COMMENT);
                }
            }
            (TagField::Comment, None) => {
                tiff_remove_entry(&mut doc.ifds[0], EXIF_TAG_XP_COMMENT);
                if let Some(exif) = doc.exif_ifd_index() {
                    tiff_remove_entry(&mut doc.ifds[exif], EXIF_TAG_USER_COMMENT);
                }
            }
            (TagField::Year, Some(value)) => {
                // YYYY[-MM[-DD]], strictly calendar-validated.
                // Missing month/day and the time of day are
                // preserved from the existing stamp (day clamped
                // into a shorter month); a fresh stamp starts
                // Jan 1, 00:00:00.
                let parts: Vec<&str> = value.split('-').collect();
                let parse_part = |s: &str, digits: usize| -> Option<u32> {
                    if s.len() == digits && s.bytes().all(|c| c.is_ascii_digit()) {
                        s.parse().ok()
                    } else {
                        None
                    }
                };
                let invalid = || {
                    PropertiesError::Invalid(format!(
                        "Year for JPEG EXIF must be YYYY[-MM[-DD]] with a real date, got {value:?}"
                    ))
                };
                if parts.len() > 3 {
                    return Err(invalid());
                }
                let year = parse_part(parts[0], 4)
                    .filter(|y| *y >= 1)
                    .ok_or_else(invalid)?;
                let existing = doc.exif_ifd_index().and_then(|exif| {
                    [EXIF_TAG_DATE_TIME_ORIGINAL, EXIF_TAG_CREATE_DATE]
                        .iter()
                        .find_map(|tag| {
                            tiff_entry(&doc.ifds[exif], *tag)
                                .and_then(tiff_ascii_value)
                                .and_then(|s| parse_exif_stamp(&s))
                        })
                });
                let month = match parts.get(1) {
                    Some(s) => parse_part(s, 2)
                        .filter(|m| (1..=12).contains(m))
                        .ok_or_else(invalid)?,
                    None => existing.map(|e| e.1).filter(|m| *m != 0).unwrap_or(1),
                };
                let max_day = exif_days_in_month(year, month);
                let day = match parts.get(2) {
                    Some(s) => parse_part(s, 2)
                        .filter(|d| *d >= 1 && *d <= max_day)
                        .ok_or_else(invalid)?,
                    None => existing
                        .map(|e| e.2)
                        .filter(|d| *d != 0)
                        .unwrap_or(1)
                        .min(max_day),
                };
                let (hour, minute, second) = existing.map(|e| (e.3, e.4, e.5)).unwrap_or((0, 0, 0));
                let stamp =
                    format!("{year:04}:{month:02}:{day:02} {hour:02}:{minute:02}:{second:02}");
                let exif = doc.ensure_exif_ifd();
                tiff_set_entry(
                    &mut doc.ifds[exif],
                    tiff_ascii_entry(EXIF_TAG_DATE_TIME_ORIGINAL, &stamp),
                );
            }
            (TagField::Year, None) => {
                if let Some(exif) = doc.exif_ifd_index() {
                    tiff_remove_entry(&mut doc.ifds[exif], EXIF_TAG_DATE_TIME_ORIGINAL);
                    tiff_remove_entry(&mut doc.ifds[exif], EXIF_TAG_CREATE_DATE);
                }
            }
            _ => unreachable!("unsupported JPEG fields refused before EXIF edit"),
        }
    }
    Ok(())
}

fn jpeg_exif_segment_indices(segments: &[JpegSegment]) -> Vec<usize> {
    segments
        .iter()
        .enumerate()
        .filter(|(_, s)| {
            s.marker == 0xE1
                && s.body
                    .as_ref()
                    .map(|b| b.starts_with(b"Exif\0\0"))
                    .unwrap_or(false)
        })
        .map(|(i, _)| i)
        .collect()
}

fn edit_jpeg(data: &[u8], edits: &[TagEdit]) -> PropertiesResult<Vec<u8>> {
    for edit in edits {
        if matches!(
            edit.field,
            TagField::Album | TagField::Track | TagField::Genre | TagField::Composer
        ) {
            return Err(PropertiesError::Unsupported(format!(
                "JPEG {} editing (no EXIF equivalent; Title/Artist/Year/Comment are writable)",
                edit.field.label()
            )));
        }
    }
    let mut segments = parse_jpeg_segments(data)?;
    let exif_at = jpeg_exif_segment_indices(&segments);
    if exif_at.len() > 1 {
        return Err(PropertiesError::Unsupported(
            "JPEG with duplicate EXIF APP1 segments; refusing to guess which is authoritative"
                .to_string(),
        ));
    }
    let comment_only = edits.iter().all(|e| e.field == TagField::Comment);
    // Resolve the EXIF doc to rewrite, if any. Removal-only edits
    // on a file with no EXIF create nothing; a corrupt EXIF does
    // not block a Comment-only edit (COM path, segment untouched).
    let mut doc: Option<TiffDoc> = None;
    let mut create_segment = false;
    match exif_at.first() {
        Some(&i) => {
            let body = segments[i].body.as_ref().unwrap();
            match parse_tiff(&body[6..]) {
                Ok(parsed) => doc = Some(parsed),
                Err(e) => {
                    if !comment_only {
                        return Err(e);
                    }
                }
            }
        }
        None => {
            if edits.iter().any(|e| e.value.is_some()) {
                doc = Some(TiffDoc {
                    little: true,
                    ifds: vec![TiffIfd::default()],
                });
                create_segment = true;
            }
        }
    }
    if let Some(doc) = &mut doc {
        apply_exif_edits(doc, edits)?;
        let tiff = serialize_tiff(doc)?;
        let mut body = b"Exif\0\0".to_vec();
        body.extend_from_slice(&tiff);
        if create_segment {
            let insert_at = segments
                .iter()
                .position(|s| s.marker != 0xE0)
                .unwrap_or(segments.len());
            segments.insert(
                insert_at,
                JpegSegment {
                    marker: 0xE1,
                    body: Some(body),
                },
            );
        } else {
            segments[exif_at[0]].body = Some(body);
        }
    }
    // COM stays in sync with Comment edits.
    if let Some(edit) = edits.iter().find(|e| e.field == TagField::Comment) {
        segments.retain(|s| s.marker != 0xFE);
        if let Some(value) = &edit.value {
            if value.len() + 2 > u16::MAX as usize {
                return Err(PropertiesError::Invalid(
                    "JPEG comment exceeds segment size".to_string(),
                ));
            }
            let insert_at = segments
                .iter()
                .position(|s| s.marker != 0xE0)
                .unwrap_or(segments.len());
            segments.insert(
                insert_at,
                JpegSegment {
                    marker: 0xFE,
                    body: Some(value.as_bytes().to_vec()),
                },
            );
        }
    }
    Ok(write_jpeg(&segments))
}

fn read_jpeg_tags(data: &[u8]) -> PropertiesResult<TagSet> {
    let segments = parse_jpeg_segments(data)?;
    let mut title = None;
    let mut artist = None;
    let mut year = None;
    let mut comment = None;
    // First EXIF segment wins on read; a corrupt one falls back
    // to COM exactly as before EXIF editing existed.
    if let Some(&i) = jpeg_exif_segment_indices(&segments).first() {
        if let Ok(doc) = parse_tiff(&segments[i].body.as_ref().unwrap()[6..]) {
            let ifd0 = &doc.ifds[0];
            title = tiff_entry(ifd0, EXIF_TAG_XP_TITLE)
                .and_then(tiff_xp_value)
                .or_else(|| {
                    tiff_entry(ifd0, EXIF_TAG_IMAGE_DESCRIPTION).and_then(tiff_ascii_value)
                });
            artist = tiff_entry(ifd0, EXIF_TAG_XP_AUTHOR)
                .and_then(tiff_xp_value)
                .or_else(|| tiff_entry(ifd0, EXIF_TAG_ARTIST).and_then(tiff_ascii_value));
            year = exif_year_value(&doc);
            comment = tiff_entry(ifd0, EXIF_TAG_XP_COMMENT).and_then(tiff_xp_value);
            if comment.is_none() {
                if let Some(exif) = doc.exif_ifd_index() {
                    comment = tiff_entry(&doc.ifds[exif], EXIF_TAG_USER_COMMENT)
                        .and_then(tiff_user_comment_value);
                }
            }
        }
    }
    if comment.is_none() {
        for seg in &segments {
            if seg.marker == 0xFE {
                if let Some(body) = &seg.body {
                    let value = String::from_utf8_lossy(body).trim().to_string();
                    if !value.is_empty() {
                        comment = Some(value);
                        break;
                    }
                }
            }
        }
    }
    let mut fields = Vec::new();
    for (field, value) in [
        (TagField::Title, title),
        (TagField::Artist, artist),
        (TagField::Year, year),
        (TagField::Comment, comment),
    ] {
        if let Some(value) = value {
            fields.push((field, value));
        }
    }
    Ok(TagSet {
        format: TagFormat::Jpeg,
        fields,
    })
}

// --- PDF info dictionary ---------------------------------------------------
//
// The document-information dictionary (Title/Author/Subject/
// Keywords/Creator/Producer/dates) edited the way PDF requires:
// an incremental update appended to the file. Original bytes are
// never modified, so content streams, signatures over earlier
// revisions, and xref offsets stay valid; a new revision of the
// info object (and of the catalog, when stripping XMP) plus a
// classic xref section and trailer chained via /Prev are appended.
// Unknown info keys are preserved as parsed values (strings
// byte-exact via hex serialization). Encrypted PDFs (info strings
// are encrypted) and signed PDFs (an appended revision would
// silently change a signed document) are refused, never guessed.

#[derive(Debug, Clone, PartialEq)]
enum PdfValue {
    Name(String),
    /// Number token kept verbatim (integers and reals).
    Number(String),
    Str(Vec<u8>),
    Array(Vec<PdfValue>),
    Dict(Vec<(String, PdfValue)>),
    Ref(u32, u32),
    Bool(bool),
    Null,
    Keyword(String),
}

impl PdfValue {
    fn as_ref(&self) -> Option<(u32, u32)> {
        match self {
            PdfValue::Ref(n, g) => Some((*n, *g)),
            _ => None,
        }
    }
    fn as_int(&self) -> Option<i64> {
        match self {
            PdfValue::Number(tok) => tok.parse().ok(),
            _ => None,
        }
    }
}

fn pdf_dict_get<'a>(dict: &'a [(String, PdfValue)], key: &str) -> Option<&'a PdfValue> {
    // Last occurrence wins, as in PDF readers.
    dict.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v)
}

struct PdfParser<'a> {
    data: &'a [u8],
    pos: usize,
}

const PDF_MAX_DEPTH: usize = 32;
const PDF_MAX_ENTRIES: usize = 4096;

fn pdf_invalid(msg: &str) -> PropertiesError {
    PropertiesError::Invalid(format!("malformed PDF: {msg}"))
}

impl<'a> PdfParser<'a> {
    fn new(data: &'a [u8], pos: usize) -> PdfParser<'a> {
        PdfParser { data, pos }
    }

    fn skip_ws_comments(&mut self) {
        loop {
            while self.pos < self.data.len()
                && matches!(self.data[self.pos], 0 | b'\t' | b'\n' | 0x0C | b'\r' | b' ')
            {
                self.pos += 1;
            }
            if self.pos < self.data.len() && self.data[self.pos] == b'%' {
                while self.pos < self.data.len() && !matches!(self.data[self.pos], b'\n' | b'\r') {
                    self.pos += 1;
                }
            } else {
                break;
            }
        }
    }

    fn peek_token(&mut self) -> &'a [u8] {
        let save = self.pos;
        self.skip_ws_comments();
        let start = self.pos;
        let mut end = start;
        while end < self.data.len()
            && !matches!(
                self.data[end],
                0 | b'\t'
                    | b'\n'
                    | 0x0C
                    | b'\r'
                    | b' '
                    | b'('
                    | b')'
                    | b'<'
                    | b'>'
                    | b'['
                    | b']'
                    | b'{'
                    | b'}'
                    | b'/'
                    | b'%'
            )
        {
            end += 1;
        }
        self.pos = save;
        &self.data[start..end]
    }

    fn parse_value(&mut self, depth: usize) -> PropertiesResult<PdfValue> {
        if depth > PDF_MAX_DEPTH {
            return Err(pdf_invalid("object nesting too deep"));
        }
        self.skip_ws_comments();
        let byte = *self
            .data
            .get(self.pos)
            .ok_or_else(|| pdf_invalid("unexpected end of file"))?;
        match byte {
            b'<' if self.data.get(self.pos + 1) == Some(&b'<') => {
                self.pos += 2;
                let mut entries = Vec::new();
                loop {
                    self.skip_ws_comments();
                    if self.data[self.pos..].starts_with(b">>") {
                        self.pos += 2;
                        break;
                    }
                    if entries.len() >= PDF_MAX_ENTRIES {
                        return Err(pdf_invalid("dictionary too large"));
                    }
                    let key = match self.parse_value(depth + 1)? {
                        PdfValue::Name(name) => name,
                        _ => return Err(pdf_invalid("dictionary key is not a name")),
                    };
                    let value = self.parse_value(depth + 1)?;
                    entries.push((key, value));
                }
                Ok(PdfValue::Dict(entries))
            }
            b'<' => {
                // Hex string; odd nibble count pads a trailing 0.
                self.pos += 1;
                let mut nibbles: Vec<u8> = Vec::new();
                loop {
                    let c = *self
                        .data
                        .get(self.pos)
                        .ok_or_else(|| pdf_invalid("unterminated hex string"))?;
                    self.pos += 1;
                    if c == b'>' {
                        break;
                    }
                    if c.is_ascii_whitespace() {
                        continue;
                    }
                    let v = (c as char)
                        .to_digit(16)
                        .ok_or_else(|| pdf_invalid("bad hex string digit"))?
                        as u8;
                    nibbles.push(v);
                    if nibbles.len() > 2 * 1024 * 1024 {
                        return Err(pdf_invalid("hex string too large"));
                    }
                }
                if nibbles.len() % 2 == 1 {
                    nibbles.push(0);
                }
                Ok(PdfValue::Str(
                    nibbles
                        .chunks_exact(2)
                        .map(|p| (p[0] << 4) | p[1])
                        .collect(),
                ))
            }
            b'(' => Ok(PdfValue::Str(self.parse_literal_string()?)),
            b'[' => {
                self.pos += 1;
                let mut items = Vec::new();
                loop {
                    self.skip_ws_comments();
                    if self.data.get(self.pos) == Some(&b']') {
                        self.pos += 1;
                        break;
                    }
                    if items.len() >= PDF_MAX_ENTRIES {
                        return Err(pdf_invalid("array too large"));
                    }
                    items.push(self.parse_value(depth + 1)?);
                }
                Ok(PdfValue::Array(items))
            }
            b'/' => {
                self.pos += 1;
                let mut name = Vec::new();
                while let Some(&c) = self.data.get(self.pos) {
                    if matches!(
                        c,
                        0 | b'\t'
                            | b'\n'
                            | 0x0C
                            | b'\r'
                            | b' '
                            | b'('
                            | b')'
                            | b'<'
                            | b'>'
                            | b'['
                            | b']'
                            | b'{'
                            | b'}'
                            | b'/'
                            | b'%'
                    ) {
                        break;
                    }
                    if c == b'#' {
                        let hex = self
                            .data
                            .get(self.pos + 1..self.pos + 3)
                            .ok_or_else(|| pdf_invalid("truncated name escape"))?;
                        let text =
                            std::str::from_utf8(hex).map_err(|_| pdf_invalid("bad name escape"))?;
                        let v = u8::from_str_radix(text, 16)
                            .map_err(|_| pdf_invalid("bad name escape"))?;
                        name.push(v);
                        self.pos += 3;
                    } else {
                        name.push(c);
                        self.pos += 1;
                    }
                    if name.len() > 1024 {
                        return Err(pdf_invalid("name too long"));
                    }
                }
                Ok(PdfValue::Name(String::from_utf8_lossy(&name).into_owned()))
            }
            _ => {
                // Bare token: number, boolean, null, keyword, or the
                // start of an indirect reference `n g R`.
                let start = self.pos;
                while let Some(&c) = self.data.get(self.pos) {
                    if matches!(
                        c,
                        0 | b'\t'
                            | b'\n'
                            | 0x0C
                            | b'\r'
                            | b' '
                            | b'('
                            | b')'
                            | b'<'
                            | b'>'
                            | b'['
                            | b']'
                            | b'{'
                            | b'}'
                            | b'/'
                            | b'%'
                    ) {
                        break;
                    }
                    self.pos += 1;
                }
                if start == self.pos {
                    return Err(pdf_invalid("unexpected delimiter"));
                }
                let token = String::from_utf8_lossy(&self.data[start..self.pos]).into_owned();
                match token.as_str() {
                    "true" => return Ok(PdfValue::Bool(true)),
                    "false" => return Ok(PdfValue::Bool(false)),
                    "null" => return Ok(PdfValue::Null),
                    _ => {}
                }
                let is_number = {
                    let t = token.strip_prefix(['+', '-']).unwrap_or(&token);
                    !t.is_empty()
                        && t.bytes().all(|b| b.is_ascii_digit() || b == b'.')
                        && t.bytes().any(|b| b.is_ascii_digit())
                };
                if !is_number {
                    return Ok(PdfValue::Keyword(token));
                }
                // Indirect reference lookahead: `<int> <int> R`.
                if let Ok(num) = token.parse::<u32>() {
                    let save = self.pos;
                    let gen_token = self.peek_token().to_vec();
                    if let Ok(gen) = std::str::from_utf8(&gen_token).unwrap_or("").parse::<u32>() {
                        let mut probe = PdfParser::new(self.data, self.pos);
                        probe.skip_ws_comments();
                        probe.pos += gen_token.len();
                        if probe.peek_token() == b"R" {
                            probe.skip_ws_comments();
                            probe.pos += 1;
                            self.pos = probe.pos;
                            return Ok(PdfValue::Ref(num, gen));
                        }
                    }
                    self.pos = save;
                }
                Ok(PdfValue::Number(token))
            }
        }
    }

    fn parse_literal_string(&mut self) -> PropertiesResult<Vec<u8>> {
        // self.pos at '('.
        self.pos += 1;
        let mut out = Vec::new();
        let mut depth = 1usize;
        while self.pos < self.data.len() {
            let c = self.data[self.pos];
            self.pos += 1;
            match c {
                b'\\' => {
                    let e = *self
                        .data
                        .get(self.pos)
                        .ok_or_else(|| pdf_invalid("unterminated string escape"))?;
                    self.pos += 1;
                    match e {
                        b'n' => out.push(b'\n'),
                        b'r' => out.push(b'\r'),
                        b't' => out.push(b'\t'),
                        b'b' => out.push(0x08),
                        b'f' => out.push(0x0C),
                        b'(' | b')' | b'\\' => out.push(e),
                        b'\r' => {
                            if self.data.get(self.pos) == Some(&b'\n') {
                                self.pos += 1;
                            }
                        }
                        b'\n' => {}
                        b'0'..=b'7' => {
                            let mut value = (e - b'0') as u32;
                            for _ in 0..2 {
                                match self.data.get(self.pos) {
                                    Some(&d @ b'0'..=b'7') => {
                                        value = value * 8 + (d - b'0') as u32;
                                        self.pos += 1;
                                    }
                                    _ => break,
                                }
                            }
                            out.push((value & 0xFF) as u8);
                        }
                        other => out.push(other),
                    }
                }
                b'(' => {
                    depth += 1;
                    out.push(c);
                }
                b')' => {
                    depth -= 1;
                    if depth == 0 {
                        return Ok(out);
                    }
                    out.push(c);
                }
                b'\r' => {
                    // CR / CRLF inside a literal string normalize to LF.
                    if self.data.get(self.pos) == Some(&b'\n') {
                        self.pos += 1;
                    }
                    out.push(b'\n');
                }
                _ => out.push(c),
            }
            if out.len() > 1024 * 1024 {
                return Err(pdf_invalid("string too large"));
            }
        }
        Err(pdf_invalid("unterminated literal string"))
    }
}

fn pdf_write_value(out: &mut Vec<u8>, value: &PdfValue) {
    match value {
        PdfValue::Name(name) => {
            out.push(b'/');
            for &b in name.as_bytes() {
                if matches!(
                    b,
                    0..=0x20
                        | b'('
                        | b')'
                        | b'<'
                        | b'>'
                        | b'['
                        | b']'
                        | b'{'
                        | b'}'
                        | b'/'
                        | b'%'
                        | b'#'
                ) {
                    out.extend_from_slice(format!("#{b:02X}").as_bytes());
                } else {
                    out.push(b);
                }
            }
        }
        PdfValue::Number(tok) => out.extend_from_slice(tok.as_bytes()),
        PdfValue::Str(bytes) => {
            // Hex form: byte-exact for any preserved string.
            out.push(b'<');
            for b in bytes {
                out.extend_from_slice(format!("{b:02X}").as_bytes());
            }
            out.push(b'>');
        }
        PdfValue::Array(items) => {
            out.push(b'[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(b' ');
                }
                pdf_write_value(out, item);
            }
            out.push(b']');
        }
        PdfValue::Dict(entries) => {
            out.extend_from_slice(b"<<");
            for (key, val) in entries {
                out.push(b' ');
                pdf_write_value(out, &PdfValue::Name(key.clone()));
                out.push(b' ');
                pdf_write_value(out, val);
            }
            out.extend_from_slice(b" >>");
        }
        PdfValue::Ref(n, g) => out.extend_from_slice(format!("{n} {g} R").as_bytes()),
        PdfValue::Bool(b) => out.extend_from_slice(if *b { b"true" } else { b"false" }),
        PdfValue::Null => out.extend_from_slice(b"null"),
        PdfValue::Keyword(k) => out.extend_from_slice(k.as_bytes()),
    }
}

/// PDF text string bytes -> String: UTF-16BE/LE with BOM, else
/// PDFDocEncoding (Latin-1 above 0xA0, the standard 0x80..=0xA0
/// specials below it).
fn pdf_decode_text(bytes: &[u8]) -> String {
    if let Some(rest) = bytes.strip_prefix(&[0xFE, 0xFF]) {
        let units: Vec<u16> = rest
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        let units: Vec<u16> = rest
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    // PDFDocEncoding 0x80..=0xA0.
    const SPECIALS: [char; 33] = [
        '\u{2022}', '\u{2020}', '\u{2021}', '\u{2026}', '\u{2014}', '\u{2013}', '\u{0192}',
        '\u{2044}', '\u{2039}', '\u{203A}', '\u{2212}', '\u{2030}', '\u{201E}', '\u{201C}',
        '\u{201D}', '\u{2018}', '\u{2019}', '\u{201A}', '\u{2122}', '\u{FB01}', '\u{FB02}',
        '\u{0141}', '\u{0152}', '\u{0160}', '\u{0178}', '\u{017D}', '\u{0131}', '\u{0142}',
        '\u{0153}', '\u{0161}', '\u{017E}', '\u{FFFD}', '\u{20AC}',
    ];
    bytes
        .iter()
        .map(|&b| match b {
            0x80..=0xA0 => SPECIALS[(b - 0x80) as usize],
            _ => b as char,
        })
        .collect()
}

/// String -> PDF text string bytes: PDFDocEncoding when every char
/// fits it, UTF-16BE with BOM otherwise.
fn pdf_encode_text(value: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for c in value.chars() {
        let code = c as u32;
        if code < 0x80 || (0xA1..=0xFF).contains(&code) {
            out.push(code as u8);
        } else {
            let mut utf16 = vec![0xFE, 0xFF];
            for unit in value.encode_utf16() {
                utf16.extend_from_slice(&unit.to_be_bytes());
            }
            return utf16;
        }
    }
    out
}

struct PdfTrailer {
    dict: Vec<(String, PdfValue)>,
    /// Offset of the newest xref section (for /Prev chaining).
    startxref: usize,
    /// Classic-xref offsets by object number (newest section wins),
    /// gathered along the /Prev chain when sections are tables.
    xref_offsets: std::collections::BTreeMap<u32, usize>,
}

fn pdf_find_last(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).rposition(|w| w == needle)
}

/// Parse the newest trailer (classic xref table or xref stream)
/// and validate the file tail. Refuses encrypted PDFs: their info
/// strings are encrypted, so reading them as plain text would lie.
fn pdf_parse_trailer(data: &[u8]) -> PropertiesResult<PdfTrailer> {
    if !data.starts_with(b"%PDF-") {
        return Err(pdf_invalid("missing %PDF- header"));
    }
    let eof = pdf_find_last(data, b"%%EOF").ok_or_else(|| pdf_invalid("missing %%EOF marker"))?;
    if data[eof + 5..].iter().any(|b| !b.is_ascii_whitespace()) {
        return Err(pdf_invalid("trailing data after %%EOF"));
    }
    let sx = pdf_find_last(&data[..eof], b"startxref")
        .ok_or_else(|| pdf_invalid("missing startxref"))?;
    let mut parser = PdfParser::new(data, sx + b"startxref".len());
    let startxref = match parser.parse_value(0)? {
        PdfValue::Number(tok) => tok
            .parse::<usize>()
            .map_err(|_| pdf_invalid("bad startxref value"))?,
        _ => return Err(pdf_invalid("bad startxref value")),
    };
    if startxref >= data.len() {
        return Err(pdf_invalid("startxref past end of file"));
    }
    let mut offsets = std::collections::BTreeMap::new();
    let dict = pdf_trailer_at(data, startxref, &mut offsets, 0)?;
    if pdf_dict_get(&dict, "Encrypt").is_some() {
        return Err(PropertiesError::Unsupported(
            "encrypted PDF metadata (info strings are encrypted)".to_string(),
        ));
    }
    if pdf_dict_get(&dict, "Root").is_none() {
        return Err(pdf_invalid("trailer has no /Root"));
    }
    Ok(PdfTrailer {
        dict,
        startxref,
        xref_offsets: offsets,
    })
}

/// Trailer dict at one xref section; classic tables also record
/// object offsets and follow /Prev for older sections (newest
/// entries already recorded win).
fn pdf_trailer_at(
    data: &[u8],
    offset: usize,
    offsets: &mut std::collections::BTreeMap<u32, usize>,
    depth: usize,
) -> PropertiesResult<Vec<(String, PdfValue)>> {
    if depth > 32 || offset >= data.len() {
        return Err(pdf_invalid("xref chain too deep or out of range"));
    }
    let mut parser = PdfParser::new(data, offset);
    parser.skip_ws_comments();
    if data[parser.pos..].starts_with(b"xref") && !data[parser.pos + 4..].starts_with(b"stream") {
        parser.pos += 4;
        loop {
            parser.skip_ws_comments();
            if data[parser.pos..].starts_with(b"trailer") {
                parser.pos += b"trailer".len();
                break;
            }
            let first = match parser.parse_value(0)? {
                PdfValue::Number(tok) => tok
                    .parse::<u32>()
                    .map_err(|_| pdf_invalid("bad xref subsection"))?,
                _ => return Err(pdf_invalid("bad xref subsection")),
            };
            let count = match parser.parse_value(0)? {
                PdfValue::Number(tok) => tok
                    .parse::<u32>()
                    .map_err(|_| pdf_invalid("bad xref subsection"))?,
                _ => return Err(pdf_invalid("bad xref subsection")),
            };
            if count > 10_000_000 {
                return Err(pdf_invalid("implausible xref subsection size"));
            }
            for i in 0..count {
                let entry_offset = match parser.parse_value(0)? {
                    PdfValue::Number(tok) => tok.parse::<usize>().unwrap_or(0),
                    _ => return Err(pdf_invalid("bad xref entry")),
                };
                let _gen = parser.parse_value(0)?;
                let kind = parser.parse_value(0)?;
                if kind == PdfValue::Keyword("n".to_string()) && entry_offset > 0 {
                    offsets.entry(first + i).or_insert(entry_offset);
                }
            }
        }
        let dict = match parser.parse_value(0)? {
            PdfValue::Dict(entries) => entries,
            _ => return Err(pdf_invalid("trailer is not a dictionary")),
        };
        if depth == 0 {
            // Follow /Prev only to collect older object offsets;
            // the newest trailer dict is authoritative. A broken
            // older section does not block the newest revision.
            let mut prev = pdf_dict_get(&dict, "Prev").and_then(PdfValue::as_int);
            let mut hops = 0;
            while let Some(p) = prev {
                hops += 1;
                if hops > 32 || p < 0 {
                    break;
                }
                match pdf_trailer_at(data, p as usize, offsets, depth + 1) {
                    Ok(older) => {
                        prev = pdf_dict_get(&older, "Prev").and_then(PdfValue::as_int);
                    }
                    Err(_) => break,
                }
            }
        }
        Ok(dict)
    } else {
        // Xref stream: an indirect object whose dict is the trailer.
        let (_num, _gen, dict) = pdf_parse_indirect_at(data, offset)?;
        match pdf_dict_get(&dict, "Type") {
            Some(PdfValue::Name(name)) if name == "XRef" => Ok(dict),
            _ => Err(pdf_invalid(
                "startxref points at neither xref table nor xref stream",
            )),
        }
    }
}

/// Parse `n g obj <dict>` at a byte offset.
fn pdf_parse_indirect_at(
    data: &[u8],
    offset: usize,
) -> PropertiesResult<(u32, u32, Vec<(String, PdfValue)>)> {
    let (num, gen, dict, _pos) = pdf_parse_indirect_full(data, offset)?;
    Ok((num, gen, dict))
}

/// As [`pdf_parse_indirect_at`], plus the offset just past the
/// dictionary (where a `stream` keyword would start).
fn pdf_parse_indirect_full(
    data: &[u8],
    offset: usize,
) -> PropertiesResult<(u32, u32, Vec<(String, PdfValue)>, usize)> {
    let mut parser = PdfParser::new(data, offset);
    let num = match parser.parse_value(0)? {
        PdfValue::Number(tok) => tok
            .parse::<u32>()
            .map_err(|_| pdf_invalid("bad object number"))?,
        _ => return Err(pdf_invalid("expected indirect object")),
    };
    let gen = match parser.parse_value(0)? {
        PdfValue::Number(tok) => tok
            .parse::<u32>()
            .map_err(|_| pdf_invalid("bad generation number"))?,
        _ => return Err(pdf_invalid("expected indirect object")),
    };
    parser.skip_ws_comments();
    if !data[parser.pos..].starts_with(b"obj") {
        return Err(pdf_invalid("expected indirect object"));
    }
    parser.pos += 3;
    match parser.parse_value(0)? {
        PdfValue::Dict(entries) => Ok((num, gen, entries, parser.pos)),
        _ => Err(pdf_invalid("indirect object is not a dictionary")),
    }
}

/// Locate the newest plain (uncompressed) definition of an object
/// dictionary. Trailer-referenced objects (info, catalog) may not
/// live in object streams, so a plain definition must exist;
/// classic-xref offsets are tried first, then a header scan
/// (newest definition last in the file wins).
fn pdf_find_object_dict(
    data: &[u8],
    trailer: &PdfTrailer,
    num: u32,
    gen: u32,
) -> Option<Vec<(String, PdfValue)>> {
    if let Some(&offset) = trailer.xref_offsets.get(&num) {
        if let Ok((n, _g, dict)) = pdf_parse_indirect_at(data, offset) {
            if n == num {
                return Some(dict);
            }
        }
    }
    let mut found = None;
    let mut i = 0usize;
    while i < data.len() {
        // Object headers start with a digit after whitespace/BOL.
        if data[i].is_ascii_digit() && (i == 0 || data[i - 1].is_ascii_whitespace()) {
            if let Ok((n, g, dict)) = pdf_parse_indirect_at(data, i) {
                if n == num && g == gen {
                    found = Some(dict);
                }
            }
        }
        i += 1;
    }
    found
}

/// Current info dictionary plus its object reference when indirect.
fn pdf_info_dict(
    data: &[u8],
    trailer: &PdfTrailer,
) -> PropertiesResult<(Vec<(String, PdfValue)>, Option<(u32, u32)>)> {
    match pdf_dict_get(&trailer.dict, "Info") {
        None => Ok((Vec::new(), None)),
        Some(PdfValue::Dict(entries)) => Ok((entries.clone(), None)),
        Some(value) => {
            let (num, gen) = value
                .as_ref()
                .ok_or_else(|| pdf_invalid("/Info is not a reference or dictionary"))?;
            let dict = pdf_find_object_dict(data, trailer, num, gen).ok_or_else(|| {
                PropertiesError::Unsupported(format!(
                    "PDF info object {num} {gen} is not a plain object (compressed or missing)"
                ))
            })?;
            Ok((dict, Some((num, gen))))
        }
    }
}

fn pdf_field_key(field: TagField) -> Option<&'static str> {
    match field {
        TagField::Title => Some("Title"),
        TagField::Artist => Some("Author"),
        TagField::Comment => Some("Subject"),
        TagField::Genre => Some("Keywords"),
        TagField::Year => Some("CreationDate"),
        // Album/Track/Composer have no info-dictionary equivalent.
        TagField::Album | TagField::Track | TagField::Composer => None,
    }
}

fn pdf_info_string(dict: &[(String, PdfValue)], key: &str) -> Option<String> {
    match pdf_dict_get(dict, key) {
        Some(PdfValue::Str(bytes)) => {
            let text = pdf_decode_text(bytes).trim().to_string();
            if text.is_empty() {
                None
            } else {
                Some(text)
            }
        }
        _ => None,
    }
}

fn read_pdf_tags(data: &[u8]) -> PropertiesResult<TagSet> {
    let trailer = pdf_parse_trailer(data)?;
    let (info, _reference) = pdf_info_dict(data, &trailer)?;
    // XMP fills fields the info dictionary lacks (many producers
    // write only one of the two); where both exist the info
    // dictionary wins, matching this module's edit target. A
    // hostile/unreadable packet never blocks info reading.
    let xmp = match pdf_xmp_state(data, &trailer) {
        PdfXmpState::Packet(packet) => packet.fields,
        _ => PdfXmpFields::default(),
    };
    let mut fields = Vec::new();
    for field in [
        TagField::Title,
        TagField::Artist,
        TagField::Album,
        TagField::Year,
        TagField::Track,
        TagField::Genre,
        TagField::Composer,
        TagField::Comment,
    ] {
        // Album/Track/Composer have no info-dictionary equivalent:
        // their only home is the XMP Dynamic Media properties.
        // Artist/Genre/Year fall back info -> dc/pdf/xmp -> xmpDM
        // (xmpDM:artist / xmpDM:genre / xmpDM:releaseDate), the
        // order media tools write them in.
        let from_xmp = match field {
            TagField::Title => xmp.title.clone(),
            TagField::Artist => xmp.creator.clone().or_else(|| xmp.dm_artist.clone()),
            TagField::Album => xmp.album.clone(),
            TagField::Comment => xmp.description.clone(),
            TagField::Genre => xmp.keywords.clone().or_else(|| xmp.dm_genre.clone()),
            TagField::Year => xmp
                .create_date
                .clone()
                .or_else(|| xmp.dm_release_date.clone()),
            TagField::Track => xmp.track_number.clone(),
            TagField::Composer => xmp.composer.clone(),
        };
        let from_info = pdf_field_key(field).and_then(|key| pdf_info_string(&info, key));
        if let Some(value) = from_info.or(from_xmp) {
            let value = if field == TagField::Year {
                // D:YYYYMMDDHHmmSS... -> the year the Details tab shows.
                let digits: String = value
                    .strip_prefix("D:")
                    .unwrap_or(&value)
                    .chars()
                    .take_while(|c| c.is_ascii_digit())
                    .collect();
                if digits.len() >= 4 {
                    digits[..4].to_string()
                } else {
                    continue;
                }
            } else {
                value
            };
            fields.push((field, value));
        }
    }
    Ok(TagSet {
        format: TagFormat::Pdf,
        fields,
    })
}

fn pdf_now_date() -> String {
    let unix = crate::entry::now_unix();
    let date = format_date_utc(unix).replace('-', "");
    let secs = unix.rem_euclid(86_400);
    format!(
        "D:{date}{:02}{:02}{:02}Z",
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

/// Year edit -> /CreationDate value, preserving the existing
/// month/day/time when the edit names only a year.
fn pdf_creation_date(value: &str, existing: Option<&str>) -> PropertiesResult<String> {
    let parts: Vec<&str> = value.split('-').collect();
    let year: u32 = parts[0]
        .parse()
        .map_err(|_| PropertiesError::Invalid(format!("bad year {value:?}")))?;
    let (mut month, mut day) = (1u32, 1u32);
    let mut tail = "000000Z".to_string();
    if let Some(existing) = existing {
        let digits: String = existing
            .strip_prefix("D:")
            .unwrap_or(existing)
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect();
        if digits.len() >= 8 {
            month = digits[4..6].parse().unwrap_or(1);
            day = digits[6..8].parse().unwrap_or(1);
            if digits.len() > 8 {
                tail = format!("{}Z", &digits[8..digits.len().min(14)]);
            }
        }
    }
    if parts.len() >= 2 {
        month = parts[1]
            .parse()
            .map_err(|_| PropertiesError::Invalid(format!("bad year {value:?}")))?;
    }
    if parts.len() >= 3 {
        day = parts[2]
            .parse()
            .map_err(|_| PropertiesError::Invalid(format!("bad year {value:?}")))?;
        tail = "000000Z".to_string();
    }
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return Err(PropertiesError::Invalid(format!(
            "Year date out of range: {value:?}"
        )));
    }
    Ok(format!("D:{year:04}{month:02}{day:02}{tail}"))
}

fn pdf_refuse_signed(data: &[u8]) -> PropertiesResult<()> {
    // A signature dictionary carries /ByteRange; appending a
    // revision would change a signed document under its signature.
    if pdf_find_last(data, b"/ByteRange").is_some() {
        return Err(PropertiesError::Unsupported(
            "signed PDF metadata editing (appended revision would alter a signed document)"
                .to_string(),
        ));
    }
    Ok(())
}

/// One revised object in an incremental update: a dictionary,
/// optionally with a stream body (the XMP metadata object).
struct PdfAppendObject {
    num: u32,
    gen: u32,
    dict: Vec<(String, PdfValue)>,
    stream: Option<Vec<u8>>,
}

impl PdfAppendObject {
    fn dict(num: u32, gen: u32, dict: Vec<(String, PdfValue)>) -> PdfAppendObject {
        PdfAppendObject {
            num,
            gen,
            dict,
            stream: None,
        }
    }
}

/// Append one incremental update: the given revised objects, a
/// classic xref section, and a trailer chained to the previous
/// revision. `info_ref` / `root` are the trailer values to carry.
fn pdf_append_update(
    data: &[u8],
    trailer: &PdfTrailer,
    objects: &[PdfAppendObject],
    info_ref: (u32, u32),
    root: PdfValue,
    size: u32,
) -> Vec<u8> {
    let mut out = data.to_vec();
    if !out.ends_with(b"\n") {
        out.push(b'\n');
    }
    let mut entries: Vec<(u32, u32, usize)> = Vec::new();
    for object in objects {
        entries.push((object.num, object.gen, out.len()));
        out.extend_from_slice(format!("{} {} obj\n", object.num, object.gen).as_bytes());
        pdf_write_value(&mut out, &PdfValue::Dict(object.dict.clone()));
        if let Some(stream) = &object.stream {
            out.extend_from_slice(b"\nstream\n");
            out.extend_from_slice(stream);
            out.extend_from_slice(b"\nendstream");
        }
        out.extend_from_slice(b"\nendobj\n");
    }
    entries.sort_by_key(|(num, _, _)| *num);
    let xref_offset = out.len();
    out.extend_from_slice(b"xref\n");
    // Group contiguous object numbers into subsections.
    let mut i = 0;
    while i < entries.len() {
        let start = entries[i].0;
        let mut j = i;
        while j + 1 < entries.len() && entries[j + 1].0 == entries[j].0 + 1 {
            j += 1;
        }
        out.extend_from_slice(format!("{start} {}\n", j - i + 1).as_bytes());
        for (_num, gen, offset) in &entries[i..=j] {
            out.extend_from_slice(format!("{offset:010} {gen:05} n\r\n").as_bytes());
        }
        i = j + 1;
    }
    let mut trailer_dict: Vec<(String, PdfValue)> = vec![
        ("Size".to_string(), PdfValue::Number(size.to_string())),
        ("Root".to_string(), root),
        ("Info".to_string(), PdfValue::Ref(info_ref.0, info_ref.1)),
        (
            "Prev".to_string(),
            PdfValue::Number(trailer.startxref.to_string()),
        ),
    ];
    if let Some(id) = pdf_dict_get(&trailer.dict, "ID") {
        trailer_dict.push(("ID".to_string(), id.clone()));
    }
    out.extend_from_slice(b"trailer\n");
    pdf_write_value(&mut out, &PdfValue::Dict(trailer_dict));
    out.extend_from_slice(format!("\nstartxref\n{xref_offset}\n%%EOF\n").as_bytes());
    out
}

/// Choose the (num, gen) for the revised info object and the new
/// trailer /Size: reuse the existing object with gen+1, else
/// allocate at /Size (skipping numbers already defined).
fn pdf_info_target(
    data: &[u8],
    trailer: &PdfTrailer,
    existing: Option<(u32, u32)>,
) -> (u32, u32, u32) {
    let size = pdf_dict_get(&trailer.dict, "Size")
        .and_then(PdfValue::as_int)
        .filter(|s| *s > 0)
        .unwrap_or(1) as u32;
    match existing {
        Some((num, gen)) if gen < 65_535 => (num, gen + 1, size.max(num + 1)),
        _ => {
            let mut num = size.max(1);
            while pdf_find_object_dict(data, trailer, num, 0).is_some() {
                num += 1;
            }
            (num, 0, num + 1)
        }
    }
}

// --- PDF XMP metadata packet ---------------------------------------------
//
// The catalog /Metadata stream carries the same five fields as the
// info dictionary in XMP form (dc:title / dc:creator /
// dc:description / pdf:Keywords / xmp:CreateDate), plus the three
// Details fields with no info equivalent in XMP Dynamic Media form
// (xmpDM:album / xmpDM:trackNumber / xmpDM:composer) and the
// xmpDM:artist / xmpDM:genre / xmpDM:releaseDate fallbacks media
// tools write. Readers that
// prefer XMP would otherwise keep showing pre-edit values, and
// XMP-only documents would read as untagged. Reading fills info
// gaps from XMP; editing rewrites the managed properties to match
// the revised info dictionary in the same incremental update,
// preserving unknown RDF properties verbatim. A packet that is not
// RDF at all is replaced with a fresh valid packet; a metadata
// stream we cannot decode (unknown filter, predictor parameters)
// refuses the edit rather than leaving stale XMP behind. Packets
// are size-capped both compressed and inflated.

const PDF_XMP_MAX_BYTES: usize = 4 * 1024 * 1024;
const XMP_NS_DC: &str = "http://purl.org/dc/elements/1.1/";
const XMP_NS_PDF: &str = "http://ns.adobe.com/pdf/1.3/";
const XMP_NS_XMP: &str = "http://ns.adobe.com/xap/1.0/";
const XMP_NS_RDF: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#";
const XMP_NS_DM: &str = "http://ns.adobe.com/xmp/1.0/DynamicMedia/";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct PdfXmpFields {
    title: Option<String>,
    creator: Option<String>,
    description: Option<String>,
    keywords: Option<String>,
    /// ISO 8601 as written in the packet.
    create_date: Option<String>,
    album: Option<String>,
    /// Normalized decimal integer (xmpDM:trackNumber has no total,
    /// unlike ID3 TRCK's N/M).
    track_number: Option<String>,
    composer: Option<String>,
    dm_artist: Option<String>,
    dm_genre: Option<String>,
    /// ISO 8601 as written in the packet.
    dm_release_date: Option<String>,
}

impl PdfXmpFields {
    fn any(&self) -> bool {
        self.title.is_some()
            || self.creator.is_some()
            || self.description.is_some()
            || self.keywords.is_some()
            || self.create_date.is_some()
            || self.album.is_some()
            || self.track_number.is_some()
            || self.composer.is_some()
            || self.dm_artist.is_some()
            || self.dm_genre.is_some()
            || self.dm_release_date.is_some()
    }
}

struct PdfXmpPacket {
    reference: (u32, u32),
    /// Existing metadata-stream dictionary (unknown keys preserved
    /// on rewrite, /Length and /Filter replaced).
    dict: Vec<(String, PdfValue)>,
    text: String,
    fields: PdfXmpFields,
}

enum PdfXmpState {
    Absent,
    Packet(Box<PdfXmpPacket>),
    /// /Metadata exists but its stream cannot be decoded here.
    Unreadable(String),
}

/// Catalog dictionary plus its reference, when /Root is a plain
/// indirect object.
fn pdf_catalog(data: &[u8], trailer: &PdfTrailer) -> Option<((u32, u32), Vec<(String, PdfValue)>)> {
    let (num, gen) = pdf_dict_get(&trailer.dict, "Root")?.as_ref()?;
    let dict = pdf_find_object_dict(data, trailer, num, gen)?;
    Some(((num, gen), dict))
}

/// Newest plain definition of an object with its stream body
/// decoded (no filter, or FlateDecode via core inflate, capped).
fn pdf_object_stream(
    data: &[u8],
    trailer: &PdfTrailer,
    num: u32,
    gen: u32,
) -> Result<(Vec<(String, PdfValue)>, Vec<u8>), String> {
    let mut offsets: Vec<usize> = Vec::new();
    if let Some(&offset) = trailer.xref_offsets.get(&num) {
        offsets.push(offset);
    }
    let mut i = 0usize;
    while i < data.len() {
        if data[i].is_ascii_digit() && (i == 0 || data[i - 1].is_ascii_whitespace()) {
            if let Ok((n, g, _, _)) = pdf_parse_indirect_full(data, i) {
                if n == num && g == gen && !offsets.contains(&i) {
                    offsets.push(i);
                }
            }
        }
        i += 1;
    }
    // Newest definition last in the file wins; xref offset first
    // only when it is also the newest, so try by descending offset.
    offsets.sort_unstable_by(|a, b| b.cmp(a));
    let mut last_err = "metadata object is not a plain object".to_string();
    for offset in offsets {
        match pdf_stream_at(data, offset, num, gen) {
            Ok(found) => return Ok(found),
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

fn pdf_stream_at(
    data: &[u8],
    offset: usize,
    num: u32,
    gen: u32,
) -> Result<(Vec<(String, PdfValue)>, Vec<u8>), String> {
    let (n, g, dict, mut pos) =
        pdf_parse_indirect_full(data, offset).map_err(|_| "unparseable object".to_string())?;
    if n != num || g != gen {
        return Err("object number mismatch".to_string());
    }
    while pos < data.len() && data[pos].is_ascii_whitespace() {
        pos += 1;
    }
    if !data[pos..].starts_with(b"stream") {
        return Err("metadata object has no stream".to_string());
    }
    pos += b"stream".len();
    // Stream data starts after CRLF or a single LF.
    if data[pos..].starts_with(b"\r\n") {
        pos += 2;
    } else if data.get(pos) == Some(&b'\n') {
        pos += 1;
    } else {
        return Err("malformed stream keyword".to_string());
    }
    let raw: &[u8] = match pdf_dict_get(&dict, "Length").and_then(PdfValue::as_int) {
        Some(len) if len >= 0 => {
            let len = len as usize;
            if len > PDF_XMP_MAX_BYTES {
                return Err("metadata stream too large".to_string());
            }
            data.get(pos..pos + len)
                .ok_or_else(|| "metadata stream truncated".to_string())?
        }
        _ => {
            let end = data[pos..]
                .windows(b"endstream".len())
                .position(|w| w == b"endstream")
                .ok_or_else(|| "metadata stream has no endstream".to_string())?;
            let mut slice = &data[pos..pos + end];
            while matches!(slice.last(), Some(b'\n' | b'\r')) {
                slice = &slice[..slice.len() - 1];
            }
            if slice.len() > PDF_XMP_MAX_BYTES {
                return Err("metadata stream too large".to_string());
            }
            slice
        }
    };
    if pdf_dict_get(&dict, "DecodeParms").is_some() || pdf_dict_get(&dict, "DP").is_some() {
        return Err("metadata stream uses decode parameters".to_string());
    }
    let flate = match pdf_dict_get(&dict, "Filter") {
        None => false,
        Some(PdfValue::Name(name)) if name == "FlateDecode" || name == "Fl" => true,
        Some(PdfValue::Array(items)) if items.len() == 1 => match &items[0] {
            PdfValue::Name(name) if name == "FlateDecode" || name == "Fl" => true,
            _ => return Err("metadata stream filter is not FlateDecode".to_string()),
        },
        _ => return Err("metadata stream filter is not FlateDecode".to_string()),
    };
    let decoded = if flate {
        // FlateDecode is zlib-wrapped DEFLATE; core inflate is raw,
        // so unwrap and verify the Adler-32 trailer. A bare raw
        // stream (seen from some producers) is tried as-is.
        let zlib = raw.len() >= 6
            && raw[0] & 0x0F == 8
            && ((raw[0] as u32) << 8 | raw[1] as u32) % 31 == 0
            && raw[1] & 0x20 == 0;
        if zlib {
            let out =
                crate::archive::inflate_capped(&raw[2..raw.len() - 4], PDF_XMP_MAX_BYTES as u64)
                    .map_err(|_| "metadata stream does not inflate".to_string())?;
            let (mut a, mut b) = (1u32, 0u32);
            for &byte in &out {
                a = (a + byte as u32) % 65_521;
                b = (b + a) % 65_521;
            }
            let expected = u32::from_be_bytes([
                raw[raw.len() - 4],
                raw[raw.len() - 3],
                raw[raw.len() - 2],
                raw[raw.len() - 1],
            ]);
            if (b << 16 | a) != expected {
                return Err("metadata stream Adler-32 mismatch".to_string());
            }
            out
        } else {
            crate::archive::inflate_capped(raw, PDF_XMP_MAX_BYTES as u64)
                .map_err(|_| "metadata stream does not inflate".to_string())?
        }
    } else {
        raw.to_vec()
    };
    Ok((dict, decoded))
}

fn pdf_xmp_state(data: &[u8], trailer: &PdfTrailer) -> PdfXmpState {
    let Some((_, catalog)) = pdf_catalog(data, trailer) else {
        return PdfXmpState::Absent;
    };
    let Some(metadata) = pdf_dict_get(&catalog, "Metadata") else {
        return PdfXmpState::Absent;
    };
    let Some(reference) = metadata.as_ref() else {
        return PdfXmpState::Unreadable("/Metadata is not an indirect stream".to_string());
    };
    match pdf_object_stream(data, trailer, reference.0, reference.1) {
        Ok((dict, bytes)) => {
            let text = String::from_utf8_lossy(&bytes)
                .trim_start_matches('\u{FEFF}')
                .to_string();
            let fields = xmp_parse_fields(&text);
            PdfXmpState::Packet(Box::new(PdfXmpPacket {
                reference,
                dict,
                text,
                fields,
            }))
        }
        Err(e) => PdfXmpState::Unreadable(e),
    }
}

// Minimal bounded XML scanning for XMP packets: tags with quoted
// attributes, comments/CDATA/processing instructions skipped. This
// is deliberately not a general XML parser; it only needs to find
// and excise the managed properties while leaving every other byte
// of the packet untouched.

struct XmlTag {
    start: usize,
    /// Offset just past `>`.
    end: usize,
    name: String,
    closing: bool,
    self_closing: bool,
    /// (qname, raw value, span incl. preceding whitespace)
    attrs: Vec<(String, String, usize, usize)>,
}

fn xmp_scan_tags(text: &str) -> Vec<XmlTag> {
    let bytes = text.as_bytes();
    let mut tags = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() && tags.len() < 65_536 {
        if bytes[i] != b'<' {
            i += 1;
            continue;
        }
        let rest = &text[i..];
        if rest.starts_with("<!--") {
            i += rest.find("-->").map(|e| e + 3).unwrap_or(rest.len());
            continue;
        }
        if rest.starts_with("<![CDATA[") {
            i += rest.find("]]>").map(|e| e + 3).unwrap_or(rest.len());
            continue;
        }
        if rest.starts_with("<?") {
            i += rest.find("?>").map(|e| e + 2).unwrap_or(rest.len());
            continue;
        }
        if rest.starts_with("<!") {
            i += rest.find('>').map(|e| e + 1).unwrap_or(rest.len());
            continue;
        }
        // Find the closing '>' respecting quoted attribute values.
        let mut j = i + 1;
        let mut quote: Option<u8> = None;
        while j < bytes.len() {
            match (quote, bytes[j]) {
                (Some(q), b) if b == q => quote = None,
                (None, q @ (b'"' | b'\'')) => quote = Some(q),
                (None, b'>') => break,
                _ => {}
            }
            j += 1;
        }
        if j >= bytes.len() {
            break;
        }
        let inner = &text[i + 1..j];
        let (closing, inner) = match inner.strip_prefix('/') {
            Some(rest) => (true, rest),
            None => (false, inner),
        };
        let self_closing = !closing && inner.trim_end().ends_with('/');
        let name_end = inner
            .find(|c: char| c.is_whitespace() || c == '/')
            .unwrap_or(inner.len());
        let name = inner[..name_end].to_string();
        if name.is_empty() {
            i = j + 1;
            continue;
        }
        let mut attrs = Vec::new();
        if !closing {
            let attr_base = i + 1 + usize::from(closing) + name_end;
            let attr_text = &inner[name_end..];
            let ab = attr_text.as_bytes();
            let mut k = 0usize;
            while k < ab.len() {
                let ws_start = k;
                while k < ab.len() && ab[k].is_ascii_whitespace() {
                    k += 1;
                }
                if k >= ab.len() || ab[k] == b'/' {
                    break;
                }
                let name_start = k;
                while k < ab.len() && !ab[k].is_ascii_whitespace() && ab[k] != b'=' && ab[k] != b'/'
                {
                    k += 1;
                }
                let attr_name = &attr_text[name_start..k];
                while k < ab.len() && ab[k].is_ascii_whitespace() {
                    k += 1;
                }
                let mut value = String::new();
                if k < ab.len() && ab[k] == b'=' {
                    k += 1;
                    while k < ab.len() && ab[k].is_ascii_whitespace() {
                        k += 1;
                    }
                    if k < ab.len() && (ab[k] == b'"' || ab[k] == b'\'') {
                        let q = ab[k];
                        k += 1;
                        let value_start = k;
                        while k < ab.len() && ab[k] != q {
                            k += 1;
                        }
                        value = attr_text[value_start..k].to_string();
                        k = (k + 1).min(ab.len());
                    }
                }
                if !attr_name.is_empty() {
                    attrs.push((
                        attr_name.to_string(),
                        value,
                        attr_base + ws_start,
                        attr_base + k,
                    ));
                }
            }
        }
        tags.push(XmlTag {
            start: i,
            end: j + 1,
            name,
            closing,
            self_closing,
            attrs,
        });
        i = j + 1;
    }
    tags
}

/// xmlns prefix -> namespace URI declarations anywhere in the packet.
fn xmp_namespaces(tags: &[XmlTag]) -> Vec<(String, String)> {
    let mut map: Vec<(String, String)> = Vec::new();
    for tag in tags {
        for (name, value, _, _) in &tag.attrs {
            if let Some(prefix) = name.strip_prefix("xmlns:") {
                if !map.iter().any(|(p, _)| p == prefix) {
                    map.push((prefix.to_string(), value.clone()));
                }
            }
        }
    }
    map
}

/// True when `qname` names `local` in namespace `uri` (conventional
/// prefix accepted when the packet never declares it).
fn xmp_qname_is(
    qname: &str,
    namespaces: &[(String, String)],
    conventional: &str,
    uri: &str,
    local: &str,
) -> bool {
    let Some((prefix, name)) = qname.split_once(':') else {
        return false;
    };
    if name != local {
        return false;
    }
    match namespaces.iter().find(|(p, _)| p == prefix) {
        Some((_, declared)) => declared == uri,
        None => prefix == conventional,
    }
}

/// Managed properties: (conventional prefix, namespace, local name).
/// ModifyDate/MetadataDate are removal-only (restamped on write).
const XMP_MANAGED: [(&str, &str, &str); 13] = [
    ("dc", XMP_NS_DC, "title"),
    ("dc", XMP_NS_DC, "creator"),
    ("dc", XMP_NS_DC, "description"),
    ("pdf", XMP_NS_PDF, "Keywords"),
    ("xmp", XMP_NS_XMP, "CreateDate"),
    ("xmpDM", XMP_NS_DM, "album"),
    ("xmpDM", XMP_NS_DM, "trackNumber"),
    ("xmpDM", XMP_NS_DM, "composer"),
    ("xmpDM", XMP_NS_DM, "artist"),
    ("xmpDM", XMP_NS_DM, "genre"),
    ("xmpDM", XMP_NS_DM, "releaseDate"),
    ("xmp", XMP_NS_XMP, "ModifyDate"),
    ("xmp", XMP_NS_XMP, "MetadataDate"),
];
/// Value-bearing managed properties (all but the removal-only
/// ModifyDate/MetadataDate stamps).
const XMP_VALUE_FIELDS: usize = 11;

fn xmp_is_managed(qname: &str, namespaces: &[(String, String)]) -> bool {
    XMP_MANAGED
        .iter()
        .any(|(prefix, uri, local)| xmp_qname_is(qname, namespaces, prefix, uri, local))
}

fn xmp_decode_entities(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        let tail = &rest[at..];
        let Some(semi) = tail.find(';').filter(|e| *e <= 12) else {
            out.push('&');
            rest = &tail[1..];
            continue;
        };
        let entity = &tail[1..semi];
        let decoded = match entity {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ => entity
                .strip_prefix("#x")
                .or_else(|| entity.strip_prefix("#X"))
                .and_then(|hex| u32::from_str_radix(hex, 16).ok())
                .or_else(|| {
                    entity
                        .strip_prefix('#')
                        .and_then(|dec| dec.parse::<u32>().ok())
                })
                .and_then(char::from_u32),
        };
        match decoded {
            Some(c) => out.push(c),
            None => out.push_str(&tail[..=semi]),
        }
        rest = &tail[semi + 1..];
    }
    out.push_str(rest);
    out
}

/// Text content of an XML fragment: CDATA verbatim, tags dropped,
/// entities decoded.
fn xmp_inner_text(fragment: &str) -> String {
    let mut out = String::new();
    let mut rest = fragment;
    loop {
        if let Some(at) = rest.find("<![CDATA[") {
            out.push_str(&xmp_strip_tags(&rest[..at]));
            let tail = &rest[at + 9..];
            match tail.find("]]>") {
                Some(end) => {
                    out.push_str(&tail[..end]);
                    rest = &tail[end + 3..];
                }
                None => {
                    out.push_str(tail);
                    break;
                }
            }
        } else {
            out.push_str(&xmp_strip_tags(rest));
            break;
        }
    }
    xmp_decode_entities(&out)
}

fn xmp_strip_tags(fragment: &str) -> String {
    let mut out = String::new();
    let mut rest = fragment;
    while let Some(at) = rest.find('<') {
        out.push_str(&rest[..at]);
        match rest[at..].find('>') {
            Some(end) => rest = &rest[at + end + 1..],
            None => {
                rest = "";
                break;
            }
        }
    }
    out.push_str(rest);
    out
}

fn xmp_clean_value(raw: String) -> Option<String> {
    let value = raw.trim().to_string();
    if value.is_empty() {
        None
    } else {
        Some(value.chars().take(MAX_TAG_VALUE_CHARS).collect())
    }
}

/// Value of one managed element's inner XML: rdf:Alt/Seq/Bag items
/// (x-default preferred, creator items joined), else plain text.
fn xmp_element_value(inner: &str, join_items: bool) -> Option<String> {
    let tags = xmp_scan_tags(inner);
    let namespaces = xmp_namespaces(&tags);
    let mut items: Vec<(Option<String>, String)> = Vec::new();
    let mut idx = 0usize;
    while idx < tags.len() {
        let tag = &tags[idx];
        if !tag.closing
            && !tag.self_closing
            && xmp_qname_is(&tag.name, &namespaces, "rdf", XMP_NS_RDF, "li")
        {
            let lang = tag
                .attrs
                .iter()
                .find(|(name, _, _, _)| name == "xml:lang")
                .map(|(_, value, _, _)| value.clone());
            let mut depth = 1usize;
            let mut close_start = inner.len();
            let mut j = idx + 1;
            while j < tags.len() {
                if tags[j].name == tag.name {
                    if tags[j].closing {
                        depth -= 1;
                        if depth == 0 {
                            close_start = tags[j].start;
                            break;
                        }
                    } else if !tags[j].self_closing {
                        depth += 1;
                    }
                }
                j += 1;
            }
            if let Some(value) = xmp_clean_value(xmp_inner_text(&inner[tag.end..close_start])) {
                items.push((lang, value));
            }
            idx = j;
        }
        idx += 1;
    }
    if items.is_empty() {
        return xmp_clean_value(xmp_inner_text(inner));
    }
    if join_items {
        return xmp_clean_value(
            items
                .into_iter()
                .map(|(_, value)| value)
                .collect::<Vec<_>>()
                .join(", "),
        );
    }
    if let Some((_, value)) = items
        .iter()
        .find(|(lang, _)| lang.as_deref() == Some("x-default"))
    {
        return Some(value.clone());
    }
    items.into_iter().next().map(|(_, value)| value)
}

/// xmpDM:trackNumber is a bare integer: normalize leading zeros,
/// reject anything else (signs, N/M totals, overflow) as absent
/// rather than guessing a track the packet does not state.
fn xmp_clean_track(value: Option<String>) -> Option<String> {
    let value = value?;
    if value.is_empty() || value.len() > 10 || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    value.parse::<u32>().ok().map(|n| n.to_string())
}

fn xmp_parse_fields(text: &str) -> PdfXmpFields {
    let tags = xmp_scan_tags(text);
    let namespaces = xmp_namespaces(&tags);
    let mut fields = PdfXmpFields::default();
    fn slot<'a>(fields: &'a mut PdfXmpFields, local: &str) -> &'a mut Option<String> {
        match local {
            "title" => &mut fields.title,
            "creator" => &mut fields.creator,
            "description" => &mut fields.description,
            "Keywords" => &mut fields.keywords,
            "album" => &mut fields.album,
            "trackNumber" => &mut fields.track_number,
            "composer" => &mut fields.composer,
            "artist" => &mut fields.dm_artist,
            "genre" => &mut fields.dm_genre,
            "releaseDate" => &mut fields.dm_release_date,
            _ => &mut fields.create_date,
        }
    }
    fn clean(local: &str, value: Option<String>) -> Option<String> {
        if local == "trackNumber" {
            xmp_clean_track(value)
        } else {
            value
        }
    }
    for (idx, tag) in tags.iter().enumerate() {
        // Attribute forms on rdf:Description and friends.
        for (name, value, _, _) in &tag.attrs {
            for (prefix, uri, local) in XMP_MANAGED[..XMP_VALUE_FIELDS].iter() {
                if xmp_qname_is(name, &namespaces, prefix, uri, local) {
                    let target = slot(&mut fields, local);
                    if target.is_none() {
                        *target = clean(local, xmp_clean_value(xmp_decode_entities(value)));
                    }
                }
            }
        }
        if tag.closing || tag.self_closing {
            continue;
        }
        for (prefix, uri, local) in XMP_MANAGED[..XMP_VALUE_FIELDS].iter() {
            if !xmp_qname_is(&tag.name, &namespaces, prefix, uri, local) {
                continue;
            }
            let mut depth = 1usize;
            let mut close_start = text.len();
            for later in &tags[idx + 1..] {
                if later.name == tag.name {
                    if later.closing {
                        depth -= 1;
                        if depth == 0 {
                            close_start = later.start;
                            break;
                        }
                    } else if !later.self_closing {
                        depth += 1;
                    }
                }
            }
            let target = slot(&mut fields, local);
            if target.is_none() {
                *target = clean(
                    local,
                    xmp_element_value(
                        &text[tag.end..close_start],
                        matches!(*local, "creator" | "composer"),
                    ),
                );
            }
        }
    }
    fields
}

fn xmp_escape_text(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            c if (c as u32) < 0x20 && !matches!(c, '\t' | '\n' | '\r') => {}
            c => out.push(c),
        }
    }
    out
}

fn xmp_now_iso() -> String {
    let unix = crate::entry::now_unix();
    let secs = unix.rem_euclid(86_400);
    format!(
        "{}T{:02}:{:02}:{:02}Z",
        format_date_utc(unix),
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

/// PDF date `D:YYYYMMDDHHmmSS+HH'mm'` -> ISO 8601, preserving the
/// precision the info dictionary actually carries.
fn pdf_date_to_iso(value: &str) -> Option<String> {
    let body = value.strip_prefix("D:").unwrap_or(value);
    let digits: String = body.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.len() < 4 {
        return None;
    }
    let mut out = digits[..4].to_string();
    if digits.len() >= 6 {
        out.push_str(&format!("-{}", &digits[4..6]));
    }
    if digits.len() >= 8 {
        out.push_str(&format!("-{}", &digits[6..8]));
    }
    if digits.len() >= 10 {
        out.push_str(&format!("T{}", &digits[8..10]));
    }
    if digits.len() >= 12 {
        out.push_str(&format!(":{}", &digits[10..12]));
    }
    if digits.len() >= 14 {
        out.push_str(&format!(":{}", &digits[12..14]));
    }
    let tail = &body[digits.len()..];
    if tail.starts_with('Z') {
        out.push('Z');
    } else if (tail.starts_with('+') || tail.starts_with('-')) && tail.len() >= 3 {
        let sign = &tail[..1];
        let hh = &tail[1..3];
        let mm: String = tail[3..]
            .chars()
            .filter(|c| c.is_ascii_digit())
            .take(2)
            .collect();
        out.push_str(&format!("{sign}{hh}:{:0<2}", mm));
    }
    Some(out)
}

fn xmp_description(fields: &PdfXmpFields) -> String {
    let mut out = String::from(
        "<rdf:Description rdf:about=\"\" \
         xmlns:dc=\"http://purl.org/dc/elements/1.1/\" \
         xmlns:pdf=\"http://ns.adobe.com/pdf/1.3/\" \
         xmlns:xmp=\"http://ns.adobe.com/xap/1.0/\" \
         xmlns:xmpDM=\"http://ns.adobe.com/xmp/1.0/DynamicMedia/\">",
    );
    if let Some(title) = &fields.title {
        out.push_str(&format!(
            "<dc:title><rdf:Alt><rdf:li xml:lang=\"x-default\">{}</rdf:li></rdf:Alt></dc:title>",
            xmp_escape_text(title)
        ));
    }
    if let Some(creator) = &fields.creator {
        out.push_str(&format!(
            "<dc:creator><rdf:Seq><rdf:li>{}</rdf:li></rdf:Seq></dc:creator>",
            xmp_escape_text(creator)
        ));
    }
    if let Some(description) = &fields.description {
        out.push_str(&format!(
            "<dc:description><rdf:Alt><rdf:li xml:lang=\"x-default\">{}</rdf:li></rdf:Alt></dc:description>",
            xmp_escape_text(description)
        ));
    }
    if let Some(keywords) = &fields.keywords {
        out.push_str(&format!(
            "<pdf:Keywords>{}</pdf:Keywords>",
            xmp_escape_text(keywords)
        ));
    }
    if let Some(create_date) = &fields.create_date {
        out.push_str(&format!(
            "<xmp:CreateDate>{}</xmp:CreateDate>",
            xmp_escape_text(create_date)
        ));
    }
    if let Some(album) = &fields.album {
        out.push_str(&format!(
            "<xmpDM:album>{}</xmpDM:album>",
            xmp_escape_text(album)
        ));
    }
    if let Some(track) = &fields.track_number {
        out.push_str(&format!(
            "<xmpDM:trackNumber>{}</xmpDM:trackNumber>",
            xmp_escape_text(track)
        ));
    }
    if let Some(composer) = &fields.composer {
        out.push_str(&format!(
            "<xmpDM:composer>{}</xmpDM:composer>",
            xmp_escape_text(composer)
        ));
    }
    if let Some(artist) = &fields.dm_artist {
        out.push_str(&format!(
            "<xmpDM:artist>{}</xmpDM:artist>",
            xmp_escape_text(artist)
        ));
    }
    if let Some(genre) = &fields.dm_genre {
        out.push_str(&format!(
            "<xmpDM:genre>{}</xmpDM:genre>",
            xmp_escape_text(genre)
        ));
    }
    if let Some(release_date) = &fields.dm_release_date {
        out.push_str(&format!(
            "<xmpDM:releaseDate>{}</xmpDM:releaseDate>",
            xmp_escape_text(release_date)
        ));
    }
    let now = xmp_now_iso();
    out.push_str(&format!(
        "<xmp:ModifyDate>{now}</xmp:ModifyDate><xmp:MetadataDate>{now}</xmp:MetadataDate>"
    ));
    out.push_str("</rdf:Description>");
    out
}

fn xmp_fresh_packet(fields: &PdfXmpFields) -> String {
    format!(
        "<?xpacket begin=\"\u{FEFF}\" id=\"W5M0MpCehiHzreSzNTczkc9d\"?>\n\
         <x:xmpmeta xmlns:x=\"adobe:ns:meta/\">\
         <rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\">{}</rdf:RDF>\
         </x:xmpmeta>\n<?xpacket end=\"w\"?>",
        xmp_description(fields)
    )
}

/// Rewrite a packet's managed properties to `fields`, preserving
/// every other byte. Non-RDF packets become a fresh valid packet.
fn xmp_rewrite_packet(text: &str, fields: &PdfXmpFields) -> String {
    let tags = xmp_scan_tags(text);
    let namespaces = xmp_namespaces(&tags);
    let rdf_qname = tags
        .iter()
        .find(|tag| !tag.closing && xmp_qname_is(&tag.name, &namespaces, "rdf", XMP_NS_RDF, "RDF"))
        .map(|tag| tag.name.clone());
    let Some(rdf_qname) = rdf_qname else {
        return xmp_fresh_packet(fields);
    };
    let mut removals: Vec<(usize, usize)> = Vec::new();
    for (idx, tag) in tags.iter().enumerate() {
        for (name, _, span_start, span_end) in &tag.attrs {
            if xmp_is_managed(name, &namespaces) {
                removals.push((*span_start, *span_end));
            }
        }
        if tag.closing || !xmp_is_managed(&tag.name, &namespaces) {
            continue;
        }
        if tag.self_closing {
            removals.push((tag.start, tag.end));
            continue;
        }
        let mut depth = 1usize;
        let mut span_end = tag.end;
        for later in &tags[idx + 1..] {
            if later.name == tag.name {
                if later.closing {
                    depth -= 1;
                    if depth == 0 {
                        span_end = later.end;
                        break;
                    }
                } else if !later.self_closing {
                    depth += 1;
                }
            }
        }
        removals.push((tag.start, span_end));
    }
    removals.sort_unstable();
    let mut cleaned = String::with_capacity(text.len());
    let mut cursor = 0usize;
    for (start, end) in removals {
        if start < cursor {
            continue;
        }
        cleaned.push_str(&text[cursor..start]);
        cursor = end;
    }
    cleaned.push_str(&text[cursor..]);
    let closing = format!("</{rdf_qname}>");
    match cleaned.rfind(&closing) {
        Some(at) => {
            cleaned.insert_str(at, &xmp_description(fields));
            cleaned
        }
        None => xmp_fresh_packet(fields),
    }
}

/// Desired XMP state after an edit: edited fields follow the
/// revised info dictionary exactly (removals included); unedited
/// fields keep the info value, falling back to the existing XMP
/// value so an unrelated edit never drops XMP-only metadata.
fn pdf_xmp_desired(
    revised: &[(String, PdfValue)],
    existing: &PdfXmpFields,
    edits: &[TagEdit],
) -> PdfXmpFields {
    let edited = |field: TagField| edits.iter().any(|edit| edit.field == field);
    let pick = |field: TagField, key: &str, current: &Option<String>| -> Option<String> {
        if edited(field) {
            pdf_info_string(revised, key)
        } else {
            pdf_info_string(revised, key).or_else(|| current.clone())
        }
    };
    // Album/Track/Composer live only in XMP: an edit sets/removes
    // them there, an unrelated edit preserves them verbatim.
    let pick_dm = |field: TagField, current: &Option<String>| -> Option<String> {
        match edits.iter().find(|edit| edit.field == field) {
            Some(edit) => edit.value.clone(),
            None => current.clone(),
        }
    };
    // xmpDM artist/genre/releaseDate mirror their canonical field
    // when the packet already carries them (so no stale copy
    // resurrects) or when that field is the one being edited;
    // otherwise they are not invented.
    let mirror =
        |field: TagField, current: &Option<String>, canonical: &Option<String>| -> Option<String> {
            if edited(field) {
                canonical.clone()
            } else if current.is_some() {
                canonical.clone().or_else(|| current.clone())
            } else {
                None
            }
        };
    let create_date = if edited(TagField::Year) {
        pdf_info_string(revised, "CreationDate").and_then(|value| pdf_date_to_iso(&value))
    } else {
        pdf_info_string(revised, "CreationDate")
            .and_then(|value| pdf_date_to_iso(&value))
            .or_else(|| existing.create_date.clone())
    };
    let creator = pick(TagField::Artist, "Author", &existing.creator);
    let keywords = pick(TagField::Genre, "Keywords", &existing.keywords);
    PdfXmpFields {
        title: pick(TagField::Title, "Title", &existing.title),
        dm_artist: mirror(TagField::Artist, &existing.dm_artist, &creator),
        creator,
        description: pick(TagField::Comment, "Subject", &existing.description),
        dm_genre: mirror(TagField::Genre, &existing.dm_genre, &keywords),
        keywords,
        dm_release_date: mirror(TagField::Year, &existing.dm_release_date, &create_date),
        create_date,
        album: pick_dm(TagField::Album, &existing.album),
        track_number: pick_dm(TagField::Track, &existing.track_number)
            .and_then(|value| xmp_clean_track(Some(value))),
        composer: pick_dm(TagField::Composer, &existing.composer),
    }
}

/// Allocate a fresh object number at/after /Size, skipping defined
/// objects and numbers already claimed by this update.
fn pdf_allocate_object(data: &[u8], trailer: &PdfTrailer, taken: &[u32]) -> u32 {
    let size = pdf_dict_get(&trailer.dict, "Size")
        .and_then(PdfValue::as_int)
        .filter(|s| *s > 0)
        .unwrap_or(1) as u32;
    let mut num = size.max(1);
    while taken.contains(&num) || pdf_find_object_dict(data, trailer, num, 0).is_some() {
        num += 1;
    }
    num
}

/// Objects revising the catalog + metadata stream so the packet
/// reads as `fields`. Returns (objects, new /Root value).
fn pdf_xmp_sync_objects(
    data: &[u8],
    trailer: &PdfTrailer,
    state: &PdfXmpState,
    fields: &PdfXmpFields,
    taken: &[u32],
) -> Option<(Vec<PdfAppendObject>, PdfValue)> {
    let ((root_num, root_gen), catalog) = pdf_catalog(data, trailer)?;
    let (packet_text, metadata_ref, mut metadata_dict) = match state {
        PdfXmpState::Packet(packet) => (
            xmp_rewrite_packet(&packet.text, fields),
            if packet.reference.1 < 65_535 {
                (packet.reference.0, packet.reference.1 + 1)
            } else {
                packet.reference
            },
            packet.dict.clone(),
        ),
        PdfXmpState::Absent => (
            xmp_fresh_packet(fields),
            (pdf_allocate_object(data, trailer, taken), 0),
            Vec::new(),
        ),
        PdfXmpState::Unreadable(_) => return None,
    };
    metadata_dict
        .retain(|(key, _)| !matches!(key.as_str(), "Length" | "Filter" | "DecodeParms" | "DP"));
    if pdf_dict_get(&metadata_dict, "Type").is_none() {
        metadata_dict.push(("Type".to_string(), PdfValue::Name("Metadata".to_string())));
    }
    if pdf_dict_get(&metadata_dict, "Subtype").is_none() {
        metadata_dict.push(("Subtype".to_string(), PdfValue::Name("XML".to_string())));
    }
    metadata_dict.push((
        "Length".to_string(),
        PdfValue::Number(packet_text.len().to_string()),
    ));
    let mut cleaned_catalog: Vec<(String, PdfValue)> = catalog
        .into_iter()
        .filter(|(key, _)| key != "Metadata")
        .collect();
    cleaned_catalog.push((
        "Metadata".to_string(),
        PdfValue::Ref(metadata_ref.0, metadata_ref.1),
    ));
    let new_root_gen = if root_gen < 65_535 {
        root_gen + 1
    } else {
        root_gen
    };
    Some((
        vec![
            PdfAppendObject {
                num: metadata_ref.0,
                gen: metadata_ref.1,
                dict: metadata_dict,
                stream: Some(packet_text.into_bytes()),
            },
            PdfAppendObject::dict(root_num, new_root_gen, cleaned_catalog),
        ],
        PdfValue::Ref(root_num, new_root_gen),
    ))
}

fn edit_pdf(data: &[u8], edits: &[TagEdit]) -> PropertiesResult<Vec<u8>> {
    // Album/Track/Composer have no info-dictionary equivalent and
    // are stored in XMP Dynamic Media; Track there is a bare
    // integer, so an N/M total is refused rather than truncated.
    let mut edits: Vec<TagEdit> = edits.to_vec();
    for edit in &mut edits {
        if edit.field == TagField::Track {
            if let Some(value) = &edit.value {
                if value.contains('/') {
                    return Err(PropertiesError::Unsupported(format!(
                        "PDF Track total in {value:?} (xmpDM:trackNumber is a single integer with no total)"
                    )));
                }
                edit.value = Some(xmp_clean_track(Some(value.clone())).ok_or_else(|| {
                    PropertiesError::Invalid(format!("Track must be a number, got {value:?}"))
                })?);
            }
        }
    }
    let edits = &edits[..];
    pdf_refuse_signed(data)?;
    let trailer = pdf_parse_trailer(data)?;
    // Setting an XMP-only field needs a catalog to hang /Metadata
    // off; without one the edit would silently vanish.
    if edits
        .iter()
        .any(|edit| pdf_field_key(edit.field).is_none() && edit.value.is_some())
        && pdf_catalog(data, &trailer).is_none()
    {
        return Err(PropertiesError::Unsupported(
            "PDF Album/Track/Composer editing (catalog is not a plain object, nowhere to store XMP)"
                .to_string(),
        ));
    }
    let (info, existing_ref) = pdf_info_dict(data, &trailer)?;
    let mut revised: Vec<(String, PdfValue)> = info.clone();
    for edit in edits {
        let Some(key) = pdf_field_key(edit.field) else {
            continue;
        };
        let existing_value = pdf_info_string(&info, key);
        revised.retain(|(k, _)| k != key);
        if let Some(value) = &edit.value {
            let stored = if edit.field == TagField::Year {
                pdf_creation_date(value, existing_value.as_deref())?
            } else {
                value.clone()
            };
            revised.push((key.to_string(), PdfValue::Str(pdf_encode_text(&stored))));
        }
    }
    let normalized = |dict: &[(String, PdfValue)]| {
        let mut rows: Vec<(String, PdfValue)> = dict.to_vec();
        rows.sort_by(|a, b| a.0.cmp(&b.0));
        rows
    };
    let info_changed = normalized(&revised) != normalized(&info);
    // Keep the XMP packet in step: XMP-preferring readers must not
    // keep showing pre-edit values, and a stale packet is repaired
    // even when the info edit itself is a no-op.
    let xmp_state = pdf_xmp_state(data, &trailer);
    let existing_xmp = match &xmp_state {
        PdfXmpState::Packet(packet) => packet.fields.clone(),
        _ => PdfXmpFields::default(),
    };
    let desired_xmp = pdf_xmp_desired(&revised, &existing_xmp, edits);
    // An XMP-only field being set is a change even when the info
    // dictionary does not move; removing one from a packetless
    // file is a no-op that appends nothing.
    let xmp_only_set = edits
        .iter()
        .any(|edit| pdf_field_key(edit.field).is_none() && edit.value.is_some());
    let xmp_only_edited = edits.iter().any(|edit| pdf_field_key(edit.field).is_none());
    let xmp_needed = match &xmp_state {
        PdfXmpState::Packet(packet) => packet.fields != desired_xmp,
        PdfXmpState::Absent => {
            (info_changed || xmp_only_set)
                && desired_xmp.any()
                && pdf_catalog(data, &trailer).is_some()
        }
        PdfXmpState::Unreadable(reason) => {
            if info_changed || xmp_only_edited {
                return Err(PropertiesError::Unsupported(format!(
                    "PDF XMP metadata cannot be synced ({reason}); refusing to leave it stale"
                )));
            }
            false
        }
    };
    if !info_changed && !xmp_needed {
        return Ok(data.to_vec());
    }
    let root = pdf_dict_get(&trailer.dict, "Root")
        .cloned()
        .ok_or_else(|| pdf_invalid("trailer has no /Root"))?;
    let mut objects: Vec<PdfAppendObject> = Vec::new();
    let (num, gen, mut size) = pdf_info_target(data, &trailer, existing_ref);
    let info_ref = if info_changed {
        revised.retain(|(k, _)| k != "ModDate");
        revised.push((
            "ModDate".to_string(),
            PdfValue::Str(pdf_now_date().into_bytes()),
        ));
        objects.push(PdfAppendObject::dict(num, gen, revised));
        (num, gen)
    } else if let Some(reference) = existing_ref {
        reference
    } else {
        // XMP-only repair with no info object yet: append the
        // (unchanged) info dictionary so the trailer /Info the
        // update carries points at a real object.
        objects.push(PdfAppendObject::dict(num, gen, revised));
        (num, gen)
    };
    let mut new_root = root;
    if xmp_needed {
        match pdf_xmp_sync_objects(data, &trailer, &xmp_state, &desired_xmp, &[info_ref.0]) {
            Some((xmp_objects, synced_root)) => {
                objects.extend(xmp_objects);
                new_root = synced_root;
            }
            None => {
                return Err(PropertiesError::Unsupported(
                    "PDF XMP metadata cannot be synced (catalog is not a plain object)".to_string(),
                ));
            }
        }
    }
    size = objects
        .iter()
        .map(|object| object.num + 1)
        .max()
        .unwrap_or(0)
        .max(size);
    Ok(pdf_append_update(
        data, &trailer, &objects, info_ref, new_root, size,
    ))
}

fn strip_pdf(
    data: &[u8],
    options: StripOptions,
    removed: &mut Vec<String>,
) -> PropertiesResult<Vec<u8>> {
    pdf_refuse_signed(data)?;
    let trailer = pdf_parse_trailer(data)?;
    let (info, existing_ref) = pdf_info_dict(data, &trailer)?;
    let mut revised = info.clone();
    if options.all_tags {
        for (key, _) in &info {
            removed.push(format!("PDF info /{key}"));
        }
        revised.clear();
    } else if options.comments {
        if pdf_dict_get(&info, "Subject").is_some() {
            removed.push("PDF info /Subject".to_string());
        }
        revised.retain(|(k, _)| k != "Subject");
    }
    // XMP metadata (may carry EXIF/GPS) hangs off the catalog.
    let root = pdf_dict_get(&trailer.dict, "Root")
        .cloned()
        .ok_or_else(|| pdf_invalid("trailer has no /Root"))?;
    let mut objects: Vec<PdfAppendObject> = Vec::new();
    let mut new_root = root.clone();
    if options.exif || options.all_tags {
        if let Some((root_num, root_gen)) = root.as_ref() {
            if let Some(catalog) = pdf_find_object_dict(data, &trailer, root_num, root_gen) {
                if pdf_dict_get(&catalog, "Metadata").is_some() {
                    let cleaned: Vec<(String, PdfValue)> = catalog
                        .into_iter()
                        .filter(|(k, _)| k != "Metadata")
                        .collect();
                    let gen = if root_gen < 65_535 {
                        root_gen + 1
                    } else {
                        root_gen
                    };
                    objects.push(PdfAppendObject::dict(root_num, gen, cleaned));
                    new_root = PdfValue::Ref(root_num, gen);
                    removed.push("PDF XMP /Metadata stream reference".to_string());
                    // Name the Dynamic Media fields that go with
                    // it when the packet is readable; an
                    // unreadable packet still strips by reference.
                    if let PdfXmpState::Packet(packet) = pdf_xmp_state(data, &trailer) {
                        for (present, name) in [
                            (packet.fields.album.is_some(), "PDF XMP xmpDM:album"),
                            (
                                packet.fields.track_number.is_some(),
                                "PDF XMP xmpDM:trackNumber",
                            ),
                            (packet.fields.composer.is_some(), "PDF XMP xmpDM:composer"),
                        ] {
                            if present {
                                removed.push(name.to_string());
                            }
                        }
                    }
                }
            }
        }
    } else if options.comments {
        // The subject also lives in XMP as dc:description; leaving
        // it would resurrect the comment on the next read.
        let xmp_state = pdf_xmp_state(data, &trailer);
        match &xmp_state {
            PdfXmpState::Packet(packet) if packet.fields.description.is_some() => {
                let mut fields = packet.fields.clone();
                fields.description = None;
                if let Some((xmp_objects, synced_root)) =
                    pdf_xmp_sync_objects(data, &trailer, &xmp_state, &fields, &[])
                {
                    objects.extend(xmp_objects);
                    new_root = synced_root;
                    removed.push("PDF XMP dc:description".to_string());
                }
            }
            PdfXmpState::Unreadable(reason) => {
                return Err(PropertiesError::Unsupported(format!(
                    "PDF XMP metadata cannot be checked for a description ({reason})"
                )));
            }
            _ => {}
        }
    }
    if revised == info && objects.is_empty() {
        return Ok(data.to_vec());
    }
    let (num, gen, size) = pdf_info_target(data, &trailer, existing_ref);
    let size = objects
        .iter()
        .map(|object| object.num + 1)
        .max()
        .unwrap_or(0)
        .max(size);
    // XMP-only strip: keep pointing at the existing info object
    // instead of appending an unchanged revision of it.
    let info_ref = if revised == info {
        existing_ref.unwrap_or((num, gen))
    } else {
        objects.push(PdfAppendObject::dict(num, gen, revised));
        (num, gen)
    };
    Ok(pdf_append_update(
        data, &trailer, &objects, info_ref, new_root, size,
    ))
}

// --- Dispatch --------------------------------------------------------------

/// Read embedded tags (Details tab values) by magic bytes.
pub fn read_tags(path: &Path) -> PropertiesResult<TagSet> {
    let meta = match fs::metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(PropertiesError::NotFound(path.to_path_buf()));
        }
        Err(e) => return Err(e.into()),
    };
    if meta.len() > MAX_TAG_EDIT_BYTES {
        return Err(PropertiesError::TooLarge {
            size: meta.len(),
            limit: MAX_TAG_EDIT_BYTES,
        });
    }
    let data = fs::read(path)?;
    read_tags_from_bytes(&data)
}

pub fn read_tags_from_bytes(data: &[u8]) -> PropertiesResult<TagSet> {
    match detect_tag_format(data) {
        Some(TagFormat::Id3v2) | Some(TagFormat::Mp3NoTag) => read_id3_tags(data),
        Some(TagFormat::Flac) => read_flac_tags(data),
        Some(TagFormat::Png) => read_png_tags(data),
        Some(TagFormat::Jpeg) => read_jpeg_tags(data),
        Some(TagFormat::Pdf) => read_pdf_tags(data),
        Some(TagFormat::OggVorbis) | Some(TagFormat::OggOpus) => read_ogg_tags(data),
        None => Err(PropertiesError::Unsupported(
            "no editable embedded metadata (ID3v2/FLAC/PNG/JPEG/PDF/Ogg Vorbis/Ogg Opus only)"
                .to_string(),
        )),
    }
}

/// Edit embedded tags in one file, atomically. Unknown frames /
/// keys / chunks / segments and the media payload are preserved.
pub fn edit_tags(
    path: &Path,
    edits: &[TagEdit],
    options: TagEditOptions,
) -> PropertiesResult<TagEditReport> {
    let edits = validated_edits(edits)?;
    let (data, meta) = read_for_tag_edit(path)?;
    let format = detect_tag_format(&data).ok_or_else(|| {
        PropertiesError::Unsupported(
            "no editable embedded metadata (ID3v2/FLAC/PNG/JPEG/PDF/Ogg Vorbis/Ogg Opus only)"
                .to_string(),
        )
    })?;
    let new_data = match format {
        TagFormat::Id3v2 | TagFormat::Mp3NoTag => edit_id3(&data, &edits)?,
        TagFormat::Flac => edit_flac(&data, &edits)?,
        TagFormat::Png => edit_png(&data, &edits)?,
        TagFormat::Jpeg => edit_jpeg(&data, &edits)?,
        TagFormat::Pdf => edit_pdf(&data, &edits)?,
        TagFormat::OggVorbis | TagFormat::OggOpus => edit_ogg(&data, &edits)?,
    };
    let bytes_before = data.len() as u64;
    let bytes_after = new_data.len() as u64;
    atomic_rewrite(path, &new_data, &meta, options.preserve_modified)?;
    Ok(TagEditReport {
        path: path.to_path_buf(),
        format,
        fields_changed: edits.iter().map(|e| e.field).collect(),
        bytes_before,
        bytes_after,
    })
}

/// Apply the same tag edits to a selection; failures are per-file.
pub fn batch_edit_tags(
    paths: &[PathBuf],
    edits: &[TagEdit],
    options: TagEditOptions,
) -> BatchTagReport {
    let mut report = BatchTagReport::default();
    for path in paths {
        match edit_tags(path, edits, options) {
            Ok(r) => report.edited.push(r),
            Err(e) => report.failures.push((path.clone(), e.to_string())),
        }
    }
    report
}

// --- Privacy strip ---------------------------------------------------------

#[derive(Debug, Clone, Copy, Default)]
pub struct StripOptions {
    /// JPEG APP1 (EXIF incl. GPS, XMP), PNG eXIf.
    pub exif: bool,
    /// JPEG COM/XPComment/UserComment, PNG text chunks, ID3 COMM,
    /// Vorbis COMMENT.
    pub comments: bool,
    /// All embedded tags: ID3 tag, Vorbis comment block, PNG text
    /// chunks, JPEG APP1/APP2/APP13/COM.
    pub all_tags: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StripReport {
    pub path: PathBuf,
    pub format: TagFormat,
    /// Human-readable names of what was removed.
    pub removed: Vec<String>,
    pub bytes_before: u64,
    pub bytes_after: u64,
}

/// Remove embedded metadata (the "remove properties and personal
/// information" action). Media payload bytes are preserved.
pub fn strip_metadata(
    path: &Path,
    options: StripOptions,
    edit_options: TagEditOptions,
) -> PropertiesResult<StripReport> {
    if !options.exif && !options.comments && !options.all_tags {
        return Err(PropertiesError::Invalid(
            "nothing selected to strip".to_string(),
        ));
    }
    let (data, meta) = read_for_tag_edit(path)?;
    let format = detect_tag_format(&data).ok_or_else(|| {
        PropertiesError::Unsupported(
            "no strippable embedded metadata (ID3v2/FLAC/PNG/JPEG/PDF/Ogg Vorbis/Ogg Opus only)"
                .to_string(),
        )
    })?;
    let mut removed: Vec<String> = Vec::new();
    let new_data = match format {
        TagFormat::Id3v2 => {
            let tag = parse_id3(&data)?;
            if options.all_tags {
                removed.push(format!(
                    "ID3v2.{} tag ({} frames)",
                    tag.major,
                    tag.frame_count()
                ));
                data[tag.audio_start..].to_vec()
            } else if options.comments {
                let before = tag.frame_count();
                let out = edit_id3(&data, &[TagEdit::remove(TagField::Comment)])?;
                if before != parse_id3(&out).map(|t| t.frame_count()).unwrap_or(before) {
                    removed.push("ID3 comment frame".to_string());
                }
                out
            } else {
                // EXIF does not live in ID3; honest no-op.
                data.clone()
            }
        }
        TagFormat::Mp3NoTag => data.clone(),
        TagFormat::Flac => {
            if options.all_tags {
                // Drop the whole Vorbis comment block, unknown keys
                // included; other blocks + audio preserved.
                let (mut blocks, audio_start) = parse_flac_blocks(&data)?;
                let had_comment = blocks.iter().any(|b| b.block_type == 4);
                blocks.retain(|b| b.block_type != 4);
                if had_comment {
                    removed.push("FLAC Vorbis comment block".to_string());
                }
                let mut out = Vec::with_capacity(data.len());
                out.extend_from_slice(b"fLaC");
                let last = blocks.len() - 1;
                for (i, block) in blocks.iter().enumerate() {
                    out.push(block.block_type | if i == last { 0x80 } else { 0 });
                    let len = block.body.len();
                    out.extend_from_slice(&[(len >> 16) as u8, (len >> 8) as u8, len as u8]);
                    out.extend_from_slice(&block.body);
                }
                out.extend_from_slice(&data[audio_start..]);
                out
            } else if options.comments {
                let edits: Vec<TagEdit> = if options.all_tags {
                    [
                        TagField::Title,
                        TagField::Artist,
                        TagField::Album,
                        TagField::Year,
                        TagField::Track,
                        TagField::Genre,
                        TagField::Composer,
                        TagField::Comment,
                    ]
                    .iter()
                    .map(|f| TagEdit::remove(*f))
                    .collect()
                } else {
                    vec![TagEdit::remove(TagField::Comment)]
                };
                let before = read_flac_tags(&data)?;
                let out = edit_flac(&data, &edits)?;
                for (field, _) in &before.fields {
                    if options.all_tags || *field == TagField::Comment {
                        removed.push(format!("Vorbis {}", field.vorbis_key()));
                    }
                }
                out
            } else {
                data.clone()
            }
        }
        TagFormat::Png => {
            let mut chunks = parse_png_chunks(&data)?;
            chunks.retain(|chunk| {
                let drop = match &chunk.chunk_type {
                    b"eXIf" => options.exif || options.all_tags,
                    b"tEXt" | b"iTXt" | b"zTXt" => options.comments || options.all_tags,
                    b"tIME" => options.all_tags,
                    _ => false,
                };
                if drop {
                    removed.push(format!(
                        "PNG {} chunk",
                        String::from_utf8_lossy(&chunk.chunk_type)
                    ));
                }
                !drop
            });
            write_png(&chunks)
        }
        TagFormat::Jpeg if options.comments && !options.exif && !options.all_tags => {
            // Comments-only: COM plus the EXIF comment spellings
            // (XPComment/UserComment), so the comment cannot
            // resurrect on the next read. If the EXIF cannot be
            // rewritten (duplicate segments), fall back to COM
            // removal alone rather than failing the strip.
            match edit_jpeg(&data, &[TagEdit::remove(TagField::Comment)]) {
                Ok(out) => {
                    if out != data {
                        removed.push("JPEG comment (COM/XPComment/UserComment)".to_string());
                    }
                    out
                }
                Err(_) => {
                    let mut segments = parse_jpeg_segments(&data)?;
                    segments.retain(|seg| {
                        if seg.marker == 0xFE {
                            removed.push("JPEG COM comment".to_string());
                            false
                        } else {
                            true
                        }
                    });
                    write_jpeg(&segments)
                }
            }
        }
        TagFormat::Jpeg => {
            let mut segments = parse_jpeg_segments(&data)?;
            segments.retain(|seg| {
                let (drop, name) = match seg.marker {
                    0xE1 => (options.exif || options.all_tags, "JPEG APP1 (EXIF/XMP)"),
                    0xE2 => (options.all_tags, "JPEG APP2 (ICC profile)"),
                    0xED => (options.all_tags, "JPEG APP13 (Photoshop/IPTC)"),
                    0xFE => (options.comments || options.all_tags, "JPEG COM comment"),
                    _ => (false, ""),
                };
                if drop {
                    removed.push(name.to_string());
                }
                !drop
            });
            write_jpeg(&segments)
        }
        TagFormat::Pdf => strip_pdf(&data, options, &mut removed)?,
        TagFormat::OggVorbis | TagFormat::OggOpus => strip_ogg(&data, options, &mut removed)?,
    };
    let bytes_before = data.len() as u64;
    let bytes_after = new_data.len() as u64;
    if new_data != data {
        atomic_rewrite(path, &new_data, &meta, edit_options.preserve_modified)?;
    }
    Ok(StripReport {
        path: path.to_path_buf(),
        format,
        removed,
        bytes_before,
        bytes_after,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entry::testutil::TempDir;

    fn bare_mp3() -> Vec<u8> {
        // Two fake MPEG frame headers + payload; tag code only
        // needs the sync and must preserve these bytes verbatim.
        let mut v = vec![0xFF, 0xFB, 0x90, 0x00];
        v.extend_from_slice(&[0x11; 200]);
        v
    }

    fn id3_v23_fixture() -> Vec<u8> {
        // TIT2 (UTF-16) + unknown PRIV frame + audio.
        let mut body = Vec::new();
        let title = encode_id3_text(3, "Old Title");
        body.extend_from_slice(b"TIT2");
        body.extend_from_slice(&(title.len() as u32).to_be_bytes());
        body.extend_from_slice(&[0, 0]);
        body.extend_from_slice(&title);
        body.extend_from_slice(b"PRIV");
        body.extend_from_slice(&5u32.to_be_bytes());
        body.extend_from_slice(&[0, 0]);
        body.extend_from_slice(b"owner");
        let mut out = Vec::new();
        out.extend_from_slice(b"ID3");
        out.extend_from_slice(&[3, 0, 0]);
        out.extend_from_slice(&synchsafe(body.len()));
        out.extend_from_slice(&body);
        out.extend_from_slice(&bare_mp3());
        out
    }

    fn flac_fixture(with_comment: bool) -> Vec<u8> {
        let mut streaminfo = vec![0u8; 34];
        streaminfo[0..2].copy_from_slice(&4096u16.to_be_bytes());
        let mut blocks: Vec<(u8, Vec<u8>)> = vec![(0, streaminfo)];
        if with_comment {
            let entries = vec![
                ("TITLE".to_string(), "Old".to_string()),
                ("CUSTOMKEY".to_string(), "keepme".to_string()),
            ];
            blocks.push((4, build_vorbis_body("test-vendor", &entries)));
        }
        blocks.push((1, vec![0u8; 64])); // padding
        let mut out = b"fLaC".to_vec();
        let last = blocks.len() - 1;
        for (i, (t, body)) in blocks.iter().enumerate() {
            out.push(t | if i == last { 0x80 } else { 0 });
            out.extend_from_slice(&[
                (body.len() >> 16) as u8,
                (body.len() >> 8) as u8,
                body.len() as u8,
            ]);
            out.extend_from_slice(body);
        }
        out.extend_from_slice(b"\xFF\xF8audio-frames");
        out
    }

    fn png_fixture() -> Vec<u8> {
        let ihdr = vec![0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0];
        let mut text = b"Title\0Old PNG".to_vec();
        text.extend_from_slice(b"");
        let chunks = vec![
            PngChunk {
                chunk_type: *b"IHDR",
                body: ihdr,
            },
            PngChunk {
                chunk_type: *b"tEXt",
                body: text,
            },
            PngChunk {
                chunk_type: *b"IDAT",
                body: vec![0x78, 0x9C, 1, 2, 3],
            },
            PngChunk {
                chunk_type: *b"IEND",
                body: Vec::new(),
            },
        ];
        write_png(&chunks)
    }

    fn jpeg_fixture() -> Vec<u8> {
        let mut out = vec![0xFF, 0xD8];
        // APP0 JFIF
        out.extend_from_slice(&[0xFF, 0xE0, 0x00, 0x10]);
        out.extend_from_slice(b"JFIF\0\x01\x01\0\0\x01\0\x01\0\0");
        // APP1 EXIF with fake GPS payload
        let exif = b"Exif\0\0GPSDATA";
        out.extend_from_slice(&[0xFF, 0xE1]);
        out.extend_from_slice(&((exif.len() + 2) as u16).to_be_bytes());
        out.extend_from_slice(exif);
        // COM
        let com = b"old comment";
        out.extend_from_slice(&[0xFF, 0xFE]);
        out.extend_from_slice(&((com.len() + 2) as u16).to_be_bytes());
        out.extend_from_slice(com);
        // SOS + scan data + EOI
        out.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x08, 1, 1, 0, 0, 0x3F, 0]);
        out.extend_from_slice(&[0x12, 0x34, 0xFF, 0x00, 0x56]);
        out.extend_from_slice(&[0xFF, 0xD9]);
        out
    }

    #[test]
    fn properties_file_and_folder() {
        let dir = TempDir::new("props-basic");
        let file = dir.write("sub/report.pdf", b"hello world");
        dir.write("sub/.hidden", b"x");
        dir.write("sub/nested/a.txt", b"abc");
        let props = properties_for(&file).unwrap();
        assert_eq!(props.name, "report.pdf");
        assert_eq!(props.extension, "pdf");
        assert_eq!(props.size, 11);
        assert!(!props.is_dir);
        assert!(props.modified_unix.is_some());
        let text = format_properties_text(&props);
        assert!(text.contains("Name: report.pdf"));
        assert!(text.contains("11 bytes"));

        let folder = properties_for(&dir.path().join("sub")).unwrap();
        assert!(folder.is_dir);
        let totals = folder.folder_totals.unwrap();
        assert_eq!(totals.files, 3);
        assert_eq!(totals.folders, 1);
        assert_eq!(totals.bytes, 11 + 1 + 3);
        assert_eq!(folder.size, totals.bytes);

        let missing = properties_for(&dir.path().join("nope.txt"));
        assert!(matches!(missing, Err(PropertiesError::NotFound(_))));
    }

    #[test]
    fn selection_aggregate() {
        let dir = TempDir::new("props-selection");
        let a = dir.write("x/one.txt", b"12345");
        let b = dir.write("x/two.txt", b"123");
        let c = dir.write("x/y/three.md", b"1");
        let missing = dir.path().join("x/gone.txt");
        let sel = selection_properties(&[a, b, c, missing]);
        assert_eq!(sel.items, 4);
        assert_eq!(sel.files, 3);
        assert_eq!(sel.missing, 1);
        assert_eq!(sel.total_bytes, 9);
        assert_eq!(sel.common_parent, Some(dir.path().join("x")));
        assert_eq!(sel.extensions[0], ("txt".to_string(), 2));
        assert!(sel.oldest_modified_unix.is_some());
        assert!(format_selection_text(&sel).contains("Total size"));
    }

    #[test]
    fn attribute_edit_batch_and_undo() {
        let dir = TempDir::new("props-attrs");
        let a = dir.write("a.txt", b"a");
        let b = dir.write("b.txt", b"b");
        let missing = dir.path().join("gone.txt");
        let edit = AttributeEdit {
            readonly: Some(true),
            modified_unix: Some(1_000_000),
            accessed_unix: Some(1_100_000),
            unix_mode: None,
        };
        let report = apply_attribute_edits(&[a.clone(), b.clone(), missing], &edit);
        assert_eq!(report.succeeded(), 2);
        assert_eq!(report.failed(), 1);
        for p in [&a, &b] {
            let props = properties_for(p).unwrap();
            assert!(props.readonly);
            assert_eq!(props.modified_unix, Some(1_000_000));
        }
        let undo = undo_attribute_edits(&report.undo);
        assert_eq!(undo.failed(), 0);
        for p in [&a, &b] {
            assert!(!properties_for(p).unwrap().readonly);
        }
        // Empty edit fails per-item, not silently.
        let empty = apply_attribute_edits(&[a], &AttributeEdit::default());
        assert_eq!(empty.failed(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn attribute_unix_mode_and_symlink_refusal() {
        let dir = TempDir::new("props-mode");
        let a = dir.write("run.sh", b"#!/bin/sh\n");
        let edit = AttributeEdit {
            unix_mode: Some(0o755),
            ..Default::default()
        };
        let report = apply_attribute_edits(std::slice::from_ref(&a), &edit);
        assert_eq!(report.succeeded(), 1);
        assert_eq!(properties_for(&a).unwrap().unix_mode, Some(0o755));
        // Invalid mode bits rejected.
        let bad = AttributeEdit {
            unix_mode: Some(0o10000),
            ..Default::default()
        };
        assert_eq!(apply_attribute_edits(&[a.clone()], &bad).failed(), 1);
        // Symlink attribute edits refused (would hit the target).
        let link = dir.path().join("link.sh");
        std::os::unix::fs::symlink(&a, &link).unwrap();
        let props = properties_for(&link).unwrap();
        assert!(props.is_symlink);
        assert_eq!(props.link_target.as_deref(), Some(a.as_path()));
        assert!(!props.link_broken);
        assert_eq!(apply_attribute_edits(&[link], &edit).failed(), 1);
    }

    #[test]
    fn tag_value_validation() {
        assert!(validate_tag_value(TagField::Title, "  Song  ").unwrap() == "Song");
        assert!(validate_tag_value(TagField::Title, "   ").is_err());
        assert!(validate_tag_value(TagField::Title, "a\nb").is_err());
        assert!(validate_tag_value(TagField::Year, "1999").is_ok());
        assert!(validate_tag_value(TagField::Year, "1999-05-01").is_ok());
        assert!(validate_tag_value(TagField::Year, "99").is_err());
        assert!(validate_tag_value(TagField::Track, "3").is_ok());
        assert!(validate_tag_value(TagField::Track, "3/12").is_ok());
        assert!(validate_tag_value(TagField::Track, "three").is_err());
    }

    #[test]
    fn id3_create_edit_remove_and_unknown_frame_preserved() {
        let dir = TempDir::new("props-id3");
        // Bare MP3: tag created.
        let bare = dir.write("bare.mp3", &bare_mp3());
        assert_eq!(read_tags(&bare).unwrap().format, TagFormat::Mp3NoTag);
        let report = edit_tags(
            &bare,
            &[
                TagEdit::set(TagField::Title, "New Song"),
                TagEdit::set(TagField::Artist, "The Band"),
                TagEdit::set(TagField::Year, "2024"),
                TagEdit::set(TagField::Comment, "a note"),
            ],
            TagEditOptions::default(),
        )
        .unwrap();
        assert_eq!(report.format, TagFormat::Mp3NoTag);
        let tags = read_tags(&bare).unwrap();
        assert_eq!(tags.get(TagField::Title), Some("New Song"));
        assert_eq!(tags.get(TagField::Comment), Some("a note"));
        // preview's independent parser agrees.
        let meta = crate::preview::parse_id3v2(&fs::read(&bare).unwrap()).unwrap();
        assert_eq!(meta.get("Title"), Some("New Song"));
        // Audio payload preserved at the tail.
        assert!(fs::read(&bare).unwrap().ends_with(&bare_mp3()));

        // v2.3: edit title, unknown PRIV frame survives, UTF-16 path.
        let v23 = dir.write("old.mp3", &id3_v23_fixture());
        assert_eq!(
            read_tags(&v23).unwrap().get(TagField::Title),
            Some("Old Title")
        );
        edit_tags(
            &v23,
            &[
                TagEdit::set(TagField::Title, "Renamed"),
                TagEdit::set(TagField::Genre, "Jazz"),
            ],
            TagEditOptions::default(),
        )
        .unwrap();
        let data = fs::read(&v23).unwrap();
        assert_eq!(data[3], 3, "stays v2.3");
        assert!(
            data.windows(5).any(|w| w == b"owner"),
            "PRIV frame preserved"
        );
        let tags = read_tags(&v23).unwrap();
        assert_eq!(tags.get(TagField::Title), Some("Renamed"));
        assert_eq!(tags.get(TagField::Genre), Some("Jazz"));
        // Remove.
        edit_tags(
            &v23,
            &[TagEdit::remove(TagField::Title)],
            TagEditOptions::default(),
        )
        .unwrap();
        assert_eq!(read_tags(&v23).unwrap().get(TagField::Title), None);
        // Strip all tags -> bare audio.
        let strip = strip_metadata(
            &v23,
            StripOptions {
                all_tags: true,
                ..Default::default()
            },
            TagEditOptions::default(),
        )
        .unwrap();
        assert_eq!(strip.removed.len(), 1);
        assert_eq!(fs::read(&v23).unwrap(), bare_mp3());
    }

    /// ID3 unsynchronisation encoder for fixtures: stuff a zero
    /// after every 0xFF that precedes a byte which could look
    /// like an MPEG sync (or a literal zero, to stay reversible).
    fn unsynchronise(bytes: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        for (i, &b) in bytes.iter().enumerate() {
            out.push(b);
            if b == 0xFF {
                if let Some(&next) = bytes.get(i + 1) {
                    if next == 0 || next & 0xE0 == 0xE0 {
                        out.push(0);
                    }
                }
            }
        }
        out
    }

    fn id3_header(major: u8, flags: u8, body_len: usize) -> Vec<u8> {
        let mut out = b"ID3".to_vec();
        out.extend_from_slice(&[major, 0, flags]);
        out.extend_from_slice(&synchsafe(body_len));
        out
    }

    fn id3_v22_fixture() -> Vec<u8> {
        // TT2/TP1/COM text, PIC cover, LNK link, CNT play count.
        let frame = |id: &[u8; 3], body: &[u8]| {
            let mut f = id.to_vec();
            f.extend_from_slice(&[
                (body.len() >> 16) as u8,
                (body.len() >> 8) as u8,
                body.len() as u8,
            ]);
            f.extend_from_slice(body);
            f
        };
        let mut body = Vec::new();
        body.extend(frame(b"TT2", b"\0Old Song"));
        body.extend(frame(b"TP1", b"\0The Band"));
        body.extend(frame(b"COM", b"\0eng\0a v22 note"));
        body.extend(frame(b"PIC", b"\0JPG\x03cover\0\xFF\xD8\xFF\xE0jpegdata"));
        body.extend(frame(b"LNK", b"TT2https://example.invalid\0mirror"));
        body.extend(frame(b"CNT", &[0, 0, 0, 7]));
        let mut out = id3_header(2, 0, body.len());
        out.extend_from_slice(&body);
        out.extend_from_slice(&bare_mp3());
        out
    }

    #[test]
    fn id3v22_read_edit_upgrade_pic_lnk_and_strip() {
        let dir = TempDir::new("props-id3v22");
        let path = dir.write("old.mp3", &id3_v22_fixture());
        let tags = read_tags(&path).unwrap();
        assert_eq!(tags.get(TagField::Title), Some("Old Song"));
        assert_eq!(tags.get(TagField::Artist), Some("The Band"));
        assert_eq!(tags.get(TagField::Comment), Some("a v22 note"));
        let meta = crate::preview::parse_id3v2(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(meta.get("Title"), Some("Old Song"));
        assert_eq!(meta.get("Artist"), Some("The Band"));

        edit_tags(
            &path,
            &[TagEdit::set(TagField::Title, "New Song")],
            TagEditOptions::default(),
        )
        .unwrap();
        let data = fs::read(&path).unwrap();
        assert_eq!(data[3], 3, "v2.2 upgrades to v2.3 on write");
        assert!(data.ends_with(&bare_mp3()), "audio preserved");
        let tag = parse_id3(&data).unwrap();
        let frame = |id: &[u8; 4]| {
            tag.frames
                .iter()
                .find(|f| &f.id == id)
                .unwrap_or_else(|| panic!("frame {} present", String::from_utf8_lossy(id)))
        };
        // PIC became APIC with a MIME type, image bytes intact.
        assert_eq!(
            frame(b"APIC").body,
            b"\0image/jpeg\0\x03cover\0\xFF\xD8\xFF\xE0jpegdata"
        );
        // LNK became LINK with a four-character target id.
        assert_eq!(frame(b"LINK").body, b"TIT2https://example.invalid\0mirror");
        assert_eq!(frame(b"PCNT").body, [0, 0, 0, 7]);
        assert_eq!(
            read_tags(&path).unwrap().get(TagField::Title),
            Some("New Song")
        );

        // Comments-only strip on a fresh v2.2 file removes COM
        // (as COMM after upgrade) and keeps the rest.
        let path2 = dir.write("old2.mp3", &id3_v22_fixture());
        let strip = strip_metadata(
            &path2,
            StripOptions {
                comments: true,
                ..Default::default()
            },
            TagEditOptions::default(),
        )
        .unwrap();
        assert_eq!(strip.removed, ["ID3 comment frame"]);
        let tags = read_tags(&path2).unwrap();
        assert_eq!(tags.get(TagField::Comment), None);
        assert_eq!(tags.get(TagField::Title), Some("Old Song"));
    }

    #[test]
    fn id3v22_unmappable_and_compression_refused_by_name() {
        let dir = TempDir::new("props-id3v22-refuse");
        // CRM (encrypted meta frame) has no v2.3 equivalent.
        let mut body = Vec::new();
        body.extend_from_slice(b"TT2\0\0\x09\0Old Song");
        body.extend_from_slice(b"CRM\0\0\x04secret");
        let mut data = id3_header(2, 0, body.len());
        data.extend_from_slice(&body);
        data.extend_from_slice(&bare_mp3());
        let path = dir.write("crm.mp3", &data);
        // Reading still works; rewriting refuses and names CRM,
        // leaving the file untouched.
        assert_eq!(
            read_tags(&path).unwrap().get(TagField::Title),
            Some("Old Song")
        );
        let err = edit_tags(
            &path,
            &[TagEdit::set(TagField::Title, "X")],
            TagEditOptions::default(),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("CRM"), "refusal names the frame: {err}");
        assert_eq!(fs::read(&path).unwrap(), data);
        // Stripping the whole tag needs no frame mapping.
        strip_metadata(
            &path,
            StripOptions {
                all_tags: true,
                ..Default::default()
            },
            TagEditOptions::default(),
        )
        .unwrap();
        assert_eq!(fs::read(&path).unwrap(), bare_mp3());

        // Whole-tag compression and unknown header flags refuse.
        for (flags, needle) in [(0x40u8, "compression"), (0x20, "header flags")] {
            let mut data = id3_header(2, flags, body.len());
            data.extend_from_slice(&body);
            data.extend_from_slice(&bare_mp3());
            let path = dir.write("flagged.mp3", &data);
            let err = read_tags(&path).unwrap_err().to_string();
            assert!(err.contains(needle), "flags {flags:#x}: {err}");
        }
    }

    #[test]
    fn id3_unsync_extended_header_and_footer() {
        let dir = TempDir::new("props-id3-unsync");
        let priv_body: &[u8] = b"\xFF\xFB\xFF\x00\xFF\xE0owner";

        // v2.3: extended header + whole-tag unsynchronisation.
        let mut plain = Vec::new();
        plain.extend_from_slice(&6u32.to_be_bytes()); // ext size
        plain.extend_from_slice(&[0, 0]); // ext flags
        plain.extend_from_slice(&0u32.to_be_bytes()); // padding size
        let title = encode_id3_text(3, "Sync Song");
        plain.extend_from_slice(b"TIT2");
        plain.extend_from_slice(&(title.len() as u32).to_be_bytes());
        plain.extend_from_slice(&[0, 0]);
        plain.extend_from_slice(&title);
        plain.extend_from_slice(b"PRIV");
        plain.extend_from_slice(&(priv_body.len() as u32).to_be_bytes());
        plain.extend_from_slice(&[0, 0]);
        plain.extend_from_slice(priv_body);
        let stuffed = unsynchronise(&plain);
        assert!(stuffed.len() > plain.len(), "fixture really stuffed");
        let mut data = id3_header(3, 0x80 | 0x40, stuffed.len());
        data.extend_from_slice(&stuffed);
        data.extend_from_slice(&bare_mp3());
        let path = dir.write("v23sync.mp3", &data);
        assert_eq!(
            read_tags(&path).unwrap().get(TagField::Title),
            Some("Sync Song")
        );
        edit_tags(
            &path,
            &[TagEdit::set(TagField::Genre, "Jazz")],
            TagEditOptions::default(),
        )
        .unwrap();
        let out = fs::read(&path).unwrap();
        assert_eq!(out[5], 0, "written clean: no unsync/ext flags");
        assert!(out.ends_with(&bare_mp3()));
        let tag = parse_id3(&out).unwrap();
        let priv_frame = tag.frames.iter().find(|f| &f.id == b"PRIV").unwrap();
        assert_eq!(priv_frame.body, priv_body, "de-unsynchronised exactly");

        // v2.4: extended header + footer + per-frame unsync.
        let mut body = Vec::new();
        body.extend_from_slice(&synchsafe(6)); // ext header size
        body.extend_from_slice(&[1, 0]); // one flag byte, no flags
        let title = encode_id3_text(4, "Footer Song");
        body.extend_from_slice(b"TIT2");
        body.extend_from_slice(&synchsafe(title.len()));
        body.extend_from_slice(&[0, 0]);
        body.extend_from_slice(&title);
        let stuffed_priv = unsynchronise(priv_body);
        body.extend_from_slice(b"PRIV");
        body.extend_from_slice(&synchsafe(stuffed_priv.len()));
        body.extend_from_slice(&[0, 0x02]); // frame unsync bit
        body.extend_from_slice(&stuffed_priv);
        let mut data = id3_header(4, 0x40 | 0x10, body.len());
        data.extend_from_slice(&body);
        data.extend_from_slice(b"3DI");
        data.extend_from_slice(&[4, 0, 0x40 | 0x10]);
        data.extend_from_slice(&synchsafe(body.len()));
        data.extend_from_slice(&bare_mp3());
        let path = dir.write("v24footer.mp3", &data);
        assert_eq!(
            read_tags(&path).unwrap().get(TagField::Title),
            Some("Footer Song")
        );
        // Strip-all must return exactly the audio, footer gone.
        let strip_path = dir.write("v24strip.mp3", &data);
        strip_metadata(
            &strip_path,
            StripOptions {
                all_tags: true,
                ..Default::default()
            },
            TagEditOptions::default(),
        )
        .unwrap();
        assert_eq!(fs::read(&strip_path).unwrap(), bare_mp3());
        // Edit keeps audio exact and the PRIV body de-stuffed.
        edit_tags(
            &path,
            &[TagEdit::set(TagField::Artist, "Band")],
            TagEditOptions::default(),
        )
        .unwrap();
        let out = fs::read(&path).unwrap();
        assert!(out.ends_with(&bare_mp3()));
        let tag = parse_id3(&out).unwrap();
        let priv_frame = tag.frames.iter().find(|f| &f.id == b"PRIV").unwrap();
        assert_eq!(priv_frame.body, priv_body);
        assert_eq!(priv_frame.flags, [0, 0], "unsync bit cleared");

        // v2.4 header unsync flag: every frame stuffed, no
        // per-frame bits.
        let mut body = Vec::new();
        body.extend_from_slice(b"PRIV");
        body.extend_from_slice(&synchsafe(stuffed_priv.len()));
        body.extend_from_slice(&[0, 0]);
        body.extend_from_slice(&stuffed_priv);
        let mut data = id3_header(4, 0x80, body.len());
        data.extend_from_slice(&body);
        data.extend_from_slice(&bare_mp3());
        let tag = parse_id3(&data).unwrap();
        assert_eq!(tag.frames[0].body, priv_body);

        // Footer flag without a footer refuses instead of
        // eating ten audio bytes.
        let mut data = id3_header(4, 0x10, body.len());
        data.extend_from_slice(&body);
        data.extend_from_slice(&bare_mp3());
        let path = dir.write("nofooter.mp3", &data);
        let err = read_tags(&path).unwrap_err().to_string();
        assert!(err.contains("footer"), "{err}");
    }

    #[test]
    fn id3_frame_flags_preserved_on_rewrite() {
        // A v2.3 frame marked compressed must keep its flags and
        // body byte-exact when an unrelated field is edited.
        let dir = TempDir::new("props-id3-flags");
        let mut body = Vec::new();
        body.extend_from_slice(b"PRIV");
        body.extend_from_slice(&5u32.to_be_bytes());
        body.extend_from_slice(&[0, 0x80]); // compression bit
        body.extend_from_slice(b"owner");
        let mut data = id3_header(3, 0, body.len());
        data.extend_from_slice(&body);
        data.extend_from_slice(&bare_mp3());
        let path = dir.write("flagged.mp3", &data);
        edit_tags(
            &path,
            &[TagEdit::set(TagField::Title, "T")],
            TagEditOptions::default(),
        )
        .unwrap();
        let tag = parse_id3(&fs::read(&path).unwrap()).unwrap();
        let priv_frame = tag.frames.iter().find(|f| &f.id == b"PRIV").unwrap();
        assert_eq!(priv_frame.flags, [0, 0x80]);
        assert_eq!(priv_frame.body, b"owner");
    }

    #[test]
    fn id3_truncated_refused_and_mutations_never_panic() {
        let dir = TempDir::new("props-id3-hostile");
        // Declared tag size runs past the file: strict read/strip
        // refuse (no panic, no silent audio loss); the lenient
        // preview parser still shows the complete first frame.
        let mut data = id3_v22_fixture();
        let declared = data.len() + 500;
        data[6..10].copy_from_slice(&synchsafe(declared));
        let path = dir.write("truncated.mp3", &data);
        assert!(read_tags(&path).is_err());
        assert!(strip_metadata(
            &path,
            StripOptions {
                all_tags: true,
                ..Default::default()
            },
            TagEditOptions::default(),
        )
        .is_err());
        let meta = crate::preview::parse_id3v2(&data).unwrap();
        assert_eq!(meta.get("Title"), Some("Old Song"));

        // Seeded mutations + every truncation of v2.2/v2.3
        // fixtures: parsers and the editor never panic.
        let fixtures = [id3_v22_fixture(), id3_v23_fixture()];
        let mut state: u64 = 0x2545_F491_4F6C_DD1D;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for fixture in &fixtures {
            for len in 0..fixture.len() {
                let cut = &fixture[..len];
                let _ = parse_id3(cut);
                let _ = id3_frames_lenient(cut);
                let _ = crate::preview::parse_id3v2(cut);
            }
            for _ in 0..2000 {
                let mut mutated = fixture.clone();
                for _ in 0..1 + (next() % 8) {
                    let at = (next() as usize) % mutated.len();
                    mutated[at] = next() as u8;
                }
                let _ = parse_id3(&mutated);
                let _ = read_id3_tags(&mutated);
                let _ = edit_id3(&mutated, &[TagEdit::set(TagField::Title, "X")]);
                let _ = id3_frames_lenient(&mutated);
                let _ = crate::preview::parse_id3v2(&mutated);
            }
        }
    }

    #[test]
    fn flac_edit_preserves_unknown_keys_and_audio() {
        let dir = TempDir::new("props-flac");
        let file = dir.write("song.flac", &flac_fixture(true));
        let before_len = fs::metadata(&file).unwrap().len();
        edit_tags(
            &file,
            &[
                TagEdit::set(TagField::Title, "New"),
                TagEdit::set(TagField::Artist, "Singer"),
            ],
            TagEditOptions::default(),
        )
        .unwrap();
        let tags = read_tags(&file).unwrap();
        assert_eq!(tags.get(TagField::Title), Some("New"));
        assert_eq!(tags.get(TagField::Artist), Some("Singer"));
        let data = fs::read(&file).unwrap();
        assert!(
            data.windows(6).any(|w| w == b"keepme"),
            "unknown key preserved"
        );
        assert!(data.ends_with(b"\xFF\xF8audio-frames"), "audio preserved");
        assert_eq!(data.len() as u64, before_len, "padding keeps size stable");
        // preview parser agrees.
        let meta = crate::preview::parse_flac(&data).unwrap();
        assert_eq!(meta.get("Title"), Some("New"));

        // No comment block: one is inserted after STREAMINFO.
        let bare = dir.write("bare.flac", &flac_fixture(false));
        edit_tags(
            &bare,
            &[TagEdit::set(TagField::Album, "Record")],
            TagEditOptions::default(),
        )
        .unwrap();
        assert_eq!(
            read_tags(&bare).unwrap().get(TagField::Album),
            Some("Record")
        );

        // Strip all removes the whole comment block incl. unknown keys.
        let strip = strip_metadata(
            &file,
            StripOptions {
                all_tags: true,
                ..Default::default()
            },
            TagEditOptions::default(),
        )
        .unwrap();
        assert_eq!(strip.removed.len(), 1);
        let data = fs::read(&file).unwrap();
        assert!(!data.windows(6).any(|w| w == b"keepme"));
        assert!(data.ends_with(b"\xFF\xF8audio-frames"));
        assert!(read_tags(&file).unwrap().fields.is_empty());
    }

    fn ogg_fixture(codec: TagFormat) -> Vec<u8> {
        let (id, comment, setup): (Vec<u8>, Vec<u8>, Vec<u8>) = match codec {
            TagFormat::OggOpus => {
                let mut id = b"OpusHead".to_vec();
                id.extend_from_slice(&[1, 2, 0, 0, 0x80, 0xBB, 0, 0, 0, 0, 0]);
                let entries = vec![
                    b"TITLE=Old Opus".to_vec(),
                    b"METADATA_BLOCK_PICTURE=QUJD".to_vec(),
                    b"DESCRIPTION=note".to_vec(),
                ];
                (
                    id,
                    build_ogg_comment(codec, b"test-vendor", &entries, &[0, 0, 0, 0]),
                    vec![0xF8, 0xFF, 0xFE],
                )
            }
            _ => {
                let mut id = b"\x01vorbis".to_vec();
                id.extend_from_slice(&[0, 0, 0, 0, 2]);
                id.extend_from_slice(&44100u32.to_le_bytes());
                id.extend_from_slice(&[0; 13]);
                let entries = vec![
                    b"TITLE=Old".to_vec(),
                    b"CUSTOMKEY=keepme".to_vec(),
                    b"DESCRIPTION=note".to_vec(),
                ];
                let mut setup = b"\x05vorbis".to_vec();
                setup.extend_from_slice(&[0xAB; 600]);
                (
                    id,
                    build_ogg_comment(codec, b"test-vendor", &entries, &[]),
                    setup,
                )
            }
        };
        let stream = OggStream {
            serial: 0x1234_5678,
            codec,
            eos: true,
            packets: vec![
                OggPacket {
                    data: id,
                    granule: Some(0),
                },
                OggPacket {
                    data: comment,
                    granule: None,
                },
                OggPacket {
                    data: setup,
                    granule: Some(0),
                },
                OggPacket {
                    data: vec![0x11; 300],
                    granule: Some(1024),
                },
                OggPacket {
                    data: vec![0x22; 510],
                    granule: Some(2048),
                },
                OggPacket {
                    data: vec![0x33; 17],
                    granule: Some(3072),
                },
            ],
        };
        write_ogg(&stream)
    }

    #[test]
    fn ogg_crc_check_value() {
        // Ogg CRC-32 (poly 0x04C11DB7, init 0, no reflection/xor).
        assert_eq!(ogg_crc(b"123456789"), 0x89A1_897F);
    }

    #[test]
    fn ogg_vorbis_opus_edit_strip_preserves_packets() {
        let dir = TempDir::new("props-ogg");
        for (codec, name) in [
            (TagFormat::OggVorbis, "song.ogg"),
            (TagFormat::OggOpus, "song.opus"),
        ] {
            let original = ogg_fixture(codec);
            let before = parse_ogg(&original, true).unwrap();
            let file = dir.write(name, &original);
            let tags = read_tags(&file).unwrap();
            assert_eq!(tags.format, codec);
            assert!(tags.get(TagField::Title).unwrap().starts_with("Old"));
            assert_eq!(tags.get(TagField::Comment), Some("note"));
            // Long value forces the comment packet across pages.
            let long_title = "T".repeat(700);
            edit_tags(
                &file,
                &[
                    TagEdit::set(TagField::Title, long_title.clone()),
                    TagEdit::set(TagField::Artist, "Singer"),
                    TagEdit::set(TagField::Track, "3/9"),
                ],
                TagEditOptions::default(),
            )
            .unwrap();
            let tags = read_tags(&file).unwrap();
            assert_eq!(tags.get(TagField::Title), Some(long_title.as_str()));
            assert_eq!(tags.get(TagField::Artist), Some("Singer"));
            assert_eq!(tags.get(TagField::Track), Some("3/9"));
            // Every non-comment packet and every granule survives.
            let after = parse_ogg(&fs::read(&file).unwrap(), true).unwrap();
            assert_eq!(after.serial, before.serial);
            assert!(after.eos);
            assert_eq!(after.packets.len(), before.packets.len());
            for (i, (a, b)) in after.packets.iter().zip(&before.packets).enumerate() {
                assert_eq!(a.granule, b.granule, "granule packet {i}");
                if i != 1 {
                    assert_eq!(a.data, b.data, "packet {i} byte-exact");
                }
            }
            let data = fs::read(&file).unwrap();
            assert!(data.windows(11).any(|w| w == b"test-vendor"));
            if codec == TagFormat::OggVorbis {
                assert!(data.windows(6).any(|w| w == b"keepme"));
            } else {
                assert!(data.windows(4).any(|w| w == b"QUJD"), "picture entry kept");
            }
            // Preview surfaces the same fields.
            let meta = crate::preview::ogg_metadata(&data).unwrap();
            assert_eq!(meta.get("Artist"), Some("Singer"));
            // Comments-only strip removes DESCRIPTION, keeps the rest.
            let strip = strip_metadata(
                &file,
                StripOptions {
                    comments: true,
                    ..Default::default()
                },
                TagEditOptions::default(),
            )
            .unwrap();
            assert_eq!(strip.removed.len(), 1);
            assert_eq!(read_tags(&file).unwrap().get(TagField::Comment), None);
            assert_eq!(
                read_tags(&file).unwrap().get(TagField::Artist),
                Some("Singer")
            );
            // All-tags strip clears unknown entries too, vendor stays,
            // audio packets stay.
            let strip = strip_metadata(
                &file,
                StripOptions {
                    all_tags: true,
                    ..Default::default()
                },
                TagEditOptions::default(),
            )
            .unwrap();
            assert_eq!(strip.removed.len(), 1);
            assert!(read_tags(&file).unwrap().fields.is_empty());
            let data = fs::read(&file).unwrap();
            assert!(!data.windows(6).any(|w| w == b"keepme"));
            assert!(!data.windows(4).any(|w| w == b"QUJD"));
            assert!(data.windows(11).any(|w| w == b"test-vendor"));
            let after = parse_ogg(&data, true).unwrap();
            assert_eq!(after.packets[3].data, before.packets[3].data);
            assert_eq!(after.packets[5].granule, Some(3072));
        }
    }

    #[test]
    fn ogg_refusals_and_mutation_safety() {
        let dir = TempDir::new("props-ogg-refuse");
        let original = ogg_fixture(TagFormat::OggVorbis);
        // Bad page CRC: edit refuses, file untouched; read still works.
        let mut corrupt = original.clone();
        let last = corrupt.len() - 1;
        corrupt[last] ^= 0xFF;
        let file = dir.write("corrupt.ogg", &corrupt);
        let err = edit_tags(
            &file,
            &[TagEdit::set(TagField::Title, "X")],
            TagEditOptions::default(),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("CRC"), "{err}");
        assert_eq!(fs::read(&file).unwrap(), corrupt);
        assert_eq!(read_tags(&file).unwrap().get(TagField::Title), Some("Old"));
        // Chained stream refuses.
        let mut chained = original.clone();
        chained.extend_from_slice(&original);
        let file = dir.write("chained.ogg", &chained);
        let err = edit_tags(
            &file,
            &[TagEdit::set(TagField::Title, "X")],
            TagEditOptions::default(),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("chained"), "{err}");
        // Truncated tail refuses.
        let file = dir.write("trunc.ogg", &original[..original.len() - 5]);
        assert!(edit_tags(
            &file,
            &[TagEdit::set(TagField::Title, "X")],
            TagEditOptions::default()
        )
        .is_err());
        // Theora is named unsupported, not guessed.
        let mut theora_id = b"\x80theora".to_vec();
        theora_id.extend_from_slice(&[0; 20]);
        let stream = OggStream {
            serial: 7,
            codec: TagFormat::OggVorbis,
            eos: true,
            packets: vec![
                OggPacket {
                    data: theora_id,
                    granule: Some(0),
                },
                OggPacket {
                    data: vec![1, 2, 3],
                    granule: Some(0),
                },
            ],
        };
        let file = dir.write("video.ogv", &write_ogg(&stream));
        assert!(read_tags(&file).is_err());
        // Seeded truncations/mutations never panic.
        let mut state = 0x2545_F491u32;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state
        };
        for _ in 0..300 {
            let mut mutated = original.clone();
            let cut = (next() as usize) % (mutated.len() + 1);
            mutated.truncate(cut);
            for _ in 0..4 {
                if !mutated.is_empty() {
                    let i = (next() as usize) % mutated.len();
                    mutated[i] ^= (next() & 0xFF) as u8;
                }
            }
            let _ = read_tags_from_bytes(&mutated);
            let _ = edit_ogg(&mutated, &[TagEdit::set(TagField::Title, "X")]);
            let _ = crate::preview::ogg_metadata(&mutated);
        }
    }

    #[test]
    fn png_edit_strip_and_crc_refusal() {
        let dir = TempDir::new("props-png");
        let file = dir.write("pic.png", &png_fixture());
        assert_eq!(
            read_tags(&file).unwrap().get(TagField::Title),
            Some("Old PNG")
        );
        edit_tags(
            &file,
            &[
                TagEdit::set(TagField::Title, "New PNG"),
                TagEdit::set(TagField::Artist, "Painter"),
            ],
            TagEditOptions::default(),
        )
        .unwrap();
        let tags = read_tags(&file).unwrap();
        assert_eq!(tags.get(TagField::Title), Some("New PNG"));
        assert_eq!(tags.get(TagField::Artist), Some("Painter"));
        // IDAT payload untouched.
        let chunks = parse_png_chunks(&fs::read(&file).unwrap()).unwrap();
        let idat = chunks.iter().find(|c| &c.chunk_type == b"IDAT").unwrap();
        assert_eq!(idat.body, vec![0x78, 0x9C, 1, 2, 3]);
        // Strip comments removes text chunks.
        let strip = strip_metadata(
            &file,
            StripOptions {
                comments: true,
                ..Default::default()
            },
            TagEditOptions::default(),
        )
        .unwrap();
        assert_eq!(strip.removed.len(), 2);
        assert!(read_tags(&file).unwrap().fields.is_empty());
        // Corrupt CRC: refuse rather than rewrite.
        let mut bad = png_fixture();
        let last = bad.len() - 1;
        bad[last] ^= 0xFF;
        let bad_file = dir.write("bad.png", &bad);
        assert!(edit_tags(
            &bad_file,
            &[TagEdit::set(TagField::Title, "X")],
            TagEditOptions::default()
        )
        .is_err());
    }

    #[test]
    fn jpeg_comment_edit_and_exif_strip() {
        let dir = TempDir::new("props-jpeg");
        let file = dir.write("photo.jpg", &jpeg_fixture());
        assert_eq!(
            read_tags(&file).unwrap().get(TagField::Comment),
            Some("old comment")
        );
        edit_tags(
            &file,
            &[TagEdit::set(TagField::Comment, "new comment")],
            TagEditOptions::default(),
        )
        .unwrap();
        assert_eq!(
            read_tags(&file).unwrap().get(TagField::Comment),
            Some("new comment")
        );
        // This fixture's EXIF payload is not a TIFF at all: a
        // Title edit refuses rather than discarding it, while the
        // Comment edit above still landed via COM. Fields with no
        // EXIF equivalent refuse as Unsupported.
        assert!(edit_tags(
            &file,
            &[TagEdit::set(TagField::Title, "X")],
            TagEditOptions::default()
        )
        .is_err());
        assert!(matches!(
            edit_tags(
                &file,
                &[TagEdit::set(TagField::Album, "X")],
                TagEditOptions::default()
            ),
            Err(PropertiesError::Unsupported(_))
        ));
        let strip = strip_metadata(
            &file,
            StripOptions {
                exif: true,
                ..Default::default()
            },
            TagEditOptions::default(),
        )
        .unwrap();
        assert_eq!(strip.removed.len(), 1);
        let data = fs::read(&file).unwrap();
        assert!(!data.windows(7).any(|w| w == b"GPSDATA"), "EXIF gone");
        assert!(data.windows(4).any(|w| w == b"JFIF"), "JFIF kept");
        assert!(data.ends_with(&[0xFF, 0xD9]), "scan tail + EOI kept");
        assert_eq!(
            read_tags(&file).unwrap().get(TagField::Comment),
            Some("new comment")
        );
    }

    fn jpeg_with_exif(doc: &TiffDoc) -> Vec<u8> {
        let mut out = vec![0xFF, 0xD8];
        out.extend_from_slice(&[0xFF, 0xE0, 0x00, 0x10]);
        out.extend_from_slice(b"JFIF\0\x01\x01\0\0\x01\0\x01\0\0");
        let mut exif = b"Exif\0\0".to_vec();
        exif.extend_from_slice(&serialize_tiff(doc).unwrap());
        out.extend_from_slice(&[0xFF, 0xE1]);
        out.extend_from_slice(&((exif.len() + 2) as u16).to_be_bytes());
        out.extend_from_slice(&exif);
        // XMP APP1 must survive EXIF edits untouched.
        let xmp = b"http://ns.adobe.com/xap/1.0/\0<x:xmpmeta/>";
        out.extend_from_slice(&[0xFF, 0xE1]);
        out.extend_from_slice(&((xmp.len() + 2) as u16).to_be_bytes());
        out.extend_from_slice(xmp);
        out.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x08, 1, 1, 0, 0, 0x3F, 0]);
        out.extend_from_slice(&[0x12, 0x34, 0xFF, 0x00, 0x56]);
        out.extend_from_slice(&[0xFF, 0xD9]);
        out
    }

    fn rich_exif_doc(little: bool) -> TiffDoc {
        // IFD0 (make + unknown + Exif/GPS pointers) -> IFD1 with a
        // JPEG thumbnail blob; Exif IFD with capture stamp +
        // UserComment; GPS IFD with rationals.
        let rational = |num: u32, den: u32| -> Vec<u8> {
            let mut v = Vec::new();
            for n in [num, den] {
                v.extend_from_slice(&if little {
                    n.to_le_bytes()
                } else {
                    n.to_be_bytes()
                });
            }
            v
        };
        TiffDoc {
            little,
            ifds: vec![
                TiffIfd {
                    entries: vec![
                        tiff_ascii_entry(0x010F, "CrabbyCam"),
                        TiffEntry {
                            tag: 0xC001,
                            ty: 7,
                            count: 5,
                            data: TiffData::Value(vec![9, 8, 7, 6, 5]),
                        },
                        TiffEntry {
                            tag: EXIF_TAG_EXIF_IFD,
                            ty: 4,
                            count: 1,
                            data: TiffData::Pointers(vec![2]),
                        },
                        TiffEntry {
                            tag: 0x8825,
                            ty: 4,
                            count: 1,
                            data: TiffData::Pointers(vec![3]),
                        },
                    ],
                    next: Some(1),
                },
                TiffIfd {
                    entries: vec![
                        TiffEntry {
                            tag: 0x0201,
                            ty: 4,
                            count: 1,
                            data: TiffData::Blobs(vec![vec![0xFF, 0xD8, 1, 2, 3, 0xFF, 0xD9]]),
                        },
                        TiffEntry {
                            tag: 0x0202,
                            ty: 4,
                            count: 1,
                            data: TiffData::Value(if little {
                                7u32.to_le_bytes().to_vec()
                            } else {
                                7u32.to_be_bytes().to_vec()
                            }),
                        },
                    ],
                    next: None,
                },
                TiffIfd {
                    entries: vec![
                        tiff_ascii_entry(EXIF_TAG_DATE_TIME_ORIGINAL, "2019:06:15 10:30:00"),
                        TiffEntry {
                            tag: EXIF_TAG_USER_COMMENT,
                            ty: 7,
                            count: 16,
                            data: TiffData::Value(b"ASCII\0\0\0old note".to_vec()),
                        },
                    ],
                    next: None,
                },
                TiffIfd {
                    entries: vec![
                        TiffEntry {
                            tag: 0x0002,
                            ty: 5,
                            count: 3,
                            data: TiffData::Value(
                                [rational(37, 1), rational(46, 1), rational(3000, 100)].concat(),
                            ),
                        },
                        tiff_ascii_entry(0x0001, "N"),
                    ],
                    next: None,
                },
            ],
        }
    }

    fn parsed_exif_of(jpeg: &[u8]) -> TiffDoc {
        let segments = parse_jpeg_segments(jpeg).unwrap();
        let at = jpeg_exif_segment_indices(&segments);
        assert_eq!(at.len(), 1);
        parse_tiff(&segments[at[0]].body.as_ref().unwrap()[6..]).unwrap()
    }

    #[test]
    fn chief2311_jpeg_exif_edit_preserves_graph() {
        for little in [true, false] {
            let dir = TempDir::new(if little {
                "props-exif-le"
            } else {
                "props-exif-be"
            });
            let file = dir.write("photo.jpg", &jpeg_with_exif(&rich_exif_doc(little)));
            let before = read_tags(&file).unwrap();
            assert_eq!(before.get(TagField::Year), Some("2019-06-15"));
            assert_eq!(before.get(TagField::Comment), Some("old note"));
            assert_eq!(before.get(TagField::Title), None);

            edit_tags(
                &file,
                &[
                    TagEdit::set(TagField::Title, "Sunset — café"),
                    TagEdit::set(TagField::Artist, "Ada"),
                    TagEdit::set(TagField::Year, "2021"),
                    TagEdit::set(TagField::Comment, "new note"),
                ],
                TagEditOptions::default(),
            )
            .unwrap();
            let tags = read_tags(&file).unwrap();
            assert_eq!(tags.get(TagField::Title), Some("Sunset — café"));
            assert_eq!(tags.get(TagField::Artist), Some("Ada"));
            // Year-only edit preserves month/day and time of day.
            assert_eq!(tags.get(TagField::Year), Some("2021-06-15"));
            assert_eq!(tags.get(TagField::Comment), Some("new note"));

            let data = fs::read(&file).unwrap();
            assert!(data.windows(12).any(|w| w == b"<x:xmpmeta/>"), "XMP kept");
            assert!(data.ends_with(&[0xFF, 0xD9]), "scan tail kept");
            let doc = parsed_exif_of(&data);
            assert_eq!(doc.little, little);
            // Unmanaged entries byte-exact: make, unknown, GPS, thumbnail.
            assert_eq!(
                tiff_entry(&doc.ifds[0], 0x010F).and_then(tiff_ascii_value),
                Some("CrabbyCam".to_string())
            );
            assert_eq!(
                tiff_entry(&doc.ifds[0], 0xC001).map(|e| &e.data),
                Some(&TiffData::Value(vec![9, 8, 7, 6, 5]))
            );
            // Non-ASCII title: XP only, no stale legacy description.
            assert!(tiff_entry(&doc.ifds[0], EXIF_TAG_IMAGE_DESCRIPTION).is_none());
            assert_eq!(
                tiff_entry(&doc.ifds[0], EXIF_TAG_ARTIST).and_then(tiff_ascii_value),
                Some("Ada".to_string())
            );
            let gps = doc.ifds[0]
                .entries
                .iter()
                .find(|e| e.tag == 0x8825)
                .and_then(|e| match &e.data {
                    TiffData::Pointers(t) => t.first().copied(),
                    _ => None,
                })
                .unwrap();
            assert_eq!(
                tiff_entry(&doc.ifds[gps], 0x0001).and_then(tiff_ascii_value),
                Some("N".to_string())
            );
            assert!(matches!(
                tiff_entry(&doc.ifds[gps], 0x0002).map(|e| &e.data),
                Some(TiffData::Value(v)) if v.len() == 24
            ));
            let ifd1 = doc.ifds[0].next.unwrap();
            assert_eq!(
                tiff_entry(&doc.ifds[ifd1], 0x0201).map(|e| &e.data),
                Some(&TiffData::Blobs(vec![vec![
                    0xFF, 0xD8, 1, 2, 3, 0xFF, 0xD9
                ]]))
            );
            let exif = doc.exif_ifd_index().unwrap();
            assert_eq!(
                tiff_entry(&doc.ifds[exif], EXIF_TAG_DATE_TIME_ORIGINAL).and_then(tiff_ascii_value),
                Some("2021:06:15 10:30:00".to_string())
            );
            assert!(tiff_entry(&doc.ifds[exif], EXIF_TAG_USER_COMMENT).is_none());

            // Removal removes every managed spelling; nothing resurrects.
            edit_tags(
                &file,
                &[
                    TagEdit::remove(TagField::Title),
                    TagEdit::remove(TagField::Artist),
                    TagEdit::remove(TagField::Year),
                    TagEdit::remove(TagField::Comment),
                ],
                TagEditOptions::default(),
            )
            .unwrap();
            let tags = read_tags(&file).unwrap();
            for field in [
                TagField::Title,
                TagField::Artist,
                TagField::Year,
                TagField::Comment,
            ] {
                assert_eq!(tags.get(field), None, "{field:?} removed");
            }
            // GPS/thumbnail still there after removal rewrite.
            let doc = parsed_exif_of(&fs::read(&file).unwrap());
            assert!(doc.ifds.iter().any(|ifd| tiff_entry(ifd, 0x0201).is_some()));
        }
    }

    #[test]
    fn chief2311_jpeg_exif_created_and_refusals() {
        let dir = TempDir::new("props-exif-new");
        // No EXIF at all: Title/Year create the segment, COM syncs.
        let mut plain = vec![
            0xFF, 0xD8, 0xFF, 0xDA, 0x00, 0x08, 1, 1, 0, 0, 0x3F, 0, 0x42,
        ];
        plain.extend_from_slice(&[0xFF, 0xD9]);
        let file = dir.write("plain.jpg", &plain);
        edit_tags(
            &file,
            &[
                TagEdit::set(TagField::Title, "Created"),
                TagEdit::set(TagField::Year, "2024-02-29"),
                TagEdit::set(TagField::Comment, "hello"),
            ],
            TagEditOptions::default(),
        )
        .unwrap();
        let tags = read_tags(&file).unwrap();
        assert_eq!(tags.get(TagField::Title), Some("Created"));
        assert_eq!(tags.get(TagField::Year), Some("2024-02-29"));
        assert_eq!(tags.get(TagField::Comment), Some("hello"));
        // Feb 29 -> year-only edit clamps to Feb 28 in a non-leap year.
        edit_tags(
            &file,
            &[TagEdit::set(TagField::Year, "2025")],
            TagEditOptions::default(),
        )
        .unwrap();
        assert_eq!(
            read_tags(&file).unwrap().get(TagField::Year),
            Some("2025-02-28")
        );
        // Invalid calendar dates refuse and write nothing.
        let snapshot = fs::read(&file).unwrap();
        for bad in [
            "2023-02-29",
            "2024-13-01",
            "2024-00-10",
            "0000",
            "2024-1-01",
        ] {
            assert!(
                edit_tags(
                    &file,
                    &[TagEdit::set(TagField::Year, bad)],
                    TagEditOptions::default()
                )
                .is_err(),
                "{bad} refused"
            );
            assert_eq!(fs::read(&file).unwrap(), snapshot, "{bad} wrote nothing");
        }
        // Fields with no EXIF equivalent refuse by name, no write.
        for (field, value) in [
            (TagField::Album, "X"),
            (TagField::Track, "1"),
            (TagField::Genre, "X"),
            (TagField::Composer, "X"),
        ] {
            assert!(matches!(
                edit_tags(
                    &file,
                    &[TagEdit::set(field, value)],
                    TagEditOptions::default()
                ),
                Err(PropertiesError::Unsupported(_))
            ));
            assert_eq!(fs::read(&file).unwrap(), snapshot);
        }
        // Comments-only strip removes XPComment/UserComment/COM,
        // keeps the rest of EXIF.
        let strip = strip_metadata(
            &file,
            StripOptions {
                comments: true,
                ..Default::default()
            },
            TagEditOptions::default(),
        )
        .unwrap();
        assert!(!strip.removed.is_empty());
        let tags = read_tags(&file).unwrap();
        assert_eq!(tags.get(TagField::Comment), None);
        assert_eq!(tags.get(TagField::Title), Some("Created"));
    }

    #[test]
    fn chief2311_jpeg_exif_hostile_refused() {
        let dir = TempDir::new("props-exif-hostile");
        let wrap = |tiff: &[u8]| -> Vec<u8> {
            let mut out = vec![0xFF, 0xD8];
            let mut exif = b"Exif\0\0".to_vec();
            exif.extend_from_slice(tiff);
            out.extend_from_slice(&[0xFF, 0xE1]);
            out.extend_from_slice(&((exif.len() + 2) as u16).to_be_bytes());
            out.extend_from_slice(&exif);
            out.extend_from_slice(&[0xFF, 0xD9]);
            out
        };
        // (name, tiff bytes) — every one must refuse a Title edit
        // and leave the file byte-identical.
        let mut cycle = b"II*\0\x08\0\0\0".to_vec();
        cycle.extend_from_slice(&[0, 0]); // 0 entries
        cycle.extend_from_slice(&8u32.to_le_bytes()); // next -> itself
        let mut unknown_type = b"II*\0\x08\0\0\0".to_vec();
        unknown_type.extend_from_slice(&1u16.to_le_bytes());
        unknown_type.extend_from_slice(&0x010Fu16.to_le_bytes());
        unknown_type.extend_from_slice(&99u16.to_le_bytes()); // bogus type
        unknown_type.extend_from_slice(&1u32.to_le_bytes());
        unknown_type.extend_from_slice(&[0, 0, 0, 0]);
        unknown_type.extend_from_slice(&0u32.to_le_bytes());
        let mut overflow_count = b"II*\0\x08\0\0\0".to_vec();
        overflow_count.extend_from_slice(&1u16.to_le_bytes());
        overflow_count.extend_from_slice(&0x010Fu16.to_le_bytes());
        overflow_count.extend_from_slice(&5u16.to_le_bytes()); // RATIONAL
        overflow_count.extend_from_slice(&u32::MAX.to_le_bytes());
        overflow_count.extend_from_slice(&100u32.to_le_bytes());
        overflow_count.extend_from_slice(&0u32.to_le_bytes());
        let mut blob_no_counts = b"II*\0\x08\0\0\0".to_vec();
        blob_no_counts.extend_from_slice(&1u16.to_le_bytes());
        blob_no_counts.extend_from_slice(&0x0201u16.to_le_bytes());
        blob_no_counts.extend_from_slice(&4u16.to_le_bytes());
        blob_no_counts.extend_from_slice(&1u32.to_le_bytes());
        blob_no_counts.extend_from_slice(&30u32.to_le_bytes());
        blob_no_counts.extend_from_slice(&0u32.to_le_bytes());
        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("cycle", cycle),
            ("unknown-type", unknown_type),
            ("overflow-count", overflow_count),
            ("blob-no-counts", blob_no_counts),
            ("bigtiff", b"II+\0\x08\0\0\0\0\0\0\0".to_vec()),
            ("truncated", b"II*\0\x08\0".to_vec()),
            ("bad-order", b"ZZ*\0\x08\0\0\0".to_vec()),
            ("ifd-oob", b"II*\0\xFF\xFF\0\0".to_vec()),
        ];
        for (name, tiff) in &cases {
            let file = dir.write(&format!("{name}.jpg"), &wrap(tiff));
            let snapshot = fs::read(&file).unwrap();
            assert!(
                edit_tags(
                    &file,
                    &[TagEdit::set(TagField::Title, "X")],
                    TagEditOptions::default()
                )
                .is_err(),
                "{name} refused"
            );
            assert_eq!(fs::read(&file).unwrap(), snapshot, "{name} untouched");
            // Reads stay tolerant (COM fallback), never panic.
            let _ = read_tags(&file).unwrap();
        }
        // MakerNote refuses (internal offsets), by name.
        let mut doc = rich_exif_doc(true);
        let exif = doc.exif_ifd_index().unwrap();
        doc.ifds[exif].entries.push(TiffEntry {
            tag: 0x927C,
            ty: 7,
            count: 4,
            data: TiffData::Value(vec![1, 2, 3, 4]),
        });
        let file = dir.write("makernote.jpg", &jpeg_with_exif(&doc));
        let snapshot = fs::read(&file).unwrap();
        assert!(matches!(
            edit_tags(
                &file,
                &[TagEdit::set(TagField::Title, "X")],
                TagEditOptions::default()
            ),
            Err(PropertiesError::Unsupported(_))
        ));
        assert_eq!(fs::read(&file).unwrap(), snapshot);
        // Duplicate EXIF segments refuse any edit.
        let mut dup = jpeg_with_exif(&rich_exif_doc(true));
        let second = {
            let segments = parse_jpeg_segments(&dup).unwrap();
            let at = jpeg_exif_segment_indices(&segments)[0];
            segments[at].body.clone().unwrap()
        };
        let mut with_dup = vec![0xFF, 0xD8, 0xFF, 0xE1];
        with_dup.extend_from_slice(&((second.len() + 2) as u16).to_be_bytes());
        with_dup.extend_from_slice(&second);
        with_dup.extend_from_slice(&dup[2..]);
        dup = with_dup;
        let file = dir.write("dup.jpg", &dup);
        assert!(edit_tags(
            &file,
            &[TagEdit::set(TagField::Comment, "X")],
            TagEditOptions::default()
        )
        .is_err());
        // Oversize rebuilt EXIF refuses instead of truncating.
        let mut doc = rich_exif_doc(true);
        doc.ifds[0].entries.push(TiffEntry {
            tag: 0xC002,
            ty: 7,
            count: 65_000,
            data: TiffData::Value(vec![7u8; 65_000]),
        });
        // Fixture itself fits APP1; adding a long title pushes past.
        let file = dir.write("huge.jpg", &jpeg_with_exif(&doc));
        let snapshot = fs::read(&file).unwrap();
        assert!(edit_tags(
            &file,
            &[TagEdit::set(TagField::Title, "x".repeat(500))],
            TagEditOptions::default()
        )
        .is_err());
        assert_eq!(fs::read(&file).unwrap(), snapshot);
    }

    #[test]
    fn chief2311_jpeg_exif_seeded_preservation_model() {
        // Seeded random unmanaged entries across IFD0/Exif/GPS
        // must survive a Title edit byte-exact (multiset compare).
        let dir = TempDir::new("props-exif-model");
        let mut state: u64 = 0x2311_1222;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for round in 0..12 {
            let little = round % 2 == 0;
            let mut doc = rich_exif_doc(little);
            let mut expected: Vec<(u16, u16, Vec<u8>)> = Vec::new();
            for ifd_idx in [0usize, 2, 3] {
                for _ in 0..(next() % 6) {
                    let tag = 0xC100 + (next() % 0x100) as u16;
                    if doc.ifds[ifd_idx].entries.iter().any(|e| e.tag == tag) {
                        continue;
                    }
                    let len = (next() % 40) as usize;
                    let bytes: Vec<u8> = (0..len).map(|_| next() as u8).collect();
                    expected.push((tag, 7, bytes.clone()));
                    doc.ifds[ifd_idx].entries.push(TiffEntry {
                        tag,
                        ty: 7,
                        count: len as u32,
                        data: TiffData::Value(bytes),
                    });
                }
            }
            let file = dir.write(&format!("m{round}.jpg"), &jpeg_with_exif(&doc));
            edit_tags(
                &file,
                &[TagEdit::set(TagField::Title, format!("Round {round}"))],
                TagEditOptions::default(),
            )
            .unwrap();
            assert_eq!(
                read_tags(&file).unwrap().get(TagField::Title),
                Some(format!("Round {round}").as_str())
            );
            let parsed = parsed_exif_of(&fs::read(&file).unwrap());
            let mut found: Vec<(u16, u16, Vec<u8>)> = Vec::new();
            for ifd in &parsed.ifds {
                for entry in &ifd.entries {
                    if (0xC100..0xC200).contains(&entry.tag) {
                        if let TiffData::Value(bytes) = &entry.data {
                            found.push((entry.tag, entry.ty, bytes.clone()));
                        }
                    }
                }
            }
            expected.sort();
            found.sort();
            assert_eq!(found, expected, "round {round} unmanaged entries preserved");
        }
    }

    #[test]
    fn batch_edit_preserve_mtime_and_readonly_refusal() {
        let dir = TempDir::new("props-batch");
        let a = dir.write("a.mp3", &bare_mp3());
        let b = dir.write("b.flac", &flac_fixture(true));
        let c = dir.write("c.bin", b"not media at all");
        // Pin a's mtime, then preserve it through the tag rewrite.
        apply_attribute_edits(
            std::slice::from_ref(&a),
            &AttributeEdit {
                modified_unix: Some(1_234_567),
                ..Default::default()
            },
        );
        let report = batch_edit_tags(
            &[a.clone(), b.clone(), c],
            &[TagEdit::set(TagField::Album, "Batch Album")],
            TagEditOptions {
                preserve_modified: true,
            },
        );
        assert_eq!(report.succeeded(), 2);
        assert_eq!(report.failed(), 1);
        assert_eq!(
            read_tags(&a).unwrap().get(TagField::Album),
            Some("Batch Album")
        );
        assert_eq!(
            read_tags(&b).unwrap().get(TagField::Album),
            Some("Batch Album")
        );
        assert_eq!(properties_for(&a).unwrap().modified_unix, Some(1_234_567));
        // Read-only file: refused, not silently chmodded.
        apply_attribute_edits(
            std::slice::from_ref(&b),
            &AttributeEdit {
                readonly: Some(true),
                ..Default::default()
            },
        );
        assert!(matches!(
            edit_tags(
                &b,
                &[TagEdit::set(TagField::Title, "X")],
                TagEditOptions::default()
            ),
            Err(PropertiesError::ReadOnly(_))
        ));
        // Unsupported content and empty strip are typed errors.
        let d = dir.write("d.txt", b"plain text");
        assert!(matches!(
            read_tags(&d),
            Err(PropertiesError::Unsupported(_))
        ));
        assert!(strip_metadata(&a, StripOptions::default(), TagEditOptions::default()).is_err());
    }

    /// Minimal classic-xref PDF: catalog 1, pages 2, info 3
    /// (when `info` is Some), optional XMP metadata object 4.
    fn pdf_fixture(info: Option<&str>, with_xmp: bool) -> Vec<u8> {
        pdf_fixture_trailer(info, with_xmp, None)
    }

    fn pdf_fixture_trailer(
        info: Option<&str>,
        with_xmp: bool,
        trailer_info: Option<&str>,
    ) -> Vec<u8> {
        let mut out = b"%PDF-1.7\n%\xE2\xE3\xCF\xD3\n".to_vec();
        let mut offsets: Vec<(u32, usize)> = Vec::new();
        let mut push_obj = |out: &mut Vec<u8>, num: u32, body: &str| {
            offsets.push((num, out.len()));
            out.extend_from_slice(format!("{num} 0 obj\n{body}\nendobj\n").as_bytes());
        };
        let metadata = if with_xmp { " /Metadata 4 0 R" } else { "" };
        push_obj(
            &mut out,
            1,
            &format!("<< /Type /Catalog /Pages 2 0 R{metadata} >>"),
        );
        push_obj(&mut out, 2, "<< /Type /Pages /Kids [] /Count 0 >>");
        if let Some(info) = info {
            push_obj(&mut out, 3, info);
        }
        if with_xmp {
            push_obj(
                &mut out,
                4,
                "<< /Type /Metadata /Subtype /XML /Length 5 >>\nstream\n<x/>\nendstream",
            );
        }
        let size = offsets.iter().map(|(n, _)| n + 1).max().unwrap_or(1);
        let xref = out.len();
        out.extend_from_slice(format!("xref\n0 {size}\n").as_bytes());
        out.extend_from_slice(b"0000000000 65535 f\r\n");
        for num in 1..size {
            let offset = offsets
                .iter()
                .find(|(n, _)| *n == num)
                .map(|(_, o)| *o)
                .unwrap_or(0);
            out.extend_from_slice(format!("{offset:010} 00000 n\r\n").as_bytes());
        }
        let info_ref = match trailer_info {
            Some(text) => text.to_string(),
            None if info.is_some() => " /Info 3 0 R".to_string(),
            None => String::new(),
        };
        out.extend_from_slice(
            format!(
                "trailer\n<< /Size {size} /Root 1 0 R{info_ref} /ID [<0123456789ABCDEF0123456789ABCDEF> <0123456789ABCDEF0123456789ABCDEF>] >>\nstartxref\n{xref}\n%%EOF\n"
            )
            .as_bytes(),
        );
        out
    }

    const PDF_INFO: &str = "<< /Title (Old \\(Title\\)) /Author <FEFF0041007500740068006F0072> \
        /Subject (A subject) /Keywords (alpha, beta) /Creator (Crabby Test) \
        /Producer (Keep Me) /CreationDate (D:20240305112233Z) /Trapped /False \
        /CustomKey (keep (me)) /Nested << /Inner [1 2.5 /Name#20X] >> >>";

    #[test]
    fn pdf_read_info_fields() {
        let data = pdf_fixture(Some(PDF_INFO), false);
        let tags = read_tags_from_bytes(&data).unwrap();
        assert_eq!(tags.format, TagFormat::Pdf);
        assert_eq!(tags.format.label(), "PDF info dictionary");
        assert_eq!(tags.get(TagField::Title), Some("Old (Title)"));
        assert_eq!(tags.get(TagField::Artist), Some("Author"));
        assert_eq!(tags.get(TagField::Comment), Some("A subject"));
        assert_eq!(tags.get(TagField::Genre), Some("alpha, beta"));
        assert_eq!(tags.get(TagField::Year), Some("2024"));
        // No info dictionary at all: empty set, not an error.
        let bare = pdf_fixture(None, false);
        assert!(read_tags_from_bytes(&bare).unwrap().fields.is_empty());
    }

    #[test]
    fn pdf_edit_appends_incremental_update() {
        let data = pdf_fixture(Some(PDF_INFO), false);
        let edited = edit_pdf(
            &data,
            &[
                TagEdit::set(TagField::Title, "New Title"),
                TagEdit::set(TagField::Artist, "作者"),
                TagEdit::remove(TagField::Comment),
            ],
        )
        .unwrap();
        // Original revision byte-exact prefix; update appended.
        assert!(edited.starts_with(&data));
        assert!(edited.len() > data.len());
        let tags = read_tags_from_bytes(&edited).unwrap();
        assert_eq!(tags.get(TagField::Title), Some("New Title"));
        assert_eq!(tags.get(TagField::Artist), Some("作者"));
        assert_eq!(tags.get(TagField::Comment), None);
        assert_eq!(tags.get(TagField::Genre), Some("alpha, beta"));
        // Unknown keys survive; ModDate stamped; /ID carried over.
        let trailer = pdf_parse_trailer(&edited).unwrap();
        let (info, reference) = pdf_info_dict(&edited, &trailer).unwrap();
        assert_eq!(reference, Some((3, 1)));
        assert_eq!(
            pdf_info_string(&info, "Producer").as_deref(),
            Some("Keep Me")
        );
        assert_eq!(
            pdf_info_string(&info, "CustomKey").as_deref(),
            Some("keep (me)")
        );
        assert!(pdf_info_string(&info, "ModDate").is_some());
        assert!(pdf_dict_get(&info, "Nested").is_some());
        assert!(pdf_dict_get(&trailer.dict, "ID").is_some());
        assert!(pdf_dict_get(&trailer.dict, "Prev").is_some());
        // A second edit chains on the first revision.
        let again = edit_pdf(&edited, &[TagEdit::set(TagField::Title, "Third")]).unwrap();
        assert!(again.starts_with(&edited));
        assert_eq!(
            read_tags_from_bytes(&again).unwrap().get(TagField::Title),
            Some("Third")
        );
        let trailer = pdf_parse_trailer(&again).unwrap();
        assert_eq!(pdf_info_dict(&again, &trailer).unwrap().1, Some((3, 2)));
    }

    #[test]
    fn pdf_edit_creates_missing_info_and_noop_appends_nothing() {
        let data = pdf_fixture(None, false);
        // Removing an absent field is a no-op: identical bytes.
        let noop = edit_pdf(&data, &[TagEdit::remove(TagField::Title)]).unwrap();
        assert_eq!(noop, data);
        let edited = edit_pdf(&data, &[TagEdit::set(TagField::Title, "Created")]).unwrap();
        assert!(edited.starts_with(&data));
        assert_eq!(
            read_tags_from_bytes(&edited).unwrap().get(TagField::Title),
            Some("Created")
        );
        // Setting the same value again appends nothing.
        let same = edit_pdf(&edited, &[TagEdit::set(TagField::Title, "Created")]).unwrap();
        assert_eq!(same, edited);
    }

    #[test]
    fn pdf_year_edit_preserves_date_tail() {
        let data = pdf_fixture(Some(PDF_INFO), false);
        let edited = edit_pdf(&data, &[TagEdit::set(TagField::Year, "1999")]).unwrap();
        let trailer = pdf_parse_trailer(&edited).unwrap();
        let (info, _) = pdf_info_dict(&edited, &trailer).unwrap();
        assert_eq!(
            pdf_info_string(&info, "CreationDate").as_deref(),
            Some("D:19990305112233Z")
        );
        let edited = edit_pdf(&data, &[TagEdit::set(TagField::Year, "2001-02-03")]).unwrap();
        let trailer = pdf_parse_trailer(&edited).unwrap();
        let (info, _) = pdf_info_dict(&edited, &trailer).unwrap();
        assert_eq!(
            pdf_info_string(&info, "CreationDate").as_deref(),
            Some("D:20010203000000Z")
        );
        assert!(edit_pdf(&data, &[TagEdit::set(TagField::Year, "2001-13-40")]).is_err());
    }

    #[test]
    fn pdf_xref_stream_trailer() {
        // Catalog/info objects, then an xref-stream object as trailer.
        let mut out = b"%PDF-1.5\n".to_vec();
        let mut offsets = Vec::new();
        for (num, body) in [
            (1, "<< /Type /Catalog /Pages 2 0 R >>"),
            (2, "<< /Type /Pages /Kids [] /Count 0 >>"),
            (3, "<< /Title (Streamed) >>"),
        ] {
            offsets.push(out.len());
            out.extend_from_slice(format!("{num} 0 obj\n{body}\nendobj\n").as_bytes());
        }
        let xref_at = out.len();
        let mut stream = vec![0u8; 5 * 7];
        for (i, offset) in offsets.iter().enumerate() {
            let row = (i + 1) * 7;
            stream[row] = 1;
            stream[row + 1..row + 5].copy_from_slice(&(*offset as u32).to_be_bytes());
        }
        out.extend_from_slice(
            format!(
                "4 0 obj\n<< /Type /XRef /Size 5 /Root 1 0 R /Info 3 0 R /W [1 4 2] /Length {} >>\nstream\n",
                stream.len()
            )
            .as_bytes(),
        );
        out.extend_from_slice(&stream);
        out.extend_from_slice(
            format!("\nendstream\nendobj\nstartxref\n{xref_at}\n%%EOF\n").as_bytes(),
        );
        assert_eq!(
            read_tags_from_bytes(&out).unwrap().get(TagField::Title),
            Some("Streamed")
        );
        let edited = edit_pdf(&out, &[TagEdit::set(TagField::Artist, "Ada")]).unwrap();
        assert!(edited.starts_with(&out));
        let tags = read_tags_from_bytes(&edited).unwrap();
        assert_eq!(tags.get(TagField::Title), Some("Streamed"));
        assert_eq!(tags.get(TagField::Artist), Some("Ada"));
    }

    #[test]
    fn pdf_refusals_are_typed_and_leave_bytes_alone() {
        let data = pdf_fixture(Some(PDF_INFO), false);
        // Track with a total: xmpDM:trackNumber has no total slot.
        assert!(matches!(
            edit_pdf(&data, &[TagEdit::set(TagField::Track, "3/12")]),
            Err(PropertiesError::Unsupported(_))
        ));
        assert!(matches!(
            edit_pdf(&data, &[TagEdit::set(TagField::Track, "three")]),
            Err(PropertiesError::Invalid(_))
        ));
        // Encrypted: trailer /Encrypt refuses read and edit.
        let mut encrypted = data.clone();
        let at = pdf_find_last(&encrypted, b" /Info 3 0 R").unwrap();
        encrypted[at..at + 12].copy_from_slice(b" /Encrypt 9 ");
        assert!(matches!(
            read_tags_from_bytes(&encrypted),
            Err(PropertiesError::Unsupported(_))
        ));
        // Signed: /ByteRange refuses edit/strip, read still works.
        let signed = pdf_fixture(
            Some("<< /Title (Signed) /ByteRange [0 100 200 100] >>"),
            false,
        );
        assert_eq!(
            read_tags_from_bytes(&signed).unwrap().get(TagField::Title),
            Some("Signed")
        );
        assert!(matches!(
            edit_pdf(&signed, &[TagEdit::set(TagField::Title, "x")]),
            Err(PropertiesError::Unsupported(_))
        ));
        let mut removed = Vec::new();
        assert!(strip_pdf(
            &signed,
            StripOptions {
                all_tags: true,
                ..Default::default()
            },
            &mut removed
        )
        .is_err());
        // Malformed tails are Invalid, never guessed.
        assert!(matches!(
            read_tags_from_bytes(b"%PDF-1.7\nno xref here"),
            Err(PropertiesError::Invalid(_))
        ));
        let mut trailing = data.clone();
        trailing.extend_from_slice(b"garbage");
        assert!(read_tags_from_bytes(&trailing).is_err());
        let mut bad_startxref = data.clone();
        let at = pdf_find_last(&bad_startxref, b"startxref\n").unwrap() + b"startxref\n".len();
        let mut i = at;
        while bad_startxref[i].is_ascii_digit() {
            bad_startxref[i] = b'9';
            i += 1;
        }
        assert!(read_tags_from_bytes(&bad_startxref).is_err());
    }

    #[test]
    fn pdf_strip_scopes() {
        let data = pdf_fixture(Some(PDF_INFO), true);
        // Comments: only /Subject goes, XMP stays.
        let mut removed = Vec::new();
        let out = strip_pdf(
            &data,
            StripOptions {
                comments: true,
                ..Default::default()
            },
            &mut removed,
        )
        .unwrap();
        assert_eq!(removed, vec!["PDF info /Subject".to_string()]);
        assert!(out.starts_with(&data));
        let tags = read_tags_from_bytes(&out).unwrap();
        assert_eq!(tags.get(TagField::Comment), None);
        assert_eq!(tags.get(TagField::Title), Some("Old (Title)"));
        // EXIF scope: XMP reference goes, info stays.
        let mut removed = Vec::new();
        let out = strip_pdf(
            &data,
            StripOptions {
                exif: true,
                ..Default::default()
            },
            &mut removed,
        )
        .unwrap();
        assert_eq!(removed.len(), 1);
        let trailer = pdf_parse_trailer(&out).unwrap();
        let (root_num, root_gen) = pdf_dict_get(&trailer.dict, "Root")
            .and_then(PdfValue::as_ref)
            .unwrap();
        let catalog = pdf_find_object_dict(&out, &trailer, root_num, root_gen).unwrap();
        assert!(pdf_dict_get(&catalog, "Metadata").is_none());
        assert!(pdf_dict_get(&catalog, "Pages").is_some());
        assert_eq!(
            read_tags_from_bytes(&out).unwrap().get(TagField::Title),
            Some("Old (Title)")
        );
        // All tags: info emptied and XMP reference removed.
        let mut removed = Vec::new();
        let out = strip_pdf(
            &data,
            StripOptions {
                all_tags: true,
                ..Default::default()
            },
            &mut removed,
        )
        .unwrap();
        assert!(removed.iter().any(|r| r == "PDF info /Title"));
        assert!(removed.iter().any(|r| r.contains("XMP")));
        assert!(read_tags_from_bytes(&out).unwrap().fields.is_empty());
        // Stripping again appends nothing.
        let mut removed = Vec::new();
        let again = strip_pdf(
            &out,
            StripOptions {
                all_tags: true,
                ..Default::default()
            },
            &mut removed,
        )
        .unwrap();
        assert_eq!(again, out);
        assert!(removed.is_empty());
    }

    #[test]
    fn pdf_hostile_info_shapes() {
        // Duplicate keys: last wins on read, edit removes both.
        let data = pdf_fixture(
            Some("<< /Title (First) /Title (Second) /Author (A\\050B\\051) >>"),
            false,
        );
        let tags = read_tags_from_bytes(&data).unwrap();
        assert_eq!(tags.get(TagField::Title), Some("Second"));
        assert_eq!(tags.get(TagField::Artist), Some("A(B)"));
        let edited = edit_pdf(&data, &[TagEdit::set(TagField::Title, "Only")]).unwrap();
        let trailer = pdf_parse_trailer(&edited).unwrap();
        let (info, _) = pdf_info_dict(&edited, &trailer).unwrap();
        assert_eq!(info.iter().filter(|(k, _)| k == "Title").count(), 1);
        // Direct info dictionary in the trailer (nonstandard but seen).
        let direct = pdf_fixture_trailer(None, false, Some(" /Info << /Title (Direct) >>"));
        assert_eq!(
            read_tags_from_bytes(&direct).unwrap().get(TagField::Title),
            Some("Direct")
        );
        let edited = edit_pdf(&direct, &[TagEdit::set(TagField::Artist, "Ada")]).unwrap();
        let tags = read_tags_from_bytes(&edited).unwrap();
        assert_eq!(tags.get(TagField::Title), Some("Direct"));
        assert_eq!(tags.get(TagField::Artist), Some("Ada"));
        // PDFDocEncoding specials round-trip through read.
        let doc_enc = pdf_fixture(Some("<< /Title <93> >>"), false);
        assert_eq!(
            read_tags_from_bytes(&doc_enc).unwrap().get(TagField::Title),
            Some("\u{FB01}")
        );
    }

    #[test]
    fn pdf_tags_via_file_and_batch() {
        let dir = TempDir::new("props-pdf");
        let pdf = dir.write("doc.pdf", &pdf_fixture(Some(PDF_INFO), true));
        let report = edit_tags(
            &pdf,
            &[TagEdit::set(TagField::Title, "File Title")],
            TagEditOptions::default(),
        )
        .unwrap();
        assert_eq!(report.format, TagFormat::Pdf);
        assert!(report.bytes_after > report.bytes_before);
        assert_eq!(
            read_tags(&pdf).unwrap().get(TagField::Title),
            Some("File Title")
        );
        let strip = strip_metadata(
            &pdf,
            StripOptions {
                all_tags: true,
                ..Default::default()
            },
            TagEditOptions::default(),
        )
        .unwrap();
        assert_eq!(strip.format, TagFormat::Pdf);
        assert!(!strip.removed.is_empty());
        assert!(read_tags(&pdf).unwrap().fields.is_empty());
        // Batch across formats: PDF + PNG in one call.
        let png = dir.write("img.png", &png_fixture());
        let batch = batch_edit_tags(
            &[pdf.clone(), png],
            &[TagEdit::set(TagField::Title, "Batch")],
            TagEditOptions::default(),
        );
        assert_eq!(batch.succeeded(), 2);
        assert_eq!(batch.failed(), 0);
        assert_eq!(read_tags(&pdf).unwrap().get(TagField::Title), Some("Batch"));
    }
    /// PDF with a real XMP packet in object 4 (plain or FlateDecode).
    fn pdf_fixture_xmp(info: Option<&str>, packet: &str, flate: bool) -> Vec<u8> {
        let mut out = b"%PDF-1.7\n%\xE2\xE3\xCF\xD3\n".to_vec();
        let mut offsets: Vec<(u32, usize)> = Vec::new();
        let mut push = |out: &mut Vec<u8>, num: u32, body: &[u8]| {
            offsets.push((num, out.len()));
            out.extend_from_slice(format!("{num} 0 obj\n").as_bytes());
            out.extend_from_slice(body);
            out.extend_from_slice(b"\nendobj\n");
        };
        push(
            &mut out,
            1,
            b"<< /Type /Catalog /Pages 2 0 R /Metadata 4 0 R /Lang (en) >>",
        );
        push(&mut out, 2, b"<< /Type /Pages /Kids [] /Count 0 >>");
        if let Some(info) = info {
            push(&mut out, 3, info.as_bytes());
        }
        let stream: Vec<u8> = if flate {
            let mut zlib = vec![0x78, 0x9C];
            zlib.extend_from_slice(&crate::archive::deflate(packet.as_bytes()));
            let mut adler: u32 = 1;
            for &b in packet.as_bytes() {
                let a = (adler & 0xFFFF) + b as u32;
                let bb = (adler >> 16) + a;
                adler = ((bb % 65_521) << 16) | (a % 65_521);
            }
            zlib.extend_from_slice(&adler.to_be_bytes());
            zlib
        } else {
            packet.as_bytes().to_vec()
        };
        let filter = if flate { " /Filter /FlateDecode" } else { "" };
        let mut body = format!(
            "<< /Type /Metadata /Subtype /XML /Length {}{filter} >>\nstream\n",
            stream.len()
        )
        .into_bytes();
        body.extend_from_slice(&stream);
        body.extend_from_slice(b"\nendstream");
        push(&mut out, 4, &body);
        let size = 5;
        let xref = out.len();
        out.extend_from_slice(format!("xref\n0 {size}\n0000000000 65535 f\r\n").as_bytes());
        for num in 1..size {
            let offset = offsets
                .iter()
                .find(|(n, _)| *n == num)
                .map(|(_, o)| *o)
                .unwrap_or(0);
            out.extend_from_slice(format!("{offset:010} 00000 n\r\n").as_bytes());
        }
        let info_ref = if info.is_some() { " /Info 3 0 R" } else { "" };
        out.extend_from_slice(
            format!(
                "trailer\n<< /Size {size} /Root 1 0 R{info_ref} >>\nstartxref\n{xref}\n%%EOF\n"
            )
            .as_bytes(),
        );
        out
    }

    const XMP_PACKET: &str = "<?xpacket begin=\"\u{FEFF}\" id=\"W5M0MpCehiHzreSzNTczkc9d\"?>\n\
        <x:xmpmeta xmlns:x=\"adobe:ns:meta/\">\
        <rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\">\
        <rdf:Description rdf:about=\"\" xmlns:dc=\"http://purl.org/dc/elements/1.1/\" \
        xmlns:pdf=\"http://ns.adobe.com/pdf/1.3/\" xmlns:xmp=\"http://ns.adobe.com/xap/1.0/\" \
        xmlns:photoshop=\"http://ns.adobe.com/photoshop/1.0/\" \
        photoshop:Credit=\"Keep &amp; Credit\">\
        <dc:title><rdf:Alt><rdf:li xml:lang=\"fr\">Titre</rdf:li>\
        <rdf:li xml:lang=\"x-default\">XMP &lt;Title&gt;</rdf:li></rdf:Alt></dc:title>\
        <dc:creator><rdf:Seq><rdf:li>Ada</rdf:li><rdf:li>Bo</rdf:li></rdf:Seq></dc:creator>\
        <dc:description><rdf:Alt><rdf:li xml:lang=\"x-default\">XMP subject</rdf:li></rdf:Alt></dc:description>\
        <pdf:Keywords>xmp, keys</pdf:Keywords>\
        <xmp:CreateDate>2019-05-06T07:08:09Z</xmp:CreateDate>\
        <xmp:CreatorTool>KeepTool 1.0</xmp:CreatorTool>\
        </rdf:Description></rdf:RDF></x:xmpmeta>\n<?xpacket end=\"w\"?>";

    fn xmp_fields_of(data: &[u8]) -> PdfXmpFields {
        let trailer = pdf_parse_trailer(data).unwrap();
        match pdf_xmp_state(data, &trailer) {
            PdfXmpState::Packet(packet) => packet.fields,
            _ => panic!("expected an XMP packet"),
        }
    }

    fn xmp_text_of(data: &[u8]) -> String {
        let trailer = pdf_parse_trailer(data).unwrap();
        match pdf_xmp_state(data, &trailer) {
            PdfXmpState::Packet(packet) => packet.text,
            _ => panic!("expected an XMP packet"),
        }
    }

    #[test]
    fn chief1511_pdf_xmp_read_fills_info_gaps() {
        // No info dictionary: every field comes from XMP.
        let data = pdf_fixture_xmp(None, XMP_PACKET, false);
        let tags = read_tags_from_bytes(&data).unwrap();
        assert_eq!(tags.get(TagField::Title), Some("XMP <Title>"));
        assert_eq!(tags.get(TagField::Artist), Some("Ada, Bo"));
        assert_eq!(tags.get(TagField::Comment), Some("XMP subject"));
        assert_eq!(tags.get(TagField::Genre), Some("xmp, keys"));
        assert_eq!(tags.get(TagField::Year), Some("2019"));
        // Info wins where both exist; XMP fills the rest.
        let data = pdf_fixture_xmp(Some("<< /Title (Info Title) >>"), XMP_PACKET, false);
        let tags = read_tags_from_bytes(&data).unwrap();
        assert_eq!(tags.get(TagField::Title), Some("Info Title"));
        assert_eq!(tags.get(TagField::Artist), Some("Ada, Bo"));
        // FlateDecode packet reads the same.
        let data = pdf_fixture_xmp(None, XMP_PACKET, true);
        assert_eq!(
            read_tags_from_bytes(&data).unwrap().get(TagField::Title),
            Some("XMP <Title>")
        );
        // Attribute forms and renamed prefixes bound to the real URIs.
        let packet = "<rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\">\
            <rdf:Description rdf:about=\"\" xmlns:d=\"http://purl.org/dc/elements/1.1/\" \
            xmlns:p=\"http://ns.adobe.com/pdf/1.3/\" p:Keywords=\"attr keys\">\
            <d:title>Renamed</d:title></rdf:Description></rdf:RDF>";
        let data = pdf_fixture_xmp(None, packet, false);
        let tags = read_tags_from_bytes(&data).unwrap();
        assert_eq!(tags.get(TagField::Title), Some("Renamed"));
        assert_eq!(tags.get(TagField::Genre), Some("attr keys"));
        // A dc prefix bound to a different URI is not Dublin Core.
        let packet = "<rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\">\
            <rdf:Description rdf:about=\"\" xmlns:dc=\"http://example.invalid/not-dc/\">\
            <dc:title>Impostor</dc:title></rdf:Description></rdf:RDF>";
        let data = pdf_fixture_xmp(None, packet, false);
        assert_eq!(
            read_tags_from_bytes(&data).unwrap().get(TagField::Title),
            None
        );
        // Hostile packet never blocks info reading.
        let data = pdf_fixture_xmp(Some(PDF_INFO), "<dc:title>unclosed", false);
        assert_eq!(
            read_tags_from_bytes(&data).unwrap().get(TagField::Title),
            Some("Old (Title)")
        );
    }

    #[test]
    fn chief1511_pdf_xmp_edit_syncs_and_preserves_unknown() {
        let data = pdf_fixture_xmp(Some(PDF_INFO), XMP_PACKET, false);
        let edited = edit_pdf(
            &data,
            &[
                TagEdit::set(TagField::Title, "New & <Title>"),
                TagEdit::remove(TagField::Comment),
            ],
        )
        .unwrap();
        assert!(edited.starts_with(&data));
        let fields = xmp_fields_of(&edited);
        assert_eq!(fields.title.as_deref(), Some("New & <Title>"));
        // Author was unedited: info value wins over the XMP pair.
        assert_eq!(fields.creator.as_deref(), Some("Author"));
        // Removed subject is gone from XMP too, not just info.
        assert_eq!(fields.description, None);
        assert_eq!(fields.keywords.as_deref(), Some("alpha, beta"));
        assert_eq!(fields.create_date.as_deref(), Some("2024-03-05T11:22:33Z"));
        // Unknown properties and catalog keys survive verbatim.
        let text = xmp_text_of(&edited);
        assert!(
            text.contains("photoshop:Credit=\"Keep &amp; Credit\""),
            "{text}"
        );
        assert!(text.contains("<xmp:CreatorTool>KeepTool 1.0</xmp:CreatorTool>"));
        assert!(text.contains("<xmp:ModifyDate>"));
        let trailer = pdf_parse_trailer(&edited).unwrap();
        let (_, catalog) = pdf_catalog(&edited, &trailer).unwrap();
        assert!(pdf_dict_get(&catalog, "Lang").is_some());
        assert!(pdf_dict_get(&catalog, "Metadata").is_some());
        // Read-back agrees, and re-applying the same edit is a no-op.
        let tags = read_tags_from_bytes(&edited).unwrap();
        assert_eq!(tags.get(TagField::Title), Some("New & <Title>"));
        assert_eq!(tags.get(TagField::Comment), None);
        let again = edit_pdf(
            &edited,
            &[
                TagEdit::set(TagField::Title, "New & <Title>"),
                TagEdit::remove(TagField::Comment),
            ],
        )
        .unwrap();
        assert_eq!(again, edited);
        // Year edit converts to ISO CreateDate.
        let edited = edit_pdf(&data, &[TagEdit::set(TagField::Year, "2001-02-03")]).unwrap();
        assert_eq!(
            xmp_fields_of(&edited).create_date.as_deref(),
            Some("2001-02-03T00:00:00Z")
        );
    }

    #[test]
    fn chief1511_pdf_xmp_created_and_stale_packet_repaired() {
        // No packet: an info-changing edit creates one.
        let data = pdf_fixture(Some(PDF_INFO), false);
        let edited = edit_pdf(&data, &[TagEdit::set(TagField::Title, "Created")]).unwrap();
        let fields = xmp_fields_of(&edited);
        assert_eq!(fields.title.as_deref(), Some("Created"));
        assert_eq!(fields.creator.as_deref(), Some("Author"));
        assert_eq!(fields.create_date.as_deref(), Some("2024-03-05T11:22:33Z"));
        assert!(xmp_text_of(&edited).starts_with("<?xpacket"));
        // A no-op edit on a packetless file appends nothing.
        assert_eq!(
            edit_pdf(&data, &[TagEdit::remove(TagField::Album)]).unwrap(),
            data
        );
        let bare = pdf_fixture(None, false);
        assert_eq!(
            edit_pdf(&bare, &[TagEdit::remove(TagField::Title)]).unwrap(),
            bare
        );
        // Stale packet + info no-op edit: packet is repaired.
        let stale = pdf_fixture_xmp(Some("<< /Title (Info Title) >>"), XMP_PACKET, false);
        let repaired = edit_pdf(&stale, &[TagEdit::set(TagField::Title, "Info Title")]).unwrap();
        assert!(repaired.starts_with(&stale));
        assert!(repaired.len() > stale.len());
        assert_eq!(
            xmp_fields_of(&repaired).title.as_deref(),
            Some("Info Title")
        );
        // Unedited XMP-only fields survive the repair.
        assert_eq!(xmp_fields_of(&repaired).creator.as_deref(), Some("Ada, Bo"));
        // Non-RDF packet is replaced with a fresh valid one on edit.
        let junk = pdf_fixture(Some(PDF_INFO), true);
        let edited = edit_pdf(&junk, &[TagEdit::set(TagField::Title, "Fresh")]).unwrap();
        assert_eq!(xmp_fields_of(&edited).title.as_deref(), Some("Fresh"));
        assert!(xmp_text_of(&edited).contains("<rdf:RDF"));
    }

    #[test]
    fn chief1511_pdf_xmp_strip_comments_removes_description() {
        // Subject only in XMP: comments strip removes it there.
        let data = pdf_fixture_xmp(Some("<< /Title (T) >>"), XMP_PACKET, false);
        let mut removed = Vec::new();
        let out = strip_pdf(
            &data,
            StripOptions {
                comments: true,
                ..Default::default()
            },
            &mut removed,
        )
        .unwrap();
        assert_eq!(removed, vec!["PDF XMP dc:description".to_string()]);
        assert_eq!(xmp_fields_of(&out).description, None);
        assert_eq!(xmp_fields_of(&out).title.as_deref(), Some("XMP <Title>"));
        assert_eq!(
            read_tags_from_bytes(&out).unwrap().get(TagField::Comment),
            None
        );
        // Subject in both: both entries reported, nothing resurrects.
        let data = pdf_fixture_xmp(Some(PDF_INFO), XMP_PACKET, false);
        let mut removed = Vec::new();
        let out = strip_pdf(
            &data,
            StripOptions {
                comments: true,
                ..Default::default()
            },
            &mut removed,
        )
        .unwrap();
        assert_eq!(
            removed,
            vec![
                "PDF info /Subject".to_string(),
                "PDF XMP dc:description".to_string()
            ]
        );
        assert_eq!(
            read_tags_from_bytes(&out).unwrap().get(TagField::Comment),
            None
        );
        // Stripping again appends nothing.
        let mut removed = Vec::new();
        let again = strip_pdf(
            &out,
            StripOptions {
                comments: true,
                ..Default::default()
            },
            &mut removed,
        )
        .unwrap();
        assert_eq!(again, out);
        assert!(removed.is_empty());
    }

    #[test]
    fn chief1511_pdf_xmp_unreadable_stream_refuses_edit() {
        // Unknown filter: edit refuses rather than leaving stale XMP;
        // read still serves the info dictionary.
        let mut data = pdf_fixture_xmp(Some(PDF_INFO), XMP_PACKET, true);
        let at = data
            .windows(b"FlateDecode".len())
            .position(|w| w == b"FlateDecode")
            .unwrap();
        data[at..at + 11].copy_from_slice(b"JBIG2Decode");
        assert_eq!(
            read_tags_from_bytes(&data).unwrap().get(TagField::Title),
            Some("Old (Title)")
        );
        assert!(matches!(
            edit_pdf(&data, &[TagEdit::set(TagField::Title, "x")]),
            Err(PropertiesError::Unsupported(_))
        ));
        let mut removed = Vec::new();
        assert!(strip_pdf(
            &data,
            StripOptions {
                comments: true,
                ..Default::default()
            },
            &mut removed
        )
        .is_err());
        // All-tags strip still works: it drops the reference itself.
        let mut removed = Vec::new();
        let out = strip_pdf(
            &data,
            StripOptions {
                all_tags: true,
                ..Default::default()
            },
            &mut removed,
        )
        .unwrap();
        assert!(read_tags_from_bytes(&out).unwrap().fields.is_empty());
    }

    const XMP_DM_PACKET: &str = "<rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\">\
        <rdf:Description rdf:about=\"\" xmlns:xmpDM=\"http://ns.adobe.com/xmp/1.0/DynamicMedia/\" \
        xmlns:dc=\"http://purl.org/dc/elements/1.1/\" xmpDM:genre=\"Attr Genre\">\
        <xmpDM:album>Kind of &amp; Blue</xmpDM:album>\
        <xmpDM:trackNumber>03</xmpDM:trackNumber>\
        <xmpDM:composer><rdf:Bag><rdf:li>Miles</rdf:li><rdf:li>Bill</rdf:li></rdf:Bag></xmpDM:composer>\
        <xmpDM:artist>DM Artist</xmpDM:artist>\
        <xmpDM:releaseDate>1959-08-17</xmpDM:releaseDate>\
        <xmpDM:discNumber>1</xmpDM:discNumber>\
        </rdf:Description></rdf:RDF>";

    #[test]
    fn chief1641_pdf_xmpdm_read_album_track_composer() {
        let data = pdf_fixture_xmp(None, XMP_DM_PACKET, false);
        let tags = read_tags_from_bytes(&data).unwrap();
        assert_eq!(tags.get(TagField::Album), Some("Kind of & Blue"));
        // Leading zero normalized to the integer the packet states.
        assert_eq!(tags.get(TagField::Track), Some("3"));
        assert_eq!(tags.get(TagField::Composer), Some("Miles, Bill"));
        // xmpDM fallbacks fill Artist/Genre/Year with no info/dc.
        assert_eq!(tags.get(TagField::Artist), Some("DM Artist"));
        assert_eq!(tags.get(TagField::Genre), Some("Attr Genre"));
        assert_eq!(tags.get(TagField::Year), Some("1959"));
        // Info and dc outrank xmpDM where both exist.
        let data = pdf_fixture_xmp(Some("<< /Author (Info Author) >>"), XMP_DM_PACKET, false);
        assert_eq!(
            read_tags_from_bytes(&data).unwrap().get(TagField::Artist),
            Some("Info Author")
        );
        // Renamed prefix bound to the Dynamic Media URI reads;
        // the conventional prefix bound elsewhere does not.
        let packet = "<rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\">\
            <rdf:Description rdf:about=\"\" xmlns:dm=\"http://ns.adobe.com/xmp/1.0/DynamicMedia/\">\
            <dm:album>Renamed Album</dm:album></rdf:Description></rdf:RDF>";
        let data = pdf_fixture_xmp(None, packet, false);
        assert_eq!(
            read_tags_from_bytes(&data).unwrap().get(TagField::Album),
            Some("Renamed Album")
        );
        let packet = "<rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\">\
            <rdf:Description rdf:about=\"\" xmlns:xmpDM=\"http://example.invalid/not-dm/\">\
            <xmpDM:album>Impostor</xmpDM:album></rdf:Description></rdf:RDF>";
        let data = pdf_fixture_xmp(None, packet, false);
        assert_eq!(
            read_tags_from_bytes(&data).unwrap().get(TagField::Album),
            None
        );
        // Hostile track shapes read as absent, never guessed.
        for bad in ["3/12", "-1", "99999999999", "three", ""] {
            let packet = format!(
                "<rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\">\
                 <rdf:Description rdf:about=\"\" xmlns:xmpDM=\"http://ns.adobe.com/xmp/1.0/DynamicMedia/\">\
                 <xmpDM:trackNumber>{bad}</xmpDM:trackNumber></rdf:Description></rdf:RDF>"
            );
            let data = pdf_fixture_xmp(None, &packet, false);
            assert_eq!(
                read_tags_from_bytes(&data).unwrap().get(TagField::Track),
                None,
                "track {bad:?}"
            );
        }
    }

    #[test]
    fn chief1641_pdf_xmpdm_edit_create_remove_preserve() {
        // Packetless file: setting the trio creates the packet,
        // info fields ride along, read-back agrees, re-edit no-ops.
        let data = pdf_fixture(Some(PDF_INFO), false);
        let edited = edit_pdf(
            &data,
            &[
                TagEdit::set(TagField::Album, "New <Album>"),
                TagEdit::set(TagField::Track, "07"),
                TagEdit::set(TagField::Composer, "Ada & Bo"),
            ],
        )
        .unwrap();
        assert!(edited.starts_with(&data));
        let tags = read_tags_from_bytes(&edited).unwrap();
        assert_eq!(tags.get(TagField::Album), Some("New <Album>"));
        assert_eq!(tags.get(TagField::Track), Some("7"));
        assert_eq!(tags.get(TagField::Composer), Some("Ada & Bo"));
        assert_eq!(tags.get(TagField::Title), Some("Old (Title)"));
        let text = xmp_text_of(&edited);
        assert!(text.contains("xmlns:xmpDM=\"http://ns.adobe.com/xmp/1.0/DynamicMedia/\""));
        assert!(text.contains("<xmpDM:trackNumber>7</xmpDM:trackNumber>"));
        let again = edit_pdf(
            &edited,
            &[
                TagEdit::set(TagField::Album, "New <Album>"),
                TagEdit::set(TagField::Track, "7"),
                TagEdit::set(TagField::Composer, "Ada & Bo"),
            ],
        )
        .unwrap();
        assert_eq!(again, edited);
        // Removal drops only the named property.
        let removed = edit_pdf(&edited, &[TagEdit::remove(TagField::Track)]).unwrap();
        let tags = read_tags_from_bytes(&removed).unwrap();
        assert_eq!(tags.get(TagField::Track), None);
        assert_eq!(tags.get(TagField::Album), Some("New <Album>"));
        // Unrelated info edit preserves the trio and unknown
        // xmpDM properties verbatim.
        let data = pdf_fixture_xmp(Some(PDF_INFO), XMP_DM_PACKET, false);
        let edited = edit_pdf(&data, &[TagEdit::set(TagField::Title, "Retitled")]).unwrap();
        let tags = read_tags_from_bytes(&edited).unwrap();
        assert_eq!(tags.get(TagField::Album), Some("Kind of & Blue"));
        assert_eq!(tags.get(TagField::Track), Some("3"));
        assert_eq!(tags.get(TagField::Composer), Some("Miles, Bill"));
        assert!(xmp_text_of(&edited).contains("<xmpDM:discNumber>1</xmpDM:discNumber>"));
        // Editing Artist syncs the existing xmpDM:artist copy so
        // it cannot resurrect; removing Artist removes both.
        let edited = edit_pdf(&data, &[TagEdit::set(TagField::Artist, "New Artist")]).unwrap();
        assert_eq!(
            xmp_fields_of(&edited).dm_artist.as_deref(),
            Some("New Artist")
        );
        assert_eq!(
            xmp_fields_of(&edited).creator.as_deref(),
            Some("New Artist")
        );
        let edited = edit_pdf(&data, &[TagEdit::remove(TagField::Artist)]).unwrap();
        assert_eq!(xmp_fields_of(&edited).dm_artist, None);
        assert_eq!(
            read_tags_from_bytes(&edited).unwrap().get(TagField::Artist),
            None
        );
        // No info object at all: trio edit still lands.
        let bare = pdf_fixture(None, false);
        let edited = edit_pdf(&bare, &[TagEdit::set(TagField::Album, "Bare Album")]).unwrap();
        assert_eq!(
            read_tags_from_bytes(&edited).unwrap().get(TagField::Album),
            Some("Bare Album")
        );
    }

    #[test]
    fn chief1641_pdf_xmpdm_strip_and_unreadable() {
        let data = pdf_fixture_xmp(Some(PDF_INFO), XMP_DM_PACKET, false);
        // Comments-only strip leaves the trio alone.
        let mut removed = Vec::new();
        let out = strip_pdf(
            &data,
            StripOptions {
                comments: true,
                ..Default::default()
            },
            &mut removed,
        )
        .unwrap();
        assert_eq!(
            read_tags_from_bytes(&out).unwrap().get(TagField::Album),
            Some("Kind of & Blue")
        );
        // All-tags strip names the Dynamic Media fields it drops.
        let mut removed = Vec::new();
        let out = strip_pdf(
            &data,
            StripOptions {
                all_tags: true,
                ..Default::default()
            },
            &mut removed,
        )
        .unwrap();
        for name in [
            "PDF XMP xmpDM:album",
            "PDF XMP xmpDM:trackNumber",
            "PDF XMP xmpDM:composer",
        ] {
            assert!(removed.iter().any(|r| r == name), "{removed:?}");
        }
        assert!(read_tags_from_bytes(&out).unwrap().fields.is_empty());
        // Unreadable packet: trio edit refuses, all-tags strip works.
        let mut data = pdf_fixture_xmp(Some(PDF_INFO), XMP_DM_PACKET, true);
        let at = data
            .windows(b"FlateDecode".len())
            .position(|w| w == b"FlateDecode")
            .unwrap();
        data[at..at + 11].copy_from_slice(b"JBIG2Decode");
        assert!(matches!(
            edit_pdf(&data, &[TagEdit::set(TagField::Album, "x")]),
            Err(PropertiesError::Unsupported(_))
        ));
        assert!(matches!(
            edit_pdf(&data, &[TagEdit::remove(TagField::Composer)]),
            Err(PropertiesError::Unsupported(_))
        ));
    }

    #[test]
    fn chief1641_pdf_xmpdm_via_file_and_batch() {
        let dir = TempDir::new("props-pdf-dm");
        let pdf = dir.write("doc.pdf", &pdf_fixture(Some(PDF_INFO), false));
        let report = edit_tags(
            &pdf,
            &[
                TagEdit::set(TagField::Album, "File Album"),
                TagEdit::set(TagField::Composer, "File Composer"),
            ],
            TagEditOptions::default(),
        )
        .unwrap();
        assert_eq!(report.format, TagFormat::Pdf);
        assert_eq!(
            read_tags(&pdf).unwrap().get(TagField::Album),
            Some("File Album")
        );
        // Batch PDF + PNG with Album: both formats now accept it.
        let png = dir.write("img.png", &png_fixture());
        let batch = batch_edit_tags(
            &[pdf.clone(), png.clone()],
            &[TagEdit::set(TagField::Album, "Batch Album")],
            TagEditOptions::default(),
        );
        assert_eq!(batch.succeeded(), 2);
        assert_eq!(batch.failed(), 0);
        assert_eq!(
            read_tags(&pdf).unwrap().get(TagField::Album),
            Some("Batch Album")
        );
        assert_eq!(
            read_tags(&png).unwrap().get(TagField::Album),
            Some("Batch Album")
        );
    }
}
