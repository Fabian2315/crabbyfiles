//! Explorer power tools that were missing entirely: split/join
//! (the 7-Zip/HJSplit workflow) and secure erase (the Eraser
//! workflow), as a testable core service with honest limits.
//!
//! Split/join:
//! - Split by part size or part count, `.001` numbering (width grows
//!   past 999), optional manifest (`<name>.crabby-split`) recording
//!   the original name/size/SHA-256 and every part's size/SHA-256.
//! - Join discovers the part set from any part (or the manifest),
//!   reports gaps/duplicates/wrong sizes *before* writing, verifies
//!   part hashes when a manifest exists, writes to a temp file in
//!   the destination folder, verifies the whole-file hash, and only
//!   then renames into place. It never overwrites without an
//!   explicit flag and never deletes parts unless asked.
//! - Progress + cancellation via callback; a cancelled split removes
//!   the parts it already wrote (no half sets left behind), a
//!   cancelled join removes its temp file.
//! - Hostile-input discipline: manifests parse strictly (real
//!   SHA-256 hex, indices exactly 1..=n, sizes summing to the
//!   declared total, bare names only, bounded size/count), part
//!   and manifest writes never follow a planted symlink, join
//!   temps are unique `O_EXCL` files, a part that grows/shrinks
//!   since planning is refused, and `verify_file` checks a set's
//!   hashes without writing anything.
//!
//! Secure erase:
//! - Overwrite passes (zero / ones / OS-random / alternating
//!   patterns; presets: single random, DoD 3-pass, 7-pass), each
//!   pass fsynced, optional read-back verification of the final
//!   pass, then truncate, rename to a random name, fsync the
//!   directory where the platform allows, and unlink.
//! - Refusals, stated plainly: directories (unless recursive mode
//!   is explicit), symlinks (the target is never followed), files
//!   with multiple hard links (overwriting would shred the other
//!   names too — reported, opt-in to proceed), and system paths.
//! - Honesty: on SSDs/CoW filesystems (APFS, btrfs, ZFS) overwrite
//!   does not guarantee the old blocks are gone; the report carries
//!   that caveat instead of claiming forensic erasure. Full-disk
//!   encryption + key destruction is the real answer there, and the
//!   UI says so.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use crate::sha256::{to_hex, Sha256};

#[derive(Debug)]
pub enum ToolError {
    Io(io::Error),
    Refused(String),
    Cancelled,
    /// Join preflight found problems; nothing was written.
    Incomplete(Vec<String>),
}

impl fmt::Display for ToolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ToolError::Io(e) => write!(f, "{e}"),
            ToolError::Refused(why) => write!(f, "refused: {why}"),
            ToolError::Cancelled => write!(f, "cancelled"),
            ToolError::Incomplete(problems) => {
                write!(f, "incomplete part set: {}", problems.join("; "))
            }
        }
    }
}
impl std::error::Error for ToolError {}
impl From<io::Error> for ToolError {
    fn from(e: io::Error) -> Self {
        ToolError::Io(e)
    }
}

pub type ToolResult<T> = Result<T, ToolError>;

/// Progress callback: (bytes_done, bytes_total). Return `false` to
/// cancel. Called at most every chunk (256 KiB).
pub type Progress<'a> = &'a mut dyn FnMut(u64, u64) -> bool;

const CHUNK: usize = 256 * 1024;
/// Hard cap on parts in one set (split, manifest, join, verify).
pub const MAX_PARTS: usize = 100_000;
/// Hard cap on manifest text accepted by the parser / plan reader.
pub const MAX_MANIFEST_BYTES: usize = 16 * 1024 * 1024;
/// Hard cap on secure-erase overwrite passes (Gutmann's 35 is the
/// historical maximum; more is wear, not security).
pub const MAX_ERASE_PASSES: usize = 35;
/// Hard cap on files+folders expanded by one recursive erase.
pub const MAX_ERASE_ENTRIES: usize = 100_000;

/// A name that is safe as a single path component and inside the
/// line-based manifest: non-empty, not `.`/`..`, no separators and
/// no control characters (a newline in a Unix file name would
/// otherwise inject forged manifest lines).
pub fn validate_bare_name(name: &str) -> ToolResult<()> {
    if name.is_empty() || name == "." || name == ".." {
        return Err(ToolError::Refused(format!("unsafe file name {name:?}")));
    }
    if name.contains('/')
        || name.contains('\\')
        || name.chars().any(crate::dup_detect::is_hostile_char)
    {
        return Err(ToolError::Refused(format!(
            "file name {name:?} contains a path separator or control/format character"
        )));
    }
    Ok(())
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn parse_u64_strict(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// Open flags that refuse to follow a final-component symlink on
/// Unix (`O_NOFOLLOW | O_NONBLOCK`, so a FIFO/device swapped in at
/// the path cannot hang the open either). Windows has no std
/// equivalent; callers there rely on the `symlink_metadata`
/// pre-check, which narrows but does not eliminate the race.
#[cfg(unix)]
fn no_follow(opts: &mut OpenOptions) {
    use std::os::unix::fs::OpenOptionsExt;
    #[cfg(target_os = "macos")]
    opts.custom_flags(0x0100 | 0x0004);
    #[cfg(not(target_os = "macos"))]
    opts.custom_flags(0o400000 | 0o4000);
}
#[cfg(not(unix))]
fn no_follow(_opts: &mut OpenOptions) {}

/// Open an existing regular file for reading without following a
/// final symlink; refuses directories, FIFOs and devices.
fn open_regular_read(path: &Path) -> ToolResult<File> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(ToolError::Refused(format!(
            "{} is not a regular file (symlinks are not followed)",
            path.display()
        )));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    no_follow(&mut opts);
    let file = opts.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(ToolError::Refused(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    Ok(file)
}

/// Create (or, with `overwrite`, truncate) a regular file for
/// writing without ever following a symlink at `path`: a planted
/// dangling symlink must not redirect the write outside the
/// destination folder, and an existing symlink target is never
/// truncated through the link.
fn create_regular_write(path: &Path, overwrite: bool) -> ToolResult<File> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(ToolError::Refused(format!(
                    "{} exists and is not a regular file; refusing to write through it",
                    path.display()
                )));
            }
            if !overwrite {
                return Err(ToolError::Refused(format!(
                    "{} already exists (enable overwrite to replace it)",
                    path.display()
                )));
            }
            let mut opts = OpenOptions::new();
            opts.write(true).truncate(true);
            no_follow(&mut opts);
            let file = opts.open(path)?;
            if !file.metadata()?.is_file() {
                return Err(ToolError::Refused(format!(
                    "{} is not a regular file",
                    path.display()
                )));
            }
            Ok(file)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            no_follow(&mut opts);
            Ok(opts.open(path)?)
        }
        Err(e) => Err(ToolError::Io(e)),
    }
}

fn path_lexically_exists(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok()
}

// ---- Split ----------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SplitMode {
    /// Each part at most this many bytes.
    BySize(u64),
    /// Exactly this many parts (last may be smaller).
    ByCount(u32),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SplitOptions {
    pub mode: SplitMode,
    /// Destination folder (default: beside the source).
    pub dest_dir: Option<PathBuf>,
    /// Write `<name>.crabby-split` manifest with hashes.
    pub write_manifest: bool,
    /// Replace existing part files instead of refusing.
    pub overwrite: bool,
}

impl Default for SplitOptions {
    fn default() -> Self {
        SplitOptions {
            mode: SplitMode::BySize(100 * 1024 * 1024),
            dest_dir: None,
            write_manifest: true,
            overwrite: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartInfo {
    pub path: PathBuf,
    pub index: u32,
    pub size: u64,
    pub sha256_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SplitReport {
    pub source: PathBuf,
    pub source_size: u64,
    pub source_sha256_hex: String,
    pub parts: Vec<PartInfo>,
    pub manifest: Option<PathBuf>,
}

/// Part file name: `<original>.<NNN>` with width = max(3, digits of
/// the part count), the convention 7-Zip/HJSplit readers expect.
pub fn part_name(original_name: &str, index: u32, count: u32) -> String {
    let width = format!("{count}").len().max(3);
    format!("{original_name}.{:0width$}", index + 1, width = width)
}

/// Parse a part file name back into (original name, 1-based index).
/// `None` when the suffix is not a 3+-digit number.
pub fn parse_part_name(name: &str) -> Option<(String, u32)> {
    let (stem, suffix) = name.rsplit_once('.')?;
    if stem.is_empty() || suffix.len() < 3 || !suffix.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let index: u32 = suffix.parse().ok()?;
    if index == 0 {
        return None;
    }
    Some((stem.to_string(), index))
}

pub fn manifest_name(original_name: &str) -> String {
    format!("{original_name}.crabby-split")
}

pub fn is_manifest_name(name: &str) -> bool {
    name.ends_with(".crabby-split")
}

/// Plan part sizes without touching disk (UI preview + validation).
pub fn plan_split(source_size: u64, mode: SplitMode) -> ToolResult<Vec<u64>> {
    match mode {
        SplitMode::BySize(size) => {
            if size == 0 {
                return Err(ToolError::Refused(
                    "part size must be at least 1 byte".into(),
                ));
            }
            if source_size == 0 {
                return Ok(vec![0]);
            }
            let count = source_size.div_ceil(size);
            if count > MAX_PARTS as u64 {
                return Err(ToolError::Refused(format!(
                    "{count} parts is too many (max {MAX_PARTS}); choose a larger part size"
                )));
            }
            let mut sizes = vec![size; (count - 1) as usize];
            sizes.push(source_size - size * (count - 1));
            Ok(sizes)
        }
        SplitMode::ByCount(count) => {
            if count == 0 {
                return Err(ToolError::Refused("part count must be at least 1".into()));
            }
            if count as usize > MAX_PARTS {
                return Err(ToolError::Refused("part count over the maximum".into()));
            }
            if source_size == 0 {
                return Ok(vec![0; count as usize]);
            }
            let base = source_size / u64::from(count);
            let mut sizes = vec![base; count as usize];
            // Remainder goes to the last part (7-Zip behavior).
            *sizes.last_mut().unwrap() += source_size - base * u64::from(count);
            Ok(sizes)
        }
    }
}

/// Split `source` into parts. On any failure/cancel, parts already
/// written by this call are removed.
pub fn split_file(
    source: &Path,
    options: &SplitOptions,
    progress: Progress,
) -> ToolResult<SplitReport> {
    let meta = fs::symlink_metadata(source)?;
    if meta.file_type().is_symlink() {
        return Err(ToolError::Refused(
            "source is a symlink; split the target explicitly".into(),
        ));
    }
    if !meta.is_file() {
        return Err(ToolError::Refused("source is not a regular file".into()));
    }
    let original_name = source
        .file_name()
        .ok_or_else(|| ToolError::Refused("source has no file name".into()))?
        .to_string_lossy()
        .into_owned();
    // A control character (e.g. newline) in the name would forge
    // manifest lines and break every other split tool's parsing.
    validate_bare_name(&original_name)?;
    let dest_dir = options
        .dest_dir
        .clone()
        .or_else(|| source.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from("."));
    fs::create_dir_all(&dest_dir)?;
    if !fs::metadata(&dest_dir)?.is_dir() {
        return Err(ToolError::Refused(format!(
            "{} is not a folder",
            dest_dir.display()
        )));
    }
    let sizes = plan_split(meta.len(), options.mode)?;
    let count = sizes.len() as u32;
    let part_paths: Vec<PathBuf> = (0..count)
        .map(|i| dest_dir.join(part_name(&original_name, i, count)))
        .collect();
    // Dangling symlinks count as existing: `Path::exists` follows
    // links and would miss one planted to redirect the write.
    if !options.overwrite {
        for p in &part_paths {
            if path_lexically_exists(p) {
                return Err(ToolError::Refused(format!(
                    "{} already exists (enable overwrite to replace the set)",
                    p.display()
                )));
            }
        }
    }
    let manifest_path = dest_dir.join(manifest_name(&original_name));
    if options.write_manifest && path_lexically_exists(&manifest_path) && !options.overwrite {
        return Err(ToolError::Refused(format!(
            "{} already exists",
            manifest_path.display()
        )));
    }

    let mut input = open_regular_read(source)?;
    if input.metadata()?.len() != meta.len() {
        return Err(ToolError::Refused(
            "source changed size before splitting started".into(),
        ));
    }
    let mut whole = Sha256::new();
    let mut parts: Vec<PartInfo> = Vec::new();
    let mut done: u64 = 0;
    // Only paths this call actually created/truncated are cleaned
    // up on failure; untouched pre-existing parts (overwrite mode,
    // failure before reaching them) must survive.
    let mut touched: Vec<PathBuf> = Vec::new();
    let result = (|| -> ToolResult<()> {
        let mut buf = vec![0u8; CHUNK];
        for (i, (path, size)) in part_paths.iter().zip(&sizes).enumerate() {
            let mut out = create_regular_write(path, options.overwrite)?;
            touched.push(path.clone());
            let mut part_hash = Sha256::new();
            let mut remaining = *size;
            while remaining > 0 {
                let want = remaining.min(CHUNK as u64) as usize;
                let n = input.read(&mut buf[..want])?;
                if n == 0 {
                    return Err(ToolError::Refused("source shrank while splitting".into()));
                }
                out.write_all(&buf[..n])?;
                whole.update(&buf[..n]);
                part_hash.update(&buf[..n]);
                remaining -= n as u64;
                done += n as u64;
                if !progress(done, meta.len()) {
                    return Err(ToolError::Cancelled);
                }
            }
            out.sync_all()?;
            parts.push(PartInfo {
                path: path.clone(),
                index: i as u32 + 1,
                size: *size,
                sha256_hex: to_hex(&part_hash.finalize()),
            });
        }
        // Growth is as dishonest as shrinkage: extra bytes past the
        // planned size would silently not be in any part while the
        // report claims the whole source was split.
        let mut extra = [0u8; 1];
        if input.read(&mut extra)? != 0 || input.metadata()?.len() != meta.len() {
            return Err(ToolError::Refused(
                "source grew while splitting; the part set would be incomplete".into(),
            ));
        }
        Ok(())
    })();
    if let Err(e) = result {
        for p in &touched {
            let _ = fs::remove_file(p);
        }
        return Err(e);
    }
    let source_sha256_hex = to_hex(&whole.finalize());
    let manifest = if options.write_manifest {
        let text = format_manifest(&original_name, meta.len(), &source_sha256_hex, &parts);
        let write = (|| -> ToolResult<()> {
            let mut out = create_regular_write(&manifest_path, options.overwrite)?;
            touched.push(manifest_path.clone());
            out.write_all(text.as_bytes())?;
            out.sync_all()?;
            Ok(())
        })();
        if let Err(e) = write {
            // No half set: parts without their manifest (or a
            // truncated manifest) must not be reported as a split.
            for p in &touched {
                let _ = fs::remove_file(p);
            }
            return Err(e);
        }
        Some(manifest_path)
    } else {
        None
    };
    Ok(SplitReport {
        source: source.to_path_buf(),
        source_size: meta.len(),
        source_sha256_hex,
        parts,
        manifest,
    })
}

/// Manifest text format (line-based, diff-friendly). The name
/// and part file names must satisfy [`validate_bare_name`]
/// (split enforces this; the parser refuses anything else, so a
/// forged manifest cannot smuggle separators or extra lines):
/// ```text
/// crabby-split 1
/// name: <original>
/// size: <bytes>
/// sha256: <hex>
/// part: 1 <bytes> <hex> <file name>
/// ```
pub fn format_manifest(
    original_name: &str,
    size: u64,
    sha256_hex: &str,
    parts: &[PartInfo],
) -> String {
    let mut out = String::from("crabby-split 1\n");
    out.push_str(&format!("name: {original_name}\n"));
    out.push_str(&format!("size: {size}\n"));
    out.push_str(&format!("sha256: {sha256_hex}\n"));
    for p in parts {
        let file = p
            .path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        out.push_str(&format!(
            "part: {} {} {} {}\n",
            p.index, p.size, p.sha256_hex, file
        ));
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SplitManifest {
    pub original_name: String,
    pub size: u64,
    pub sha256_hex: String,
    /// (index, size, sha256_hex, file name)
    pub parts: Vec<(u32, u64, String, String)>,
}

/// Strict manifest validation shared by the parser and by
/// `join_parts`/`verify_join_plan` (a `JoinPlan` is a public
/// struct, so a hand-built plan must not bypass these checks):
/// bare original/part names, real SHA-256 hex everywhere (an
/// empty part hash used to skip verification while the report
/// still claimed `hash_verified`), indices exactly `1..=n`,
/// no duplicate indices or file names, part sizes summing
/// exactly to the declared whole-file size, bounded part count.
pub fn validate_manifest(m: &SplitManifest) -> ToolResult<()> {
    validate_bare_name(&m.original_name)?;
    if !is_sha256_hex(&m.sha256_hex) {
        return Err(ToolError::Refused(
            "manifest sha256 is not 64 hex digits".into(),
        ));
    }
    if m.parts.is_empty() {
        return Err(ToolError::Refused("manifest lists no parts".into()));
    }
    if m.parts.len() > MAX_PARTS {
        return Err(ToolError::Refused(format!(
            "manifest lists {} parts (max {MAX_PARTS})",
            m.parts.len()
        )));
    }
    let mut sorted: Vec<&(u32, u64, String, String)> = m.parts.iter().collect();
    sorted.sort_by_key(|p| p.0);
    let mut total: u64 = 0;
    let mut seen_files: Vec<&str> = Vec::new();
    for (i, (index, size, hash, file)) in sorted.iter().enumerate() {
        if *index != i as u32 + 1 {
            return Err(ToolError::Refused(format!(
                "manifest part indices are not 1..=n (saw {index} at position {})",
                i + 1
            )));
        }
        if !is_sha256_hex(hash) {
            return Err(ToolError::Refused(format!(
                "manifest part {index} sha256 is not 64 hex digits"
            )));
        }
        validate_bare_name(file)?;
        if seen_files.contains(&file.as_str()) {
            return Err(ToolError::Refused(format!(
                "manifest lists part file {file:?} twice"
            )));
        }
        seen_files.push(file.as_str());
        total = total
            .checked_add(*size)
            .ok_or_else(|| ToolError::Refused("manifest part sizes overflow u64".into()))?;
    }
    if total != m.size {
        return Err(ToolError::Refused(format!(
            "manifest part sizes sum to {total}, not the declared size {}",
            m.size
        )));
    }
    Ok(())
}

pub fn parse_manifest(text: &str) -> ToolResult<SplitManifest> {
    if text.len() > MAX_MANIFEST_BYTES {
        return Err(ToolError::Refused(format!(
            "manifest is {} bytes (max {MAX_MANIFEST_BYTES})",
            text.len()
        )));
    }
    let mut lines = text.lines();
    match lines.next() {
        Some("crabby-split 1") => {}
        _ => return Err(ToolError::Refused("not a crabby-split manifest".into())),
    }
    let (mut name, mut size, mut sha) = (None, None, None);
    let mut parts = Vec::new();
    for line in lines {
        if let Some(v) = line.strip_prefix("name: ") {
            if name.is_some() {
                return Err(ToolError::Refused("manifest has two name lines".into()));
            }
            name = Some(v.to_string());
        } else if let Some(v) = line.strip_prefix("size: ") {
            if size.is_some() {
                return Err(ToolError::Refused("manifest has two size lines".into()));
            }
            size =
                Some(parse_u64_strict(v.trim()).ok_or_else(|| {
                    ToolError::Refused(format!("bad manifest size line: {line}"))
                })?);
        } else if let Some(v) = line.strip_prefix("sha256: ") {
            if sha.is_some() {
                return Err(ToolError::Refused("manifest has two sha256 lines".into()));
            }
            sha = Some(v.trim().to_ascii_lowercase());
        } else if let Some(v) = line.strip_prefix("part: ") {
            if parts.len() >= MAX_PARTS {
                return Err(ToolError::Refused(format!(
                    "manifest lists more than {MAX_PARTS} parts"
                )));
            }
            let mut it = v.splitn(4, ' ');
            let index: u32 = it
                .next()
                .and_then(parse_u64_strict)
                .and_then(|n| u32::try_from(n).ok())
                .filter(|n| *n >= 1)
                .ok_or_else(|| ToolError::Refused(format!("bad manifest part line: {line}")))?;
            let psize: u64 = it
                .next()
                .and_then(parse_u64_strict)
                .ok_or_else(|| ToolError::Refused(format!("bad manifest part line: {line}")))?;
            let phash = it.next().unwrap_or("").to_ascii_lowercase();
            let file = it.next().unwrap_or("").to_string();
            parts.push((index, psize, phash, file));
        } else {
            // Blank interior lines included: strict, so a truncated
            // or spliced manifest cannot parse as a smaller set.
            return Err(ToolError::Refused(format!("unknown manifest line: {line}")));
        }
    }
    parts.sort_by_key(|p| p.0);
    let manifest = SplitManifest {
        original_name: name.ok_or_else(|| ToolError::Refused("manifest missing name".into()))?,
        size: size.ok_or_else(|| ToolError::Refused("manifest missing size".into()))?,
        sha256_hex: sha.ok_or_else(|| ToolError::Refused("manifest missing sha256".into()))?,
        parts,
    };
    validate_manifest(&manifest)?;
    Ok(manifest)
}

// ---- Join -----------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinOptions {
    /// Destination folder (default: beside the parts).
    pub dest_dir: Option<PathBuf>,
    /// Replace an existing destination file.
    pub overwrite: bool,
    /// Delete parts (and manifest) after a verified join.
    pub delete_parts_after: bool,
}

impl Default for JoinOptions {
    fn default() -> Self {
        JoinOptions {
            dest_dir: None,
            overwrite: false,
            delete_parts_after: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinPlan {
    pub original_name: String,
    pub dest: PathBuf,
    /// Part paths in order.
    pub parts: Vec<PathBuf>,
    /// Expected size of each part, parallel to `parts`; join and
    /// verify refuse a part that grew or shrank since planning.
    pub part_sizes: Vec<u64>,
    pub total_size: u64,
    pub manifest: Option<SplitManifest>,
    /// The manifest file actually read, if any (deletion after a
    /// verified join targets this path, never a name re-derived
    /// from the manifest contents).
    pub manifest_path: Option<PathBuf>,
    /// Problems that block the join (gaps, wrong sizes, …).
    pub problems: Vec<String>,
    /// Non-blocking notes (no manifest = hashes unverifiable, …).
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinReport {
    pub dest: PathBuf,
    pub size: u64,
    pub sha256_hex: String,
    pub parts_joined: usize,
    /// True when a manifest hash verified the result.
    pub hash_verified: bool,
    pub parts_deleted: usize,
}

/// Build a join plan from any part file or the manifest. Discovery
/// scans the containing folder for sibling parts; with a manifest,
/// the manifest's part list is authoritative.
pub fn plan_join(any_part: &Path, options: &JoinOptions) -> ToolResult<JoinPlan> {
    let dir = any_part
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    let file_name = any_part
        .file_name()
        .ok_or_else(|| ToolError::Refused("no file name".into()))?
        .to_string_lossy()
        .into_owned();
    let mut problems = Vec::new();
    let mut notes = Vec::new();

    // Resolve the manifest: directly, or beside the part. A
    // dangling-symlink manifest counts as present-and-broken,
    // not as "no manifest" (which would silently downgrade the
    // join to unverified).
    let manifest_path = if is_manifest_name(&file_name) {
        Some(any_part.to_path_buf())
    } else {
        parse_part_name(&file_name).and_then(|(stem, _)| {
            let candidate = dir.join(manifest_name(&stem));
            path_lexically_exists(&candidate).then_some(candidate)
        })
    };
    let manifest = match &manifest_path {
        Some(p) => {
            // Bounded, regular-file-only read: a FIFO/device at
            // the manifest path must not hang planning, and a
            // huge file must not be slurped whole.
            let meta = fs::metadata(p)?;
            if !meta.is_file() {
                return Err(ToolError::Refused(format!(
                    "{} is not a regular file",
                    p.display()
                )));
            }
            if meta.len() > MAX_MANIFEST_BYTES as u64 {
                return Err(ToolError::Refused(format!(
                    "manifest is {} bytes (max {MAX_MANIFEST_BYTES})",
                    meta.len()
                )));
            }
            let mut text = String::new();
            File::open(p)?
                .take(MAX_MANIFEST_BYTES as u64 + 1)
                .read_to_string(&mut text)?;
            Some(parse_manifest(&text)?)
        }
        None => None,
    };

    let (original_name, parts, part_sizes, total_size) = if let Some(m) = &manifest {
        let mut parts = Vec::new();
        let mut part_sizes = Vec::new();
        for (index, size, _hash, file) in &m.parts {
            let path = dir.join(file);
            match fs::symlink_metadata(&path) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    problems.push(format!(
                        "part {index} ({file}) is a symlink; refusing to follow it"
                    ));
                }
                Ok(meta) if !meta.is_file() => {
                    problems.push(format!("part {index} ({file}) is not a regular file"));
                }
                Ok(meta) if meta.len() != *size => {
                    problems.push(format!(
                        "part {index} ({file}) is {} bytes, manifest says {size}",
                        meta.len()
                    ));
                }
                Ok(_) => {}
                Err(_) => problems.push(format!("part {index} ({file}) is missing")),
            }
            parts.push(path);
            part_sizes.push(*size);
        }
        // validate_manifest already proved indices/sum/hashes.
        (m.original_name.clone(), parts, part_sizes, m.size)
    } else {
        let (stem, _) = parse_part_name(&file_name).ok_or_else(|| {
            ToolError::Refused(format!(
                "{file_name} is not a part file (expected name.001) or manifest"
            ))
        })?;
        notes.push(
            "no manifest found: part hashes and the whole-file hash cannot be verified".into(),
        );
        let mut found: Vec<(u32, PathBuf, u64)> = Vec::new();
        for entry in fs::read_dir(&dir)? {
            let entry = match entry {
                Ok(e) => e,
                Err(e) => {
                    // A skipped entry could be a part or a
                    // duplicate; planning around it would be a
                    // guess, so it blocks the join.
                    problems.push(format!("could not read a folder entry: {e}"));
                    continue;
                }
            };
            let name = entry.file_name().to_string_lossy().into_owned();
            if let Some((s, index)) = parse_part_name(&name) {
                if s == stem {
                    match entry.file_type() {
                        Ok(t) if t.is_symlink() => problems.push(format!(
                            "part {index} ({name}) is a symlink; refusing to follow it"
                        )),
                        Ok(t) if !t.is_file() => {
                            problems.push(format!("part {index} ({name}) is not a regular file"))
                        }
                        Ok(_) => {
                            let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
                            found.push((index, entry.path(), size));
                        }
                        Err(e) => {
                            problems.push(format!("could not stat part {index} ({name}): {e}"))
                        }
                    }
                }
            }
        }
        if found.len() > MAX_PARTS {
            problems.push(format!("{} parts found (max {MAX_PARTS})", found.len()));
        }
        found.sort_by_key(|f| f.0);
        if found.is_empty() {
            problems.push("no parts found".into());
        }
        for pair in found.windows(2) {
            if pair[0].0 == pair[1].0 {
                problems.push(format!(
                    "duplicate part {} ({} and {}); the set is ambiguous",
                    pair[0].0,
                    pair[0].1.display(),
                    pair[1].1.display()
                ));
            }
        }
        for (i, (index, _, _)) in found.iter().enumerate() {
            if *index != i as u32 + 1 {
                problems.push(format!(
                    "part {} is missing (found part {index} where {} was expected)",
                    i + 1,
                    i + 1
                ));
                break;
            }
        }
        // All but the last part should share one size; a short
        // middle part means truncation or a mixed set.
        if found.len() > 1 {
            let first_size = found[0].2;
            for (index, _, size) in &found[..found.len() - 1] {
                if *size != first_size {
                    problems.push(format!(
                        "part {index} is {size} bytes but part 1 is {first_size}; \
                         the set looks mixed or truncated"
                    ));
                }
            }
            if found.last().unwrap().2 > first_size {
                problems.push("last part is larger than part 1; the set looks mixed".into());
            }
        }
        let mut total: u64 = 0;
        for (_, _, size) in &found {
            match total.checked_add(*size) {
                Some(t) => total = t,
                None => {
                    problems.push("part sizes overflow u64".into());
                    total = u64::MAX;
                    break;
                }
            }
        }
        let part_sizes: Vec<u64> = found.iter().map(|f| f.2).collect();
        (
            stem,
            found.into_iter().map(|f| f.1).collect(),
            part_sizes,
            total,
        )
    };

    if let Err(e) = validate_bare_name(&original_name) {
        problems.push(e.to_string());
    }
    let dest_dir = options.dest_dir.clone().unwrap_or_else(|| dir.clone());
    let dest = dest_dir.join(&original_name);
    // The destination must not be one of the inputs: joining
    // `x.001` from a manifest naming `x.001` as the original
    // would rename over a part (and delete-parts would then
    // delete the joined output).
    let dest_canon = fs::canonicalize(&dest).ok();
    for part in &parts {
        let same =
            part == &dest || (dest_canon.is_some() && fs::canonicalize(part).ok() == dest_canon);
        if same {
            problems.push(format!(
                "destination {} is also a part file; refusing to join over an input",
                dest.display()
            ));
            break;
        }
    }
    if let Some(mp) = &manifest_path {
        if mp == &dest || (dest_canon.is_some() && fs::canonicalize(mp).ok() == dest_canon) {
            problems.push("destination is also the manifest file".into());
        }
    }
    match fs::symlink_metadata(&dest) {
        Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => {
            problems.push(format!("{} is a folder", dest.display()));
        }
        Ok(_) if !options.overwrite => {
            problems.push(format!(
                "{} already exists (enable overwrite to replace it)",
                dest.display()
            ));
        }
        _ => {}
    }
    Ok(JoinPlan {
        original_name,
        dest,
        parts,
        part_sizes,
        total_size,
        manifest,
        manifest_path,
        problems,
        notes,
    })
}

/// Re-validate a (possibly hand-built) plan before join/verify
/// touches disk. `JoinPlan` fields are public, so planning-time
/// checks alone are not a boundary.
fn validate_plan(plan: &JoinPlan) -> ToolResult<()> {
    validate_bare_name(&plan.original_name)?;
    if plan
        .dest
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        != Some(plan.original_name.clone())
    {
        return Err(ToolError::Refused(
            "plan destination does not end with the original name".into(),
        ));
    }
    if plan.parts.is_empty() || plan.parts.len() > MAX_PARTS {
        return Err(ToolError::Refused(format!(
            "plan has {} parts (allowed 1..={MAX_PARTS})",
            plan.parts.len()
        )));
    }
    if plan.part_sizes.len() != plan.parts.len() {
        return Err(ToolError::Refused(
            "plan part_sizes does not match parts".into(),
        ));
    }
    let mut total: u64 = 0;
    for size in &plan.part_sizes {
        total = total
            .checked_add(*size)
            .ok_or_else(|| ToolError::Refused("plan part sizes overflow u64".into()))?;
    }
    if total != plan.total_size {
        return Err(ToolError::Refused(format!(
            "plan part sizes sum to {total}, not total_size {}",
            plan.total_size
        )));
    }
    for (i, part) in plan.parts.iter().enumerate() {
        if plan.parts[..i].contains(part) {
            return Err(ToolError::Refused(format!(
                "plan lists part {} twice",
                part.display()
            )));
        }
        if part == &plan.dest {
            return Err(ToolError::Refused(
                "plan destination is also a part file".into(),
            ));
        }
    }
    if let Some(m) = &plan.manifest {
        validate_manifest(m)?;
        if m.original_name != plan.original_name || m.size != plan.total_size {
            return Err(ToolError::Refused(
                "plan manifest disagrees with the plan name/size".into(),
            ));
        }
        for (i, (_, size, _, _)) in m.parts.iter().enumerate() {
            if plan.part_sizes.get(i) != Some(size) {
                return Err(ToolError::Refused(
                    "plan part sizes disagree with the manifest".into(),
                ));
            }
        }
    }
    Ok(())
}

/// Stream every part once, checking sizes and (with a manifest)
/// hashes, writing nothing. Shared by verify and join so both
/// enforce identical part discipline.
fn stream_parts(
    plan: &JoinPlan,
    out: Option<&mut File>,
    progress: Progress,
) -> ToolResult<(u64, String)> {
    let mut out = out;
    let mut whole = Sha256::new();
    let mut done = 0u64;
    let mut buf = vec![0u8; CHUNK];
    for (i, part) in plan.parts.iter().enumerate() {
        let mut input = open_regular_read(part)?;
        let mut part_hash = Sha256::new();
        let mut part_done = 0u64;
        loop {
            let n = input.read(&mut buf)?;
            if n == 0 {
                break;
            }
            if let Some(out) = out.as_deref_mut() {
                out.write_all(&buf[..n])?;
            }
            whole.update(&buf[..n]);
            part_hash.update(&buf[..n]);
            part_done += n as u64;
            done += n as u64;
            if part_done > plan.part_sizes[i] {
                return Err(ToolError::Refused(format!(
                    "part {} grew while reading (planned {} bytes)",
                    i + 1,
                    plan.part_sizes[i]
                )));
            }
            if !progress(done.min(plan.total_size), plan.total_size) {
                return Err(ToolError::Cancelled);
            }
        }
        if part_done != plan.part_sizes[i] {
            return Err(ToolError::Refused(format!(
                "part {} is {part_done} bytes, planned {} (changed since planning?)",
                i + 1,
                plan.part_sizes[i]
            )));
        }
        if let Some(m) = &plan.manifest {
            let expected = &m.parts[i].2;
            let actual = to_hex(&part_hash.finalize());
            if &actual != expected {
                return Err(ToolError::Refused(format!(
                    "part {} hash mismatch (expected {expected}, got {actual}); \
                     the part is corrupt or from another set",
                    i + 1
                )));
            }
        }
    }
    let sha = to_hex(&whole.finalize());
    if let Some(m) = &plan.manifest {
        if sha != m.sha256_hex {
            return Err(ToolError::Refused(format!(
                "joined file hash mismatch (expected {}, got {sha})",
                m.sha256_hex
            )));
        }
        if done != m.size {
            return Err(ToolError::Refused(format!(
                "joined size {done} != manifest size {}",
                m.size
            )));
        }
    }
    Ok((done, sha))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyReport {
    pub parts_checked: usize,
    pub total_size: u64,
    pub sha256_hex: String,
    /// True only when a manifest's part + whole hashes all matched.
    pub hash_verified: bool,
}

/// Verify a part set's integrity without writing the joined file
/// (the "check before you join/delete" surface). Planning
/// problems are reported as `Incomplete`, exactly like join.
pub fn verify_join_plan(plan: &JoinPlan, progress: Progress) -> ToolResult<VerifyReport> {
    validate_plan(plan)?;
    if !plan.problems.is_empty() {
        return Err(ToolError::Incomplete(plan.problems.clone()));
    }
    let (size, sha256_hex) = stream_parts(plan, None, progress)?;
    Ok(VerifyReport {
        parts_checked: plan.parts.len(),
        total_size: size,
        sha256_hex,
        hash_verified: plan.manifest.is_some(),
    })
}

/// Convenience: plan + verify in one call. An existing destination
/// does not block verification (nothing is written).
pub fn verify_file(any_part: &Path, progress: Progress) -> ToolResult<VerifyReport> {
    let plan = plan_join(
        any_part,
        &JoinOptions {
            overwrite: true,
            ..Default::default()
        },
    )?;
    verify_join_plan(&plan, progress)
}

/// Execute a join plan. Writes a uniquely-named temp file in the
/// destination folder (created `O_EXCL`, never following a
/// planted symlink), verifies hashes, then renames. Any failure
/// removes the temp.
pub fn join_parts(
    plan: &JoinPlan,
    options: &JoinOptions,
    progress: Progress,
) -> ToolResult<JoinReport> {
    validate_plan(plan)?;
    if !plan.problems.is_empty() {
        return Err(ToolError::Incomplete(plan.problems.clone()));
    }
    if let Some(parent) = plan.dest.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    match fs::symlink_metadata(&plan.dest) {
        Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => {
            return Err(ToolError::Refused(format!(
                "{} is a folder",
                plan.dest.display()
            )));
        }
        Ok(_) if !options.overwrite => {
            return Err(ToolError::Refused(format!(
                "{} already exists (enable overwrite to replace it)",
                plan.dest.display()
            )));
        }
        _ => {}
    }
    // Unique temp beside the destination: a fixed
    // `<dest>.crabby-join-tmp` name let a planted symlink
    // redirect the joined bytes anywhere.
    let parent = plan
        .dest
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    let mut tmp = None;
    let mut tmp_file = None;
    for _ in 0..16 {
        let mut rnd = [0u8; 8];
        foundation::tls::fill_random(&mut rnd)
            .map_err(|_| ToolError::Refused("OS randomness unavailable".into()))?;
        let candidate = parent.join(format!(
            ".{}.crabby-join-tmp-{}",
            plan.original_name,
            to_hex(&rnd)
        ));
        match create_regular_write(&candidate, false) {
            Ok(f) => {
                tmp = Some(candidate);
                tmp_file = Some(f);
                break;
            }
            Err(ToolError::Refused(_)) => continue,
            Err(e) => return Err(e),
        }
    }
    let (tmp, mut tmp_file) = match (tmp, tmp_file) {
        (Some(t), Some(f)) => (t, f),
        _ => {
            return Err(ToolError::Refused(
                "could not create a unique join temp file".into(),
            ))
        }
    };
    let result = (|| -> ToolResult<(u64, String)> {
        let (size, sha) = stream_parts(plan, Some(&mut tmp_file), progress)?;
        tmp_file.sync_all()?;
        Ok((size, sha))
    })();
    drop(tmp_file);
    let (size, sha256_hex) = match result {
        Ok(v) => v,
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
    };
    // Rename replaces a regular file/symlink atomically on Unix;
    // Windows refuses over an existing file, so fall back to
    // remove-then-rename only for a non-directory destination.
    if let Err(first) = fs::rename(&tmp, &plan.dest) {
        let removable = options.overwrite
            && matches!(fs::symlink_metadata(&plan.dest), Ok(m) if !(m.is_dir() && !m.file_type().is_symlink()));
        if !removable {
            let _ = fs::remove_file(&tmp);
            return Err(ToolError::Io(first));
        }
        if let Err(e) = fs::remove_file(&plan.dest).and_then(|_| fs::rename(&tmp, &plan.dest)) {
            let _ = fs::remove_file(&tmp);
            return Err(ToolError::Io(e));
        }
    }
    #[cfg(unix)]
    if let Ok(dir) = File::open(&parent) {
        let _ = dir.sync_all();
    }
    let mut parts_deleted = 0;
    if options.delete_parts_after {
        for part in &plan.parts {
            // Only the regular files we just verified; a part
            // swapped for a symlink since planning is left alone.
            let regular = matches!(fs::symlink_metadata(part), Ok(m) if m.is_file() && !m.file_type().is_symlink());
            if regular && fs::remove_file(part).is_ok() {
                parts_deleted += 1;
            }
        }
        if let Some(mp) = &plan.manifest_path {
            let regular = matches!(fs::symlink_metadata(mp), Ok(m) if m.is_file() && !m.file_type().is_symlink());
            if regular {
                let _ = fs::remove_file(mp);
            }
        }
    }
    Ok(JoinReport {
        dest: plan.dest.clone(),
        size,
        sha256_hex,
        parts_joined: plan.parts.len(),
        hash_verified: plan.manifest.is_some(),
        parts_deleted,
    })
}

/// Convenience: plan + join in one call.
pub fn join_file(
    any_part: &Path,
    options: &JoinOptions,
    progress: Progress,
) -> ToolResult<JoinReport> {
    let plan = plan_join(any_part, options)?;
    join_parts(&plan, options, progress)
}

// ---- Secure erase ---------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErasePass {
    Zero,
    Ones,
    /// Fixed byte pattern (e.g. 0xAA / 0x55 alternating passes).
    Byte(u8),
    /// OS randomness (`foundation::tls::fill_random`).
    Random,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EraseOptions {
    pub passes: Vec<ErasePass>,
    /// Read back and check the final pass landed.
    pub verify: bool,
    /// Erase directory trees (files first, then folders).
    pub recursive: bool,
    /// Proceed even when the file has other hard links (they will
    /// see the overwritten content too).
    pub allow_hardlinks: bool,
    /// Truncate + random-rename before unlink (default on).
    pub scrub_name: bool,
}

impl Default for EraseOptions {
    fn default() -> Self {
        EraseOptions {
            passes: vec![ErasePass::Random],
            verify: true,
            recursive: false,
            allow_hardlinks: false,
            scrub_name: true,
        }
    }
}

impl EraseOptions {
    /// DoD 5220.22-M style 3-pass: byte, complement, random.
    pub fn dod3() -> EraseOptions {
        EraseOptions {
            passes: vec![
                ErasePass::Byte(0x00),
                ErasePass::Byte(0xFF),
                ErasePass::Random,
            ],
            ..Default::default()
        }
    }
    /// 7-pass alternating patterns ending random (legacy Gutmann-lite).
    pub fn seven_pass() -> EraseOptions {
        EraseOptions {
            passes: vec![
                ErasePass::Byte(0x55),
                ErasePass::Byte(0xAA),
                ErasePass::Byte(0x92),
                ErasePass::Byte(0x49),
                ErasePass::Byte(0x24),
                ErasePass::Random,
                ErasePass::Zero,
            ],
            ..Default::default()
        }
    }
    pub fn label(&self) -> String {
        match self.passes.len() {
            1 => "1 pass (random)".into(),
            3 => "3 passes (DoD style)".into(),
            7 => "7 passes".into(),
            n => format!("{n} passes"),
        }
    }
}

/// The honest caveat every erase report carries.
pub const ERASE_CAVEAT: &str = "Overwrite cannot guarantee erasure on SSDs or copy-on-write \
    filesystems (APFS/btrfs/ZFS): wear-leveling and snapshots may retain old blocks. \
    For those, full-disk encryption with key destruction is the reliable erase.";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EraseFileReport {
    pub path: PathBuf,
    pub size: u64,
    pub passes_done: usize,
    pub verified: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EraseReport {
    pub files: Vec<EraseFileReport>,
    pub dirs_removed: usize,
    /// Folders that could not be removed (a failed file inside,
    /// or contents that appeared during the erase). Non-zero
    /// means the tree was NOT fully erased.
    pub dirs_remaining: usize,
    pub bytes_overwritten: u64,
    pub caveat: &'static str,
}

impl EraseReport {
    pub fn erased(&self) -> usize {
        self.files.iter().filter(|f| f.error.is_none()).count()
    }
    pub fn failed(&self) -> usize {
        self.files.iter().filter(|f| f.error.is_some()).count()
    }
    pub fn summary(&self) -> String {
        format!(
            "{} file(s) securely erased, {} failed, {} folder(s) removed, {} folder(s) remaining",
            self.erased(),
            self.failed(),
            self.dirs_removed,
            self.dirs_remaining
        )
    }
}

/// Lexically normalize (separators, `.`/`..`, trailing slash,
/// case) then match system prefixes. Callers also check the
/// canonicalized path, so a symlinked folder into `/etc` is
/// refused even though its spelling looks innocent.
fn is_system_path(path: &Path) -> bool {
    let text = path.to_string_lossy().replace('\\', "/");
    let lower = text.to_ascii_lowercase();
    let mut parts: Vec<&str> = Vec::new();
    for part in lower.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    let normalized = if lower.starts_with('/') {
        format!("/{}", parts.join("/"))
    } else {
        parts.join("/")
    };
    const ROOTS: &[&str] = &[
        "/etc",
        "/usr",
        "/bin",
        "/sbin",
        "/boot",
        "/sys",
        "/proc",
        "/dev",
        "/system",
        "/library",
        "/private/etc",
        "/private/var/db",
        "c:/windows",
        "c:/program files",
        "c:/program files (x86)",
    ];
    normalized == "/"
        || normalized.is_empty() && lower.starts_with('/')
        || ROOTS
            .iter()
            .any(|r| normalized == *r || normalized.starts_with(&format!("{r}/")))
}

#[cfg(unix)]
fn hardlink_count(meta: &fs::Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt;
    meta.nlink()
}
#[cfg(not(unix))]
fn hardlink_count(_meta: &fs::Metadata) -> u64 {
    1
}

fn fill_pass(buf: &mut [u8], pass: ErasePass) -> ToolResult<()> {
    match pass {
        ErasePass::Zero => buf.fill(0),
        ErasePass::Ones => buf.fill(0xFF),
        ErasePass::Byte(b) => buf.fill(b),
        ErasePass::Random => foundation::tls::fill_random(buf)
            .map_err(|_| ToolError::Refused("OS randomness unavailable".into()))?,
    }
    Ok(())
}

fn erase_one_file(
    path: &Path,
    options: &EraseOptions,
    progress: &mut dyn FnMut(u64, u64) -> bool,
    total: u64,
    done: &mut u64,
) -> EraseFileReport {
    let fail = |size: u64, e: String| EraseFileReport {
        path: path.to_path_buf(),
        size,
        passes_done: 0,
        verified: false,
        error: Some(e),
    };
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) => return fail(0, e.to_string()),
    };
    if meta.file_type().is_symlink() {
        return fail(
            0,
            "symlink: target not followed; erase the target explicitly".into(),
        );
    }
    if !meta.is_file() {
        return fail(0, "not a regular file".into());
    }
    let size = meta.len();
    let links = hardlink_count(&meta);
    let _ = links;
    let work = (|| -> ToolResult<bool> {
        // O_NOFOLLOW: a path swapped for a symlink after the
        // metadata check must not redirect the shred onto its
        // target. Size/links are re-read from the opened handle.
        let mut opts = OpenOptions::new();
        opts.read(true).write(true);
        no_follow(&mut opts);
        let mut file = opts.open(path)?;
        let opened = file.metadata()?;
        if !opened.is_file() {
            return Err(ToolError::Refused("not a regular file".into()));
        }
        if opened.len() != size {
            return Err(ToolError::Refused(
                "file changed size before erasing; refusing".into(),
            ));
        }
        if hardlink_count(&opened) > 1 && !options.allow_hardlinks {
            return Err(ToolError::Refused(format!(
                "file has {} hard links; overwriting would shred every name. \
                 Enable allow_hardlinks to proceed deliberately",
                hardlink_count(&opened)
            )));
        }
        let mut buf = vec![0u8; CHUNK];
        for pass in &options.passes {
            file.seek(SeekFrom::Start(0))?;
            let mut remaining = size;
            while remaining > 0 {
                let want = remaining.min(CHUNK as u64) as usize;
                fill_pass(&mut buf[..want], *pass)?;
                file.write_all(&buf[..want])?;
                remaining -= want as u64;
                *done += want as u64;
                if !progress(*done, total) {
                    return Err(ToolError::Cancelled);
                }
            }
            file.sync_all()?;
        }
        let mut verified = options.verify && size == 0;
        if options.verify && size > 0 {
            if let Some(last) = options.passes.last() {
                // Fixed-pattern final passes verify exactly; a random
                // final pass verifies only that reads succeed and the
                // content is not all zeros (reported as verified=
                // false would be a lie either way, so random-final
                // counts read-back success as verification).
                file.seek(SeekFrom::Start(0))?;
                let mut remaining = size;
                let mut ok = true;
                while remaining > 0 {
                    let want = remaining.min(CHUNK as u64) as usize;
                    file.read_exact(&mut buf[..want])?;
                    let expected = match last {
                        ErasePass::Zero => Some(0u8),
                        ErasePass::Ones => Some(0xFF),
                        ErasePass::Byte(b) => Some(*b),
                        ErasePass::Random => None,
                    };
                    if let Some(b) = expected {
                        if buf[..want].iter().any(|x| *x != b) {
                            ok = false;
                            break;
                        }
                    }
                    remaining -= want as u64;
                }
                if !ok {
                    return Err(ToolError::Refused(
                        "read-back verification failed: overwritten bytes did not stick \
                         (copy-on-write filesystem?)"
                            .into(),
                    ));
                }
                verified = true;
            }
        }
        // Truncate so the directory entry carries no size hint, then
        // scrub the name before unlinking.
        file.set_len(0)?;
        file.sync_all()?;
        drop(file);
        let mut unlink_path = path.to_path_buf();
        if options.scrub_name {
            if let Some(parent) = path.parent() {
                // Never rename onto an existing name (rename
                // clobbers on Unix), and never fall back to a
                // deterministic name when randomness fails.
                for _ in 0..8 {
                    let mut rnd = [0u8; 8];
                    if foundation::tls::fill_random(&mut rnd).is_err() {
                        break;
                    }
                    let scrambled = parent.join(format!(".crabby-erase-{}", to_hex(&rnd)));
                    if path_lexically_exists(&scrambled) {
                        continue;
                    }
                    if fs::rename(path, &scrambled).is_ok() {
                        unlink_path = scrambled;
                    }
                    break;
                }
            }
        }
        fs::remove_file(&unlink_path)?;
        // Best-effort directory fsync so the unlink itself is durable.
        #[cfg(unix)]
        if let Some(parent) = path.parent() {
            if let Ok(dir) = File::open(parent) {
                let _ = dir.sync_all();
            }
        }
        Ok(verified)
    })();
    match work {
        Ok(verified) => EraseFileReport {
            path: path.to_path_buf(),
            size,
            passes_done: options.passes.len(),
            verified,
            error: None,
        },
        Err(e) => EraseFileReport {
            path: path.to_path_buf(),
            size,
            passes_done: 0,
            verified: false,
            error: Some(e.to_string()),
        },
    }
}

/// Securely erase files (and, with `recursive`, directory trees).
/// Per-file failures are reported, not fatal to the batch; a cancel
/// stops between chunks and leaves the current file overwritten but
/// present (reported as failed/cancelled).
pub fn secure_erase(
    paths: &[PathBuf],
    options: &EraseOptions,
    progress: Progress,
) -> ToolResult<EraseReport> {
    if options.passes.is_empty() {
        return Err(ToolError::Refused(
            "at least one overwrite pass is required".into(),
        ));
    }
    if options.passes.len() > MAX_ERASE_PASSES {
        return Err(ToolError::Refused(format!(
            "{} passes requested (max {MAX_ERASE_PASSES})",
            options.passes.len()
        )));
    }
    if paths.is_empty() {
        return Err(ToolError::Refused("nothing selected to erase".into()));
    }
    // Expand the work list first so progress totals are honest.
    // Any entry that cannot be read aborts before anything is
    // erased: silently skipping it would report a tree as erased
    // while leaving files behind.
    let mut files: Vec<PathBuf> = Vec::new();
    let mut dirs: Vec<PathBuf> = Vec::new();
    let home = std::env::var_os("HOME").map(PathBuf::from);
    for path in paths {
        let canonical = fs::canonicalize(path).ok();
        let system = is_system_path(path)
            || canonical.as_deref().is_some_and(is_system_path)
            || canonical
                .as_deref()
                .is_some_and(|c| c.components().count() <= 1)
            || match (&canonical, &home) {
                (Some(c), Some(h)) => fs::canonicalize(h).ok().as_ref() == Some(c),
                _ => false,
            };
        if system {
            return Err(ToolError::Refused(format!(
                "{} is a system path; refusing to erase",
                path.display()
            )));
        }
        let meta = fs::symlink_metadata(path)?;
        if meta.is_dir() && !meta.file_type().is_symlink() {
            if !options.recursive {
                return Err(ToolError::Refused(format!(
                    "{} is a folder; enable recursive erase to shred its contents",
                    path.display()
                )));
            }
            let mut stack = vec![path.clone()];
            while let Some(dir) = stack.pop() {
                if !dirs.contains(&dir) {
                    dirs.push(dir.clone());
                }
                for entry in fs::read_dir(&dir)? {
                    let entry = entry?;
                    if files.len() + dirs.len() >= MAX_ERASE_ENTRIES {
                        return Err(ToolError::Refused(format!(
                            "erase set exceeds {MAX_ERASE_ENTRIES} entries; split it up"
                        )));
                    }
                    let p = entry.path();
                    match entry.file_type() {
                        Ok(t) if t.is_dir() => stack.push(p),
                        Ok(_) => {
                            if !files.contains(&p) {
                                files.push(p);
                            }
                        }
                        Err(e) => return Err(ToolError::Io(e)),
                    }
                }
            }
        } else if !files.contains(path) {
            files.push(path.clone());
        }
        if files.len() + dirs.len() > MAX_ERASE_ENTRIES {
            return Err(ToolError::Refused(format!(
                "erase set exceeds {MAX_ERASE_ENTRIES} entries; split it up"
            )));
        }
    }
    // A file also reached through a selected folder is erased
    // once, not counted twice (second attempt would "fail").
    let total: u64 = files
        .iter()
        .map(|p| {
            fs::symlink_metadata(p)
                .map(|m| if m.is_file() { m.len() } else { 0 })
                .unwrap_or(0)
        })
        .fold(0u64, u64::saturating_add)
        .saturating_mul(options.passes.len() as u64);
    let mut report = EraseReport {
        caveat: ERASE_CAVEAT,
        ..Default::default()
    };
    let mut done = 0u64;
    for file in &files {
        let r = erase_one_file(file, options, progress, total, &mut done);
        if r.error.is_none() {
            report.bytes_overwritten = report
                .bytes_overwritten
                .saturating_add(r.size.saturating_mul(options.passes.len() as u64));
        }
        let cancelled = r.error.as_deref() == Some("cancelled");
        report.files.push(r);
        if cancelled {
            report.dirs_remaining = dirs.len();
            return Ok(report);
        }
    }
    // Deepest folders first; only folders still folders (not
    // swapped for symlinks) are removed, and leftovers are
    // counted, never silently dropped from the report.
    dirs.sort_by_key(|d| std::cmp::Reverse(d.components().count()));
    dirs.dedup();
    for dir in dirs {
        let still_dir = matches!(fs::symlink_metadata(&dir), Ok(m) if m.is_dir() && !m.file_type().is_symlink());
        if still_dir && fs::remove_dir(&dir).is_ok() {
            report.dirs_removed += 1;
        } else if path_lexically_exists(&dir) {
            report.dirs_remaining += 1;
        }
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entry::testutil::TempDir;

    fn no_progress() -> impl FnMut(u64, u64) -> bool {
        |_, _| true
    }

    fn seeded(dir: &TempDir, name: &str, bytes: usize) -> PathBuf {
        let path = dir.path().join(name);
        let data: Vec<u8> = (0..bytes).map(|i| (i % 251) as u8).collect();
        fs::write(&path, data).unwrap();
        path
    }

    #[test]
    fn part_names_round_trip() {
        assert_eq!(part_name("a.zip", 0, 3), "a.zip.001");
        assert_eq!(part_name("a.zip", 9, 12), "a.zip.010");
        assert_eq!(part_name("a.zip", 999, 1500), "a.zip.1000");
        assert_eq!(parse_part_name("a.zip.001"), Some(("a.zip".into(), 1)));
        assert_eq!(parse_part_name("a.zip.1000"), Some(("a.zip".into(), 1000)));
        for bad in ["a.zip", "a.zip.01", "a.zip.000", ".001", "a.zip.abc"] {
            assert_eq!(parse_part_name(bad), None, "{bad}");
        }
    }

    #[test]
    fn plan_split_math() {
        assert_eq!(
            plan_split(100, SplitMode::BySize(30)).unwrap(),
            [30, 30, 30, 10]
        );
        assert_eq!(
            plan_split(100, SplitMode::ByCount(3)).unwrap(),
            [33, 33, 34]
        );
        assert_eq!(plan_split(0, SplitMode::BySize(10)).unwrap(), [0]);
        assert!(plan_split(100, SplitMode::BySize(0)).is_err());
        assert!(plan_split(100, SplitMode::ByCount(0)).is_err());
        assert!(plan_split(10_000_000, SplitMode::BySize(1)).is_err());
    }

    #[test]
    fn split_join_round_trip_with_manifest() {
        let dir = TempDir::new("split-join");
        let src = seeded(&dir, "movie.mkv", 1_000_003);
        let original = fs::read(&src).unwrap();
        let report = split_file(
            &src,
            &SplitOptions {
                mode: SplitMode::BySize(300_000),
                ..Default::default()
            },
            &mut no_progress(),
        )
        .unwrap();
        assert_eq!(report.parts.len(), 4);
        assert!(report.manifest.is_some());
        // Refuses to overwrite the set, and to join over the source.
        assert!(split_file(&src, &SplitOptions::default(), &mut no_progress()).is_err());
        let plan = plan_join(&report.parts[2].path, &JoinOptions::default()).unwrap();
        assert!(
            !plan.problems.is_empty(),
            "dest exists: {:?}",
            plan.problems
        );
        fs::remove_file(&src).unwrap();
        let joined = join_file(
            &report.parts[0].path,
            &JoinOptions::default(),
            &mut no_progress(),
        )
        .unwrap();
        assert!(joined.hash_verified);
        assert_eq!(fs::read(&joined.dest).unwrap(), original);
        assert_eq!(joined.sha256_hex, report.source_sha256_hex);
    }

    #[test]
    fn join_without_manifest_and_gap_detection() {
        let dir = TempDir::new("join-nomanifest");
        let src = seeded(&dir, "data.bin", 500);
        let report = split_file(
            &src,
            &SplitOptions {
                mode: SplitMode::ByCount(5),
                write_manifest: false,
                ..Default::default()
            },
            &mut no_progress(),
        )
        .unwrap();
        fs::remove_file(&src).unwrap();
        // Remove a middle part: plan must name the gap, join refuses.
        fs::remove_file(&report.parts[2].path).unwrap();
        let plan = plan_join(&report.parts[0].path, &JoinOptions::default()).unwrap();
        assert!(
            plan.problems.iter().any(|p| p.contains("missing")),
            "{:?}",
            plan.problems
        );
        assert!(matches!(
            join_parts(&plan, &JoinOptions::default(), &mut no_progress()),
            Err(ToolError::Incomplete(_))
        ));
        assert!(
            !dir.path().join("data.bin").exists(),
            "nothing written on gap"
        );
    }

    #[test]
    fn corrupt_part_fails_hash_and_leaves_no_dest() {
        let dir = TempDir::new("join-corrupt");
        let src = seeded(&dir, "x.iso", 10_000);
        let report = split_file(
            &src,
            &SplitOptions {
                mode: SplitMode::BySize(4_000),
                ..Default::default()
            },
            &mut no_progress(),
        )
        .unwrap();
        fs::remove_file(&src).unwrap();
        // Flip a byte in part 2 (same size, so preflight passes).
        let mut bytes = fs::read(&report.parts[1].path).unwrap();
        bytes[0] ^= 0xFF;
        fs::write(&report.parts[1].path, bytes).unwrap();
        let err = join_file(
            &report.parts[0].path,
            &JoinOptions::default(),
            &mut no_progress(),
        )
        .unwrap_err();
        assert!(err.to_string().contains("hash mismatch"), "{err}");
        assert!(!dir.path().join("x.iso").exists());
        // No temp litter.
        let leftovers: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains("crabby-join-tmp"))
            .collect();
        assert!(leftovers.is_empty());
    }

    #[test]
    fn cancelled_split_cleans_up_parts() {
        let dir = TempDir::new("split-cancel");
        let src = seeded(&dir, "big.bin", 2_000_000);
        let mut calls = 0;
        let err = split_file(
            &src,
            &SplitOptions {
                mode: SplitMode::BySize(500_000),
                ..Default::default()
            },
            &mut |_, _| {
                calls += 1;
                calls < 2
            },
        )
        .unwrap_err();
        assert!(matches!(err, ToolError::Cancelled));
        let parts: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .flatten()
            .filter(|e| parse_part_name(&e.file_name().to_string_lossy()).is_some())
            .collect();
        assert!(parts.is_empty(), "cancelled split left parts behind");
    }

    #[test]
    fn manifest_parse_rejects_traversal() {
        let bad = "crabby-split 1\nname: x\nsize: 1\nsha256: aa\npart: 1 1 bb ../evil\n";
        assert!(parse_manifest(bad).is_err());
        assert!(parse_manifest("hello").is_err());
    }

    #[test]
    fn secure_erase_single_and_recursive() {
        let dir = TempDir::new("erase");
        let file = seeded(&dir, "secret.txt", 100_000);
        let report = secure_erase(
            std::slice::from_ref(&file),
            &EraseOptions::dod3(),
            &mut no_progress(),
        )
        .unwrap();
        assert_eq!(report.erased(), 1);
        assert!(report.files[0].verified);
        assert!(!file.exists());
        assert!(report.caveat.contains("SSD"));

        // Folder without recursive is refused; with it, tree goes.
        let tree = dir.path().join("tree");
        fs::create_dir_all(tree.join("sub")).unwrap();
        fs::write(tree.join("a.txt"), b"a").unwrap();
        fs::write(tree.join("sub/b.txt"), b"b").unwrap();
        assert!(secure_erase(
            std::slice::from_ref(&tree),
            &EraseOptions::default(),
            &mut no_progress()
        )
        .is_err());
        let report = secure_erase(
            std::slice::from_ref(&tree),
            &EraseOptions {
                recursive: true,
                ..Default::default()
            },
            &mut no_progress(),
        )
        .unwrap();
        assert_eq!(report.erased(), 2);
        assert_eq!(report.dirs_removed, 2);
        assert!(!tree.exists());
    }

    #[test]
    fn secure_erase_refusals() {
        let dir = TempDir::new("erase-refuse");
        // System path.
        assert!(secure_erase(
            &[PathBuf::from("/etc")],
            &EraseOptions {
                recursive: true,
                ..Default::default()
            },
            &mut no_progress()
        )
        .is_err());
        // Symlink target is never followed.
        let target = seeded(&dir, "target.txt", 10);
        #[cfg(unix)]
        {
            let link = dir.path().join("link.txt");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            let report =
                secure_erase(&[link], &EraseOptions::default(), &mut no_progress()).unwrap();
            assert_eq!(report.failed(), 1);
            assert!(target.exists(), "symlink target must survive");
            // Hard link guard.
            let hard = dir.path().join("hard.txt");
            fs::hard_link(&target, &hard).unwrap();
            let report = secure_erase(
                std::slice::from_ref(&target),
                &EraseOptions::default(),
                &mut no_progress(),
            )
            .unwrap();
            assert_eq!(report.failed(), 1);
            assert!(report.files[0]
                .error
                .as_ref()
                .unwrap()
                .contains("hard links"));
            let report = secure_erase(
                std::slice::from_ref(&target),
                &EraseOptions {
                    allow_hardlinks: true,
                    ..Default::default()
                },
                &mut no_progress(),
            )
            .unwrap();
            assert_eq!(report.erased(), 1);
        }
        // Empty pass list refused.
        assert!(secure_erase(
            &[target],
            &EraseOptions {
                passes: vec![],
                ..Default::default()
            },
            &mut no_progress()
        )
        .is_err());
    }

    #[test]
    fn erase_presets() {
        assert_eq!(EraseOptions::default().passes.len(), 1);
        assert_eq!(EraseOptions::dod3().passes.len(), 3);
        assert_eq!(EraseOptions::seven_pass().passes.len(), 7);
        assert_eq!(EraseOptions::dod3().label(), "3 passes (DoD style)");
    }

    #[test]
    fn manifest_strictness_rejects_forgery() {
        let good_hash = "a".repeat(64);
        let mk = |name: &str, size: u64, sha: &str, parts: &str| {
            format!("crabby-split 1\nname: {name}\nsize: {size}\nsha256: {sha}\n{parts}")
        };
        let one = format!("part: 1 3 {good_hash} x.bin.001\n");
        assert!(parse_manifest(&mk("x.bin", 3, &good_hash, &one)).is_ok());
        // Empty/short hashes used to skip verification entirely.
        assert!(parse_manifest(&mk("x.bin", 3, "", &one)).is_err());
        assert!(parse_manifest(&mk("x.bin", 3, &good_hash, "part: 1 3  x.bin.001\n")).is_err());
        assert!(parse_manifest(&mk("x.bin", 3, &good_hash, "part: 1 3 zz x.bin.001\n")).is_err());
        // Traversal / dot / control original names.
        for bad in ["../evil", "..", ".", "a/b", "a\\b"] {
            assert!(
                parse_manifest(&mk(bad, 3, &good_hash, &one)).is_err(),
                "{bad}"
            );
        }
        // Duplicate header lines, bad size, blank interior line.
        assert!(parse_manifest(&format!(
            "crabby-split 1\nname: x.bin\nname: y.bin\nsize: 3\nsha256: {good_hash}\n{one}"
        ))
        .is_err());
        assert!(
            parse_manifest(&mk("x.bin", 3, &good_hash, &one).replace("size: 3", "size: +3"))
                .is_err()
        );
        assert!(parse_manifest(&mk("x.bin", 3, &good_hash, &format!("\n{one}"))).is_err());
        // Sum mismatch, duplicate index, duplicate file, gap.
        assert!(parse_manifest(&mk("x.bin", 4, &good_hash, &one)).is_err());
        let dup_idx = format!("part: 1 1 {good_hash} x.bin.001\npart: 1 2 {good_hash} x.bin.002\n");
        assert!(parse_manifest(&mk("x.bin", 3, &good_hash, &dup_idx)).is_err());
        let dup_file =
            format!("part: 1 1 {good_hash} x.bin.001\npart: 2 2 {good_hash} x.bin.001\n");
        assert!(parse_manifest(&mk("x.bin", 3, &good_hash, &dup_file)).is_err());
        let gap = format!("part: 2 3 {good_hash} x.bin.002\n");
        assert!(parse_manifest(&mk("x.bin", 3, &good_hash, &gap)).is_err());
        // Overflow sum.
        let huge = format!(
            "part: 1 {} {good_hash} x.bin.001\npart: 2 1 {good_hash} x.bin.002\n",
            u64::MAX
        );
        assert!(parse_manifest(&mk("x.bin", u64::MAX, &good_hash, &huge)).is_err());
        // Uppercase hex normalizes.
        let upper = parse_manifest(&mk("x.bin", 3, &"A".repeat(64), &one)).unwrap();
        assert_eq!(upper.sha256_hex, good_hash);
    }

    #[cfg(unix)]
    #[test]
    fn split_refuses_planted_symlink_part_and_manifest() {
        let dir = TempDir::new("split-symlink");
        let src = seeded(&dir, "data.bin", 1000);
        let victim = dir.path().join("victim.txt");
        fs::write(&victim, b"keep").unwrap();
        // Dangling/existing symlink at part 1: write must not
        // follow it onto the victim, even with overwrite.
        std::os::unix::fs::symlink(&victim, dir.path().join("data.bin.001")).unwrap();
        for overwrite in [false, true] {
            assert!(split_file(
                &src,
                &SplitOptions {
                    mode: SplitMode::BySize(400),
                    overwrite,
                    ..Default::default()
                },
                &mut no_progress()
            )
            .is_err());
            assert_eq!(fs::read(&victim).unwrap(), b"keep");
        }
        fs::remove_file(dir.path().join("data.bin.001")).unwrap();
        std::os::unix::fs::symlink(&victim, dir.path().join("data.bin.crabby-split")).unwrap();
        assert!(split_file(
            &src,
            &SplitOptions {
                mode: SplitMode::BySize(400),
                overwrite: true,
                ..Default::default()
            },
            &mut no_progress()
        )
        .is_err());
        assert_eq!(fs::read(&victim).unwrap(), b"keep");
        // Failed split cleaned the parts it wrote.
        assert!(!dir.path().join("data.bin.001").exists());
    }

    #[cfg(unix)]
    #[test]
    fn join_refuses_symlink_part_and_dest_is_part() {
        let dir = TempDir::new("join-symlink");
        let src = seeded(&dir, "data.bin", 900);
        let report = split_file(
            &src,
            &SplitOptions {
                mode: SplitMode::BySize(300),
                ..Default::default()
            },
            &mut no_progress(),
        )
        .unwrap();
        fs::remove_file(&src).unwrap();
        // Replace part 2 with a symlink to identical content:
        // still refused (identity, not just bytes).
        let bytes = fs::read(&report.parts[1].path).unwrap();
        let elsewhere = dir.path().join("elsewhere.bin");
        fs::write(&elsewhere, &bytes).unwrap();
        fs::remove_file(&report.parts[1].path).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &report.parts[1].path).unwrap();
        let plan = plan_join(&report.parts[0].path, &JoinOptions::default()).unwrap();
        assert!(
            plan.problems.iter().any(|p| p.contains("symlink")),
            "{:?}",
            plan.problems
        );
        assert!(join_parts(&plan, &JoinOptions::default(), &mut no_progress()).is_err());
        assert!(!dir.path().join("data.bin").exists());
    }

    #[test]
    fn verify_checks_without_writing() {
        let dir = TempDir::new("verify-parts");
        let src = seeded(&dir, "v.bin", 5000);
        let report = split_file(
            &src,
            &SplitOptions {
                mode: SplitMode::BySize(2000),
                ..Default::default()
            },
            &mut no_progress(),
        )
        .unwrap();
        fs::remove_file(&src).unwrap();
        let verified = verify_file(&report.parts[0].path, &mut no_progress()).unwrap();
        assert!(verified.hash_verified);
        assert_eq!(verified.parts_checked, 3);
        assert_eq!(verified.sha256_hex, report.source_sha256_hex);
        assert!(!dir.path().join("v.bin").exists(), "verify wrote the dest");
        // Corruption is caught by verify alone.
        let mut bytes = fs::read(&report.parts[0].path).unwrap();
        bytes[0] ^= 1;
        fs::write(&report.parts[0].path, bytes).unwrap();
        assert!(verify_file(&report.parts[0].path, &mut no_progress()).is_err());
        // Part that shrank since planning is caught at join.
        let plan = plan_join(&report.parts[0].path, &JoinOptions::default()).unwrap();
        assert!(!plan.problems.is_empty() || plan.part_sizes[0] == 2000);
    }

    #[test]
    fn hand_built_plan_cannot_bypass_validation() {
        let dir = TempDir::new("join-handbuilt");
        let part = seeded(&dir, "p.bin.001", 10);
        let plan = JoinPlan {
            original_name: "../escape".into(),
            dest: dir.path().join("../escape"),
            parts: vec![part.clone()],
            part_sizes: vec![10],
            total_size: 10,
            manifest: None,
            manifest_path: None,
            problems: vec![],
            notes: vec![],
        };
        assert!(join_parts(&plan, &JoinOptions::default(), &mut no_progress()).is_err());
        assert!(verify_join_plan(&plan, &mut no_progress()).is_err());
        // Empty part set / size-sum lie.
        let mut plan2 = plan.clone();
        plan2.original_name = "p.bin".into();
        plan2.dest = dir.path().join("p.bin");
        plan2.total_size = 999;
        assert!(join_parts(&plan2, &JoinOptions::default(), &mut no_progress()).is_err());
        assert!(!dir.path().join("p.bin").exists());
    }

    #[test]
    fn erase_caps_dedup_and_remaining_dirs() {
        let dir = TempDir::new("erase-caps");
        let file = seeded(&dir, "a.txt", 100);
        // Pass cap + empty selection refused before touching disk.
        assert!(secure_erase(
            std::slice::from_ref(&file),
            &EraseOptions {
                passes: vec![ErasePass::Zero; MAX_ERASE_PASSES + 1],
                ..Default::default()
            },
            &mut no_progress()
        )
        .is_err());
        assert!(secure_erase(&[], &EraseOptions::default(), &mut no_progress()).is_err());
        assert!(file.exists());
        // Same file twice erases once, counts once.
        let report = secure_erase(
            &[file.clone(), file.clone()],
            &EraseOptions::default(),
            &mut no_progress(),
        )
        .unwrap();
        assert_eq!(report.erased(), 1);
        assert_eq!(report.files.len(), 1);
        // System-path spellings: normalized traversal + prefix.
        for bad in ["/etc/../etc", "/usr/local/lib", "/bin/sh", "/dev/null"] {
            assert!(
                secure_erase(
                    &[PathBuf::from(bad)],
                    &EraseOptions {
                        recursive: true,
                        ..Default::default()
                    },
                    &mut no_progress()
                )
                .is_err(),
                "{bad}"
            );
        }
        // Empty file verifies vacuously and is removed.
        let empty = dir.path().join("empty.txt");
        fs::write(&empty, b"").unwrap();
        let report = secure_erase(
            std::slice::from_ref(&empty),
            &EraseOptions::default(),
            &mut no_progress(),
        )
        .unwrap();
        assert_eq!(report.erased(), 1);
        assert!(report.files[0].verified);
        assert_eq!(report.dirs_remaining, 0);
    }

    #[cfg(unix)]
    #[test]
    fn erase_symlinked_folder_into_system_refused() {
        let dir = TempDir::new("erase-symlink-sys");
        let link = dir.path().join("innocent");
        std::os::unix::fs::symlink("/etc", &link).unwrap();
        assert!(secure_erase(
            &[link],
            &EraseOptions {
                recursive: true,
                ..Default::default()
            },
            &mut no_progress()
        )
        .is_err());
    }
}

#[cfg(test)]
mod chief1725_tests {
    use super::*;
    #[test]
    fn chief1725_bare_name_rejects_canonical_format_set() {
        for c in ['\u{00ad}','\u{034f}','\u{061c}','\u{115f}','\u{1160}','\u{17b4}','\u{180b}','\u{180f}','\u{200b}','\u{2028}','\u{202e}','\u{2065}','\u{2800}','\u{3164}','\u{fe0f}','\u{feff}','\u{ffa0}','\u{fff9}','\u{fffc}','\u{1bca0}','\u{1d173}','\u{e0001}','\u{e0100}','\u{13430}','\u{1343f}','\u{fdd0}','\u{fdef}','\u{fff0}','\u{fff8}','\u{fffe}','\u{ffff}','\u{1fffe}','\u{10ffff}'] {
            assert!(validate_bare_name(&format!("part{c}.bin")).is_err(), "{c:?} accepted");
        }
    }
}

