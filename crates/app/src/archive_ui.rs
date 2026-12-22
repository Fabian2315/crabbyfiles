//! Archive browsing: double-click a ZIP / TAR(.gz/.xz/.bz2/.zst) / 7z / RAR5 /
//! single-file gzip/xz/bzip2/zstd to browse it as a virtual folder,
//! extract selected items or everything (here, or into a named
//! folder), open a file inside via a temp copy, and compress the
//! current selection to ZIP, TAR.GZ, or 7Z from the context menu. All
//! codecs are our own core implementations (`crabby_core::archive` and
//! friends); std-only, no dependencies above the OS.
//!
//! Compress and extract run on a worker thread behind a modal
//! progress dialog (shared `JobWorker` machinery with File
//! Tools): bytes/percent/elapsed/ETA, Esc/Cancel stops between
//! entries, a cancelled compress writes no archive (temp file +
//! rename on success only), and a cancelled extract leaves the
//! files already written in place and says how many. Encrypted
//! extraction still prompts first-class: the job reports
//! password-required/wrong-password as typed outcomes and the
//! prompt is restored for retry with the destination unchanged.
//!
//! The virtual-folder rows come from the core indexed tree
//! (`archive_browse`): duplicates show the effective last copy
//! flagged, file/folder conflicts and Windows/macOS-equivalent
//! siblings are flagged in the kind column, and unsafe names
//! (including control-character names) stay hidden and counted.
//! Ctrl+F searches the whole archive over that tree (ranked,
//! multi-term, capped with the true total shown); results show
//! full in-archive paths, open/navigate/extract like listing
//! rows, and Esc returns to the folder underneath.
//!
//! Honest limits: the whole archive is read into memory (the core
//! archive API is slice-based). Opening an archive (read +
//! listing decode, RAR volume-set load included) and opening
//! one entry inside it run on the same worker behind the same
//! modal progress dialog; cancellation is checked before and
//! after the decode, so a single huge entry (or a solid 7z
//! folder, or the final compression pass) cannot be
//! interrupted mid-entry — the dialog says so, and a cancel
//! requested during the decode discards the result instead of
//! opening it. Extraction overwrites same-named files without
//! prompting (like `unzip -o`); symlink/device entries are shown but
//! never created on disk. RAR5 and RAR4 archives browse and extract
//! stored and compressed entries (RAR4 compressed is unpack
//! version 29 LZSS), including split-volume sets: opening any
//! `.partN.rar` / legacy `.rar`/`.rNN` volume loads the whole set
//! from beside it (a missing volume is reported by name), and
//! split entries reassemble across volumes; solid, PPMd-block
//! and VM-filter RAR entries report an honest unsupported
//! error. Encrypted archives prompt for their password here
//! (masked modal, wrong-password retry, cancel): ZipCrypto /
//! WinZip AES ZIP, AES-256 7z entries and headers, and RAR4
//! AES-128 / RAR5 AES-256 stored and non-solid compressed
//! entries and headers decrypt through core's
//! `*_with_password` APIs (decrypt-then-unpack). The password
//! is used for exactly one operation, scrubbed, and never
//! retained, logged, or persisted — the next encrypted
//! operation prompts again. ZIP strong encryption and solid
//! or otherwise unsupported RAR entries refuse with their
//! reason and never prompt for a password that cannot help.
//! Extraction restores
//! stored modification times (files as written, explicit
//! directories deepest-first after children; entries with no
//! stored time untouched); stamps the platform/filesystem cannot
//! store exactly are named in the status line, never silently
//! claimed as restored.

use crate::explorer_depth::{
    draw_job_progress, spawn_job, wrap_two_lines, JobPoll, JobWorker, ProgressUnit,
};
use crate::*;
use crabby_core::archive::{
    create_contained_dir, detect_format, extract_archive_with_password_progress_and_report,
    list_archive_with_password, prepare_dest, read_archive_entry_with_password,
    write_contained_file, ArchiveEntry, ArchiveError, ArchiveFormat, ExtractionBudget,
    ExtractionReport, MtimeRestorer, ZipWriter,
};
use crabby_core::archive_browse::{normalize_archive_entry_name, ArchiveTree, BrowseRow};
use crabby_core::password_prompt::{
    password_required, scrub_password, wrong_password, PasswordPrompt,
};
use crabby_core::sevenzip::{SevenZipCoder, SevenZipWriter};
use crabby_core::tar::{gzip, TarWriter};
use std::sync::Arc;

/// Largest archive we will load into memory for browsing.
const MAX_ARCHIVE_BYTES: u64 = 512 * 1024 * 1024;

/// Compound extensions, longest first, stripped for display stems.
const ARCHIVE_SUFFIXES: &[&str] = &[
    ".tar.gz", ".tar.xz", ".tar.bz2", ".tar.zst", ".tar.lz4", ".tgz", ".txz", ".tbz2", ".tzst",
    ".zip", ".tar", ".7z", ".rar", ".gz", ".xz", ".bz2", ".zst", ".lz4", ".cab", ".iso", ".deb",
    // Container formats core lists/extracts (ar/cpio/ISO 9660):
    // .deb is an ar archive, .a a static library.
    ".cpio", ".ar", ".rpm", ".a",
];

/// Does this file name look like an archive we can browse? (Magic
/// bytes are verified when opening; this is only the gate.)
pub(crate) fn is_archive_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if ARCHIVE_SUFFIXES.iter().any(|s| lower.ends_with(s)) {
        return true;
    }
    // Legacy RAR continuation volumes: name.r00, name.r01, ...
    match lower.rsplit_once(".r") {
        Some((stem, digits)) => {
            !stem.is_empty() && digits.len() >= 2 && digits.bytes().all(|b| b.is_ascii_digit())
        }
        None => false,
    }
}

/// File name minus its archive suffix: `photos.tar.gz` -> `photos`.
pub(crate) fn archive_stem(name: &str) -> String {
    let lower = name.to_ascii_lowercase();
    // Split-volume names stem to the set base: movie.part2.rar
    // and old.r00 both extract into movie/ / old/.
    if let Some(stem) = lower.strip_suffix(".rar") {
        if let Some(pos) = stem.rfind(".part") {
            let digits = &stem[pos + 5..];
            if pos > 0 && !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
                return name[..pos].to_string();
            }
        }
    }
    if let Some(first) = crabby_core::rar::rar_first_volume_name(name) {
        if first != name {
            if let Some(stem) = first
                .strip_suffix(".rar")
                .or_else(|| first.strip_suffix(".RAR"))
            {
                return stem.to_string();
            }
        }
    }
    for suffix in ARCHIVE_SUFFIXES {
        if lower.ends_with(suffix) && name.len() > suffix.len() {
            return name[..name.len() - suffix.len()].to_string();
        }
    }
    match name.rsplit_once('.') {
        Some((stem, _)) if !stem.is_empty() => stem.to_string(),
        _ => name.to_string(),
    }
}

/// Display label for an archive's bytes, including the cabinet and
/// LZ4 formats the core facade handles by magic (they are not
/// `ArchiveFormat` variants yet; see `detect_format`). `None` when
/// the bytes are not a recognized archive.
pub(crate) fn archive_format_label(data: &[u8]) -> Option<&'static str> {
    if crabby_core::cab::is_cab(data) {
        return Some("CAB");
    }
    if crabby_core::lz4::is_lz4(data) {
        return Some("LZ4");
    }
    if crabby_core::rpm::is_rpm(data) {
        return Some("RPM");
    }
    if crabby_core::deb::is_deb(data) {
        return Some("DEB");
    }
    detect_format(data).map(format_label)
}

pub(crate) fn format_label(format: ArchiveFormat) -> &'static str {
    match format {
        ArchiveFormat::Zip => "ZIP",
        ArchiveFormat::Tar => "TAR",
        ArchiveFormat::Gzip => "gzip",
        ArchiveFormat::Xz => "xz",
        ArchiveFormat::Bzip2 => "bzip2",
        ArchiveFormat::Zstd => "zstd",
        ArchiveFormat::SevenZip => "7z",
        ArchiveFormat::Rar => "RAR",
        ArchiveFormat::Ar => "ar",
        ArchiveFormat::Cpio => "cpio",
        ArchiveFormat::Iso => "ISO",
    }
}

/// Normalize an entry name to a safe relative path (`a/b/c`), or
/// `None` for unsafe names, which are never shown or extracted.
/// Single implementation in core (`archive_browse`), shared with
/// the virtual-folder tree so browsing and extraction agree on
/// exactly which names are unsafe.
pub(crate) fn normalize_entry_name(name: &str) -> Option<String> {
    normalize_archive_entry_name(name).ok()
}

fn is_symlink_mode(mode: Option<u32>) -> bool {
    mode.map(|m| m & 0o170000 == 0o120000).unwrap_or(false)
}

/// One row in the virtual folder listing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ArchiveRow {
    pub name: String,
    /// Normalized full path inside the archive (`docs/readme.txt`).
    pub full: String,
    pub is_dir: bool,
    pub is_symlink: bool,
    /// File size, or the summed size of everything under a folder.
    pub size: u64,
    pub modified_unix: Option<i64>,
    /// Index into the session's entry list for real file entries;
    /// `None` for implicit folders.
    pub index: Option<usize>,
    /// Entries at or under this row (1 for a plain file).
    pub count: usize,
    /// This row (or anything under it) is password-protected.
    pub encrypted: bool,
    /// Shadowed duplicate file entries at or under this row.
    pub duplicates: usize,
    /// A file entry and folder contents share this exact path.
    pub file_and_dir_conflict: bool,
    /// A sibling collides under case/normalization folding.
    pub equivalent_sibling: bool,
}

impl ArchiveRow {
    fn kind_label(&self) -> String {
        let base = if self.is_dir {
            crate::i18n::t("kind.folder")
        } else if self.is_symlink {
            crate::i18n::t("kind.link")
        } else {
            let ext = self
                .name
                .rsplit_once('.')
                .map(|(_, e)| e.to_ascii_lowercase())
                .unwrap_or_default();
            crate::i18n::kind_label(crabby_core::Kind::from_extension(&ext))
        };
        let mut label = base;
        if self.encrypted {
            label = format!("{label} · {}", crate::i18n::t("common.password"));
        }
        if self.duplicates > 0 {
            label = format!(
                "{label} · {}",
                crate::i18n::tf(
                    "archive.row_duplicates",
                    &[("count", &crate::i18n::fmt_int(self.duplicates as i64))],
                )
            );
        }
        if self.file_and_dir_conflict {
            label = format!("{label} · {}", crate::i18n::t("archive.row_conflict"));
        }
        if self.equivalent_sibling {
            label = format!(
                "{label} · {}",
                crate::i18n::t("archive.row_equivalent_sibling")
            );
        }
        label
    }
}

fn map_browse_row(row: BrowseRow) -> ArchiveRow {
    ArchiveRow {
        name: row.name,
        full: row.full,
        is_dir: row.is_dir,
        is_symlink: row.is_symlink && !row.is_dir,
        size: row.size,
        modified_unix: row.modified_unix,
        index: row.index,
        count: row.count,
        encrypted: row.encrypted,
        duplicates: row.duplicates,
        file_and_dir_conflict: row.file_and_dir_conflict,
        equivalent_sibling: row.equivalent_sibling,
    }
}

/// Rows visible in virtual directory `dir` (`""` = archive root).
/// Implicit folders are synthesized by the core tree; duplicate
/// entries show the effective (last) copy extraction would leave,
/// flagged rather than size-summed. The session caches its tree;
/// this one-shot form rebuilds it for probes and tests.
pub(crate) fn rows_for(entries: &[ArchiveEntry], dir: &str) -> Vec<ArchiveRow> {
    ArchiveTree::build(entries)
        .children(dir)
        .into_iter()
        .map(map_browse_row)
        .collect()
}

/// `dir/stem.ext`, or `stem (2).ext` etc. when taken. `ext` includes
/// the dot(s), e.g. `.zip` / `.tar.gz`, or is empty for a folder.
pub(crate) fn unique_path(dir: &Path, stem: &str, ext: &str) -> PathBuf {
    let mut candidate = dir.join(format!("{stem}{ext}"));
    let mut n = 2;
    while candidate.exists() {
        candidate = dir.join(format!("{stem} ({n}){ext}"));
        n += 1;
    }
    candidate
}

// ---- compress ------------------------------------------------------------

/// One item to store: archive name, source path, is-dir.
fn collect_for_compress(paths: &[PathBuf]) -> Result<Vec<(String, PathBuf, bool)>, String> {
    fn walk(src: &Path, arc: &str, out: &mut Vec<(String, PathBuf, bool)>) -> Result<(), String> {
        let meta = std::fs::symlink_metadata(src).map_err(|e| format!("{}: {e}", src.display()))?;
        if meta.file_type().is_symlink() {
            // Stored as the target's contents for files; symlinked
            // folders are skipped rather than followed into cycles.
            if src.is_dir() {
                return Ok(());
            }
            out.push((arc.to_string(), src.to_path_buf(), false));
            return Ok(());
        }
        if meta.is_dir() {
            out.push((arc.to_string(), src.to_path_buf(), true));
            let mut children: Vec<PathBuf> = std::fs::read_dir(src)
                .map_err(|e| format!("{}: {e}", src.display()))?
                .filter_map(|e| e.ok().map(|e| e.path()))
                .collect();
            children.sort();
            for child in children {
                let name = child
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default();
                walk(&child, &format!("{arc}/{name}"), out)?;
            }
        } else {
            out.push((arc.to_string(), src.to_path_buf(), false));
        }
        Ok(())
    }
    let mut out = Vec::new();
    for path in paths {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .ok_or_else(|| {
                crate::i18n::tf(
                    "archive.cannot_compress",
                    &[("path", &path.display().to_string())],
                )
            })?;
        walk(path, &name, &mut out)?;
    }
    Ok(out)
}

/// Source modification time as Unix seconds, keeping pre-1970
/// times negative; `None` when the metadata cannot be read.
fn mtime_of(path: &Path) -> Option<i64> {
    let t = std::fs::metadata(path).and_then(|m| m.modified()).ok()?;
    match t.duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_secs()).ok(),
        Err(e) => i64::try_from(e.duration().as_secs()).ok().map(|secs| -secs),
    }
}

/// Why a compress job stopped without writing an archive.
#[derive(Debug)]
pub(crate) enum CompressError {
    /// The progress callback asked to stop; no archive (and no
    /// partial temp file) was left behind.
    Cancelled,
    Failed(String),
}

impl std::fmt::Display for CompressError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CompressError::Cancelled => write!(f, "cancelled"),
            CompressError::Failed(e) => write!(f, "{e}"),
        }
    }
}

/// Total source bytes of the files in `items` (folders count 0).
fn compress_total(items: &[(String, PathBuf, bool)]) -> u64 {
    items
        .iter()
        .filter(|(_, _, is_dir)| !is_dir)
        .map(|(_, src, _)| std::fs::metadata(src).map(|m| m.len()).unwrap_or(0))
        .sum()
}

/// Write finished archive bytes via a temp sibling + rename, so
/// a cancelled/failed compress never leaves a partial archive
/// at `dest` and never overwrites a file that appeared there
/// while the job ran.
fn write_archive_atomically(dest: &Path, bytes: &[u8]) -> Result<(), String> {
    let name = dest
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let temp = dest.with_file_name(format!(".{name}.crabby-partial-{}", std::process::id()));
    let result = (|| {
        std::fs::write(&temp, bytes).map_err(|e| format!("{}: {e}", temp.display()))?;
        if dest.exists() {
            return Err(format!("{} already exists", dest.display()));
        }
        std::fs::rename(&temp, dest).map_err(|e| format!("{}: {e}", dest.display()))
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    result
}

/// Shared compress driver: collect, feed each file to `add`
/// (progress + cancellation between files), then `finish`
/// (the one uninterruptible pass — reported as indeterminate,
/// and a cancel requested during it still discards the result
/// before anything is written).
fn compress_progress<W>(
    paths: &[PathBuf],
    dest: &Path,
    progress: &mut dyn FnMut(u64, u64) -> bool,
    writer: W,
    mut add: impl FnMut(&mut W, &str, &Path, bool) -> Result<(), String>,
    finish: impl FnOnce(W) -> Vec<u8>,
) -> Result<usize, CompressError> {
    let mut writer = writer;
    let items = collect_for_compress(paths).map_err(CompressError::Failed)?;
    let total = compress_total(&items);
    let mut done: u64 = 0;
    for (arc, src, is_dir) in &items {
        if !*is_dir && !progress(done, total) {
            return Err(CompressError::Cancelled);
        }
        add(&mut writer, arc, src, *is_dir).map_err(CompressError::Failed)?;
        if !*is_dir {
            done += std::fs::metadata(src).map(|m| m.len()).unwrap_or(0);
        }
    }
    // Finalize: indeterminate until the container bytes exist.
    if !progress(done, 0) {
        return Err(CompressError::Cancelled);
    }
    let bytes = finish(writer);
    if !progress(done, total) {
        return Err(CompressError::Cancelled);
    }
    write_archive_atomically(dest, &bytes).map_err(CompressError::Failed)?;
    let _ = progress(total, total);
    Ok(items.len())
}

/// Compress `paths` (files/folders, stored under their own names)
/// into a new ZIP at `dest`. Returns the number of entries stored.
#[cfg(test)]
pub(crate) fn compress_zip(paths: &[PathBuf], dest: &Path) -> Result<usize, String> {
    compress_zip_progress(paths, dest, &mut |_, _| true).map_err(|e| e.to_string())
}

/// [`compress_zip`] with progress and cancellation between
/// files; a cancelled compress writes nothing.
pub(crate) fn compress_zip_progress(
    paths: &[PathBuf],
    dest: &Path,
    progress: &mut dyn FnMut(u64, u64) -> bool,
) -> Result<usize, CompressError> {
    compress_progress(
        paths,
        dest,
        progress,
        ZipWriter::new(),
        |writer, arc, src, is_dir| {
            if is_dir {
                writer.add_dir_with_mtime(arc, mtime_of(src));
            } else {
                let bytes = std::fs::read(src).map_err(|e| format!("{}: {e}", src.display()))?;
                writer.add_file_with_mtime(arc, &bytes, true, mtime_of(src));
            }
            Ok(())
        },
        |writer| writer.finish(),
    )
}

/// Compress `paths` into a new TAR.GZ at `dest`.
#[cfg(test)]
pub(crate) fn compress_tar_gz(paths: &[PathBuf], dest: &Path) -> Result<usize, String> {
    compress_tar_gz_progress(paths, dest, &mut |_, _| true).map_err(|e| e.to_string())
}

/// [`compress_tar_gz`] with progress and cancellation.
pub(crate) fn compress_tar_gz_progress(
    paths: &[PathBuf],
    dest: &Path,
    progress: &mut dyn FnMut(u64, u64) -> bool,
) -> Result<usize, CompressError> {
    compress_progress(
        paths,
        dest,
        progress,
        TarWriter::new(),
        |writer, arc, src, is_dir| {
            if is_dir {
                writer.add_dir(arc, 0o755, mtime_of(src).unwrap_or(0));
            } else {
                let bytes = std::fs::read(src).map_err(|e| format!("{}: {e}", src.display()))?;
                #[cfg(unix)]
                let mode = {
                    use std::os::unix::fs::PermissionsExt;
                    std::fs::metadata(src)
                        .map(|m| m.permissions().mode() & 0o777)
                        .unwrap_or(0o644)
                };
                #[cfg(not(unix))]
                let mode = 0o644;
                writer.add_file(arc, &bytes, mode, mtime_of(src).unwrap_or(0));
            }
            Ok(())
        },
        |writer| gzip(&writer.finish(), 0, None),
    )
}

/// Compress `paths` into a new 7Z at `dest` (one solid folder,
/// LZMA-coded when that shrinks it; see core's SevenZipWriter).
#[cfg(test)]
pub(crate) fn compress_7z(paths: &[PathBuf], dest: &Path) -> Result<usize, String> {
    compress_7z_progress(paths, dest, &mut |_, _| true).map_err(|e| e.to_string())
}

/// [`compress_7z`] with progress and cancellation. The solid
/// LZMA finish is the indeterminate finalize phase.
pub(crate) fn compress_7z_progress(
    paths: &[PathBuf],
    dest: &Path,
    progress: &mut dyn FnMut(u64, u64) -> bool,
) -> Result<usize, CompressError> {
    compress_progress(
        paths,
        dest,
        progress,
        SevenZipWriter::new(),
        |writer, arc, src, is_dir| {
            if is_dir {
                writer.add_dir_with_mtime(arc, mtime_of(src));
            } else {
                let bytes = std::fs::read(src).map_err(|e| format!("{}: {e}", src.display()))?;
                writer.add_file_with_mtime(arc, &bytes, mtime_of(src));
            }
            Ok(())
        },
        |writer| writer.finish_with_coder(SevenZipCoder::Lzma),
    )
}

/// Which container the context-menu / command-palette compress
/// actions write.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum CompressFormat {
    Zip,
    TarGz,
    SevenZip,
}

impl CompressFormat {
    fn extension(self) -> &'static str {
        match self {
            CompressFormat::Zip => ".zip",
            CompressFormat::TarGz => ".tar.gz",
            CompressFormat::SevenZip => ".7z",
        }
    }
}

// ---- extract -------------------------------------------------------------

/// Extract the selected rows (files and/or folder subtrees, given by
/// normalized full path) from virtual directory `dir` into `dest`,
/// preserving names below `dir`. Selected paths may sit below
/// `dir` at any depth (archive search results do): an entry is
/// chosen when it is a selected path or under one, never merely
/// for sharing a selected sibling's prefix. Returns the extraction report
/// (files written plus modification-time accounting); symlink and
/// unsafe entries are skipped. Existing files are overwritten.
///
/// Every chosen file is decoded once before anything is written
/// (the verify pass): a password-required or wrong-password
/// failure therefore aborts with `dest` untouched, so the caller
/// can prompt/retry against the same destination. Other
/// undecodable entries (tar devices/fifos, corrupt payloads) are
/// skipped in both passes, as before.
#[cfg(test)]
pub(crate) fn extract_selected(
    read: &dyn Fn(usize) -> Result<Vec<u8>, ArchiveError>,
    entries: &[ArchiveEntry],
    dir: &str,
    selected: &HashSet<String>,
    dest: &Path,
) -> Result<ExtractionReport, ArchiveError> {
    extract_selected_progress(read, entries, dir, selected, dest, &mut |_, _| true)
}

/// [`extract_selected`] with progress and cooperative
/// cancellation between entries. The verify pass and the
/// write pass each contribute half of the reported bytes;
/// cancelling during verify leaves `dest` untouched, during
/// the write pass the files already written remain and are
/// counted in [`ArchiveError::Cancelled`].
pub(crate) fn extract_selected_progress(
    read: &dyn Fn(usize) -> Result<Vec<u8>, ArchiveError>,
    entries: &[ArchiveEntry],
    dir: &str,
    selected: &HashSet<String>,
    dest: &Path,
    progress: &mut dyn FnMut(u64, u64) -> bool,
) -> Result<ExtractionReport, ArchiveError> {
    let prefix = if dir.is_empty() {
        String::new()
    } else {
        format!("{dir}/")
    };
    // Collect the selected entries and run the bomb budget over
    // them before writing anything. (Per-entry compressed sizes are
    // not in the listing; core read_archive_entry enforces
    // ratio/caps for ZIP, and the total here bounds the rest.)
    let mut chosen: Vec<(usize, &ArchiveEntry, String)> = Vec::new();
    let mut budget = ExtractionBudget::default();
    for (index, entry) in entries.iter().enumerate() {
        let Some(norm) = normalize_entry_name(&entry.name) else {
            continue;
        };
        let Some(rest) = norm.strip_prefix(&prefix) else {
            continue;
        };
        let chosen_row = selected.iter().any(|sel| {
            norm == *sel
                || norm
                    .strip_prefix(sel.as_str())
                    .is_some_and(|tail| tail.starts_with('/'))
        });
        if !chosen_row {
            continue;
        }
        if is_symlink_mode(entry.mode) {
            continue;
        }
        budget.check_entry(if entry.is_dir { 0 } else { entry.size }, None)?;
        chosen.push((index, entry, rest.to_string()));
    }
    let total: u64 = chosen
        .iter()
        .filter(|(_, e, _)| !e.is_dir)
        .map(|(_, e, _)| e.size)
        .sum();
    // Verify pass (see fn docs): password failures abort before
    // `dest` is created; anything else undecodable is skipped.
    let mut skip: HashSet<usize> = HashSet::new();
    let mut verified: u64 = 0;
    for (index, entry, _) in &chosen {
        if entry.is_dir {
            continue;
        }
        if !progress(verified / 2, total) {
            return Err(ArchiveError::Cancelled { written: 0 });
        }
        verified += entry.size;
        match read(*index) {
            Ok(bytes) => {
                if bytes.len() as u64 != entry.size {
                    // Declared size lied; the budget was charged the
                    // declared size, so refuse rather than write more.
                    return Err(ArchiveError::Invalid("archive entry size mismatch"));
                }
            }
            Err(e) if password_required(&e) || wrong_password(&e) => return Err(e),
            Err(_) => {
                skip.insert(*index);
            }
        }
    }
    let dest = prepare_dest(dest)?;
    let mut written = Vec::new();
    let mut mtimes = MtimeRestorer::new();
    let mut done: u64 = 0;
    for (index, entry, rest) in chosen {
        if entry.is_dir {
            let path = create_contained_dir(&dest, &rest)?;
            mtimes.dir(&path, entry.modified_unix);
        } else if !skip.contains(&index) {
            if !progress((total + done) / 2, total) {
                return Err(ArchiveError::Cancelled {
                    written: written.len(),
                });
            }
            done += entry.size;
            let bytes = match read(index) {
                Ok(bytes) => bytes,
                Err(e) if password_required(&e) || wrong_password(&e) => return Err(e),
                Err(_) => continue,
            };
            if bytes.len() as u64 != entry.size {
                return Err(ArchiveError::Invalid("archive entry size mismatch"));
            }
            let path = write_contained_file(&dest, &rest, &bytes)?;
            mtimes.file(&path, entry.modified_unix);
            written.push(path);
        }
    }
    let _ = progress(total, total);
    let (mtimes_restored, mtime_warnings) = mtimes.finish();
    Ok(ExtractionReport {
        written,
        mtimes_restored,
        mtime_warnings,
    })
}

/// Extract everything under `dest` via the core extractor (which
/// streams sparse tar files and skips links/devices), with an
/// optional password for encrypted entries/headers. A lone
/// single-file entry keeps the name shown in the listing.
#[cfg(test)]
pub(crate) fn extract_all(
    data: &[u8],
    entries: &[ArchiveEntry],
    dest: &Path,
    rar_set: Option<&crabby_core::rar::RarVolumeSet>,
    password: Option<&[u8]>,
) -> Result<ExtractionReport, ArchiveError> {
    extract_all_progress(data, entries, dest, rar_set, password, &mut |_, _| true)
}

/// [`extract_all`] with progress and cooperative cancellation
/// between entries (core `ExtractProgress` semantics; a
/// cancelled extract leaves written files in place, counted
/// in [`ArchiveError::Cancelled`]).
pub(crate) fn extract_all_progress(
    data: &[u8],
    entries: &[ArchiveEntry],
    dest: &Path,
    rar_set: Option<&crabby_core::rar::RarVolumeSet>,
    password: Option<&[u8]>,
    progress: &mut dyn FnMut(u64, u64) -> bool,
) -> Result<ExtractionReport, ArchiveError> {
    // A complete RAR volume set extracts through core's set
    // extractor (split stored entries reassemble across volumes,
    // with zip-slip/budget/CRC pre-checks before writing).
    if let Some(set) = rar_set {
        return set.extract_with_password_progress_and_report(dest, password, progress);
    }
    if entries.len() == 1 && !entries[0].is_dir {
        let name = normalize_entry_name(&entries[0].name)
            .ok_or(ArchiveError::UnsafePath(entries[0].name.clone()))?;
        ExtractionBudget::default().check_single(entries[0].size, None)?;
        // Read before creating dest: a password failure must
        // leave the destination untouched for prompt/retry.
        if !progress(0, entries[0].size) {
            return Err(ArchiveError::Cancelled { written: 0 });
        }
        let bytes = read_archive_entry_with_password(data, 0, password)?;
        let dest = prepare_dest(dest)?;
        let path = write_contained_file(&dest, &name, &bytes)?;
        let mut mtimes = MtimeRestorer::new();
        mtimes.file(&path, entries[0].modified_unix);
        let (mtimes_restored, mtime_warnings) = mtimes.finish();
        let _ = progress(entries[0].size, entries[0].size);
        return Ok(ExtractionReport {
            written: vec![path],
            mtimes_restored,
            mtime_warnings,
        });
    }
    extract_archive_with_password_progress_and_report(data, dest, password, progress)
}

// ---- session -------------------------------------------------------------

pub(crate) struct ArchiveSession {
    /// On-disk archive path (a temp copy for nested archives).
    pub path: PathBuf,
    /// Name shown in the header (the archive's file name).
    pub display: String,
    /// Display label ("ZIP", "CAB", "LZ4", ...).
    pub format: &'static str,
    /// Archive bytes, shared with a pending password prompt
    /// when one is waiting on this session's operation.
    pub data: Arc<[u8]>,
    /// Complete RAR volume set when opened from a split set on
    /// disk (`data` is then empty; reads go through the set).
    pub rar_set: Option<crabby_core::rar::RarVolumeSet>,
    pub entries: Vec<ArchiveEntry>,
    /// Indexed virtual-folder tree over `entries` (built once;
    /// navigation never re-scans the listing).
    pub tree: ArchiveTree,
    /// Entries hidden because their names are unsafe.
    pub skipped: usize,
    /// The listing itself was encrypted (7z/RAR header): entry
    /// reads need the password again even when the entry data
    /// is plain, because it is never retained.
    pub header_encrypted: bool,
    /// Current virtual directory, `""` at the root. Search
    /// results replace `rows` without moving `dir`, so clearing
    /// the search returns to exactly this folder.
    pub dir: String,
    /// Active whole-archive search, when `rows` are results
    /// instead of `dir`'s children.
    pub search: Option<ArchiveSearch>,
    pub rows: Vec<ArchiveRow>,
    /// Selected rows by normalized full path.
    pub selected: HashSet<String>,
    pub anchor: Option<usize>,
    pub scroll: f32,
    pub status: String,
}

/// Listing entries for a merged RAR volume set.
fn rar_archive_entries(set: &crabby_core::rar::RarVolumeSet) -> Vec<ArchiveEntry> {
    set.entries()
        .iter()
        .map(|e| ArchiveEntry {
            name: e.name.clone(),
            size: e.size,
            is_dir: e.is_dir,
            modified_unix: e.mtime_unix,
            // Link entries carry the symlink file type so the
            // session shows and skips them like TAR links.
            mode: if e.link_target.is_some() {
                Some(0o120777)
            } else {
                e.mode
            },
            encrypted: e.encrypted,
            decryptable: e.is_decryptable(),
        })
        .collect()
}

/// Whole-archive search state for one session. `query` is
/// what the user typed (terms are ANDed by core); `editing`
/// means typed text goes to the query instead of the listing;
/// `total` counts every match even past the shown cap.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ArchiveSearch {
    pub query: String,
    pub editing: bool,
    pub total: usize,
}

/// Most search results materialized as rows; the true total
/// is always reported alongside, never hidden by the cap.
pub(crate) const ARCHIVE_SEARCH_LIMIT: usize = 500;

impl ArchiveSession {
    fn refresh_rows(&mut self) {
        self.rows = match &self.search {
            Some(search) if !search.query.trim().is_empty() => {
                let report = self.tree.search_report(&search.query, ARCHIVE_SEARCH_LIMIT);
                let total = report.total;
                let rows: Vec<ArchiveRow> = report
                    .hits
                    .into_iter()
                    .map(|hit| map_browse_row(hit.row))
                    .collect();
                if let Some(search) = &mut self.search {
                    search.total = total;
                }
                rows
            }
            _ => self
                .tree
                .children(&self.dir)
                .into_iter()
                .map(map_browse_row)
                .collect(),
        };
        let live: HashSet<&str> = self.rows.iter().map(|r| r.full.as_str()).collect();
        self.selected.retain(|s| live.contains(s.as_str()));
        self.anchor = None;
        self.scroll = 0.0;
    }
    /// Status line for the active search: shown/total, the cap
    /// named when truncated, skipped unsafe entries still
    /// counted (they are never search hits).
    fn search_status(&self) -> String {
        let Some(search) = &self.search else {
            return String::new();
        };
        let mut status = if search.query.trim().is_empty() {
            crate::i18n::t("archive.search_hint")
        } else if search.total > self.rows.len() {
            crate::i18n::tf(
                "archive.search_truncated",
                &[
                    ("shown", &crate::i18n::fmt_int(self.rows.len() as i64)),
                    ("total", &crate::i18n::fmt_int(search.total as i64)),
                    ("query", &search.query),
                ],
            )
        } else {
            crate::i18n::tf(
                "archive.search_results",
                &[
                    ("count", &crate::i18n::fmt_int(search.total as i64)),
                    ("query", &search.query),
                ],
            )
        };
        if self.skipped > 0 {
            status.push_str(&crate::i18n::tf(
                "archive.unsafe_hidden",
                &[("count", &crate::i18n::fmt_int(self.skipped as i64))],
            ));
        }
        status
    }
    fn parent_dir(&self) -> Option<String> {
        if self.dir.is_empty() {
            None
        } else {
            Some(
                self.dir
                    .rsplit_once('/')
                    .map(|(p, _)| p.to_string())
                    .unwrap_or_default(),
            )
        }
    }
    fn total_size(&self) -> u64 {
        // Declared sizes are attacker-controlled; saturate
        // instead of overflowing on a hostile listing.
        self.entries
            .iter()
            .filter(|e| !e.is_dir)
            .fold(0u64, |acc, e| acc.saturating_add(e.size))
    }
}

/// Operation waiting on the archive password prompt. Carries
/// everything needed to retry it with the typed password;
/// destinations are computed once, before the first attempt,
/// so a wrong-password retry extracts to the same folder
/// instead of a numbered sibling.
#[derive(Clone)]
pub(crate) enum ArchivePending {
    /// Open a header-encrypted archive from its bytes
    /// (including a nested archive's temp copy).
    Open {
        path: PathBuf,
        display: String,
        data: Arc<[u8]>,
    },
    /// Open an archive file from disk (first attempt, or the
    /// password retry of one).
    OpenFile { path: PathBuf, display: String },
    /// Open one entry of the current session.
    OpenEntry { index: usize, name: String },
    /// Extract from the current session into `dest`.
    Extract { all: bool, dest: PathBuf },
    /// Extract an archive file without opening it first.
    ExtractFile { path: PathBuf, dest: PathBuf },
}

impl ArchivePending {
    /// Archive display name the prompt detail/cancel text uses.
    fn archive_name(&self, session: Option<&ArchiveSession>) -> String {
        match self {
            ArchivePending::Open { display, .. } => display.clone(),
            ArchivePending::OpenFile { display, .. } => display.clone(),
            ArchivePending::OpenEntry { .. } | ArchivePending::Extract { .. } => {
                session.map(|s| s.display.clone()).unwrap_or_default()
            }
            ArchivePending::ExtractFile { path, .. } => path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default(),
        }
    }
}

#[derive(Default)]
pub(crate) struct ArchiveState {
    pub session: Option<ArchiveSession>,
    /// Modal password prompt, when an encrypted operation is
    /// waiting on one. While set, it owns keyboard/clicks.
    pub prompt: Option<PasswordPrompt<ArchivePending>>,
    /// Modal compress/extract progress dialog, while its worker
    /// runs. While set, it owns keyboard/clicks/text (Esc or
    /// Cancel requests cancellation; nothing else reaches the
    /// listing, menus, or another archive operation).
    pub job: Option<ArchiveJobDlg>,
}

// ---- compress / extract worker jobs --------------------------------
//
// Every compress and extract is an owned `ArchiveJob` on a
// named worker thread (`crabby-archive`) behind a modal
// progress dialog, using the shared `JobWorker` machinery from
// explorer_depth (throttled progress, cooperative cancel,
// panic/dead-worker typed failure). The outcome is applied on
// the UI thread by `poll_archive_job`: listing reload,
// selection, status. Password flow is typed: a job that needs
// a password reports `PasswordRequired` before writing
// anything (verify/decode pre-passes), the prompt is shown
// with the destination already fixed, and submitting it starts
// a fresh job carrying the prompt so a wrong password restores
// the prompt (error state, attempt count) instead of losing it.

/// One unit of archive work, fully owned for the worker thread.
pub(crate) enum ArchiveJob {
    Compress {
        paths: Vec<PathBuf>,
        dest: PathBuf,
        format: CompressFormat,
    },
    /// Extract from the open browsing session (snapshot taken
    /// at start; the session itself stays on the UI thread).
    ExtractSession {
        all: bool,
        dest: PathBuf,
        data: Arc<[u8]>,
        entries: Vec<ArchiveEntry>,
        dir: String,
        selected: HashSet<String>,
        rar_set: Option<crabby_core::rar::RarVolumeSet>,
    },
    /// Extract an archive file without opening it first; the
    /// worker reads and lists it.
    ExtractFile { path: PathBuf, dest: PathBuf },
    /// Open an archive file for browsing; the worker reads it
    /// whole and decodes the listing (RAR: loads the volume
    /// set beside it).
    Open { path: PathBuf, display: String },
    /// Open a nested archive whose bytes are already in memory
    /// (an entry of the current session); `path` is the temp
    /// copy the worker writes first (RAR volume loading and
    /// the session's on-disk path need a real file).
    OpenBytes {
        path: PathBuf,
        display: String,
        data: Arc<[u8]>,
    },
    /// Decode one entry of the open session for temp-copy /
    /// nested-archive handoff on completion.
    OpenEntry {
        index: usize,
        name: String,
        size: u64,
        data: Arc<[u8]>,
        rar_set: Option<crabby_core::rar::RarVolumeSet>,
    },
}

/// A decoded archive listing ready to become the browsing
/// session (built on the worker, applied on the UI thread).
pub(crate) struct OpenedArchive {
    pub path: PathBuf,
    pub display: String,
    pub format: &'static str,
    pub data: Arc<[u8]>,
    pub entries: Vec<ArchiveEntry>,
    pub rar_set: Option<crabby_core::rar::RarVolumeSet>,
    pub header_encrypted: bool,
}

/// Successful job result, applied on the UI thread.
pub(crate) struct ArchiveSuccess {
    pub status: String,
    /// Paths to select in the reloaded listing.
    pub select: Vec<PathBuf>,
    /// Also mirror the status into the browsing session.
    pub session_status: bool,
    /// Open job: the decoded listing to browse.
    pub opened: Option<OpenedArchive>,
    /// Open-entry job: (entry name, decoded bytes) to hand off.
    pub entry: Option<(String, Vec<u8>)>,
}

impl ArchiveSuccess {
    fn plain(status: String, select: Vec<PathBuf>, session_status: bool) -> Self {
        ArchiveSuccess {
            status,
            select,
            session_status,
            opened: None,
            entry: None,
        }
    }
}

/// Typed job failure. Cancellation and the password states are
/// distinct from plain errors so the UI never reports them as
/// success or as generic failures.
pub(crate) enum ArchiveFailure {
    /// User cancelled. For compress nothing was written; for
    /// extract `written` files remain in `dest`.
    Cancelled {
        written: usize,
        dest: PathBuf,
    },
    /// Encrypted content, no password supplied: nothing was
    /// written; show the prompt and retry the same job.
    PasswordRequired,
    /// The supplied password was rejected: restore the prompt.
    WrongPassword,
    Message(String),
}

pub(crate) struct ArchiveOutcome {
    pub result: Result<ArchiveSuccess, ArchiveFailure>,
    pub session_status: bool,
}

/// Which operation a job dialog is showing (title hint and
/// cancelled wording only; the outcome carries the facts).
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ArchiveJobKind {
    Compress,
    Extract,
    Open,
    OpenEntry,
}

impl ArchiveJob {
    fn kind(&self) -> ArchiveJobKind {
        match self {
            ArchiveJob::Compress { .. } => ArchiveJobKind::Compress,
            ArchiveJob::ExtractSession { .. } | ArchiveJob::ExtractFile { .. } => {
                ArchiveJobKind::Extract
            }
            ArchiveJob::Open { .. } | ArchiveJob::OpenBytes { .. } => ArchiveJobKind::Open,
            ArchiveJob::OpenEntry { .. } => ArchiveJobKind::OpenEntry,
        }
    }

    /// Run the job (worker thread). `password` is used for this
    /// one operation and scrubbed before returning.
    fn run(
        self,
        password: Option<Vec<u8>>,
        progress: &mut dyn FnMut(u64, u64) -> bool,
    ) -> ArchiveOutcome {
        let mut password = password;
        let session_status = matches!(self, ArchiveJob::ExtractSession { .. });
        let result = self.run_inner(password.as_deref(), progress);
        if let Some(pw) = &mut password {
            scrub_password(pw);
        }
        ArchiveOutcome {
            result,
            session_status,
        }
    }

    fn run_inner(
        self,
        password: Option<&[u8]>,
        progress: &mut dyn FnMut(u64, u64) -> bool,
    ) -> Result<ArchiveSuccess, ArchiveFailure> {
        match self {
            ArchiveJob::Compress {
                paths,
                dest,
                format,
            } => {
                let result = match format {
                    CompressFormat::Zip => compress_zip_progress(&paths, &dest, progress),
                    CompressFormat::TarGz => compress_tar_gz_progress(&paths, &dest, progress),
                    CompressFormat::SevenZip => compress_7z_progress(&paths, &dest, progress),
                };
                match result {
                    Ok(count) => Ok(ArchiveSuccess::plain(
                        crate::i18n::tf(
                            "archive.compressed",
                            &[
                                ("count", &crate::i18n::fmt_int(count as i64)),
                                (
                                    "name",
                                    &dest
                                        .file_name()
                                        .map(|n| n.to_string_lossy().into_owned())
                                        .unwrap_or_default(),
                                ),
                                (
                                    "size",
                                    &std::fs::metadata(&dest)
                                        .map(|m| crate::i18n::fmt_size(m.len()))
                                        .unwrap_or_default(),
                                ),
                            ],
                        ),
                        vec![dest],
                        false,
                    )),
                    Err(CompressError::Cancelled) => {
                        Err(ArchiveFailure::Cancelled { written: 0, dest })
                    }
                    Err(CompressError::Failed(e)) => Err(ArchiveFailure::Message(crate::i18n::tf(
                        "archive.compress_failed",
                        &[("error", &e)],
                    ))),
                }
            }
            ArchiveJob::ExtractSession {
                all,
                dest,
                data,
                entries,
                dir,
                selected,
                rar_set,
            } => {
                let result = if all {
                    extract_all_progress(
                        &data,
                        &entries,
                        &dest,
                        rar_set.as_ref(),
                        password,
                        progress,
                    )
                } else {
                    extract_selected_progress(
                        &|index| match &rar_set {
                            Some(set) => set.read_entry_with_password(index, password),
                            None => read_archive_entry_with_password(&data, index, password),
                        },
                        &entries,
                        &dir,
                        &selected,
                        &dest,
                        progress,
                    )
                };
                extract_outcome(result, &dest, None)
            }
            ArchiveJob::ExtractFile { path, dest } => {
                let name = path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default();
                let result = (|| -> Result<ExtractionReport, ArchiveError> {
                    let data = std::fs::read(&path)?;
                    let rar_set = if detect_format(&data) == Some(ArchiveFormat::Rar) {
                        Some(
                            crabby_core::rar::load_rar_volume_set_with_limit_and_password(
                                &path,
                                MAX_ARCHIVE_BYTES,
                                password,
                            )?,
                        )
                    } else {
                        None
                    };
                    let entries = match &rar_set {
                        Some(set) => rar_archive_entries(set),
                        None => {
                            let mut entries = list_archive_with_password(&data, password)?;
                            if entries.len() == 1 && entries[0].name == "data" {
                                entries[0].name = archive_stem(&name);
                            }
                            entries
                        }
                    };
                    extract_all_progress(
                        &data,
                        &entries,
                        &dest,
                        rar_set.as_ref(),
                        password,
                        progress,
                    )
                })();
                extract_outcome(result, &dest, Some(&name))
            }
            ArchiveJob::Open { path, display } => {
                open_archive_job(path, display, None, password, progress)
            }
            ArchiveJob::OpenBytes {
                path,
                display,
                data,
            } => open_archive_job(path, display, Some(data), password, progress),
            ArchiveJob::OpenEntry {
                index,
                name,
                size,
                data,
                rar_set,
            } => {
                // One entry decodes as a unit: cancel is checked
                // before the decode and again after it (a cancel
                // requested mid-decode discards the bytes).
                if !progress(0, size) {
                    return Err(ArchiveFailure::Cancelled {
                        written: 0,
                        dest: PathBuf::new(),
                    });
                }
                let result = match &rar_set {
                    Some(set) => set.read_entry_with_password(index, password),
                    None => read_archive_entry_with_password(&data, index, password),
                };
                match result {
                    Ok(bytes) => {
                        if !progress(size, size) {
                            return Err(ArchiveFailure::Cancelled {
                                written: 0,
                                dest: PathBuf::new(),
                            });
                        }
                        let mut success = ArchiveSuccess::plain(String::new(), Vec::new(), true);
                        success.entry = Some((name, bytes));
                        Ok(success)
                    }
                    Err(e) if password_required(&e) => Err(ArchiveFailure::PasswordRequired),
                    Err(e) if wrong_password(&e) => Err(ArchiveFailure::WrongPassword),
                    Err(e) => Err(ArchiveFailure::Message(crate::i18n::tf(
                        "common.cannot_read",
                        &[("name", &name), ("error", &e.to_string())],
                    ))),
                }
            }
        }
    }
}

/// Worker body for open jobs: read (or write the nested temp
/// copy), detect, decode the listing. Cancellation is checked
/// before the read/decode and after it; a listing decode (a
/// solid 7z folder included) is not interruptible mid-way, and
/// a cancel requested during it discards the listing.
fn open_archive_job(
    path: PathBuf,
    display: String,
    bytes: Option<Arc<[u8]>>,
    password: Option<&[u8]>,
    progress: &mut dyn FnMut(u64, u64) -> bool,
) -> Result<ArchiveSuccess, ArchiveFailure> {
    let total = match &bytes {
        Some(data) => data.len() as u64,
        None => std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0),
    };
    let cancelled = || ArchiveFailure::Cancelled {
        written: 0,
        dest: PathBuf::new(),
    };
    if !progress(0, total) {
        return Err(cancelled());
    }
    let result = open_archive_source(&path, &display, bytes, password);
    match result {
        Ok(opened) => {
            if !progress(total, total) {
                return Err(cancelled());
            }
            let mut success = ArchiveSuccess::plain(String::new(), Vec::new(), false);
            success.opened = Some(opened);
            Ok(success)
        }
        Err(e) if password_required(&e) => Err(ArchiveFailure::PasswordRequired),
        Err(e) if wrong_password(&e) => Err(ArchiveFailure::WrongPassword),
        Err(e) => Err(ArchiveFailure::Message(crate::i18n::tf(
            "common.cannot_open",
            &[("name", &display), ("error", &e.to_string())],
        ))),
    }
}

/// Read/detect/list one archive (worker thread). `bytes` is a
/// nested archive already in memory: its temp copy at `path`
/// is written here so RAR volume loading sees a real file.
fn open_archive_source(
    path: &Path,
    display: &str,
    bytes: Option<Arc<[u8]>>,
    password: Option<&[u8]>,
) -> Result<OpenedArchive, ArchiveError> {
    let data: Arc<[u8]> = match bytes {
        Some(data) => {
            if let Some(parent) = path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            std::fs::write(path, &data)?;
            data
        }
        None => Arc::from(std::fs::read(path)?),
    };
    let Some(format) = archive_format_label(&data) else {
        return Err(ArchiveError::Invalid("not an archive"));
    };
    if detect_format(&data) == Some(ArchiveFormat::Rar) {
        let set = crabby_core::rar::load_rar_volume_set_with_limit_and_password(
            path,
            MAX_ARCHIVE_BYTES,
            password,
        )?;
        let entries = rar_archive_entries(&set);
        // Keep the set when it spans volumes, or when the opened
        // file is not the set's first volume (entries then belong
        // to that volume, not the bytes just read).
        let rar_set = if set.is_multivolume()
            || set.volume_names().first().map(|n| n.as_str()) != Some(display)
        {
            Some(set)
        } else {
            None
        };
        let data: Arc<[u8]> = if rar_set.is_some() {
            Arc::from(&[][..])
        } else {
            data
        };
        return Ok(OpenedArchive {
            path: path.to_path_buf(),
            display: display.to_string(),
            format,
            data,
            entries,
            rar_set,
            header_encrypted: password.is_some(),
        });
    }
    let mut entries = list_archive_with_password(&data, password)?;
    // A plain .xz/.zst/... wrapping one unnamed file:
    // show it under the archive's stem, not "data".
    if entries.len() == 1 && entries[0].name == "data" {
        entries[0].name = archive_stem(display);
    }
    Ok(OpenedArchive {
        path: path.to_path_buf(),
        display: display.to_string(),
        format,
        data,
        entries,
        rar_set: None,
        header_encrypted: password.is_some(),
    })
}

/// Map an extraction result to the typed job outcome. `from`
/// names the archive for the extract-file status wording.
fn extract_outcome(
    result: Result<ExtractionReport, ArchiveError>,
    dest: &Path,
    from: Option<&str>,
) -> Result<ArchiveSuccess, ArchiveFailure> {
    match result {
        Ok(report) => {
            let warning = report.mtime_warning_summary();
            let mut status = match from {
                Some(name) => crate::i18n::tf(
                    "archive.extracted_from",
                    &[
                        ("count", &crate::i18n::fmt_int(report.written.len() as i64)),
                        ("name", name),
                        ("path", &dest.display().to_string()),
                    ],
                ),
                None => crate::i18n::tf(
                    "archive.extracted_to",
                    &[
                        ("count", &crate::i18n::fmt_int(report.written.len() as i64)),
                        ("path", &dest.display().to_string()),
                    ],
                ),
            };
            if let Some(warning) = warning {
                status = format!("{status} — {warning}");
            }
            Ok(ArchiveSuccess::plain(
                status,
                report.written,
                from.is_none(),
            ))
        }
        Err(ArchiveError::Cancelled { written }) => Err(ArchiveFailure::Cancelled {
            written,
            dest: dest.to_path_buf(),
        }),
        Err(e) if password_required(&e) => Err(ArchiveFailure::PasswordRequired),
        Err(e) if wrong_password(&e) => Err(ArchiveFailure::WrongPassword),
        Err(e) => Err(ArchiveFailure::Message(crate::i18n::tf(
            "archive.extract_failed",
            &[("error", &e.to_string())],
        ))),
    }
}

/// The modal progress dialog for a running archive job.
pub(crate) struct ArchiveJobDlg {
    pub title: String,
    pub detail: String,
    pub worker: JobWorker<ArchiveOutcome>,
    /// Operation kind (hint + cancelled wording only — the
    /// outcome carries the facts either way).
    pub kind: ArchiveJobKind,
    /// Retry context for the password flow: the pending
    /// operation (destination fixed) and, when this job is a
    /// password retry, the prompt to restore on rejection.
    pub pending: Option<ArchivePending>,
    pub prompt: Option<PasswordPrompt<ArchivePending>>,
}

impl App {
    /// Try to open `path` as a browsable archive. Returns false when
    /// it isn't one (caller falls back to the OS handler); errors in
    /// a recognized archive are reported in the status bar, and a
    /// header-encrypted archive raises the password prompt.
    pub(crate) fn try_open_archive(&mut self, path: &Path) -> bool {
        if self.network.job.is_some() {
            self.tab().status = crate::i18n::t("net.already_running");
            return true;
        }
        if self.archive.job.is_some() {
            // The progress dialog is modal; a second archive
            // operation cannot start under it.
            self.tab().status = crate::i18n::t("archive.already_running");
            return true;
        }
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        if !is_archive_name(&name) {
            return false;
        }
        match std::fs::metadata(path) {
            Ok(meta) if meta.len() > MAX_ARCHIVE_BYTES => {
                self.tab().status = crate::i18n::tf(
                    "archive.too_large",
                    &[
                        ("name", &name),
                        ("size", &crate::i18n::fmt_size(meta.len())),
                        ("limit", &crate::i18n::fmt_size(MAX_ARCHIVE_BYTES)),
                    ],
                );
                return true;
            }
            _ => {}
        }
        // Cheap magic sniff on the head only (ISO needs its
        // sector-16 identifier): a file merely named like an
        // archive still falls back to the caller's handler
        // policy synchronously, while the full read + listing
        // decode runs on the worker.
        let head = {
            use std::io::Read as _;
            let mut buf = vec![0u8; 40 * 1024];
            match std::fs::File::open(path).and_then(|mut f| f.read(&mut buf)) {
                Ok(n) => {
                    buf.truncate(n);
                    buf
                }
                Err(e) => {
                    self.tab().status = crate::i18n::tf(
                        "common.cannot_read",
                        &[("name", &name), ("error", &e.to_string())],
                    );
                    return true;
                }
            }
        };
        if archive_format_label(&head).is_none() {
            return false; // named like an archive, isn't one
        }
        self.start_archive_open_pending(
            ArchivePending::OpenFile {
                path: path.to_path_buf(),
                display: name.clone(),
            },
            None,
            None,
        );
        true
    }

    pub(crate) fn open_archive_session(
        &mut self,
        path: PathBuf,
        display: String,
        format: &'static str,
        data: Arc<[u8]>,
        entries: Vec<ArchiveEntry>,
        rar_set: Option<crabby_core::rar::RarVolumeSet>,
        header_encrypted: bool,
    ) {
        let tree = ArchiveTree::build(&entries);
        let skipped = tree.diagnostics().unsafe_count();
        let encrypted = entries.iter().filter(|e| e.encrypted).count();
        let mut session = ArchiveSession {
            path,
            display: display.clone(),
            format,
            data,
            rar_set,
            entries,
            tree,
            skipped,
            header_encrypted,
            dir: String::new(),
            search: None,
            rows: Vec::new(),
            selected: HashSet::new(),
            anchor: None,
            scroll: 0.0,
            status: String::new(),
        };
        session.refresh_rows();
        session.status = crate::i18n::tf(
            "archive.status",
            &[
                ("format", format),
                ("count", &crate::i18n::fmt_int(session.entries.len() as i64)),
                ("size", &crate::i18n::fmt_size(session.total_size())),
                (
                    "unsafe",
                    &if skipped > 0 {
                        crate::i18n::tf(
                            "archive.unsafe_hidden",
                            &[("count", &crate::i18n::fmt_int(skipped as i64))],
                        )
                    } else {
                        String::new()
                    },
                ),
            ],
        );
        if encrypted > 0 || header_encrypted {
            session.status.push_str(&crate::i18n::tf(
                "archive.status_encrypted",
                &[("count", &crate::i18n::fmt_int(encrypted.max(1) as i64))],
            ));
        }
        self.network.session = None;
        self.archive.session = Some(session);
        self.focus = Focus::None;
        self.tab().status = crate::i18n::tf("archive.browsing", &[("name", &display)]);
    }

    pub(crate) fn archive_close(&mut self) {
        if self.archive.job.is_some() {
            return; // modal progress dialog owns the session
        }
        if let Some(s) = self.archive.session.take() {
            self.tab().status = crate::i18n::tf("archive.closed", &[("name", &s.display)]);
            self.reload();
        }
    }

    // ---- password prompt ---------------------------------------------------
    /// Show the modal password prompt for `pending`. The
    /// password is used for that one operation only and is
    /// never retained, logged, or persisted.
    pub(crate) fn show_archive_prompt(&mut self, pending: ArchivePending) {
        let archive = pending.archive_name(self.archive.session.as_ref());
        let detail = match &pending {
            ArchivePending::Open { .. } | ArchivePending::OpenFile { .. } => {
                crate::i18n::tf("archive.password_open", &[("name", &archive)])
            }
            ArchivePending::OpenEntry { name, .. } => crate::i18n::tf(
                "archive.password_entry",
                &[("name", name), ("archive", &archive)],
            ),
            ArchivePending::Extract { .. } | ArchivePending::ExtractFile { .. } => {
                crate::i18n::tf("archive.password_extract", &[("name", &archive)])
            }
        };
        self.menu = None;
        self.archive.prompt = Some(PasswordPrompt::new(
            pending,
            crate::i18n::t("archive.password_title"),
            detail,
        ));
        self.tab().status = crate::i18n::t("archive.password_status");
    }

    /// Build the open / open-entry job for `pending` and start
    /// it. `password`/`prompt` are set when this is a prompt
    /// retry; the first attempt passes neither and a
    /// password-required outcome raises the prompt.
    fn start_archive_open_pending(
        &mut self,
        pending: ArchivePending,
        password: Option<Vec<u8>>,
        prompt: Option<PasswordPrompt<ArchivePending>>,
    ) {
        let (title, detail, job) = match &pending {
            ArchivePending::OpenFile { path, display } => (
                crate::i18n::t("archive.opening_title"),
                display.clone(),
                ArchiveJob::Open {
                    path: path.clone(),
                    display: display.clone(),
                },
            ),
            ArchivePending::Open {
                path,
                display,
                data,
                ..
            } => (
                crate::i18n::t("archive.opening_title"),
                display.clone(),
                ArchiveJob::OpenBytes {
                    path: path.clone(),
                    display: display.clone(),
                    data: data.clone(),
                },
            ),
            ArchivePending::OpenEntry { index, name } => {
                let Some(session) = &self.archive.session else {
                    return;
                };
                let size = session.entries.get(*index).map(|e| e.size).unwrap_or(0);
                (
                    crate::i18n::t("archive.opening_entry_title"),
                    crate::i18n::tf(
                        "archive.open_entry_detail",
                        &[("name", name), ("archive", &session.display)],
                    ),
                    ArchiveJob::OpenEntry {
                        index: *index,
                        name: name.clone(),
                        size,
                        data: session.data.clone(),
                        rar_set: session.rar_set.clone(),
                    },
                )
            }
            _ => return,
        };
        self.start_archive_job(title, detail, job, password, Some(pending), prompt);
    }

    /// Enter / Unlock button: run the pending operation on the
    /// worker with the typed password exactly once. The prompt
    /// rides along in the job dialog so a wrong password
    /// restores it (error state, attempt count) instead of
    /// losing it; the password is moved into the job and
    /// scrubbed there after use.
    pub(crate) fn submit_archive_prompt(&mut self) {
        let Some(mut prompt) = self.archive.prompt.take() else {
            return;
        };
        let pending = prompt.action().clone();
        let password = prompt.take_password();
        match pending {
            ArchivePending::Extract { .. } | ArchivePending::ExtractFile { .. } => {
                self.start_archive_extract_pending(pending, Some(password), Some(prompt));
            }
            _ => {
                self.start_archive_open_pending(pending, Some(password), Some(prompt));
            }
        }
    }

    /// Esc / Cancel button: discard the typed password and
    /// say plainly what did not happen.
    pub(crate) fn cancel_archive_prompt(&mut self) {
        let Some(prompt) = self.archive.prompt.take() else {
            return;
        };
        let archive = prompt.action().archive_name(self.archive.session.as_ref());
        let msg = match prompt.cancel() {
            ArchivePending::Open { .. } | ArchivePending::OpenFile { .. } => {
                crate::i18n::tf("archive.password_cancelled_open", &[("name", &archive)])
            }
            ArchivePending::OpenEntry { name, .. } => {
                crate::i18n::tf("archive.password_cancelled_entry", &[("name", &name)])
            }
            ArchivePending::Extract { .. } | ArchivePending::ExtractFile { .. } => {
                crate::i18n::tf("archive.password_cancelled_extract", &[("name", &archive)])
            }
        };
        if let Some(s) = &mut self.archive.session {
            s.status = msg.clone();
        }
        self.tab().status = msg;
    }

    /// Modal prompt keyboard: Enter submits, Esc cancels,
    /// Backspace edits; everything else is swallowed so keys
    /// never reach the listing underneath.
    pub(crate) fn archive_prompt_key(&mut self, key: Key) -> bool {
        if self.archive.prompt.is_none() {
            return false;
        }
        match key {
            Key::Enter => self.submit_archive_prompt(),
            Key::Escape => self.cancel_archive_prompt(),
            Key::Backspace => {
                if let Some(prompt) = &mut self.archive.prompt {
                    prompt.backspace();
                }
            }
            _ => {}
        }
        true
    }

    /// Typed/pasted text goes only into the masked buffer.
    pub(crate) fn archive_prompt_text(&mut self, s: &str) -> bool {
        match &mut self.archive.prompt {
            Some(prompt) => {
                prompt.push_str(s);
                true
            }
            None => false,
        }
    }

    /// Prompt geometry: (dialog, field, unlock, cancel).
    /// Height grows by one line when an error is shown.
    pub(crate) fn archive_prompt_rects(
        w: f32,
        h: f32,
        has_error: bool,
    ) -> (Rect, Rect, Rect, Rect) {
        let bw = 520.0f32.min(w - 32.0);
        let bh = if has_error { 268.0 } else { 240.0 };
        let r = Rect::new((w - bw) / 2.0, (h - bh) / 2.0, bw, bh);
        let field = Rect::new(r.left() + 24.0, r.top() + 118.0, bw - 48.0, 38.0);
        let (cancel, unlock) = if crate::i18n::is_rtl() {
            (
                Rect::new(r.right() - 184.0, r.bottom() - 60.0, 160.0, 36.0),
                Rect::new(r.left() + 24.0, r.bottom() - 60.0, 160.0, 36.0),
            )
        } else {
            (
                Rect::new(r.left() + 24.0, r.bottom() - 60.0, 160.0, 36.0),
                Rect::new(r.right() - 184.0, r.bottom() - 60.0, 160.0, 36.0),
            )
        };
        (r, field, unlock, cancel)
    }

    /// Modal prompt clicks: Unlock submits, Cancel (or a click
    /// outside the dialog) cancels; clicks inside are swallowed.
    pub(crate) fn archive_prompt_click(&mut self, x: f32, y: f32, w: f32, h: f32) -> bool {
        let Some(prompt) = &self.archive.prompt else {
            return false;
        };
        let (r, _field, unlock, cancel) =
            Self::archive_prompt_rects(w, h, prompt.error().is_some());
        let pt = Point::new(x, y);
        if unlock.contains(pt) {
            self.submit_archive_prompt();
        } else if cancel.contains(pt) || !r.contains(pt) {
            self.cancel_archive_prompt();
        }
        true
    }

    pub(crate) fn draw_archive_prompt(&self, p: &mut Painter, text: &TextRenderer, w: f32, h: f32) {
        let Some(prompt) = &self.archive.prompt else {
            return;
        };
        let t = &self.theme;
        p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::from_argb_u32(0x6600_0000));
        let (r, field, unlock, cancel) = Self::archive_prompt_rects(w, h, prompt.error().is_some());
        p.shadow(
            r,
            8.0,
            Point::new(0.0, 12.0),
            32.0,
            Color::from_argb_u32(0x4000_0000),
        );
        p.rounded_rect(r, 8.0, t.dialog_surface());
        p.border(r, 8.0, 1.0, t.border);
        let rtl = crate::i18n::is_rtl();
        let draw_line = |p: &mut Painter, s: &str, y: f32, size: f32, color: Color| {
            let s = text.fit(s, size, r.width() - 48.0);
            let x = if rtl {
                r.right() - 24.0 - text.width(&s, size)
            } else {
                r.left() + 24.0
            };
            text.draw(p, &s, x, y, size, color);
        };
        draw_line(p, &prompt.title, r.top() + 42.0, 17.0, t.text);
        draw_line(p, &prompt.detail, r.top() + 70.0, 13.0, t.text_muted);
        draw_line(
            p,
            &crate::i18n::t("archive.password_hint"),
            r.top() + 92.0,
            12.5,
            t.text_muted,
        );
        // Masked field: bullets only, never the characters.
        p.rounded_rect(field, 6.0, t.control);
        p.border(field, 6.0, 2.0, t.accent);
        let masked = prompt.masked();
        if masked.is_empty() {
            let hint = crate::i18n::t("common.password");
            text.draw(
                p,
                &hint,
                field.left() + 12.0,
                field.center().y + 5.0,
                t.font_size,
                t.text_muted,
            );
        } else {
            // Show the tail when the bullets overflow the field.
            let shown: String = masked
                .chars()
                .skip(masked.chars().count().saturating_sub(40))
                .collect();
            text.draw(
                p,
                &text.fit(&shown, t.font_size, field.width() - 24.0),
                field.left() + 12.0,
                field.center().y + 5.0,
                t.font_size,
                t.text,
            );
        }
        if let Some(error) = prompt.error() {
            let line = if prompt.attempts() > 0 {
                format!(
                    "{error} ({})",
                    crate::i18n::tf(
                        "archive.password_attempt",
                        &[("count", &crate::i18n::fmt_int(prompt.attempts() as i64 + 1))],
                    )
                )
            } else {
                error.to_string()
            };
            draw_line(p, &line, field.bottom() + 26.0, 12.5, t.danger);
        }
        self.draw_segment(
            p,
            text,
            cancel,
            &format!("{} (Esc)", crate::i18n::t("dialog.cancel")),
            false,
        );
        p.rounded_rect(unlock, 6.0, t.accent);
        let label = crate::i18n::t("archive.password_unlock");
        let tw = text.width(&label, 13.0);
        text.draw(
            p,
            &label,
            unlock.left() + (unlock.width() - tw) / 2.0,
            unlock.center().y + 5.0,
            13.0,
            t.accent_text,
        );
    }

    /// Start (or resume editing) whole-archive search. The
    /// folder underneath (`dir`) does not move; clearing the
    /// search returns to it with its selection restored by
    /// refresh.
    pub(crate) fn archive_search_start(&mut self) {
        if let Some(s) = &mut self.archive.session {
            match &mut s.search {
                Some(search) => search.editing = true,
                None => {
                    s.search = Some(ArchiveSearch {
                        query: String::new(),
                        editing: true,
                        total: 0,
                    });
                }
            }
            s.status = s.search_status();
        }
    }

    /// Leave search mode, back to the folder underneath.
    pub(crate) fn archive_search_clear(&mut self) {
        if let Some(s) = &mut self.archive.session {
            if s.search.take().is_some() {
                s.refresh_rows();
                s.status = if s.skipped > 0 {
                    crate::i18n::tf(
                        "archive.unsafe_hidden",
                        &[("count", &crate::i18n::fmt_int(s.skipped as i64))],
                    )
                } else {
                    String::new()
                };
            }
        }
    }

    /// Typed text while the search query is being edited.
    /// Returns true when consumed. Control characters never
    /// enter the query; length is bounded so a paste cannot
    /// make every keystroke re-rank an unbounded query.
    pub(crate) fn archive_search_text(&mut self, text: &str) -> bool {
        let Some(s) = &mut self.archive.session else {
            return false;
        };
        let Some(search) = &mut s.search else {
            return false;
        };
        if !search.editing {
            return false;
        }
        let mut changed = false;
        for c in text.chars() {
            if !c.is_control() && search.query.chars().count() < 256 {
                search.query.push(c);
                changed = true;
            }
        }
        if changed {
            s.refresh_rows();
            s.status = s.search_status();
        }
        true
    }

    /// Navigate to the folder containing row `idx` and select
    /// the row there (the search-result "where is this" path;
    /// also works from a plain listing).
    pub(crate) fn archive_go_parent(&mut self, idx: usize) {
        let Some(row) = self
            .archive
            .session
            .as_ref()
            .and_then(|s| s.rows.get(idx).cloned())
        else {
            return;
        };
        if let Some(s) = &mut self.archive.session {
            s.search = None;
            s.dir = row
                .full
                .rsplit_once('/')
                .map(|(parent, _)| parent.to_string())
                .unwrap_or_default();
            s.refresh_rows();
            s.selected = HashSet::from([row.full.clone()]);
            s.anchor = s.rows.iter().position(|r| r.full == row.full);
            s.status = String::new();
        }
    }

    pub(crate) fn archive_open_row(&mut self, idx: usize) {
        let Some(session) = &self.archive.session else {
            return;
        };
        let Some(row) = session.rows.get(idx).cloned() else {
            return;
        };
        if row.is_dir {
            if let Some(s) = &mut self.archive.session {
                s.search = None;
                s.dir = row.full.clone();
                s.selected.clear();
                s.refresh_rows();
                // Status bar shows the count; only flag skipped rows.
                s.status = if s.skipped > 0 {
                    crate::i18n::tf(
                        "archive.unsafe_hidden",
                        &[("count", &crate::i18n::fmt_int(s.skipped as i64))],
                    )
                } else {
                    String::new()
                };
            }
            return;
        }
        let Some(index) = row.index else {
            return;
        };
        if self.archive.job.is_some() {
            self.tab().status = crate::i18n::t("archive.already_running");
            return;
        }
        // Decode on the worker; completion hands the entry to
        // the OS handler / nested-archive open, and an encrypted
        // entry raises the password prompt from the typed
        // outcome (retry through the worker, like extract).
        self.start_archive_open_pending(
            ArchivePending::OpenEntry {
                index,
                name: row.name.clone(),
            },
            None,
            None,
        );
    }

    /// Hand a decrypted/read entry to the OS handler via a temp
    /// copy, or open it as a nested archive (which may itself
    /// raise the password prompt).
    fn finish_open_entry(&mut self, name: &str, bytes: Vec<u8>) {
        if is_archive_name(name) {
            if archive_format_label(&bytes).is_some() {
                // Nested archive: listing decode on the worker
                // (the temp copy is written there); an encrypted
                // header raises the prompt from the typed
                // outcome and retries with the same bytes.
                let temp = std::env::temp_dir().join("crabbyfiles-archive").join(name);
                self.start_archive_open_pending(
                    ArchivePending::Open {
                        path: temp,
                        display: name.to_string(),
                        data: Arc::from(bytes),
                    },
                    None,
                    None,
                );
                return;
            }
        }
        // Otherwise extract to temp and hand to the OS handler.
        let dir = std::env::temp_dir().join("crabbyfiles-archive");
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join(name);
        match std::fs::write(&path, &bytes) {
            Ok(()) => {
                if let Some(s) = &mut self.archive.session {
                    s.status = crate::i18n::tf(
                        "archive.extracted_temp",
                        &[
                            ("name", name),
                            ("size", &crate::i18n::fmt_size(bytes.len() as u64)),
                        ],
                    );
                }
                let _ = platform::shell::open_path(&path);
            }
            Err(e) => {
                if let Some(s) = &mut self.archive.session {
                    s.status = crate::i18n::tf("common.save_failed", &[("error", &e.to_string())]);
                }
            }
        }
    }

    fn archive_up(&mut self) {
        if self
            .archive
            .session
            .as_ref()
            .is_some_and(|s| s.search.is_some())
        {
            self.archive_search_clear();
            return;
        }
        let parent = self.archive.session.as_ref().and_then(|s| s.parent_dir());
        match parent {
            Some(parent) => {
                if let Some(s) = &mut self.archive.session {
                    let child = s.dir.clone();
                    s.dir = parent;
                    s.refresh_rows();
                    s.selected = HashSet::from([child]);
                    s.status = String::new(); // status bar shows the count
                }
            }
            None => self.archive_close(),
        }
    }

    /// Extract from the open session. `all` ignores the selection;
    /// `to_folder` extracts into a new folder named after the
    /// archive instead of beside it. Runs as a worker job behind
    /// the progress dialog; encrypted content raises the
    /// password prompt with the destination already fixed.
    pub(crate) fn archive_extract(&mut self, all: bool, to_folder: bool) {
        if self.archive.job.is_some() {
            self.tab().status = crate::i18n::t("archive.already_running");
            return;
        }
        let Some(session) = &self.archive.session else {
            return;
        };
        if !all && session.selected.is_empty() {
            if let Some(s) = &mut self.archive.session {
                s.status = crate::i18n::t("archive.select_extract");
            }
            return;
        }
        let base = session
            .path
            .parent()
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| self.tab_ref().current.clone());
        let dest = if to_folder {
            unique_path(&base, &archive_stem(&session.display), "")
        } else {
            base
        };
        self.start_archive_extract_pending(ArchivePending::Extract { all, dest }, None, None);
    }

    /// Extract a local archive file (context menu / palette)
    /// without opening it first, as a worker job. Encrypted
    /// content raises the password prompt with the destination
    /// already fixed.
    pub(crate) fn extract_archive_file(&mut self, path: &Path, to_folder: bool) {
        if self.archive.job.is_some() {
            self.tab().status = crate::i18n::t("archive.already_running");
            return;
        }
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let base = path
            .parent()
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| self.tab_ref().current.clone());
        let dest = if to_folder {
            unique_path(&base, &archive_stem(&name), "")
        } else {
            base
        };
        self.start_archive_extract_pending(
            ArchivePending::ExtractFile {
                path: path.to_path_buf(),
                dest,
            },
            None,
            None,
        );
    }

    /// Build the extract job for `pending` and start it.
    /// `password`/`prompt` are set when this is a prompt retry.
    fn start_archive_extract_pending(
        &mut self,
        pending: ArchivePending,
        password: Option<Vec<u8>>,
        prompt: Option<PasswordPrompt<ArchivePending>>,
    ) {
        let (job, detail) = match &pending {
            ArchivePending::Extract { all, dest } => {
                let Some(session) = &self.archive.session else {
                    return;
                };
                let detail = crate::i18n::tf(
                    "archive.job_detail",
                    &[
                        ("name", &session.display),
                        ("dest", &dest.display().to_string()),
                    ],
                );
                (
                    ArchiveJob::ExtractSession {
                        all: *all,
                        dest: dest.clone(),
                        data: session.data.clone(),
                        entries: session.entries.clone(),
                        // Search results span folders: extract
                        // from the archive root so each result
                        // keeps its full in-archive path instead
                        // of being flattened or dropped for not
                        // living under the folder underneath.
                        dir: if session.search.is_some() {
                            String::new()
                        } else {
                            session.dir.clone()
                        },
                        selected: session.selected.clone(),
                        rar_set: session.rar_set.clone(),
                    },
                    detail,
                )
            }
            ArchivePending::ExtractFile { path, dest } => {
                let name = path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default();
                let detail = crate::i18n::tf(
                    "archive.job_detail",
                    &[("name", &name), ("dest", &dest.display().to_string())],
                );
                (
                    ArchiveJob::ExtractFile {
                        path: path.clone(),
                        dest: dest.clone(),
                    },
                    detail,
                )
            }
            _ => return,
        };
        self.start_archive_job(
            crate::i18n::t("archive.extracting_title"),
            detail,
            job,
            password,
            Some(pending),
            prompt,
        );
    }

    /// Compress the current local selection to ZIP, TAR.GZ, or
    /// 7Z beside the selection, as a worker job.
    pub(crate) fn compress_selected(&mut self, format: CompressFormat) {
        if self.archive.job.is_some() {
            self.tab().status = crate::i18n::t("archive.already_running");
            return;
        }
        let selected = self.selected_entries();
        if selected.is_empty() {
            self.tab().status = crate::i18n::t("archive.select_compress");
            return;
        }
        let paths: Vec<PathBuf> = selected.iter().map(|e| e.path.clone()).collect();
        let stem = if selected.len() == 1 {
            archive_stem(&selected[0].name)
        } else {
            crate::i18n::t("archive.default_name")
        };
        let dir = self.tab_ref().current.clone();
        let dest = unique_path(&dir, &stem, format.extension());
        let detail = crate::i18n::tf(
            "archive.compress_detail",
            &[
                ("count", &crate::i18n::fmt_int(paths.len() as i64)),
                (
                    "name",
                    &dest
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default(),
                ),
            ],
        );
        self.start_archive_job(
            crate::i18n::t("archive.compressing_title"),
            detail,
            ArchiveJob::Compress {
                paths,
                dest,
                format,
            },
            None,
            None,
            None,
        );
    }

    /// Spawn `job` on the archive worker and show the modal
    /// progress dialog. A spawn failure is reported in the
    /// status bar (and the prompt, if any, is restored).
    fn start_archive_job(
        &mut self,
        title: String,
        detail: String,
        job: ArchiveJob,
        password: Option<Vec<u8>>,
        pending: Option<ArchivePending>,
        prompt: Option<PasswordPrompt<ArchivePending>>,
    ) {
        if self.archive.job.is_some() {
            self.tab().status = crate::i18n::t("archive.already_running");
            if let Some(prompt) = prompt {
                self.archive.prompt = Some(prompt);
            }
            return;
        }
        let kind = job.kind();
        let session_status = matches!(
            job,
            ArchiveJob::ExtractSession { .. } | ArchiveJob::OpenEntry { .. }
        );
        let spawned = spawn_job(
            "crabby-archive",
            move |progress| job.run(password, progress),
            move || ArchiveOutcome {
                result: Err(ArchiveFailure::Message(crate::i18n::t(
                    "tools.worker_failed",
                ))),
                session_status,
            },
        );
        match spawned {
            Ok(worker) => {
                self.menu = None;
                self.archive.job = Some(ArchiveJobDlg {
                    title,
                    detail,
                    worker,
                    kind,
                    pending,
                    prompt,
                });
            }
            Err(e) => {
                if let Some(prompt) = prompt {
                    self.archive.prompt = Some(prompt);
                }
                self.tab().status = crate::i18n::tf("tools.failed", &[("error", &e.to_string())]);
            }
        }
    }

    /// Request cancellation of the running archive job
    /// (Esc / Cancel button). The worker stops between
    /// entries; the dialog stays until it reports.
    pub(crate) fn cancel_archive_job(&mut self) {
        if let Some(dlg) = &mut self.archive.job {
            dlg.worker.request_cancel();
        }
    }

    /// UI-tick entry point (beside `poll_file_tools` in the
    /// main loop): drain worker progress and apply the outcome
    /// when the job finishes. Returns true when a redraw is due.
    pub(crate) fn poll_archive_job(&mut self) -> bool {
        let Some(dlg) = &mut self.archive.job else {
            return false;
        };
        let outcome = match dlg.worker.poll() {
            JobPoll::Running { redraw } => return redraw,
            JobPoll::Done(outcome) => outcome,
            JobPoll::Disconnected => ArchiveOutcome {
                result: Err(ArchiveFailure::Message(crate::i18n::t(
                    "tools.worker_failed",
                ))),
                session_status: dlg.pending.as_ref().is_some_and(|p| {
                    matches!(
                        p,
                        ArchivePending::Extract { .. } | ArchivePending::OpenEntry { .. }
                    )
                }),
            },
        };
        let dlg = self.archive.job.take().expect("job present");
        self.apply_archive_outcome(dlg, outcome);
        true
    }

    /// Block until the running archive job lands (render scenes
    /// and startup debug hooks only; the interactive loop polls
    /// instead). Bounded so a stuck worker cannot hang a scene.
    pub(crate) fn wait_archive_job(&mut self) {
        let started = Instant::now();
        while self.archive.job.is_some() && started.elapsed() < Duration::from_secs(15) {
            self.poll_archive_job();
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn apply_archive_outcome(&mut self, dlg: ArchiveJobDlg, outcome: ArchiveOutcome) {
        let session_status = outcome.session_status;
        match outcome.result {
            Ok(success) => {
                if let Some(opened) = success.opened {
                    self.open_archive_session(
                        opened.path,
                        opened.display,
                        opened.format,
                        opened.data,
                        opened.entries,
                        opened.rar_set,
                        opened.header_encrypted,
                    );
                    return;
                }
                if let Some((name, bytes)) = success.entry {
                    self.finish_open_entry(&name, bytes);
                    return;
                }
                if session_status || success.session_status {
                    if let Some(s) = &mut self.archive.session {
                        s.status = success.status.clone();
                    }
                }
                self.reload();
                if !success.select.is_empty() {
                    self.tab().selected = success.select.into_iter().collect();
                }
                self.tab().status = success.status;
            }
            Err(ArchiveFailure::Cancelled { written, dest }) => {
                let msg = match dlg.kind {
                    ArchiveJobKind::Compress => crate::i18n::t("archive.cancelled_compress"),
                    ArchiveJobKind::Extract => crate::i18n::tf(
                        "archive.cancelled_extract",
                        &[
                            ("count", &crate::i18n::fmt_int(written as i64)),
                            ("path", &dest.display().to_string()),
                        ],
                    ),
                    ArchiveJobKind::Open => {
                        crate::i18n::tf("archive.cancelled_open", &[("name", &dlg.detail)])
                    }
                    ArchiveJobKind::OpenEntry => {
                        crate::i18n::tf("archive.cancelled_entry", &[("detail", &dlg.detail)])
                    }
                };
                if session_status {
                    if let Some(s) = &mut self.archive.session {
                        s.status = msg.clone();
                    }
                }
                if matches!(dlg.kind, ArchiveJobKind::Compress | ArchiveJobKind::Extract) {
                    // Partial output stays; the listing must match disk.
                    self.reload();
                }
                self.tab().status = msg;
            }
            Err(ArchiveFailure::PasswordRequired) => {
                // Nothing was written; prompt with the same
                // destination fixed in the pending operation.
                if let Some(pending) = dlg.pending {
                    self.show_archive_prompt(pending);
                }
            }
            Err(ArchiveFailure::WrongPassword) => match dlg.prompt {
                Some(mut prompt) => {
                    let attempts = prompt.reject(crate::i18n::t("archive.password_wrong"));
                    self.archive.prompt = Some(prompt);
                    self.tab().status = crate::i18n::tf(
                        "archive.password_rejected",
                        &[("count", &crate::i18n::fmt_int(attempts as i64))],
                    );
                }
                None => {
                    if let Some(pending) = dlg.pending {
                        self.show_archive_prompt(pending);
                    }
                }
            },
            Err(ArchiveFailure::Message(msg)) => {
                if session_status {
                    if let Some(s) = &mut self.archive.session {
                        s.status = msg.clone();
                    }
                }
                if matches!(dlg.kind, ArchiveJobKind::Compress | ArchiveJobKind::Extract) {
                    self.reload();
                }
                self.tab().status = msg;
            }
        }
    }

    /// Progress-dialog geometry: (dialog, cancel button).
    pub(crate) fn archive_job_rects(w: f32, h: f32) -> (Rect, Rect) {
        let bw = 520.0f32.min(w - 32.0);
        let bh = 248.0;
        let r = Rect::new((w - bw) / 2.0, (h - bh) / 2.0, bw, bh);
        let cancel = Rect::new(r.right() - 184.0, r.bottom() - 60.0, 160.0, 36.0);
        (r, cancel)
    }

    /// Modal job keyboard: Esc cancels; everything else is
    /// swallowed so keys never reach the listing underneath.
    pub(crate) fn archive_job_key(&mut self, key: Key) -> bool {
        if self.archive.job.is_none() {
            return false;
        }
        if key == Key::Escape {
            self.cancel_archive_job();
        }
        true
    }

    /// Modal job clicks: Cancel requests cancellation; clicks
    /// anywhere else (including outside) are swallowed — the
    /// dialog cannot be dismissed out from under its worker.
    pub(crate) fn archive_job_click(&mut self, x: f32, y: f32, w: f32, h: f32) -> bool {
        if self.archive.job.is_none() {
            return false;
        }
        let (_r, cancel) = Self::archive_job_rects(w, h);
        if cancel.contains(Point::new(x, y)) {
            self.cancel_archive_job();
        }
        true
    }

    /// Typed/pasted text is swallowed while the job dialog is
    /// modal (it must not reach search, rename, or type-ahead).
    pub(crate) fn archive_job_text(&mut self) -> bool {
        self.archive.job.is_some()
    }

    pub(crate) fn draw_archive_job(&self, p: &mut Painter, text: &TextRenderer, w: f32, h: f32) {
        let Some(dlg) = &self.archive.job else {
            return;
        };
        let t = &self.theme;
        p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::from_argb_u32(0x6600_0000));
        let (r, cancel) = Self::archive_job_rects(w, h);
        p.shadow(
            r,
            8.0,
            Point::new(0.0, 12.0),
            32.0,
            Color::from_argb_u32(0x4000_0000),
        );
        p.rounded_rect(r, 8.0, t.dialog_surface());
        p.border(r, 8.0, 1.0, t.border);
        let rtl = crate::i18n::is_rtl();
        let draw_line = |p: &mut Painter, s: &str, y: f32, size: f32, color: Color| {
            let s = text.fit(s, size, r.width() - 48.0);
            let x = if rtl {
                r.right() - 24.0 - text.width(&s, size)
            } else {
                r.left() + 24.0
            };
            text.draw(p, &s, x, y, size, color);
        };
        draw_line(p, &dlg.title, r.top() + 42.0, 17.0, t.text);
        draw_line(p, &dlg.detail, r.top() + 70.0, 13.0, t.text_muted);
        let hint = match dlg.kind {
            ArchiveJobKind::Compress | ArchiveJobKind::Extract => {
                crate::i18n::t("archive.job_hint")
            }
            ArchiveJobKind::Open | ArchiveJobKind::OpenEntry => crate::i18n::t("archive.open_hint"),
        };
        let (hint1, hint2) = wrap_two_lines(text, &hint, 12.5, r.width() - 48.0);
        draw_line(p, &hint1, r.top() + 92.0, 12.5, t.text_muted);
        if !hint2.is_empty() {
            draw_line(p, &hint2, r.top() + 112.0, 12.5, t.text_muted);
        }
        let bar = Rect::new(r.left() + 24.0, r.top() + 140.0, r.width() - 48.0, 10.0);
        draw_job_progress(
            p,
            text,
            t,
            bar,
            dlg.worker.done,
            dlg.worker.total,
            ProgressUnit::Bytes,
            dlg.worker.started,
            dlg.worker.cancelling,
            t.accent,
        );
        let label = if dlg.worker.cancelling {
            crate::i18n::t("tools.cancelling_plain")
        } else {
            format!("{} (Esc)", crate::i18n::t("dialog.cancel"))
        };
        self.draw_segment(p, text, cancel, &label, false);
    }

    // ---- input -------------------------------------------------------------
    /// Some(quit) if the archive listing consumed the key.
    pub(crate) fn archive_key(&mut self, key: Key, mods: Modifiers) -> Option<bool> {
        if self.archive.session.is_none() || self.focus != Focus::None {
            return None;
        }
        // While the search query is being edited, editing keys
        // belong to the query; navigation/open/extract below
        // still work on the live results.
        let editing = self
            .archive
            .session
            .as_ref()
            .and_then(|s| s.search.as_ref())
            .is_some_and(|search| search.editing);
        if editing {
            match key {
                Key::Backspace => {
                    if let Some(s) = &mut self.archive.session {
                        if let Some(search) = &mut s.search {
                            search.query.pop();
                        }
                        s.refresh_rows();
                        s.status = s.search_status();
                    }
                    return Some(false);
                }
                Key::Delete => {
                    if let Some(s) = &mut self.archive.session {
                        if let Some(search) = &mut s.search {
                            search.query.clear();
                        }
                        s.refresh_rows();
                        s.status = s.search_status();
                    }
                    return Some(false);
                }
                Key::Enter => {
                    // Stop editing and land on the first result;
                    // a second Enter opens it.
                    if let Some(s) = &mut self.archive.session {
                        if let Some(search) = &mut s.search {
                            search.editing = false;
                        }
                        if let Some(first) = s.rows.first() {
                            s.selected = HashSet::from([first.full.clone()]);
                            s.anchor = Some(0);
                        }
                        s.status = s.search_status();
                    }
                    return Some(false);
                }
                Key::Escape => {
                    self.archive_search_clear();
                    return Some(false);
                }
                _ => {}
            }
        }
        match key {
            Key::Up | Key::Down => {
                if let Some(s) = &mut self.archive.session {
                    if !s.rows.is_empty() {
                        let cur = s.anchor.unwrap_or(0) as isize;
                        let next = if key == Key::Down { cur + 1 } else { cur - 1 };
                        let next = next.clamp(0, s.rows.len() as isize - 1) as usize;
                        if mods.shift {
                            let anchor = s.anchor.unwrap_or(next);
                            let (lo, hi) = (anchor.min(next), anchor.max(next));
                            s.selected = s.rows[lo..=hi].iter().map(|r| r.full.clone()).collect();
                        } else {
                            s.selected = HashSet::from([s.rows[next].full.clone()]);
                            s.anchor = Some(next);
                        }
                    }
                }
                Some(false)
            }
            Key::Enter => {
                let idx = self.archive.session.as_ref().and_then(|s| {
                    s.anchor
                        .or_else(|| s.rows.iter().position(|r| s.selected.contains(&r.full)))
                });
                if let Some(idx) = idx {
                    self.archive_open_row(idx);
                }
                Some(false)
            }
            Key::Backspace => {
                self.archive_up();
                Some(false)
            }
            Key::Escape => {
                // Esc leaves search results first; only a plain
                // listing Esc closes the archive.
                if self
                    .archive
                    .session
                    .as_ref()
                    .is_some_and(|s| s.search.is_some())
                {
                    self.archive_search_clear();
                } else {
                    self.archive_close();
                }
                Some(false)
            }
            Key::F(5) => {
                // Re-read the archive from disk (it may have changed).
                if let Some(path) = self.archive.session.as_ref().map(|s| s.path.clone()) {
                    let dir = self
                        .archive
                        .session
                        .as_ref()
                        .map(|s| s.dir.clone())
                        .unwrap_or_default();
                    if self.try_open_archive(&path) {
                        if let Some(s) = &mut self.archive.session {
                            // Keep the virtual folder if it still exists.
                            let probe = rows_for(&s.entries, &dir);
                            if dir.is_empty() || !probe.is_empty() {
                                s.dir = dir;
                                s.refresh_rows();
                            }
                            s.status = crate::i18n::t("common.refreshed");
                        }
                    }
                }
                Some(false)
            }
            Key::Char('a' | 'A') if mods.primary() => {
                if let Some(s) = &mut self.archive.session {
                    s.selected = s.rows.iter().map(|r| r.full.clone()).collect();
                }
                Some(false)
            }
            Key::Char('e' | 'E') if mods.primary() => {
                self.archive_extract(mods.shift, false);
                Some(false)
            }
            Key::Char('f' | 'F') if mods.primary() => {
                self.archive_search_start();
                Some(false)
            }
            _ => None,
        }
    }

    fn archive_select_click(&mut self, idx: usize, mods: Modifiers) {
        let Some(s) = &mut self.archive.session else {
            return;
        };
        let Some(row) = s.rows.get(idx).cloned() else {
            return;
        };
        if mods.shift {
            let anchor = s.anchor.unwrap_or(idx);
            let (lo, hi) = (anchor.min(idx), anchor.max(idx));
            if !mods.primary() {
                s.selected.clear();
            }
            let fulls: Vec<String> = s.rows[lo..=hi].iter().map(|r| r.full.clone()).collect();
            s.selected.extend(fulls);
        } else if mods.primary() {
            if !s.selected.remove(&row.full) {
                s.selected.insert(row.full.clone());
            }
            s.anchor = Some(idx);
        } else {
            s.selected = HashSet::from([row.full.clone()]);
            s.anchor = Some(idx);
        }
    }

    /// Content-area click while an archive is open.
    pub(crate) fn archive_click(
        &mut self,
        x: f32,
        y: f32,
        button: MouseButton,
        mods: Modifiers,
        w: f32,
        h: f32,
        text: &TextRenderer,
    ) -> bool {
        if self.archive.session.is_none()
            || x < self.content_left(w)
            || x >= self.content_right(w)
            || y < content_top()
        {
            return false;
        }
        let row_h = self.row_h();
        let top = content_top();
        let scroll = self
            .archive
            .session
            .as_ref()
            .map(|s| s.scroll)
            .unwrap_or(0.0);
        let idx = ((y - top + scroll) / row_h).floor();
        let row = if idx >= 0.0 {
            self.archive
                .session
                .as_ref()
                .and_then(|s| s.rows.get(idx as usize).cloned())
        } else {
            None
        };
        match (button, row) {
            (MouseButton::Right, Some(row)) => {
                let already = self
                    .archive
                    .session
                    .as_ref()
                    .map(|s| s.selected.contains(&row.full))
                    .unwrap_or(false);
                if !already {
                    self.archive_select_click(idx as usize, Modifiers::NONE);
                }
                self.open_archive_menu(x, y, w, h, text, true);
            }
            (MouseButton::Right, None) => {
                self.open_archive_menu(x, y, w, h, text, false);
            }
            (MouseButton::Left, Some(row)) => {
                self.archive_select_click(idx as usize, mods);
                let key = PathBuf::from(format!(
                    "archive://{}/{}",
                    self.archive
                        .session
                        .as_ref()
                        .map(|s| s.display.clone())
                        .unwrap_or_default(),
                    row.full
                ));
                let now = Instant::now();
                let double = register_click(&mut self.last_click, key, now);
                if (double || self.settings.single_click) && !mods.primary() && !mods.shift {
                    self.archive_open_row(idx as usize);
                }
            }
            (MouseButton::Left, None) => {
                if !mods.primary() && !mods.shift {
                    if let Some(s) = &mut self.archive.session {
                        s.selected.clear();
                        s.anchor = None;
                    }
                }
            }
            _ => {}
        }
        true
    }

    pub(crate) fn archive_wheel(&mut self, delta_y: f32) -> bool {
        let row_h = self.row_h();
        if let Some(s) = &mut self.archive.session {
            let max = (s.rows.len() as f32 * row_h).max(0.0);
            s.scroll = (s.scroll + delta_y * 3.0).clamp(0.0, max);
            return true;
        }
        false
    }

    fn open_archive_menu(
        &mut self,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        text: &TextRenderer,
        on_row: bool,
    ) {
        let item = |id: &'static str, label: String, shortcut: &str| {
            let mut it = MenuItem::new(id, label.as_str()).shortcut(shortcut);
            if let Some(icon) = crate::menu_icon_for(id) {
                it = it.icon(icon);
            }
            MenuEntry::Item(it)
        };
        let stem = self
            .archive
            .session
            .as_ref()
            .map(|s| archive_stem(&s.display))
            .unwrap_or_default();
        let mut entries = Vec::new();
        let searching = self
            .archive
            .session
            .as_ref()
            .is_some_and(|s| s.search.is_some());
        if on_row {
            entries.push(item("arc-open", crate::i18n::t("common.open"), "Enter"));
            entries.push(item(
                "arc-go-parent",
                crate::i18n::t("archive.go_parent"),
                "",
            ));
            entries.push(MenuEntry::header(crate::i18n::t("archive.menu_extract")));
            entries.push(item(
                "arc-extract",
                crate::i18n::t("archive.extract_selected_here"),
                "Ctrl+E",
            ));
            entries.push(MenuEntry::Item(
                MenuItem::new(
                    "arc-extract-folder",
                    crate::i18n::tf("archive.extract_selected_to", &[("name", &stem)]),
                )
                .icon(ui::MenuIcon::Extract),
            ));
            entries.push(MenuEntry::header(crate::i18n::t("common.archive")));
        }
        entries.push(item(
            "arc-extract-all",
            crate::i18n::t("archive.extract_all_here"),
            "Ctrl+Shift+E",
        ));
        entries.push(MenuEntry::Item(
            MenuItem::new(
                "arc-extract-all-folder",
                crate::i18n::tf("archive.extract_all_to", &[("name", &stem)]),
            )
            .icon(ui::MenuIcon::Extract),
        ));
        entries.push(MenuEntry::Separator);
        entries.push(item(
            "arc-search",
            crate::i18n::t("archive.search"),
            "Ctrl+F",
        ));
        if searching {
            entries.push(item(
                "arc-search-clear",
                crate::i18n::t("archive.search_clear"),
                "Esc",
            ));
        }
        entries.push(item("arc-up", crate::i18n::t("archive.up"), "Backspace"));
        entries.push(item("arc-close", crate::i18n::t("archive.close"), "Esc"));
        let mut menu = ContextMenu::new(entries);
        menu.set_reduced_motion(self.settings.reduce_motion);
        menu.open_at(
            Point::new(x, y),
            Rect::new(0.0, 0.0, w, h),
            text,
            self.theme.font_size,
        );
        self.menu = Some(menu);
    }

    /// Header line shown above the virtual listing.
    pub(crate) fn archive_header_label(&self) -> Option<String> {
        self.archive.session.as_ref().map(|s| {
            let mut label = match &s.search {
                Some(search) => crate::i18n::tf(
                    "archive.search_header",
                    &[
                        ("name", &s.display),
                        ("query", &search.query),
                        ("count", &crate::i18n::fmt_int(search.total as i64)),
                    ],
                ),
                None => crate::i18n::tf("archive.header", &[("name", &s.display), ("dir", &s.dir)]),
            };
            if s.header_encrypted || s.entries.iter().any(|e| e.encrypted) {
                label.push_str(&format!(" · {}", crate::i18n::t("common.password")));
            }
            label
        })
    }

    // ---- drawing -------------------------------------------------------------
    pub(crate) fn draw_archive_listing(
        &self,
        p: &mut Painter,
        text: &TextRenderer,
        right: f32,
        top: f32,
        content_h: f32,
    ) {
        let Some(s) = &self.archive.session else {
            return;
        };
        let t = &self.theme;
        let list_x = self.content_left(self.win_w);
        let list_w = right - list_x;
        if s.rows.is_empty() {
            let msg = if s.search.is_some() {
                crate::i18n::t("archive.search_no_results")
            } else {
                crate::i18n::t("common.empty_folder")
            };
            text.draw(
                p,
                &msg,
                list_x + (list_w - text.width(&msg, 14.0)) / 2.0,
                top + 64.0,
                14.0,
                t.text_muted,
            );
            return;
        }
        let row_h = self.row_h();
        let first = (s.scroll / row_h).floor().max(0.0) as usize;
        let visible = (content_h / row_h).ceil() as usize + 1;
        for i in first..(first + visible).min(s.rows.len()) {
            let row = &s.rows[i];
            let y = top + i as f32 * row_h - s.scroll;
            if s.selected.contains(&row.full) {
                p.rounded_rect(
                    Rect::new(list_x + 10.0, y + 2.0, list_w - 20.0, row_h - 4.0),
                    8.0,
                    t.surface_selected,
                );
            }
            let icon_r = Rect::new(list_x + 18.0, y + (row_h - 22.0) / 2.0, 22.0, 22.0);
            if row.is_dir {
                p.rounded_rect(
                    Rect::new(icon_r.left() + 1.0, icon_r.top() + 5.0, 9.0, 5.0),
                    2.0,
                    Color::rgb(217, 164, 32),
                );
                p.rounded_rect(
                    Rect::new(icon_r.left() + 1.0, icon_r.top() + 7.0, 20.0, 13.0),
                    3.0,
                    Color::rgb(217, 164, 32),
                );
                p.rounded_rect(
                    Rect::new(icon_r.left() + 1.0, icon_r.top() + 10.0, 20.0, 10.0),
                    3.0,
                    Color::rgb(245, 197, 66),
                );
            } else {
                p.rounded_rect(icon_r, 5.0, t.accent.with_alpha(46));
            }
            // Search results span folders, so the row shows
            // its full in-archive path; a plain listing row
            // already sits in its folder and shows the name.
            let label = if s.search.is_some() {
                row.full.clone()
            } else if row.is_dir && row.count > 1 {
                crate::i18n::tf(
                    "archive.row_items",
                    &[
                        ("name", &row.name),
                        ("count", &crate::i18n::fmt_int(row.count as i64)),
                    ],
                )
            } else {
                row.name.clone()
            };
            text.draw(
                p,
                &text.fit(&label, t.font_size, (list_w * 0.44 - 74.0).max(40.0)),
                list_x + 58.0,
                y + row_h / 2.0 + 5.0,
                t.font_size,
                t.text,
            );
            text.draw(
                p,
                &text.fit(
                    &row.kind_label(),
                    13.0,
                    (right - 380.0 - (list_x + list_w * 0.44) - 16.0).max(24.0),
                ),
                list_x + list_w * 0.44,
                y + row_h / 2.0 + 5.0,
                13.0,
                t.text_muted,
            );
            let size = format_size(row.size);
            text.draw(
                p,
                &size,
                right - 380.0,
                y + row_h / 2.0 + 5.0,
                13.0,
                t.text_muted,
            );
            if let Some(modified) = row.modified_unix {
                if modified > 0 {
                    text.draw(
                        p,
                        &crabby_core::entry::format_date(modified),
                        right - 280.0,
                        y + row_h / 2.0 + 5.0,
                        13.0,
                        t.text_muted,
                    );
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(name: &str, size: u64, is_dir: bool) -> ArchiveEntry {
        ArchiveEntry {
            name: name.to_string(),
            size,
            is_dir,
            modified_unix: Some(1_700_000_000),
            mode: None,
            encrypted: false,
            decryptable: false,
        }
    }

    fn tempdir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "crabby-archive-ui-test-{}-{}",
            std::process::id(),
            tag
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn archive_names_and_stems() {
        assert!(is_archive_name("a.ZIP"));
        assert!(is_archive_name("a.tar.gz"));
        assert!(is_archive_name("a.tgz"));
        assert!(is_archive_name("a.7z"));
        assert!(is_archive_name("a.zst"));
        assert!(is_archive_name("disc.iso"));
        assert!(is_archive_name("initrd.cpio"));
        assert!(is_archive_name("pkg.deb"));
        assert!(is_archive_name("libfoo.a"));
        assert_eq!(archive_stem("disc.iso"), "disc");
        assert!(!is_archive_name("a.txt"));
        assert!(!is_archive_name("zip"));
        assert_eq!(archive_stem("photos.tar.gz"), "photos");
        assert_eq!(archive_stem("photos.TAR.XZ"), "photos");
        assert_eq!(archive_stem("a.b.zip"), "a.b");
        assert!(is_archive_name("movie.part2.rar"));
        assert!(is_archive_name("old.r00"));
        assert!(!is_archive_name("old.r0"));
        assert_eq!(archive_stem("movie.part2.rar"), "movie");
        assert_eq!(archive_stem("old.r00"), "old");
        assert_eq!(archive_stem("backup.tgz"), "backup");
        assert_eq!(archive_stem("noext"), "noext");
        // Cabinet / LZ4 / container formats core can list.
        for name in [
            "setup.cab",
            "backup.tar.lz4",
            "notes.lz4",
            "disc.iso",
            "pkg.deb",
            "initrd.cpio",
            "lib.ar",
        ] {
            assert!(is_archive_name(name), "{name}");
        }
        assert_eq!(archive_stem("backup.tar.lz4"), "backup");
        assert_eq!(archive_stem("setup.cab"), "setup");
        assert_eq!(archive_format_label(b"MSCF...."), Some("CAB"));
        assert_eq!(archive_format_label(&[0x04, 0x22, 0x4D, 0x18]), Some("LZ4"));
        assert_eq!(archive_format_label(b"plain text"), None);
        let mut deb = b"!<arch>\ndebian-binary/  ".to_vec();
        deb.resize(8 + 60, b' ');
        assert_eq!(archive_format_label(&deb), Some("DEB"));
    }

    #[test]
    fn normalize_rejects_unsafe() {
        assert_eq!(normalize_entry_name("a/b.txt").as_deref(), Some("a/b.txt"));
        assert_eq!(normalize_entry_name("./a//b/").as_deref(), Some("a/b"));
        assert_eq!(normalize_entry_name("a\\b.txt").as_deref(), Some("a/b.txt"));
        assert_eq!(normalize_entry_name("../evil"), None);
        assert_eq!(normalize_entry_name("a/../../evil"), None);
        assert_eq!(normalize_entry_name("C:\\evil"), None);
        assert_eq!(normalize_entry_name("/"), None);
        // Absolute names are made relative, never escaping the root.
        assert_eq!(
            normalize_entry_name("/etc/passwd").as_deref(),
            Some("etc/passwd")
        );
    }

    #[test]
    fn rows_synthesize_implicit_folders() {
        let entries = vec![
            entry("docs/readme.txt", 10, false),
            entry("docs/deep/spec.md", 20, false),
            entry("docs/", 0, true),
            entry("top.txt", 5, false),
            entry("../evil.txt", 99, false),
            entry("img/logo.png", 7, false),
        ];
        let root = rows_for(&entries, "");
        let names: Vec<&str> = root.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, ["docs", "img", "top.txt"]); // dirs first, unsafe hidden
        let docs = &root[0];
        assert!(docs.is_dir);
        assert_eq!(docs.size, 30);
        assert_eq!(docs.count, 3);
        assert_eq!(docs.index, None);
        let in_docs = rows_for(&entries, "docs");
        let names: Vec<&str> = in_docs.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, ["deep", "readme.txt"]);
        assert_eq!(in_docs[1].index, Some(0));
        assert_eq!(in_docs[1].full, "docs/readme.txt");
    }

    #[test]
    fn rows_flag_duplicates_conflicts_and_equivalent_siblings() {
        let entries = vec![
            entry("a.txt", 100, false),
            entry("a.txt", 3, false),
            entry("both", 5, false),
            entry("both/inner.txt", 7, false),
            entry("Readme.md", 1, false),
            entry("README.md", 1, false),
        ];
        let root = rows_for(&entries, "");
        let a = root.iter().find(|r| r.name == "a.txt").unwrap();
        assert_eq!(a.size, 3, "effective copy, not the summed duplicates");
        assert_eq!(a.index, Some(1));
        assert_eq!(a.duplicates, 1);
        let both = root.iter().find(|r| r.name == "both").unwrap();
        assert!(both.is_dir && both.file_and_dir_conflict);
        assert_eq!(both.size, 12);
        assert!(root
            .iter()
            .filter(|r| r.name.to_lowercase() == "readme.md")
            .all(|r| r.equivalent_sibling));
    }

    #[test]
    fn compress_and_extract_roundtrip() {
        let dir = tempdir("roundtrip");
        let src = dir.join("proj");
        std::fs::create_dir_all(src.join("sub")).unwrap();
        std::fs::write(src.join("a.txt"), b"hello hello hello").unwrap();
        std::fs::write(src.join("sub/b.txt"), b"nested").unwrap();
        let loose = dir.join("loose.md");
        std::fs::write(&loose, b"# hi").unwrap();
        // Deterministic source mtimes (odd second included); every
        // format must carry them through compress -> list.
        let set_mtime = |path: &Path, unix: u64| {
            std::fs::File::options()
                .write(true)
                .open(path)
                .unwrap()
                .set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(unix))
                .unwrap();
        };
        set_mtime(&src.join("a.txt"), 1_709_251_199);
        set_mtime(&loose, 1_700_000_000);

        for (tag, ext) in [("zip", "out.zip"), ("tar", "out.tar.gz"), ("7z", "out.7z")] {
            let dest = dir.join(ext);
            let paths = [src.clone(), loose.clone()];
            let count = match tag {
                "tar" => compress_tar_gz(&paths, &dest).unwrap(),
                "7z" => compress_7z(&paths, &dest).unwrap(),
                _ => compress_zip(&paths, &dest).unwrap(),
            };
            assert_eq!(count, 5); // proj, proj/a.txt, proj/sub, proj/sub/b.txt, loose.md
            let data = std::fs::read(&dest).unwrap();
            assert!(detect_format(&data).is_some());
            let entries = list_archive_with_password(&data, None).unwrap();
            let time_of = |name: &str| {
                entries
                    .iter()
                    .find(|e| e.name.trim_end_matches('/') == name)
                    .unwrap()
                    .modified_unix
            };
            assert_eq!(time_of("proj/a.txt"), Some(1_709_251_199), "{tag}");
            assert_eq!(time_of("loose.md"), Some(1_700_000_000), "{tag}");
            let root = rows_for(&entries, "");
            let names: Vec<&str> = root.iter().map(|r| r.name.as_str()).collect();
            assert_eq!(names, ["proj", "loose.md"]);

            // Extract just the proj subtree from the root.
            let out = dir.join(format!("sel-{tag}"));
            let selected = HashSet::from(["proj".to_string()]);
            let written = extract_selected(
                &|i| read_archive_entry_with_password(&data, i, None),
                &entries,
                "",
                &selected,
                &out,
            )
            .unwrap();
            assert_eq!(written.written.len(), 2);
            assert!(written.mtime_warnings.is_empty(), "{tag}");
            // Stored mtime restored to disk, odd second included.
            let disk_mtime = |path: &Path| {
                std::fs::metadata(path)
                    .unwrap()
                    .modified()
                    .unwrap()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs()
            };
            assert_eq!(disk_mtime(&out.join("proj/a.txt")), 1_709_251_199, "{tag}");
            assert_eq!(
                std::fs::read(out.join("proj/sub/b.txt")).unwrap(),
                b"nested"
            );
            assert!(!out.join("loose.md").exists());

            // Extract one file from inside proj/.
            let out2 = dir.join(format!("one-{tag}"));
            let selected = HashSet::from(["proj/a.txt".to_string()]);
            let written = extract_selected(
                &|i| read_archive_entry_with_password(&data, i, None),
                &entries,
                "proj",
                &selected,
                &out2,
            )
            .unwrap();
            assert_eq!(written.written.len(), 1);
            assert_eq!(
                std::fs::read(out2.join("a.txt")).unwrap(),
                b"hello hello hello"
            );

            // Extract all.
            let out3 = dir.join(format!("all-{tag}"));
            let written = extract_all(&data, &entries, &out3, None, None).unwrap();
            assert_eq!(written.written.len(), 3);
            assert!(written.mtime_warnings.is_empty(), "{tag}");
            assert_eq!(disk_mtime(&out3.join("proj/a.txt")), 1_709_251_199, "{tag}");
            assert_eq!(disk_mtime(&out3.join("loose.md")), 1_700_000_000, "{tag}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rows_aggregate_encryption() {
        let mut secret = entry("docs/secret.txt", 10, false);
        secret.encrypted = true;
        secret.decryptable = true;
        let entries = vec![
            secret,
            entry("docs/plain.txt", 5, false),
            entry("top.txt", 1, false),
        ];
        let root = rows_for(&entries, "");
        let docs = root.iter().find(|r| r.name == "docs").unwrap();
        assert!(docs.encrypted, "folder row flags protected contents");
        let top = root.iter().find(|r| r.name == "top.txt").unwrap();
        assert!(!top.encrypted);
        let in_docs = rows_for(&entries, "docs");
        assert!(
            in_docs
                .iter()
                .find(|r| r.name == "secret.txt")
                .unwrap()
                .encrypted
        );
        assert!(
            !in_docs
                .iter()
                .find(|r| r.name == "plain.txt")
                .unwrap()
                .encrypted
        );
    }

    #[test]
    fn extract_selected_password_verify_writes_nothing_on_failure() {
        use crabby_core::zipcrypto::test_fixtures::{build_zip, FixtureEntry};
        let dir = tempdir("extract-pw");
        let data = build_zip(&[
            FixtureEntry {
                name: "plain.txt",
                data: b"plain contents",
                compress: false,
                password: None,
                data_descriptor: false,
                header_pad: [0; 11],
            },
            FixtureEntry::encrypted("secret.txt", b"classified contents", b"correct horse"),
        ]);
        let entries = list_archive_with_password(&data, None).unwrap();
        let selected = HashSet::from(["plain.txt".to_string(), "secret.txt".to_string()]);
        let dest = dir.join("out");
        // No password: password-required, dest never created.
        let err = extract_selected(
            &|i| read_archive_entry_with_password(&data, i, None),
            &entries,
            "",
            &selected,
            &dest,
        )
        .unwrap_err();
        assert!(password_required(&err), "{err}");
        assert!(!dest.exists());
        // Wrong password: rejected in the verify pass, still
        // nothing written (not even the plain entry).
        let err = extract_selected(
            &|i| read_archive_entry_with_password(&data, i, Some(b"wrong")),
            &entries,
            "",
            &selected,
            &dest,
        )
        .unwrap_err();
        assert!(wrong_password(&err), "{err}");
        assert!(!dest.exists());
        // Right password extracts both.
        let report = extract_selected(
            &|i| read_archive_entry_with_password(&data, i, Some(b"correct horse")),
            &entries,
            "",
            &selected,
            &dest,
        )
        .unwrap();
        assert_eq!(report.written.len(), 2);
        assert_eq!(
            std::fs::read(dest.join("secret.txt")).unwrap(),
            b"classified contents"
        );
        // Extract-all wrapper follows the same contract.
        let dest2 = dir.join("out2");
        let err = extract_all(&data, &entries, &dest2, None, Some(b"wrong")).unwrap_err();
        assert!(wrong_password(&err), "{err}");
        assert!(!dest2.exists());
        let report = extract_all(&data, &entries, &dest2, None, Some(b"correct horse")).unwrap();
        assert_eq!(report.written.len(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn compress_cancel_writes_nothing() {
        let dir = tempdir("compress-cancel");
        let src = dir.join("big.bin");
        std::fs::write(&src, vec![9u8; 64 * 1024]).unwrap();
        for format in [
            CompressFormat::Zip,
            CompressFormat::TarGz,
            CompressFormat::SevenZip,
        ] {
            let dest = dir.join(format!("out{}", format.extension()));
            let result = match format {
                CompressFormat::Zip => {
                    compress_zip_progress(&[src.clone()], &dest, &mut |_, _| false)
                }
                CompressFormat::TarGz => {
                    compress_tar_gz_progress(&[src.clone()], &dest, &mut |_, _| false)
                }
                CompressFormat::SevenZip => {
                    compress_7z_progress(&[src.clone()], &dest, &mut |_, _| false)
                }
            };
            assert!(matches!(result, Err(CompressError::Cancelled)));
            assert!(!dest.exists(), "cancelled compress left {dest:?}");
        }
        // No partial temp files either.
        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n != "big.bin")
            .collect();
        assert!(leftovers.is_empty(), "leftovers: {leftovers:?}");
        // Cancel during finalize (indeterminate total) also
        // discards the finished bytes.
        let dest = dir.join("final.zip");
        let result = compress_zip_progress(&[src.clone()], &dest, &mut |_, total| total != 0);
        assert!(matches!(result, Err(CompressError::Cancelled)));
        assert!(!dest.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn extract_selected_cancel_counts_written() {
        let dir = tempdir("extract-selected-cancel");
        let src = dir.join("proj");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(src.join("a.txt"), vec![1u8; 400]).unwrap();
        std::fs::write(src.join("b.txt"), vec![2u8; 400]).unwrap();
        let dest_zip = dir.join("proj.zip");
        compress_zip(&[src], &dest_zip).unwrap();
        let data = std::fs::read(&dest_zip).unwrap();
        let entries = list_archive_with_password(&data, None).unwrap();
        let selected = HashSet::from(["proj".to_string()]);
        let out = dir.join("out");
        // Verify pass is the first half; let it run, then stop
        // in the write pass after one file.
        let mut seen_write = false;
        let err = extract_selected_progress(
            &|i| read_archive_entry_with_password(&data, i, None),
            &entries,
            "",
            &selected,
            &out,
            &mut |done, total| {
                if done * 2 > total {
                    seen_write = true;
                    return false;
                }
                true
            },
        )
        .unwrap_err();
        assert!(seen_write);
        assert!(
            matches!(err, ArchiveError::Cancelled { written: 1 }),
            "{err}"
        );
        assert!(out.join("proj/a.txt").exists());
        assert!(!out.join("proj/b.txt").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn poll_archive_until_done(app: &mut App) {
        let started = Instant::now();
        while app.archive.job.is_some() {
            app.poll_archive_job();
            assert!(started.elapsed() < Duration::from_secs(30), "worker hung");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn archive_worker_compress_and_extract_end_to_end() {
        let dir = tempdir("worker-e2e");
        let src = dir.join("notes.txt");
        std::fs::write(&src, b"worker notes ".repeat(200)).unwrap();
        let mut app = App::new();
        app.navigate(dir.clone());
        app.wait_for_load(Duration::from_secs(5));
        app.tab().selected = HashSet::from([src.clone()]);
        app.compress_selected(CompressFormat::Zip);
        assert!(app.archive.job.is_some(), "progress dialog up");
        // Modal gating: keys/clicks/text are swallowed, a second
        // operation refuses to start.
        assert!(app.archive_job_key(Key::Enter));
        assert!(app.archive_job_click(2.0, 2.0, 1280.0, 820.0));
        assert!(app.archive_job_text());
        app.compress_selected(CompressFormat::Zip);
        assert!(app.archive.job.is_some());
        poll_archive_until_done(&mut app);
        let zip = dir.join("notes.zip");
        assert!(zip.exists(), "archive written by worker");
        assert!(
            app.tab_ref().status.contains("notes.zip"),
            "{}",
            app.tab_ref().status
        );
        // Extract it back through the worker into a folder.
        let out = dir.join("notes");
        app.extract_archive_file(&zip, true);
        assert!(app.archive.job.is_some());
        poll_archive_until_done(&mut app);
        assert_eq!(
            std::fs::read(out.join("notes.txt")).unwrap(),
            b"worker notes ".repeat(200)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn archive_worker_password_prompt_retry_flow() {
        use crabby_core::zipcrypto::test_fixtures::{build_zip, FixtureEntry};
        let dir = tempdir("worker-password");
        let data = build_zip(&[FixtureEntry::encrypted(
            "secret.txt",
            b"classified contents",
            b"correct horse",
        )]);
        let zip = dir.join("secret.zip");
        std::fs::write(&zip, &data).unwrap();
        let mut app = App::new();
        app.navigate(dir.clone());
        app.wait_for_load(Duration::from_secs(5));
        // First attempt runs on the worker, reports
        // password-required, and raises the prompt with the
        // destination fixed; nothing extracted yet.
        app.extract_archive_file(&zip, true);
        poll_archive_until_done(&mut app);
        assert!(app.archive.prompt.is_some(), "prompt raised");
        assert!(!dir.join("secret/secret.txt").exists());
        // Wrong password: job runs, prompt restored with error.
        app.archive_prompt_text("wrong");
        app.submit_archive_prompt();
        assert!(app.archive.job.is_some(), "retry on worker");
        poll_archive_until_done(&mut app);
        let prompt = app.archive.prompt.as_ref().expect("prompt restored");
        assert!(prompt.error().is_some());
        assert_eq!(prompt.attempts(), 1);
        assert!(!dir.join("secret/secret.txt").exists());
        // Right password extracts to the same destination.
        app.archive_prompt_text("correct horse");
        app.submit_archive_prompt();
        poll_archive_until_done(&mut app);
        assert!(app.archive.prompt.is_none());
        assert_eq!(
            std::fs::read(dir.join("secret/secret.txt")).unwrap(),
            b"classified contents"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn archive_open_and_entry_run_on_worker() {
        let dir = tempdir("worker-open");
        // Inner archive, then an outer archive containing it:
        // opening the entry browses the nested archive, so no
        // OS handler is involved.
        let inner_src = dir.join("inner.txt");
        std::fs::write(&inner_src, b"nested contents").unwrap();
        let inner_zip = dir.join("inner.zip");
        compress_zip(std::slice::from_ref(&inner_src), &inner_zip).unwrap();
        let outer_zip = dir.join("outer.zip");
        compress_zip(std::slice::from_ref(&inner_zip), &outer_zip).unwrap();

        let mut app = App::new();
        app.navigate(dir.clone());
        app.wait_for_load(Duration::from_secs(5));
        assert!(app.try_open_archive(&outer_zip));
        assert!(app.archive.job.is_some(), "open on worker");
        assert!(app.archive_job_key(Key::Enter), "modal gating");
        poll_archive_until_done(&mut app);
        let session = app.archive.session.as_ref().expect("browsing outer");
        assert_eq!(session.display, "outer.zip");
        let idx = session
            .rows
            .iter()
            .position(|r| r.name == "inner.zip")
            .expect("inner row");
        app.archive_open_row(idx);
        assert!(app.archive.job.is_some(), "entry decode on worker");
        poll_archive_until_done(&mut app);
        // Entry completion opened the nested archive (second job).
        poll_archive_until_done(&mut app);
        let session = app.archive.session.as_ref().expect("browsing inner");
        assert_eq!(session.display, "inner.zip");
        assert!(session.rows.iter().any(|r| r.name == "inner.txt"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn archive_open_cancel_discards_listing() {
        // Deterministic worker-body cancel: progress refuses
        // before the decode, and after it.
        let dir = tempdir("worker-open-cancel");
        let src = dir.join("a.txt");
        std::fs::write(&src, b"alpha").unwrap();
        let zip = dir.join("a.zip");
        compress_zip(std::slice::from_ref(&src), &zip).unwrap();
        let outcome = open_archive_job(zip.clone(), "a.zip".into(), None, None, &mut |_, _| false);
        assert!(matches!(
            outcome,
            Err(ArchiveFailure::Cancelled { written: 0, .. })
        ));
        let mut calls = 0;
        let outcome = open_archive_job(zip, "a.zip".into(), None, None, &mut |_, _| {
            calls += 1;
            calls <= 1
        });
        assert!(matches!(
            outcome,
            Err(ArchiveFailure::Cancelled { written: 0, .. })
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn chief1241b_archive_search_flow() {
        let mut app = App::new();
        app.open_archive_session(
            PathBuf::from("demo.zip"),
            "demo.zip".to_string(),
            "ZIP",
            Arc::from(&[][..]),
            vec![
                entry("docs/2026-report.pdf", 10, false),
                entry("docs/2025-report.pdf", 10, false),
                entry("img/report.png", 10, false),
                entry("../report-evil.txt", 10, false),
            ],
            None,
            false,
        );
        // Browse into docs/ first: search must not move it.
        let docs = app
            .archive
            .session
            .as_ref()
            .unwrap()
            .rows
            .iter()
            .position(|r| r.full == "docs")
            .unwrap();
        app.archive_open_row(docs);
        assert_eq!(app.archive.session.as_ref().unwrap().dir, "docs");
        // Ctrl+F, type, live ranked results across folders;
        // the unsafe entry is never a hit.
        let ctrl = Modifiers {
            ctrl: true,
            ..Modifiers::NONE
        };
        assert_eq!(app.archive_key(Key::Char('f'), ctrl), Some(false));
        assert!(app.archive_search_text("report"));
        {
            let session = app.archive.session.as_ref().unwrap();
            let paths: Vec<&str> = session.rows.iter().map(|r| r.full.as_str()).collect();
            assert_eq!(
                paths,
                [
                    "img/report.png",
                    "docs/2025-report.pdf",
                    "docs/2026-report.pdf"
                ]
            );
            assert_eq!(session.search.as_ref().unwrap().total, 3);
            assert_eq!(session.dir, "docs");
            assert!(session.status.contains('3'), "{}", session.status);
        }
        // Backspace edits the query, not the folder.
        assert_eq!(
            app.archive_key(Key::Backspace, Modifiers::NONE),
            Some(false)
        );
        assert_eq!(
            app.archive
                .session
                .as_ref()
                .unwrap()
                .search
                .as_ref()
                .unwrap()
                .query,
            "repor"
        );
        assert!(app.archive_search_text("t 2026"));
        // Enter stops editing on the first result.
        assert_eq!(app.archive_key(Key::Enter, Modifiers::NONE), Some(false));
        {
            let session = app.archive.session.as_ref().unwrap();
            assert!(!session.search.as_ref().unwrap().editing);
            assert_eq!(session.rows.len(), 1);
            assert!(session.selected.contains("docs/2026-report.pdf"));
        }
        // Go-to-containing-folder leaves search in docs/.
        app.archive_go_parent(0);
        {
            let session = app.archive.session.as_ref().unwrap();
            assert!(session.search.is_none());
            assert_eq!(session.dir, "docs");
            assert!(session.selected.contains("docs/2026-report.pdf"));
        }
        // Esc from results returns to the folder, not close.
        app.archive_search_start();
        assert!(app.archive_search_text("png"));
        assert_eq!(app.archive_key(Key::Enter, Modifiers::NONE), Some(false));
        assert_eq!(app.archive_key(Key::Escape, Modifiers::NONE), Some(false));
        let session = app.archive.session.as_ref().expect("still browsing");
        assert!(session.search.is_none());
        assert_eq!(session.dir, "docs");
    }

    #[test]
    fn chief1241b_extract_selected_nested_search_paths() {
        // Search selections live at any depth under the root:
        // extracting them preserves full paths and does not
        // sweep in prefix-sharing siblings.
        let dir = tempdir("extract-nested");
        let src = dir.join("src");
        std::fs::create_dir_all(src.join("docs")).unwrap();
        std::fs::create_dir_all(src.join("docs2")).unwrap();
        std::fs::write(src.join("docs/report.txt"), b"wanted").unwrap();
        std::fs::write(src.join("docs/other.txt"), b"other").unwrap();
        std::fs::write(src.join("docs2/report.txt"), b"sibling").unwrap();
        let zip = dir.join("a.zip");
        compress_zip(&[src.join("docs"), src.join("docs2")], &zip).unwrap();
        let data = std::fs::read(&zip).unwrap();
        let entries = list_archive_with_password(&data, None).unwrap();
        let selected = HashSet::from(["docs/report.txt".to_string()]);
        let dest = dir.join("out");
        let report = extract_selected(
            &|i| read_archive_entry_with_password(&data, i, None),
            &entries,
            "",
            &selected,
            &dest,
        )
        .unwrap();
        assert_eq!(report.written.len(), 1);
        assert_eq!(
            std::fs::read(dest.join("docs/report.txt")).unwrap(),
            b"wanted"
        );
        assert!(!dest.join("docs/other.txt").exists());
        assert!(!dest.join("docs2/report.txt").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unique_path_numbering() {
        let dir = tempdir("unique");
        assert_eq!(unique_path(&dir, "a", ".zip"), dir.join("a.zip"));
        std::fs::write(dir.join("a.zip"), b"x").unwrap();
        assert_eq!(unique_path(&dir, "a", ".zip"), dir.join("a (2).zip"));
        std::fs::create_dir(dir.join("a")).unwrap();
        assert_eq!(unique_path(&dir, "a", ""), dir.join("a (2)"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
