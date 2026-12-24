//! Folder compare + synchronization service (Explorer "compare
//! folders / sync" surface).
//!
//! Two directory trees are scanned into a deterministic, sorted
//! comparison: every relative path is classified as only-on-one-
//! side, identical, different (size / mtime / content hash), or a
//! type conflict (file vs folder vs link). A comparison can then
//! be turned into an explicit sync plan (mirror, update, or
//! two-way-newest) that a UI can preview before anything is
//! written, and the plan can be applied with the same safety
//! rules as the rest of the ops engine:
//!
//! - Plans are pure data. Applying re-validates every relative
//!   path (no absolute paths, no `..`, never the root itself),
//!   refuses to sync a folder into itself or into its own
//!   descendant, and never follows a symlinked directory while
//!   copying or deleting.
//! - File copies are atomic: bytes land in a temporary sibling
//!   and are renamed over the destination only when complete, so
//!   a cancel or crash never leaves a half-written file under the
//!   real name. Permissions and modification time are preserved.
//! - Deletes exist only in mirror mode, run deepest-first, and
//!   remove links themselves rather than their targets.
//! - Scanning and applying are bounded (entry cap, depth cap)
//!   and cancellable; hitting a bound sets `truncated` instead
//!   of silently claiming a complete result.
//! - Name collisions inside one tree, or across the two trees,
//!   are reported under both equivalences that real volumes
//!   merge: Windows case equivalence (case fold + trailing
//!   dot/space trim) and canonical/normalization equivalence
//!   (NFC vs NFD and friends, the APFS/HFS+ rule). Syncing such
//!   a pair to a volume that merges it would lose one of the
//!   files, so sync planning conflicts every colliding path
//!   instead of copying or deleting it. The two equivalences
//!   are checked separately, never merged into one key: they
//!   are not transitive together (`cafe\u{301}.` collides with
//!   NFC `caf\u{e9}` on Windows, NFC collides with NFD on APFS,
//!   yet `cafe\u{301}.` and NFD coexist on both).
//! - Rename/move candidates: an only-left and an only-right
//!   regular file with equal size and equal SHA-256 are paired
//!   in `renames` (hashing one-sided files only when an opposite
//!   one-sided file shares their size, so the extra reads stay
//!   bounded by plausible matches). Pairing is deterministic;
//!   buckets with more than one candidate on either side are
//!   flagged `ambiguous` instead of pretending the pairing is
//!   known. Zero-byte files are never paired (every empty file
//!   matches every other), a rename-plus-edit is not detected,
//!   and `FolderHashMode::Never` reports no renames at all:
//!   size+mtime is not proof of identity. Sync planning is
//!   unchanged (copy+delete stays correct, just not minimal).
//! - Non-UTF-8 names (legacy-encoded volumes) are compared
//!   byte-exactly, not skipped: relative paths percent-escape
//!   each invalid byte as `%NN` (and a literal `%` as `%25`, so
//!   the encoding is injective and a real file named like an
//!   escape stays distinct). Hashing and sync-apply decode the
//!   escapes back to the exact OS name; crafted escapes that
//!   decode to a separator, NUL, or `..` are refused, so a plan
//!   still cannot escape its root. On non-Unix hosts a name
//!   with unpaired surrogates has no byte form to escape and
//!   keeps the old partial-scan treatment.
//! - Any scan failure (unreadable folder, vanished entry) marks
//!   the report `truncated`: an unseen subtree must never read
//!   as identical, and mirror deletes are refused from a scan
//!   that may have missed the very file it would delete.
//!
//! Honest limits: content identity is SHA-256 when hashing is
//! enabled, otherwise size+mtime (the classic quick check, which
//! can miss same-size same-mtime edits — that is exactly what
//! the hash modes are for). Hard links are copied as independent
//! files. Extended attributes / ACLs are not copied. A file that
//! changes during scan or copy is reported from the bytes
//! actually read; post-copy verification (optional) catches a
//! destination that does not match the source digest.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::dup_detect::escape_display_text;
use crate::namecheck::{normalization_equivalence_key, windows_equivalence_key};
use crate::sha256::Sha256;

/// Default cap on entries scanned per side.
pub const DEFAULT_COMPARE_MAX_ENTRIES: usize = 200_000;
/// Default maximum directory depth scanned (root children = 1).
pub const DEFAULT_COMPARE_MAX_DEPTH: usize = 64;
/// Cap on individually recorded failures per report.
pub const MAX_COMPARE_FAILURES: usize = 1000;

/// When file contents are hashed to decide identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FolderHashMode {
    /// Size + mtime only (fast, can miss stealth edits).
    Never,
    /// Hash only when sizes match but mtimes differ, and when
    /// both match but the caller still wants proof is *not*
    /// assumed — see `Always` for that. This is the default
    /// balance: a touched-but-identical file reports identical.
    WhenSizeMatches,
    /// Hash every regular file on both sides.
    Always,
}

#[derive(Clone, Debug)]
pub struct FolderCompareOptions {
    pub hash: FolderHashMode,
    /// Mtimes within this many seconds count as equal (FAT/exFAT
    /// store 2-second granularity; network shares round too).
    pub mtime_tolerance_secs: u64,
    pub max_entries: usize,
    pub max_depth: usize,
    /// Include dotfiles / hidden entries.
    pub include_hidden: bool,
}

impl Default for FolderCompareOptions {
    fn default() -> Self {
        FolderCompareOptions {
            hash: FolderHashMode::WhenSizeMatches,
            mtime_tolerance_secs: 2,
            max_entries: DEFAULT_COMPARE_MAX_ENTRIES,
            max_depth: DEFAULT_COMPARE_MAX_DEPTH,
            include_hidden: true,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FolderCompareKind {
    File,
    Directory,
    Symlink,
    Other,
}

impl FolderCompareKind {
    pub fn label(&self) -> &'static str {
        match self {
            FolderCompareKind::File => "file",
            FolderCompareKind::Directory => "folder",
            FolderCompareKind::Symlink => "link",
            FolderCompareKind::Other => "other",
        }
    }
}

/// One side's facts about a relative path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FolderSideInfo {
    pub kind: FolderCompareKind,
    /// File size; 0 for folders/links/other.
    pub size: u64,
    /// Modification time as Unix seconds, when readable.
    pub mtime_secs: Option<i64>,
    /// SHA-256 hex, when hashing ran for this entry.
    pub sha256_hex: Option<String>,
    /// Link target text for symlinks.
    pub link_target: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FolderCompareStatus {
    OnlyLeft,
    OnlyRight,
    Identical,
    /// Same kind, content differs; `left_newer` says which side
    /// has the later mtime when that is known and decisive.
    Different,
    /// Present on both sides with different kinds.
    TypeConflict,
}

impl FolderCompareStatus {
    pub fn label(&self) -> &'static str {
        match self {
            FolderCompareStatus::OnlyLeft => "only_left",
            FolderCompareStatus::OnlyRight => "only_right",
            FolderCompareStatus::Identical => "identical",
            FolderCompareStatus::Different => "different",
            FolderCompareStatus::TypeConflict => "type_conflict",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FolderCompareEntry {
    /// Relative path with `/` separators.
    pub rel: String,
    pub status: FolderCompareStatus,
    pub left: Option<FolderSideInfo>,
    pub right: Option<FolderSideInfo>,
    /// For `Different`: Some(true) left newer, Some(false) right
    /// newer, None when mtimes tie/are unknown.
    pub left_newer: Option<bool>,
    /// Human-readable reason, e.g. "size differs", "hash differs".
    pub reason: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FolderCompareSummary {
    pub only_left: usize,
    pub only_right: usize,
    pub identical: usize,
    pub different: usize,
    pub type_conflicts: usize,
    pub left_files: usize,
    pub right_files: usize,
    pub left_bytes: u64,
    pub right_bytes: u64,
    /// Bytes that differ or exist on one side only (files).
    pub differing_bytes: u64,
}

impl FolderCompareSummary {
    pub fn is_identical(&self) -> bool {
        self.only_left == 0
            && self.only_right == 0
            && self.different == 0
            && self.type_conflicts == 0
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FolderCompareFailure {
    pub side: &'static str,
    pub rel: String,
    pub message: String,
}

/// A probable rename/move: same content, different relative
/// path on each side. Advisory only; see module docs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FolderRenameCandidate {
    pub left_rel: String,
    pub right_rel: String,
    pub size: u64,
    pub sha256_hex: String,
    /// More than one same-content candidate existed on a side,
    /// so this pairing is a deterministic guess, not a fact.
    pub ambiguous: bool,
    /// Paths differ only by case-equivalence (e.g. `Case.txt`
    /// vs `case.txt`): also a case collision; sync planning
    /// conflicts it rather than copying/deleting.
    pub case_only: bool,
    /// Paths differ only by canonical/normalization
    /// equivalence (e.g. NFC `caf\u{e9}.txt` vs NFD
    /// `cafe\u{301}.txt`) and not by Windows case equivalence:
    /// also a normalization collision; sync planning conflicts
    /// it rather than copying/deleting, because on APFS/HFS+
    /// the copy-then-delete pair destroys the surviving file.
    pub normalization_only: bool,
}

/// Which volume rule merges two distinct relative paths.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FolderNameCollisionKind {
    /// Windows case equivalence: Unicode case fold after
    /// trailing dot/space trim (`Case.txt` vs `case.txt`,
    /// `notes.` vs `notes`).
    Case,
    /// Canonical/normalization equivalence: decomposed,
    /// combining-class ordered, case-folded (NFC vs NFD).
    /// Trailing dots/spaces stay distinct, as on APFS.
    Normalization,
}

impl FolderNameCollisionKind {
    pub fn label(&self) -> &'static str {
        match self {
            FolderNameCollisionKind::Case => "case",
            FolderNameCollisionKind::Normalization => "normalization",
        }
    }
}

/// One group of distinct relative paths that a real volume
/// would merge into a single name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FolderNameCollision {
    pub kind: FolderNameCollisionKind,
    /// `"left"`, `"right"`, or `"both"` (the group only forms
    /// across the two trees).
    pub side: &'static str,
    /// The colliding relative paths, sorted.
    pub paths: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct FolderCompareReport {
    pub left_root: PathBuf,
    pub right_root: PathBuf,
    pub entries: Vec<FolderCompareEntry>,
    pub summary: FolderCompareSummary,
    pub failures: Vec<FolderCompareFailure>,
    pub total_failures: u64,
    /// A bound (entries/depth) cut the scan short.
    pub truncated: bool,
    pub cancelled: bool,
    /// Groups of relative paths that collide on
    /// case-insensitive volumes, as (side, paths). Kept as the
    /// case-only view of `name_collisions` for existing
    /// consumers.
    pub case_collisions: Vec<(&'static str, Vec<String>)>,
    /// Groups of relative paths that collide under canonical/
    /// normalization equivalence (NFC vs NFD), as (side,
    /// paths): the normalization-only view of
    /// `name_collisions`.
    pub normalization_collisions: Vec<(&'static str, Vec<String>)>,
    /// Every name-collision group under either equivalence,
    /// typed. A path may appear in one group of each kind
    /// (the equivalences are not transitive together, so the
    /// groups are never merged).
    pub name_collisions: Vec<FolderNameCollision>,
    /// Probable renames/moves between one-sided files.
    pub renames: Vec<FolderRenameCandidate>,
    /// Entries whose relative path carries a percent-escaped
    /// non-UTF-8 name component (chief1511). Such entries are
    /// compared and synced byte-exactly; the count lets UIs and
    /// agents name the encoding instead of showing `%NN` text
    /// unexplained.
    pub non_utf8_entries: usize,
}

impl FolderCompareReport {
    /// Entries a UI would show with "hide identical" on.
    pub fn differences(&self) -> impl Iterator<Item = &FolderCompareEntry> {
        self.entries
            .iter()
            .filter(|e| e.status != FolderCompareStatus::Identical)
    }

    pub fn summary_line(&self) -> String {
        let s = &self.summary;
        format!(
            "{} only left, {} only right, {} different, {} type conflicts, {} identical{}",
            s.only_left,
            s.only_right,
            s.different,
            s.type_conflicts,
            s.identical,
            if self.truncated { " (truncated)" } else { "" }
        )
    }
}

fn mtime_secs(meta: &fs::Metadata) -> Option<i64> {
    let t = meta.modified().ok()?;
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => Some(d.as_secs() as i64),
        Err(e) => Some(-(e.duration().as_secs() as i64)),
    }
}

fn hash_file_cancellable(path: &Path, cancel: &AtomicBool) -> io::Result<String> {
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        if cancel.load(Ordering::SeqCst) {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled"));
        }
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(crate::sha256::to_hex(&hasher.finalize()))
}

/// Percent-escape one entry name for a relative compare path
/// (chief1511). Valid UTF-8 is preserved with a literal `%`
/// escaped as `%25`; each byte that is not part of a valid
/// UTF-8 sequence becomes `%NN` (uppercase hex). The encoding
/// is injective over byte names: `bad-\xff.txt` and
/// `bad-\xfe.txt` stay distinct, and a real file literally
/// named `bad-%FF.txt` encodes as `bad-%25FF.txt`, distinct
/// from both. Returns `None` only where the OS name has no
/// byte form to escape (non-Unix unpaired surrogates).
pub fn encode_compare_name(name: &std::ffi::OsStr) -> Option<String> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        Some(encode_name_bytes(name.as_bytes()))
    }
    #[cfg(not(unix))]
    {
        name.to_str().map(|text| text.replace('%', "%25"))
    }
}

#[cfg(unix)]
fn encode_name_bytes(bytes: &[u8]) -> String {
    fn push_valid(out: &mut String, text: &str) {
        for ch in text.chars() {
            if ch == '%' {
                out.push_str("%25");
            } else {
                out.push(ch);
            }
        }
    }
    let mut out = String::with_capacity(bytes.len());
    let mut rest = bytes;
    loop {
        match std::str::from_utf8(rest) {
            Ok(text) => {
                push_valid(&mut out, text);
                return out;
            }
            Err(e) => {
                let valid = e.valid_up_to();
                // `valid` is a char boundary by construction.
                push_valid(&mut out, std::str::from_utf8(&rest[..valid]).unwrap_or(""));
                let invalid_len = e.error_len().unwrap_or(rest.len() - valid);
                for byte in &rest[valid..valid + invalid_len] {
                    out.push_str(&format!("%{byte:02X}"));
                }
                rest = &rest[valid + invalid_len..];
            }
        }
    }
}

/// True when a relative compare path carries a percent-escaped
/// non-UTF-8 component (an escape of a byte >= 0x80; invalid
/// UTF-8 bytes are never ASCII, and a literal `%` is `%25`).
pub fn compare_rel_has_non_utf8(rel: &str) -> bool {
    rel.split('/').any(|part| {
        let bytes = part.as_bytes();
        bytes.windows(3).any(|w| {
            w[0] == b'%'
                && matches!(w[1], b'8' | b'9' | b'A'..=b'F' | b'a'..=b'f')
                && w[2].is_ascii_hexdigit()
        })
    })
}

/// Decode a relative compare path back to the exact relative
/// OS path (chief1511), or `None` when it is unsafe: empty,
/// absolute, `.`/`..` (literal or escape-decoded), a decoded
/// separator or NUL, a literal backslash/colon (Windows
/// separator/drive syntax), or — on non-Unix hosts — a decoded
/// name that is not valid UTF-8 or carries a separator. A bare
/// `%` not followed by two hex digits stays literal, so
/// pre-encoding plans naming a literal `%` file still resolve.
pub fn decode_compare_rel(rel: &str) -> Option<PathBuf> {
    if rel.is_empty() {
        return None;
    }
    let mut out = PathBuf::new();
    for part in rel.split('/') {
        out.push(decode_compare_component(part)?);
    }
    Some(out)
}

fn decode_compare_component(part: &str) -> Option<std::ffi::OsString> {
    if part.is_empty() || part == "." || part == ".." {
        return None;
    }
    // Literal Windows separators / drive syntax stay refused
    // exactly as before encoding existed; an escaped `%5C` /
    // `%3A` is judged on its decoded byte below.
    if part.contains('\\') || part.contains(':') {
        return None;
    }
    let bytes = part.as_bytes();
    let mut decoded: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && bytes[i + 1].is_ascii_hexdigit()
            && bytes[i + 2].is_ascii_hexdigit()
        {
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).ok()?;
            decoded.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            decoded.push(bytes[i]);
            i += 1;
        }
    }
    if decoded.is_empty()
        || decoded == b"."
        || decoded == b".."
        || decoded.contains(&b'/')
        || decoded.contains(&0)
    {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        Some(std::ffi::OsString::from_vec(decoded))
    }
    #[cfg(not(unix))]
    {
        let text = String::from_utf8(decoded).ok()?;
        if text.contains('\\') || text.contains(':') {
            return None;
        }
        Some(std::ffi::OsString::from(text))
    }
}

struct ScanSide {
    map: BTreeMap<String, FolderSideInfo>,
    failures: Vec<FolderCompareFailure>,
    total_failures: u64,
    truncated: bool,
    cancelled: bool,
}

fn record_failure(
    failures: &mut Vec<FolderCompareFailure>,
    total: &mut u64,
    side: &'static str,
    rel: &str,
    message: String,
) {
    *total += 1;
    if failures.len() < MAX_COMPARE_FAILURES {
        failures.push(FolderCompareFailure {
            side,
            rel: rel.to_string(),
            message,
        });
    }
}

fn scan_side(
    root: &Path,
    side: &'static str,
    opts: &FolderCompareOptions,
    cancel: &AtomicBool,
) -> ScanSide {
    let mut out = ScanSide {
        map: BTreeMap::new(),
        failures: Vec::new(),
        total_failures: 0,
        truncated: false,
        cancelled: false,
    };
    if opts.max_depth == 0 {
        // Depth zero scans nothing; honest truncation when the
        // root holds anything visible (or cannot be read).
        out.truncated = match fs::read_dir(root) {
            Ok(mut read) => read.any(|entry| match entry {
                Ok(entry) => {
                    opts.include_hidden || !entry.file_name().to_string_lossy().starts_with('.')
                }
                Err(_) => true,
            }),
            Err(e) => {
                record_failure(
                    &mut out.failures,
                    &mut out.total_failures,
                    side,
                    "",
                    e.to_string(),
                );
                true
            }
        };
        return out;
    }
    // Iterative DFS: (abs dir, rel prefix, depth of children).
    let mut stack: Vec<(PathBuf, String, usize)> = vec![(root.to_path_buf(), String::new(), 1)];
    while let Some((dir, prefix, depth)) = stack.pop() {
        if cancel.load(Ordering::SeqCst) {
            out.cancelled = true;
            return out;
        }
        let read = match fs::read_dir(&dir) {
            Ok(r) => r,
            Err(e) => {
                // Unseen subtree: partial scan (chief2341), so
                // identical claims and mirror deletes are off.
                out.truncated = true;
                record_failure(
                    &mut out.failures,
                    &mut out.total_failures,
                    side,
                    &prefix,
                    e.to_string(),
                );
                continue;
            }
        };
        let mut children: Vec<_> = read.collect();
        children.sort_by_key(|c| c.as_ref().map(|e| e.file_name()).unwrap_or_default());
        for child in children {
            if cancel.load(Ordering::SeqCst) {
                out.cancelled = true;
                return out;
            }
            let child = match child {
                Ok(c) => c,
                Err(e) => {
                    out.truncated = true;
                    record_failure(
                        &mut out.failures,
                        &mut out.total_failures,
                        side,
                        &prefix,
                        e.to_string(),
                    );
                    continue;
                }
            };
            // A non-UTF-8 name is percent-escaped byte-exactly
            // (chief1511), never lossy-merged with a distinct
            // name and never skipped: it compares, hashes, and
            // syncs like any other entry. Only a name with no
            // byte form to escape (non-Unix unpaired
            // surrogates) keeps the partial-scan treatment, so
            // mirror deletes stay refused for what was unseen.
            let Some(name) = encode_compare_name(&child.file_name()) else {
                out.truncated = true;
                record_failure(
                    &mut out.failures,
                    &mut out.total_failures,
                    side,
                    &prefix,
                    "name cannot be represented byte-exactly on this platform; entry skipped and scan marked partial".into(),
                );
                continue;
            };
            if !opts.include_hidden && name.starts_with('.') {
                continue;
            }
            if out.map.len() >= opts.max_entries {
                out.truncated = true;
                return out;
            }
            let rel = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}/{name}")
            };
            let path = child.path();
            let meta = match fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(e) => {
                    out.truncated = true;
                    record_failure(
                        &mut out.failures,
                        &mut out.total_failures,
                        side,
                        &rel,
                        e.to_string(),
                    );
                    continue;
                }
            };
            let ft = meta.file_type();
            let (kind, size, link_target) = if ft.is_symlink() {
                // Non-UTF-8 targets render via Debug escaping so
                // two distinct targets never compare identical
                // through lossy decoding (chief1641).
                let target = fs::read_link(&path)
                    .map(|t| match t.to_str() {
                        Some(text) => text.to_string(),
                        None => format!("{t:?}"),
                    })
                    .ok();
                (FolderCompareKind::Symlink, 0, target)
            } else if ft.is_dir() {
                (FolderCompareKind::Directory, 0, None)
            } else if ft.is_file() {
                (FolderCompareKind::File, meta.len(), None)
            } else {
                (FolderCompareKind::Other, 0, None)
            };
            out.map.insert(
                rel.clone(),
                FolderSideInfo {
                    kind,
                    size,
                    mtime_secs: mtime_secs(&meta),
                    sha256_hex: None,
                    link_target,
                },
            );
            if kind == FolderCompareKind::Directory {
                if depth >= opts.max_depth {
                    // Truncated only when something is actually
                    // omitted: an empty (or hidden-only, when
                    // hidden are excluded) folder at the bound
                    // omits nothing (chief1641).
                    let omits = match fs::read_dir(&path) {
                        Ok(mut read) => read.any(|entry| match entry {
                            Ok(entry) => {
                                opts.include_hidden
                                    || !entry.file_name().to_string_lossy().starts_with('.')
                            }
                            Err(_) => true,
                        }),
                        Err(_) => true,
                    };
                    if omits {
                        out.truncated = true;
                    }
                } else {
                    stack.push((path, rel, depth + 1));
                }
            }
        }
    }
    out
}

/// Equivalence key for one relative path under one volume
/// rule (per component, so a colliding parent folder makes
/// same-named children collide too).
fn rel_equivalence_key(rel: &str, kind: FolderNameCollisionKind) -> String {
    let key = match kind {
        FolderNameCollisionKind::Case => windows_equivalence_key,
        FolderNameCollisionKind::Normalization => normalization_equivalence_key,
    };
    rel.split('/').map(key).collect::<Vec<_>>().join("/")
}

/// Groups of distinct relative paths in one tree that collide
/// under `kind`.
fn name_collisions_in(
    side: &'static str,
    map: &BTreeMap<String, FolderSideInfo>,
    kind: FolderNameCollisionKind,
) -> Vec<FolderNameCollision> {
    let mut groups: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for rel in map.keys() {
        groups
            .entry(rel_equivalence_key(rel, kind))
            .or_default()
            .push(rel.clone());
    }
    groups
        .into_values()
        .filter(|v| v.len() > 1)
        .map(|mut paths| {
            paths.sort();
            FolderNameCollision { kind, side, paths }
        })
        .collect()
}

/// Distinct relative paths across BOTH trees that collide
/// under `kind`: left `Case.txt` (or NFC `caf\u{e9}.txt`) vs
/// right `case.txt` (or NFD) is neither OnlyLeft/OnlyRight-safe
/// nor visible to the within-tree check, yet copy-then-delete
/// on a volume that merges the pair destroys the surviving
/// file.
fn cross_name_collisions(
    l: &BTreeMap<String, FolderSideInfo>,
    r: &BTreeMap<String, FolderSideInfo>,
    kind: FolderNameCollisionKind,
) -> Vec<FolderNameCollision> {
    let mut groups: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for rel in l.keys().chain(r.keys()) {
        let group = groups.entry(rel_equivalence_key(rel, kind)).or_default();
        if !group.contains(rel) {
            group.push(rel.clone());
        }
    }
    groups
        .into_values()
        .filter(|v| v.len() > 1)
        .map(|mut paths| {
            paths.sort();
            FolderNameCollision {
                kind,
                side: "both",
                paths,
            }
        })
        .collect()
}

/// Every collision group under both equivalences: within-left,
/// within-right, then cross-tree groups whose path set is not
/// already covered by a within-tree group of the same kind.
fn all_name_collisions(
    l: &BTreeMap<String, FolderSideInfo>,
    r: &BTreeMap<String, FolderSideInfo>,
) -> Vec<FolderNameCollision> {
    let mut out = Vec::new();
    for kind in [
        FolderNameCollisionKind::Case,
        FolderNameCollisionKind::Normalization,
    ] {
        let mut groups = name_collisions_in("left", l, kind);
        groups.extend(name_collisions_in("right", r, kind));
        for group in cross_name_collisions(l, r, kind) {
            if !groups.iter().any(|existing| existing.paths == group.paths) {
                groups.push(group);
            }
        }
        out.extend(groups);
    }
    out
}

/// Which side is newer, in i128 so extreme mtimes/tolerances
/// cannot overflow (chief1641).
fn newer_side(left: Option<i64>, right: Option<i64>, tol: i128) -> Option<bool> {
    match (left, right) {
        (Some(x), Some(y)) if x as i128 - y as i128 > tol => Some(true),
        (Some(x), Some(y)) if y as i128 - x as i128 > tol => Some(false),
        _ => None,
    }
}

/// Compare two directory trees. Roots must exist and be
/// directories (a symlinked root is followed once, explicitly,
/// because the user picked it; links inside are never followed).
pub fn compare_folders(
    left: &Path,
    right: &Path,
    opts: &FolderCompareOptions,
    cancel: &AtomicBool,
) -> io::Result<FolderCompareReport> {
    for root in [left, right] {
        let meta = fs::metadata(root)?;
        if !meta.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("not a folder: {}", root.display()),
            ));
        }
    }
    let mut l = scan_side(left, "left", opts, cancel);
    let mut r = scan_side(right, "right", opts, cancel);

    // Hashing pass: only files present on both sides can need a
    // digest to decide identity (one-sided files are already
    // classified). `Always` also hashes those, for manifests/UI.
    let need_hash = |l: &FolderSideInfo, r: &FolderSideInfo| -> bool {
        match opts.hash {
            FolderHashMode::Never => false,
            // Always means every regular file, including the
            // file side of a type conflict (chief1641).
            FolderHashMode::Always => {
                l.kind == FolderCompareKind::File || r.kind == FolderCompareKind::File
            }
            FolderHashMode::WhenSizeMatches => {
                l.kind == FolderCompareKind::File
                    && r.kind == FolderCompareKind::File
                    && l.size == r.size
            }
        }
    };
    let mut failures = std::mem::take(&mut l.failures);
    failures.extend(std::mem::take(&mut r.failures));
    let mut total_failures = l.total_failures + r.total_failures;
    let mut cancelled = l.cancelled || r.cancelled;
    // Pairs where hashing was attempted but a digest is missing
    // afterwards: identity is unproven, never Identical
    // (chief1641).
    let mut hash_unproven: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    if !cancelled && opts.hash != FolderHashMode::Never {
        // Always hashes one-sided files on both sides, not just
        // the left (chief1641: the right-only branch was
        // missing, so manifests were asymmetric).
        // One-sided files hash when Always, or when an opposite
        // one-sided file shares their (nonzero) size: the
        // rename-candidate tier, bounded by plausible matches.
        let one_sided_sizes =
            |mine: &BTreeMap<String, FolderSideInfo>, theirs: &BTreeMap<String, FolderSideInfo>| {
                mine.iter()
                    .filter(|(rel, info)| {
                        info.kind == FolderCompareKind::File
                            && info.size > 0
                            && !theirs.contains_key(*rel)
                    })
                    .map(|(_, info)| info.size)
                    .collect::<std::collections::BTreeSet<u64>>()
            };
        let left_only_sizes = one_sided_sizes(&l.map, &r.map);
        let right_only_sizes = one_sided_sizes(&r.map, &l.map);
        let mut rels: Vec<String> = l
            .map
            .keys()
            .chain(r.map.keys())
            .filter(|rel| match (l.map.get(*rel), r.map.get(*rel)) {
                (Some(a), Some(b)) => need_hash(a, b),
                (Some(a), None) => {
                    a.kind == FolderCompareKind::File
                        && (opts.hash == FolderHashMode::Always
                            || right_only_sizes.contains(&a.size))
                }
                (None, Some(a)) => {
                    a.kind == FolderCompareKind::File
                        && (opts.hash == FolderHashMode::Always
                            || left_only_sizes.contains(&a.size))
                }
                _ => false,
            })
            .cloned()
            .collect();
        rels.sort();
        rels.dedup();
        for rel in rels {
            if cancel.load(Ordering::SeqCst) {
                cancelled = true;
                break;
            }
            for (side, root, map) in [("left", left, &mut l.map), ("right", right, &mut r.map)] {
                let is_file = map.get(&rel).map(|i| i.kind) == Some(FolderCompareKind::File);
                if !is_file {
                    continue;
                }
                let hash_path = join_rel(root, &rel);
                match hash_path
                    .as_deref()
                    .map(|path| hash_file_cancellable(path, cancel))
                    .unwrap_or_else(|| {
                        Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "unsafe relative path; refused",
                        ))
                    }) {
                    Ok(hex) => {
                        if let Some(info) = map.get_mut(&rel) {
                            info.sha256_hex = Some(hex);
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {
                        cancelled = true;
                    }
                    Err(e) => {
                        hash_unproven.insert(rel.clone());
                        record_failure(
                            &mut failures,
                            &mut total_failures,
                            side,
                            &rel,
                            format!("hash failed: {e}"),
                        )
                    }
                }
            }
            if cancelled {
                break;
            }
        }
    }

    let tol = opts.mtime_tolerance_secs as i128;
    let mut entries = Vec::new();
    let mut summary = FolderCompareSummary::default();
    let mut all_rels: Vec<&String> = l.map.keys().chain(r.map.keys()).collect();
    all_rels.sort();
    all_rels.dedup();
    for rel in all_rels {
        let li = l.map.get(rel).cloned();
        let ri = r.map.get(rel).cloned();
        if let Some(i) = &li {
            if i.kind == FolderCompareKind::File {
                summary.left_files += 1;
                summary.left_bytes = summary.left_bytes.saturating_add(i.size);
            }
        }
        if let Some(i) = &ri {
            if i.kind == FolderCompareKind::File {
                summary.right_files += 1;
                summary.right_bytes = summary.right_bytes.saturating_add(i.size);
            }
        }
        let (status, left_newer, reason) = match (&li, &ri) {
            (Some(_), None) => (FolderCompareStatus::OnlyLeft, None, "only on left".into()),
            (None, Some(_)) => (FolderCompareStatus::OnlyRight, None, "only on right".into()),
            (Some(a), Some(b)) => {
                if a.kind != b.kind {
                    (
                        FolderCompareStatus::TypeConflict,
                        None,
                        format!("{} on left, {} on right", a.kind.label(), b.kind.label()),
                    )
                } else if a.kind == FolderCompareKind::Symlink {
                    // Link mtimes drive update/two-way planning
                    // exactly like file mtimes (chief1641:
                    // previously always None, so update mode
                    // overwrote newer links and two-way always
                    // conflicted).
                    let newer = newer_side(a.mtime_secs, b.mtime_secs, tol);
                    if a.link_target == b.link_target {
                        (
                            FolderCompareStatus::Identical,
                            newer,
                            "same link target".into(),
                        )
                    } else {
                        (
                            FolderCompareStatus::Different,
                            newer,
                            "link target differs".into(),
                        )
                    }
                } else if a.kind != FolderCompareKind::File {
                    (FolderCompareStatus::Identical, None, "same kind".into())
                } else {
                    let newer = newer_side(a.mtime_secs, b.mtime_secs, tol);
                    if hash_unproven.contains(rel.as_str()) {
                        (
                            FolderCompareStatus::Different,
                            newer,
                            "hash unavailable; identity unproven".into(),
                        )
                    } else if let (Some(ha), Some(hb)) = (&a.sha256_hex, &b.sha256_hex) {
                        if ha == hb {
                            (
                                FolderCompareStatus::Identical,
                                newer,
                                "hash identical".into(),
                            )
                        } else {
                            (FolderCompareStatus::Different, newer, "hash differs".into())
                        }
                    } else if a.size != b.size {
                        (FolderCompareStatus::Different, newer, "size differs".into())
                    } else if newer.is_some() {
                        (
                            FolderCompareStatus::Different,
                            newer,
                            "mtime differs (unhashed)".into(),
                        )
                    } else {
                        (
                            FolderCompareStatus::Identical,
                            newer,
                            "size and mtime match".into(),
                        )
                    }
                }
            }
            (None, None) => unreachable!(),
        };
        match status {
            FolderCompareStatus::OnlyLeft => summary.only_left += 1,
            FolderCompareStatus::OnlyRight => summary.only_right += 1,
            FolderCompareStatus::Identical => summary.identical += 1,
            FolderCompareStatus::Different => summary.different += 1,
            FolderCompareStatus::TypeConflict => summary.type_conflicts += 1,
        }
        if status != FolderCompareStatus::Identical {
            let bytes = li
                .as_ref()
                .filter(|i| i.kind == FolderCompareKind::File)
                .map(|i| i.size)
                .unwrap_or(0)
                .max(
                    ri.as_ref()
                        .filter(|i| i.kind == FolderCompareKind::File)
                        .map(|i| i.size)
                        .unwrap_or(0),
                );
            summary.differing_bytes = summary.differing_bytes.saturating_add(bytes);
        }
        entries.push(FolderCompareEntry {
            rel: rel.clone(),
            status,
            left: li,
            right: ri,
            left_newer,
            reason,
        });
    }

    let name_collisions = all_name_collisions(&l.map, &r.map);
    let view = |kind: FolderNameCollisionKind| {
        name_collisions
            .iter()
            .filter(|g| g.kind == kind)
            .map(|g| (g.side, g.paths.clone()))
            .collect::<Vec<_>>()
    };
    let collisions = view(FolderNameCollisionKind::Case);
    let normalization_collisions = view(FolderNameCollisionKind::Normalization);

    // Rename/move pairing over one-sided hashed files.
    // Entries are sorted, so bucket members are sorted and the
    // i-th/i-th pairing is walk-order independent.
    let mut buckets: BTreeMap<(u64, String), (Vec<String>, Vec<String>)> = BTreeMap::new();
    for e in &entries {
        let (side_info, is_left) = match e.status {
            FolderCompareStatus::OnlyLeft => (&e.left, true),
            FolderCompareStatus::OnlyRight => (&e.right, false),
            _ => continue,
        };
        if let Some(info) = side_info {
            if info.kind == FolderCompareKind::File && info.size > 0 {
                if let Some(hash) = &info.sha256_hex {
                    let bucket = buckets.entry((info.size, hash.clone())).or_default();
                    if is_left {
                        bucket.0.push(e.rel.clone());
                    } else {
                        bucket.1.push(e.rel.clone());
                    }
                }
            }
        }
    }
    let mut renames = Vec::new();
    for ((size, hash), (lefts, rights)) in buckets {
        let ambiguous = lefts.len() > 1 || rights.len() > 1;
        for (left_rel, right_rel) in lefts.into_iter().zip(rights) {
            let case_only = left_rel != right_rel
                && rel_equivalence_key(&left_rel, FolderNameCollisionKind::Case)
                    == rel_equivalence_key(&right_rel, FolderNameCollisionKind::Case);
            let normalization_only = left_rel != right_rel
                && !case_only
                && rel_equivalence_key(&left_rel, FolderNameCollisionKind::Normalization)
                    == rel_equivalence_key(&right_rel, FolderNameCollisionKind::Normalization);
            renames.push(FolderRenameCandidate {
                left_rel,
                right_rel,
                size,
                sha256_hex: hash.clone(),
                ambiguous,
                case_only,
                normalization_only,
            });
        }
    }
    renames.sort_by(|a, b| {
        a.left_rel
            .cmp(&b.left_rel)
            .then_with(|| a.right_rel.cmp(&b.right_rel))
    });

    let non_utf8_entries = entries
        .iter()
        .filter(|e| compare_rel_has_non_utf8(&e.rel))
        .count();
    Ok(FolderCompareReport {
        left_root: left.to_path_buf(),
        right_root: right.to_path_buf(),
        entries,
        summary,
        failures,
        total_failures,
        truncated: l.truncated || r.truncated,
        cancelled,
        case_collisions: collisions,
        normalization_collisions,
        name_collisions,
        renames,
        non_utf8_entries,
    })
}

// ------------------------------------------------------------------
// Sync planning
// ------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FolderSyncMode {
    /// Right becomes an exact copy of left (extras deleted).
    MirrorLeftToRight,
    /// Left becomes an exact copy of right (extras deleted).
    MirrorRightToLeft,
    /// Copy new/changed left items right; never delete, never
    /// overwrite a newer right file with an older left one.
    UpdateLeftToRight,
    /// Copy new/changed right items left; never delete, never
    /// overwrite a newer left file with an older right one.
    UpdateRightToLeft,
    /// Newest wins per file; one-sided items copy across; never
    /// delete. Ties with different content are conflicts.
    TwoWayNewest,
}

impl FolderSyncMode {
    pub fn label(&self) -> &'static str {
        match self {
            FolderSyncMode::MirrorLeftToRight => "mirror_left_to_right",
            FolderSyncMode::MirrorRightToLeft => "mirror_right_to_left",
            FolderSyncMode::UpdateLeftToRight => "update_left_to_right",
            FolderSyncMode::UpdateRightToLeft => "update_right_to_left",
            FolderSyncMode::TwoWayNewest => "two_way_newest",
        }
    }
    pub fn deletes(&self) -> bool {
        matches!(
            self,
            FolderSyncMode::MirrorLeftToRight | FolderSyncMode::MirrorRightToLeft
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FolderSyncActionKind {
    CopyLeftToRight,
    CopyRightToLeft,
    DeleteRight,
    DeleteLeft,
    /// Needs a human decision; apply skips it and reports it.
    Conflict,
    Skip,
}

impl FolderSyncActionKind {
    pub fn label(&self) -> &'static str {
        match self {
            FolderSyncActionKind::CopyLeftToRight => "copy_left_to_right",
            FolderSyncActionKind::CopyRightToLeft => "copy_right_to_left",
            FolderSyncActionKind::DeleteRight => "delete_right",
            FolderSyncActionKind::DeleteLeft => "delete_left",
            FolderSyncActionKind::Conflict => "conflict",
            FolderSyncActionKind::Skip => "skip",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FolderSyncAction {
    pub rel: String,
    pub kind: FolderSyncActionKind,
    pub entry_kind: FolderCompareKind,
    /// Bytes to copy (files); 0 otherwise.
    pub bytes: u64,
    pub reason: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FolderSyncSummary {
    pub copies: usize,
    pub deletes: usize,
    pub conflicts: usize,
    pub skips: usize,
    pub copy_bytes: u64,
    pub delete_bytes: u64,
}

#[derive(Clone, Debug)]
pub struct FolderSyncPlan {
    pub mode: FolderSyncMode,
    pub left_root: PathBuf,
    pub right_root: PathBuf,
    pub actions: Vec<FolderSyncAction>,
    pub summary: FolderSyncSummary,
    /// Plan was built from a truncated/cancelled comparison:
    /// applying it could delete items the scan never saw. Apply
    /// refuses mirror deletes from such a plan.
    pub from_partial_scan: bool,
}

impl FolderSyncPlan {
    pub fn summary_line(&self) -> String {
        format!(
            "{}: {} copies ({} bytes), {} deletes, {} conflicts, {} skips",
            self.mode.label(),
            self.summary.copies,
            self.summary.copy_bytes,
            self.summary.deletes,
            self.summary.conflicts,
            self.summary.skips
        )
    }
}

/// Build a sync plan from a comparison. Pure: no filesystem I/O.
pub fn plan_folder_sync(report: &FolderCompareReport, mode: FolderSyncMode) -> FolderSyncPlan {
    let mut actions = Vec::new();
    let mut summary = FolderSyncSummary::default();
    let mut push = |rel: &str,
                    kind: FolderSyncActionKind,
                    entry_kind: FolderCompareKind,
                    bytes: u64,
                    reason: &str,
                    summary: &mut FolderSyncSummary| {
        match kind {
            FolderSyncActionKind::CopyLeftToRight | FolderSyncActionKind::CopyRightToLeft => {
                summary.copies += 1;
                summary.copy_bytes = summary.copy_bytes.saturating_add(bytes);
            }
            FolderSyncActionKind::DeleteLeft | FolderSyncActionKind::DeleteRight => {
                summary.deletes += 1;
                summary.delete_bytes = summary.delete_bytes.saturating_add(bytes);
            }
            FolderSyncActionKind::Conflict => summary.conflicts += 1,
            FolderSyncActionKind::Skip => summary.skips += 1,
        }
        actions.push(FolderSyncAction {
            rel: rel.to_string(),
            kind,
            entry_kind,
            bytes,
            reason: reason.to_string(),
        });
    };

    // Relative paths that collide with a distinct spelling
    // under either volume rule (Windows case equivalence or
    // canonical/normalization equivalence), computed from the
    // entries themselves (not trusting the report fields): no
    // copy or delete is planned for them in any mode, because
    // on a volume that merges the pair the actions destroy
    // the surviving file. A human resolves the spelling
    // first. The equivalences stay separate (not transitive
    // together); a path can collide under both.
    let colliding_under = |kind: FolderNameCollisionKind| {
        let mut groups: BTreeMap<String, Vec<&str>> = BTreeMap::new();
        for e in &report.entries {
            groups
                .entry(rel_equivalence_key(&e.rel, kind))
                .or_default()
                .push(e.rel.as_str());
        }
        groups
            .values()
            .filter(|group| group.len() > 1)
            .flat_map(|group| group.iter().copied())
            .collect::<std::collections::BTreeSet<&str>>()
    };
    let case_colliding = colliding_under(FolderNameCollisionKind::Case);
    let normalization_colliding = colliding_under(FolderNameCollisionKind::Normalization);

    for e in &report.entries {
        let case_hit = case_colliding.contains(e.rel.as_str());
        let normalization_hit = normalization_colliding.contains(e.rel.as_str());
        if e.status != FolderCompareStatus::Identical && (case_hit || normalization_hit) {
            push(
                &e.rel,
                FolderSyncActionKind::Conflict,
                e.left
                    .as_ref()
                    .or(e.right.as_ref())
                    .map(|i| i.kind)
                    .unwrap_or(FolderCompareKind::Other),
                0,
                match (case_hit, normalization_hit) {
                    (true, true) => "name collides with a different spelling on case-insensitive and normalization-insensitive volumes; resolve the spelling first",
                    (true, false) => "name collides with a different spelling on case-insensitive volumes; resolve the spelling first",
                    _ => "name collides with a different spelling on normalization-insensitive volumes (macOS/APFS); resolve the spelling first",
                },
                &mut summary,
            );
            continue;
        }
        let lkind = e.left.as_ref().map(|i| i.kind);
        let rkind = e.right.as_ref().map(|i| i.kind);
        let lbytes = e.left.as_ref().map(|i| i.size).unwrap_or(0);
        let rbytes = e.right.as_ref().map(|i| i.size).unwrap_or(0);
        match e.status {
            FolderCompareStatus::Identical => {}
            FolderCompareStatus::OnlyLeft => {
                let k = lkind.unwrap_or(FolderCompareKind::Other);
                match mode {
                    FolderSyncMode::MirrorLeftToRight
                    | FolderSyncMode::UpdateLeftToRight
                    | FolderSyncMode::TwoWayNewest => push(
                        &e.rel,
                        FolderSyncActionKind::CopyLeftToRight,
                        k,
                        lbytes,
                        "only on left",
                        &mut summary,
                    ),
                    FolderSyncMode::MirrorRightToLeft => push(
                        &e.rel,
                        FolderSyncActionKind::DeleteLeft,
                        k,
                        lbytes,
                        "extra on left (mirror)",
                        &mut summary,
                    ),
                    FolderSyncMode::UpdateRightToLeft => push(
                        &e.rel,
                        FolderSyncActionKind::Skip,
                        k,
                        0,
                        "only on left; update direction is right to left",
                        &mut summary,
                    ),
                }
            }
            FolderCompareStatus::OnlyRight => {
                let k = rkind.unwrap_or(FolderCompareKind::Other);
                match mode {
                    FolderSyncMode::MirrorRightToLeft
                    | FolderSyncMode::UpdateRightToLeft
                    | FolderSyncMode::TwoWayNewest => push(
                        &e.rel,
                        FolderSyncActionKind::CopyRightToLeft,
                        k,
                        rbytes,
                        "only on right",
                        &mut summary,
                    ),
                    FolderSyncMode::MirrorLeftToRight => push(
                        &e.rel,
                        FolderSyncActionKind::DeleteRight,
                        k,
                        rbytes,
                        "extra on right (mirror)",
                        &mut summary,
                    ),
                    FolderSyncMode::UpdateLeftToRight => push(
                        &e.rel,
                        FolderSyncActionKind::Skip,
                        k,
                        0,
                        "only on right; update direction is left to right",
                        &mut summary,
                    ),
                }
            }
            FolderCompareStatus::Different => {
                let k = lkind.unwrap_or(FolderCompareKind::File);
                match mode {
                    FolderSyncMode::MirrorLeftToRight => push(
                        &e.rel,
                        FolderSyncActionKind::CopyLeftToRight,
                        k,
                        lbytes,
                        &e.reason,
                        &mut summary,
                    ),
                    FolderSyncMode::MirrorRightToLeft => push(
                        &e.rel,
                        FolderSyncActionKind::CopyRightToLeft,
                        k,
                        rbytes,
                        &e.reason,
                        &mut summary,
                    ),
                    FolderSyncMode::UpdateLeftToRight => {
                        if e.left_newer == Some(false) {
                            push(
                                &e.rel,
                                FolderSyncActionKind::Skip,
                                k,
                                0,
                                "right is newer; update never overwrites newer",
                                &mut summary,
                            );
                        } else {
                            push(
                                &e.rel,
                                FolderSyncActionKind::CopyLeftToRight,
                                k,
                                lbytes,
                                &e.reason,
                                &mut summary,
                            );
                        }
                    }
                    FolderSyncMode::UpdateRightToLeft => {
                        if e.left_newer == Some(true) {
                            push(
                                &e.rel,
                                FolderSyncActionKind::Skip,
                                k,
                                0,
                                "left is newer; update never overwrites newer",
                                &mut summary,
                            );
                        } else {
                            push(
                                &e.rel,
                                FolderSyncActionKind::CopyRightToLeft,
                                k,
                                rbytes,
                                &e.reason,
                                &mut summary,
                            );
                        }
                    }
                    FolderSyncMode::TwoWayNewest => match e.left_newer {
                        Some(true) => push(
                            &e.rel,
                            FolderSyncActionKind::CopyLeftToRight,
                            k,
                            lbytes,
                            "left is newer",
                            &mut summary,
                        ),
                        Some(false) => push(
                            &e.rel,
                            FolderSyncActionKind::CopyRightToLeft,
                            k,
                            rbytes,
                            "right is newer",
                            &mut summary,
                        ),
                        None => push(
                            &e.rel,
                            FolderSyncActionKind::Conflict,
                            k,
                            0,
                            "content differs but neither side is newer",
                            &mut summary,
                        ),
                    },
                }
            }
            FolderCompareStatus::TypeConflict => {
                // Replacing a folder with a file (or vice versa)
                // destroys a tree; only mirror mode may do it, and
                // apply executes it as delete-then-copy of the
                // single conflicting path. Other modes conflict.
                match mode {
                    FolderSyncMode::MirrorLeftToRight => push(
                        &e.rel,
                        FolderSyncActionKind::CopyLeftToRight,
                        lkind.unwrap_or(FolderCompareKind::Other),
                        lbytes,
                        "type conflict; mirror replaces right",
                        &mut summary,
                    ),
                    FolderSyncMode::MirrorRightToLeft => push(
                        &e.rel,
                        FolderSyncActionKind::CopyRightToLeft,
                        rkind.unwrap_or(FolderCompareKind::Other),
                        rbytes,
                        "type conflict; mirror replaces left",
                        &mut summary,
                    ),
                    _ => push(
                        &e.rel,
                        FolderSyncActionKind::Conflict,
                        lkind.unwrap_or(FolderCompareKind::Other),
                        0,
                        "type conflict needs a decision",
                        &mut summary,
                    ),
                }
            }
        }
    }

    // Deterministic execution-friendly order: copies shallow
    // first (parents before children), deletes deepest first,
    // then conflicts/skips. Stable within a depth by rel path.
    let depth = |rel: &str| rel.matches('/').count();
    actions.sort_by(|a, b| {
        let rank = |k: FolderSyncActionKind| match k {
            FolderSyncActionKind::CopyLeftToRight | FolderSyncActionKind::CopyRightToLeft => 0,
            FolderSyncActionKind::DeleteLeft | FolderSyncActionKind::DeleteRight => 1,
            FolderSyncActionKind::Conflict => 2,
            FolderSyncActionKind::Skip => 3,
        };
        let (ra, rb) = (rank(a.kind), rank(b.kind));
        ra.cmp(&rb).then_with(|| {
            if ra == 1 {
                depth(&b.rel).cmp(&depth(&a.rel)).then(a.rel.cmp(&b.rel))
            } else {
                depth(&a.rel).cmp(&depth(&b.rel)).then(a.rel.cmp(&b.rel))
            }
        })
    });

    FolderSyncPlan {
        mode,
        left_root: report.left_root.clone(),
        right_root: report.right_root.clone(),
        actions,
        summary,
        from_partial_scan: report.truncated || report.cancelled,
    }
}

// ------------------------------------------------------------------
// Applying a plan
// ------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct FolderSyncApplyOptions {
    /// Report what would happen; write nothing.
    pub dry_run: bool,
    /// Hash each copied file afterwards and compare with the
    /// source digest (computed during the copy).
    pub verify_copies: bool,
}

impl Default for FolderSyncApplyOptions {
    fn default() -> Self {
        FolderSyncApplyOptions {
            dry_run: false,
            verify_copies: false,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FolderSyncApplyReport {
    pub copied: usize,
    pub deleted: usize,
    pub conflicts: usize,
    pub skipped: usize,
    pub bytes_copied: u64,
    pub failures: Vec<FolderCompareFailure>,
    pub total_failures: u64,
    pub cancelled: bool,
    pub dry_run: bool,
}

impl FolderSyncApplyReport {
    pub fn is_complete(&self) -> bool {
        self.total_failures == 0 && !self.cancelled && self.conflicts == 0
    }
    pub fn summary_line(&self) -> String {
        format!(
            "{}copied {}, deleted {}, conflicts {}, skipped {}, {} failure(s){}",
            if self.dry_run { "dry run: " } else { "" },
            self.copied,
            self.deleted,
            self.conflicts,
            self.skipped,
            self.total_failures,
            if self.cancelled { ", cancelled" } else { "" }
        )
    }
}

/// Validate a plan relative path and join it under `root`.
/// Rejects absolute paths, `..`, empty components, and the root
/// itself — a plan is data and must never escape its root.
fn join_rel(root: &Path, rel: &str) -> Option<PathBuf> {
    // Percent-escapes decode to the exact OS name (chief1511);
    // `decode_compare_rel` refuses every unsafe shape, literal
    // or escape-decoded, before anything is joined.
    let out = root.join(decode_compare_rel(rel)?);
    // Belt and braces: the joined path must be strictly under root.
    if out == root {
        return None;
    }
    for c in out.components() {
        if matches!(c, Component::ParentDir) {
            return None;
        }
    }
    Some(out)
}

/// Refuse when any existing intermediate component of `path`
/// below `root` is a symlink (chief1541). The scan never
/// descends into symlinked directories, so a symlinked
/// intermediate at apply time is a swap or a crafted plan, and
/// following it would read/write/delete outside the root. The
/// final component is exempt: deleting or replacing a link
/// itself is a legitimate sync action.
fn refuse_symlinked_intermediates(root: &Path, path: &Path) -> io::Result<()> {
    let Ok(rel) = path.strip_prefix(root) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path is outside its sync root; refusing",
        ));
    };
    let comps: Vec<_> = rel.components().collect();
    let mut cur = root.to_path_buf();
    for comp in comps.iter().take(comps.len().saturating_sub(1)) {
        cur.push(comp.as_os_str());
        if let Ok(meta) = fs::symlink_metadata(&cur) {
            if meta.file_type().is_symlink() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "intermediate folder is a link; refusing to follow it outside the sync root",
                ));
            }
        }
    }
    Ok(())
}

fn roots_overlap(left: &Path, right: &Path) -> bool {
    let l = fs::canonicalize(left).unwrap_or_else(|_| left.to_path_buf());
    let r = fs::canonicalize(right).unwrap_or_else(|_| right.to_path_buf());
    l == r || l.starts_with(&r) || r.starts_with(&l)
}

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn copy_file_atomic(
    src_root: &Path,
    src: &Path,
    dst_root: &Path,
    dst: &Path,
    verify: bool,
    cancel: &AtomicBool,
) -> io::Result<u64> {
    // A file action whose source became a link (or whose path
    // now crosses one) must not copy outside content in
    // (chief1541).
    refuse_symlinked_intermediates(src_root, src)?;
    match fs::symlink_metadata(src) {
        Ok(meta) if meta.is_file() && !meta.file_type().is_symlink() => {}
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "source is no longer a regular file; refusing to copy it",
            ));
        }
        Err(e) => return Err(e),
    }
    let parent = dst
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no parent folder"))?;
    // Check before creating (create_dir_all would follow a
    // symlinked ancestor and create folders outside), then
    // again after, in case the chain changed under us.
    refuse_symlinked_intermediates(dst_root, dst)?;
    fs::create_dir_all(parent)?;
    refuse_symlinked_intermediates(dst_root, dst)?;
    if let Ok(meta) = fs::symlink_metadata(parent) {
        if meta.file_type().is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "destination parent is a link; refusing to write through it",
            ));
        }
    }
    // Exclusive-create the temp sibling (chief1541): a
    // pre-planted symlink at the predictable temp name must
    // never be truncated/written through.
    let (tmp, tmp_file) = {
        let mut attempt = None;
        for _ in 0..100 {
            let n = TEMP_COUNTER.fetch_add(1, Ordering::SeqCst);
            let candidate = parent.join(format!(".crabby-sync-{}-{}.tmp", std::process::id(), n));
            match fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&candidate)
            {
                Ok(file) => {
                    attempt = Some((candidate, file));
                    break;
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        attempt
            .ok_or_else(|| io::Error::new(io::ErrorKind::AlreadyExists, "no free sync temp name"))?
    };
    let result = (|| -> io::Result<u64> {
        let mut input = fs::File::open(src)?;
        let src_meta = input.metadata()?;
        let mut output = tmp_file;
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 64 * 1024];
        let mut total: u64 = 0;
        loop {
            if cancel.load(Ordering::SeqCst) {
                return Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled"));
            }
            let read = input.read(&mut buf)?;
            if read == 0 {
                break;
            }
            output.write_all(&buf[..read])?;
            hasher.update(&buf[..read]);
            total = total.saturating_add(read as u64);
        }
        output.flush()?;
        // Preserve permissions + mtime before the rename so the
        // destination never appears with wrong metadata.
        let _ = output.set_permissions(src_meta.permissions());
        if let Ok(mtime) = src_meta.modified() {
            let _ = output.set_modified(mtime);
        }
        drop(output);
        drop(input);
        // Replace destination: if it is a folder/link (type
        // conflict under mirror), remove it first — rename over
        // a non-empty folder would fail.
        if let Ok(meta) = fs::symlink_metadata(dst) {
            if meta.is_dir() && !meta.file_type().is_symlink() {
                fs::remove_dir_all(dst)?;
            } else if meta.file_type().is_symlink() {
                fs::remove_file(dst)?;
            }
        }
        fs::rename(&tmp, dst)?;
        if verify {
            let expected = crate::sha256::to_hex(&hasher.finalize());
            let actual = hash_file_cancellable(dst, cancel)?;
            if actual != expected {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "post-copy verification failed: digest mismatch",
                ));
            }
        }
        Ok(total)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

fn remove_path(path: &Path) -> io::Result<()> {
    let meta = fs::symlink_metadata(path)?;
    if meta.is_dir() && !meta.file_type().is_symlink() {
        // remove_dir_all does not follow symlinked dirs inside.
        fs::remove_dir_all(path)
    } else {
        fs::remove_file(path)
    }
}

fn copy_link(src_root: &Path, src: &Path, dst_root: &Path, dst: &Path) -> io::Result<()> {
    refuse_symlinked_intermediates(src_root, src)?;
    let target = fs::read_link(src)?;
    refuse_symlinked_intermediates(dst_root, dst)?;
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    refuse_symlinked_intermediates(dst_root, dst)?;
    if fs::symlink_metadata(dst).is_ok() {
        remove_path(dst)?;
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&target, dst)
    }
    #[cfg(not(unix))]
    {
        let _ = target;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "creating links is not supported on this platform yet",
        ))
    }
}

/// Apply a sync plan. `progress` is called after each action
/// with (done, total). Conflicts and skips are counted, never
/// executed. Mirror deletes from a partial scan are refused
/// wholesale (the scan may simply not have seen the "extra").
pub fn apply_folder_sync_plan(
    plan: &FolderSyncPlan,
    opts: &FolderSyncApplyOptions,
    cancel: &AtomicBool,
    progress: &mut dyn FnMut(usize, usize),
) -> io::Result<FolderSyncApplyReport> {
    if roots_overlap(&plan.left_root, &plan.right_root) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "folders overlap (same folder or one inside the other); refusing to sync",
        ));
    }
    if plan.from_partial_scan && plan.mode.deletes() && !opts.dry_run {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "plan came from a truncated/cancelled scan; mirror deletes refused",
        ));
    }
    let mut report = FolderSyncApplyReport {
        dry_run: opts.dry_run,
        ..Default::default()
    };
    let total = plan.actions.len();
    for (i, action) in plan.actions.iter().enumerate() {
        if cancel.load(Ordering::SeqCst) {
            report.cancelled = true;
            break;
        }
        progress(i, total);
        let (src_root, dst_root) = match action.kind {
            FolderSyncActionKind::CopyLeftToRight => (&plan.left_root, &plan.right_root),
            FolderSyncActionKind::CopyRightToLeft => (&plan.right_root, &plan.left_root),
            FolderSyncActionKind::DeleteRight => (&plan.right_root, &plan.right_root),
            FolderSyncActionKind::DeleteLeft => (&plan.left_root, &plan.left_root),
            FolderSyncActionKind::Conflict => {
                report.conflicts += 1;
                continue;
            }
            FolderSyncActionKind::Skip => {
                report.skipped += 1;
                continue;
            }
        };
        let Some(dst) = join_rel(dst_root, &action.rel) else {
            record_failure(
                &mut report.failures,
                &mut report.total_failures,
                "apply",
                &action.rel,
                "unsafe relative path in plan; refused".into(),
            );
            continue;
        };
        // Containment is judged even for a dry run, so its
        // counts never promise an escaping action (chief1541).
        if let Err(e) = refuse_symlinked_intermediates(dst_root, &dst) {
            record_failure(
                &mut report.failures,
                &mut report.total_failures,
                "apply",
                &action.rel,
                e.to_string(),
            );
            continue;
        }
        if opts.dry_run {
            match action.kind {
                FolderSyncActionKind::CopyLeftToRight | FolderSyncActionKind::CopyRightToLeft => {
                    report.copied += 1;
                    report.bytes_copied = report.bytes_copied.saturating_add(action.bytes);
                }
                _ => report.deleted += 1,
            }
            continue;
        }
        let outcome: io::Result<u64> = match action.kind {
            FolderSyncActionKind::CopyLeftToRight | FolderSyncActionKind::CopyRightToLeft => {
                let Some(src) = join_rel(src_root, &action.rel) else {
                    record_failure(
                        &mut report.failures,
                        &mut report.total_failures,
                        "apply",
                        &action.rel,
                        "unsafe relative path in plan; refused".into(),
                    );
                    continue;
                };
                match action.entry_kind {
                    FolderCompareKind::Directory => {
                        // Mirror type conflict: a file/link may sit
                        // where the folder belongs.
                        let prep = match fs::symlink_metadata(&dst) {
                            Ok(m) if !(m.is_dir() && !m.file_type().is_symlink()) => {
                                remove_path(&dst)
                            }
                            _ => Ok(()),
                        };
                        prep.and_then(|_| refuse_symlinked_intermediates(dst_root, &dst))
                            .and_then(|_| fs::create_dir_all(&dst))
                            .map(|_| 0)
                    }
                    FolderCompareKind::Symlink => {
                        copy_link(src_root, &src, dst_root, &dst).map(|_| 0)
                    }
                    FolderCompareKind::File => {
                        copy_file_atomic(src_root, &src, dst_root, &dst, opts.verify_copies, cancel)
                    }
                    FolderCompareKind::Other => Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "special files are not copied",
                    )),
                }
            }
            FolderSyncActionKind::DeleteLeft | FolderSyncActionKind::DeleteRight => {
                // A folder delete whose children were already
                // deleted individually may find nothing; that is
                // success, not failure.
                match remove_path(&dst) {
                    Ok(()) => Ok(0),
                    // NotFound: already deleted with its parent.
                    // NotADirectory: an ancestor was replaced by a
                    // file while resolving a type conflict, so
                    // this descendant is already gone with it.
                    Err(e)
                        if e.kind() == io::ErrorKind::NotFound
                            || e.kind() == io::ErrorKind::NotADirectory =>
                    {
                        Ok(0)
                    }
                    Err(e) => Err(e),
                }
            }
            _ => unreachable!(),
        };
        match outcome {
            Ok(bytes) => match action.kind {
                FolderSyncActionKind::CopyLeftToRight | FolderSyncActionKind::CopyRightToLeft => {
                    report.copied += 1;
                    report.bytes_copied = report.bytes_copied.saturating_add(bytes);
                }
                _ => report.deleted += 1,
            },
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {
                report.cancelled = true;
                break;
            }
            Err(e) => record_failure(
                &mut report.failures,
                &mut report.total_failures,
                "apply",
                &action.rel,
                e.to_string(),
            ),
        }
    }
    progress(total, total);
    Ok(report)
}

/// Convenience: compare + plan + apply in one call.
pub fn sync_folders(
    left: &Path,
    right: &Path,
    compare_opts: &FolderCompareOptions,
    mode: FolderSyncMode,
    apply_opts: &FolderSyncApplyOptions,
    cancel: &AtomicBool,
) -> io::Result<(FolderCompareReport, FolderSyncPlan, FolderSyncApplyReport)> {
    let report = compare_folders(left, right, compare_opts, cancel)?;
    let plan = plan_folder_sync(&report, mode);
    let applied = apply_folder_sync_plan(&plan, apply_opts, cancel, &mut |_, _| {})?;
    Ok((report, plan, applied))
}

/// Render a comparison as plain text for logs / clipboard /
/// agent answers. Bounded by `max_lines` with an honest tail.
pub fn format_folder_compare_report(report: &FolderCompareReport, max_lines: usize) -> String {
    let mut out = format!(
        "Left:  {}\nRight: {}\n{}\n",
        escape_display_text(&report.left_root.to_string_lossy()),
        escape_display_text(&report.right_root.to_string_lossy()),
        report.summary_line()
    );
    let mut lines = 0usize;
    for e in report.differences() {
        if lines >= max_lines {
            out.push_str(&format!(
                "... and {} more difference(s)\n",
                report.differences().count() - lines
            ));
            break;
        }
        out.push_str(&format!(
            "{:<14} {} ({})\n",
            e.status.label(),
            escape_display_text(&e.rel),
            escape_display_text(&e.reason)
        ));
        lines += 1;
    }
    if report.non_utf8_entries > 0 {
        out.push_str(&format!(
            "{} entr{} with non-UTF-8 names (percent-escaped, compared byte-exactly)\n",
            report.non_utf8_entries,
            if report.non_utf8_entries == 1 {
                "y"
            } else {
                "ies"
            }
        ));
    }
    for rename in &report.renames {
        out.push_str(&format!(
            "probable rename{}: {} -> {} ({} bytes)\n",
            if rename.ambiguous { " (ambiguous)" } else { "" },
            escape_display_text(&rename.left_rel),
            escape_display_text(&rename.right_rel),
            rename.size
        ));
    }
    for group in &report.name_collisions {
        out.push_str(&format!(
            "{} collision on {}: {}\n",
            group.kind.label(),
            escape_display_text(group.side),
            escape_display_text(&group.paths.join(", "))
        ));
    }
    out
}

/// Set a file's mtime (seconds) — used by tests and by callers
/// repairing timestamps after a sync.
pub fn set_mtime_secs(path: &Path, secs: i64) -> io::Result<()> {
    let file = fs::OpenOptions::new().write(true).open(path)?;
    let when = if secs >= 0 {
        UNIX_EPOCH + Duration::from_secs(secs as u64)
    } else {
        UNIX_EPOCH - Duration::from_secs(secs.unsigned_abs())
    };
    file.set_modified(when)
}

pub fn system_time_secs(t: SystemTime) -> Option<i64> {
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => Some(d.as_secs() as i64),
        Err(e) => Some(-(e.duration().as_secs() as i64)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(tag: &str) -> TempDir {
            let n = TEMP_COUNTER.fetch_add(1, Ordering::SeqCst);
            let p = std::env::temp_dir().join(format!(
                "crabby-compare-{}-{}-{}",
                std::process::id(),
                tag,
                n
            ));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).unwrap();
            TempDir(p)
        }
        fn write(&self, rel: &str, bytes: &[u8]) -> PathBuf {
            let p = self.0.join(rel);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(&p, bytes).unwrap();
            p
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn no_cancel() -> AtomicBool {
        AtomicBool::new(false)
    }

    fn fixture() -> (TempDir, TempDir) {
        let l = TempDir::new("l");
        let r = TempDir::new("r");
        l.write("same.txt", b"same");
        r.write("same.txt", b"same");
        l.write("only-left.txt", b"L");
        r.write("only-right.txt", b"R");
        l.write("changed.txt", b"left version longer");
        r.write("changed.txt", b"right");
        l.write("sub/nested.txt", b"nested");
        (l, r)
    }

    #[test]
    fn compare_classifies_every_status() {
        let (l, r) = fixture();
        // Type conflict: file vs folder.
        l.write("conflict", b"file");
        fs::create_dir_all(r.path().join("conflict")).unwrap();
        let report = compare_folders(
            l.path(),
            r.path(),
            &FolderCompareOptions::default(),
            &no_cancel(),
        )
        .unwrap();
        let by_rel: BTreeMap<&str, &FolderCompareEntry> =
            report.entries.iter().map(|e| (e.rel.as_str(), e)).collect();
        assert_eq!(by_rel["same.txt"].status, FolderCompareStatus::Identical);
        assert_eq!(
            by_rel["only-left.txt"].status,
            FolderCompareStatus::OnlyLeft
        );
        assert_eq!(
            by_rel["only-right.txt"].status,
            FolderCompareStatus::OnlyRight
        );
        assert_eq!(by_rel["changed.txt"].status, FolderCompareStatus::Different);
        assert_eq!(by_rel["conflict"].status, FolderCompareStatus::TypeConflict);
        assert_eq!(by_rel["sub"].status, FolderCompareStatus::OnlyLeft);
        assert_eq!(
            by_rel["sub/nested.txt"].status,
            FolderCompareStatus::OnlyLeft
        );
        assert!(!report.summary.is_identical());
        assert_eq!(report.summary.type_conflicts, 1);
        assert!(report.summary.differing_bytes > 0);
    }

    #[test]
    fn touched_but_identical_is_identical_with_hashing() {
        let l = TempDir::new("hl");
        let r = TempDir::new("hr");
        let a = l.write("f.txt", b"identical bytes");
        let b = r.write("f.txt", b"identical bytes");
        set_mtime_secs(&a, 1_000_000).unwrap();
        set_mtime_secs(&b, 2_000_000).unwrap();
        let hashed = compare_folders(
            l.path(),
            r.path(),
            &FolderCompareOptions::default(),
            &no_cancel(),
        )
        .unwrap();
        assert_eq!(hashed.entries[0].status, FolderCompareStatus::Identical);
        assert!(hashed.entries[0]
            .left
            .as_ref()
            .unwrap()
            .sha256_hex
            .is_some());
        // Without hashing the mtime gap reports Different, with
        // the newer side identified.
        let opts = FolderCompareOptions {
            hash: FolderHashMode::Never,
            ..Default::default()
        };
        let quick = compare_folders(l.path(), r.path(), &opts, &no_cancel()).unwrap();
        assert_eq!(quick.entries[0].status, FolderCompareStatus::Different);
        assert_eq!(quick.entries[0].left_newer, Some(false));
    }

    #[test]
    fn same_size_same_mtime_stealth_edit_needs_always_hash() {
        let l = TempDir::new("sl");
        let r = TempDir::new("sr");
        let a = l.write("f.txt", b"aaaa");
        let b = r.write("f.txt", b"bbbb");
        set_mtime_secs(&a, 1_500_000).unwrap();
        set_mtime_secs(&b, 1_500_000).unwrap();
        // WhenSizeMatches hashes same-size files, so it catches it.
        let report = compare_folders(
            l.path(),
            r.path(),
            &FolderCompareOptions::default(),
            &no_cancel(),
        )
        .unwrap();
        assert_eq!(report.entries[0].status, FolderCompareStatus::Different);
        assert_eq!(report.entries[0].reason, "hash differs");
    }

    #[test]
    fn mirror_makes_right_identical_and_deletes_extras() {
        let (l, r) = fixture();
        let opts = FolderCompareOptions::default();
        let (_, plan, applied) = sync_folders(
            l.path(),
            r.path(),
            &opts,
            FolderSyncMode::MirrorLeftToRight,
            &FolderSyncApplyOptions {
                dry_run: false,
                verify_copies: true,
            },
            &no_cancel(),
        )
        .unwrap();
        assert!(applied.is_complete(), "{}", applied.summary_line());
        assert!(plan.summary.deletes >= 1);
        assert!(!r.path().join("only-right.txt").exists());
        assert_eq!(
            fs::read(r.path().join("changed.txt")).unwrap(),
            b"left version longer"
        );
        assert_eq!(
            fs::read(r.path().join("sub/nested.txt")).unwrap(),
            b"nested"
        );
        let after = compare_folders(l.path(), r.path(), &opts, &no_cancel()).unwrap();
        assert!(after.summary.is_identical(), "{}", after.summary_line());
    }

    #[test]
    fn mirror_resolves_type_conflict_both_ways() {
        let l = TempDir::new("tl");
        let r = TempDir::new("tr");
        l.write("thing", b"now a file");
        r.write("thing/inner.txt", b"was a folder");
        let (_, _, applied) = sync_folders(
            l.path(),
            r.path(),
            &FolderCompareOptions::default(),
            FolderSyncMode::MirrorLeftToRight,
            &FolderSyncApplyOptions::default(),
            &no_cancel(),
        )
        .unwrap();
        assert_eq!(applied.total_failures, 0, "{:?}", applied.failures);
        assert_eq!(fs::read(r.path().join("thing")).unwrap(), b"now a file");
    }

    #[test]
    fn update_never_overwrites_newer_and_never_deletes() {
        let l = TempDir::new("ul");
        let r = TempDir::new("ur");
        let a = l.write("f.txt", b"old left");
        let b = r.write("f.txt", b"new right!");
        set_mtime_secs(&a, 1_000_000).unwrap();
        set_mtime_secs(&b, 2_000_000).unwrap();
        r.write("extra.txt", b"keep me");
        l.write("fresh.txt", b"new from left");
        let (_, plan, applied) = sync_folders(
            l.path(),
            r.path(),
            &FolderCompareOptions::default(),
            FolderSyncMode::UpdateLeftToRight,
            &FolderSyncApplyOptions::default(),
            &no_cancel(),
        )
        .unwrap();
        assert_eq!(plan.summary.deletes, 0);
        assert_eq!(applied.total_failures, 0);
        assert_eq!(fs::read(r.path().join("f.txt")).unwrap(), b"new right!");
        assert!(r.path().join("extra.txt").exists());
        assert!(r.path().join("fresh.txt").exists());
    }

    #[test]
    fn two_way_newest_and_tie_conflict() {
        let l = TempDir::new("wl");
        let r = TempDir::new("wr");
        let a = l.write("a.txt", b"left newer");
        let b = r.write("a.txt", b"right older");
        set_mtime_secs(&a, 2_000_000).unwrap();
        set_mtime_secs(&b, 1_000_000).unwrap();
        let c = l.write("tie.txt", b"left tie!");
        let d = r.write("tie.txt", b"right tie");
        set_mtime_secs(&c, 1_500_000).unwrap();
        set_mtime_secs(&d, 1_500_000).unwrap();
        l.write("only-l.txt", b"L");
        r.write("only-r.txt", b"R");
        let (_, plan, applied) = sync_folders(
            l.path(),
            r.path(),
            &FolderCompareOptions::default(),
            FolderSyncMode::TwoWayNewest,
            &FolderSyncApplyOptions::default(),
            &no_cancel(),
        )
        .unwrap();
        assert_eq!(plan.summary.conflicts, 1);
        assert_eq!(applied.conflicts, 1);
        assert_eq!(fs::read(r.path().join("a.txt")).unwrap(), b"left newer");
        assert!(r.path().join("only-l.txt").exists());
        assert!(l.path().join("only-r.txt").exists());
        // Tie file untouched on both sides.
        assert_eq!(fs::read(l.path().join("tie.txt")).unwrap(), b"left tie!");
        assert_eq!(fs::read(r.path().join("tie.txt")).unwrap(), b"right tie");
    }

    #[test]
    fn dry_run_writes_nothing() {
        let (l, r) = fixture();
        let (_, _, applied) = sync_folders(
            l.path(),
            r.path(),
            &FolderCompareOptions::default(),
            FolderSyncMode::MirrorLeftToRight,
            &FolderSyncApplyOptions {
                dry_run: true,
                verify_copies: false,
            },
            &no_cancel(),
        )
        .unwrap();
        assert!(applied.dry_run && applied.copied > 0 && applied.deleted > 0);
        assert!(r.path().join("only-right.txt").exists());
        assert!(!r.path().join("only-left.txt").exists());
    }

    #[test]
    fn overlapping_roots_refused() {
        let l = TempDir::new("ov");
        l.write("sub/f.txt", b"x");
        let report = compare_folders(
            l.path(),
            &l.path().join("sub"),
            &FolderCompareOptions::default(),
            &no_cancel(),
        )
        .unwrap();
        let plan = plan_folder_sync(&report, FolderSyncMode::MirrorLeftToRight);
        let err = apply_folder_sync_plan(
            &plan,
            &FolderSyncApplyOptions::default(),
            &no_cancel(),
            &mut |_, _| {},
        )
        .unwrap_err();
        assert!(err.to_string().contains("overlap"));
        // Same folder both sides too.
        let report = compare_folders(
            l.path(),
            l.path(),
            &FolderCompareOptions::default(),
            &no_cancel(),
        )
        .unwrap();
        assert!(report.summary.is_identical());
        let plan = plan_folder_sync(&report, FolderSyncMode::TwoWayNewest);
        assert!(apply_folder_sync_plan(
            &plan,
            &FolderSyncApplyOptions::default(),
            &no_cancel(),
            &mut |_, _| {}
        )
        .is_err());
    }

    #[test]
    fn crafted_plan_paths_cannot_escape_root() {
        let l = TempDir::new("pl");
        let r = TempDir::new("pr");
        l.write("f.txt", b"x");
        let plan = FolderSyncPlan {
            mode: FolderSyncMode::MirrorLeftToRight,
            left_root: l.path().to_path_buf(),
            right_root: r.path().to_path_buf(),
            actions: vec![
                FolderSyncAction {
                    rel: "../escape.txt".into(),
                    kind: FolderSyncActionKind::CopyLeftToRight,
                    entry_kind: FolderCompareKind::File,
                    bytes: 1,
                    reason: "crafted".into(),
                },
                FolderSyncAction {
                    rel: "/abs.txt".into(),
                    kind: FolderSyncActionKind::DeleteRight,
                    entry_kind: FolderCompareKind::File,
                    bytes: 0,
                    reason: "crafted".into(),
                },
                FolderSyncAction {
                    rel: String::new(),
                    kind: FolderSyncActionKind::DeleteRight,
                    entry_kind: FolderCompareKind::Directory,
                    bytes: 0,
                    reason: "crafted".into(),
                },
            ],
            summary: FolderSyncSummary::default(),
            from_partial_scan: false,
        };
        let applied = apply_folder_sync_plan(
            &plan,
            &FolderSyncApplyOptions::default(),
            &no_cancel(),
            &mut |_, _| {},
        )
        .unwrap();
        assert_eq!(applied.total_failures, 3);
        assert_eq!(applied.copied + applied.deleted, 0);
        assert!(r.path().exists());
    }

    #[test]
    fn partial_scan_mirror_deletes_refused() {
        let (l, r) = fixture();
        let opts = FolderCompareOptions {
            max_entries: 2,
            ..Default::default()
        };
        let report = compare_folders(l.path(), r.path(), &opts, &no_cancel()).unwrap();
        assert!(report.truncated);
        let plan = plan_folder_sync(&report, FolderSyncMode::MirrorLeftToRight);
        assert!(plan.from_partial_scan);
        assert!(apply_folder_sync_plan(
            &plan,
            &FolderSyncApplyOptions::default(),
            &no_cancel(),
            &mut |_, _| {}
        )
        .is_err());
        // Dry run of the same plan is allowed (preview only).
        let dry = FolderSyncApplyOptions {
            dry_run: true,
            verify_copies: false,
        };
        assert!(apply_folder_sync_plan(&plan, &dry, &no_cancel(), &mut |_, _| {}).is_ok());
        assert!(r.path().join("only-right.txt").exists());
    }

    #[test]
    fn cancel_stops_apply_and_leaves_no_temp_files() {
        let l = TempDir::new("cl");
        let r = TempDir::new("cr");
        for i in 0..20 {
            l.write(&format!("f{i}.txt"), b"data");
        }
        let report = compare_folders(
            l.path(),
            r.path(),
            &FolderCompareOptions::default(),
            &no_cancel(),
        )
        .unwrap();
        let plan = plan_folder_sync(&report, FolderSyncMode::MirrorLeftToRight);
        let cancel = AtomicBool::new(true);
        let applied = apply_folder_sync_plan(
            &plan,
            &FolderSyncApplyOptions::default(),
            &cancel,
            &mut |_, _| {},
        )
        .unwrap();
        assert!(applied.cancelled);
        assert_eq!(applied.copied, 0);
        let leftovers: Vec<_> = fs::read_dir(r.path()).unwrap().collect();
        assert!(leftovers.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_compared_by_target_and_recreated_not_followed() {
        let l = TempDir::new("yl");
        let r = TempDir::new("yr");
        l.write("real.txt", b"real");
        std::os::unix::fs::symlink("real.txt", l.path().join("link.txt")).unwrap();
        std::os::unix::fs::symlink("elsewhere", r.path().join("link.txt")).unwrap();
        // A link to a folder must not be descended into.
        fs::create_dir_all(l.path().join("dir")).unwrap();
        l.write("dir/inside.txt", b"inside");
        std::os::unix::fs::symlink("dir", l.path().join("dirlink")).unwrap();
        let report = compare_folders(
            l.path(),
            r.path(),
            &FolderCompareOptions::default(),
            &no_cancel(),
        )
        .unwrap();
        assert!(
            report
                .entries
                .iter()
                .all(|e| !e.rel.starts_with("dirlink/")),
            "linked folder was descended into"
        );
        let link = report.entries.iter().find(|e| e.rel == "link.txt").unwrap();
        assert_eq!(link.status, FolderCompareStatus::Different);
        let (_, _, applied) = sync_folders(
            l.path(),
            r.path(),
            &FolderCompareOptions::default(),
            FolderSyncMode::MirrorLeftToRight,
            &FolderSyncApplyOptions::default(),
            &no_cancel(),
        )
        .unwrap();
        assert_eq!(applied.total_failures, 0, "{:?}", applied.failures);
        assert_eq!(
            fs::read_link(r.path().join("link.txt")).unwrap(),
            PathBuf::from("real.txt")
        );
        assert!(fs::symlink_metadata(r.path().join("dirlink"))
            .unwrap()
            .file_type()
            .is_symlink());
    }

    // Case-variant siblings cannot coexist on
    // case-insensitive APFS (the macOS default), so this
    // fixture is not constructible there.
    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn case_collisions_reported() {
        let l = TempDir::new("kl");
        let r = TempDir::new("kr");
        l.write("Readme.txt", b"a");
        l.write("README.txt", b"b");
        let report = compare_folders(
            l.path(),
            r.path(),
            &FolderCompareOptions::default(),
            &no_cancel(),
        )
        .unwrap();
        assert_eq!(report.case_collisions.len(), 1);
        assert_eq!(report.case_collisions[0].0, "left");
        assert_eq!(report.case_collisions[0].1.len(), 2);
        let text = format_folder_compare_report(&report, 10);
        assert!(text.contains("case collision on left"));
    }

    #[test]
    fn hidden_filter_and_depth_bound() {
        let l = TempDir::new("dl");
        let r = TempDir::new("dr");
        l.write(".hidden", b"h");
        l.write("a/b/c/deep.txt", b"deep");
        let opts = FolderCompareOptions {
            include_hidden: false,
            max_depth: 2,
            ..Default::default()
        };
        let report = compare_folders(l.path(), r.path(), &opts, &no_cancel()).unwrap();
        assert!(report.entries.iter().all(|e| e.rel != ".hidden"));
        assert!(report.truncated, "depth bound must be honest");
        assert!(report.entries.iter().all(|e| !e.rel.contains("deep")));
    }

    #[test]
    fn copied_file_preserves_mtime_and_permissions() {
        let l = TempDir::new("ml");
        let r = TempDir::new("mr");
        let src = l.write("f.txt", b"payload");
        set_mtime_secs(&src, 1_234_567).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&src, fs::Permissions::from_mode(0o640)).unwrap();
        }
        let (_, _, applied) = sync_folders(
            l.path(),
            r.path(),
            &FolderCompareOptions::default(),
            FolderSyncMode::MirrorLeftToRight,
            &FolderSyncApplyOptions::default(),
            &no_cancel(),
        )
        .unwrap();
        assert_eq!(applied.total_failures, 0);
        let dst = r.path().join("f.txt");
        assert_eq!(mtime_secs(&fs::metadata(&dst).unwrap()), Some(1_234_567));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&dst).unwrap().permissions().mode() & 0o777,
                0o640
            );
        }
        // Second sync is a no-op: preserved mtime means identical.
        let (_, plan, _) = sync_folders(
            l.path(),
            r.path(),
            &FolderCompareOptions::default(),
            FolderSyncMode::MirrorLeftToRight,
            &FolderSyncApplyOptions::default(),
            &no_cancel(),
        )
        .unwrap();
        assert_eq!(plan.summary.copies, 0);
    }

    #[test]
    fn format_report_is_bounded_and_honest() {
        let l = TempDir::new("fl");
        let r = TempDir::new("fr");
        for i in 0..10 {
            l.write(&format!("f{i}.txt"), b"x");
        }
        let report = compare_folders(
            l.path(),
            r.path(),
            &FolderCompareOptions::default(),
            &no_cancel(),
        )
        .unwrap();
        let text = format_folder_compare_report(&report, 3);
        assert!(text.contains("and 7 more difference(s)"), "{text}");
        assert!(text.contains("10 only left"));
    }

    #[test]
    fn non_folder_root_is_an_error() {
        let l = TempDir::new("el");
        let f = l.write("file.txt", b"x");
        assert!(
            compare_folders(&f, l.path(), &FolderCompareOptions::default(), &no_cancel()).is_err()
        );
        assert!(compare_folders(
            &l.path().join("missing"),
            l.path(),
            &FolderCompareOptions::default(),
            &no_cancel()
        )
        .is_err());
    }
}

#[cfg(test)]
mod chief1725_tests {
    use super::*;
    #[test]
    fn chief1725_report_sanitizes_format_spoof_paths() {
        let report = FolderCompareReport {
            left_root: PathBuf::from("/tmp/evil\u{13430}left"),
            right_root: PathBuf::from("/tmp/right\u{fdd0}"),
            entries: vec![],
            summary: FolderCompareSummary::default(),
            failures: vec![],
            total_failures: 0,
            truncated: false,
            cancelled: false,
            case_collisions: vec![("left", vec!["a\u{202e}txt".into(), "b\u{10ffff}".into()])],
            normalization_collisions: vec![],
            name_collisions: vec![FolderNameCollision {
                kind: FolderNameCollisionKind::Case,
                side: "left",
                paths: vec!["a\u{202e}txt".into(), "b\u{10ffff}".into()],
            }],
            renames: vec![],
            non_utf8_entries: 0,
        };
        let text = format_folder_compare_report(&report, 10);
        for c in ['\u{13430}', '\u{fdd0}', '\u{202e}', '\u{10ffff}'] {
            assert!(!text.contains(c), "{c:?} in {text}");
        }
    }
}

#[cfg(test)]
mod chief1541_tests {
    use super::*;

    fn base(tag: &str) -> PathBuf {
        let n = TEMP_COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "crabby-compare-1541-{}-{tag}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn plan(
        left: &Path,
        right: &Path,
        kind: FolderSyncActionKind,
        entry_kind: FolderCompareKind,
        rel: &str,
    ) -> FolderSyncPlan {
        FolderSyncPlan {
            mode: FolderSyncMode::MirrorLeftToRight,
            left_root: left.to_path_buf(),
            right_root: right.to_path_buf(),
            actions: vec![FolderSyncAction {
                rel: rel.to_string(),
                kind,
                entry_kind,
                bytes: 0,
                reason: "seeded".into(),
            }],
            summary: FolderSyncSummary::default(),
            from_partial_scan: false,
        }
    }

    fn apply(p: &FolderSyncPlan) -> FolderSyncApplyReport {
        apply_folder_sync_plan(
            p,
            &FolderSyncApplyOptions::default(),
            &AtomicBool::new(false),
            &mut |_, _| {},
        )
        .unwrap()
    }

    #[cfg(unix)]
    #[test]
    fn chief1541_delete_refuses_symlinked_parent_escape() {
        let dir = base("delete-escape");
        let (left, right, outside) = (dir.join("left"), dir.join("right"), dir.join("outside"));
        fs::create_dir_all(&left).unwrap();
        fs::create_dir_all(&right).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("victim.txt"), b"keep").unwrap();
        std::os::unix::fs::symlink(&outside, right.join("link")).unwrap();
        let report = apply(&plan(
            &left,
            &right,
            FolderSyncActionKind::DeleteRight,
            FolderCompareKind::File,
            "link/victim.txt",
        ));
        assert_eq!(report.deleted, 0, "{report:?}");
        assert_eq!(report.total_failures, 1, "{report:?}");
        assert!(outside.join("victim.txt").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn chief1541_copy_refuses_symlinked_ancestor_escape() {
        let dir = base("copy-escape");
        let (left, right, outside) = (dir.join("left"), dir.join("right"), dir.join("outside"));
        fs::create_dir_all(left.join("link/sub")).unwrap();
        fs::write(left.join("link/sub/file.txt"), b"data").unwrap();
        fs::create_dir_all(&right).unwrap();
        fs::create_dir_all(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, right.join("link")).unwrap();
        let report = apply(&plan(
            &left,
            &right,
            FolderSyncActionKind::CopyLeftToRight,
            FolderCompareKind::File,
            "link/sub/file.txt",
        ));
        assert_eq!(report.copied, 0, "{report:?}");
        assert_eq!(report.total_failures, 1, "{report:?}");
        assert!(
            !outside.join("sub/file.txt").exists(),
            "copy must not write outside the destination root"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn chief1541_copy_refuses_symlink_source_swap() {
        let dir = base("src-swap");
        let (left, right) = (dir.join("left"), dir.join("right"));
        fs::create_dir_all(&left).unwrap();
        fs::create_dir_all(&right).unwrap();
        let secret = dir.join("secret.txt");
        fs::write(&secret, b"secret").unwrap();
        std::os::unix::fs::symlink(&secret, left.join("file.txt")).unwrap();
        let report = apply(&plan(
            &left,
            &right,
            FolderSyncActionKind::CopyLeftToRight,
            FolderCompareKind::File,
            "file.txt",
        ));
        assert_eq!(report.copied, 0, "{report:?}");
        assert_eq!(report.total_failures, 1, "{report:?}");
        assert!(!right.join("file.txt").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn chief1541_copy_link_refuses_symlinked_parent_escape() {
        let dir = base("link-escape");
        let (left, right, outside) = (dir.join("left"), dir.join("right"), dir.join("outside"));
        fs::create_dir_all(left.join("link")).unwrap();
        std::os::unix::fs::symlink("/etc/hostname", left.join("link/evil")).unwrap();
        fs::create_dir_all(&right).unwrap();
        fs::create_dir_all(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, right.join("link")).unwrap();
        let report = apply(&plan(
            &left,
            &right,
            FolderSyncActionKind::CopyLeftToRight,
            FolderCompareKind::Symlink,
            "link/evil",
        ));
        assert_eq!(report.copied, 0, "{report:?}");
        assert_eq!(report.total_failures, 1, "{report:?}");
        assert!(!outside.join("evil").exists());
        let _ = fs::remove_dir_all(&dir);
    }
}

/// Chief 1641 lane 1, seed issue #826: folder-compare against a
/// naive in-test model over generated trees, plus the gaps the
/// model exposed (cross-side case collisions, one-sided hashing,
/// hash-failure honesty, symlink mtimes, depth-bound honesty,
/// non-UTF-8 names). Symlink policy pinned: links inside a tree
/// are compared by target text and never followed; a symlinked
/// root is followed once because the caller picked it.
#[cfg(test)]
mod chief1641_model_tests {
    use super::*;
    use std::collections::BTreeSet;

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(tag: &str) -> TempDir {
            let n = TEMP_COUNTER.fetch_add(1, Ordering::SeqCst);
            let p = std::env::temp_dir().join(format!(
                "crabby-compare1641-{}-{tag}-{n}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).unwrap();
            TempDir(p)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            // xorshift64*, seeded: deterministic, no wall clock.
            let mut x = self.0;
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            self.0 = x;
            x.wrapping_mul(0x2545_F491_4F6C_DD1D)
        }
        fn below(&mut self, n: u64) -> u64 {
            self.next() % n
        }
        fn chance(&mut self, pct: u64) -> bool {
            self.below(100) < pct
        }
    }

    #[derive(Clone, PartialEq, Debug)]
    enum Node {
        Dir,
        File(Vec<u8>),
    }

    const CONTENTS: &[&[u8]] = &[
        b"",
        b"aaaa",
        b"bbbb",
        b"aa",
        b"longer-content",
        b"longer-contenX",
        b"z",
    ];
    const FILES: &[&str] = &[
        "a.txt",
        "b.txt",
        ".hidden",
        "empty.bin",
        "d1/x.bin",
        "d1/y.bin",
        "d1/sub/z.bin",
        "d2/w.bin",
    ];
    const DIRS: &[&str] = &["d1", "d1/sub", "d2", "empty-a", "empty-b"];

    /// Build one generated side; returns the naive model.
    fn gen_side(rng: &mut Rng, root: &Path) -> BTreeMap<String, Node> {
        let mut model: BTreeMap<String, Node> = BTreeMap::new();
        let add_dir = |model: &mut BTreeMap<String, Node>, rel: &str| {
            let mut prefix = String::new();
            for part in rel.split('/') {
                if !prefix.is_empty() {
                    prefix.push('/');
                }
                prefix.push_str(part);
                model.entry(prefix.clone()).or_insert(Node::Dir);
            }
        };
        for dir in DIRS {
            if rng.chance(45) {
                add_dir(&mut model, dir);
            }
        }
        for file in FILES {
            if rng.chance(55) {
                if let Some((parent, _)) = file.rsplit_once('/') {
                    add_dir(&mut model, parent);
                }
                let content = CONTENTS[rng.below(CONTENTS.len() as u64) as usize];
                model.insert(file.to_string(), Node::File(content.to_vec()));
            }
        }
        // Case-only variant: at most one spelling per side (they
        // cannot coexist on case-insensitive volumes), but the
        // two sides may pick different spellings.
        if rng.chance(60) {
            let name = if rng.chance(50) {
                "Case.txt"
            } else {
                "case.txt"
            };
            let content = CONTENTS[rng.below(CONTENTS.len() as u64) as usize];
            model.insert(name.to_string(), Node::File(content.to_vec()));
        }
        // Type-conflict slot: file, folder (maybe with a child),
        // or absent.
        match rng.below(3) {
            0 => {
                model.insert(
                    "conflict".to_string(),
                    Node::File(CONTENTS[rng.below(CONTENTS.len() as u64) as usize].to_vec()),
                );
            }
            1 => {
                model.insert("conflict".to_string(), Node::Dir);
                if rng.chance(50) {
                    model.insert("conflict/inner.txt".to_string(), Node::File(b"in".to_vec()));
                }
            }
            _ => {}
        }
        // Materialize, parents first (BTreeMap order), then pin
        // every file mtime so Never mode is modelable exactly.
        for (rel, node) in &model {
            let path = root.join(rel);
            match node {
                Node::Dir => fs::create_dir_all(&path).unwrap(),
                Node::File(bytes) => {
                    fs::create_dir_all(path.parent().unwrap()).unwrap();
                    fs::write(&path, bytes).unwrap();
                    set_mtime_secs(&path, 1_600_000_000).unwrap();
                }
            }
        }
        model
    }

    fn naive_status(
        left: Option<&Node>,
        right: Option<&Node>,
        hash: FolderHashMode,
    ) -> FolderCompareStatus {
        use FolderCompareStatus::*;
        match (left, right) {
            (Some(_), None) => OnlyLeft,
            (None, Some(_)) => OnlyRight,
            (Some(Node::Dir), Some(Node::Dir)) => Identical,
            (Some(Node::File(a)), Some(Node::File(b))) => {
                let same = match hash {
                    FolderHashMode::Never => a.len() == b.len(),
                    _ => a == b,
                };
                if same {
                    Identical
                } else {
                    Different
                }
            }
            (Some(_), Some(_)) => TypeConflict,
            (None, None) => unreachable!(),
        }
    }

    #[test]
    fn chief1641_generated_trees_match_naive_model() {
        let mut rng = Rng(0x8260_1641_0001);
        let mut case_crossings = 0usize;
        for iter in 0..120 {
            let l = TempDir::new("ml");
            let r = TempDir::new("mr");
            let lm = gen_side(&mut rng, l.path());
            let rm = gen_side(&mut rng, r.path());
            for hash in [
                FolderHashMode::Always,
                FolderHashMode::WhenSizeMatches,
                FolderHashMode::Never,
            ] {
                let opts = FolderCompareOptions {
                    hash,
                    ..Default::default()
                };
                let report =
                    compare_folders(l.path(), r.path(), &opts, &AtomicBool::new(false)).unwrap();
                assert!(!report.truncated && !report.cancelled, "iter {iter}");
                assert_eq!(
                    report.total_failures, 0,
                    "iter {iter}: {:?}",
                    report.failures
                );
                // Entries: exactly the union of model rels, sorted.
                let rels: BTreeSet<&String> = lm.keys().chain(rm.keys()).collect();
                assert_eq!(report.entries.len(), rels.len(), "iter {iter} {hash:?}");
                let got_rels: Vec<&str> = report.entries.iter().map(|e| e.rel.as_str()).collect();
                let mut sorted = got_rels.clone();
                sorted.sort_unstable();
                assert_eq!(got_rels, sorted, "entries not sorted, iter {iter}");
                let mut counts = [0usize; 5];
                for entry in &report.entries {
                    let want = naive_status(lm.get(&entry.rel), rm.get(&entry.rel), hash);
                    assert_eq!(
                        entry.status,
                        want,
                        "iter {iter} {hash:?} rel {} left {:?} right {:?}",
                        entry.rel,
                        lm.get(&entry.rel),
                        rm.get(&entry.rel)
                    );
                    counts[match want {
                        FolderCompareStatus::OnlyLeft => 0,
                        FolderCompareStatus::OnlyRight => 1,
                        FolderCompareStatus::Identical => 2,
                        FolderCompareStatus::Different => 3,
                        FolderCompareStatus::TypeConflict => 4,
                    }] += 1;
                    // Always hashes every regular file, one-sided
                    // included, on BOTH sides (manifest honesty).
                    if hash == FolderHashMode::Always {
                        for side in [&entry.left, &entry.right] {
                            if let Some(info) = side {
                                if info.kind == FolderCompareKind::File {
                                    assert!(
                                        info.sha256_hex.is_some(),
                                        "iter {iter} rel {} unhashed in Always mode",
                                        entry.rel
                                    );
                                }
                            }
                        }
                    }
                }
                let s = &report.summary;
                assert_eq!(
                    [
                        s.only_left,
                        s.only_right,
                        s.identical,
                        s.different,
                        s.type_conflicts
                    ],
                    counts,
                    "iter {iter} {hash:?} summary"
                );
                let left_files = lm.values().filter(|n| matches!(n, Node::File(_))).count();
                let right_files = rm.values().filter(|n| matches!(n, Node::File(_))).count();
                assert_eq!((s.left_files, s.right_files), (left_files, right_files));
                // Deterministic: a second scan is entry-identical.
                let again =
                    compare_folders(l.path(), r.path(), &opts, &AtomicBool::new(false)).unwrap();
                assert_eq!(
                    report.entries, again.entries,
                    "iter {iter} nondeterministic"
                );
                assert_eq!(report.case_collisions, again.case_collisions);
            }
            // Cross-side case-only spellings are reported, and no
            // sync mode plans a copy/delete for either spelling:
            // on a case-insensitive volume copy-then-delete (or
            // delete-then-copy) destroys the surviving file.
            let lcase = lm.keys().find(|k| k.eq_ignore_ascii_case("case.txt"));
            let rcase = rm.keys().find(|k| k.eq_ignore_ascii_case("case.txt"));
            if let (Some(a), Some(b)) = (lcase, rcase) {
                if a != b {
                    case_crossings += 1;
                    let report = compare_folders(
                        l.path(),
                        r.path(),
                        &FolderCompareOptions::default(),
                        &AtomicBool::new(false),
                    )
                    .unwrap();
                    assert!(
                        report.case_collisions.iter().any(|(_, group)| {
                            group.iter().any(|g| g == a) && group.iter().any(|g| g == b)
                        }),
                        "iter {iter}: cross-side case collision {a} vs {b} not reported: {:?}",
                        report.case_collisions
                    );
                    for mode in [
                        FolderSyncMode::MirrorLeftToRight,
                        FolderSyncMode::MirrorRightToLeft,
                        FolderSyncMode::UpdateLeftToRight,
                        FolderSyncMode::UpdateRightToLeft,
                        FolderSyncMode::TwoWayNewest,
                    ] {
                        let plan = plan_folder_sync(&report, mode);
                        for action in &plan.actions {
                            if &action.rel == a || &action.rel == b {
                                assert_eq!(
                                    action.kind,
                                    FolderSyncActionKind::Conflict,
                                    "iter {iter} {mode:?} plans {:?} for case-colliding {}",
                                    action.kind,
                                    action.rel
                                );
                            }
                        }
                    }
                }
            }
        }
        assert!(
            case_crossings >= 5,
            "generator must exercise cross-side case spellings, got {case_crossings}"
        );
    }

    #[test]
    fn chief1641_empty_dir_at_depth_bound_is_not_truncated() {
        let l = TempDir::new("dl");
        let r = TempDir::new("dr");
        fs::create_dir_all(l.path().join("a/empty")).unwrap();
        let opts = FolderCompareOptions {
            max_depth: 2,
            ..Default::default()
        };
        let report = compare_folders(l.path(), r.path(), &opts, &AtomicBool::new(false)).unwrap();
        assert!(
            !report.truncated,
            "nothing was omitted, scan must not claim truncation"
        );
        // A real child below the bound still truncates honestly.
        fs::write(l.path().join("a/empty/deep.txt"), b"x").unwrap();
        let report = compare_folders(l.path(), r.path(), &opts, &AtomicBool::new(false)).unwrap();
        assert!(report.truncated);
        assert!(report.entries.iter().all(|e| !e.rel.contains("deep")));
    }

    #[cfg(unix)]
    #[test]
    fn chief1641_symlink_mtime_drives_update_and_two_way() {
        let l = TempDir::new("yl");
        let r = TempDir::new("yr");
        std::os::unix::fs::symlink("left-target", l.path().join("link")).unwrap();
        // std has no lutimes; separate creation by >1s so the
        // link mtimes (second granularity here) are decisive.
        std::thread::sleep(Duration::from_millis(1_100));
        std::os::unix::fs::symlink("right-target", r.path().join("link")).unwrap();
        let report = compare_folders(
            l.path(),
            r.path(),
            &FolderCompareOptions {
                mtime_tolerance_secs: 0,
                ..Default::default()
            },
            &AtomicBool::new(false),
        )
        .unwrap();
        let entry = &report.entries[0];
        assert_eq!(entry.status, FolderCompareStatus::Different);
        let (lm, rm) = (
            entry.left.as_ref().unwrap().mtime_secs,
            entry.right.as_ref().unwrap().mtime_secs,
        );
        assert!(
            rm > lm,
            "fixture: right link must be newer ({lm:?} vs {rm:?})"
        );
        assert_eq!(
            entry.left_newer,
            Some(false),
            "link difference must carry which side is newer"
        );
        // Update left-to-right must not overwrite the newer
        // right link; two-way must copy right-to-left.
        let update = plan_folder_sync(&report, FolderSyncMode::UpdateLeftToRight);
        assert_eq!(update.actions[0].kind, FolderSyncActionKind::Skip);
        let two_way = plan_folder_sync(&report, FolderSyncMode::TwoWayNewest);
        assert_eq!(
            two_way.actions[0].kind,
            FolderSyncActionKind::CopyRightToLeft
        );
    }

    #[cfg(unix)]
    #[test]
    fn chief1641_hash_failure_never_reads_identical() {
        use std::os::unix::fs::PermissionsExt;
        let l = TempDir::new("hl");
        let r = TempDir::new("hr");
        let a = l.path().join("f.bin");
        let b = r.path().join("f.bin");
        fs::write(&a, b"aaaa").unwrap();
        fs::write(&b, b"bbbb").unwrap();
        set_mtime_secs(&a, 1_600_000_000).unwrap();
        set_mtime_secs(&b, 1_600_000_000).unwrap();
        fs::set_permissions(&a, fs::Permissions::from_mode(0o000)).unwrap();
        if fs::read(&a).is_ok() {
            // Running privileged: permission bits do not block
            // reads, so this fixture cannot be constructed.
            let _ = fs::set_permissions(&a, fs::Permissions::from_mode(0o644));
            return;
        }
        let report = compare_folders(
            l.path(),
            r.path(),
            &FolderCompareOptions::default(),
            &AtomicBool::new(false),
        )
        .unwrap();
        let _ = fs::set_permissions(&a, fs::Permissions::from_mode(0o644));
        assert!(report.total_failures >= 1, "{:?}", report.failures);
        assert_eq!(
            report.entries[0].status,
            FolderCompareStatus::Different,
            "unhashable same-size same-mtime file must not claim identical"
        );
        assert!(!report.summary.is_identical());
    }

    #[cfg(unix)]
    #[test]
    fn chief1511_non_utf8_names_compared_not_partial() {
        // Supersedes chief1641's partial-scan contract: distinct
        // byte names that lossy-decode alike now compare as
        // distinct percent-escaped entries, scan complete.
        use std::os::unix::ffi::OsStrExt;
        let l = TempDir::new("nl");
        let r = TempDir::new("nr");
        for raw in [&b"bad-\xff.txt"[..], &b"bad-\xfe.txt"[..]] {
            fs::write(l.path().join(std::ffi::OsStr::from_bytes(raw)), b"x").unwrap();
        }
        fs::write(l.path().join("good.txt"), b"g").unwrap();
        let report = compare_folders(
            l.path(),
            r.path(),
            &FolderCompareOptions::default(),
            &AtomicBool::new(false),
        )
        .unwrap();
        assert!(!report.truncated, "escaped names are fully seen");
        assert_eq!(report.total_failures, 0, "{:?}", report.failures);
        let rels: Vec<&str> = report.entries.iter().map(|e| e.rel.as_str()).collect();
        assert_eq!(rels, ["bad-%FE.txt", "bad-%FF.txt", "good.txt"]);
        assert_eq!(report.non_utf8_entries, 2);
        let plan = plan_folder_sync(&report, FolderSyncMode::MirrorLeftToRight);
        assert!(!plan.from_partial_scan);
        assert_eq!(plan.summary.copies, 3);
    }
}

/// Chief 2341 lane 1 (#826 depth): hostile-tree honesty,
/// rename/move detection, deterministic caps.
#[cfg(test)]
mod chief2341_tests {
    use super::*;

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(tag: &str) -> TempDir {
            let n = TEMP_COUNTER.fetch_add(1, Ordering::SeqCst);
            let p = std::env::temp_dir().join(format!(
                "crabby-compare2341-{}-{tag}-{n}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).unwrap();
            TempDir(p)
        }
        fn write(&self, rel: &str, bytes: &[u8]) -> PathBuf {
            let p = self.0.join(rel);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(&p, bytes).unwrap();
            p
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            // Restore permissions so cleanup can descend.
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fn fix(p: &Path) {
                    let _ = fs::set_permissions(p, fs::Permissions::from_mode(0o755));
                    if let Ok(read) = fs::read_dir(p) {
                        for e in read.flatten() {
                            if e.path().is_dir() && !e.path().is_symlink() {
                                fix(&e.path());
                            }
                        }
                    }
                }
                fix(&self.0);
            }
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn compare(l: &Path, r: &Path, opts: &FolderCompareOptions) -> FolderCompareReport {
        compare_folders(l, r, opts, &AtomicBool::new(false)).unwrap()
    }

    #[cfg(unix)]
    #[test]
    fn chief2341_unreadable_subdir_is_partial_and_blocks_mirror_delete() {
        use std::os::unix::fs::PermissionsExt;
        let l = TempDir::new("ul");
        let r = TempDir::new("ur");
        l.write("sub/keep.txt", b"precious");
        r.write("sub/keep.txt", b"precious");
        fs::set_permissions(l.path().join("sub"), fs::Permissions::from_mode(0o000)).unwrap();
        if fs::read_dir(l.path().join("sub")).is_ok() {
            let _ = fs::set_permissions(l.path().join("sub"), fs::Permissions::from_mode(0o755));
            return; // privileged runner: fixture cannot be built
        }
        let report = compare(l.path(), r.path(), &FolderCompareOptions::default());
        let _ = fs::set_permissions(l.path().join("sub"), fs::Permissions::from_mode(0o755));
        assert!(report.total_failures >= 1, "{:?}", report.failures);
        assert!(
            report.truncated,
            "unseen subtree must mark the scan partial, not complete"
        );
        assert!(!report.summary.is_identical() || report.truncated);
        let plan = plan_folder_sync(&report, FolderSyncMode::MirrorLeftToRight);
        assert!(
            plan.from_partial_scan,
            "mirror deletes must be refused: right sub/keep.txt may exist unseen on left"
        );
    }
    #[test]
    fn chief2341_rename_move_and_case_only_detected() {
        let l = TempDir::new("rl");
        let r = TempDir::new("rr");
        l.write("old/name.txt", b"moved-content");
        r.write("new/renamed.txt", b"moved-content");
        l.write("Case.txt", b"case-content!");
        r.write("case.txt", b"case-content!");
        // Same size, different bytes: never a rename.
        l.write("a.bin", b"aaaa");
        r.write("b.bin", b"bbbb");
        // Empty files never pair.
        l.write("empty-l", b"");
        r.write("empty-r", b"");
        // Rename-plus-edit is not detected.
        l.write("edit-l.txt", b"version one");
        r.write("edit-r.txt", b"version two");
        let report = compare(l.path(), r.path(), &FolderCompareOptions::default());
        assert_eq!(report.renames.len(), 2, "{:?}", report.renames);
        let moved = &report.renames[0];
        assert_eq!(
            (moved.left_rel.as_str(), moved.right_rel.as_str()),
            ("Case.txt", "case.txt")
        );
        assert!(moved.case_only && !moved.ambiguous);
        let plain = &report.renames[1];
        assert_eq!(
            (plain.left_rel.as_str(), plain.right_rel.as_str()),
            ("old/name.txt", "new/renamed.txt")
        );
        assert!(!plain.case_only && !plain.ambiguous);
        assert_eq!(plain.size, 13);
        // Never mode: size+mtime is not identity proof.
        let never = compare(
            l.path(),
            r.path(),
            &FolderCompareOptions {
                hash: FolderHashMode::Never,
                ..Default::default()
            },
        );
        assert!(never.renames.is_empty());
        // Deterministic across rescans.
        let again = compare(l.path(), r.path(), &FolderCompareOptions::default());
        assert_eq!(report.renames, again.renames);
        let text = format_folder_compare_report(&report, 50);
        assert!(
            text.contains("probable rename: old/name.txt -> new/renamed.txt"),
            "{text}"
        );
    }

    #[test]
    fn chief2341_ambiguous_renames_flagged_and_paired_deterministically() {
        let l = TempDir::new("al");
        let r = TempDir::new("ar");
        // Two identical copies left, one right: pairing is a guess.
        l.write("x/dup.txt", b"same-bytes");
        l.write("y/dup.txt", b"same-bytes");
        r.write("z/dup.txt", b"same-bytes");
        let report = compare(l.path(), r.path(), &FolderCompareOptions::default());
        assert_eq!(report.renames.len(), 1, "{:?}", report.renames);
        assert!(report.renames[0].ambiguous);
        assert_eq!(report.renames[0].left_rel, "x/dup.txt");
        assert_eq!(report.renames[0].right_rel, "z/dup.txt");
    }

    #[cfg(unix)]
    #[test]
    fn chief2341_symlink_cycle_never_followed() {
        let l = TempDir::new("cl");
        let r = TempDir::new("cr");
        l.write("real/file.txt", b"data");
        r.write("real/file.txt", b"data");
        std::os::unix::fs::symlink("..", l.path().join("real/loop")).unwrap();
        std::os::unix::fs::symlink("..", r.path().join("real/loop")).unwrap();
        std::os::unix::fs::symlink("/nonexistent-target-2341", l.path().join("dangling")).unwrap();
        let report = compare(l.path(), r.path(), &FolderCompareOptions::default());
        assert!(!report.truncated, "{:?}", report.failures);
        // loop links compare by target; dangling is only-left.
        let loop_entry = report
            .entries
            .iter()
            .find(|e| e.rel == "real/loop")
            .unwrap();
        assert_eq!(loop_entry.status, FolderCompareStatus::Identical);
        assert!(report.entries.iter().all(|e| !e.rel.contains("loop/")));
        assert_eq!(report.summary.only_left, 1);
    }

    #[test]
    fn chief2341_depth_zero_and_entry_cap_are_deterministic() {
        let l = TempDir::new("dl2");
        let r = TempDir::new("dr2");
        for name in ["a.txt", "b.txt", "c.txt", "d/e.txt", "d/f.txt"] {
            l.write(name, b"x");
        }
        let zero = compare(
            l.path(),
            r.path(),
            &FolderCompareOptions {
                max_depth: 0,
                ..Default::default()
            },
        );
        assert!(zero.entries.is_empty() && zero.truncated);
        let empty = TempDir::new("de");
        let zero_empty = compare(
            empty.path(),
            r.path(),
            &FolderCompareOptions {
                max_depth: 0,
                ..Default::default()
            },
        );
        assert!(zero_empty.entries.is_empty() && !zero_empty.truncated);
        // Cap keeps a deterministic prefix of the sorted walk.
        let capped = compare(
            l.path(),
            r.path(),
            &FolderCompareOptions {
                max_entries: 3,
                ..Default::default()
            },
        );
        assert!(capped.truncated);
        let rels: Vec<&str> = capped.entries.iter().map(|e| e.rel.as_str()).collect();
        let again = compare(
            l.path(),
            r.path(),
            &FolderCompareOptions {
                max_entries: 3,
                ..Default::default()
            },
        );
        assert_eq!(capped.entries, again.entries);
        assert_eq!(rels.len(), 3, "{rels:?}");
    }

    #[test]
    fn chief2341_generated_renames_match_naive_model() {
        // Seeded: plant K renamed files plus noise; naive model
        // pairs by exact content among one-sided files.
        struct Rng(u64);
        impl Rng {
            fn next(&mut self) -> u64 {
                let mut x = self.0;
                x ^= x >> 12;
                x ^= x << 25;
                x ^= x >> 27;
                self.0 = x;
                x.wrapping_mul(0x2545_F491_4F6C_DD1D)
            }
        }
        let mut rng = Rng(0x2341_0826);
        for iter in 0..30 {
            let l = TempDir::new("gl");
            let r = TempDir::new("gr");
            let mut want: Vec<(String, String)> = Vec::new();
            for i in 0..6 {
                let content = format!("content-{iter}-{i}-{}", rng.next() % 1000);
                let left = format!("dir{i}/file{i}.bin");
                if rng.next() % 3 != 0 {
                    let right = format!("moved{i}/renamed{i}.bin");
                    l.write(&left, content.as_bytes());
                    r.write(&right, content.as_bytes());
                    want.push((left, right));
                } else {
                    // Same path both sides: identical, no rename.
                    l.write(&left, content.as_bytes());
                    r.write(&left, content.as_bytes());
                }
                // One-sided noise with unique sizes.
                l.write(&format!("noise-l{i}"), &vec![b'L'; 100 + i]);
                r.write(&format!("noise-r{i}"), &vec![b'R'; 200 + i]);
            }
            want.sort();
            let report = compare(l.path(), r.path(), &FolderCompareOptions::default());
            let got: Vec<(String, String)> = report
                .renames
                .iter()
                .map(|x| (x.left_rel.clone(), x.right_rel.clone()))
                .collect();
            assert_eq!(got, want, "iter {iter}");
            assert!(report.renames.iter().all(|x| !x.ambiguous));
        }
    }
}

#[cfg(test)]
mod chief0941_tests {
    use super::*;

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(tag: &str) -> TempDir {
            let n = TEMP_COUNTER.fetch_add(1, Ordering::SeqCst);
            let p = std::env::temp_dir().join(format!(
                "crabby-compare0941-{}-{tag}-{n}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).unwrap();
            TempDir(p)
        }
        fn write(&self, rel: &str, bytes: &[u8]) -> PathBuf {
            let p = self.0.join(rel);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(&p, bytes).unwrap();
            p
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    const NFC: &str = "caf\u{e9}.txt";
    const NFD: &str = "cafe\u{301}.txt";

    fn compare(l: &Path, r: &Path) -> FolderCompareReport {
        compare_folders(
            l,
            r,
            &FolderCompareOptions::default(),
            &AtomicBool::new(false),
        )
        .unwrap()
    }

    fn all_modes() -> [FolderSyncMode; 5] {
        [
            FolderSyncMode::MirrorLeftToRight,
            FolderSyncMode::MirrorRightToLeft,
            FolderSyncMode::UpdateLeftToRight,
            FolderSyncMode::UpdateRightToLeft,
            FolderSyncMode::TwoWayNewest,
        ]
    }

    // NFC/NFD siblings cannot coexist on APFS/HFS+, so the
    // within-tree fixtures are not constructible there.
    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn chief0941_within_tree_normalization_collision_reported_and_conflicted() {
        let l = TempDir::new("wl");
        let r = TempDir::new("wr");
        l.write(NFC, b"nfc-content");
        l.write(NFD, b"nfd-content!");
        l.write("plain.txt", b"plain");
        let report = compare(l.path(), r.path());
        assert!(
            report.case_collisions.is_empty(),
            "{:?}",
            report.case_collisions
        );
        assert_eq!(report.normalization_collisions.len(), 1);
        assert_eq!(report.normalization_collisions[0].0, "left");
        let mut paths = report.normalization_collisions[0].1.clone();
        paths.sort();
        let mut want = vec![NFC.to_string(), NFD.to_string()];
        want.sort();
        assert_eq!(paths, want);
        assert_eq!(report.name_collisions.len(), 1);
        assert_eq!(
            report.name_collisions[0].kind,
            FolderNameCollisionKind::Normalization
        );
        assert_eq!(report.name_collisions[0].kind.label(), "normalization");
        let text = format_folder_compare_report(&report, 20);
        assert!(text.contains("normalization collision on left"), "{text}");
        // No mode copies or deletes either spelling; the plain
        // file still syncs in copy directions.
        for mode in all_modes() {
            let plan = plan_folder_sync(&report, mode);
            for rel in [NFC, NFD] {
                let action = plan.actions.iter().find(|a| a.rel == rel).unwrap();
                assert_eq!(
                    action.kind,
                    FolderSyncActionKind::Conflict,
                    "{mode:?} {rel}"
                );
                assert!(
                    action.reason.contains("normalization-insensitive"),
                    "{}",
                    action.reason
                );
            }
            assert!(
                plan.actions
                    .iter()
                    .all(|a| a.rel == "plain.txt" || a.kind == FolderSyncActionKind::Conflict),
                "{mode:?} {:?}",
                plan.actions
            );
        }
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn chief0941_cross_tree_normalization_pair_is_rename_and_conflict() {
        let l = TempDir::new("cl");
        let r = TempDir::new("cr");
        l.write(NFC, b"same-bytes-here");
        r.write(NFD, b"same-bytes-here");
        let report = compare(l.path(), r.path());
        assert_eq!(report.normalization_collisions.len(), 1);
        assert_eq!(report.normalization_collisions[0].0, "both");
        assert!(report.case_collisions.is_empty());
        assert_eq!(report.renames.len(), 1, "{:?}", report.renames);
        assert!(report.renames[0].normalization_only);
        assert!(!report.renames[0].case_only);
        for mode in all_modes() {
            let plan = plan_folder_sync(&report, mode);
            assert_eq!(plan.summary.copies, 0, "{mode:?}");
            assert_eq!(plan.summary.deletes, 0, "{mode:?}");
            assert_eq!(plan.summary.conflicts, 2, "{mode:?}");
        }
        // Applying a mirror plan must not destroy either file.
        let plan = plan_folder_sync(&report, FolderSyncMode::MirrorLeftToRight);
        let applied = apply_folder_sync_plan(
            &plan,
            &FolderSyncApplyOptions::default(),
            &AtomicBool::new(false),
            &mut |_, _| {},
        )
        .unwrap();
        assert_eq!(applied.copied, 0);
        assert_eq!(applied.deleted, 0);
        assert_eq!(applied.conflicts, 2);
        assert_eq!(fs::read(l.path().join(NFC)).unwrap(), b"same-bytes-here");
        assert_eq!(fs::read(r.path().join(NFD)).unwrap(), b"same-bytes-here");
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn chief0941_cross_tree_normalization_different_content_conflicts() {
        let l = TempDir::new("dl");
        let r = TempDir::new("dr");
        l.write(NFC, b"left version");
        r.write(NFD, b"right version, longer");
        let report = compare(l.path(), r.path());
        assert!(report.renames.is_empty());
        assert_eq!(report.normalization_collisions.len(), 1);
        let plan = plan_folder_sync(&report, FolderSyncMode::MirrorLeftToRight);
        assert_eq!(plan.summary.copies, 0);
        assert_eq!(plan.summary.deletes, 0);
        assert_eq!(plan.summary.conflicts, 2);
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn chief0941_nested_normalization_parent_collides_children_too() {
        let l = TempDir::new("nl");
        let r = TempDir::new("nr");
        l.write(&format!("caf\u{e9}/inner.txt"), b"one");
        l.write(&format!("cafe\u{301}/inner.txt"), b"two");
        l.write(&format!("cafe\u{301}/only-nfd.txt"), b"three");
        let report = compare(l.path(), r.path());
        // The parent folders collide, and so do the same-named
        // children under them; the NFD-only child has no twin
        // and is not itself a collision.
        assert_eq!(
            report.normalization_collisions.len(),
            2,
            "{:?}",
            report.normalization_collisions
        );
        assert!(report
            .normalization_collisions
            .iter()
            .all(|(_, paths)| paths.iter().all(|p| !p.contains("only-nfd"))));
        let plan = plan_folder_sync(&report, FolderSyncMode::MirrorLeftToRight);
        let copied: Vec<&str> = plan
            .actions
            .iter()
            .filter(|a| a.kind == FolderSyncActionKind::CopyLeftToRight)
            .map(|a| a.rel.as_str())
            .collect();
        assert_eq!(copied, vec!["cafe\u{301}/only-nfd.txt"]);
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn chief0941_equivalences_are_not_merged_non_transitive_triple() {
        // `cafe\u{301}.` style triple, in NFC spelling:
        // "caf\u{e9}." case-collides with NFC "caf\u{e9}" (dot
        // trim) and NFC normalization-collides with NFD, yet
        // "caf\u{e9}." and NFD coexist on both volume kinds.
        let l = TempDir::new("tl");
        let r = TempDir::new("tr");
        l.write("caf\u{e9}.", b"dot");
        l.write("caf\u{e9}", b"nfc");
        l.write("cafe\u{301}", b"nfd");
        let report = compare(l.path(), r.path());
        assert_eq!(
            report.case_collisions.len(),
            1,
            "{:?}",
            report.case_collisions
        );
        assert_eq!(
            report.normalization_collisions.len(),
            1,
            "{:?}",
            report.normalization_collisions
        );
        let plan = plan_folder_sync(&report, FolderSyncMode::MirrorLeftToRight);
        let reason = |rel: &str| {
            plan.actions
                .iter()
                .find(|a| a.rel == rel)
                .unwrap()
                .reason
                .clone()
        };
        assert!(
            reason("caf\u{e9}.").contains("case-insensitive volumes;"),
            "{}",
            reason("caf\u{e9}.")
        );
        assert!(
            reason("caf\u{e9}").contains("case-insensitive and normalization-insensitive"),
            "{}",
            reason("caf\u{e9}")
        );
        assert!(
            reason("cafe\u{301}").contains("normalization-insensitive"),
            "{}",
            reason("cafe\u{301}")
        );
        assert_eq!(plan.summary.copies, 0);
        assert_eq!(plan.summary.conflicts, 3);
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn chief0941_trailing_dot_is_case_only_and_compatibility_is_neither() {
        let l = TempDir::new("el");
        let r = TempDir::new("er");
        l.write("notes.", b"dot");
        l.write("notes", b"plain");
        // Full-width forms are compatibility equivalents only:
        // neither volume rule merges them with ASCII.
        l.write("\u{ff46}\u{ff49}\u{ff4c}\u{ff45}.txt", b"wide");
        l.write("file.txt", b"ascii");
        let report = compare(l.path(), r.path());
        assert_eq!(
            report.case_collisions.len(),
            1,
            "{:?}",
            report.case_collisions
        );
        assert!(
            report.normalization_collisions.is_empty(),
            "{:?}",
            report.normalization_collisions
        );
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn chief0941_combining_order_and_hangul_jamo_collide() {
        let l = TempDir::new("hl");
        let r = TempDir::new("hr");
        // Same canonical ordering after combining-class sort.
        l.write("a\u{301}\u{327}.txt", b"one");
        l.write("a\u{327}\u{301}.txt", b"two");
        // Hangul syllable vs its jamo decomposition.
        l.write("\u{ac00}.txt", b"three");
        l.write("\u{1100}\u{1161}.txt", b"four");
        let report = compare(l.path(), r.path());
        assert_eq!(
            report.normalization_collisions.len(),
            2,
            "{:?}",
            report.normalization_collisions
        );
        assert!(
            report.case_collisions.is_empty(),
            "{:?}",
            report.case_collisions
        );
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn chief0941_identical_spellings_both_sides_report_but_do_not_block() {
        let l = TempDir::new("il");
        let r = TempDir::new("ir");
        for dir in [&l, &r] {
            dir.write(NFC, b"nfc");
            dir.write(NFD, b"nfd");
        }
        l.write("new.txt", b"new");
        let report = compare(l.path(), r.path());
        // Within each tree the pair collides (reported), but the
        // entries themselves are identical, so planning only
        // copies the genuinely new file.
        assert_eq!(
            report.normalization_collisions.len(),
            2,
            "{:?}",
            report.normalization_collisions
        );
        let plan = plan_folder_sync(&report, FolderSyncMode::MirrorLeftToRight);
        assert_eq!(plan.summary.copies, 1);
        assert_eq!(plan.summary.conflicts, 0);
        assert_eq!(plan.actions[0].rel, "new.txt");
    }

    #[test]
    fn chief0941_plan_conflicts_normalization_pair_from_hand_built_report() {
        // Platform-independent: planning recomputes collisions
        // from the entries, never trusting report fields.
        let entry = |rel: &str, status: FolderCompareStatus| FolderCompareEntry {
            rel: rel.to_string(),
            status,
            left: (status == FolderCompareStatus::OnlyLeft).then(|| FolderSideInfo {
                kind: FolderCompareKind::File,
                size: 3,
                mtime_secs: Some(1),
                sha256_hex: None,
                link_target: None,
            }),
            right: (status == FolderCompareStatus::OnlyRight).then(|| FolderSideInfo {
                kind: FolderCompareKind::File,
                size: 3,
                mtime_secs: Some(1),
                sha256_hex: None,
                link_target: None,
            }),
            left_newer: None,
            reason: String::new(),
        };
        let report = FolderCompareReport {
            left_root: PathBuf::from("/left"),
            right_root: PathBuf::from("/right"),
            entries: vec![
                entry(NFC, FolderCompareStatus::OnlyLeft),
                entry(NFD, FolderCompareStatus::OnlyRight),
            ],
            summary: FolderCompareSummary::default(),
            failures: vec![],
            total_failures: 0,
            truncated: false,
            cancelled: false,
            case_collisions: vec![],
            normalization_collisions: vec![],
            name_collisions: vec![],
            renames: vec![],
            non_utf8_entries: 0,
        };
        for mode in all_modes() {
            let plan = plan_folder_sync(&report, mode);
            assert_eq!(plan.summary.copies, 0, "{mode:?}");
            assert_eq!(plan.summary.deletes, 0, "{mode:?}");
            assert_eq!(plan.summary.conflicts, 2, "{mode:?}");
            assert!(plan
                .actions
                .iter()
                .all(|a| a.reason.contains("normalization-insensitive")));
        }
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn chief0941_seeded_collision_groups_match_naive_model() {
        struct Rng(u64);
        impl Rng {
            fn next(&mut self) -> u64 {
                let mut x = self.0;
                x ^= x >> 12;
                x ^= x << 25;
                x ^= x >> 27;
                self.0 = x;
                x.wrapping_mul(0x2545_F491_4F6C_DD1D)
            }
        }
        // Spellings chosen so several equivalence classes form
        // under each rule, plus loners that collide under
        // neither.
        let spellings = [
            "caf\u{e9}.txt",
            "cafe\u{301}.txt",
            "CAF\u{c9}.txt",
            "CAFE\u{301}.txt",
            "notes.",
            "notes",
            "NOTES",
            "plain.txt",
            "other.bin",
            "\u{ac00}.txt",
            "\u{1100}\u{1161}.txt",
        ];
        let mut rng = Rng(0x0941_2026);
        for iter in 0..40 {
            let l = TempDir::new("sl");
            let r = TempDir::new("sr");
            let mut left: Vec<&str> = Vec::new();
            let mut right: Vec<&str> = Vec::new();
            for (i, name) in spellings.iter().enumerate() {
                match rng.next() % 4 {
                    0 => {}
                    1 => {
                        l.write(name, format!("L{i}").as_bytes());
                        left.push(name);
                    }
                    2 => {
                        r.write(name, format!("R{i}").as_bytes());
                        right.push(name);
                    }
                    _ => {
                        l.write(name, format!("B{i}").as_bytes());
                        r.write(name, format!("B{i}").as_bytes());
                        left.push(name);
                        right.push(name);
                    }
                }
            }
            // Naive model: equivalence classes per rule, within
            // each side then cross-side groups not already seen.
            let naive = |kind: FolderNameCollisionKind| {
                let mut out: Vec<(&'static str, Vec<String>)> = Vec::new();
                for (side, names) in [("left", &left), ("right", &right)] {
                    let mut groups: BTreeMap<String, Vec<String>> = BTreeMap::new();
                    for name in names {
                        groups
                            .entry(rel_equivalence_key(name, kind))
                            .or_default()
                            .push(name.to_string());
                    }
                    for mut paths in groups.into_values().filter(|v| v.len() > 1) {
                        paths.sort();
                        out.push((side, paths));
                    }
                }
                let mut groups: BTreeMap<String, Vec<String>> = BTreeMap::new();
                for name in left.iter().chain(right.iter()) {
                    let group = groups.entry(rel_equivalence_key(name, kind)).or_default();
                    if !group.contains(&name.to_string()) {
                        group.push(name.to_string());
                    }
                }
                for mut paths in groups.into_values().filter(|v| v.len() > 1) {
                    paths.sort();
                    if !out.iter().any(|(_, existing)| *existing == paths) {
                        out.push(("both", paths));
                    }
                }
                out.sort();
                out
            };
            let report = compare(l.path(), r.path());
            let mut got_case = report.case_collisions.clone();
            got_case.sort();
            assert_eq!(
                got_case,
                naive(FolderNameCollisionKind::Case),
                "iter {iter}"
            );
            let mut got_norm = report.normalization_collisions.clone();
            got_norm.sort();
            assert_eq!(
                got_norm,
                naive(FolderNameCollisionKind::Normalization),
                "iter {iter}"
            );
            assert_eq!(
                report.name_collisions.len(),
                report.case_collisions.len() + report.normalization_collisions.len(),
                "iter {iter}"
            );
            // Planning safety: no copy/delete touches a path
            // that collides under either rule with a different
            // spelling present in the entries.
            let plan = plan_folder_sync(&report, FolderSyncMode::MirrorLeftToRight);
            for action in &plan.actions {
                if matches!(
                    action.kind,
                    FolderSyncActionKind::CopyLeftToRight | FolderSyncActionKind::DeleteRight
                ) {
                    for kind in [
                        FolderNameCollisionKind::Case,
                        FolderNameCollisionKind::Normalization,
                    ] {
                        let key = rel_equivalence_key(&action.rel, kind);
                        assert!(
                            report
                                .entries
                                .iter()
                                .all(|e| e.rel == action.rel
                                    || rel_equivalence_key(&e.rel, kind) != key),
                            "iter {iter}: {action:?} collides under {kind:?}"
                        );
                    }
                }
            }
        }
    }
}

/// Chief 1511 lane 1: non-UTF-8 names compared/synced
/// byte-exactly via percent-escaped relative paths.
#[cfg(all(test, unix))]
mod chief1511_tests {
    use super::*;
    use std::os::unix::ffi::{OsStrExt, OsStringExt};

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(tag: &str) -> TempDir {
            let n = TEMP_COUNTER.fetch_add(1, Ordering::SeqCst);
            let p = std::env::temp_dir().join(format!(
                "crabby-compare1511-{}-{tag}-{n}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).unwrap();
            TempDir(p)
        }
        fn write_raw(&self, raw_rel: &[u8], bytes: &[u8]) -> PathBuf {
            let p = self.0.join(std::ffi::OsString::from_vec(raw_rel.to_vec()));
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(&p, bytes).unwrap();
            p
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn compare(l: &Path, r: &Path) -> FolderCompareReport {
        compare_folders(
            l,
            r,
            &FolderCompareOptions {
                hash: FolderHashMode::Always,
                ..Default::default()
            },
            &AtomicBool::new(false),
        )
        .unwrap()
    }

    #[test]
    fn chief1511_encode_decode_round_trip_injective() {
        let cases: &[(&[u8], &str)] = &[
            (b"plain.txt", "plain.txt"),
            (b"100%.txt", "100%25.txt"),
            (b"bad-\xff.txt", "bad-%FF.txt"),
            (b"bad-%FF.txt", "bad-%25FF.txt"),
            (b"caf\xc3\xa9.txt", "caf\u{e9}.txt"),
            // Truncated multi-byte tail: each byte escaped.
            (b"tail-\xe2\x82", "tail-%E2%82"),
            // Invalid sequence then valid text resumes.
            (b"a\xffb", "a%FFb"),
            (b".\xffhidden", ".%FFhidden"),
        ];
        let mut seen = std::collections::BTreeSet::new();
        for (raw, encoded) in cases {
            let got = encode_compare_name(std::ffi::OsStr::from_bytes(raw)).unwrap();
            assert_eq!(&got, encoded, "{raw:?}");
            assert!(seen.insert(got.clone()), "encoding not injective: {got}");
            let decoded = decode_compare_rel(&got).unwrap();
            assert_eq!(decoded.as_os_str().as_bytes(), *raw, "round trip {got}");
        }
        assert!(compare_rel_has_non_utf8("bad-%FF.txt"));
        assert!(compare_rel_has_non_utf8("dir-%FE/x.txt"));
        assert!(!compare_rel_has_non_utf8("bad-%25FF.txt"));
        assert!(!compare_rel_has_non_utf8("100%25.txt"));
        // Bare % from a pre-encoding plan stays literal.
        assert_eq!(
            decode_compare_rel("100%.txt")
                .unwrap()
                .as_os_str()
                .as_bytes(),
            b"100%.txt"
        );
    }

    #[test]
    fn chief1511_crafted_escapes_cannot_escape_root() {
        for rel in [
            "%2E%2E/evil",
            "%2e%2e",
            "a/%2Fetc",
            "a%2Fb",
            "a%00b",
            "../evil",
            "a/../b",
            "/abs",
            "a//b",
            "a\\b",
            "C:evil",
            "",
            ".",
            "..",
        ] {
            assert!(decode_compare_rel(rel).is_none(), "{rel:?} must refuse");
            assert!(join_rel(Path::new("/root"), rel).is_none(), "{rel:?}");
        }
        // Escaped backslash/colon are ordinary Unix name bytes.
        assert_eq!(
            decode_compare_rel("a%5Cb%3Ac")
                .unwrap()
                .as_os_str()
                .as_bytes(),
            b"a\\b:c"
        );
    }

    #[test]
    fn chief1511_identical_and_different_byte_names() {
        let l = TempDir::new("il");
        let r = TempDir::new("ir");
        l.write_raw(b"same-\xff.bin", b"data");
        r.write_raw(b"same-\xff.bin", b"data");
        l.write_raw(b"diff-\xfe.bin", b"left!");
        r.write_raw(b"diff-\xfe.bin", b"right");
        // A literal escape-lookalike is a different file.
        l.write_raw(b"same-%FF.bin", b"lookalike");
        let report = compare(l.path(), r.path());
        assert!(!report.truncated);
        assert_eq!(report.non_utf8_entries, 2);
        let by_rel: BTreeMap<&str, FolderCompareStatus> = report
            .entries
            .iter()
            .map(|e| (e.rel.as_str(), e.status))
            .collect();
        assert_eq!(by_rel["same-%FF.bin"], FolderCompareStatus::Identical);
        assert_eq!(by_rel["diff-%FE.bin"], FolderCompareStatus::Different);
        assert_eq!(by_rel["same-%25FF.bin"], FolderCompareStatus::OnlyLeft);
        // Hashing reached the byte-exact paths on both sides.
        let same = report
            .entries
            .iter()
            .find(|e| e.rel == "same-%FF.bin")
            .unwrap();
        assert!(same.left.as_ref().unwrap().sha256_hex.is_some());
        assert!(same.right.as_ref().unwrap().sha256_hex.is_some());
    }

    #[test]
    fn chief1511_non_utf8_directory_walk_and_mirror_sync() {
        let l = TempDir::new("sl");
        let r = TempDir::new("sr");
        l.write_raw(b"dir-\xff/inner-\xfe.txt", b"inner");
        l.write_raw(b"top-\x80.txt", b"top");
        r.write_raw(b"extra-\x81.txt", b"extra");
        let report = compare(l.path(), r.path());
        assert!(!report.truncated, "{:?}", report.failures);
        assert_eq!(report.non_utf8_entries, 4);
        let plan = plan_folder_sync(&report, FolderSyncMode::MirrorLeftToRight);
        assert!(!plan.from_partial_scan);
        let applied = apply_folder_sync_plan(
            &plan,
            &FolderSyncApplyOptions {
                verify_copies: true,
                ..Default::default()
            },
            &AtomicBool::new(false),
            &mut |_, _| {},
        )
        .unwrap();
        assert!(applied.is_complete(), "{applied:?}");
        // Destination names are byte-exact, extra mirror-deleted.
        assert_eq!(
            fs::read(
                r.path()
                    .join(std::ffi::OsStr::from_bytes(b"dir-\xff/inner-\xfe.txt"))
            )
            .unwrap(),
            b"inner"
        );
        assert_eq!(
            fs::read(r.path().join(std::ffi::OsStr::from_bytes(b"top-\x80.txt"))).unwrap(),
            b"top"
        );
        assert!(!r
            .path()
            .join(std::ffi::OsStr::from_bytes(b"extra-\x81.txt"))
            .exists());
        let after = compare(l.path(), r.path());
        assert!(after.summary.is_identical(), "{}", after.summary_line());
    }

    #[test]
    fn chief1511_hidden_non_utf8_and_rename_candidate() {
        let l = TempDir::new("hl");
        let r = TempDir::new("hr");
        l.write_raw(b".\xffsecret", b"hidden");
        l.write_raw(b"old-\xff.bin", b"renamed-content");
        r.write_raw(b"new-\xfe.bin", b"renamed-content");
        let opts = FolderCompareOptions {
            hash: FolderHashMode::Always,
            include_hidden: false,
            ..Default::default()
        };
        let report = compare_folders(l.path(), r.path(), &opts, &AtomicBool::new(false)).unwrap();
        assert!(
            report.entries.iter().all(|e| !e.rel.starts_with('.')),
            "hidden non-UTF-8 excluded: {:?}",
            report.entries
        );
        assert_eq!(report.renames.len(), 1, "{:?}", report.renames);
        assert_eq!(report.renames[0].left_rel, "old-%FF.bin");
        assert_eq!(report.renames[0].right_rel, "new-%FE.bin");
    }

    #[test]
    fn chief1511_case_collision_over_escaped_names_conflicts() {
        let l = TempDir::new("cl");
        let r = TempDir::new("cr");
        l.write_raw(b"CAF\xff.txt", b"one");
        r.write_raw(b"caf\xff.txt", b"two");
        let report = compare(l.path(), r.path());
        assert_eq!(
            report.case_collisions.len(),
            1,
            "{:?}",
            report.name_collisions
        );
        let plan = plan_folder_sync(&report, FolderSyncMode::MirrorLeftToRight);
        assert_eq!(plan.summary.copies, 0);
        assert_eq!(plan.summary.deletes, 0);
        assert_eq!(plan.summary.conflicts, 2);
    }
}
