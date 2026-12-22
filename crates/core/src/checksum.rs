//! Checksum manifests (`SHA256SUMS`): create and verify SHA-256
//! integrity manifests for a folder tree, interoperable with GNU
//! `sha256sum -c` and BSD `shasum -a 256 -c`.
//!
//! Format (GNU): one line per file, `<64 hex> *<relative path>`
//! (binary marker; the two-space text marker is accepted on
//! parse). Paths use `/` separators. A line whose path contains a
//! backslash, newline, or carriage return is prefixed with `\`
//! and those characters are escaped (`\\`, `\n`, `\r`), exactly as
//! GNU coreutils writes them. BSD-style `SHA256 (<path>) = <hex>`
//! lines are accepted on parse. Blank lines and `#` comment lines
//! are skipped (GNU warns on those; tolerating them makes
//! hand-annotated manifests verify instead of failing).
//!
//! Safety rules, because a manifest is untrusted input:
//! - Paths must be relative: absolute paths, drive-letter paths,
//!   and any `..` component are parse errors, never resolved.
//! - Verify never follows a symlinked final component, and a file
//!   whose canonical path escapes the root (through a symlinked
//!   intermediate directory) reports `EscapesRoot` instead of
//!   being hashed — a manifest must not become a content oracle
//!   for files outside the folder it describes.
//! - Build never descends into symlinked directories and records
//!   every skipped entry (symlink, special file, hidden, non-UTF-8
//!   name, unreadable, over the per-file cap) instead of silently
//!   omitting it, so a manifest's coverage is honest.
//! - Both directions are bounded (file count, depth, optional
//!   per-file byte cap) and cancellable; hitting a bound sets
//!   `truncated` so "clean" is never claimed for a partial run.
//!
//! Honest limits: only SHA-256 (no MD5/SHA-1 legacy manifests);
//! non-UTF-8 file names cannot be represented in the text format
//! and are reported skipped on build; a file that changes while
//! being hashed produces the digest of the bytes actually read.

use std::collections::HashSet;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use crate::sha256::{hash_file_capped, to_hex};

/// Conventional manifest file name written at a folder root.
pub const MANIFEST_NAME: &str = "SHA256SUMS";
/// Names probed, in order, when looking for a manifest in a folder.
pub const MANIFEST_CANDIDATES: &[&str] = &[
    "SHA256SUMS",
    "SHA256SUMS.txt",
    "sha256sums",
    "sha256sums.txt",
    "SHA256SUM",
    "checksums.sha256",
];

/// One manifest line: digest plus `/`-separated relative path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManifestEntry {
    /// Lowercase 64-char hex SHA-256.
    pub sha256_hex: String,
    /// Relative path with `/` separators (never absolute, no `..`).
    pub path: String,
}

/// Why an entry was left out of a built manifest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SkipReason {
    /// Symlink (file or directory); never followed.
    Symlink,
    /// FIFO, socket, device, or other non-regular file.
    SpecialFile,
    /// Hidden name and `include_hidden` was off.
    Hidden,
    /// Name is not valid UTF-8, so the text format cannot carry it.
    NonUtf8Name,
    /// Deeper than `max_depth`.
    TooDeep,
    /// Larger than the per-file byte cap.
    TooLarge { size: u64 },
    /// Could not be read (permission, vanished mid-walk, ...).
    Unreadable(String),
}

impl SkipReason {
    /// Stable machine-readable tag for agent/catalog surfaces.
    pub fn tag(&self) -> &'static str {
        match self {
            SkipReason::Symlink => "symlink",
            SkipReason::SpecialFile => "special-file",
            SkipReason::Hidden => "hidden",
            SkipReason::NonUtf8Name => "non-utf8-name",
            SkipReason::TooDeep => "too-deep",
            SkipReason::TooLarge { .. } => "too-large",
            SkipReason::Unreadable(_) => "unreadable",
        }
    }

    /// Short human label (English; the app localizes its summary,
    /// per-entry detail rides this until a dialog surface lands).
    pub fn label(&self) -> String {
        match self {
            SkipReason::Symlink => "symlink not followed".to_string(),
            SkipReason::SpecialFile => "not a regular file".to_string(),
            SkipReason::Hidden => "hidden".to_string(),
            SkipReason::NonUtf8Name => "name is not valid UTF-8".to_string(),
            SkipReason::TooDeep => "folder nesting too deep".to_string(),
            SkipReason::TooLarge { size } => format!("file too large ({size} bytes)"),
            SkipReason::Unreadable(e) => format!("unreadable: {e}"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SkippedEntry {
    pub path: PathBuf,
    pub reason: SkipReason,
}

#[derive(Clone, Debug)]
pub struct ManifestOptions {
    /// Hard cap on files hashed.
    pub max_files: usize,
    /// Hard cap on directory depth below the root.
    pub max_depth: usize,
    /// Include dotfiles/dot-directories.
    pub include_hidden: bool,
    /// Per-file byte cap; larger files are skipped, not hashed.
    pub max_file_bytes: Option<u64>,
    /// One path to leave out entirely (the manifest file itself
    /// when it lives inside the tree being hashed).
    pub exclude: Option<PathBuf>,
}

impl Default for ManifestOptions {
    fn default() -> Self {
        ManifestOptions {
            max_files: 100_000,
            max_depth: 64,
            include_hidden: false,
            max_file_bytes: None,
            exclude: None,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ManifestBuild {
    /// Entries sorted by relative path (deterministic output).
    pub entries: Vec<ManifestEntry>,
    pub skipped: Vec<SkippedEntry>,
    /// Sum of bytes actually hashed.
    pub total_bytes: u64,
    pub dirs_scanned: usize,
    /// True when a cap stopped the walk early: the manifest does
    /// not cover the whole tree and must not be presented as if
    /// it does.
    pub truncated: bool,
    pub cancelled: bool,
}

impl ManifestBuild {
    /// Skip count per `SkipReason::tag`, sorted by tag.
    pub fn skipped_by_tag(&self) -> Vec<(&'static str, usize)> {
        let mut tags: Vec<&'static str> = self.skipped.iter().map(|s| s.reason.tag()).collect();
        tags.sort_unstable();
        let mut out: Vec<(&'static str, usize)> = Vec::new();
        for tag in tags {
            match out.last_mut() {
                Some((t, n)) if *t == tag => *n += 1,
                _ => out.push((tag, 1)),
            }
        }
        out
    }
}

/// Hash every regular file under `root` into manifest entries.
/// Read-only: writes nothing; the caller decides where (and
/// whether) the formatted manifest lands.
pub fn build_manifest(
    root: &Path,
    options: &ManifestOptions,
    cancel: &AtomicBool,
) -> ManifestBuild {
    let mut build = ManifestBuild::default();
    // Stack of (directory, depth below root). Children are pushed
    // in reverse sorted order so traversal is deterministic even
    // before the final entry sort.
    let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];
    while let Some((dir, depth)) = stack.pop() {
        if cancel.load(Ordering::Relaxed) {
            build.cancelled = true;
            build.truncated = true;
            break;
        }
        let read = match std::fs::read_dir(&dir) {
            Ok(r) => r,
            Err(e) => {
                if dir != root {
                    build.skipped.push(SkippedEntry {
                        path: dir,
                        reason: SkipReason::Unreadable(e.to_string()),
                    });
                } else {
                    build.truncated = true;
                    build.skipped.push(SkippedEntry {
                        path: dir,
                        reason: SkipReason::Unreadable(e.to_string()),
                    });
                }
                continue;
            }
        };
        build.dirs_scanned += 1;
        let mut children: Vec<PathBuf> = read.filter_map(|e| e.ok().map(|e| e.path())).collect();
        children.sort();
        let mut subdirs: Vec<(PathBuf, usize)> = Vec::new();
        for path in children {
            if cancel.load(Ordering::Relaxed) {
                build.cancelled = true;
                build.truncated = true;
                break;
            }
            if options.exclude.as_deref() == Some(path.as_path()) {
                continue;
            }
            let name = path.file_name().map(|n| n.to_string_lossy().into_owned());
            let hidden = name.as_deref().is_some_and(|n| n.starts_with('.'));
            let meta = match std::fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(e) => {
                    build.skipped.push(SkippedEntry {
                        path,
                        reason: SkipReason::Unreadable(e.to_string()),
                    });
                    continue;
                }
            };
            let ft = meta.file_type();
            if ft.is_symlink() {
                build.skipped.push(SkippedEntry {
                    path,
                    reason: SkipReason::Symlink,
                });
                continue;
            }
            if hidden && !options.include_hidden {
                build.skipped.push(SkippedEntry {
                    path,
                    reason: SkipReason::Hidden,
                });
                continue;
            }
            if ft.is_dir() {
                if depth + 1 > options.max_depth {
                    build.truncated = true;
                    build.skipped.push(SkippedEntry {
                        path,
                        reason: SkipReason::TooDeep,
                    });
                } else {
                    subdirs.push((path, depth + 1));
                }
                continue;
            }
            if !ft.is_file() {
                build.skipped.push(SkippedEntry {
                    path,
                    reason: SkipReason::SpecialFile,
                });
                continue;
            }
            if build.entries.len() >= options.max_files {
                build.truncated = true;
                continue;
            }
            // Relative path with `/` separators; non-UTF-8 anywhere
            // in it makes the entry unrepresentable.
            let rel = match path.strip_prefix(root) {
                Ok(r) => r,
                Err(_) => continue,
            };
            let mut parts: Vec<&str> = Vec::new();
            let mut utf8 = true;
            for comp in rel.components() {
                match comp {
                    Component::Normal(os) => match os.to_str() {
                        Some(s) => parts.push(s),
                        None => {
                            utf8 = false;
                            break;
                        }
                    },
                    _ => {
                        utf8 = false;
                        break;
                    }
                }
            }
            if !utf8 || parts.is_empty() {
                build.skipped.push(SkippedEntry {
                    path,
                    reason: SkipReason::NonUtf8Name,
                });
                continue;
            }
            let cap = options.max_file_bytes.unwrap_or(u64::MAX);
            if meta.len() > cap {
                build.skipped.push(SkippedEntry {
                    path,
                    reason: SkipReason::TooLarge { size: meta.len() },
                });
                continue;
            }
            match hash_file_capped(&path, cap) {
                Ok(Some((digest, bytes))) => {
                    build.total_bytes = build.total_bytes.saturating_add(bytes);
                    build.entries.push(ManifestEntry {
                        sha256_hex: to_hex(&digest),
                        path: parts.join("/"),
                    });
                }
                Ok(None) => {
                    // Grew past the cap between stat and hash.
                    build.skipped.push(SkippedEntry {
                        path,
                        reason: SkipReason::TooLarge { size: meta.len() },
                    });
                }
                Err(e) => {
                    build.skipped.push(SkippedEntry {
                        path,
                        reason: SkipReason::Unreadable(e.to_string()),
                    });
                }
            }
        }
        // Reverse so the stack pops subdirectories in sorted order.
        for sub in subdirs.into_iter().rev() {
            stack.push(sub);
        }
        if build.cancelled {
            break;
        }
    }
    build.entries.sort_by(|a, b| a.path.cmp(&b.path));
    build
}

/// Format entries as a GNU `sha256sum` manifest (binary marker,
/// `\`-escaping when a path needs it). Order is preserved;
/// `build_manifest` already sorts.
pub fn format_manifest(entries: &[ManifestEntry]) -> String {
    let mut out = String::new();
    for entry in entries {
        let needs_escape = entry.path.contains(['\\', '\n', '\r']);
        if needs_escape {
            out.push('\\');
        }
        out.push_str(&entry.sha256_hex);
        out.push_str(" *");
        if needs_escape {
            for c in entry.path.chars() {
                match c {
                    '\\' => out.push_str("\\\\"),
                    '\n' => out.push_str("\\n"),
                    '\r' => out.push_str("\\r"),
                    _ => out.push(c),
                }
            }
        } else {
            out.push_str(&entry.path);
        }
        out.push('\n');
    }
    out
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManifestError {
    /// 1-based line number in the manifest text.
    pub line: usize,
    pub reason: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ManifestParse {
    pub entries: Vec<ManifestEntry>,
    /// Malformed/unsafe lines, in file order. Valid entries are
    /// still returned so the caller can verify what parsed and
    /// report the rest, instead of failing the whole manifest.
    pub errors: Vec<ManifestError>,
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Validate + normalize a manifest path. Returns the `/`-separated
/// relative form, or why it is unsafe/unusable.
fn normalize_manifest_path(raw: &str) -> Result<String, String> {
    if raw.is_empty() {
        return Err("empty path".to_string());
    }
    if raw.contains('\0') {
        return Err("path contains NUL".to_string());
    }
    // Other controls cannot be represented in the text format
    // (only \\n / \\r, via escaping); a tab is a legal name char.
    if raw.chars().any(|c| c.is_control() && c != '\t') {
        return Err("path contains a control character".to_string());
    }
    // Windows drive / UNC / rooted paths are never relative.
    let bytes = raw.as_bytes();
    if raw.starts_with('/') || raw.starts_with('\\') {
        return Err("absolute path not allowed".to_string());
    }
    if bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic() {
        return Err("absolute path not allowed".to_string());
    }
    let mut parts: Vec<&str> = Vec::new();
    for part in raw.split(['/', '\\']) {
        match part {
            "" | "." => {}
            ".." => return Err("path escapes the folder (..)".to_string()),
            _ => parts.push(part),
        }
    }
    if parts.is_empty() {
        return Err("empty path".to_string());
    }
    Ok(parts.join("/"))
}

fn unescape_path(raw: &str) -> Result<String, String> {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('\\') => out.push('\\'),
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            _ => return Err("invalid escape in path".to_string()),
        }
    }
    Ok(out)
}

/// Parse manifest text (GNU or BSD lines). Never panics on hostile
/// input; every bad line becomes a `ManifestError`.
pub fn parse_manifest(text: &str) -> ManifestParse {
    let mut parse = ManifestParse::default();
    let mut seen: HashSet<String> = HashSet::new();
    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let parsed: Result<ManifestEntry, String> = (|| {
            // BSD: SHA256 (<path>) = <hex>
            if let Some(rest) = line.strip_prefix("SHA256 (") {
                let Some((path, hex)) = rest.rsplit_once(") = ") else {
                    return Err("malformed BSD checksum line".to_string());
                };
                let hex = hex.trim();
                if !is_hex64(hex) {
                    return Err("digest is not 64 hex characters".to_string());
                }
                return Ok(ManifestEntry {
                    sha256_hex: hex.to_ascii_lowercase(),
                    path: normalize_manifest_path(path)?,
                });
            }
            let (escaped, body) = match line.strip_prefix('\\') {
                Some(rest) => (true, rest),
                None => (false, line),
            };
            if body.len() < 67 {
                return Err("line too short for a SHA-256 entry".to_string());
            }
            let (hex, rest) = body.split_at(64);
            if !is_hex64(hex) {
                return Err("digest is not 64 hex characters".to_string());
            }
            let mut rest_chars = rest.chars();
            if rest_chars.next() != Some(' ') {
                return Err("missing space after digest".to_string());
            }
            let marker = rest_chars.next();
            if marker != Some(' ') && marker != Some('*') {
                return Err("missing text/binary marker after digest".to_string());
            }
            let raw_path = rest_chars.as_str();
            if raw_path.is_empty() {
                return Err("empty path".to_string());
            }
            // In an escaped line a literal backslash was written
            // `\\`, so unescape first, then validate. In a plain
            // line a backslash is a Windows separator.
            let path = if escaped {
                let unescaped = unescape_path(raw_path)?;
                // A literal backslash inside a single component is
                // a legal Unix name; keep it. But on Windows a
                // backslash is a separator, so the escaped form
                // gets the same drive/UNC/traversal rejection as
                // a plain line: "..\\evil" escapes the root there
                // even though it is one Unix component.
                let ub = unescaped.as_bytes();
                if unescaped.starts_with('/')
                    || unescaped.starts_with('\\')
                    || (ub.len() >= 2 && ub[1] == b':' && ub[0].is_ascii_alphabetic())
                {
                    return Err("absolute path not allowed".to_string());
                }
                if unescaped
                    .chars()
                    .any(|c| c.is_control() && !matches!(c, '\t' | '\n' | '\r'))
                {
                    return Err("path contains a control character".to_string());
                }
                let mut parts: Vec<&str> = Vec::new();
                for part in unescaped.split('/') {
                    match part {
                        "" | "." => {}
                        ".." => {
                            return Err("path escapes the folder (..)".to_string());
                        }
                        _ => {
                            if part.split('\\').any(|seg| seg == ".." || seg == ".") {
                                return Err("path escapes the folder (..)".to_string());
                            }
                            parts.push(part)
                        }
                    }
                }
                if parts.is_empty() {
                    return Err("empty path".to_string());
                }
                parts.join("/")
            } else {
                normalize_manifest_path(raw_path)?
            };
            Ok(ManifestEntry {
                sha256_hex: hex.to_ascii_lowercase(),
                path,
            })
        })();
        match parsed {
            Ok(entry) => {
                if seen.insert(entry.path.clone()) {
                    parse.entries.push(entry);
                } else {
                    parse.errors.push(ManifestError {
                        line: line_no,
                        reason: format!("duplicate entry for {}", entry.path),
                    });
                }
            }
            Err(reason) => parse.errors.push(ManifestError {
                line: line_no,
                reason,
            }),
        }
    }
    parse
}

/// Per-entry verification outcome.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VerifyStatus {
    Ok,
    /// File exists but hashes differently (corruption or edit).
    Mismatch {
        actual_hex: String,
    },
    Missing,
    /// Present but a symlink/directory/special file; not hashed.
    NotRegularFile,
    /// Canonical path leaves the root (symlinked parent dir).
    EscapesRoot,
    /// Larger than the per-file cap; not hashed.
    TooLarge {
        size: u64,
    },
    Unreadable(String),
}

impl VerifyStatus {
    pub fn tag(&self) -> &'static str {
        match self {
            VerifyStatus::Ok => "ok",
            VerifyStatus::Mismatch { .. } => "mismatch",
            VerifyStatus::Missing => "missing",
            VerifyStatus::NotRegularFile => "not-regular-file",
            VerifyStatus::EscapesRoot => "escapes-root",
            VerifyStatus::TooLarge { .. } => "too-large",
            VerifyStatus::Unreadable(_) => "unreadable",
        }
    }

    pub fn label(&self) -> String {
        match self {
            VerifyStatus::Ok => "OK".to_string(),
            VerifyStatus::Mismatch { .. } => "checksum mismatch".to_string(),
            VerifyStatus::Missing => "missing".to_string(),
            VerifyStatus::NotRegularFile => "not a regular file".to_string(),
            VerifyStatus::EscapesRoot => "path escapes the folder".to_string(),
            VerifyStatus::TooLarge { size } => format!("file too large ({size} bytes)"),
            VerifyStatus::Unreadable(e) => format!("unreadable: {e}"),
        }
    }

    pub fn is_ok(&self) -> bool {
        matches!(self, VerifyStatus::Ok)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyEntry {
    pub path: String,
    pub status: VerifyStatus,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct VerifyOptions {
    /// Per-file byte cap; larger files report `TooLarge`.
    pub max_file_bytes: Option<u64>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VerifyReport {
    pub results: Vec<VerifyEntry>,
    pub cancelled: bool,
}

impl VerifyReport {
    pub fn ok_count(&self) -> usize {
        self.results.iter().filter(|r| r.status.is_ok()).count()
    }

    pub fn failed_count(&self) -> usize {
        self.results.len() - self.ok_count()
    }

    /// Every entry verified and the run was not cut short. An
    /// empty manifest is not "clean" — it proves nothing.
    pub fn is_clean(&self) -> bool {
        !self.cancelled && !self.results.is_empty() && self.failed_count() == 0
    }

    /// First `n` failures as `path: label` detail lines.
    pub fn failure_examples(&self, n: usize) -> Vec<String> {
        self.results
            .iter()
            .filter(|r| !r.status.is_ok())
            .take(n)
            .map(|r| format!("{}: {}", r.path, r.status.label()))
            .collect()
    }
}

/// Verify `entries` against the tree at `root`. Entries are
/// re-validated here too (a caller may construct them by hand):
/// an unsafe path reports `EscapesRoot` without touching disk
/// outside the root.
pub fn verify_manifest(
    root: &Path,
    entries: &[ManifestEntry],
    options: &VerifyOptions,
    cancel: &AtomicBool,
) -> VerifyReport {
    let mut report = VerifyReport::default();
    let canon_root = std::fs::canonicalize(root).ok();
    for entry in entries {
        if cancel.load(Ordering::Relaxed) {
            report.cancelled = true;
            break;
        }
        let status = verify_one(root, canon_root.as_deref(), entry, options);
        report.results.push(VerifyEntry {
            path: entry.path.clone(),
            status,
        });
    }
    report
}

fn verify_one(
    root: &Path,
    canon_root: Option<&Path>,
    entry: &ManifestEntry,
    options: &VerifyOptions,
) -> VerifyStatus {
    // Re-validate: no absolute, no `..`, no empty. Backslashes in
    // a component are literal Unix name characters here (the
    // parser already normalized separators), so split on `/`.
    let pb = entry.path.as_bytes();
    if entry.path.is_empty()
        || entry.path.starts_with('/')
        || entry.path.starts_with('\\')
        || (pb.len() >= 2 && pb[1] == b':' && pb[0].is_ascii_alphabetic())
        || entry
            .path
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\t' | '\n' | '\r'))
        || entry
            .path
            .split(['/', '\\'])
            .any(|seg| seg == ".." || seg == ".")
    {
        return VerifyStatus::EscapesRoot;
    }
    let mut full = root.to_path_buf();
    for part in entry.path.split('/') {
        match part {
            "" | "." => {}
            ".." => return VerifyStatus::EscapesRoot,
            _ => full.push(part),
        }
    }
    if full == root {
        return VerifyStatus::EscapesRoot;
    }
    let meta = match std::fs::symlink_metadata(&full) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return VerifyStatus::Missing,
        Err(e) => return VerifyStatus::Unreadable(e.to_string()),
    };
    if !meta.file_type().is_file() {
        return VerifyStatus::NotRegularFile;
    }
    // A symlinked intermediate directory could point outside the
    // root even though the final component is a regular file.
    if let Some(canon_root) = canon_root {
        match std::fs::canonicalize(&full) {
            Ok(canon) if !canon.starts_with(canon_root) => {
                return VerifyStatus::EscapesRoot;
            }
            Ok(_) => {}
            Err(e) => return VerifyStatus::Unreadable(e.to_string()),
        }
    }
    let cap = options.max_file_bytes.unwrap_or(u64::MAX);
    if meta.len() > cap {
        return VerifyStatus::TooLarge { size: meta.len() };
    }
    match hash_file_capped(&full, cap) {
        Ok(Some((digest, _))) => {
            let actual = to_hex(&digest);
            if actual.eq_ignore_ascii_case(&entry.sha256_hex) {
                VerifyStatus::Ok
            } else {
                VerifyStatus::Mismatch { actual_hex: actual }
            }
        }
        Ok(None) => VerifyStatus::TooLarge { size: meta.len() },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => VerifyStatus::Missing,
        Err(e) => VerifyStatus::Unreadable(e.to_string()),
    }
}

/// True for names conventionally holding a SHA-256 manifest.
pub fn is_manifest_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    MANIFEST_CANDIDATES
        .iter()
        .any(|c| c.eq_ignore_ascii_case(name))
        || lower.ends_with(".sha256")
        || lower.ends_with(".sha256sum")
}

/// First conventional manifest present in `dir`, if any.
pub fn find_manifest(dir: &Path) -> Option<PathBuf> {
    for candidate in MANIFEST_CANDIDATES {
        let path = dir.join(candidate);
        if std::fs::symlink_metadata(&path)
            .map(|m| m.file_type().is_file())
            .unwrap_or(false)
        {
            return Some(path);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sha256::sha256_hex;
    use std::sync::atomic::AtomicBool;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> TempDir {
            let dir = std::env::temp_dir()
                .join(format!("crabby-checksum-test-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            TempDir(dir)
        }
        fn write(&self, rel: &str, data: &[u8]) -> PathBuf {
            let path = self.0.join(rel);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, data).unwrap();
            path
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn no_cancel() -> AtomicBool {
        AtomicBool::new(false)
    }

    #[test]
    fn build_hashes_tree_sorted_and_skips_hidden_by_default() {
        let dir = TempDir::new("build");
        dir.write("b.txt", b"bravo");
        dir.write("sub/a.txt", b"alpha");
        dir.write(".hidden", b"secret");
        dir.write("sub/.inner", b"x");
        let build = build_manifest(dir.path(), &ManifestOptions::default(), &no_cancel());
        assert!(!build.truncated && !build.cancelled);
        let paths: Vec<&str> = build.entries.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(paths, ["b.txt", "sub/a.txt"]);
        assert_eq!(build.entries[0].sha256_hex, sha256_hex(b"bravo"));
        assert_eq!(build.entries[1].sha256_hex, sha256_hex(b"alpha"));
        assert_eq!(build.total_bytes, 10);
        assert_eq!(build.skipped_by_tag(), [("hidden", 2)]);

        let with_hidden = build_manifest(
            dir.path(),
            &ManifestOptions {
                include_hidden: true,
                ..ManifestOptions::default()
            },
            &no_cancel(),
        );
        assert_eq!(with_hidden.entries.len(), 4);
        assert!(with_hidden.skipped.is_empty());
    }

    #[test]
    fn build_excludes_manifest_itself_and_caps_files() {
        let dir = TempDir::new("exclude");
        dir.write("a.txt", b"a");
        let manifest = dir.write(MANIFEST_NAME, b"old");
        dir.write("big.bin", &[7u8; 100]);
        let build = build_manifest(
            dir.path(),
            &ManifestOptions {
                exclude: Some(manifest),
                max_file_bytes: Some(10),
                ..ManifestOptions::default()
            },
            &no_cancel(),
        );
        let paths: Vec<&str> = build.entries.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(paths, ["a.txt"]);
        assert_eq!(build.skipped.len(), 1);
        assert_eq!(build.skipped[0].reason, SkipReason::TooLarge { size: 100 });

        let capped = build_manifest(
            dir.path(),
            &ManifestOptions {
                max_files: 1,
                ..ManifestOptions::default()
            },
            &no_cancel(),
        );
        assert_eq!(capped.entries.len(), 1);
        assert!(capped.truncated);
    }

    #[cfg(unix)]
    #[test]
    fn build_never_follows_symlinks() {
        let dir = TempDir::new("symlink");
        dir.write("real.txt", b"real");
        std::os::unix::fs::symlink(dir.path().join("real.txt"), dir.path().join("link.txt"))
            .unwrap();
        std::os::unix::fs::symlink(dir.path(), dir.path().join("loop")).unwrap();
        let build = build_manifest(dir.path(), &ManifestOptions::default(), &no_cancel());
        assert_eq!(build.entries.len(), 1);
        assert_eq!(build.skipped_by_tag(), [("symlink", 2)]);
    }

    #[test]
    fn build_cancelled_is_truncated_not_clean() {
        let dir = TempDir::new("cancel");
        dir.write("a.txt", b"a");
        let build = build_manifest(
            dir.path(),
            &ManifestOptions::default(),
            &AtomicBool::new(true),
        );
        assert!(build.cancelled && build.truncated);
        assert!(build.entries.is_empty());
    }

    #[test]
    fn format_parse_round_trip_with_escapes() {
        let entries = vec![
            ManifestEntry {
                sha256_hex: sha256_hex(b"a"),
                path: "plain.txt".to_string(),
            },
            ManifestEntry {
                sha256_hex: sha256_hex(b"b"),
                path: "with space.txt".to_string(),
            },
            ManifestEntry {
                sha256_hex: sha256_hex(b"c"),
                path: "back\\slash.txt".to_string(),
            },
            ManifestEntry {
                sha256_hex: sha256_hex(b"d"),
                path: "new\nline.txt".to_string(),
            },
        ];
        let text = format_manifest(&entries);
        // GNU shape: binary marker; escaped lines start with `\`.
        assert!(text.contains(&format!("{} *plain.txt\n", sha256_hex(b"a"))));
        assert!(text.contains("\\\\slash.txt"));
        assert!(text.contains("\\new\\nline.txt") || text.contains("new\\nline.txt"));
        let parse = parse_manifest(&text);
        assert!(parse.errors.is_empty(), "{:?}", parse.errors);
        assert_eq!(parse.entries, entries);
    }

    #[test]
    fn parse_accepts_text_marker_crlf_comments_and_bsd() {
        let hex_a = sha256_hex(b"a");
        let hex_b = sha256_hex(b"b");
        let hex_c = sha256_hex(b"c");
        let text = format!(
            "# release checksums\r\n\r\n{hex_a}  text-mode.txt\r\n{} *UPPER.txt\nSHA256 (bsd name.txt) = {hex_c}\n",
            hex_b.to_ascii_uppercase()
        );
        let parse = parse_manifest(&text);
        assert!(parse.errors.is_empty(), "{:?}", parse.errors);
        assert_eq!(parse.entries.len(), 3);
        assert_eq!(parse.entries[0].path, "text-mode.txt");
        assert_eq!(parse.entries[1].sha256_hex, hex_b);
        assert_eq!(parse.entries[2].path, "bsd name.txt");
    }

    #[test]
    fn parse_rejects_unsafe_and_malformed_lines_but_keeps_valid() {
        let hex = sha256_hex(b"a");
        let text = format!(
            "{hex} *good.txt\n\
             {hex} */etc/passwd\n\
             {hex} *../escape.txt\n\
             {hex} *sub/../../escape.txt\n\
             {hex} *C:\\\\windows\\\\evil.txt\n\
             nothex *bad.txt\n\
             {hex} missing-marker.txt\n\
             {hex} *good.txt\n\
             garbage line\n"
        );
        let parse = parse_manifest(&text);
        assert_eq!(parse.entries.len(), 1);
        assert_eq!(parse.entries[0].path, "good.txt");
        // absolute, two traversals, drive, bad hex, marker, dup, garbage
        assert_eq!(parse.errors.len(), 8, "{:?}", parse.errors);
        assert_eq!(parse.errors[0].line, 2);
    }

    #[test]
    fn parse_normalizes_windows_separators_and_dot_prefix() {
        let hex = sha256_hex(b"a");
        let text = format!("{hex} *sub\\dir\\file.txt\n{hex} *./other.txt\n");
        let parse = parse_manifest(&text);
        assert!(parse.errors.is_empty(), "{:?}", parse.errors);
        assert_eq!(parse.entries[0].path, "sub/dir/file.txt");
        assert_eq!(parse.entries[1].path, "other.txt");
    }

    #[test]
    fn proof68_escaped_path_hostile() {
        let hex = sha256_hex(b"a");
        let bs = '\\';
        // Escaped (GNU) lines must get the same drive/UNC/
        // traversal/control rejection as plain lines: on Windows
        // a backslash is a separator, so a literal "..\<name>"
        // component escapes the root there even though it is one
        // Unix component. In the manifest text each literal
        // backslash is written doubled.
        for raw_path in [
            format!("..{bs}{bs}evil.txt"),
            format!("sub{bs}{bs}..{bs}{bs}..{bs}{bs}evil.txt"),
            format!("C:{bs}{bs}windows{bs}{bs}evil.txt"),
            format!("{bs}{bs}{bs}{bs}server{bs}{bs}share.txt"),
            "a\u{0}b.txt".to_string(),
            "a\u{1}b.txt".to_string(),
            "a\u{7f}b.txt".to_string(),
        ] {
            let text = format!("{bs}{hex} *{raw_path}\n");
            let parse = parse_manifest(&text);
            assert!(
                parse.entries.is_empty(),
                "accepted {raw_path:?}: {:?}",
                parse.entries
            );
            assert_eq!(parse.errors.len(), 1, "{raw_path:?}");
            assert!(
                !parse.errors[0].reason.contains("digest"),
                "rejected for wrong reason {raw_path:?}: {:?}",
                parse.errors
            );
        }
        // Plain lines: other control characters are not
        // representable either (only \n / \r via escaping).
        let parse = parse_manifest(&format!("{hex} *a\u{1}b.txt\n"));
        assert!(parse.entries.is_empty());
        // Legitimate escaped backslash name still parses.
        let parse = parse_manifest(&format!("{bs}{hex} *back{bs}{bs}slash.txt\n"));
        assert_eq!(parse.entries.len(), 1, "{:?}", parse.errors);
        assert_eq!(parse.entries[0].path, format!("back{bs}slash.txt"));
        // Hand-built entries re-validated in verify: same refusal.
        let dir = TempDir::new("proof68-verify");
        dir.write("real.txt", b"real");
        for path in [
            format!("..{bs}real.txt"),
            format!("C:{bs}real.txt"),
            format!("{bs}{bs}server{bs}share.txt"),
            "a\u{0}b.txt".to_string(),
        ] {
            let entries = vec![ManifestEntry {
                sha256_hex: sha256_hex(b"real"),
                path: path.clone(),
            }];
            let report = verify_manifest(
                dir.path(),
                &entries,
                &VerifyOptions::default(),
                &no_cancel(),
            );
            assert_eq!(
                report.results[0].status,
                VerifyStatus::EscapesRoot,
                "{path:?}"
            );
            assert!(!report.is_clean());
        }
    }

    #[test]
    fn verify_ok_mismatch_missing_and_not_regular() {
        let dir = TempDir::new("verify");
        dir.write("ok.txt", b"same");
        dir.write("changed.txt", b"new content");
        std::fs::create_dir_all(dir.path().join("adir")).unwrap();
        let entries = vec![
            ManifestEntry {
                sha256_hex: sha256_hex(b"same"),
                path: "ok.txt".to_string(),
            },
            ManifestEntry {
                sha256_hex: sha256_hex(b"old content"),
                path: "changed.txt".to_string(),
            },
            ManifestEntry {
                sha256_hex: sha256_hex(b"gone"),
                path: "gone.txt".to_string(),
            },
            ManifestEntry {
                sha256_hex: sha256_hex(b"dir"),
                path: "adir".to_string(),
            },
        ];
        let report = verify_manifest(
            dir.path(),
            &entries,
            &VerifyOptions::default(),
            &no_cancel(),
        );
        assert_eq!(report.ok_count(), 1);
        assert_eq!(report.failed_count(), 3);
        assert!(!report.is_clean());
        assert_eq!(report.results[1].status.tag(), "mismatch");
        assert_eq!(report.results[2].status, VerifyStatus::Missing);
        assert_eq!(report.results[3].status, VerifyStatus::NotRegularFile);
        let examples = report.failure_examples(2);
        assert_eq!(examples.len(), 2);
        assert!(examples[0].starts_with("changed.txt:"));
    }

    #[cfg(unix)]
    #[test]
    fn verify_refuses_symlink_and_escaping_parent() {
        let dir = TempDir::new("verify-escape");
        let outside = TempDir::new("verify-outside");
        outside.write("secret.txt", b"outside");
        dir.write("real.txt", b"real");
        std::os::unix::fs::symlink(
            outside.path().join("secret.txt"),
            dir.path().join("link.txt"),
        )
        .unwrap();
        std::os::unix::fs::symlink(outside.path(), dir.path().join("portal")).unwrap();
        let entries = vec![
            ManifestEntry {
                sha256_hex: sha256_hex(b"outside"),
                path: "link.txt".to_string(),
            },
            ManifestEntry {
                sha256_hex: sha256_hex(b"outside"),
                path: "portal/secret.txt".to_string(),
            },
            ManifestEntry {
                sha256_hex: sha256_hex(b"real"),
                path: "../real.txt".to_string(),
            },
        ];
        let report = verify_manifest(
            dir.path(),
            &entries,
            &VerifyOptions::default(),
            &no_cancel(),
        );
        assert_eq!(report.results[0].status, VerifyStatus::NotRegularFile);
        assert_eq!(report.results[1].status, VerifyStatus::EscapesRoot);
        assert_eq!(report.results[2].status, VerifyStatus::EscapesRoot);
        assert_eq!(report.ok_count(), 0);
    }

    #[test]
    fn build_then_verify_round_trip_and_tamper_detection() {
        let dir = TempDir::new("roundtrip");
        dir.write("docs/readme.txt", b"hello");
        dir.write("bin/app.bin", &[1u8, 2, 3, 4]);
        let build = build_manifest(dir.path(), &ManifestOptions::default(), &no_cancel());
        let text = format_manifest(&build.entries);
        let parse = parse_manifest(&text);
        assert!(parse.errors.is_empty());
        let report = verify_manifest(
            dir.path(),
            &parse.entries,
            &VerifyOptions::default(),
            &no_cancel(),
        );
        assert!(report.is_clean(), "{:?}", report.results);

        dir.write("docs/readme.txt", b"tampered");
        let report = verify_manifest(
            dir.path(),
            &parse.entries,
            &VerifyOptions::default(),
            &no_cancel(),
        );
        assert_eq!(report.ok_count(), 1);
        assert_eq!(report.failed_count(), 1);
        assert!(!report.is_clean());
    }

    #[test]
    fn verify_empty_manifest_is_not_clean_and_cap_reports_too_large() {
        let dir = TempDir::new("empty");
        dir.write("big.bin", &[9u8; 64]);
        let report = verify_manifest(dir.path(), &[], &VerifyOptions::default(), &no_cancel());
        assert!(!report.is_clean());
        let entries = vec![ManifestEntry {
            sha256_hex: sha256_hex(&[9u8; 64]),
            path: "big.bin".to_string(),
        }];
        let report = verify_manifest(
            dir.path(),
            &entries,
            &VerifyOptions {
                max_file_bytes: Some(10),
            },
            &no_cancel(),
        );
        assert_eq!(
            report.results[0].status,
            VerifyStatus::TooLarge { size: 64 }
        );
    }

    #[test]
    fn manifest_name_detection_and_lookup() {
        assert!(is_manifest_name("SHA256SUMS"));
        assert!(is_manifest_name("release.sha256"));
        assert!(is_manifest_name("checksums.sha256sum"));
        assert!(!is_manifest_name("notes.txt"));
        assert!(!is_manifest_name("sha256.txt"));

        let dir = TempDir::new("find");
        assert_eq!(find_manifest(dir.path()), None);
        dir.write("SHA256SUMS.txt", b"");
        assert_eq!(
            find_manifest(dir.path()),
            Some(dir.path().join("SHA256SUMS.txt"))
        );
        dir.write(MANIFEST_NAME, b"");
        assert_eq!(
            find_manifest(dir.path()),
            Some(dir.path().join(MANIFEST_NAME))
        );
    }
}
