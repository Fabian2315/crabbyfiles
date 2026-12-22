//! Filename portability audit: find names that break when a tree
//! moves between Windows, macOS, and Linux (or onto NTFS/FAT/exFAT
//! volumes, ZIP archives, and sync services), and suggest a safe
//! rename for each fixable one.
//!
//! Checks (per name component):
//! - Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`,
//!   `COM1`-`COM9`, `LPT1`-`LPT9`, the superscript-digit spellings
//!   `COM¹`-`COM³` / `LPT¹`-`LPT³` Windows also reserves, and
//!   `CONIN$` / `CONOUT$`), with any extension (`nul.txt` is still
//!   the NUL device on Windows).
//! - Characters Windows forbids in names: `< > : " / \ | ? *`
//!   (the colon also covers NTFS alternate-data-stream syntax).
//! - Control characters U+0000-U+001F.
//! - Format/bidi/invisible characters (the canonical set in
//!   `dup_detect::is_hostile_char`): a name carrying one displays
//!   as a different name, and a format-split reserved stem
//!   (`C<U+13430>ON.txt`) still reads as the device name.
//! - Trailing dots/spaces, which Windows silently strips, so
//!   `file.` and `file` are the same file there.
//! - Leading spaces (kept by NTFS, stripped by much tooling).
//! - Empty stem (`.txt`): creatable on Unix, not in Explorer.
//! - Component longer than 255 bytes (ext4/APFS) or 255 UTF-16
//!   code units (NTFS).
//! - Full path longer than 259 characters (legacy `MAX_PATH`).
//! - Sibling collisions under Windows equivalence: case-insensitive
//!   (Unicode lowercase folding) after trailing dot/space trim, so
//!   `Readme.md` vs `README.md` and `notes.` vs `notes` both flag.
//! - Names that are not valid UTF-8 at all (legacy-encoded byte
//!   names on Unix, unpaired surrogates on Windows): they cannot
//!   be represented on NTFS/APFS or in most sync/archive tooling,
//!   and lossy display merges distinct byte names into one. The
//!   tree walk keeps them byte-exact, flags them as their own
//!   issue kind, and suggests a rename with each invalid sequence
//!   replaced by `_` (valid UTF-8 parts preserved).
//! - Sibling collisions under canonical (macOS/APFS) equivalence:
//!   canonically decomposed, combining-class ordered, case-folded
//!   ([`crate::unicode_norm::equivalence_key`]), so NFC `café` vs
//!   NFD `cafe` + combining acute, Hangul syllable vs jamo, and
//!   final-sigma / micro-sign / long-s spellings flag even though
//!   they coexist happily on Linux and NTFS. A lone NFD name is
//!   not an issue; only a colliding sibling pair is. A pair that
//!   collides under both equivalences is reported once, as the
//!   Windows case collision.
//!
//! Honest limits: neither key is the real NTFS upcase table or
//! the APFS fold table. The Windows key is `char::to_lowercase`
//! (`ß`/`SS` not folded, correctly for NTFS; dotless-i folds to
//! `i` only in the canonical key); the canonical key folds
//! through uppercase, so a few compatibility spellings with an
//! uppercase expansion (the `ﬁ` ligature vs `fi`) flag as
//! collisions no filesystem would actually merge — the safe
//! direction for an advisory audit, and the same fold the rename
//! planner already uses. Compatibility decompositions proper
//! (full-width forms) are not folded. The audit never renames
//! anything itself — suggestions are advisory and collision-
//! checked against the sibling set under both equivalences.

use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

/// Legacy Windows `MAX_PATH` minus the terminating NUL.
pub const MAX_PATH_CHARS: usize = 259;
/// Per-component limit shared by ext4/APFS (bytes) and NTFS
/// (UTF-16 code units).
pub const MAX_COMPONENT: usize = 255;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NameIssueKind {
    /// Windows reserved device name (stem before the first dot).
    ReservedDevice,
    /// A character Windows forbids: one of `< > : " / \ | ? *`.
    InvalidChar(char),
    /// Control character U+0000-U+001F.
    ControlChar(char),
    /// Format/bidi/invisible character (canonical hostile set):
    /// spoofs the displayed name.
    FormatChar(char),
    /// Ends with a dot or space Windows would strip.
    TrailingDotOrSpace,
    /// Starts with a space.
    LeadingSpace,
    /// No stem before the extension dot (`.txt`).
    EmptyStem,
    /// Component over the byte / UTF-16-unit limit.
    ComponentTooLong { bytes: usize, utf16_units: usize },
    /// Full path over legacy `MAX_PATH`.
    PathTooLong { chars: usize },
    /// Another sibling is the same name under Windows equivalence.
    CaseCollision { other: String },
    /// Another sibling is the same name under canonical
    /// (normalization + case) equivalence, so the pair cannot
    /// coexist on a normalization-insensitive volume (APFS/HFS+),
    /// even though the Windows key keeps them apart.
    NormalizationCollision { other: String },
    /// The name is not valid UTF-8 (invalid byte sequences on
    /// Unix, unpaired surrogates on Windows), so it cannot be
    /// represented faithfully on NTFS/APFS or in most tooling.
    /// `invalid_sequences` counts the undecodable runs; the
    /// issue's `name` is the lossy display form and its
    /// suggestion replaces each invalid run with `_`.
    NonUtf8Name { invalid_sequences: usize },
}

impl NameIssueKind {
    /// Stable machine-readable tag for agent/catalog surfaces.
    pub fn tag(&self) -> &'static str {
        match self {
            NameIssueKind::ReservedDevice => "reserved-device",
            NameIssueKind::InvalidChar(_) => "invalid-char",
            NameIssueKind::ControlChar(_) => "control-char",
            NameIssueKind::FormatChar(_) => "format-char",
            NameIssueKind::TrailingDotOrSpace => "trailing-dot-or-space",
            NameIssueKind::LeadingSpace => "leading-space",
            NameIssueKind::EmptyStem => "empty-stem",
            NameIssueKind::ComponentTooLong { .. } => "component-too-long",
            NameIssueKind::PathTooLong { .. } => "path-too-long",
            NameIssueKind::CaseCollision { .. } => "case-collision",
            NameIssueKind::NormalizationCollision { .. } => "normalization-collision",
            NameIssueKind::NonUtf8Name { .. } => "non-utf8-name",
        }
    }

    /// Short human label (English; the app localizes its summary,
    /// per-issue detail rides this until a dialog surface lands).
    pub fn label(&self) -> String {
        match self {
            NameIssueKind::ReservedDevice => "Windows reserved device name".to_string(),
            NameIssueKind::InvalidChar(c) => format!("character '{c}' not allowed on Windows"),
            NameIssueKind::ControlChar(c) => {
                format!("control character U+{:04X}", *c as u32)
            }
            NameIssueKind::FormatChar(c) => {
                format!("format/invisible character U+{:04X}", *c as u32)
            }
            NameIssueKind::TrailingDotOrSpace => {
                "trailing dot/space stripped by Windows".to_string()
            }
            NameIssueKind::LeadingSpace => "leading space".to_string(),
            NameIssueKind::EmptyStem => "no name before the extension".to_string(),
            NameIssueKind::ComponentTooLong { bytes, utf16_units } => format!(
                "name too long ({bytes} bytes, {utf16_units} UTF-16 units; limit {MAX_COMPONENT})"
            ),
            NameIssueKind::PathTooLong { chars } => {
                format!("path too long for legacy Windows apps ({chars} chars)")
            }
            NameIssueKind::CaseCollision { other } => {
                format!("collides with '{other}' on case-insensitive filesystems")
            }
            NameIssueKind::NormalizationCollision { other } => {
                format!(
                    "collides with '{other}' on normalization-insensitive filesystems (macOS/APFS)"
                )
            }
            NameIssueKind::NonUtf8Name { invalid_sequences } => {
                format!(
                    "name is not valid UTF-8 ({invalid_sequences} invalid sequence{})",
                    if *invalid_sequences == 1 { "" } else { "s" }
                )
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NameIssue {
    /// Full path of the offending entry (for `audit_names`, just
    /// the name as a relative path).
    pub path: PathBuf,
    pub name: String,
    pub kind: NameIssueKind,
    /// Collision-checked safe rename, when one exists. `None` for
    /// path-length and collision issues (both kinds), where the
    /// fix is a move or a human choice between the colliding
    /// names.
    pub suggestion: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NameAudit {
    pub issues: Vec<NameIssue>,
    /// Entries examined (files + folders + symlinks, root excluded).
    pub scanned: usize,
    pub dirs_scanned: usize,
    /// True when a cap or cancellation stopped the walk early, so
    /// "no issues" must not be read as "tree is clean".
    pub truncated: bool,
}

impl NameAudit {
    pub fn is_clean(&self) -> bool {
        self.issues.is_empty() && !self.truncated
    }

    /// Issue count per `NameIssueKind::tag`, sorted by tag.
    pub fn counts_by_tag(&self) -> Vec<(&'static str, usize)> {
        let mut map: HashMap<&'static str, usize> = HashMap::new();
        for issue in &self.issues {
            *map.entry(issue.kind.tag()).or_default() += 1;
        }
        let mut out: Vec<_> = map.into_iter().collect();
        out.sort_unstable();
        out
    }
}

#[derive(Clone, Copy, Debug)]
pub struct NameAuditOptions {
    /// Hard cap on entries examined (bounded like duplicates).
    pub max_entries: usize,
    /// Hard cap on directory depth below the root.
    pub max_depth: usize,
    /// Flag paths over legacy `MAX_PATH` (off for relative audits
    /// where the eventual mount point is unknown).
    pub check_path_length: bool,
}

impl Default for NameAuditOptions {
    fn default() -> Self {
        NameAuditOptions {
            max_entries: 100_000,
            max_depth: 64,
            check_path_length: true,
        }
    }
}

fn is_reserved_stem(stem: &str) -> bool {
    // Windows compares the stem case-insensitively and also
    // reserves the superscript spellings COM¹..COM³ / LPT¹..LPT³.
    let upper: String = stem.chars().flat_map(|c| c.to_uppercase()).collect();
    match upper.as_str() {
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$" => true,
        _ => {
            let bytes = upper.as_bytes();
            if bytes.len() == 4 && (&bytes[..3] == b"COM" || &bytes[..3] == b"LPT") {
                matches!(bytes[3], b'1'..=b'9')
            } else {
                // Superscript digits are multi-byte; check chars.
                let mut chars = upper.chars();
                let prefix: String = chars.by_ref().take(3).collect();
                let rest: String = chars.collect();
                (prefix == "COM" || prefix == "LPT") && matches!(rest.as_str(), "¹" | "²" | "³")
            }
        }
    }
}

/// Windows-equivalence key: trailing dots/spaces stripped,
/// control/format/invisible characters removed (so
/// `report<U+13430>.txt` collides with `report.txt`, as it
/// displays), then Unicode-lowercase folded.
pub fn windows_equivalence_key(name: &str) -> String {
    name.trim_end_matches(['.', ' '])
        .chars()
        .filter(|c| !crate::dup_detect::is_hostile_char(*c))
        .flat_map(|c| c.to_lowercase())
        .collect()
}

/// Canonical-equivalence key: format/invisible characters removed
/// (so a name displays-colliding with its visible twin also
/// key-collides), then canonically decomposed, combining-class
/// ordered, and case-folded via
/// [`crate::unicode_norm::equivalence_key`]. Unlike the Windows
/// key, trailing dots/spaces are kept: APFS treats `notes.` and
/// `notes` as different names, and only the Windows key may
/// merge them. Two distinct names with equal keys cannot coexist
/// on APFS/HFS+ (and would be one name to the rename planner).
pub fn normalization_equivalence_key(name: &str) -> String {
    let visible: String = name
        .chars()
        .filter(|c| !crate::dup_detect::is_hostile_char(*c))
        .collect();
    crate::unicode_norm::equivalence_key(&visible)
}

/// True when two distinct sibling names collide under either
/// equivalence (Windows or canonical). This is the pairwise
/// test; the two equivalences are not merged into one key,
/// because they are not transitive together (`café.` collides
/// with NFC `café` on Windows, NFC `café` collides with NFD
/// `café` on APFS, yet `café.` and NFD `café` coexist on both).
pub fn names_collide(a: &str, b: &str) -> bool {
    a != b
        && (windows_equivalence_key(a) == windows_equivalence_key(b)
            || normalization_equivalence_key(a) == normalization_equivalence_key(b))
}

/// Audit one name component (no sibling context). Collision and
/// path-length checks live in `audit_names` / `audit_tree`.
pub fn audit_name(name: &str) -> Vec<NameIssueKind> {
    let mut kinds = Vec::new();
    if name.is_empty() {
        kinds.push(NameIssueKind::EmptyStem);
        return kinds;
    }
    let stem = name.split('.').next().unwrap_or("");
    // ".txt": stem empty but a dot follows. A bare ".gitignore"
    // has the same shape and Explorer cannot create it either,
    // so it flags too; the suggestion keeps the name readable.
    if stem.is_empty() {
        kinds.push(NameIssueKind::EmptyStem);
    } else {
        // Judge the stem with format/invisible characters removed
        // too: `C<U+13430>ON` displays as the CON device name.
        let visible_stem: String = stem
            .trim_end_matches(['.', ' '])
            .chars()
            .filter(|c| !crate::dup_detect::is_hostile_char(*c))
            .collect();
        if is_reserved_stem(&visible_stem) {
            kinds.push(NameIssueKind::ReservedDevice);
        }
    }
    let mut seen_invalid: Vec<char> = Vec::new();
    for c in name.chars() {
        if matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*') {
            if !seen_invalid.contains(&c) {
                seen_invalid.push(c);
                kinds.push(NameIssueKind::InvalidChar(c));
            }
        } else if (c as u32) < 0x20 {
            if !seen_invalid.contains(&c) {
                seen_invalid.push(c);
                kinds.push(NameIssueKind::ControlChar(c));
            }
        } else if crate::dup_detect::is_hostile_char(c) {
            if !seen_invalid.contains(&c) {
                seen_invalid.push(c);
                kinds.push(NameIssueKind::FormatChar(c));
            }
        }
    }
    if name.ends_with('.') || name.ends_with(' ') {
        kinds.push(NameIssueKind::TrailingDotOrSpace);
    }
    if name.starts_with(' ') {
        kinds.push(NameIssueKind::LeadingSpace);
    }
    let bytes = name.len();
    let utf16_units = name.encode_utf16().count();
    if bytes > MAX_COMPONENT || utf16_units > MAX_COMPONENT {
        kinds.push(NameIssueKind::ComponentTooLong { bytes, utf16_units });
    }
    kinds
}

/// Build a safe replacement name: invalid/control chars become
/// `_`, trailing dots/spaces and leading spaces are trimmed, a
/// reserved stem gains a trailing `_`, an empty stem becomes
/// `file`, and the result is truncated to the component limit
/// (extension preserved when it fits). `taken` is consulted by
/// the caller with both-equivalence semantics (see
/// [`names_collide`]); collisions get a ` (2)`, ` (3)`, ...
/// suffix before the extension.
pub fn suggest_safe_name(name: &str, taken: &dyn Fn(&str) -> bool) -> String {
    let mut cleaned: String = name
        .chars()
        .map(|c| {
            if matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*')
                || crate::dup_detect::is_hostile_char(c)
            {
                '_'
            } else {
                c
            }
        })
        .collect();
    cleaned = cleaned
        .trim_start_matches(' ')
        .trim_end_matches(['.', ' '])
        .to_string();
    if cleaned.is_empty() {
        cleaned = "file".to_string();
    }
    // Empty stem (".txt" -> "file.txt"; ".gitignore" keeps its
    // identity as "gitignore" would lose meaning, so prefix).
    if let Some(rest) = cleaned.strip_prefix('.') {
        cleaned = if rest.contains('.') {
            format!("file.{rest}")
        } else {
            format!("file{cleaned}")
        };
    }
    // Match audit_name's first-dot stem, including compound extensions.
    let stem_end = cleaned.find('.').unwrap_or(cleaned.len());
    if is_reserved_stem(cleaned[..stem_end].trim_end_matches(['.', ' '])) {
        cleaned.insert(stem_end, '_');
    }
    let (stem, ext) = split_extension(&cleaned);
    let base = truncate_component(stem, ext);
    if !taken(&base) {
        return base;
    }
    let (stem, ext) = split_extension(&base);
    for n in 2..=9999u32 {
        let candidate = truncate_component(&format!("{stem} ({n})"), ext);
        if !taken(&candidate) {
            return candidate;
        }
    }
    // Practically unreachable; still return something safe.
    truncate_component(&format!("{stem} (10000)"), ext)
}

fn split_extension(name: &str) -> (&str, &str) {
    // Extension = last dot not at position 0, with something after.
    match name.rfind('.') {
        Some(i) if i > 0 && i + 1 < name.len() => (&name[..i], &name[i..]),
        _ => (name, ""),
    }
}

fn truncate_component(stem: &str, ext: &str) -> String {
    let fits = |s: &str| s.len() <= MAX_COMPONENT && s.encode_utf16().count() <= MAX_COMPONENT;
    let whole = format!("{stem}{ext}");
    if fits(&whole) {
        return whole;
    }
    // Keep the extension when it alone fits with room for a stem.
    let ext = if fits(ext) && ext.len() < MAX_COMPONENT {
        ext
    } else {
        ""
    };
    let mut out = String::new();
    for c in stem.chars() {
        let mut trial = out.clone();
        trial.push(c);
        trial.push_str(ext);
        if !fits(&trial) {
            break;
        }
        out.push(c);
    }
    if out.is_empty() {
        // A retained extension can leave fewer than four bytes for the fallback.
        for c in "file".chars() {
            if !fits(&format!("{out}{c}{ext}")) {
                break;
            }
            out.push(c);
        }
    }
    let mut out = out.trim_end_matches(['.', ' ']).to_string();
    // Truncation and trimming can expose a reserved first-dot stem.
    let stem_end = out.find('.').unwrap_or(out.len());
    if is_reserved_stem(out[..stem_end].trim_end_matches(['.', ' '])) {
        out.insert(stem_end, '_');
        if !fits(&format!("{out}{ext}")) {
            // The added ASCII '_' costs one byte/unit. Remove one original
            // stem character, keeping both the correction and the extension.
            let end = if stem_end + 1 == out.len() {
                stem_end
            } else {
                out.len()
            };
            if let Some((i, _)) = out[..end].char_indices().next_back() {
                out.remove(i);
            }
        }
    }
    format!("{out}{ext}")
}

/// Audit a sibling set (one directory's names): per-name checks
/// plus sibling collisions under both equivalences (Windows
/// first, so a pair colliding under both is reported once).
/// Suggestions are checked against the whole set (and against
/// earlier suggestions) under both equivalences, so a suggested
/// rename never lands on a name that only differs by
/// normalization. Exact duplicate names in the input are one
/// entry listed twice, not a collision, and are not flagged.
pub fn audit_names(names: &[String]) -> Vec<NameIssue> {
    let mut issues = Vec::new();
    let mut first_by_windows_key: HashMap<String, String> = HashMap::new();
    let mut first_by_norm_key: HashMap<String, String> = HashMap::new();
    // (windows key, normalization key) of every suggestion made.
    let mut suggested_keys: Vec<(String, String)> = Vec::new();
    let taken = |candidate: &str,
                 names: &[String],
                 suggested_keys: &[(String, String)],
                 except: &str|
     -> bool {
        let windows_key = windows_equivalence_key(candidate);
        let norm_key = normalization_equivalence_key(candidate);
        suggested_keys
            .iter()
            .any(|(w, n)| *w == windows_key || *n == norm_key)
            || names.iter().any(|n| {
                n != except
                    && (windows_equivalence_key(n) == windows_key
                        || normalization_equivalence_key(n) == norm_key)
            })
    };
    let mut seen_exact: Vec<&str> = Vec::new();
    for name in names {
        let kinds = audit_name(name);
        if !kinds.is_empty() {
            let suggestion = {
                let s = suggest_safe_name(name, &|c| taken(c, names, &suggested_keys, name));
                suggested_keys.push((
                    windows_equivalence_key(&s),
                    normalization_equivalence_key(&s),
                ));
                Some(s)
            };
            for kind in kinds {
                issues.push(NameIssue {
                    path: PathBuf::from(name),
                    name: name.clone(),
                    kind,
                    suggestion: suggestion.clone(),
                });
            }
        }
        let windows_key = windows_equivalence_key(name);
        let norm_key = normalization_equivalence_key(name);
        if !seen_exact.contains(&name.as_str()) {
            let collision = match first_by_windows_key.get(&windows_key) {
                Some(other) if other != name => Some(NameIssueKind::CaseCollision {
                    other: other.clone(),
                }),
                _ => match first_by_norm_key.get(&norm_key) {
                    Some(other) if other != name => Some(NameIssueKind::NormalizationCollision {
                        other: other.clone(),
                    }),
                    _ => None,
                },
            };
            if let Some(kind) = collision {
                issues.push(NameIssue {
                    path: PathBuf::from(name),
                    name: name.clone(),
                    kind,
                    suggestion: None,
                });
            }
            seen_exact.push(name.as_str());
        }
        first_by_windows_key
            .entry(windows_key)
            .or_insert_with(|| name.clone());
        first_by_norm_key
            .entry(norm_key)
            .or_insert_with(|| name.clone());
    }
    issues
}

/// Decode a raw entry name, replacing each invalid sequence
/// with `_`. Returns `(cleaned, invalid_sequences)`; a valid
/// UTF-8 name returns itself and `0`. On Unix this is exact
/// over the raw bytes (a genuine U+FFFD in the name is valid
/// and preserved, never counted). Elsewhere (Windows unpaired
/// surrogates) it falls back to the lossy form with U+FFFD
/// runs replaced, which can also replace a genuine U+FFFD --
/// documented, and only in a name already flagged non-UTF-8.
pub fn decode_os_name(name: &OsStr) -> (String, usize) {
    if let Some(valid) = name.to_str() {
        return (valid.to_string(), 0);
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt as _;
        let bytes = name.as_bytes();
        let mut cleaned = String::with_capacity(bytes.len());
        let mut invalid = 0usize;
        let mut rest = bytes;
        loop {
            match std::str::from_utf8(rest) {
                Ok(valid) => {
                    cleaned.push_str(valid);
                    break;
                }
                Err(e) => {
                    let valid_up_to = e.valid_up_to();
                    // The prefix up to valid_up_to is valid UTF-8
                    // by the Utf8Error contract.
                    cleaned.push_str(std::str::from_utf8(&rest[..valid_up_to]).unwrap_or(""));
                    cleaned.push('_');
                    invalid += 1;
                    // error_len is None for an incomplete sequence
                    // at the end: that whole tail is one invalid run.
                    let skip = e.error_len().unwrap_or(rest.len() - valid_up_to);
                    rest = &rest[valid_up_to + skip..];
                    if rest.is_empty() {
                        break;
                    }
                }
            }
        }
        (cleaned, invalid)
    }
    #[cfg(not(unix))]
    {
        let lossy = name.to_string_lossy();
        let invalid = lossy.matches('\u{fffd}').count().max(1);
        (lossy.replace('\u{fffd}', "_"), invalid)
    }
}

/// Raw byte length of an entry name where the platform has
/// one (Unix); elsewhere the cleaned form's length.
fn os_name_byte_len(name: &OsStr, cleaned: &str) -> usize {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt as _;
        let _ = cleaned;
        name.as_bytes().len()
    }
    #[cfg(not(unix))]
    {
        let _ = name;
        cleaned.len()
    }
}

/// Walk `root` (symlinks never followed) auditing every entry
/// name, sibling collisions per directory, and optionally full
/// path length. Bounded by `options`; cancellation via `cancel`.
/// Unreadable directories are skipped and mark the audit
/// truncated (never silently "clean").
pub fn audit_tree(root: &Path, options: NameAuditOptions, cancel: &AtomicBool) -> NameAudit {
    let mut audit = NameAudit::default();
    // Stack of (dir, depth). Root itself is not audited: its own
    // name was chosen by whoever mounted it.
    let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];
    while let Some((dir, depth)) = stack.pop() {
        if cancel.load(Ordering::Relaxed) || audit.scanned >= options.max_entries {
            audit.truncated = true;
            break;
        }
        let read = match std::fs::read_dir(&dir) {
            Ok(r) => r,
            Err(_) => {
                audit.truncated = true;
                continue;
            }
        };
        audit.dirs_scanned += 1;
        // Names stay raw (OsString): a non-UTF-8 name must never
        // lossy-merge with a distinct sibling or pass as clean
        // just because U+FFFD is portable.
        let mut entries: Vec<(PathBuf, OsString, bool)> = Vec::new();
        for entry in read {
            let Ok(entry) = entry else {
                audit.truncated = true;
                continue;
            };
            let is_dir = entry.file_type().map(|t| t.is_dir()).unwrap_or(false);
            entries.push((entry.path(), entry.file_name(), is_dir));
        }
        entries.sort_by(|a, b| a.1.cmp(&b.1));
        let names: Vec<String> = entries
            .iter()
            .filter_map(|e| e.1.to_str().map(str::to_string))
            .collect();
        let by_name: HashMap<&str, &PathBuf> = entries
            .iter()
            .filter_map(|e| e.1.to_str().map(|n| (n, &e.0)))
            .collect();
        let mut suggested: Vec<String> = Vec::new();
        for mut issue in audit_names(&names) {
            if let Some(path) = by_name.get(issue.name.as_str()) {
                issue.path = (*path).clone();
            }
            if let Some(s) = &issue.suggestion {
                if !suggested.contains(s) {
                    suggested.push(s.clone());
                }
            }
            audit.issues.push(issue);
        }
        // Non-UTF-8 siblings: flagged in their own right, kept
        // out of the lossy collision keys above, and given a
        // suggestion checked against every UTF-8 sibling and
        // every earlier suggestion under both equivalences, so
        // two distinct byte names never suggest the same rename.
        for (path, raw_name, _is_dir) in &entries {
            if raw_name.to_str().is_some() {
                continue;
            }
            let (cleaned, invalid_sequences) = decode_os_name(raw_name);
            let suggestion = suggest_safe_name(&cleaned, &|candidate| {
                names
                    .iter()
                    .chain(suggested.iter())
                    .any(|n| n == candidate || names_collide(n, candidate))
            });
            suggested.push(suggestion.clone());
            let display = raw_name.to_string_lossy().into_owned();
            let mut kinds = vec![NameIssueKind::NonUtf8Name { invalid_sequences }];
            // The valid parts can carry their own problems
            // (reserved stem, invalid char, trailing dot); the
            // suggestion already cleans them, so name them too.
            for kind in audit_name(&cleaned) {
                if !matches!(kind, NameIssueKind::ComponentTooLong { .. }) {
                    kinds.push(kind);
                }
            }
            let bytes = os_name_byte_len(raw_name, &cleaned);
            if bytes > MAX_COMPONENT {
                kinds.push(NameIssueKind::ComponentTooLong {
                    bytes,
                    utf16_units: cleaned.encode_utf16().count(),
                });
            }
            for kind in kinds {
                audit.issues.push(NameIssue {
                    path: path.clone(),
                    name: display.clone(),
                    kind,
                    suggestion: Some(suggestion.clone()),
                });
            }
        }
        for (path, _name, is_dir) in entries {
            if audit.scanned >= options.max_entries {
                audit.truncated = true;
                break;
            }
            audit.scanned += 1;
            if options.check_path_length {
                let chars = path.to_string_lossy().chars().count();
                if chars > MAX_PATH_CHARS {
                    audit.issues.push(NameIssue {
                        name: path
                            .file_name()
                            .map(|n| n.to_string_lossy().into_owned())
                            .unwrap_or_default(),
                        path: path.clone(),
                        kind: NameIssueKind::PathTooLong { chars },
                        suggestion: None,
                    });
                }
            }
            if is_dir {
                if depth + 1 > options.max_depth {
                    audit.truncated = true;
                } else {
                    stack.push((path, depth + 1));
                }
            }
        }
    }
    audit
        .issues
        .sort_by(|a, b| a.path.cmp(&b.path).then(a.kind.tag().cmp(b.kind.tag())));
    audit
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tags(name: &str) -> Vec<&'static str> {
        audit_name(name).iter().map(|k| k.tag()).collect()
    }

    #[test]
    fn suggestion_with_multiple_extensions_is_safe() {
        let input = "CON.a.b";
        let suggestion = suggest_safe_name(input, &|_| false);
        assert_eq!(suggestion, "CON_.a.b", "input={input:?}");
        let issues = audit_name(&suggestion);
        assert!(
            issues.is_empty(),
            "input={input:?}, suggestion={suggestion:?}, issues={issues:?}"
        );
    }

    #[test]
    fn suggestion_truncation_does_not_expose_reserved_stem() {
        let input = format!("CON{}x", " ".repeat(252));
        let suggestion = suggest_safe_name(&input, &|_| false);
        assert_eq!(suggestion, "CON_", "input={input:?}");
        assert!(
            audit_name(&suggestion).is_empty(),
            "input={input:?}, suggestion={suggestion:?}, issues={:?}",
            audit_name(&suggestion)
        );
    }

    #[test]
    fn suggestion_reserved_stem_correction_respects_exact_component_limit() {
        let input = format!("CONx.{}", "a".repeat(251));
        let suggestion = suggest_safe_name(&input, &|_| false);
        assert_eq!(
            suggestion,
            format!("CO_.{}", "a".repeat(251)),
            "input={input:?}"
        );
        assert_eq!(suggestion.len(), MAX_COMPONENT, "input={input:?}");
        assert_eq!(
            suggestion.encode_utf16().count(),
            MAX_COMPONENT,
            "input={input:?}"
        );
        assert!(
            audit_name(&suggestion).is_empty(),
            "input={input:?}, suggestion={suggestion:?}, issues={:?}",
            audit_name(&suggestion)
        );
    }

    #[test]
    fn suggestion_multibyte_truncation_does_not_expose_reserved_stem() {
        let input = format!("NUL{}é", " ".repeat(251));
        assert_eq!(input.len(), 256, "input={input:?}");
        assert_eq!(input.encode_utf16().count(), 255, "input={input:?}");
        let suggestion = suggest_safe_name(&input, &|_| false);
        assert_eq!(suggestion, "NUL_", "input={input:?}");
        assert!(
            audit_name(&suggestion).is_empty(),
            "input={input:?}, suggestion={suggestion:?}, issues={:?}",
            audit_name(&suggestion)
        );
    }

    #[test]
    fn fallback_stem_fits_with_long_extension() {
        for (length, fallback) in [(251, "fil"), (252, "fi"), (253, "f")] {
            let extension = "a".repeat(length);
            let input = format!("🦀.{extension}");
            let suggestion = suggest_safe_name(&input, &|_| false);
            assert_eq!(
                suggestion,
                format!("{fallback}.{extension}"),
                "input={input:?}"
            );
            assert_eq!(suggestion.len(), MAX_COMPONENT, "input={input:?}");
            assert!(
                suggestion.encode_utf16().count() <= MAX_COMPONENT,
                "input={input:?}"
            );
            assert!(
                audit_name(&suggestion).is_empty(),
                "input={input:?}, suggestion={suggestion:?}"
            );
        }
    }

    fn assert_safe_suggestion(input: &str) -> String {
        let suggestion = suggest_safe_name(input, &|_| false);
        let issues = audit_name(&suggestion);
        assert!(
            issues.is_empty(),
            "input={input:?}, suggestion={suggestion:?}, issues={issues:?}"
        );
        suggestion
    }

    #[test]
    fn reserved_device_spellings_and_extensions() {
        let mut reserved = vec!["CON".to_string(), "PRN".into(), "AUX".into(), "NUL".into()];
        for prefix in ["COM", "LPT"] {
            for digit in 1..=9 {
                reserved.push(format!("{prefix}{digit}"));
            }
            for digit in ['¹', '²', '³'] {
                reserved.push(format!("{prefix}{digit}"));
            }
        }
        reserved.extend(["CONIN$".into(), "CONOUT$".into()]);
        for device in reserved {
            let mixed: String = device
                .chars()
                .enumerate()
                .map(|(i, c)| {
                    if i % 2 == 0 {
                        c.to_ascii_lowercase()
                    } else {
                        c
                    }
                })
                .collect();
            for spelling in [device.clone(), device.to_lowercase(), mixed] {
                for extension in ["", ".txt", ".tar.gz"] {
                    let input = format!("{spelling}{extension}");
                    assert_eq!(
                        audit_name(&input),
                        vec![NameIssueKind::ReservedDevice],
                        "input={input:?}"
                    );
                    assert_safe_suggestion(&input);
                }
            }
        }
    }

    #[test]
    fn edge_inputs_do_not_panic_and_suggestions_are_clean() {
        for input in [
            "",
            ".",
            "..",
            "........",
            " ",
            "        ",
            "é漢🦀",
            "\u{0300}\u{0301}\u{0308}",
            "\u{202e}\u{202c}\u{2066}\u{2069}",
            "\u{200b}\u{200c}\u{200d}\u{feff}",
        ] {
            // Calling both APIs directly makes any panic fail with this case's input.
            let result = std::panic::catch_unwind(|| {
                let _ = audit_name(input);
                assert_safe_suggestion(input)
            });
            assert!(result.is_ok(), "input={input:?}");
        }
    }

    #[test]
    fn component_length_boundaries_preserve_unicode_and_safety() {
        for (unit, counts) in [
            ("a", [254, 255, 256]),
            ("é", [127, 128, 255]),
            ("🦀", [63, 64, 128]),
        ] {
            for count in counts {
                let input = unit.repeat(count);
                let bytes = input.len();
                let utf16_units = input.encode_utf16().count();
                let expected = if bytes > MAX_COMPONENT || utf16_units > MAX_COMPONENT {
                    vec![NameIssueKind::ComponentTooLong { bytes, utf16_units }]
                } else {
                    vec![]
                };
                assert_eq!(audit_name(&input), expected, "input={input:?}");
                assert_safe_suggestion(&input);
            }
        }
        assert_safe_suggestion(&format!("CON{}x", " ".repeat(252)));
    }

    fn seeded_adversarial_cases() -> Vec<(usize, String)> {
        // Xorshift64, fixed seed: no dependency, clock, filesystem or network.
        let mut state = 0x5a17_754c_0ffe_e123u64;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let devices = [
            "CON", "PRN", "AUX", "NUL", "COM1", "COM9", "LPT1", "LPT9", "COM¹", "LPT³",
        ];
        let unicode = [
            '\u{202a}', '\u{202b}', '\u{202d}', '\u{202e}', '\u{202c}', '\u{2066}', '\u{2067}',
            '\u{2068}', '\u{2069}', '\u{200b}', '\u{200c}', '\u{200d}', '\u{feff}', 'א', 'ع',
        ];
        let mut cases = Vec::new();
        for category in 0..8 {
            for _ in 0..64 {
                let token = next();
                let input = match category {
                    0 | 5 => {
                        let device = devices[(token as usize) % devices.len()];
                        let mixed: String = device
                            .chars()
                            .map(|c| {
                                if next() & 1 == 0 {
                                    c.to_ascii_lowercase()
                                } else {
                                    c
                                }
                            })
                            .collect();
                        let extension = if category == 5 {
                            ".tar.gz"
                        } else if token & 1 == 0 {
                            ""
                        } else {
                            ".txt"
                        };
                        format!("{mixed}{extension}")
                    }
                    1 => format!(
                        "name{token}{}",
                        [".", " ", ". . ", "..."][(token as usize) % 4]
                    ),
                    2 => format!("file{token}.txt:stream:$DATA"),
                    3 => format!(
                        "a{}{}z",
                        unicode[(token as usize) % unicode.len()],
                        unicode[(next() as usize) % unicode.len()]
                    ),
                    4 => {
                        let unit = ["a", "é", "🦀"][(token as usize) % 3];
                        format!("{}.txt", unit.repeat(255 + (next() as usize) % 64))
                    }
                    6 => format!(" \u{0}<file{token}>|?*\"/\\\u{1f}. "),
                    _ => {
                        if token & 1 == 0 {
                            format!("🦀.{}", "a".repeat(251 + (next() as usize) % 6))
                        } else {
                            format!("CON{}x", " ".repeat(252 + (next() as usize) % 8))
                        }
                    }
                };
                cases.push((category, input));
            }
        }
        cases
    }

    #[test]
    fn seeded_adversarial_suggestions_are_clean() {
        let cases = seeded_adversarial_cases();
        assert_eq!(cases.len(), 512);
        let mut active_cases = 0;
        for (case_index, (category, input)) in cases.iter().enumerate() {
            let suggestion = suggest_safe_name(input, &|_| false);
            let issues = audit_name(&suggestion);
            assert!(
                issues.is_empty(),
                "case_index={case_index}, completed_cases={active_cases}, category={category}, input={input:?}, suggestion={suggestion:?}, issues={issues:?}"
            );
            active_cases += 1;
        }
        assert!(active_cases >= 200, "active_cases={active_cases}");
        assert_eq!(active_cases, 512);
    }

    #[test]
    fn case_only_collisions_are_explicit_and_suggestions_avoid_taken_names() {
        let names = vec!["Readme.md".to_string(), "README.md".to_string()];
        let issues = audit_names(&names);
        assert_eq!(issues.len(), 1, "input={names:?}, issues={issues:?}");
        assert_eq!(
            issues[0].kind,
            NameIssueKind::CaseCollision {
                other: names[0].clone()
            },
            "input={names:?}, issues={issues:?}"
        );
        // Case-only collisions require a human choice; audit_names supplies no rename.
        assert_eq!(issues[0].suggestion, None, "input={names:?}");
        let input = "Readme.md";
        let original_key = windows_equivalence_key(input);
        let taken = |candidate: &str| windows_equivalence_key(candidate) == original_key;
        let suggestion = suggest_safe_name(input, &taken);
        assert!(
            audit_name(&suggestion).is_empty() && !taken(&suggestion),
            "input={input:?}, suggestion={suggestion:?}, issues={:?}",
            audit_name(&suggestion)
        );
    }

    #[test]
    fn reserved_devices_with_and_without_extension() {
        for name in [
            "CON", "con", "Nul.txt", "COM1", "lpt9.log", "AUX", "PRN", "COM¹", "CONIN$",
        ] {
            assert_eq!(tags(name), ["reserved-device"], "{name}");
        }
        for name in ["CONSOLE", "COM10", "LPT", "null.txt", "auxiliary"] {
            assert!(tags(name).is_empty(), "{name}: {:?}", tags(name));
        }
    }

    #[test]
    fn invalid_and_control_chars_deduped() {
        assert_eq!(tags("a<b<c"), ["invalid-char"]); // same char deduped
        assert_eq!(tags("a<b>c"), ["invalid-char", "invalid-char"]);
        assert_eq!(
            tags("a:b|c?d"),
            ["invalid-char", "invalid-char", "invalid-char"]
        );
        assert_eq!(tags("a\tb"), ["control-char"]);
        assert!(tags("normal name (final) v2.pdf").is_empty());
    }

    #[test]
    fn trailing_leading_and_empty_stem() {
        assert_eq!(tags("notes."), ["trailing-dot-or-space"]);
        assert_eq!(tags("notes "), ["trailing-dot-or-space"]);
        assert_eq!(tags(" notes"), ["leading-space"]);
        assert_eq!(tags(".txt"), ["empty-stem"]);
        assert_eq!(tags(""), ["empty-stem"]);
        assert!(tags("archive.tar.gz").is_empty());
    }

    #[test]
    fn component_length_bytes_and_utf16() {
        let ascii = "a".repeat(256);
        assert_eq!(tags(&ascii), ["component-too-long"]);
        // 130 two-byte chars = 260 bytes, 130 UTF-16 units.
        let accented = "é".repeat(130);
        assert_eq!(tags(&accented), ["component-too-long"]);
        // Astral chars: 128 emoji = 512 bytes / 256 UTF-16 units.
        let emoji = "🦀".repeat(128);
        assert_eq!(tags(&emoji), ["component-too-long"]);
        assert!(tags(&"a".repeat(255)).is_empty());
    }

    #[test]
    fn suggestions_are_safe() {
        let none = |_: &str| false;
        assert_eq!(suggest_safe_name("NUL.txt", &none), "NUL_.txt");
        assert_eq!(suggest_safe_name("a<b>:c?.txt", &none), "a_b__c_.txt");
        assert_eq!(suggest_safe_name("notes. ", &none), "notes");
        assert_eq!(suggest_safe_name("  notes", &none), "notes");
        assert_eq!(suggest_safe_name(".txt", &none), "file.txt");
        assert_eq!(suggest_safe_name(".gitignore", &none), "file.gitignore");
        assert_eq!(suggest_safe_name("...", &none), "file");
        for raw in ["CON", "a|b", "x.", ".hidden", "🦀".repeat(200).as_str()] {
            let s = suggest_safe_name(raw, &none);
            assert!(
                audit_name(&s).is_empty(),
                "{raw} -> {s}: {:?}",
                audit_name(&s)
            );
        }
    }

    #[test]
    fn suggestion_truncates_keeping_extension() {
        let none = |_: &str| false;
        let long = format!("{}.pdf", "a".repeat(300));
        let s = suggest_safe_name(&long, &none);
        assert!(s.ends_with(".pdf"));
        assert!(s.len() <= MAX_COMPONENT);
        assert!(audit_name(&s).is_empty());
    }

    #[test]
    fn suggestion_avoids_taken_names() {
        let taken = |c: &str| windows_equivalence_key(c) == "nul_.txt";
        assert_eq!(suggest_safe_name("NUL.txt", &taken), "NUL_ (2).txt");
    }

    #[test]
    fn sibling_case_and_trailing_collisions() {
        let names: Vec<String> = ["Readme.md", "README.md", "notes.", "notes", "ok.txt"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let issues = audit_names(&names);
        let collisions: Vec<_> = issues
            .iter()
            .filter(|i| i.kind.tag() == "case-collision")
            .collect();
        assert_eq!(collisions.len(), 2, "{issues:?}");
        // "notes." also carries its own trailing-dot issue with a
        // suggestion that must not collide with sibling "notes".
        let trailing = issues
            .iter()
            .find(|i| i.kind.tag() == "trailing-dot-or-space")
            .expect("trailing issue");
        assert_eq!(trailing.suggestion.as_deref(), Some("notes (2)"));
    }

    #[test]
    fn clean_sibling_set_has_no_issues() {
        let names: Vec<String> = ["a.txt", "B.txt", "folder", ".gitignore"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        // .gitignore flags empty-stem by design; drop it for clean.
        let issues = audit_names(&names[..3]);
        assert!(issues.is_empty(), "{issues:?}");
        assert_eq!(audit_names(&names).len(), 1);
    }

    #[test]
    fn tree_audit_finds_nested_issues_and_caps() {
        let root =
            std::env::temp_dir().join(format!("crabby-namecheck-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("sub")).unwrap();
        // Names Windows itself cannot hold (invalid char,
        // trailing dot stripped on create) only exist on Unix;
        // on Windows use flagged-but-creatable names.
        #[cfg(not(windows))]
        let (bad_root, bad_sub) = ("CON.txt", ["a<b.txt", "trailing."]);
        #[cfg(windows)]
        let (bad_root, bad_sub) = ("COM\u{00b9}.txt", [" leading.txt", ".empty.txt"]);
        std::fs::write(root.join(bad_root), b"x").unwrap();
        std::fs::write(root.join("ok.txt"), b"x").unwrap();
        for name in bad_sub {
            std::fs::write(root.join("sub").join(name), b"x").unwrap();
        }
        let cancel = AtomicBool::new(false);
        let audit = audit_tree(&root, NameAuditOptions::default(), &cancel);
        assert_eq!(audit.scanned, 5);
        assert_eq!(audit.dirs_scanned, 2);
        assert!(!audit.truncated);
        let tags: Vec<_> = audit.issues.iter().map(|i| i.kind.tag()).collect();
        #[cfg(not(windows))]
        let expected_tags = ["reserved-device", "invalid-char", "trailing-dot-or-space"];
        #[cfg(windows)]
        let expected_tags = ["reserved-device", "leading-space", "empty-stem"];
        assert_eq!(tags, expected_tags, "{:?}", audit.issues);
        assert!(audit
            .issues
            .iter()
            .all(|i| i.suggestion.is_some() && i.path.starts_with(&root)));
        #[cfg(not(windows))]
        let expected_counts = [
            ("invalid-char", 1),
            ("reserved-device", 1),
            ("trailing-dot-or-space", 1),
        ];
        #[cfg(windows)]
        let expected_counts = [
            ("empty-stem", 1),
            ("leading-space", 1),
            ("reserved-device", 1),
        ];
        assert_eq!(audit.counts_by_tag(), expected_counts);
        // Cap: scanning stops and truncated is honest.
        let capped = audit_tree(
            &root,
            NameAuditOptions {
                max_entries: 2,
                ..NameAuditOptions::default()
            },
            &cancel,
        );
        assert!(capped.truncated);
        assert!(!capped.is_clean());
        // Pre-cancelled: nothing scanned, truncated.
        let cancelled = audit_tree(&root, NameAuditOptions::default(), &AtomicBool::new(true));
        assert!(cancelled.truncated && cancelled.scanned == 0);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn tree_audit_missing_root_is_truncated_not_clean() {
        let audit = audit_tree(
            Path::new("/nonexistent-crabby-namecheck-root"),
            NameAuditOptions::default(),
            &AtomicBool::new(false),
        );
        assert!(audit.truncated);
        assert!(!audit.is_clean());
    }

    #[test]
    fn equivalence_key_folds_case_and_trailing() {
        assert_eq!(windows_equivalence_key("ReadMe.MD "), "readme.md");
        assert_eq!(windows_equivalence_key("notes..."), "notes");
        assert_ne!(
            windows_equivalence_key("a.txt"),
            windows_equivalence_key("b.txt")
        );
    }
}

#[cfg(test)]
mod chief1725_tests {
    use super::*;
    #[test]
    fn chief1725_audit_flags_canonical_format_set() {
        for c in [
            '\u{00ad}',
            '\u{034f}',
            '\u{061c}',
            '\u{115f}',
            '\u{1160}',
            '\u{17b4}',
            '\u{180b}',
            '\u{180f}',
            '\u{200b}',
            '\u{2028}',
            '\u{202e}',
            '\u{2065}',
            '\u{2800}',
            '\u{3164}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{fff9}',
            '\u{fffc}',
            '\u{1bca0}',
            '\u{1d173}',
            '\u{e0001}',
            '\u{e0100}',
            '\u{13430}',
            '\u{1343f}',
            '\u{fdd0}',
            '\u{fdef}',
            '\u{fff0}',
            '\u{fff8}',
            '\u{fffe}',
            '\u{ffff}',
            '\u{1fffe}',
            '\u{10ffff}',
        ] {
            let kinds = audit_name(&format!("report{c}.txt"));
            assert!(
                kinds.iter().any(|k| k.tag() == "format-char"),
                "{c:?} {kinds:?}"
            );
            let s = suggest_safe_name(&format!("report{c}.txt"), &|_| false);
            assert!(!s.contains(c), "{c:?} suggestion {s:?}");
            assert_eq!(
                windows_equivalence_key(&format!("Report{c}.TXT")),
                "report.txt",
                "{c:?}"
            );
        }
        // Format-split reserved stem and sibling collision.
        assert!(audit_name("C\u{13430}ON.txt")
            .iter()
            .any(|k| matches!(k, NameIssueKind::ReservedDevice)));
        let issues = audit_names(&["report.txt".into(), "report\u{13430}.txt".into()]);
        assert!(
            issues
                .iter()
                .any(|i| matches!(i.kind, NameIssueKind::CaseCollision { .. })),
            "{issues:?}"
        );
    }
}

#[cfg(test)]
mod chief0611_tests {
    use super::*;

    fn collisions(names: &[&str]) -> Vec<(String, &'static str, String)> {
        let owned: Vec<String> = names.iter().map(|n| n.to_string()).collect();
        audit_names(&owned)
            .into_iter()
            .filter_map(|i| match &i.kind {
                NameIssueKind::CaseCollision { other }
                | NameIssueKind::NormalizationCollision { other } => {
                    Some((i.name.clone(), i.kind.tag(), other.clone()))
                }
                _ => None,
            })
            .collect()
    }

    #[test]
    fn nfc_nfd_siblings_flag_normalization_collision() {
        // NFC cafe-acute vs NFD e + combining acute: distinct on
        // Linux/NTFS, one name on APFS. The Windows key alone
        // kept them apart, so the audit used to call this clean.
        let nfc = "caf\u{e9}.txt";
        let nfd = "cafe\u{301}.txt";
        assert_ne!(windows_equivalence_key(nfc), windows_equivalence_key(nfd));
        assert_eq!(
            normalization_equivalence_key(nfc),
            normalization_equivalence_key(nfd)
        );
        assert!(names_collide(nfc, nfd));
        assert_eq!(
            collisions(&[nfc, nfd]),
            vec![(nfd.to_string(), "normalization-collision", nfc.to_string())]
        );
        // A lone NFD name is portable; only the pair flags.
        assert!(audit_names(&[nfd.to_string()]).is_empty());
        assert!(audit_name(nfd).is_empty());
        // Combining-mark order is canonicalized too.
        assert!(names_collide("e\u{301}\u{327}.txt", "e\u{327}\u{301}.txt"));
        // Hangul syllable vs jamo sequence.
        assert!(names_collide("\u{ac00}.txt", "\u{1100}\u{1161}.txt"));
    }

    #[test]
    fn canonical_case_folds_flag_but_sharp_s_does_not_merge_with_ss() {
        // Folds the lowercase-only Windows key misses.
        for (a, b) in [
            ("\u{3c2}.txt", "\u{3c3}.txt"),     // final sigma vs sigma
            ("\u{b5}.txt", "\u{3bc}.txt"),      // micro sign vs mu
            ("\u{17f}ecret.txt", "secret.txt"), // long s
            ("\u{212a}.txt", "k.txt"),          // Kelvin sign
            ("\u{1e9e}.txt", "\u{df}.txt"),     // capital sharp s vs sharp s
        ] {
            assert!(names_collide(a, b), "{a:?} vs {b:?}");
            assert_eq!(collisions(&[a, b]).len(), 1, "{a:?} vs {b:?}");
        }
        // Sharp s is its own name on NTFS/APFS, not "ss".
        assert!(!names_collide("stra\u{df}e.txt", "strasse.txt"));
        assert!(collisions(&["stra\u{df}e.txt", "strasse.txt"]).is_empty());
        // Compatibility forms are not canonical equivalents.
        assert!(!names_collide("\u{ff21}.txt", "A.txt")); // full-width A
                                                          // Documented over-fold: the fi ligature uppercases to FI,
                                                          // so it flags against "fi" (safe direction, same fold as
                                                          // the rename planner).
        assert!(names_collide("\u{fb01}le.txt", "file.txt"));
    }

    #[test]
    fn pair_colliding_under_both_is_reported_once_as_case() {
        // Same spelling modulo case only: both keys collide.
        assert_eq!(
            collisions(&["Readme.md", "README.md"]),
            vec![(
                "README.md".to_string(),
                "case-collision",
                "Readme.md".to_string()
            )]
        );
        // Case + normalization together still report once.
        let got = collisions(&["caf\u{e9}.txt", "CAFE\u{301}.txt"]);
        assert_eq!(got.len(), 1, "{got:?}");
        // Trailing dot merges only under the Windows key; the
        // canonical key keeps "notes." and "notes" apart, and the
        // pair is a case collision, not a normalization one.
        assert_ne!(
            normalization_equivalence_key("notes."),
            normalization_equivalence_key("notes")
        );
        assert_eq!(
            collisions(&["notes", "notes."]),
            vec![("notes.".to_string(), "case-collision", "notes".to_string())]
        );
        // Non-transitivity: each adjacent pair collides, the ends
        // coexist on both filesystem families and must not flag.
        let a = "caf\u{e9}."; // Windows-collides with b
        let b = "caf\u{e9}"; // normalization-collides with c
        let c = "cafe\u{301}";
        assert!(names_collide(a, b) && names_collide(b, c));
        assert!(!names_collide(a, c));
        assert!(collisions(&[a, c]).is_empty());
    }

    #[test]
    fn suggestions_avoid_normalization_collisions() {
        // The safe rename for the trailing-space name would be
        // NFC "cafe-acute.txt", but an NFD sibling already owns
        // that name on APFS, so the suggestion must step aside.
        let nfd_sibling = "cafe\u{301}.txt".to_string();
        let bad = "caf\u{e9}.txt ".to_string();
        let issues = audit_names(&[nfd_sibling, bad]);
        let suggestion = issues
            .iter()
            .find(|i| i.kind.tag() == "trailing-dot-or-space")
            .and_then(|i| i.suggestion.clone())
            .expect("suggestion");
        assert_eq!(suggestion, "caf\u{e9} (2).txt");
        assert!(!names_collide(&suggestion, "cafe\u{301}.txt"));
        // Two suggestions in one audit also avoid each other
        // under normalization, not just exact/Windows keys.
        let issues = audit_names(&["caf\u{e9}<.txt".to_string(), "cafe\u{301}>.txt".to_string()]);
        let mut suggestions: Vec<String> =
            issues.iter().filter_map(|i| i.suggestion.clone()).collect();
        suggestions.sort();
        suggestions.dedup();
        assert_eq!(suggestions.len(), 2, "{issues:?}");
        assert!(
            !names_collide(&suggestions[0], &suggestions[1]),
            "{suggestions:?}"
        );
    }

    #[test]
    fn exact_duplicates_are_not_collisions() {
        assert!(collisions(&["a.txt", "a.txt"]).is_empty());
        let nfc = "caf\u{e9}.txt";
        let nfd = "cafe\u{301}.txt";
        // The distinct third spelling flags once; the exact
        // repeat of the first does not add a second report.
        assert_eq!(collisions(&[nfc, nfc, nfd]).len(), 1);
        assert_eq!(collisions(&[nfd, nfc, nfc]).len(), 1);
    }

    #[test]
    fn normalization_collision_tag_label_and_counts() {
        let kind = NameIssueKind::NormalizationCollision {
            other: "cafe\u{301}.txt".to_string(),
        };
        assert_eq!(kind.tag(), "normalization-collision");
        assert!(kind.label().contains("APFS"), "{}", kind.label());
        let audit = NameAudit {
            issues: audit_names(&["caf\u{e9}.txt".to_string(), "cafe\u{301}.txt".to_string()]),
            scanned: 2,
            dirs_scanned: 1,
            truncated: false,
        };
        assert_eq!(audit.counts_by_tag(), [("normalization-collision", 1)]);
        assert!(!audit.is_clean());
    }
}

#[cfg(all(test, unix))]
mod chief1341b_tests {
    use super::*;
    use std::os::unix::ffi::OsStringExt as _;

    fn raw(bytes: &[u8]) -> OsString {
        OsString::from_vec(bytes.to_vec())
    }

    fn temp_root(tag: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "crabby-namecheck-1341b-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        root
    }

    #[test]
    fn chief1341b_decode_replaces_invalid_runs_and_keeps_valid() {
        assert_eq!(decode_os_name(&raw(b"plain.txt")), ("plain.txt".into(), 0));
        // A genuine U+FFFD is valid UTF-8: preserved, not counted.
        assert_eq!(
            decode_os_name(OsStr::new("a\u{fffd}b.txt")),
            ("a\u{fffd}b.txt".into(), 0)
        );
        assert_eq!(decode_os_name(&raw(b"caf\xe9.txt")), ("caf_.txt".into(), 1));
        // Two separated invalid runs count twice; a truncated
        // multi-byte tail is one run.
        assert_eq!(
            decode_os_name(&raw(b"\xffa\xfeb.txt")),
            ("_a_b.txt".into(), 2)
        );
        assert_eq!(decode_os_name(&raw(b"end\xc3")), ("end_".into(), 1));
        // Valid multi-byte parts survive around the invalid run.
        let mut mixed = "caf\u{e9}-".as_bytes().to_vec();
        mixed.extend_from_slice(b"\xff.txt");
        assert_eq!(decode_os_name(&raw(&mixed)), ("caf\u{e9}-_.txt".into(), 1));
        let kind = NameIssueKind::NonUtf8Name {
            invalid_sequences: 2,
        };
        assert_eq!(kind.tag(), "non-utf8-name");
        assert!(
            kind.label().contains("2 invalid sequences"),
            "{}",
            kind.label()
        );
    }

    #[test]
    fn chief1341b_tree_flags_distinct_byte_names_without_merging() {
        let root = temp_root("distinct");
        // Two distinct byte names that lossy-decode identically,
        // plus the UTF-8 name their suggestions would first pick.
        std::fs::write(root.join(raw(b"caf\xe9.txt")), b"a").unwrap();
        std::fs::write(root.join(raw(b"caf\xff.txt")), b"b").unwrap();
        std::fs::write(root.join("caf_.txt"), b"c").unwrap();
        std::fs::write(root.join("ok.txt"), b"d").unwrap();
        let audit = audit_tree(&root, NameAuditOptions::default(), &AtomicBool::new(false));
        assert_eq!(audit.scanned, 4);
        assert!(!audit.is_clean());
        let non_utf8: Vec<_> = audit
            .issues
            .iter()
            .filter(|i| i.kind.tag() == "non-utf8-name")
            .collect();
        assert_eq!(non_utf8.len(), 2, "{:?}", audit.issues);
        // No phantom case/normalization collision from lossy merging.
        assert!(
            audit
                .issues
                .iter()
                .all(|i| !i.kind.tag().contains("collision")),
            "{:?}",
            audit.issues
        );
        // Each issue keeps its own byte-exact path.
        let mut paths: Vec<_> = non_utf8.iter().map(|i| i.path.clone()).collect();
        paths.sort();
        assert_eq!(
            paths,
            vec![
                root.join(raw(b"caf\xe9.txt")),
                root.join(raw(b"caf\xff.txt"))
            ]
        );
        // Suggestions step aside from the existing caf_.txt and
        // from each other, and audit clean themselves.
        let mut suggestions: Vec<_> = non_utf8
            .iter()
            .map(|i| i.suggestion.clone().expect("suggestion"))
            .collect();
        suggestions.sort();
        assert_eq!(suggestions, ["caf_ (2).txt", "caf_ (3).txt"]);
        for s in &suggestions {
            assert!(audit_name(s).is_empty(), "{s}");
            assert!(!root.join(s).exists(), "{s}");
        }
        assert_eq!(audit.counts_by_tag(), [("non-utf8-name", 2)]);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn chief1341b_valid_part_problems_named_and_suggestion_cleans_all() {
        let root = temp_root("valid-parts");
        // Reserved stem + invalid byte; invalid char + invalid byte.
        std::fs::write(root.join(raw(b"CON.\xff")), b"a").unwrap();
        std::fs::write(root.join(raw(b"a<b\x80.txt")), b"b").unwrap();
        // A non-UTF-8 directory is still walked.
        std::fs::create_dir(root.join(raw(b"dir\xff"))).unwrap();
        std::fs::write(root.join(raw(b"dir\xff")).join("inner.txt"), b"c").unwrap();
        let audit = audit_tree(&root, NameAuditOptions::default(), &AtomicBool::new(false));
        assert_eq!(audit.scanned, 4, "{:?}", audit.issues);
        assert_eq!(audit.dirs_scanned, 2);
        let tags: Vec<_> = audit.issues.iter().map(|i| i.kind.tag()).collect();
        assert_eq!(
            tags.iter().filter(|t| **t == "non-utf8-name").count(),
            3,
            "{tags:?}"
        );
        assert!(tags.contains(&"reserved-device"), "{tags:?}");
        assert!(tags.contains(&"invalid-char"), "{tags:?}");
        for issue in &audit.issues {
            let s = issue.suggestion.as_deref().expect("suggestion");
            assert!(audit_name(s).is_empty(), "{} -> {s}", issue.name);
        }
        let con = audit
            .issues
            .iter()
            .find(|i| i.kind.tag() == "reserved-device")
            .expect("reserved issue");
        assert_eq!(con.suggestion.as_deref(), Some("CON_._"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn chief1341b_suggestion_avoids_normalization_sibling() {
        let root = temp_root("norm-sibling");
        // Suggestion would be NFC cafe-acute + "_.txt"; an NFD
        // sibling already owns that name on APFS.
        std::fs::write(root.join("cafe\u{301}_.txt"), b"a").unwrap();
        let mut bad = "caf\u{e9}".as_bytes().to_vec();
        bad.extend_from_slice(b"\xff.txt");
        std::fs::write(root.join(raw(&bad)), b"b").unwrap();
        let audit = audit_tree(&root, NameAuditOptions::default(), &AtomicBool::new(false));
        let issue = audit
            .issues
            .iter()
            .find(|i| i.kind.tag() == "non-utf8-name")
            .expect("non-utf8 issue");
        assert_eq!(issue.suggestion.as_deref(), Some("caf\u{e9}_ (2).txt"));
        let _ = std::fs::remove_dir_all(&root);
    }
}
