//! Wine prefix / Proton compatdata management model.
//!
//! What is real here: [`inspect_prefix`] probes an actual directory
//! (registry files, `drive_c`, `dosdevices` symlinks, the Proton
//! `version` file, the configured Windows version in `user.reg`,
//! a bounded size walk) and reports what is actually there.
//! The registry of Crabby-managed prefixes persists as local text.
//!
//! Creating and deleting also have guarded executors
//! ([`execute_create_prefix`], [`execute_delete_prefix`]) behind
//! explicit confirmation, as do drive mappings
//! ([`execute_add_drive_mapping`], [`execute_remove_drive_mapping`]). A
//! half-created prefix must never be mistaken for an initialized
//! one, and deletion of a directory tree is exactly the kind of
//! action that needs explicit user confirmation at execution time.

use crate::detection::{read_bounded_text, RuntimeInstall};
use crate::textfmt::{
    esc, open_store_file, read_head_bytes, refuse_symlinked_store_parent, unesc_strict,
};
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrefixKind {
    /// Plain Wine prefix: `drive_c/`, `system.reg`, `dosdevices/`.
    Wine,
    /// Proton compatdata: `pfx/` (the Wine prefix) + `version` file.
    ProtonCompatData,
}

impl PrefixKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Wine => "Wine prefix",
            Self::ProtonCompatData => "Proton compatdata",
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Wine => "wine",
            Self::ProtonCompatData => "proton",
        }
    }
    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "wine" => Some(Self::Wine),
            "proton" => Some(Self::ProtonCompatData),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrefixArch {
    Win64,
    Win32,
}

impl PrefixArch {
    pub fn label(self) -> &'static str {
        match self {
            Self::Win64 => "win64",
            Self::Win32 => "win32",
        }
    }
    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "win64" => Some(Self::Win64),
            "win32" => Some(Self::Win32),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PrefixHealth {
    /// Path does not exist.
    Missing,
    NotADirectory,
    /// Directory exists and is empty: safe to initialize into.
    Empty,
    /// All structural markers present with real content
    /// evidence: a `drive_c/windows` system tree, registry
    /// files carrying a `WINE REGISTRY` header, and (on Unix)
    /// a `dosdevices/c:` link to `drive_c`. Empty or
    /// marker-only trees are Partial, never Initialized.
    Initialized,
    /// Some markers/evidence present, some missing or invalid
    /// (interrupted first run, partial copy, hollow marker
    /// tree). Names the missing evidence.
    Partial {
        missing: Vec<&'static str>,
    },
    /// Non-empty directory with no prefix markers at all. Crabby
    /// must not initialize into or delete this as if it were a
    /// prefix — it is probably the user's own files.
    Foreign,
}

impl PrefixHealth {
    pub fn label(&self) -> String {
        match self {
            Self::Missing => "missing".into(),
            Self::NotADirectory => "not a directory".into(),
            Self::Empty => "empty (not initialized)".into(),
            Self::Initialized => "initialized".into(),
            Self::Partial { missing } => format!("partial (missing {})", missing.join(", ")),
            Self::Foreign => "not a prefix (foreign directory)".into(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DriveMapping {
    /// Lowercase drive letter, e.g. `c`.
    pub letter: char,
    /// Raw symlink target as stored in `dosdevices/<letter>:`.
    pub target: PathBuf,
    /// Whether the target resolves to an existing path.
    pub target_exists: bool,
}

#[derive(Clone, Debug)]
pub struct PrefixInspection {
    pub path: PathBuf,
    pub kind: Option<PrefixKind>,
    pub health: PrefixHealth,
    /// Inferred from `drive_c/windows/syswow64` presence. A
    /// heuristic, labeled as such wherever it is shown.
    pub arch: Option<PrefixArch>,
    /// `"Version"` from `[Software\\Wine]` in `user.reg`, when set.
    pub windows_version: Option<String>,
    /// Contents of the Proton compatdata `version` file, when present.
    pub proton_version: Option<String>,
    pub drive_mappings: Vec<DriveMapping>,
    /// Sum of file sizes under the prefix, from a bounded walk.
    pub size_bytes: u64,
    /// True when the walk hit its entry cap; `size_bytes` is then a
    /// lower bound, not the real size.
    pub size_truncated: bool,
    pub warnings: Vec<String>,
}

const SIZE_WALK_CAP: usize = 20_000;

fn bounded_size(root: &Path) -> (u64, bool) {
    let mut total: u64 = 0;
    let mut seen = 0usize;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            seen += 1;
            if seen > SIZE_WALK_CAP {
                return (total, true);
            }
            // symlink_metadata: never follow links out of the prefix
            // (dosdevices/z: -> / would walk the whole filesystem).
            let Ok(meta) = entry.path().symlink_metadata() else {
                continue;
            };
            if meta.is_dir() {
                stack.push(entry.path());
            } else if meta.is_file() {
                total = total.saturating_add(meta.len());
            }
        }
    }
    (total, false)
}

/// Parse the Wine Windows-version setting out of `user.reg` text:
/// `[Software\\Wine]` section, `"Version"="win10"`. Registry files
/// are text in Wine's format; this reads only that one value.
pub fn parse_wine_windows_version(user_reg: &str) -> Option<String> {
    // Values Wine actually writes for this key. Anything else
    // (a future/unknown token, trailing junk after the quote,
    // an unbounded planted string) is no evidence, not a
    // version to report: the value is displayed and compared,
    // so accepting arbitrary text would let a hostile
    // user.reg forge version evidence of any size or shape.
    const KNOWN: &[&str] = &[
        "win11", "win10", "win81", "win8", "win7", "vista", "winxp", "win2k", "winme", "win98",
        "win95", "win31", "win30", "nt40", "nt351",
    ];
    let mut in_section = false;
    let mut seen_section = false;
    let mut found: Option<String> = None;
    let mut ambiguous = false;
    // Exact lines Wine writes: no trim repair, no case folding,
    // no CR. A padded/case-variant section or key, or a second
    // Wine section, is not version evidence.
    for line in user_reg.split('\n') {
        if line.starts_with('[') {
            in_section = line == "[Software\\\\Wine]";
            if in_section {
                if seen_section {
                    ambiguous = true;
                }
                seen_section = true;
            }
            continue;
        }
        if in_section && line.starts_with("\"Version\"=") {
            let rest = &line[10..];
            let value = rest
                .strip_prefix('"')
                .and_then(|r| r.strip_suffix('"'))
                .filter(|v| KNOWN.contains(v))
                .map(str::to_string);
            match value {
                Some(v) if found.is_none() && !ambiguous => found = Some(v),
                // A second key (valid or not) makes the section
                // ambiguous: Wine writes exactly one.
                _ => ambiguous = true,
            }
        }
    }
    if ambiguous {
        None
    } else {
        found
    }
}

/// A registry file counts as evidence only when its first line
/// is the header Wine writes (`WINE REGISTRY Version 2`; the
/// bare `WINE REGISTRY` spelling is also accepted). Empty,
/// truncated, or garbage files — a hollow marker tree or an
/// interrupted first run — are not initialized registries.
/// Only the head is read, through the no-follow regular-file
/// path, so a planted huge registry costs 128 bytes.
fn registry_header_ok(path: &Path) -> bool {
    let head = read_head_bytes(path, 128);
    let first_line = head.split(|b| *b == b'\n').next().unwrap_or(&[]);
    let first_line = match first_line.strip_suffix(b"\r") {
        Some(line) => line,
        None => first_line,
    };
    if first_line == b"WINE REGISTRY" {
        return true;
    }
    match first_line.strip_prefix(b"WINE REGISTRY Version ") {
        Some(version) => {
            !version.is_empty() && version.len() <= 3 && version.iter().all(|b| b.is_ascii_digit())
        }
        None => false,
    }
}

/// Proton compatdata `version` contents Wine/Steam actually
/// write: one short token such as `9.0-4`. Empty, multi-line,
/// spaced, or digit-free contents are not version evidence.
pub(crate) fn valid_proton_version(text: &str) -> Option<String> {
    // Exact token, optionally one trailing LF: padding,
    // blank lines and CR are not what Steam writes.
    let value = text.strip_suffix('\n').unwrap_or(text);
    let ok = !value.is_empty()
        && value.len() <= 64
        && value
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric())
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '-'))
        && value.chars().any(|c| c.is_ascii_digit());
    ok.then(|| value.to_string())
}

/// A structural marker counts only when it is really there:
/// `symlink_metadata` must show a plain directory/file, never a
/// symlink. A symlinked marker points outside the prefix tree
/// (another prefix, the user's documents, `/`), so following it
/// would report some other tree as this prefix's state.
/// Returns `(present, is_symlink)`.
fn marker_state(path: &Path, want_dir: bool) -> (bool, bool) {
    match path.symlink_metadata() {
        Ok(meta) if meta.file_type().is_symlink() => (false, true),
        Ok(meta) => (
            if want_dir {
                meta.is_dir()
            } else {
                meta.is_file()
            },
            false,
        ),
        Err(_) => (false, false),
    }
}

fn inspect_wine_tree(
    root: &Path,
) -> (
    PrefixHealth,
    Option<PrefixArch>,
    Option<String>,
    Vec<DriveMapping>,
    Vec<String>,
) {
    let mut warnings = Vec::new();
    let mut markers: Vec<(&'static str, bool)> = Vec::new();
    for (name, want_dir) in [
        ("drive_c", true),
        ("system.reg", false),
        ("user.reg", false),
        ("dosdevices", true),
    ] {
        let (present, is_symlink) = marker_state(&root.join(name), want_dir);
        if is_symlink {
            warnings.push(format!(
                "structural marker {name} is a symlink; it is not counted as \
                 present, so this prefix is not initialized as spelled"
            ));
        }
        // A world-writable marker lets other local users modify
        // programs/registry inside the prefix; the root check in
        // inspect_prefix does not cover the contents.
        #[cfg(unix)]
        if present {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(meta) = root.join(name).symlink_metadata() {
                if meta.permissions().mode() & 0o002 != 0 {
                    warnings.push(format!(
                        "{name} is world-writable; other local users could \
                         modify programs and registry inside this prefix"
                    ));
                }
            }
        }
        markers.push((name, present));
    }
    let marker_present = |name: &str| {
        markers
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, p)| *p)
            .unwrap_or(false)
    };
    let structural_present = markers.iter().filter(|(_, p)| *p).count();

    // Arch evidence only from a real drive_c/windows tree, never
    // through a symlinked drive_c (or windows) component.
    let windows = root.join("drive_c/windows");
    let windows_tree = marker_present("drive_c")
        && marker_state(&windows, true).0
        && (marker_state(&windows.join("system32"), true).0
            || marker_state(&windows.join("syswow64"), true).0);
    let arch = if marker_present("drive_c") && marker_state(&windows, true).0 {
        if marker_state(&windows.join("syswow64"), true).0 {
            Some(PrefixArch::Win64)
        } else if marker_state(&windows.join("system32"), true).0 {
            Some(PrefixArch::Win32)
        } else {
            None
        }
    } else {
        None
    };
    if marker_present("drive_c") && !windows_tree {
        warnings.push(
            "drive_c has no windows/system32 or windows/syswow64 directory; \
             Wine never initialized this tree"
                .into(),
        );
    }

    // Registry files must carry Wine's header, not merely exist:
    // zero-byte or garbage .reg files are a hollow marker tree.
    let mut registry_evidence = |name: &'static str| -> bool {
        if !marker_present(name) {
            return false;
        }
        if registry_header_ok(&root.join(name)) {
            true
        } else {
            warnings.push(format!(
                "{name} is present but empty or lacks a WINE REGISTRY header; \
                 it is not counted as initialized registry evidence"
            ));
            false
        }
    };
    let system_reg_evidence = registry_evidence("system.reg");
    let user_reg_evidence = registry_evidence("user.reg");

    // user.reg is parsed for one version value; cap the read so
    // a planted multi-GB registry is not loaded whole. Real
    // registries are far below this; oversize is honest
    // "no evidence", like an unreadable file. A symlinked
    // user.reg is not read through the link at all.
    const MAX_USER_REG_BYTES: u64 = 16 * 1024 * 1024;
    let windows_version = if marker_present("user.reg") {
        read_bounded_text(&root.join("user.reg"), MAX_USER_REG_BYTES)
            .ok()
            .and_then(|text| parse_wine_windows_version(&text))
    } else {
        None
    };

    let mut mappings = Vec::new();
    // On Unix, dosdevices/c: must be a single symlink resolving
    // to this prefix's drive_c: a missing, regular-file,
    // duplicated (c:/C:), or misdirected (c: -> /) entry means
    // Windows programs would not see this drive_c as C:.
    // Non-Unix filesystems cannot hold `c:` names at all, so
    // the evidence is waived there rather than always failing.
    #[cfg(not(unix))]
    let c_drive_evidence = true;
    #[cfg(unix)]
    let mut c_drive_evidence = false;
    // Drive mappings only from a real dosdevices directory, never
    // through a symlinked one.
    if marker_present("dosdevices") {
        if let Ok(rd) = std::fs::read_dir(root.join("dosdevices")) {
            // Only drive letters matter (at most 26 mappings); cap
            // the listing so a planted dosdevices with millions of
            // entries is not collected whole. A truncated or
            // partially unreadable listing is incomplete evidence:
            // a duplicate C: or root drive past the cap would be
            // invisible, so it must never read as a clean,
            // initialized dosdevices.
            const MAX_DOSDEVICES_ENTRIES: usize = 4096;
            let mut entries: Vec<PathBuf> = Vec::new();
            let mut listing_incomplete = false;
            for entry in rd {
                if entries.len() >= MAX_DOSDEVICES_ENTRIES {
                    listing_incomplete = true;
                    break;
                }
                match entry {
                    Ok(e) => entries.push(e.path()),
                    Err(_) => listing_incomplete = true,
                }
            }
            if listing_incomplete {
                warnings.push(format!(
                    "dosdevices listing is truncated or unreadable past \
                     {MAX_DOSDEVICES_ENTRIES} entries; drive mappings cannot \
                     be fully verified"
                ));
            }
            entries.sort();
            let mut seen_letters: Vec<char> = Vec::new();
            let mut c_entries: Vec<PathBuf> = Vec::new();
            for entry in entries {
                let name = entry
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_default();
                let mut chars = name.chars();
                let (Some(letter), Some(':'), None) = (chars.next(), chars.next(), chars.next())
                else {
                    continue; // com1, lpt1, c:: (device links) are not drives
                };
                if !letter.is_ascii_alphabetic() {
                    continue;
                }
                let letter = letter.to_ascii_lowercase();
                if seen_letters.contains(&letter) {
                    warnings.push(format!(
                        "dosdevices has duplicate drive {letter}: entries \
                         (case variants); the mapping is ambiguous"
                    ));
                } else {
                    seen_letters.push(letter);
                }
                if letter == 'c' {
                    c_entries.push(entry.clone());
                }
                match std::fs::read_link(&entry) {
                    Ok(target) => mappings.push(DriveMapping {
                        letter,
                        target_exists: entry.exists(),
                        target,
                    }),
                    Err(_) => warnings.push(format!(
                        "dosdevices/{name} is not a symlink; Wine drive \
                         mappings are symlinks, so it is ignored"
                    )),
                }
            }
            #[cfg(unix)]
            {
                c_drive_evidence = !listing_incomplete
                    && c_entries.len() == 1
                    && marker_present("drive_c")
                    && std::fs::canonicalize(&c_entries[0])
                        .ok()
                        .zip(std::fs::canonicalize(root.join("drive_c")).ok())
                        .is_some_and(|(c, drive_c)| c == drive_c);
            }
        }
        #[cfg(unix)]
        if !c_drive_evidence {
            warnings.push(
                "dosdevices/c: is missing, duplicated, or does not resolve \
                 to this prefix's drive_c; C: would not be this prefix"
                    .into(),
            );
        }
    }

    // Initialized requires content evidence for every marker,
    // not marker existence alone. Foreign is still decided by
    // structural markers: a directory with none of them is the
    // user's own files, however it is spelled.
    let evidence: Vec<(&'static str, bool)> = vec![
        ("drive_c", marker_present("drive_c")),
        ("drive_c/windows/system32", windows_tree),
        ("system.reg", system_reg_evidence),
        ("user.reg", user_reg_evidence),
        ("dosdevices", marker_present("dosdevices")),
        ("dosdevices/c:", c_drive_evidence),
    ];
    let health = if structural_present == 0 {
        // Symlinked markers alone do not make this a prefix either.
        PrefixHealth::Foreign
    } else if evidence.iter().all(|(_, ok)| *ok) {
        PrefixHealth::Initialized
    } else {
        PrefixHealth::Partial {
            missing: evidence
                .iter()
                .filter(|(_, ok)| !*ok)
                .map(|(name, _)| *name)
                .collect(),
        }
    };
    (health, arch, windows_version, mappings, warnings)
}

/// Probe a directory and report what kind of prefix (if any) it is.
pub fn inspect_prefix(path: &Path) -> PrefixInspection {
    let mut warnings = Vec::new();
    let base = PrefixInspection {
        path: path.to_path_buf(),
        kind: None,
        health: PrefixHealth::Missing,
        arch: None,
        windows_version: None,
        proton_version: None,
        drive_mappings: Vec::new(),
        size_bytes: 0,
        size_truncated: false,
        warnings: Vec::new(),
    };
    let Ok(meta) = path.symlink_metadata() else {
        return base;
    };
    if !meta.is_dir() {
        return PrefixInspection {
            health: PrefixHealth::NotADirectory,
            ..base
        };
    }
    let is_empty = std::fs::read_dir(path)
        .map(|mut rd| rd.next().is_none())
        .unwrap_or(false);
    if is_empty {
        return PrefixInspection {
            health: PrefixHealth::Empty,
            ..base
        };
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o002 != 0 {
            warnings.push(
                "prefix directory is world-writable; other local users could \
                 modify programs and registry inside it"
                    .into(),
            );
        }
    }

    // Proton compatdata wraps the Wine prefix in pfx/. A
    // symlinked pfx/ is a structural marker pointing outside
    // this tree: it must not report Initialized by following the
    // link into some other prefix, so it is Partial (missing a
    // real pfx) with a warning, and the link target is not
    // inspected as this prefix's tree.
    let (pfx_present, pfx_is_symlink) = marker_state(&path.join("pfx"), true);
    // A stray symlinked pfx inside an otherwise initialized Wine
    // prefix is not this prefix's structure; only when the root
    // itself is not an initialized Wine tree does a symlinked
    // pfx make this (uninitialized) compatdata.
    if pfx_is_symlink && inspect_wine_tree(path).0 != PrefixHealth::Initialized {
        warnings.push(
            "structural marker pfx is a symlink; it is not counted as present, \
             so this compatdata is not initialized as spelled"
                .into(),
        );
        let (size_bytes, size_truncated) = bounded_size(path);
        return PrefixInspection {
            path: path.to_path_buf(),
            kind: Some(PrefixKind::ProtonCompatData),
            health: PrefixHealth::Partial {
                missing: vec!["pfx"],
            },
            arch: None,
            windows_version: None,
            proton_version: None,
            drive_mappings: Vec::new(),
            size_bytes,
            size_truncated,
            warnings,
        };
    }
    let (kind, tree_root, proton_version) = if pfx_present {
        // The version file is evidence only when it is a real
        // file (never read through a symlink) holding one
        // plausible version token; compatdata without it was
        // never finished by Proton, however complete pfx/ is.
        let (version_present, version_is_symlink) = marker_state(&path.join("version"), false);
        let version = if version_present {
            read_bounded_text(&path.join("version"), 4096)
                .ok()
                .and_then(|v| valid_proton_version(&v))
        } else {
            None
        };
        if version.is_none() {
            warnings.push(
                if version_is_symlink {
                    "compatdata version file is a symlink; it is not counted \
                     as present, so this compatdata is not initialized as spelled"
                } else if version_present {
                    "compatdata version file is empty or does not hold a \
                     plausible Proton version; it is not counted as evidence"
                } else {
                    "compatdata version file is missing; Proton never \
                     finished initializing this compatdata"
                }
                .into(),
            );
        }
        (
            Some(PrefixKind::ProtonCompatData),
            path.join("pfx"),
            version,
        )
    } else {
        (Some(PrefixKind::Wine), path.to_path_buf(), None)
    };
    let (health, arch, windows_version, mappings, tree_warnings) = inspect_wine_tree(&tree_root);
    warnings.extend(tree_warnings);
    // A Proton tree is Initialized only with version evidence
    // too; without it the inner tree's completeness is not
    // rounded up to ready compatdata.
    let health = if kind == Some(PrefixKind::ProtonCompatData) && proton_version.is_none() {
        match health {
            PrefixHealth::Initialized => PrefixHealth::Partial {
                missing: vec!["version"],
            },
            PrefixHealth::Partial { mut missing } => {
                if !missing.contains(&"version") {
                    missing.push("version");
                }
                PrefixHealth::Partial { missing }
            }
            other => other,
        }
    } else {
        health
    };
    let kind = if health == PrefixHealth::Foreign {
        None
    } else {
        kind
    };
    for m in &mappings {
        // Any letter mapped to / exposes the host filesystem,
        // not just the conventional z:.
        if m.target == Path::new("/") {
            warnings.push(format!(
                "drive {}: maps to / — Windows programs in this prefix can \
                 read the whole host filesystem",
                m.letter
            ));
        }
        if !m.target_exists {
            warnings.push(format!(
                "drive {}: points at {} which does not exist",
                m.letter,
                m.target.display()
            ));
        }
    }
    let (size_bytes, size_truncated) = bounded_size(path);
    PrefixInspection {
        path: path.to_path_buf(),
        kind,
        health,
        arch,
        windows_version,
        proton_version,
        drive_mappings: mappings,
        size_bytes,
        size_truncated,
        warnings,
    }
}

// ---------------------------------------------------------- registry

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManagedPrefix {
    /// Slug id, unique in the registry, e.g. `starfall`.
    pub id: String,
    pub name: String,
    pub path: PathBuf,
    pub kind: PrefixKind,
    pub arch: PrefixArch,
    /// Runtime this prefix was created for, when known. A prefix
    /// initialized by a much newer Wine/Proton may not downgrade.
    pub runtime_id: Option<String>,
    pub created_unix: i64,
    pub last_used_unix: Option<i64>,
}

/// `Starfall: Director's Cut!` -> `starfall-director-s-cut`.
/// ASCII-only, max 48 chars, never empty (falls back to `prefix`).
pub fn slugify(name: &str) -> String {
    let mut slug = String::new();
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
        } else if !slug.is_empty() && !slug.ends_with('-') {
            slug.push('-');
        }
        if slug.len() >= 48 {
            break;
        }
    }
    let slug = slug.trim_matches('-').to_string();
    if slug.is_empty() {
        "prefix".into()
    } else {
        slug
    }
}

/// Lexically normalize `.`/`..` components without touching the
/// filesystem (`/a/b/../c` -> `/a/c`). A leading `..` in a
/// relative path is kept; `..` at the root is dropped.
fn lexical_normalize(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::RootDir => out.push("/"),
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(out.components().last(), Some(Component::Normal(_))) {
                    out.pop();
                } else if !out.has_root() {
                    out.push("..");
                }
            }
            Component::Normal(part) => out.push(part),
            Component::Prefix(prefix) => out.push(prefix.as_os_str()),
        }
    }
    out
}

/// The path a registry entry really names, for duplicate
/// comparison: absolutized, with the longest existing ancestor
/// canonicalized (so a symlinked ancestor resolves to its target)
/// and the remainder appended and lexically normalized (so
/// `../` spellings of a not-yet-existing directory still compare
/// equal). Best-effort where the filesystem gives no answer.
fn normalized_path_for_compare(path: &Path) -> PathBuf {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(path)
    } else {
        path.to_path_buf()
    };
    let mut ancestor = absolute.as_path();
    loop {
        if let Ok(canonical) = std::fs::canonicalize(ancestor) {
            let rest = absolute.strip_prefix(ancestor).unwrap_or(Path::new(""));
            return lexical_normalize(&canonical.join(rest));
        }
        match ancestor.parent() {
            Some(parent) => ancestor = parent,
            None => return lexical_normalize(&absolute),
        }
    }
}

/// Cap on registered prefixes, so a hostile or corrupted
/// registry file cannot materialize an unbounded entry list
/// (each entry also costs a canonicalizing duplicate check).
pub const MAX_REGISTERED_PREFIXES: usize = 512;

#[derive(Clone, Debug, Default)]
pub struct PrefixRegistry {
    prefixes: Vec<ManagedPrefix>,
    /// `normalized_path_for_compare` per entry, parallel to
    /// `prefixes`, computed once at add time so duplicate checks
    /// stay a plain comparison per entry.
    normalized_paths: Vec<PathBuf>,
}

impl PrefixRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn prefixes(&self) -> &[ManagedPrefix] {
        &self.prefixes
    }

    pub fn get(&self, id: &str) -> Option<&ManagedPrefix> {
        self.prefixes.iter().find(|p| p.id == id)
    }

    /// Add a prefix. Rejects duplicate ids and duplicate paths —
    /// two registry entries owning one directory is how one app's
    /// "reset prefix" deletes another app's saves. Paths are
    /// compared after normalization (see
    /// `normalized_path_for_compare`), so the same directory
    /// spelled with `../`, `.` components, or through a symlinked
    /// ancestor is still a duplicate.
    pub fn add(&mut self, prefix: ManagedPrefix) -> Result<(), String> {
        if self.prefixes.len() >= MAX_REGISTERED_PREFIXES {
            return Err(format!(
                "prefix registry is full ({MAX_REGISTERED_PREFIXES} prefixes); remove one first"
            ));
        }
        if prefix.id.is_empty() || slugify(&prefix.id) != prefix.id {
            return Err(format!("prefix id {:?} is not a slug", prefix.id));
        }
        if prefix.name.is_empty()
            || prefix.name.len() > 256
            || prefix.name.chars().any(char::is_control)
        {
            return Err("prefix name must be 1..=256 bytes without control characters".into());
        }
        // Stored paths are absolute (register_prefix_path
        // absolutizes): a relative path would silently rebind
        // to whatever the process cwd is at load/delete time.
        // A Windows drive spelling is accepted so a registry
        // written on Windows still parses elsewhere. The root
        // itself is never a managed prefix.
        let path_text = prefix.path.to_str().ok_or_else(|| {
            format!(
                "prefix path {} is not valid UTF-8; refusing to store it lossy",
                prefix.path.display()
            )
        })?;
        let windows_drive = path_text.len() >= 3
            && path_text.as_bytes()[0].is_ascii_alphabetic()
            && path_text.as_bytes()[1] == b':'
            && matches!(path_text.as_bytes()[2], b'/' | b'\\');
        // Shallow targets the delete plan would refuse are
        // not registrable either (a `..` spelling of the root
        // is caught by the normalized-depth check below).
        // Lexical depth after `.`/`..` resolution, so a
        // `C:/a/../..` spelling of the drive root is shallow
        // too, not merely a short segment count.
        let windows_depth = if windows_drive {
            path_text[3..]
                .split(['/', '\\'])
                .fold(0usize, |depth, seg| match seg {
                    "" | "." => depth,
                    ".." => depth.saturating_sub(1),
                    _ => depth + 1,
                })
        } else {
            0
        };
        let windows_shallow = windows_drive && windows_depth < 2;
        if path_text.is_empty()
            || !(prefix.path.has_root() || windows_drive)
            || prefix.path.parent().is_none()
            || windows_shallow
        {
            return Err(format!(
                "prefix path {} must be an absolute directory path",
                prefix.path.display()
            ));
        }
        if let Some(runtime) = &prefix.runtime_id {
            // "-" is the on-disk None sentinel: storing it as a
            // runtime id would round-trip to None.
            if runtime.is_empty()
                || runtime == "-"
                || runtime.len() > 128
                || runtime.chars().any(char::is_control)
            {
                return Err(format!("runtime id {runtime:?} is not a valid identifier"));
            }
        }
        // Timestamps are Unix seconds a real registry wrote:
        // negative, last-used before created, or absurd
        // far-future values are corrupt-store material.
        const MAX_UNIX: i64 = 253_402_300_799; // 9999-12-31
        if !(0..=MAX_UNIX).contains(&prefix.created_unix)
            || prefix
                .last_used_unix
                .is_some_and(|t| !(prefix.created_unix..=MAX_UNIX).contains(&t))
        {
            return Err("prefix timestamps are not plausible Unix seconds".into());
        }
        if self.get(&prefix.id).is_some() {
            return Err(format!("prefix id {:?} already exists", prefix.id));
        }
        let normalized = normalized_path_for_compare(&prefix.path);
        // Depth in real directory names only: counting every
        // component let a Windows rooted path (`/home/u/..`
        // canonicalizing under `\\?\C:\home`) pass on its
        // Prefix+RootDir components where the Unix spelling
        // of the same shallow target is refused.
        let normal_depth = normalized
            .components()
            .filter(|c| matches!(c, std::path::Component::Normal(_)))
            .count();
        // Lexical depth as spelled, too: a symlinked ancestor
        // canonicalizes deeper than the spelling (`/home` is
        // `/System/Volumes/Data/home` on macOS), which would
        // let `/home/u/..` pass as deep when it names the
        // shallow `/home`.
        let lexical_depth = lexical_normalize(&prefix.path)
            .components()
            .filter(|c| matches!(c, std::path::Component::Normal(_)))
            .count();
        if !windows_drive && (normal_depth < 2 || lexical_depth < 2) {
            return Err(format!(
                "prefix path {} is too shallow to be a managed prefix",
                prefix.path.display()
            ));
        }
        if self.prefixes.iter().any(|p| p.path == prefix.path)
            || self.normalized_paths.contains(&normalized)
        {
            return Err(format!(
                "path {} is already registered to another prefix",
                prefix.path.display()
            ));
        }
        // Nested ownership is the duplicate-path hazard one
        // level down: deleting/resetting the outer prefix tree
        // would delete the inner prefix's saves with it.
        if self
            .normalized_paths
            .iter()
            .any(|other| normalized.starts_with(other) || other.starts_with(&normalized))
        {
            return Err(format!(
                "path {} overlaps another registered prefix",
                prefix.path.display()
            ));
        }
        self.prefixes.push(prefix);
        self.normalized_paths.push(normalized);
        Ok(())
    }

    pub fn remove(&mut self, id: &str) -> Option<ManagedPrefix> {
        let pos = self.prefixes.iter().position(|p| p.id == id)?;
        if pos < self.normalized_paths.len() {
            self.normalized_paths.remove(pos);
        }
        Some(self.prefixes.remove(pos))
    }

    /// The entry owning `path`, matched by exact spelling or by
    /// canonical path when both sides resolve — a prefix deleted
    /// via a differently-spelled path (`.`/`..` components, a
    /// symlinked ancestor spelling) must still find its registry
    /// entry so the entry does not orphan. Resolve this *before*
    /// deleting: afterwards the path no longer canonicalizes.
    pub fn get_by_path(&self, path: &Path) -> Option<&ManagedPrefix> {
        if let Some(p) = self.prefixes.iter().find(|p| p.path == path) {
            return Some(p);
        }
        let canonical = std::fs::canonicalize(path).ok()?;
        self.prefixes.iter().find(|p| {
            std::fs::canonicalize(&p.path)
                .map(|c| c == canonical)
                .unwrap_or(false)
        })
    }

    pub fn mark_used(&mut self, id: &str, at_unix: i64) -> bool {
        match self.prefixes.iter_mut().find(|p| p.id == id) {
            // Same timestamp rule as add: a mark before the
            // prefix existed (or absurd) is refused, not stored.
            Some(p)
                if (p.created_unix..=253_402_300_799).contains(&at_unix)
                    && p.last_used_unix.is_none_or(|last| at_unix >= last) =>
            {
                p.last_used_unix = Some(at_unix);
                true
            }
            _ => false,
        }
    }

    /// Registered prefixes whose directory is gone or no longer a
    /// prefix — real inspection, so the UI can offer cleanup
    /// instead of launching into a missing directory.
    pub fn orphans(&self) -> Vec<(&ManagedPrefix, PrefixHealth)> {
        self.prefixes
            .iter()
            .filter_map(|p| {
                let health = inspect_prefix(&p.path).health;
                match health {
                    PrefixHealth::Initialized | PrefixHealth::Partial { .. } => None,
                    other => Some((p, other)),
                }
            })
            .collect()
    }

    pub fn to_text(&self) -> String {
        let mut out = String::from("# crabby-compat prefix registry v1\n");
        for p in &self.prefixes {
            out.push_str(&format!(
                "P\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
                esc(&p.id),
                esc(&p.name),
                esc(&p.path.to_string_lossy()),
                p.kind.as_str(),
                p.arch.label(),
                esc(p.runtime_id.as_deref().unwrap_or("-")),
                p.created_unix,
                p.last_used_unix
                    .map(|t| t.to_string())
                    .unwrap_or_else(|| "-".into()),
            ));
        }
        out
    }

    /// Parse, skipping (and counting) corrupt lines.
    pub fn parse(text: &str) -> (Self, usize) {
        let mut reg = Self::new();
        let mut skipped = 0usize;
        for line in text.lines() {
            let line = line.trim_end_matches('\r');
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let f: Vec<&str> = line.split('\t').collect();
            let parsed = match f.as_slice() {
                ["P", id, name, path, kind, arch, runtime, created, last_used] => {
                    let last_used_unix = match *last_used {
                        "-" => Some(None),
                        other => other.parse::<i64>().ok().map(Some),
                    };
                    match (
                        unesc_strict(id),
                        unesc_strict(name),
                        unesc_strict(path),
                        unesc_strict(runtime),
                        PrefixKind::from_str(kind),
                        PrefixArch::from_str(arch),
                        created.parse::<i64>(),
                        last_used_unix,
                    ) {
                        (
                            Some(id),
                            Some(name),
                            Some(path),
                            Some(runtime),
                            Some(kind),
                            Some(arch),
                            Ok(created_unix),
                            Some(last_used_unix),
                        ) => Some(ManagedPrefix {
                            id,
                            name,
                            path: PathBuf::from(path),
                            kind,
                            arch,
                            runtime_id: match runtime.as_str() {
                                "-" => None,
                                other => Some(other.to_string()),
                            },
                            created_unix,
                            last_used_unix,
                        }),
                        _ => None,
                    }
                }
                _ => None,
            };
            match parsed {
                Some(p) => {
                    if reg.add(p).is_err() {
                        skipped += 1;
                    }
                }
                _ => skipped += 1,
            }
        }
        (reg, skipped)
    }
}

/// Cap on a registry file: a few hundred prefixes is already far
/// beyond plausible; anything larger is corrupt or hostile.
pub const MAX_REGISTRY_BYTES: u64 = 1024 * 1024;

/// Load a registry file. A missing file is an empty registry with
/// `existed == false`; oversized or non-UTF-8 is an error, never a
/// partial parse. Returns the registry, corrupt lines skipped, and
/// whether the file existed.
pub fn load_registry_file(path: &Path) -> std::io::Result<(PrefixRegistry, usize, bool)> {
    use std::io::Read;
    let file = match open_store_file(path, "prefix registry") {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok((PrefixRegistry::new(), 0, false));
        }
        Err(e) => return Err(e),
    };
    let mut bytes = Vec::new();
    file.take(MAX_REGISTRY_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_REGISTRY_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "prefix registry exceeds size cap; refusing to parse",
        ));
    }
    let text = String::from_utf8(bytes).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "prefix registry is not UTF-8",
        )
    })?;
    let (reg, skipped) = PrefixRegistry::parse(&text);
    Ok((reg, skipped, true))
}

/// Save a registry file atomically (temp + rename, 0600 on Unix).
/// A symlinked or non-file target is refused, mirroring the
/// failure-learning store: writing through a symlink could clobber
/// an unrelated file, and the registry records local paths.
pub fn save_registry_file(path: &Path, registry: &PrefixRegistry) -> std::io::Result<()> {
    // Never write a registry the loader would refuse for size.
    let text = registry.to_text();
    if text.len() as u64 > MAX_REGISTRY_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "serialized prefix registry is {} bytes, over the {MAX_REGISTRY_BYTES}-byte \
                 load cap; refusing to save",
                text.len()
            ),
        ));
    }
    refuse_symlinked_store_parent(path, "prefix registry")?;
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "refusing to write prefix registry through a symlink",
            ));
        }
        if !meta.is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "prefix registry path exists and is not a file",
            ));
        }
    }
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
    let dir = parent.unwrap_or_else(|| Path::new("."));
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "registry".to_string());
    let tmp = dir.join(format!(".{name}.tmp-{}", std::process::id()));
    // Only remove the temp file if we created it: if create_new
    // failed because something already sat at the predictable
    // temp path, that pre-existing file is not ours to delete.
    let mut created = false;
    let write = (|| -> std::io::Result<()> {
        use std::io::Write;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp)?;
        created = true;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp, path)
    })();
    if write.is_err() && created {
        let _ = std::fs::remove_file(&tmp);
    }
    write
}

/// Register an existing directory as a managed prefix, inspecting
/// it first. Missing, non-directory, and foreign directories are
/// refused (registering the user's own files as a prefix is how a
/// later "reset" deletes them); empty/partial prefixes register
/// with a warning naming their state, since a Proton compatdata
/// is legitimately uninitialized until first launch. The stored
/// path is absolute; the id is the first free slug of `name`.
/// Returns the allocated id and warnings. Nothing is created,
/// initialized, or deleted.
pub fn register_prefix_path(
    registry: &mut PrefixRegistry,
    path: &Path,
    name: &str,
    runtime_id: Option<&str>,
    now_unix: i64,
) -> Result<(String, Vec<String>), String> {
    if name.is_empty() || name.chars().any(|c| c.is_control()) {
        return Err("prefix name must be non-empty without control characters".into());
    }
    if let Some(r) = runtime_id {
        if r.is_empty() || r.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(format!("runtime id {r:?} is not a valid identifier"));
        }
    }
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| format!("cannot resolve relative prefix path: {e}"))?
            .join(path)
    };
    let got = inspect_prefix(&absolute);
    let mut warnings = Vec::new();
    match &got.health {
        PrefixHealth::Initialized => {}
        PrefixHealth::Empty | PrefixHealth::Partial { .. } => {
            warnings.push(format!(
                "registered prefix is {} — not initialized yet",
                got.health.label()
            ));
        }
        other => {
            return Err(format!(
                "refusing to register {}: {}",
                absolute.display(),
                other.label()
            ));
        }
    }
    let base = slugify(name);
    let mut id = base.clone();
    for n in 2..1000 {
        if registry.get(&id).is_none() {
            break;
        }
        id = format!("{base}-{n}");
    }
    registry.add(ManagedPrefix {
        id: id.clone(),
        name: name.to_string(),
        path: absolute,
        kind: got.kind.unwrap_or(PrefixKind::Wine),
        arch: got.arch.unwrap_or(PrefixArch::Win64),
        runtime_id: runtime_id.map(str::to_string),
        created_unix: now_unix,
        last_used_unix: None,
    })?;
    Ok((id, warnings))
}

/// First free `<base>/<slug>`, `<base>/<slug>-2`, ... directory
/// name. Existence is checked on disk; nothing is created.
pub fn allocate_prefix_path(base: &Path, name: &str) -> PathBuf {
    let slug = slugify(name);
    let first = base.join(&slug);
    if !first.exists() {
        return first;
    }
    for n in 2..1000 {
        let cand = base.join(format!("{slug}-{n}"));
        if !cand.exists() {
            return cand;
        }
    }
    base.join(format!("{slug}-overflow"))
}

// -------------------------------------------------------------- plans

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrefixPlan {
    pub path: PathBuf,
    /// Dry-run argv for the initializing command, when one exists.
    /// Proton compatdata has none: Proton initializes on first
    /// launch, so the plan says so instead of inventing a command.
    pub argv: Option<Vec<String>>,
    pub env: Vec<(String, String)>,
    pub steps: Vec<String>,
    pub warnings: Vec<String>,
}

fn shallow_or_root(path: &Path) -> bool {
    // Refuse /, /home, C:\, C:\base style targets for
    // create/delete: a prefix must be a dedicated directory
    // below a base. Count real directory names only, so a
    // Windows Prefix+RootDir does not inflate the depth.
    path.components()
        .filter(|c| matches!(c, std::path::Component::Normal(_)))
        .count()
        < 2
}

pub fn plan_create_prefix(
    base: &Path,
    name: &str,
    kind: PrefixKind,
    arch: PrefixArch,
    runtime: Option<&RuntimeInstall>,
) -> Result<PrefixPlan, Vec<String>> {
    let mut errors = Vec::new();
    if name.trim().is_empty() {
        errors.push("prefix name is empty".into());
    }
    if shallow_or_root(base) {
        errors.push(format!(
            "prefix base {} is too shallow; use a dedicated directory",
            base.display()
        ));
    }
    if let Some(rt) = runtime {
        match (kind, rt.kind.is_proton()) {
            (PrefixKind::Wine, true) => errors.push(format!(
                "{} is Proton; it creates compatdata, not a plain Wine prefix",
                rt.name
            )),
            (PrefixKind::ProtonCompatData, false) => errors.push(format!(
                "{} is plain Wine; it cannot create Proton compatdata",
                rt.name
            )),
            _ => {}
        }
    }
    if !errors.is_empty() {
        return Err(errors);
    }
    let path = allocate_prefix_path(base, name);
    let mut warnings = Vec::new();
    if arch == PrefixArch::Win32 {
        warnings.push(
            "win32 prefixes cannot run 64-bit programs and most modern \
             Proton builds are win64-only"
                .into(),
        );
    }
    let (argv, env, steps) = match kind {
        PrefixKind::Wine => {
            let exe = runtime
                .map(|r| r.executable.to_string_lossy().into_owned())
                .unwrap_or_else(|| "wine".into());
            (
                Some(vec![exe, "wineboot".into(), "--init".into()]),
                vec![
                    ("WINEPREFIX".into(), path.to_string_lossy().into_owned()),
                    ("WINEARCH".into(), arch.label().into()),
                ],
                vec![
                    format!("Create directory {}", path.display()),
                    "Run wineboot --init with the env below (dry run; not executed)".into(),
                    "Verify drive_c/windows, registry headers, and dosdevices/c: \
                     before first launch"
                        .into(),
                ],
            )
        }
        PrefixKind::ProtonCompatData => (
            None,
            vec![(
                "STEAM_COMPAT_DATA_PATH".into(),
                path.to_string_lossy().into_owned(),
            )],
            vec![
                format!("Create directory {}", path.display()),
                "Proton initializes compatdata (pfx/ + version file) on first \
                 launch; there is no separate init command to run"
                    .into(),
                "First launch may take a minute while the prefix is built".into(),
            ],
        ),
    };
    Ok(PrefixPlan {
        path,
        argv,
        env,
        steps,
        warnings,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrefixCreateReport {
    /// Directory that was created.
    pub path: PathBuf,
    pub kind: PrefixKind,
    /// True only when post-init inspection sees an initialized
    /// prefix. Proton compatdata is honestly `false` here: it
    /// initializes on first launch, not at create time.
    pub initialized: bool,
    /// Inspection health after creation/init, as a label.
    pub health: String,
    /// Init command outcome (`wineboot --init`), when one ran.
    pub outcome: Option<String>,
    pub warnings: Vec<String>,
}

/// Execute a prefix creation behind the caller's explicit
/// confirmation (the CLI's `--execute`; dry-run stays
/// [`plan_create_prefix`]).
///
/// The plan is re-run against the live filesystem first. The base
/// must already exist as a real directory (never a symlink — the
/// caller owns the dedicated base; this never creates parent
/// chains), and only the allocated target directory is created:
/// an existing file/dir/symlink at the target is refused, never
/// replaced. Wine init runs only through the guarded exec harness
/// with the exact `wineboot --init` argv and `WINEPREFIX`/
/// `WINEARCH` env from the plan, and only from a probed absolute
/// runtime executable — without a runtime the plan's bare `wine`
/// is a guess and execution refuses before creating anything.
/// Proton compatdata has no init command: the directory is
/// created and reported uninitialized. A failed/timed-out init
/// leaves the created directory in place and says so (it may be
/// partial; `execute_delete_prefix` is the way back), and a
/// zero-exit init whose markers are missing is reported partial,
/// never rounded up to initialized.
pub fn execute_create_prefix(
    base: &Path,
    name: &str,
    kind: PrefixKind,
    arch: PrefixArch,
    runtime: Option<&RuntimeInstall>,
    timeout: std::time::Duration,
) -> Result<PrefixCreateReport, Vec<String>> {
    use crate::exec::{execute, CommandPlan, ExecMode, ExecOutcome, PlanKind};
    let mut errors = Vec::new();
    if timeout.is_zero() || timeout > std::time::Duration::from_secs(24 * 3600) {
        errors.push(format!("timeout {timeout:?} outside (0, 24h]"));
    }
    if !base.is_absolute()
        || base
            .components()
            .any(|c| c == std::path::Component::ParentDir)
    {
        errors.push(format!(
            "prefix base {} must be an absolute path without .. components",
            base.display()
        ));
    }
    match std::fs::symlink_metadata(base) {
        Ok(md) if md.file_type().is_symlink() => errors.push(format!(
            "prefix base {} is a symlink; refusing to create through it",
            base.display()
        )),
        Ok(md) if !md.is_dir() => {
            errors.push(format!("prefix base {} is not a directory", base.display()))
        }
        Ok(_) => {
            // A symlinked ancestor would land the new prefix in
            // the link target, not under the spelled base.
            if let Err(e) = crate::detection::refuse_symlinked_dir_components(base, "prefix base") {
                errors.push(e);
            }
        }
        Err(_) => errors.push(format!(
            "prefix base {} does not exist; create the dedicated base directory first",
            base.display()
        )),
    }
    if !errors.is_empty() {
        return Err(errors);
    }
    let plan = plan_create_prefix(base, name, kind, arch, runtime)?;
    if plan.path.parent() != Some(base) {
        return Err(vec![format!(
            "allocated prefix {} is not directly under base {}; refusing",
            plan.path.display(),
            base.display()
        )]);
    }
    if std::fs::symlink_metadata(&plan.path).is_ok() {
        return Err(vec![format!(
            "{} already exists; refusing to replace it",
            plan.path.display()
        )]);
    }
    // Build and validate the init command before creating
    // anything, so a bad runtime refuses with nothing on disk.
    let cmd = match kind {
        PrefixKind::Wine => {
            let Some(rt) = runtime else {
                return Err(vec![
                    "no probed Wine runtime; refusing to spawn a bare `wine` guess \
                     (detect a runtime first, or create Proton compatdata)"
                        .into(),
                ]);
            };
            let argv = plan.argv.clone().unwrap_or_default();
            let expected = vec![
                rt.executable.to_string_lossy().into_owned(),
                "wineboot".into(),
                "--init".into(),
            ];
            if argv != expected {
                return Err(vec![format!(
                    "init argv {argv:?} is not the exact wineboot --init shape; refusing"
                )]);
            }
            let cmd = CommandPlan {
                kind: PlanKind::WineLaunch,
                program: rt.executable.clone(),
                argv,
                env: plan.env.clone(),
                cwd: None,
                timeout: Some(timeout),
                capture_cap_bytes: 64 * 1024,
                prefix: Some(plan.path.clone()),
                create_prefix_dir: false,
                disk_image: None,
                notes: Vec::new(),
            };
            cmd.validate().map_err(|e| vec![e.to_string()])?;
            Some(cmd)
        }
        PrefixKind::ProtonCompatData => None,
    };
    std::fs::create_dir(&plan.path).map_err(|e| {
        vec![format!(
            "creating {} failed: {e}; nothing initialized",
            plan.path.display()
        )]
    })?;
    let mut warnings = plan.warnings.clone();
    let outcome = match cmd {
        None => {
            warnings.push(
                "Proton compatdata initializes on first launch; the directory is \
                 created but not yet a prefix"
                    .into(),
            );
            None
        }
        Some(cmd) => match execute(&cmd, ExecMode::Execute) {
            Ok(
                out @ ExecOutcome::Completed {
                    exit_code: Some(0), ..
                },
            ) => Some(out.describe()),
            Ok(out) => {
                return Err(vec![format!(
                    "wineboot --init {} — {} was created and may be partial; \
                     inspect it, or remove it with prefix delete --confirm {}",
                    out.describe(),
                    plan.path.display(),
                    plan.path
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default()
                )]);
            }
            Err(e) => {
                return Err(vec![format!(
                    "wineboot --init could not run ({e}) — {} was created and is \
                     uninitialized",
                    plan.path.display()
                )]);
            }
        },
    };
    let inspection = inspect_prefix(&plan.path);
    let initialized = inspection.health == PrefixHealth::Initialized;
    if kind == PrefixKind::Wine && !initialized {
        warnings.push(format!(
            "wineboot exited 0 but inspection reports {}; treating the prefix as \
             not initialized",
            inspection.health.label()
        ));
    }
    Ok(PrefixCreateReport {
        path: plan.path,
        kind,
        initialized,
        health: inspection.health.label(),
        outcome,
        warnings,
    })
}

/// Deletion plan with hard refusals. Execution is separate
/// (`execute_delete_prefix`) and re-runs this plan at delete time.
pub fn plan_delete_prefix(prefix: &ManagedPrefix) -> Result<PrefixPlan, Vec<String>> {
    let inspection = inspect_prefix(&prefix.path);
    let mut errors = Vec::new();
    if shallow_or_root(&prefix.path) {
        errors.push(format!(
            "refusing to plan deletion of shallow path {}",
            prefix.path.display()
        ));
    }
    match inspection.health {
        PrefixHealth::Foreign => errors.push(format!(
            "{} does not look like a prefix; refusing to delete a foreign directory",
            prefix.path.display()
        )),
        // Lifecycle Gone/Quarantined: there is no directory tree
        // to delete, and planning one would let a later executor
        // act on whatever appears at the path in the meantime.
        PrefixHealth::Missing => errors.push(format!(
            "{} is already gone; remove the registry entry instead of planning a deletion",
            prefix.path.display()
        )),
        PrefixHealth::NotADirectory => errors.push(format!(
            "{} is not a directory; refusing to plan its deletion as a prefix",
            prefix.path.display()
        )),
        PrefixHealth::Empty | PrefixHealth::Initialized | PrefixHealth::Partial { .. } => {}
    }
    if !errors.is_empty() {
        return Err(errors);
    }
    let mut warnings = vec![
        "deleting a prefix deletes installed programs, registry, and any \
         saves stored inside drive_c"
            .into(),
    ];
    if inspection.size_truncated {
        warnings.push(format!(
            "size is at least {} MiB (walk truncated)",
            inspection.size_bytes / (1024 * 1024)
        ));
    }
    Ok(PrefixPlan {
        path: prefix.path.clone(),
        argv: None,
        env: Vec::new(),
        steps: vec![
            format!(
                "Confirm deletion of {} ({}, {})",
                prefix.path.display(),
                prefix.kind.label(),
                inspection.health.label()
            ),
            "Remove the registry entry after the directory is gone".into(),
        ],
        warnings,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrefixDeleteReport {
    /// Canonical path that was deleted.
    pub path: PathBuf,
    pub files_removed: u64,
    pub dirs_removed: u64,
    pub symlinks_removed: u64,
    /// Sum of regular-file lengths removed (symlink targets are
    /// never followed, so their bytes are not counted or deleted).
    pub bytes_removed: u64,
}

/// Execute a prefix deletion behind explicit confirmation.
///
/// `confirm_name` must equal the target directory's final path
/// component — typing the prefix's own name, not a bare yes. The
/// delete plan is re-run against the live filesystem first, so a
/// directory that turned foreign/missing since planning is
/// refused. A symlinked root is refused outright; symlinks inside
/// the tree are unlinked, never followed, so drive mappings like
/// `dosdevices/z: -> /` cannot drag host files into the delete.
/// Deletion proceeds bottom-up and stops at the first error,
/// reporting that the tree may be partially deleted.
pub fn execute_delete_prefix(
    prefix: &ManagedPrefix,
    confirm_name: &str,
) -> Result<PrefixDeleteReport, Vec<String>> {
    let mut errors = Vec::new();
    let name = prefix
        .path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned());
    match &name {
        Some(n) if n == confirm_name && !confirm_name.is_empty() => {}
        Some(n) => errors.push(format!(
            "confirmation {confirm_name:?} does not match prefix directory name {n:?}; nothing deleted"
        )),
        None => errors.push(format!(
            "{} has no final directory name to confirm; nothing deleted",
            prefix.path.display()
        )),
    }
    match std::fs::symlink_metadata(&prefix.path) {
        Ok(md) if md.file_type().is_symlink() => errors.push(format!(
            "{} is a symlink; refusing to delete through it",
            prefix.path.display()
        )),
        Ok(md) if !md.is_dir() => errors.push(format!(
            "{} is not a directory; refusing to delete it as a prefix",
            prefix.path.display()
        )),
        Ok(_) => {
            // A symlinked parent component would delete the tree
            // in the link target; the canonical name check below
            // cannot tell that apart from the spelled path.
            if let Err(e) =
                crate::detection::refuse_symlinked_dir_components(&prefix.path, "prefix directory")
            {
                errors.push(e);
            }
        }
        Err(e) => errors.push(format!("cannot stat {}: {e}", prefix.path.display())),
    }
    if !errors.is_empty() {
        return Err(errors);
    }
    // Re-plan against live state: health may have changed since
    // the caller planned (foreign/missing/not-a-directory refuse).
    let plan = plan_delete_prefix(prefix)?;
    if plan.path != prefix.path {
        return Err(vec![format!(
            "delete plan path {} does not match requested {}; nothing deleted",
            plan.path.display(),
            prefix.path.display()
        )]);
    }
    let canonical = match std::fs::canonicalize(&prefix.path) {
        Ok(p) => p,
        Err(e) => {
            return Err(vec![format!(
                "cannot canonicalize {}: {e}",
                prefix.path.display()
            )])
        }
    };
    if shallow_or_root(&canonical) {
        return Err(vec![format!(
            "refusing to delete shallow path {}",
            canonical.display()
        )]);
    }
    if canonical
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        != name
    {
        return Err(vec![format!(
            "{} resolves to {}, whose name does not match the confirmation; nothing deleted",
            prefix.path.display(),
            canonical.display()
        )]);
    }
    let mut report = PrefixDeleteReport {
        path: canonical.clone(),
        files_removed: 0,
        dirs_removed: 0,
        symlinks_removed: 0,
        bytes_removed: 0,
    };
    remove_tree(&canonical, &mut report).map_err(|e| {
        vec![format!(
            "deletion of {} stopped partway ({} files, {} dirs removed so far): {e}",
            canonical.display(),
            report.files_removed,
            report.dirs_removed
        )]
    })?;
    Ok(report)
}

/// Iterative post-order removal: explicit stack, so a pathologically
/// deep prefix cannot overflow the call stack. Every node is checked
/// with `symlink_metadata` immediately before removal, so a symlink
/// at the node itself is unlinked, never followed — including one
/// swapped in mid-delete. Honest limit: std has no fd-relative
/// unlink (`unlinkat` needs a dirfd), so an intermediate directory
/// component swapped for a symlink between listing and removal
/// could still redirect a child's unlink into the link target, as
/// could swapping the root (canonicalized and name-checked by the
/// caller) between that check and here. Closing that needs
/// dirfd-relative traversal, which pure std cannot express; the
/// per-node check narrows it to a hostile local actor racing a
/// user-invoked delete inside a tree they can already write.
fn remove_tree(root: &Path, report: &mut PrefixDeleteReport) -> std::io::Result<()> {
    // (path, children_expanded)
    let mut stack: Vec<(std::path::PathBuf, bool)> = vec![(root.to_path_buf(), false)];
    while let Some((path, expanded)) = stack.pop() {
        let md = std::fs::symlink_metadata(&path)?;
        let ft = md.file_type();
        if ft.is_symlink() {
            std::fs::remove_file(&path)?;
            report.symlinks_removed = report.symlinks_removed.saturating_add(1);
        } else if ft.is_dir() {
            if expanded {
                std::fs::remove_dir(&path)?;
                report.dirs_removed = report.dirs_removed.saturating_add(1);
            } else {
                stack.push((path.clone(), true));
                for entry in std::fs::read_dir(&path)? {
                    stack.push((entry?.path(), false));
                }
            }
        } else {
            let len = md.len();
            std::fs::remove_file(&path)?;
            report.files_removed = report.files_removed.saturating_add(1);
            report.bytes_removed = report.bytes_removed.saturating_add(len);
        }
    }
    Ok(())
}

/// Plan a `dosdevices/<letter>:` symlink. Validates against the
/// real current mappings so conflicts surface before execution.
pub fn plan_add_drive_mapping(
    prefix_path: &Path,
    letter: char,
    target: &Path,
) -> Result<PrefixPlan, Vec<String>> {
    let mut errors = Vec::new();
    let letter = letter.to_ascii_lowercase();
    if !letter.is_ascii_alphabetic() {
        errors.push(format!("drive letter {letter:?} is not a-z"));
    }
    if letter == 'c' {
        errors.push("drive c: is the prefix itself and cannot be remapped".into());
    }
    if !target.is_absolute() {
        // A relative symlink target would resolve against
        // dosdevices/, not the caller's working directory, and
        // silently point somewhere else.
        errors.push(format!("drive target {} is not absolute", target.display()));
    }
    if !target.is_dir() {
        errors.push(format!(
            "drive target {} is not an existing directory",
            target.display()
        ));
    }
    let inspection = inspect_prefix(prefix_path);
    if inspection.health != PrefixHealth::Initialized {
        errors.push(format!(
            "prefix {} is {} — initialize it before adding drives",
            prefix_path.display(),
            inspection.health.label()
        ));
    }
    if inspection.drive_mappings.iter().any(|m| m.letter == letter) {
        errors.push(format!("drive {letter}: is already mapped"));
    }
    let tree = match inspection.kind {
        Some(PrefixKind::ProtonCompatData) => prefix_path.join("pfx"),
        _ => prefix_path.to_path_buf(),
    };
    let dosdevices = tree.join("dosdevices");
    match dosdevices.symlink_metadata() {
        Ok(md) if md.file_type().is_symlink() => errors.push(format!(
            "{} is a symlink; refusing to add drives through it",
            dosdevices.display()
        )),
        Ok(md) if !md.is_dir() => {
            errors.push(format!("{} is not a directory", dosdevices.display()))
        }
        Ok(_) => {
            // Covers a symlinked prefix parent and a symlinked
            // Proton `pfx`: the mapping would be created in the
            // link target, not in the spelled prefix.
            if let Err(e) = crate::detection::refuse_symlinked_dir_components(
                &dosdevices,
                "dosdevices directory",
            ) {
                errors.push(e);
            }
        }
        Err(_) => errors.push(format!("{} does not exist", dosdevices.display())),
    }
    let link = dosdevices.join(format!("{letter}:"));
    // Inspection only sees symlink mappings; a regular file or
    // directory squatting on the letter must also refuse, never
    // be replaced.
    if link.symlink_metadata().is_ok()
        && !inspection.drive_mappings.iter().any(|m| m.letter == letter)
    {
        errors.push(format!(
            "{} already exists and is not a drive mapping; refusing to replace it",
            link.display()
        ));
    }
    if !errors.is_empty() {
        return Err(errors);
    }
    let mut warnings = Vec::new();
    if target == Path::new("/") {
        warnings.push(
            "mapping a drive to / exposes the whole host filesystem to \
             Windows programs in this prefix"
                .into(),
        );
    }
    Ok(PrefixPlan {
        path: link.clone(),
        argv: None,
        env: Vec::new(),
        steps: vec![format!(
            "Create symlink {} -> {} (not executed)",
            link.display(),
            target.display()
        )],
        warnings,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DriveMappingReport {
    pub letter: char,
    /// The `dosdevices/<letter>:` path that was created or removed.
    pub link: PathBuf,
    /// Target the mapping points (or pointed) at.
    pub target: PathBuf,
    pub warnings: Vec<String>,
}

/// Plan removing a `dosdevices/<letter>:` symlink. Only a real
/// symlink mapping can be removed: `c:` is the prefix itself, a
/// regular file/directory squatting on the letter is not ours to
/// delete, and the `<letter>::` device link is never touched.
pub fn plan_remove_drive_mapping(
    prefix_path: &Path,
    letter: char,
) -> Result<PrefixPlan, Vec<String>> {
    let mut errors = Vec::new();
    let letter = letter.to_ascii_lowercase();
    if !letter.is_ascii_alphabetic() {
        errors.push(format!("drive letter {letter:?} is not a-z"));
    }
    if letter == 'c' {
        errors.push("drive c: is the prefix itself and cannot be removed".into());
    }
    let inspection = inspect_prefix(prefix_path);
    if inspection.health != PrefixHealth::Initialized {
        errors.push(format!(
            "prefix {} is {} — only an initialized prefix has drives to remove",
            prefix_path.display(),
            inspection.health.label()
        ));
    }
    let tree = match inspection.kind {
        Some(PrefixKind::ProtonCompatData) => prefix_path.join("pfx"),
        _ => prefix_path.to_path_buf(),
    };
    let dosdevices = tree.join("dosdevices");
    if let Ok(md) = dosdevices.symlink_metadata() {
        if md.file_type().is_symlink() {
            errors.push(format!(
                "{} is a symlink; refusing to remove drives through it",
                dosdevices.display()
            ));
        } else if let Err(e) =
            crate::detection::refuse_symlinked_dir_components(&dosdevices, "dosdevices directory")
        {
            // Symlinked prefix parent / Proton `pfx`: removal
            // would unlink a mapping in the link target.
            errors.push(e);
        }
    }
    let link = dosdevices.join(format!("{letter}:"));
    let target = match link.symlink_metadata() {
        Err(_) => {
            errors.push(format!("drive {letter}: is not mapped"));
            None
        }
        Ok(md) if !md.file_type().is_symlink() => {
            errors.push(format!(
                "{} exists but is not a symlink drive mapping; refusing to delete it",
                link.display()
            ));
            None
        }
        Ok(_) => match std::fs::read_link(&link) {
            Ok(t) => Some(t),
            Err(e) => {
                errors.push(format!("cannot read {}: {e}", link.display()));
                None
            }
        },
    };
    if !errors.is_empty() {
        return Err(errors);
    }
    let target = target.unwrap_or_default();
    Ok(PrefixPlan {
        path: link.clone(),
        argv: None,
        env: Vec::new(),
        steps: vec![format!(
            "Remove symlink {} -> {} (not executed; target directory untouched)",
            link.display(),
            target.display()
        )],
        warnings: Vec::new(),
    })
}

/// Create a drive mapping for real. The plan is re-run against
/// live state at execution time, and the link path must still be
/// absent immediately before creation — an existing entry of any
/// kind is refused, never replaced.
pub fn execute_add_drive_mapping(
    prefix_path: &Path,
    letter: char,
    target: &Path,
) -> Result<DriveMappingReport, Vec<String>> {
    let plan = plan_add_drive_mapping(prefix_path, letter, target)?;
    let letter = letter.to_ascii_lowercase();
    if plan.path.symlink_metadata().is_ok() {
        return Err(vec![format!(
            "{} appeared since planning; refusing to replace it",
            plan.path.display()
        )]);
    }
    #[cfg(unix)]
    std::os::unix::fs::symlink(target, &plan.path).map_err(|e| {
        vec![format!(
            "cannot create {} -> {}: {e}",
            plan.path.display(),
            target.display()
        )]
    })?;
    #[cfg(not(unix))]
    return Err(vec![
        "drive mappings are dosdevices symlinks; creating them is Unix-only".into(),
    ]);
    #[cfg(unix)]
    Ok(DriveMappingReport {
        letter,
        link: plan.path,
        target: target.to_path_buf(),
        warnings: plan.warnings,
    })
}

/// Remove a drive mapping for real: unlinks only the
/// `dosdevices/<letter>:` symlink itself, after re-validating
/// against live state. The target directory is never touched.
pub fn execute_remove_drive_mapping(
    prefix_path: &Path,
    letter: char,
) -> Result<DriveMappingReport, Vec<String>> {
    let plan = plan_remove_drive_mapping(prefix_path, letter)?;
    let letter = letter.to_ascii_lowercase();
    // Re-check immediately before unlinking: still a symlink,
    // still the same target the plan reported.
    let md = plan.path.symlink_metadata().map_err(|e| {
        vec![format!(
            "{} vanished since planning: {e}",
            plan.path.display()
        )]
    })?;
    if !md.file_type().is_symlink() {
        return Err(vec![format!(
            "{} is no longer a symlink; refusing to delete it",
            plan.path.display()
        )]);
    }
    let target = std::fs::read_link(&plan.path)
        .map_err(|e| vec![format!("cannot read {}: {e}", plan.path.display())])?;
    std::fs::remove_file(&plan.path)
        .map_err(|e| vec![format!("cannot remove {}: {e}", plan.path.display())])?;
    Ok(DriveMappingReport {
        letter,
        link: plan.path,
        target,
        warnings: plan.warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detection::testutil::fixture_dir;

    fn make_wine_prefix(root: &Path, win64: bool) {
        std::fs::create_dir_all(root.join("drive_c/windows/system32")).unwrap();
        if win64 {
            std::fs::create_dir_all(root.join("drive_c/windows/syswow64")).unwrap();
        }
        std::fs::write(root.join("system.reg"), "WINE REGISTRY\n").unwrap();
        std::fs::write(
            root.join("user.reg"),
            "WINE REGISTRY\n\n[Software\\\\Wine]\n\"Version\"=\"win10\"\n",
        )
        .unwrap();
        std::fs::create_dir_all(root.join("dosdevices")).unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("../drive_c", root.join("dosdevices/c:")).unwrap();
            std::os::unix::fs::symlink("/", root.join("dosdevices/z:")).unwrap();
        }
    }

    #[test]
    fn inspects_wine_and_proton_prefixes() {
        let home = fixture_dir("prefix");
        let wine = home.join("wine-pfx");
        make_wine_prefix(&wine, true);
        let got = inspect_prefix(&wine);
        assert_eq!(got.kind, Some(PrefixKind::Wine));
        assert_eq!(got.health, PrefixHealth::Initialized);
        assert_eq!(got.arch, Some(PrefixArch::Win64));
        assert_eq!(got.windows_version.as_deref(), Some("win10"));
        // dosdevices/<letter>: entries are Unix symlinks whose
        // names contain a colon, which no Windows filesystem can
        // hold, so a prefix inspected on Windows honestly reports
        // zero drive mappings; the fixture only creates them on
        // Unix (make_wine_prefix).
        #[cfg(unix)]
        {
            assert_eq!(got.drive_mappings.len(), 2);
            assert!(got.warnings.iter().any(|w| w.contains("z:")));
        }
        #[cfg(not(unix))]
        assert_eq!(got.drive_mappings.len(), 0);

        let compat = home.join("compatdata");
        make_wine_prefix(&compat.join("pfx"), true);
        std::fs::write(compat.join("version"), "9.0-4\n").unwrap();
        let got = inspect_prefix(&compat);
        assert_eq!(got.kind, Some(PrefixKind::ProtonCompatData));
        assert_eq!(got.health, PrefixHealth::Initialized);
        assert_eq!(got.proton_version.as_deref(), Some("9.0-4"));

        // Partial: interrupted first run.
        let partial = home.join("partial");
        std::fs::create_dir_all(partial.join("drive_c")).unwrap();
        match inspect_prefix(&partial).health {
            PrefixHealth::Partial { missing } => {
                assert!(missing.contains(&"system.reg"));
            }
            other => panic!("expected partial, got {other:?}"),
        }
        // Foreign and missing are distinct, honest answers.
        let foreign = home.join("documents");
        std::fs::create_dir_all(&foreign).unwrap();
        std::fs::write(foreign.join("notes.txt"), "hi").unwrap();
        assert_eq!(inspect_prefix(&foreign).health, PrefixHealth::Foreign);
        assert_eq!(inspect_prefix(&foreign).kind, None);
        assert_eq!(
            inspect_prefix(&home.join("nope")).health,
            PrefixHealth::Missing
        );
        let empty = home.join("empty");
        std::fs::create_dir_all(&empty).unwrap();
        assert_eq!(inspect_prefix(&empty).health, PrefixHealth::Empty);

        // Oversized user.reg / version files are bounded reads:
        // honest no-evidence, never loaded whole.
        let big_reg = std::fs::File::create(wine.join("user.reg")).unwrap();
        big_reg.set_len(17 * 1024 * 1024).unwrap();
        drop(big_reg);
        assert_eq!(inspect_prefix(&wine).windows_version, None);
        std::fs::write(compat.join("version"), "9".repeat(8192)).unwrap();
        assert_eq!(inspect_prefix(&compat).proton_version, None);
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn registry_file_round_trip_and_registration_refusals() {
        let home = fixture_dir("registry");
        let wine = home.join("starfall-pfx");
        make_wine_prefix(&wine, true);
        let mut reg = PrefixRegistry::new();
        let (id, warnings) =
            register_prefix_path(&mut reg, &wine, "Starfall", Some("wine-9"), 42).unwrap();
        assert_eq!(id, "starfall");
        assert!(warnings.is_empty());
        // Same name, different directory: id allocated, not clobbered.
        let empty = home.join("empty-compat");
        std::fs::create_dir_all(&empty).unwrap();
        let (id2, warnings2) =
            register_prefix_path(&mut reg, &empty, "Starfall", None, 43).unwrap();
        assert_eq!(id2, "starfall-2");
        assert!(warnings2.iter().any(|w| w.contains("not initialized")));
        // Foreign and missing directories are refused, registry unchanged.
        let foreign = home.join("documents");
        std::fs::create_dir_all(&foreign).unwrap();
        std::fs::write(foreign.join("notes.txt"), "hi").unwrap();
        assert!(register_prefix_path(&mut reg, &foreign, "Docs", None, 44).is_err());
        assert!(register_prefix_path(&mut reg, &home.join("nope"), "Nope", None, 44).is_err());
        assert_eq!(reg.prefixes().len(), 2);

        // File round-trip: missing = empty + existed=false; save is
        // atomic and owner-only; symlink target refused.
        let file = home.join("registry.txt");
        let (loaded, skipped, existed) = load_registry_file(&file).unwrap();
        assert_eq!((loaded.prefixes().len(), skipped, existed), (0, 0, false));
        save_registry_file(&file, &reg).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&file).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let (loaded, skipped, existed) = load_registry_file(&file).unwrap();
        assert_eq!((loaded.prefixes().len(), skipped, existed), (2, 0, true));
        assert_eq!(
            loaded.get("starfall").unwrap().runtime_id.as_deref(),
            Some("wine-9")
        );
        #[cfg(unix)]
        {
            let link = home.join("link.txt");
            std::os::unix::fs::symlink(&file, &link).unwrap();
            assert!(save_registry_file(&link, &reg).is_err());
        }
        assert!(save_registry_file(&home, &reg).is_err());
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn registry_round_trips_and_rejects_duplicates() {
        let mut reg = PrefixRegistry::new();
        let p = ManagedPrefix {
            id: "starfall".into(),
            name: "Starfall".into(),
            path: PathBuf::from("/home/u/.local/share/crabby/compat/starfall"),
            kind: PrefixKind::ProtonCompatData,
            arch: PrefixArch::Win64,
            runtime_id: Some("proton:Proton 9.0".into()),
            created_unix: 1_700_000_000,
            last_used_unix: None,
        };
        reg.add(p.clone()).unwrap();
        assert!(reg.add(p.clone()).is_err());
        let mut same_path = p.clone();
        same_path.id = "other".into();
        assert!(reg.add(same_path).is_err());
        assert!(reg.mark_used("starfall", 1_700_000_100));
        let (parsed, skipped) = PrefixRegistry::parse(&reg.to_text());
        assert_eq!(skipped, 0);
        assert_eq!(parsed.prefixes(), reg.prefixes());
        // The registered path does not exist here: it is an orphan.
        assert_eq!(reg.orphans().len(), 1);
    }

    #[test]
    fn create_and_delete_plans_refuse_unsafe_targets() {
        let home = fixture_dir("prefix-plan");
        let base = home.join("compat");
        std::fs::create_dir_all(&base).unwrap();
        let plan = plan_create_prefix(&base, "Starfall", PrefixKind::Wine, PrefixArch::Win64, None)
            .unwrap();
        assert_eq!(plan.path, base.join("starfall"));
        assert_eq!(plan.argv.as_ref().unwrap()[1], "wineboot");
        // Collision allocates a fresh directory name.
        std::fs::create_dir_all(base.join("starfall")).unwrap();
        let plan2 =
            plan_create_prefix(&base, "Starfall", PrefixKind::Wine, PrefixArch::Win64, None)
                .unwrap();
        assert_eq!(plan2.path, base.join("starfall-2"));
        // Proton compatdata has no init argv, and says why.
        let proton = plan_create_prefix(
            &base,
            "Game",
            PrefixKind::ProtonCompatData,
            PrefixArch::Win64,
            None,
        )
        .unwrap();
        assert!(proton.argv.is_none());
        assert!(proton.steps.iter().any(|s| s.contains("first launch")));
        // Shallow base refused.
        assert!(plan_create_prefix(
            Path::new("/home"),
            "x",
            PrefixKind::Wine,
            PrefixArch::Win64,
            None
        )
        .is_err());
        // Delete refuses foreign directories.
        let foreign = home.join("docs");
        std::fs::create_dir_all(&foreign).unwrap();
        std::fs::write(foreign.join("a.txt"), "x").unwrap();
        let entry = ManagedPrefix {
            id: "docs".into(),
            name: "Docs".into(),
            path: foreign,
            kind: PrefixKind::Wine,
            arch: PrefixArch::Win64,
            runtime_id: None,
            created_unix: 0,
            last_used_unix: None,
        };
        assert!(plan_delete_prefix(&entry).is_err());
        // Missing and not-a-directory targets are refused too:
        // planning a deletion for a path with no prefix tree
        // would let an executor act on whatever appears there
        // later. An empty planned directory stays deletable.
        let mut gone = entry.clone();
        gone.path = home.join("gone");
        let errs = plan_delete_prefix(&gone).unwrap_err();
        assert!(errs.iter().any(|e| e.contains("already gone")), "{errs:?}");
        let mut file = entry.clone();
        file.path = home.join("a-file");
        std::fs::write(&file.path, "x").unwrap();
        let errs = plan_delete_prefix(&file).unwrap_err();
        assert!(
            errs.iter().any(|e| e.contains("not a directory")),
            "{errs:?}"
        );
        let mut empty = entry.clone();
        empty.path = home.join("empty");
        std::fs::create_dir_all(&empty.path).unwrap();
        assert!(plan_delete_prefix(&empty).is_ok());
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn execute_delete_prefix_is_guarded() {
        let home = fixture_dir("prefix-delete-exec");
        let pfx = home.join("game-pfx");
        make_wine_prefix(&pfx, true);
        std::fs::write(pfx.join("drive_c/save.dat"), b"12345").unwrap();
        // A symlink inside pointing outside must be unlinked, not
        // followed: the outside file survives the delete.
        let outside = home.join("outside.txt");
        std::fs::write(&outside, "keep me").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside, pfx.join("drive_c/outside-link")).unwrap();
        let entry = ManagedPrefix {
            id: "game".into(),
            name: "Game".into(),
            path: pfx.clone(),
            kind: PrefixKind::Wine,
            arch: PrefixArch::Win64,
            runtime_id: None,
            created_unix: 0,
            last_used_unix: None,
        };
        // Wrong confirmation deletes nothing.
        let errs = execute_delete_prefix(&entry, "yes").unwrap_err();
        assert!(
            errs.iter().any(|e| e.contains("does not match")),
            "{errs:?}"
        );
        assert!(pfx.join("drive_c/save.dat").exists());
        // Correct confirmation deletes the tree, counts honestly,
        // and leaves the symlink target alone.
        let report = execute_delete_prefix(&entry, "game-pfx").unwrap();
        assert!(!pfx.exists());
        assert!(outside.exists());
        assert!(report.files_removed >= 3, "{report:?}");
        assert!(report.dirs_removed >= 3, "{report:?}");
        assert!(report.bytes_removed >= 5, "{report:?}");
        #[cfg(unix)]
        assert!(report.symlinks_removed >= 1, "{report:?}");
        // Now missing: refused, not a vacuous success.
        assert!(execute_delete_prefix(&entry, "game-pfx").is_err());
        // Foreign directory: refused even with matching name.
        let foreign = home.join("docs");
        std::fs::create_dir_all(&foreign).unwrap();
        std::fs::write(foreign.join("a.txt"), "x").unwrap();
        let mut fentry = entry.clone();
        fentry.path = foreign.clone();
        assert!(execute_delete_prefix(&fentry, "docs").is_err());
        assert!(foreign.join("a.txt").exists());
        // Symlinked root: refused even when it points at a real
        // prefix and the link name is confirmed.
        #[cfg(unix)]
        {
            let real = home.join("real-pfx");
            make_wine_prefix(&real, true);
            let link = home.join("link-pfx");
            std::os::unix::fs::symlink(&real, &link).unwrap();
            let mut lentry = entry.clone();
            lentry.path = link;
            let errs = execute_delete_prefix(&lentry, "link-pfx").unwrap_err();
            assert!(errs.iter().any(|e| e.contains("symlink")), "{errs:?}");
            assert!(real.join("drive_c").exists());
        }
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn registry_get_by_path_matches_spelling_and_canonical() {
        let home = fixture_dir("prefix-registry-by-path");
        let pfx = home.join("game-pfx");
        make_wine_prefix(&pfx, true);
        let mut registry = PrefixRegistry::new();
        registry
            .add(ManagedPrefix {
                id: "game".into(),
                name: "Game".into(),
                path: pfx.clone(),
                kind: PrefixKind::Wine,
                arch: PrefixArch::Win64,
                runtime_id: None,
                created_unix: 0,
                last_used_unix: None,
            })
            .unwrap();
        // Exact spelling.
        assert_eq!(
            registry.get_by_path(&pfx).map(|p| p.id.as_str()),
            Some("game")
        );
        // Differently-spelled path to the same directory resolves
        // through canonicalization.
        let dotted = home.join(".").join("game-pfx");
        assert_eq!(
            registry.get_by_path(&dotted).map(|p| p.id.as_str()),
            Some("game")
        );
        // A different directory and a missing path match nothing.
        let other = home.join("other-pfx");
        make_wine_prefix(&other, true);
        assert!(registry.get_by_path(&other).is_none());
        assert!(registry.get_by_path(&home.join("gone")).is_none());
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn remove_tree_handles_deep_nesting_iteratively() {
        // 300 levels: recursion depth would track tree depth; the
        // explicit stack must not. (PATH_MAX keeps this finite on
        // real filesystems; the point is no call-stack growth.)
        let home = fixture_dir("prefix-delete-deep");
        let mut deep = home.clone();
        for _ in 0..300 {
            deep = deep.join("d");
        }
        std::fs::create_dir_all(&deep).unwrap();
        std::fs::write(deep.join("leaf.txt"), b"1234567").unwrap();
        let mut report = PrefixDeleteReport {
            path: home.clone(),
            files_removed: 0,
            dirs_removed: 0,
            symlinks_removed: 0,
            bytes_removed: u64::MAX - 3,
        };
        remove_tree(&home, &mut report).unwrap();
        assert!(!home.exists());
        assert_eq!(report.files_removed, 1);
        assert_eq!(report.dirs_removed, 301);
        // Saturating: 7 more bytes would overflow; clamps, no panic.
        assert_eq!(report.bytes_removed, u64::MAX);
    }

    #[cfg(unix)]
    #[test]
    fn drive_mapping_plan_validates_against_real_mappings() {
        let home = fixture_dir("prefix-drive");
        let pfx = home.join("pfx");
        make_wine_prefix(&pfx, true);
        let games = home.join("games");
        std::fs::create_dir_all(&games).unwrap();
        let plan = plan_add_drive_mapping(&pfx, 'D', &games).unwrap();
        assert!(plan.path.ends_with("dosdevices/d:"));
        // c: is always refused; existing z: is refused where the
        // fixture could create the dosdevices symlink (Unix only,
        // see inspects_wine_and_proton_prefixes); missing target
        // refused.
        assert!(plan_add_drive_mapping(&pfx, 'c', &games).is_err());
        #[cfg(unix)]
        assert!(plan_add_drive_mapping(&pfx, 'z', &games).is_err());
        #[cfg(not(unix))]
        assert!(plan_add_drive_mapping(&pfx, 'z', &games).is_ok());
        assert!(plan_add_drive_mapping(&pfx, 'e', &home.join("nope")).is_err());
        // Relative target would resolve against dosdevices/.
        assert!(plan_add_drive_mapping(&pfx, 'e', Path::new("games")).is_err());
        let _ = std::fs::remove_dir_all(&home);
    }

    #[cfg(unix)]
    #[test]
    fn drive_mapping_executor_adds_and_removes_only_the_symlink() {
        let home = fixture_dir("prefix-drive-exec");
        let pfx = home.join("pfx");
        make_wine_prefix(&pfx, true);
        let games = home.join("games");
        std::fs::create_dir_all(&games).unwrap();
        std::fs::write(games.join("save.dat"), b"x").unwrap();

        // Add for real; inspection sees it; second add refuses.
        let report = execute_add_drive_mapping(&pfx, 'D', &games).unwrap();
        assert_eq!(report.letter, 'd');
        assert_eq!(std::fs::read_link(&report.link).unwrap(), games);
        let got = inspect_prefix(&pfx);
        assert!(got
            .drive_mappings
            .iter()
            .any(|m| m.letter == 'd' && m.target == games && m.target_exists));
        assert!(execute_add_drive_mapping(&pfx, 'd', &games).is_err());
        assert!(execute_add_drive_mapping(&pfx, 'c', &games).is_err());

        // A regular file squatting on a letter is never replaced
        // or deleted.
        std::fs::write(pfx.join("dosdevices/e:"), b"squat").unwrap();
        assert!(execute_add_drive_mapping(&pfx, 'e', &games).is_err());
        assert!(execute_remove_drive_mapping(&pfx, 'e').is_err());
        assert_eq!(std::fs::read(pfx.join("dosdevices/e:")).unwrap(), b"squat");

        // Remove unlinks only the symlink; target contents intact.
        // c: and unmapped letters refuse.
        assert!(execute_remove_drive_mapping(&pfx, 'c').is_err());
        assert!(execute_remove_drive_mapping(&pfx, 'q').is_err());
        let removed = execute_remove_drive_mapping(&pfx, 'd').unwrap();
        assert_eq!(removed.target, games);
        assert!(removed.link.symlink_metadata().is_err());
        assert!(games.join("save.dat").exists());
        assert!(pfx.join("dosdevices/c:").symlink_metadata().is_ok());

        // Proton compatdata: mapping lands in pfx/dosdevices.
        let compat = home.join("compatdata");
        make_wine_prefix(&compat.join("pfx"), true);
        std::fs::write(compat.join("version"), "9.0-4\n").unwrap();
        let report = execute_add_drive_mapping(&compat, 'd', &games).unwrap();
        assert!(report.link.ends_with("pfx/dosdevices/d:"));
        assert!(execute_remove_drive_mapping(&compat, 'd').is_ok());
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn create_executor_refuses_and_initializes() {
        use crate::detection::{RuntimeKind, RuntimeSource};
        use std::time::Duration;
        let home = fixture_dir("prefix-create");
        let base = home.join("prefixes");
        std::fs::create_dir_all(&base).unwrap();
        let t = Duration::from_secs(30);
        // Missing base, relative base, zero timeout: refused,
        // nothing created.
        assert!(execute_create_prefix(
            &home.join("nope"),
            "Game",
            PrefixKind::ProtonCompatData,
            PrefixArch::Win64,
            None,
            t
        )
        .is_err());
        assert!(execute_create_prefix(
            Path::new("relative/base"),
            "Game",
            PrefixKind::ProtonCompatData,
            PrefixArch::Win64,
            None,
            t
        )
        .is_err());
        assert!(execute_create_prefix(
            &base,
            "Game",
            PrefixKind::ProtonCompatData,
            PrefixArch::Win64,
            None,
            Duration::ZERO
        )
        .is_err());
        // Wine without a probed runtime refuses before creating.
        let errs =
            execute_create_prefix(&base, "Game", PrefixKind::Wine, PrefixArch::Win64, None, t)
                .unwrap_err();
        assert!(errs[0].contains("no probed Wine runtime"), "{errs:?}");
        assert!(!base.join("game").exists());
        // Proton compatdata: directory only, honestly
        // uninitialized; a second create allocates game-2 rather
        // than replacing.
        let report = execute_create_prefix(
            &base,
            "Game",
            PrefixKind::ProtonCompatData,
            PrefixArch::Win64,
            None,
            t,
        )
        .unwrap();
        assert_eq!(report.path, base.join("game"));
        assert!(!report.initialized);
        assert!(report.outcome.is_none());
        let again = execute_create_prefix(
            &base,
            "Game",
            PrefixKind::ProtonCompatData,
            PrefixArch::Win64,
            None,
            t,
        )
        .unwrap();
        assert_eq!(again.path, base.join("game-2"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // Symlinked base refused.
            let link = home.join("link-base");
            std::os::unix::fs::symlink(&base, &link).unwrap();
            assert!(execute_create_prefix(
                &link,
                "Other",
                PrefixKind::ProtonCompatData,
                PrefixArch::Win64,
                None,
                t
            )
            .is_err());
            // Fake wine: exact argv + env, creates the markers a
            // real wineboot would.
            let exe = home.join("bin/wine");
            std::fs::create_dir_all(exe.parent().unwrap()).unwrap();
            std::fs::write(
                &exe,
                "#!/bin/sh\n\
                 [ \"$1\" = wineboot ] && [ \"$2\" = --init ] && [ $# -eq 2 ] || exit 9\n\
                 [ \"$WINEARCH\" = win64 ] || exit 10\n\
                 mkdir -p \"$WINEPREFIX/drive_c/windows/system32\" \\\n\
                   \"$WINEPREFIX/drive_c/windows/syswow64\" \\\n\
                   \"$WINEPREFIX/dosdevices\" || exit 11\n\
                 ln -s ../drive_c \"$WINEPREFIX/dosdevices/c:\" || exit 12\n\
                 printf 'WINE REGISTRY\\n' > \"$WINEPREFIX/system.reg\"\n\
                 printf 'WINE REGISTRY\\n' > \"$WINEPREFIX/user.reg\"\n",
            )
            .unwrap();
            std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
            let rt = RuntimeInstall {
                id: "wine:wine".into(),
                kind: RuntimeKind::Wine,
                name: "wine".into(),
                version: String::new(),
                executable: exe.clone(),
                source: RuntimeSource::SystemPath,
                steam_root: None,
            };
            let report = execute_create_prefix(
                &base,
                "Starfall",
                PrefixKind::Wine,
                PrefixArch::Win64,
                Some(&rt),
                t,
            )
            .unwrap();
            assert!(report.initialized, "{report:?}");
            assert_eq!(report.path, base.join("starfall"));
            // Failing init: error names the created partial dir.
            std::fs::write(&exe, "#!/bin/sh\nexit 3\n").unwrap();
            std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
            let errs = execute_create_prefix(
                &base,
                "Broken",
                PrefixKind::Wine,
                PrefixArch::Win64,
                Some(&rt),
                t,
            )
            .unwrap_err();
            assert!(errs[0].contains("may be partial"), "{errs:?}");
            assert!(base.join("broken").is_dir());
            // Zero-exit init with no markers: partial, not rounded up.
            std::fs::write(&exe, "#!/bin/sh\nexit 0\n").unwrap();
            std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
            let report = execute_create_prefix(
                &base,
                "Hollow",
                PrefixKind::Wine,
                PrefixArch::Win64,
                Some(&rt),
                t,
            )
            .unwrap();
            assert!(!report.initialized);
            assert!(report
                .warnings
                .iter()
                .any(|w| w.contains("not initialized")));
        }
        let _ = std::fs::remove_dir_all(&home);
    }

    #[cfg(unix)]
    #[test]
    fn prefix_executors_refuse_symlinked_parent_components() {
        use std::time::Duration;
        let home = fixture_dir("prefix-parent-link");
        let victim = home.join("victim");
        std::fs::create_dir_all(victim.join("prefixes")).unwrap();
        make_wine_prefix(&victim.join("game-pfx"), true);
        let alias = home.join("alias");
        std::os::unix::fs::symlink(&victim, &alias).unwrap();

        // Create: base is a real directory, but reached through a
        // symlinked ancestor — nothing is created in the target.
        let errs = execute_create_prefix(
            &alias.join("prefixes"),
            "Game",
            PrefixKind::ProtonCompatData,
            PrefixArch::Win64,
            None,
            Duration::from_secs(30),
        )
        .unwrap_err();
        assert!(errs.iter().any(|e| e.contains("symlinked")), "{errs:?}");
        assert!(!victim.join("prefixes/game").exists());

        // Delete: the spelled path's parent is a symlink; the
        // tree in the target survives even with matching confirm.
        let entry = ManagedPrefix {
            id: "game".into(),
            name: "Game".into(),
            path: alias.join("game-pfx"),
            kind: PrefixKind::Wine,
            arch: PrefixArch::Win64,
            runtime_id: None,
            created_unix: 0,
            last_used_unix: None,
        };
        let errs = execute_delete_prefix(&entry, "game-pfx").unwrap_err();
        assert!(errs.iter().any(|e| e.contains("symlinked")), "{errs:?}");
        assert!(victim.join("game-pfx/drive_c").exists());

        // Drive add/remove through the symlinked parent refuse;
        // no mapping appears or disappears in the target.
        let games = home.join("games");
        std::fs::create_dir_all(&games).unwrap();
        let errs = execute_add_drive_mapping(&alias.join("game-pfx"), 'd', &games).unwrap_err();
        assert!(errs.iter().any(|e| e.contains("symlinked")), "{errs:?}");
        assert!(victim
            .join("game-pfx/dosdevices/d:")
            .symlink_metadata()
            .is_err());
        let errs = execute_remove_drive_mapping(&alias.join("game-pfx"), 'z').unwrap_err();
        assert!(errs.iter().any(|e| e.contains("symlinked")), "{errs:?}");
        assert!(victim
            .join("game-pfx/dosdevices/z:")
            .symlink_metadata()
            .is_ok());

        // Proton `pfx` itself a symlink: mappings would land in
        // the linked tree, so add/remove refuse there too.
        let compat = home.join("compatdata");
        std::fs::create_dir_all(&compat).unwrap();
        std::os::unix::fs::symlink(victim.join("game-pfx"), compat.join("pfx")).unwrap();
        std::fs::write(compat.join("version"), "9.0-4\n").unwrap();
        let errs = execute_add_drive_mapping(&compat, 'd', &games).unwrap_err();
        assert!(errs.iter().any(|e| e.contains("symlinked")), "{errs:?}");
        assert!(victim
            .join("game-pfx/dosdevices/d:")
            .symlink_metadata()
            .is_err());

        // The plain spelled paths still work.
        let report = execute_create_prefix(
            &victim.join("prefixes"),
            "Game",
            PrefixKind::ProtonCompatData,
            PrefixArch::Win64,
            None,
            Duration::from_secs(30),
        )
        .unwrap();
        assert!(report.path.is_dir());
        assert!(execute_add_drive_mapping(&victim.join("game-pfx"), 'd', &games).is_ok());
        assert!(execute_remove_drive_mapping(&victim.join("game-pfx"), 'd').is_ok());
        let _ = std::fs::remove_dir_all(&home);
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_structural_markers_are_not_initialized() {
        let home = fixture_dir("prefix-symlink-markers");
        // A real, initialized prefix elsewhere: every marker of
        // the candidate below is a symlink into it, so following
        // the links would (wrongly) report Initialized.
        let real = home.join("real");
        make_wine_prefix(&real, true);

        for marker in ["drive_c", "system.reg", "user.reg", "dosdevices"] {
            let cand = home.join(format!("cand-{marker}"));
            make_wine_prefix(&cand, true);
            // Replace one real marker with a symlink to the real
            // prefix's marker.
            let target = cand.join(marker);
            if target.is_dir() {
                std::fs::remove_dir_all(&target).unwrap();
            } else {
                std::fs::remove_file(&target).unwrap();
            }
            std::os::unix::fs::symlink(real.join(marker), &target).unwrap();
            let got = inspect_prefix(&cand);
            assert_ne!(
                got.health,
                PrefixHealth::Initialized,
                "symlinked {marker} must not initialize: {got:?}"
            );
            match &got.health {
                PrefixHealth::Partial { missing } => {
                    assert!(missing.contains(&marker), "{marker}: {missing:?}");
                }
                other => panic!("symlinked {marker}: expected partial, got {other:?}"),
            }
            assert!(
                got.warnings
                    .iter()
                    .any(|w| w.contains(marker) && w.contains("symlink")),
                "{marker}: {:?}",
                got.warnings
            );
            // Nothing is read through the symlinked marker.
            if marker == "user.reg" {
                assert_eq!(got.windows_version, None);
            }
            if marker == "dosdevices" {
                assert!(got.drive_mappings.is_empty(), "{:?}", got.drive_mappings);
            }
            if marker == "drive_c" {
                assert_eq!(got.arch, None);
            }
        }

        // All markers symlinked: not a prefix as spelled.
        let cand = home.join("cand-all");
        std::fs::create_dir_all(&cand).unwrap();
        for marker in ["drive_c", "system.reg", "user.reg", "dosdevices"] {
            std::os::unix::fs::symlink(real.join(marker), cand.join(marker)).unwrap();
        }
        let got = inspect_prefix(&cand);
        assert_ne!(got.health, PrefixHealth::Initialized, "{got:?}");
        assert_eq!(got.health, PrefixHealth::Foreign, "{got:?}");

        // Proton compatdata whose pfx/ is a symlink into a real
        // prefix: Partial (missing a real pfx), never Initialized,
        // and the target tree is not reported as this prefix's.
        let compat = home.join("compatdata");
        std::fs::create_dir_all(&compat).unwrap();
        std::fs::write(compat.join("version"), "9.0-4\n").unwrap();
        std::os::unix::fs::symlink(&real, compat.join("pfx")).unwrap();
        let got = inspect_prefix(&compat);
        assert_eq!(got.kind, Some(PrefixKind::ProtonCompatData), "{got:?}");
        assert_eq!(
            got.health,
            PrefixHealth::Partial {
                missing: vec!["pfx"]
            },
            "{got:?}"
        );
        assert!(
            got.warnings.iter().any(|w| w.contains("pfx")),
            "{:?}",
            got.warnings
        );
        assert_eq!(got.windows_version, None);
        assert!(got.drive_mappings.is_empty());
        let _ = std::fs::remove_dir_all(&home);
    }

    fn registry_entry(id: &str, path: PathBuf) -> ManagedPrefix {
        ManagedPrefix {
            id: id.into(),
            name: id.into(),
            path,
            kind: PrefixKind::Wine,
            arch: PrefixArch::Win64,
            runtime_id: None,
            created_unix: 0,
            last_used_unix: None,
        }
    }

    #[test]
    fn registry_rejects_duplicate_path_spelled_differently() {
        let home = fixture_dir("registry-dup-spellings");
        let real = home.join("real-pfx");
        std::fs::create_dir_all(&real).unwrap();
        let mut reg = PrefixRegistry::new();
        reg.add(registry_entry("game", real.clone())).unwrap();
        // `../` and `.` spellings of the same existing directory.
        assert!(reg
            .add(registry_entry("other", home.join("sub/../real-pfx")))
            .is_err());
        assert!(reg
            .add(registry_entry("other", home.join("./real-pfx")))
            .is_err());
        assert!(reg.add(registry_entry("other", real.join("."))).is_err());
        // A genuinely different directory still registers, and
        // removing an entry frees its path for reuse.
        let other = home.join("other-pfx");
        std::fs::create_dir_all(&other).unwrap();
        reg.add(registry_entry("other", other)).unwrap();
        assert!(reg.remove("game").is_some());
        reg.add(registry_entry("game-again", home.join("sub/../real-pfx")))
            .unwrap();

        // Not-yet-existing directories: lexical `../` spellings
        // of one path are still duplicates.
        let mut reg = PrefixRegistry::new();
        reg.add(registry_entry("planned", home.join("planned-pfx")))
            .unwrap();
        assert!(reg
            .add(registry_entry("dupe", home.join("nope/../planned-pfx")))
            .is_err());
        #[cfg(unix)]
        {
            // Through a symlinked ancestor resolving to the same
            // directory (existing and not-yet-existing leaves).
            let link = home.join("link-home");
            std::os::unix::fs::symlink(&home, &link).unwrap();
            let mut reg = PrefixRegistry::new();
            reg.add(registry_entry("game", real.clone())).unwrap();
            assert!(reg
                .add(registry_entry("dupe", link.join("real-pfx")))
                .is_err());
            // The symlinked spelling itself, registered first,
            // also blocks the real spelling.
            let mut reg = PrefixRegistry::new();
            reg.add(registry_entry("game", link.join("real-pfx")))
                .unwrap();
            assert!(reg.add(registry_entry("dupe", real.clone())).is_err());
            let mut reg = PrefixRegistry::new();
            reg.add(registry_entry("planned", home.join("planned-pfx")))
                .unwrap();
            assert!(reg
                .add(registry_entry("dupe", link.join("planned-pfx")))
                .is_err());
        }
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn registry_save_never_deletes_preexisting_temp_file() {
        let home = fixture_dir("registry-foreign-tmp");
        let file = home.join("registry.txt");
        // A foreign file already sits at the predictable temp
        // path: the save fails (create_new) and must leave that
        // file exactly as it was, writing nothing.
        let tmp = home.join(format!(".registry.txt.tmp-{}", std::process::id()));
        std::fs::write(&tmp, "foreign sentinel").unwrap();
        let reg = PrefixRegistry::new();
        assert!(save_registry_file(&file, &reg).is_err());
        assert_eq!(std::fs::read_to_string(&tmp).unwrap(), "foreign sentinel");
        assert!(!file.exists());
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn proof7_nested_prefix_and_timestamp_rules() {
        let entry = |id: &str, path: &str| ManagedPrefix {
            id: id.into(),
            name: id.into(),
            path: PathBuf::from(path),
            kind: PrefixKind::Wine,
            arch: PrefixArch::Win64,
            runtime_id: None,
            created_unix: 1_700_000_000,
            last_used_unix: None,
        };
        let mut reg = PrefixRegistry::new();
        reg.add(entry("outer", "/home/u/compat/outer")).unwrap();
        // A prefix inside another prefix: deleting/resetting the
        // outer tree deletes the inner app's saves. Both orders.
        assert!(reg
            .add(entry("inner", "/home/u/compat/outer/drive_c/inner"))
            .is_err());
        let mut reg = PrefixRegistry::new();
        reg.add(entry("inner", "/home/u/compat/outer/drive_c/inner"))
            .unwrap();
        assert!(reg.add(entry("outer", "/home/u/compat/outer")).is_err());
        // Siblings sharing a name prefix are not nested.
        let mut reg = PrefixRegistry::new();
        reg.add(entry("outer", "/home/u/compat/outer")).unwrap();
        reg.add(entry("outer2", "/home/u/compat/outer-2")).unwrap();
        // Timestamps: negative, last-used before created, and
        // absurd far-future values are corrupt-store material.
        for (created, last) in [(-1, None), (100, Some(99)), (i64::MAX, None)] {
            let mut reg = PrefixRegistry::new();
            let mut p = entry("x", "/home/u/compat/x");
            p.created_unix = created;
            p.last_used_unix = last;
            assert!(reg.add(p).is_err(), "created {created} last {last:?}");
        }
        assert!(!reg.mark_used("outer", -1));
        assert!(!reg.mark_used("outer", 1_600_000_000));
        assert!(reg.mark_used("outer", 1_700_000_100));
    }
    // ---- proof round 8 seeded ----
    #[test]
    fn proof8_registry_path_spelling_and_mark_used_monotonic() {
        let entry = |id: &str, path: &str| ManagedPrefix {
            id: id.into(),
            name: "P".into(),
            path: PathBuf::from(path),
            kind: PrefixKind::Wine,
            arch: PrefixArch::Win64,
            runtime_id: None,
            created_unix: 1_700_000_000,
            last_used_unix: None,
        };
        // `..` / `.` spellings rebind through symlinked
        // ancestors and can name the root itself.
        for path in [
            "/tmp/x/../..",
            "/home/u/..",
            "/",
            "/prefix",
            "C:/",
            "C:\\",
            "C:/prefix",
        ] {
            let mut reg = PrefixRegistry::new();
            assert!(reg.add(entry("p", path)).is_err(), "path {path}");
        }
        // last_used never moves backwards.
        let mut reg = PrefixRegistry::new();
        reg.add(entry("p", "/home/u/compat/p")).unwrap();
        assert!(reg.mark_used("p", 1_700_000_100));
        assert!(!reg.mark_used("p", 1_700_000_050));
        assert_eq!(reg.get("p").unwrap().last_used_unix, Some(1_700_000_100));
    }

    // ---- proof round 22: hostile / false-ready prefix evidence ----

    fn partial_missing(got: &PrefixInspection) -> Vec<&'static str> {
        match &got.health {
            PrefixHealth::Partial { missing } => missing.clone(),
            other => panic!("expected partial, got {other:?} ({got:?})"),
        }
    }

    #[test]
    fn proof22_empty_marker_prefix_is_not_initialized() {
        // Seeded (proof20 owed): every structural marker exists
        // but is empty — no windows tree, zero-byte registries,
        // no c: drive. Marker-only evidence is not a prefix
        // Wine ever initialized.
        let home = fixture_dir("prefix-empty-markers");
        let root = home.join("hollow");
        std::fs::create_dir_all(root.join("drive_c")).unwrap();
        std::fs::create_dir_all(root.join("dosdevices")).unwrap();
        std::fs::write(root.join("system.reg"), "").unwrap();
        std::fs::write(root.join("user.reg"), "").unwrap();
        let got = inspect_prefix(&root);
        assert_ne!(got.health, PrefixHealth::Initialized, "{got:?}");
        let missing = partial_missing(&got);
        // `dosdevices/c:` evidence is waived off Unix (the
        // name cannot exist there), so it is only expected
        // in the missing list on Unix.
        #[cfg(unix)]
        let expected = [
            "system.reg",
            "user.reg",
            "drive_c/windows/system32",
            "dosdevices/c:",
        ];
        #[cfg(not(unix))]
        let expected = ["system.reg", "user.reg", "drive_c/windows/system32"];
        for name in expected {
            assert!(missing.contains(&name), "missing {missing:?} lacks {name}");
        }
        assert_eq!(got.arch, None);
        assert_eq!(got.windows_version, None);
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn proof22_garbage_or_truncated_registry_is_not_initialized() {
        let home = fixture_dir("prefix-garbage-reg");
        for (tag, system, user) in [
            ("garbage", "hello\n", "not a registry\n"),
            ("truncated", "WINE REG", "WINE REGISTRY Vers"),
            ("binary", "\u{0}\u{1}\u{2}reg", "WINE REGISTRYjunk\n"),
        ] {
            let root = home.join(tag);
            make_wine_prefix(&root, true);
            std::fs::write(root.join("system.reg"), system).unwrap();
            std::fs::write(root.join("user.reg"), user).unwrap();
            let got = inspect_prefix(&root);
            let missing = partial_missing(&got);
            assert!(missing.contains(&"system.reg"), "{tag}: {missing:?}");
            assert!(missing.contains(&"user.reg"), "{tag}: {missing:?}");
            assert!(
                got.warnings
                    .iter()
                    .any(|w| w.contains("system.reg") && w.contains("WINE REGISTRY")),
                "{tag}: {:?}",
                got.warnings
            );
        }
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn proof22_drive_c_without_windows_tree_is_not_initialized() {
        let home = fixture_dir("prefix-no-windows");
        // drive_c with game files but no windows/ at all.
        let root = home.join("games-only");
        make_wine_prefix(&root, true);
        std::fs::remove_dir_all(root.join("drive_c/windows")).unwrap();
        std::fs::create_dir_all(root.join("drive_c/Games")).unwrap();
        let got = inspect_prefix(&root);
        assert!(partial_missing(&got).contains(&"drive_c/windows/system32"));
        assert_eq!(got.arch, None);
        // windows/ present but neither system32 nor syswow64.
        let root = home.join("windows-empty");
        make_wine_prefix(&root, true);
        std::fs::remove_dir_all(root.join("drive_c/windows/system32")).unwrap();
        std::fs::remove_dir_all(root.join("drive_c/windows/syswow64")).unwrap();
        let got = inspect_prefix(&root);
        assert!(partial_missing(&got).contains(&"drive_c/windows/system32"));
        let _ = std::fs::remove_dir_all(&home);
    }

    #[cfg(unix)]
    #[test]
    fn proof22_c_drive_missing_or_misdirected_is_not_initialized() {
        let home = fixture_dir("prefix-c-drive");
        #[cfg_attr(target_os = "macos", allow(unused_mut))]
        let mut cases: Vec<(&str, Box<dyn Fn(&Path)>)> = vec![
            (
                "missing",
                Box::new(|root: &Path| {
                    std::fs::remove_file(root.join("dosdevices/c:")).unwrap();
                }),
            ),
            (
                "regular-file",
                Box::new(|root: &Path| {
                    std::fs::remove_file(root.join("dosdevices/c:")).unwrap();
                    std::fs::write(root.join("dosdevices/c:"), "not a link").unwrap();
                }),
            ),
            (
                "root",
                Box::new(|root: &Path| {
                    std::fs::remove_file(root.join("dosdevices/c:")).unwrap();
                    std::os::unix::fs::symlink("/", root.join("dosdevices/c:")).unwrap();
                }),
            ),
            (
                "dosdevices",
                Box::new(|root: &Path| {
                    std::fs::remove_file(root.join("dosdevices/c:")).unwrap();
                    std::os::unix::fs::symlink("../dosdevices", root.join("dosdevices/c:"))
                        .unwrap();
                }),
            ),
        ];
        // Case-variant duplicate drive: only constructible on
        // a case-sensitive filesystem. Default APFS is
        // case-insensitive, so `C:` already exists as `c:`
        // there and the duplicate cannot occur either.
        #[cfg(not(target_os = "macos"))]
        cases.push((
            "duplicate-case",
            Box::new(|root: &Path| {
                std::os::unix::fs::symlink("/etc", root.join("dosdevices/C:")).unwrap();
            }),
        ));
        for (tag, mutate) in cases {
            let root = home.join(tag);
            make_wine_prefix(&root, true);
            mutate(&root);
            let got = inspect_prefix(&root);
            assert!(
                partial_missing(&got).contains(&"dosdevices/c:"),
                "{tag}: {:?}",
                got.health
            );
        }
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn proof22_proton_version_evidence_required() {
        let home = fixture_dir("prefix-proton-version");
        for (tag, version) in [
            ("missing", None),
            ("empty", Some("")),
            ("garbage", Some("garbage\n")),
            ("multiline", Some("9.0\ninjected=1\n")),
            ("spaces", Some("9.0 beta\n")),
        ] {
            let root = home.join(tag);
            make_wine_prefix(&root.join("pfx"), true);
            if let Some(v) = version {
                std::fs::write(root.join("version"), v).unwrap();
            }
            let got = inspect_prefix(&root);
            assert_eq!(got.kind, Some(PrefixKind::ProtonCompatData), "{tag}");
            assert!(
                partial_missing(&got).contains(&"version"),
                "{tag}: {:?}",
                got.health
            );
            assert_eq!(got.proton_version, None, "{tag}");
        }
        // A symlinked version file is not evidence either.
        #[cfg(unix)]
        {
            let root = home.join("symlinked");
            make_wine_prefix(&root.join("pfx"), true);
            let elsewhere = home.join("elsewhere-version");
            std::fs::write(&elsewhere, "9.0-4\n").unwrap();
            std::os::unix::fs::symlink(&elsewhere, root.join("version")).unwrap();
            let got = inspect_prefix(&root);
            assert!(partial_missing(&got).contains(&"version"), "{got:?}");
            assert_eq!(got.proton_version, None);
        }
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn proof22_windows_version_value_is_strict() {
        let reg = |value_line: &str| {
            format!("WINE REGISTRY Version 2\n\n[Software\\\\Wine]\n{value_line}\n")
        };
        assert_eq!(
            parse_wine_windows_version(&reg("\"Version\"=\"win10\"")).as_deref(),
            Some("win10")
        );
        // Case-variant values are not what Wine writes (proof145).
        assert_eq!(
            parse_wine_windows_version(&reg("\"Version\"=\"WIN10\"")),
            None
        );
        for bad in [
            "\"Version\"=\"win10\"junk",
            "\"Version\"=\"win9999\"",
            "\"Version\"=\"win 10\"",
            "\"Version\"='win10'",
            "\"Version\"=win10",
            "\"Version\"=\"\"",
        ] {
            assert_eq!(parse_wine_windows_version(&reg(bad)), None, "{bad}");
        }
        let huge = format!("\"Version\"=\"{}\"", "w".repeat(8192));
        assert_eq!(parse_wine_windows_version(&reg(&huge)), None);
        // Duplicate keys in the section are ambiguous evidence.
        let dup = reg("\"Version\"=\"win10\"\n\"Version\"=\"win7\"");
        assert_eq!(parse_wine_windows_version(&dup), None);
        // Hostile multibyte lines must not panic the parser.
        let evil = reg("\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\n\"Version\"=\"win10\"");
        assert_eq!(parse_wine_windows_version(&evil).as_deref(), Some("win10"));
    }

    #[cfg(unix)]
    #[test]
    fn proof22_hostile_drive_mappings_warn() {
        let home = fixture_dir("prefix-hostile-drives");
        let root = home.join("pfx");
        make_wine_prefix(&root, true);
        // Any drive mapped to / exposes the whole host fs, not
        // just z:.
        std::os::unix::fs::symlink("/", root.join("dosdevices/d:")).unwrap();
        // Case-variant duplicate of an existing letter
        // (not constructible on case-insensitive APFS).
        #[cfg(not(target_os = "macos"))]
        std::os::unix::fs::symlink("/etc", root.join("dosdevices/D:")).unwrap();
        // A non-symlink drive entry is ignored by Wine; say so.
        std::fs::write(root.join("dosdevices/e:"), "not a link").unwrap();
        let got = inspect_prefix(&root);
        assert!(
            got.warnings
                .iter()
                .any(|w| w.contains("drive d:") && w.contains("whole host")),
            "{:?}",
            got.warnings
        );
        #[cfg(not(target_os = "macos"))]
        assert!(
            got.warnings.iter().any(|w| w.contains("duplicate")),
            "{:?}",
            got.warnings
        );
        assert!(
            got.warnings
                .iter()
                .any(|w| w.contains("e:") && w.contains("not a symlink")),
            "{:?}",
            got.warnings
        );
        let _ = std::fs::remove_dir_all(&home);
    }

    #[cfg(unix)]
    #[test]
    fn proof22_world_writable_markers_warn() {
        use std::os::unix::fs::PermissionsExt;
        let home = fixture_dir("prefix-world-writable");
        let root = home.join("pfx");
        make_wine_prefix(&root, true);
        std::fs::set_permissions(
            root.join("system.reg"),
            std::fs::Permissions::from_mode(0o666),
        )
        .unwrap();
        std::fs::set_permissions(root.join("drive_c"), std::fs::Permissions::from_mode(0o777))
            .unwrap();
        let got = inspect_prefix(&root);
        for name in ["system.reg", "drive_c"] {
            assert!(
                got.warnings
                    .iter()
                    .any(|w| w.contains(name) && w.contains("world-writable")),
                "{name}: {:?}",
                got.warnings
            );
        }
        let _ = std::fs::remove_dir_all(&home);
    }
}

#[cfg(all(test, unix))]
mod proof23_tests {
    use super::*;
    use crate::detection::testutil::fixture_dir;

    #[test]
    fn proof23_dosdevices_listing_truncation_is_not_initialized() {
        // Seeded: the dosdevices scan capped at 4096 entries in
        // raw readdir order and silently treated the truncated
        // listing as complete evidence, so a duplicate C: (or
        // root drive) past the cap was invisible and the prefix
        // still reported Initialized.
        let home = fixture_dir("prefix-proof23-dosdevices-cap");
        let root = home.join("pfx");
        std::fs::create_dir_all(root.join("drive_c/windows/system32")).unwrap();
        std::fs::create_dir_all(root.join("drive_c/windows/syswow64")).unwrap();
        std::fs::write(root.join("system.reg"), "WINE REGISTRY\n").unwrap();
        std::fs::write(root.join("user.reg"), "WINE REGISTRY\n").unwrap();
        std::fs::create_dir_all(root.join("dosdevices")).unwrap();
        std::os::unix::fs::symlink("../drive_c", root.join("dosdevices/c:")).unwrap();
        // Duplicate-case drive past the cap is the seeded
        // hazard, but it is only constructible on a
        // case-sensitive filesystem: default APFS is
        // case-insensitive, so creating `C:` beside `c:`
        // fails AlreadyExists there (and the duplicate
        // cannot occur either), same as proof22. The
        // truncation proof below does not depend on it.
        #[cfg(not(target_os = "macos"))]
        std::os::unix::fs::symlink("/etc", root.join("dosdevices/C:")).unwrap();
        // Junk entries push the listing past the scan cap
        // (4096 junk + c: alone exceeds it, with or without
        // the duplicate); the duplicate may or may not be
        // seen, but the listing is provably incomplete
        // either way, so the truncation warning and the
        // not-Initialized verdict must hold on macOS too.
        for n in 0..4096 {
            std::fs::write(root.join(format!("dosdevices/junk-{n:04}")), "").unwrap();
        }
        let got = inspect_prefix(&root);
        assert_ne!(got.health, PrefixHealth::Initialized, "{got:?}");
        assert!(
            got.warnings.iter().any(|w| w.contains("truncat")),
            "{:?}",
            got.warnings
        );
        let _ = std::fs::remove_dir_all(&home);
    }
    #[test]
    fn proof31_unknown_escape_skips_not_rewrites_path_or_id() {
        let text = "P\tpfx\\q1\tName\t/home/u/pfx\twine\twin64\t-\t7\t-\n\
                    P\tpfx-2\tName\t/home/u/bad\\qpfx\twine\twin64\t-\t7\t-\n\
                    P\tpfx-3\tName\t/home/u/good\twine\twin64\t-\t7\t-\n";
        let (reg, skipped) = PrefixRegistry::parse(text);
        assert_eq!(skipped, 2, "{:?}", reg.prefixes());
        assert_eq!(reg.prefixes().len(), 1);
        assert_eq!(reg.prefixes()[0].id, "pfx-3");
    }
}

#[cfg(test)]
mod proof145_tests {
    use super::*;
    #[test]
    fn proof145_proton_and_wine_version_exact() {
        for bad in [
            " 9.0-4\n",
            "9.0-4 \n",
            "9.0-4\r\n",
            "9.0-4\n\n",
            "\n9.0-4\n",
            "\u{a0}9.0-4\n",
            "9.0-4\u{a0}\n",
        ] {
            assert_eq!(valid_proton_version(bad), None, "{bad:?}");
        }
        assert_eq!(valid_proton_version("9.0-4\n").as_deref(), Some("9.0-4"));
        assert_eq!(valid_proton_version("9.0-4").as_deref(), Some("9.0-4"));
        let reg = |body: &str| format!("WINE REGISTRY Version 2\n\n{body}");
        for bad in [
            "[Software\\\\Wine]\n\"Version\"=\"WIN10\"\n",
            "[software\\\\wine]\n\"Version\"=\"win10\"\n",
            " [Software\\\\Wine]\n\"Version\"=\"win10\"\n",
            "[Software\\\\Wine] \n\"Version\"=\"win10\"\n",
            "[Software\\\\Wine]\n \"Version\"=\"win10\"\n",
            "[Software\\\\Wine]\n\"version\"=\"win10\"\n",
            "[Software\\\\Wine]\n\"Version\" =\"win10\"\n",
            "[Software\\\\Wine]\n\"Version\"= \"win10\"\n",
            "[Software\\\\Wine]\n\"Version\"=\"win10\" \n",
            "[Software\\\\Wine]\r\n\"Version\"=\"win10\"\r\n",
            "[Software\\\\Wine]\n\"Version\"=\"win10\"\n[Software\\\\Wine]\n",
            "[Software\\\\Wine]\n\"Version\"=\"win10\"\n[Software\\\\Wine]\n\"Version\"=\"win7\"\n",
        ] {
            assert_eq!(parse_wine_windows_version(&reg(bad)), None, "{bad:?}");
        }
        assert_eq!(
            parse_wine_windows_version(&reg("[Software\\\\Wine]\n\"Version\"=\"win10\"\n"))
                .as_deref(),
            Some("win10")
        );
    }
}
