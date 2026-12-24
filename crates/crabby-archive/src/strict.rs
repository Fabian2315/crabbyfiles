//! Strict structural audit (Archive chunk-4): a second,
//! independent reading of an archive's *declared structure*
//! whose only job is to refuse false confidence.
//!
//! The listing path answers "entries or an error". That leaves
//! a class of hostile shapes that list cleanly and lie: a ZIP
//! whose EOCD count disagrees with its central directory, a
//! local header that does not match its directory entry, a tar
//! with entries appended after the end-of-archive marker, pax
//! records whose length fields do not parse, an ar member
//! table that runs past EOF, names that collide only after
//! Windows strips trailing dots/spaces, declared sizes whose
//! sum overflows `u64`. This module walks those structures
//! itself, bounded, and reports [`Finding`]s.
//!
//! Honesty contract: an audit with no findings means "no
//! problem was found in the structure actually examined" —
//! never "safe", "ready", or "verified". Entry *contents* are
//! not decoded here (CRC/integrity is `test_integrity`'s job),
//! every format the app can list is walked through that same
//! listing builder as well as its structural walk (a bare
//! signature prefix is a refusal, never a clean audit), and
//! every walk that hits its cap says so via `scan_capped`
//! instead of silently reporting a prefix as the whole.

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::analysis::{
    destination_fold, destination_key, is_payload_root, unsafe_entry_name, windows_hostile_name,
};
use crate::{classify_link_target, ratio_budget_refuses, ArchiveDoc, CreateItem, EntryView};

/// Cap on entries/headers examined by any audit walk. Matches
/// the listing cap; hitting it sets `scan_capped`.
pub const MAX_AUDIT_ENTRIES: usize = 100_000;
/// Cap on findings retained; further findings set
/// `findings_truncated` rather than allocating without bound
/// on an archive crafted to produce millions of them.
pub const MAX_FINDINGS: usize = 256;
/// Longest entry name (bytes) extraction targets accept
/// without complaint; longer names are flagged, not truncated.
pub const MAX_ENTRY_NAME_BYTES: usize = 4096;
/// Longest single path component (bytes) common filesystems
/// accept (ext4/NTFS/APFS all cap at 255).
pub const MAX_COMPONENT_BYTES: usize = 255;
/// Deepest entry path (components) considered ordinary;
/// deeper is flagged as a nesting-bomb shape.
pub const MAX_ENTRY_DEPTH: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    /// A fact worth surfacing (encryption present, contents
    /// not examined); not by itself a reason to refuse.
    Info,
    /// The archive is malformed or will misbehave somewhere
    /// (collisions, appended data, unknown methods).
    Warning,
    /// Extraction/conversion must refuse this shape
    /// (traversal names, escaping links, forged structure).
    Refusal,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    pub severity: Severity,
    /// Stable machine-readable code, e.g. `"zip.count-mismatch"`.
    pub code: &'static str,
    pub message: String,
}

impl Finding {
    fn new(severity: Severity, code: &'static str, message: String) -> Self {
        Self {
            severity,
            code,
            message,
        }
    }
}

/// Bounded finding sink shared by every audit walk.
#[derive(Default)]
struct Findings {
    list: Vec<Finding>,
    truncated: bool,
}

impl Findings {
    fn push(&mut self, severity: Severity, code: &'static str, message: String) {
        if self.list.len() >= MAX_FINDINGS {
            self.truncated = true;
            // A refusal must never be crowded out by an
            // info/warning flood (6000 hardlink infos hid
            // the aggregate refusal): evict the last
            // lower-severity finding instead.
            let evict = match severity {
                Severity::Refusal => self
                    .list
                    .iter()
                    .rposition(|f| f.severity == Severity::Info)
                    .or_else(|| {
                        self.list
                            .iter()
                            .rposition(|f| f.severity == Severity::Warning)
                    }),
                Severity::Warning => self.list.iter().rposition(|f| f.severity == Severity::Info),
                Severity::Info => None,
            };
            match evict {
                Some(at) => {
                    self.list.remove(at);
                }
                None => return,
            }
        }
        // Messages embed archive-controlled names: one
        // finding is one bounded line, however long the name
        // (256 findings x 100k-char names was a flood).
        self.list.push(Finding::new(
            severity,
            code,
            crate::sanitize_metadata_line(&message),
        ));
    }
    fn refusal(&mut self, code: &'static str, message: String) {
        self.push(Severity::Refusal, code, message);
    }
    fn warning(&mut self, code: &'static str, message: String) {
        self.push(Severity::Warning, code, message);
    }
    fn info(&mut self, code: &'static str, message: String) {
        self.push(Severity::Info, code, message);
    }
}

// ------------------------------------------------------------ names

/// Classification of one entry name for extraction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NameClass {
    Safe,
    /// Traversal/absolute/control-byte shape: refuse everywhere.
    Unsafe(&'static str),
    /// Extractable on Unix, broken or colliding on Windows.
    WindowsHostile(&'static str),
}

/// Classify an entry name more strictly than the listing
/// health check: bidi/zero-width format controls (which make
/// `evil\u{202e}txt.exe` render as a different name), over-long
/// names/components, and excessive depth are all named.
pub fn classify_entry_name(name: &str) -> NameClass {
    if name.is_empty() {
        return NameClass::Unsafe("empty name");
    }
    if name.len() > MAX_ENTRY_NAME_BYTES {
        return NameClass::Unsafe("name over 4096 bytes");
    }
    if name.chars().any(|c| {
        crate::is_invisible_format(c) // BOM / zero-width no-break space
    }) {
        return NameClass::Unsafe("bidi/zero-width format control in name");
    }
    if unsafe_entry_name(name) {
        return NameClass::Unsafe("absolute, drive-letter, control-byte, or .. name");
    }
    // Backslash separators and interior spelling noise
    // (`a//b`, `a/./b`) are refused by health/preflight;
    // the classifier called the same names Safe. The
    // leading `./` payload-root spelling stays exempt.
    if windows_hostile_name(name.trim_end_matches('/')) {
        return NameClass::WindowsHostile(
            "reserved device name, trailing dot/space, or illegal character",
        );
    }
    let mut rest = name;
    while let Some(stripped) = rest.strip_prefix("./") {
        rest = stripped;
    }
    // A trailing dot component (`a/./`) is judged by
    // the dot-component rule below (dir-exempt), not as
    // interior spelling noise.
    let mut interior = rest;
    while let Some(stripped) = interior
        .strip_suffix("/./")
        .or_else(|| interior.strip_suffix("/."))
    {
        interior = stripped;
    }
    if name.contains('\\') || interior.contains("//") || interior.contains("/./") {
        return NameClass::Unsafe("backslash separator or spelling-noise component");
    }
    // Fullwidth separator/dot/colon spellings normalize
    // to a different destination in other toolchains.
    if name
        .chars()
        .any(|c| matches!(c, '\u{ff0f}' | '\u{ff3c}' | '\u{ff0e}' | '\u{ff1a}'))
    {
        return NameClass::WindowsHostile("fullwidth separator/dot/colon spelling");
    }
    // Root spellings: `./` is the payload-root directory
    // entry real RPM/DEB packages carry; a bare `.` (or
    // `./` naming a file, which callers judge by kind) has
    // no destination component at all.
    if destination_key(name).is_empty() {
        return if name.ends_with('/') && !name.contains('\\') {
            NameClass::Safe
        } else {
            NameClass::Unsafe("name has no destination component")
        };
    }
    // Folder-shaped spellings (`a/.`, `a/./.`): the final
    // component is `.`, so the destination kind is
    // ambiguous exactly as health/create judge it.
    if name
        .trim_end_matches('/')
        .rsplit(['/', '\\'])
        .next()
        .is_some_and(|last| last == ".")
    {
        return NameClass::Unsafe("name ends in a dot component");
    }
    let mut depth = 0usize;
    let mut component_too_long = false;
    for comp in name
        .trim_end_matches('/')
        .split(['/', '\\'])
        .filter(|c| !c.is_empty() && *c != ".")
    {
        depth += 1;
        component_too_long |= comp.len() > MAX_COMPONENT_BYTES;
    }
    if depth > MAX_ENTRY_DEPTH {
        return NameClass::Unsafe("path nested deeper than 64 components");
    }
    if component_too_long {
        return NameClass::WindowsHostile("path component over 255 bytes");
    }
    if windows_hostile_name(name.trim_end_matches('/')) {
        return NameClass::WindowsHostile(
            "reserved device name, trailing dot/space, or illegal character",
        );
    }
    NameClass::Safe
}

/// Name class judged with the entry kind: a directory
/// entry spelled `a/./` denotes folder `a` unambiguously
/// (health/create judge it so); the name-only classifier
/// calls the dot component unsafe because a *file* so
/// named has an ambiguous destination kind.
fn classify_for_kind(name: &str, is_dir: bool) -> NameClass {
    match classify_entry_name(name) {
        NameClass::Unsafe("name ends in a dot component")
            if is_dir && !destination_key(name).is_empty() =>
        {
            NameClass::Safe
        }
        other => other,
    }
}

/// The name as Windows effectively sees it: case-folded, with
/// trailing dots/spaces stripped from every component and
/// backslashes unified. Two names with the same fold are one
/// file on Windows (and collide on default macOS volumes).
pub fn windows_fold(name: &str) -> String {
    // One shared fold with health/preflight/extraction
    // (analysis::destination_fold): case, trailing
    // dots/spaces, spelling noise, and Latin NFC/NFD
    // normalization all fold together.
    destination_fold(name)
}

/// Whether two entry names denote the same destination on a
/// case-insensitive, dot/space-stripping filesystem.
pub fn names_collide_windows(a: &str, b: &str) -> bool {
    a != b && windows_fold(a) == windows_fold(b)
}

/// One group of names colliding under [`windows_fold`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CollisionGroup {
    pub folded: String,
    pub names: Vec<String>,
}

/// All Windows-fold collision groups in `names`, in
/// O(n log n): exact duplicates are *not* collisions here
/// (they are duplicates, reported separately by callers).
pub fn find_name_collisions<'a>(names: impl IntoIterator<Item = &'a str>) -> Vec<CollisionGroup> {
    let mut groups: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut seen: HashSet<&str> = HashSet::new();
    for name in names {
        // Exact repeats are duplicates, not collisions:
        // folding/cloning a 4 KB name per repeat was the
        // deep-name quadratic. The repeat key is the raw
        // spelling: trimming the slash first made `a` and
        // `a/` (one destination, two spellings) vanish
        // instead of colliding.
        if !seen.insert(name) {
            continue;
        }
        let fold = windows_fold(name.trim_end_matches('/'));
        groups.entry(fold).or_default().push(name.to_string());
    }
    groups
        .into_iter()
        .filter(|(_, names)| names.len() > 1)
        .map(|(folded, names)| CollisionGroup { folded, names })
        .collect()
}

/// File-is-parent destinations among `(name, is_dir)` rows,
/// judged on the Windows fold like the destination audit:
/// standalone format audits walked `a` + `a/b.txt` clean
/// while extraction cannot create both. Bounded ancestor
/// hashing: over-long names are already refusal-bound.
fn file_is_parent_names<'a>(rows: impl IntoIterator<Item = (&'a str, bool)>) -> Vec<String> {
    let rows: Vec<(&str, bool)> = rows.into_iter().collect();
    let file_folds: HashSet<String> = rows
        .iter()
        .filter(|(_, is_dir)| !is_dir)
        .map(|(name, _)| windows_fold(name))
        .collect();
    let mut out: Vec<String> = Vec::new();
    let mut reported: HashSet<String> = HashSet::new();
    for (name, _) in &rows {
        if name.len() > MAX_ENTRY_NAME_BYTES {
            continue;
        }
        let fold = windows_fold(name);
        if fold.matches('/').count() > MAX_ENTRY_DEPTH {
            continue; // depth alone is already refusal-bound
        }
        let mut ancestor = fold.as_str();
        while let Some((parent, _)) = ancestor.rsplit_once('/') {
            if file_folds.contains(parent) && reported.insert(parent.to_string()) {
                out.push(parent.to_string());
            }
            ancestor = parent;
        }
    }
    out
}

// ------------------------------------------------------------ totals

/// Declared-size accounting that cannot lie by wrapping.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeclaredTotals {
    pub entries: usize,
    pub files: usize,
    pub directories: usize,
    /// `None` when the declared sizes overflow `u64` — the
    /// listing is forged, and no total may be quoted for it.
    pub total_unpacked: Option<u64>,
    pub total_packed_known: Option<u64>,
    pub packed_unknown: usize,
    /// Entries the shared bomb budget refuses on ratio alone.
    pub extreme_ratio: usize,
    /// Largest declared file size, if any file exists.
    pub largest: Option<u64>,
    /// Directory entries declaring data bytes (dropped by
    /// every extraction/conversion surface).
    pub dirs_with_data: usize,
    /// Link/special entries: counted here, never as files
    /// or file bytes (declared totals describe regular
    /// files, as the listing summary judges).
    pub refused: usize,
}

pub fn declared_totals(entries: &[EntryView]) -> DeclaredTotals {
    let mut t = DeclaredTotals {
        entries: entries.len(),
        total_unpacked: Some(0),
        total_packed_known: Some(0),
        ..Default::default()
    };
    for e in entries {
        if e.is_dir {
            t.directories += 1;
            if e.dir_carries_payload() {
                t.dirs_with_data += 1;
            }
            continue;
        }
        if e.is_refused_kind() {
            t.refused += 1;
            continue;
        }
        t.files += 1;
        t.total_unpacked = t.total_unpacked.and_then(|acc| acc.checked_add(e.size));
        match e.packed_size {
            Some(p) => {
                t.total_packed_known = t.total_packed_known.and_then(|acc| acc.checked_add(p));
            }
            None => t.packed_unknown += 1,
        }
        if ratio_budget_refuses(e.size, e.packed_size) {
            t.extreme_ratio += 1;
        }
        t.largest = Some(t.largest.map_or(e.size, |m: u64| m.max(e.size)));
    }
    t
}

// ------------------------------------------------------ destinations

/// Shape audit of a listing as extraction destinations.
/// `is_shape_clean` speaks only about names/kinds/totals —
/// contents, CRCs, and the destination filesystem are other
/// checks, and this type never claims them.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct DestinationAudit {
    pub findings: Vec<Finding>,
    pub findings_truncated: bool,
    pub duplicate_names: Vec<String>,
    pub collisions: Vec<CollisionGroup>,
    pub file_is_parent: Vec<String>,
    pub totals: DeclaredTotals,
}

impl DestinationAudit {
    pub fn is_shape_clean(&self) -> bool {
        // A default/forged audit examined nothing: empty
        // is not clean, and neither is one whose totals do
        // not describe a listing or whose duplicate /
        // collision lists contradict a clean verdict.
        // Truncated findings are unexamined evidence,
        // overflowed totals describe no listing, and
        // data-carrying folders / extreme ratios are
        // not a clean shape however the findings read.
        self.totals.entries > 0
            && self
                .totals
                .files
                .checked_add(self.totals.directories)
                .and_then(|n| n.checked_add(self.totals.refused))
                .is_some_and(|n| n == self.totals.entries)
            && self.totals.refused == 0
            && self.totals.largest.is_none_or(|largest| {
                self.totals.total_unpacked.is_some_and(|total| {
                    (total == 0) == (largest == 0)
                        && (self.totals.files != 1 || largest == total)
                })
            })
            && (self.totals.packed_unknown < self.totals.files
                || self.totals.total_packed_known == Some(0))
            && self.totals.total_unpacked.is_some()
            && self.totals.total_packed_known.is_some()
            && self.totals.entries <= MAX_AUDIT_ENTRIES
            && self.totals.packed_unknown <= self.totals.files
            && self.totals.dirs_with_data <= self.totals.directories
            && self.totals.extreme_ratio <= self.totals.files
            && self
                .totals
                .largest
                .is_none_or(|largest| self.totals.total_unpacked.is_some_and(|t| largest <= t))
            && (self.totals.files > 0 || self.totals.largest.is_none())
            // No files, no bytes: folder-only totals with
            // declared unpacked/packed bytes describe no
            // listing a real audit produced.
            && (self.totals.files > 0
                || (self.totals.total_unpacked == Some(0)
                    && self.totals.total_packed_known == Some(0)))
            && self.totals.dirs_with_data == 0
            && self.totals.extreme_ratio == 0
            && !self.findings_truncated
            && self.duplicate_names.is_empty()
            && self.collisions.is_empty()
            && self.file_is_parent.is_empty()
            && self.findings.iter().all(|f| f.severity == Severity::Info)
    }
    pub fn refusals(&self) -> usize {
        self.findings
            .iter()
            .filter(|f| f.severity == Severity::Refusal)
            .count()
    }
}

pub fn audit_destinations(entries: &[EntryView]) -> DestinationAudit {
    let mut f = Findings::default();
    // Duplicate directory entries (routine tar shape)
    // dedupe in health/convert/edit; agree here. A file
    // sharing the name still duplicates.
    let mut exact: HashMap<&str, (usize, bool)> = HashMap::new();
    for e in entries {
        let slot = exact
            .entry(e.name.trim_end_matches('/'))
            .or_insert((0, true));
        slot.0 += 1;
        slot.1 = slot.1 && e.is_dir && !e.dir_carries_payload();
    }
    let mut duplicate_names: Vec<String> = exact
        .iter()
        .filter(|(_, (n, all_dirs))| *n > 1 && !all_dirs)
        .map(|(name, _)| name.to_string())
        .collect();
    duplicate_names.sort();
    let mut lists_truncated = false;
    if duplicate_names.len() > crate::analysis::MAX_HEALTH_LIST {
        duplicate_names.truncate(crate::analysis::MAX_HEALTH_LIST);
        lists_truncated = true;
    }
    for name in &duplicate_names {
        f.refusal(
            "dest.duplicate",
            format!("duplicate destination {name:?}: one entry would replace another"),
        );
    }
    // Spelling variants of one payload-free folder
    // (`a/` + `a/./`) dedupe like exact duplicate dirs,
    // as health judges them; a file or differently-cased
    // folder in the group still collides.
    let collisions: Vec<CollisionGroup> =
        find_name_collisions(entries.iter().map(|e| e.name.as_str()))
            .into_iter()
            .filter(|group| {
                let key0 = destination_key(&group.names[0]);
                !(group.names.iter().all(|name| destination_key(name) == key0)
                    && group.names.iter().all(|name| {
                        exact
                            .get(name.trim_end_matches('/'))
                            .is_some_and(|(_, all_dirs)| *all_dirs)
                    }))
            })
            .collect();
    let mut collisions = collisions;
    for group in &mut collisions {
        if group.names.len() > crate::analysis::MAX_HEALTH_LIST {
            group.names.truncate(crate::analysis::MAX_HEALTH_LIST);
            lists_truncated = true;
        }
    }
    if collisions.len() > crate::analysis::MAX_HEALTH_LIST {
        collisions.truncate(crate::analysis::MAX_HEALTH_LIST);
        lists_truncated = true;
    }
    for group in &collisions {
        f.refusal(
            "dest.windows-collision",
            format!(
                "names collide on Windows/macOS filesystems: {}",
                group.names.join(" / ")
            ),
        );
    }
    // File-is-parent via ancestor set lookup (linear-ish),
    // judged on the Windows fold so `Docs` file + `docs/a`
    // is caught too.
    let file_folds: HashSet<String> = entries
        .iter()
        .filter(|e| !e.is_dir && !e.is_refused_kind())
        .map(|e| e.name.as_str())
        .collect::<HashSet<_>>()
        .into_iter()
        .map(windows_fold)
        .collect();
    let mut file_is_parent: Vec<String> = Vec::new();
    let mut reported: HashSet<String> = HashSet::new();
    for e in entries {
        // Names past the length cap are already
        // refusal-bound below; hashing every ancestor
        // prefix of a 100 KB name was quadratic.
        if e.name.len() > MAX_ENTRY_NAME_BYTES
            || e.name.bytes().filter(|&b| b == b'/' || b == b'\\').count() > MAX_ENTRY_DEPTH
        {
            continue; // depth alone is already refusal-bound
        }
        let fold = windows_fold(&e.name);
        let mut ancestor = fold.as_str();
        while let Some((parent, _)) = ancestor.rsplit_once('/') {
            if file_folds.contains(parent) && reported.insert(parent.to_string()) {
                if file_is_parent.len() < crate::analysis::MAX_HEALTH_LIST {
                    file_is_parent.push(parent.to_string());
                    f.refusal(
                        "dest.file-is-parent",
                        format!("{parent:?} is both a file and a parent directory"),
                    );
                } else {
                    lists_truncated = true;
                }
            }
            ancestor = parent;
        }
    }
    let mut class_cache: HashMap<(&str, bool), NameClass> = HashMap::new();
    for e in entries {
        // Root spellings judged by kind, as listing health
        // does: `.`/`./` as a directory is the payload root
        // (benign); as a file it has no destination at all.
        // classify_entry_name alone called file `./` Safe and
        // directory `.` Unsafe.
        if e.name.chars().all(|c| matches!(c, '.' | '/' | '\\')) {
            if !(e.is_dir && is_payload_root(&e.name)) {
                f.refusal(
                    "dest.unsafe-name",
                    format!(
                        "unsafe entry name {:?}: name has no destination component",
                        e.name
                    ),
                );
            }
        } else {
            match *class_cache
                .entry((e.name.as_str(), e.is_dir))
                .or_insert_with(|| classify_for_kind(&e.name, e.is_dir))
            {
                NameClass::Unsafe(why) => f.refusal(
                    "dest.unsafe-name",
                    format!("unsafe entry name {:?}: {why}", e.name),
                ),
                NameClass::WindowsHostile(why) => f.warning(
                    "dest.windows-hostile-name",
                    format!("Windows-hostile entry name {:?}: {why}", e.name),
                ),
                NameClass::Safe => {}
            }
        }
        if !e.is_dir
            && (e.name.ends_with('/')
                || e.name.ends_with('\\')
                || e.name
                    .rsplit(['/', '\\'])
                    .next()
                    .is_some_and(|last| last == "."))
        {
            f.refusal(
                "dest.folder-shaped-file",
                format!(
                    "file entry {:?} is named like a folder; its destination kind is ambiguous",
                    e.name
                ),
            );
        }
        if e.is_link || e.link_kind.is_some() || e.link_target.is_some() {
            match e.link_escape() {
                Some(crate::LinkEscape::Absolute) | Some(crate::LinkEscape::Escapes) => f.refusal(
                    "dest.escaping-link",
                    format!(
                        "link {:?} -> {:?} escapes the destination",
                        e.name,
                        e.link_target.as_deref().unwrap_or("")
                    ),
                ),
                _ => f.warning(
                    "dest.link",
                    format!("link entry {:?} (links are never extracted)", e.name),
                ),
            }
        }
        if let Some(kind) = e.special {
            f.warning(
                "dest.special",
                format!("special entry {:?} ({kind}; list only)", e.name),
            );
        }
        if e.split {
            f.warning(
                "dest.split-entry",
                format!("entry {:?} is split across volumes", e.name),
            );
        }
        if e.encryption == crate::Encryption::Yes {
            f.info(
                "dest.encrypted",
                format!("entry {:?} is password-protected", e.name),
            );
        }
        if matches!(e.encryption, crate::Encryption::Unknown(_)) {
            f.warning(
                "dest.unknown-encryption",
                format!(
                    "entry {:?} encryption state unknown; refusing to guess it is plain",
                    e.name
                ),
            );
        }
        if e.is_dir && e.dir_carries_payload() {
            f.refusal(
                "dest.dir-with-data",
                format!(
                    "directory entry {:?} carries data byte(s) extraction/conversion would drop (declared {}, packed {:?})",
                    e.name, e.size, e.packed_size
                ),
            );
        }
    }
    if entries.len() > MAX_AUDIT_ENTRIES {
        f.refusal(
            "dest.aggregate-entries",
            format!(
                "{} entries, over the {} entry budget",
                entries.len(),
                MAX_AUDIT_ENTRIES
            ),
        );
    }
    let totals = declared_totals(entries);
    if totals.total_unpacked.is_none() {
        f.refusal(
            "dest.size-overflow",
            "declared unpacked sizes overflow u64: the listing is forged".into(),
        );
    }
    if let Some(total) = totals.total_unpacked {
        let limits = crate::extraction_limits();
        if total > limits.max_total_bytes {
            f.refusal(
                "dest.aggregate-total",
                format!(
                    "declared unpacked total {total} bytes, over the {} extraction budget",
                    limits.max_total_bytes
                ),
            );
        } else if totals.packed_unknown == 0
            && totals
                .total_packed_known
                .is_some_and(|packed| ratio_budget_refuses(total, Some(packed)))
        {
            f.refusal(
                "dest.aggregate-ratio",
                "aggregate expansion over known packed sizes refuses the decompression-bomb ratio budget"
                    .into(),
            );
        }
    }
    if totals.extreme_ratio > 0 {
        f.refusal(
            "dest.extreme-ratio",
            format!(
                "{} entr{} refused by the decompression-bomb ratio budget",
                totals.extreme_ratio,
                if totals.extreme_ratio == 1 {
                    "y"
                } else {
                    "ies"
                }
            ),
        );
    }
    DestinationAudit {
        findings: f.list,
        findings_truncated: f.truncated || lists_truncated,
        duplicate_names,
        collisions,
        file_is_parent,
        totals,
    }
}

// ------------------------------------------------------------ create

/// Strict create-set validation beyond `preflight_create`:
/// the shared preflight problems plus directory-carried data,
/// over-long/deep names, and bidi controls. `is_ready` here
/// still only means the *names and shapes* are writable;
/// the writer re-checks everything before emitting bytes.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct CreateAudit {
    pub findings: Vec<Finding>,
    pub findings_truncated: bool,
    pub files: usize,
    pub directories: usize,
    pub total_bytes: Option<u64>,
}

impl CreateAudit {
    pub fn is_ready(&self) -> bool {
        // A default/forged audit examined nothing.
        // Truncated findings are unexamined evidence:
        // the dropped tail cannot be assumed info-only.
        !self.findings_truncated
            && self
                .files
                .checked_add(self.directories)
                .is_some_and(|n| n > 0 && n <= crate::MAX_CREATE_ITEMS)
            && self
                .total_bytes
                .is_some_and(|total| total <= crate::MAX_CREATE_BYTES)
            && (self.files > 0 || self.total_bytes == Some(0))
            && self.findings.iter().all(|f| f.severity == Severity::Info)
    }
}

pub fn audit_create_items(items: &[CreateItem]) -> CreateAudit {
    let mut f = Findings::default();
    let mut audit = CreateAudit {
        total_bytes: Some(0),
        ..Default::default()
    };
    if items.is_empty() {
        f.refusal("create.empty", "nothing to archive".into());
    }
    if items.len() > crate::MAX_CREATE_ITEMS {
        f.refusal(
            "create.too-many",
            format!("more than {} items", crate::MAX_CREATE_ITEMS),
        );
    }
    for problem in crate::preflight_create(items).problems {
        f.refusal("create.preflight", problem.to_string());
    }
    for (position, item) in items.iter().enumerate() {
        if position >= crate::MAX_CREATE_ITEMS {
            // Already refusal-bound by count; classifying an
            // unbounded caller slice is unbounded work.
            break;
        }
        if item.is_dir {
            audit.directories += 1;
            if !item.data.is_empty() {
                f.refusal(
                    "create.dir-with-data",
                    format!(
                        "folder {:?} carries {} byte(s) that would be dropped",
                        item.archive_name,
                        item.data.len()
                    ),
                );
            }
        } else {
            audit.files += 1;
            audit.total_bytes = audit
                .total_bytes
                .and_then(|acc| acc.checked_add(item.data.len() as u64));
        }
        // Payload-root directory spellings (`.`/`./`) are
        // benign here exactly as in the destination audit;
        // the writer canonicalizes them to `./`.
        let root_dir = item.is_dir && is_payload_root(&item.archive_name);
        match if root_dir {
            NameClass::Safe
        } else {
            classify_for_kind(&item.archive_name, item.is_dir)
        } {
            NameClass::Unsafe(why) => f.refusal(
                "create.unsafe-name",
                format!("unsafe entry name {:?}: {why}", item.archive_name),
            ),
            NameClass::WindowsHostile(why) => f.warning(
                "create.windows-hostile-name",
                format!("Windows-hostile entry name {:?}: {why}", item.archive_name),
            ),
            NameClass::Safe => {}
        }
    }
    if let Some(total) = audit.total_bytes {
        if total > crate::MAX_CREATE_BYTES {
            f.refusal(
                "create.too-large",
                format!(
                    "items total {total} bytes, over the {} in-memory create cap",
                    crate::MAX_CREATE_BYTES
                ),
            );
        }
    }
    audit.findings = f.list;
    audit.findings_truncated = f.truncated;
    audit
}

// ------------------------------------------------------------ helpers

fn u16le(d: &[u8], o: usize) -> Option<u16> {
    // Checked: offsets are attacker-declared and may sit
    // near usize::MAX, where `o + 2` overflowed (panic).
    d.get(o..o.checked_add(2)?)
        .map(|s| u16::from_le_bytes([s[0], s[1]]))
}
fn u32le(d: &[u8], o: usize) -> Option<u32> {
    d.get(o..o.checked_add(4)?)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}
fn u64le(d: &[u8], o: usize) -> Option<u64> {
    d.get(o..o.checked_add(8)?)
        .map(|s| u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
}

/// Bitwise CRC-32 (IEEE); audit inputs are headers, so no
/// table allocation is needed on hostile bytes.
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

// ------------------------------------------------------------ ZIP

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ZipAudit {
    pub findings: Vec<Finding>,
    pub findings_truncated: bool,
    /// Entries the EOCD/ZIP64 record declares (`None` when no
    /// readable directory record exists).
    pub declared_entries: Option<u64>,
    pub entries_walked: usize,
    pub encrypted_entries: usize,
    pub aes_entries: usize,
    pub duplicate_names: Vec<String>,
    pub scan_capped: bool,
    pub zip64: bool,
    pub multi_disk: bool,
}

/// Parse the ZIP64 extra field (0x0001) values in order:
/// uncompressed, compressed, local offset, disk — each present
/// only when its classic field is saturated.
fn zip64_extra(extra: &[u8], need: [bool; 4]) -> [Option<u64>; 4] {
    let mut out = [None; 4];
    let mut pos = 0usize;
    while pos + 4 <= extra.len() {
        let tag = u16le(extra, pos).unwrap_or(0);
        let len = u16le(extra, pos + 2).unwrap_or(0) as usize;
        let body = extra.get(pos + 4..pos + 4 + len);
        if tag == 0x0001 {
            if let Some(body) = body {
                let mut at = 0usize;
                for (i, wanted) in need.iter().enumerate() {
                    if *wanted {
                        out[i] = if i == 3 {
                            u32le(body, at).map(|v| v as u64)
                        } else {
                            u64le(body, at)
                        };
                        at += if i == 3 { 4 } else { 8 };
                    }
                }
            }
            return out;
        }
        pos += 4 + len;
    }
    out
}

/// Judge one header's extra field for the Info-ZIP Unicode
/// Path extra (0x7075), duplicate singleton extras, and the
/// internal shape of the timestamp/ownership extras readers
/// actually consume (UT 0x5455, NTFS 0x000a, Unicode
/// Comment 0x6375, Unix UID/GID 0x7875). Some extractors
/// prefer the Unicode-path twin over the header name, so a
/// twin naming a different destination is a checker/
/// extractor split; duplicate singleton extras are
/// first-wins vs last-wins splits; a UT/NTFS/unix body
/// whose declared subfields run past its length is read as
/// different metadata (or rejected) by different readers.
/// ZIP64/AES duplicates are judged by their own walks.
/// `comment_bytes` is the central comment the Unicode
/// Comment twin CRCs over (`None` for a local header,
/// which has no comment field to twin).
fn judge_extra_singletons(
    extra: &[u8],
    name_bytes: &[u8],
    comment_bytes: Option<&[u8]>,
    name: &str,
    where_: &str,
    f: &mut Findings,
) {
    const SINGLETONS: [u16; 31] = [
        0x5455, 0x000a, 0x7075, 0x6375, 0x7875, 0x7855, 0x756e, 0x000d, 0x5855, 0x2605, 0x554e,
        0x0017, 0x0014, 0x0015, 0x0016, 0x0019, 0x0021, 0x0022, 0x0023, 0x4453, 0x000f, 0x0018,
        0x0020, 0x2705, 0x2805, 0x0007, 0x0009, 0x0065, 0x0066, 0x4690, 0xa11e,
    ];
    // Set membership, not a linear scan per tag, and a
    // capped display name: formatting a 60 KB name into
    // every duplicate finding the cap discards was
    // amplification from a small archive.
    let mut seen: HashSet<u16> = HashSet::new();
    let mut name_end = name.len().min(128);
    while !name.is_char_boundary(name_end) {
        name_end -= 1;
    }
    let name = &name[..name_end];
    let mut at = 0usize;
    // Cross-extra identity: owner ids and mtimes claimed
    // by different extras in one header.
    let mut owner_uids: Vec<u64> = Vec::new();
    let mut owner_gids: Vec<u64> = Vec::new();
    let mut mtimes: Vec<i64> = Vec::new();
    while at + 4 <= extra.len() {
        let tag = u16le(extra, at).unwrap_or(0);
        let len = u16le(extra, at + 2).unwrap_or(0) as usize;
        if at + 4 + len > extra.len() {
            break;
        }
        let body = &extra[at + 4..at + 4 + len];
        if SINGLETONS.contains(&tag) {
            if seen.contains(&tag) {
                f.warning(
                    "zip.duplicate-extra",
                    format!(
                        "entry {name:?} {where_} extra field repeats singleton tag {tag:#06x}; readers split on first vs last"
                    ),
                );
            }
            seen.insert(tag);
        }
        match tag {
            0x5455 => {
                // UT: flags byte, then 4-byte times for each
                // set bit (mtime/atime/ctime). The central
                // copy carries only mtime; the local copy
                // carries every claimed time.
                let claimed = body.first().map(|b| b & 0x07).unwrap_or(0);
                let full = 1 + 4 * claimed.count_ones() as usize;
                // Central copies carry only mtime by spec,
                // but some writers copy the full local body;
                // either exact shape is readable, a body
                // shorter than its claimed mtime (or an
                // in-between length) is not.
                let shape_ok = if where_ == "central" {
                    body.len() == full || body.len() == if claimed & 0x01 != 0 { 5 } else { 1 }
                } else {
                    body.len() == full
                };
                if body.is_empty() || claimed == 0 || body[0] & !0x07 != 0 || !shape_ok {
                    f.refusal(
                        "zip.extra-malformed",
                        format!(
                            "entry {name:?} {where_} extended-timestamp extra does not carry the times its flags claim"
                        ),
                    );
                } else {
                    // Carried times past the signed-32-bit
                    // boundary wrap/clamp in readers storing
                    // them in time_t/i32 (as gzip MTIME).
                    let mut at = 1usize;
                    for bit in 0..3 {
                        if claimed & (1 << bit) != 0 {
                            if u32le(body, at).is_some_and(|t| t > i32::MAX as u32) {
                                f.warning(
                                    "zip.ut-time-range",
                                    format!(
                                        "entry {name:?} {where_} extended-timestamp extra carries a time past the signed 32-bit boundary; readers wrap or clamp it"
                                    ),
                                );
                                break;
                            }
                            at += 4;
                        }
                    }
                }
            }
            0x000a => {
                // NTFS: 4 reserved bytes, then tag/length
                // subfields tiling the rest (tag 1 = the
                // three FILETIMEs, exactly 24 bytes).
                let mut sub = 4usize;
                // Reserved bytes must be zero and subfield
                // tags are singletons: two FILETIME blocks
                // are a first-wins/last-wins reader split.
                let mut malformed =
                    body.len() <= 4 || body.get(..4).is_some_and(|r| r.iter().any(|b| *b != 0));
                let mut seen_sub: HashSet<u16> = HashSet::new();
                while !malformed && sub < body.len() {
                    let (Some(sub_tag), Some(sub_len)) = (u16le(body, sub), u16le(body, sub + 2))
                    else {
                        malformed = true;
                        break;
                    };
                    let sub_len = sub_len as usize;
                    // Tag 1 (the FILETIMEs) is the only
                    // defined NTFS subfield; an unknown tag
                    // or a body with no timestamp block is
                    // metadata readers split on.
                    if sub + 4 + sub_len > body.len()
                        || sub_tag != 1
                        || sub_len != 24
                        || !seen_sub.insert(sub_tag)
                    {
                        malformed = true;
                        break;
                    }
                    if sub_tag == 1 && sub_len == 24 {
                        // FILETIME range: past year 9999 the
                        // value clamps/wraps in readers that
                        // apply it (zero is unset).
                        const MAX_FILETIME: u64 = (253_402_300_799 + 11_644_473_600) * 10_000_000;
                        // Non-zero FILETIMEs before the
                        // Unix epoch (1601..1970) clamp/wrap
                        // to unset/negative in readers;
                        // all-zero is the unset spelling.
                        const UNIX_EPOCH_FILETIME: u64 = 11_644_473_600 * 10_000_000;
                        if (0..3).any(|i| {
                            u64le(body, sub + 4 + i * 8)
                                .is_some_and(|t| t != 0 && t < UNIX_EPOCH_FILETIME)
                        }) {
                            f.warning(
                                "zip.ntfs-filetime-range",
                                format!(
                                    "entry {name:?} {where_} NTFS extra FILETIME is before the Unix epoch; readers clamp or wrap it"
                                ),
                            );
                        }
                        for i in 0..3 {
                            if u64le(body, sub + 4 + i * 8).is_some_and(|t| t > MAX_FILETIME) {
                                f.warning(
                                    "zip.ntfs-filetime-range",
                                    format!(
                                        "entry {name:?} {where_} NTFS extra FILETIME is past year 9999; readers clamp or wrap it"
                                    ),
                                );
                                break;
                            }
                        }
                    }
                    sub += 4 + sub_len;
                }
                if malformed {
                    f.refusal(
                        "zip.extra-malformed",
                        format!(
                            "entry {name:?} {where_} NTFS extra subfields do not tile the body"
                        ),
                    );
                }
            }
            0x7875 => {
                // Unix UID/GID: version 1, then size-prefixed
                // uid and gid, exactly filling the body.
                let mut off = 1usize;
                let mut malformed = body.first() != Some(&1);
                for _ in 0..2 {
                    if malformed {
                        break;
                    }
                    match body.get(off) {
                        Some(&size)
                            if (1..=8).contains(&size) && off + 1 + size as usize <= body.len() =>
                        {
                            let bytes = &body[off + 1..off + 1 + size as usize];
                            let value = bytes
                                .iter()
                                .rev()
                                .fold(0u64, |acc, &b| (acc << 8) | b as u64);
                            // -1 sentinel and non-canonical
                            // leading-zero encodings are
                            // identity claims readers split on.
                            // Past the 16-bit owner range a
                            // truncating reader lands on a
                            // different (possibly privileged)
                            // owner, as in ar/cpio.
                            if value >= 65_535 || (size > 1 && bytes[size as usize - 1] == 0) {
                                malformed = true;
                                break;
                            }
                            off += 1 + size as usize;
                        }
                        _ => malformed = true,
                    }
                }
                if malformed || off != body.len() {
                    f.refusal(
                        "zip.extra-malformed",
                        format!("entry {name:?} {where_} Unix UID/GID extra is malformed"),
                    );
                }
            }
            0x6375 => {
                // Unicode Comment twin, judged like the
                // Unicode Path twin: shape, CRC over the
                // header comment, valid UTF-8.
                let valid_shape = body.len() >= 5 && body[0] == 1;
                if !valid_shape {
                    f.refusal(
                        "zip.unicode-comment-malformed",
                        format!("entry {name:?} {where_} Unicode-comment extra is malformed"),
                    );
                } else if comment_bytes.is_none() {
                    // A local header has no comment field for
                    // this twin to describe; readers that
                    // honour it see a comment no directory
                    // reader can check.
                    f.refusal(
                        "zip.unicode-comment-local",
                        format!(
                            "entry {name:?} {where_} Unicode-comment extra has no local comment to twin"
                        ),
                    );
                } else if comment_bytes.is_some_and(|c| u32le(body, 1) != Some(crc32(c))) {
                    f.refusal(
                        "zip.unicode-comment-mismatch",
                        format!(
                            "entry {name:?} {where_} Unicode-comment extra CRC does not match the header comment"
                        ),
                    );
                } else if std::str::from_utf8(&body[5..]).is_err() {
                    f.refusal(
                        "zip.unicode-comment-malformed",
                        format!("entry {name:?} {where_} Unicode-comment extra is not valid UTF-8"),
                    );
                } else if comment_bytes
                    .and_then(|c| std::str::from_utf8(c).ok())
                    .is_some_and(|comment| {
                        std::str::from_utf8(&body[5..]).is_ok_and(|twin| twin != comment)
                    })
                {
                    // Header comment already decodes as
                    // UTF-8: a twin naming different text
                    // is a comment split, CRC or not.
                    f.refusal(
                        "zip.unicode-comment-mismatch",
                        format!(
                            "entry {name:?} {where_} Unicode-comment extra text differs from the header comment"
                        ),
                    );
                } else if std::str::from_utf8(&body[5..]).is_ok_and(|twin| {
                    twin.chars()
                        .any(|c| c.is_control() || crate::is_invisible_format(c))
                }) {
                    // The twin is the text surfaces show:
                    // bidi/escape bytes there repaint it
                    // exactly as in a header comment.
                    f.refusal(
                        "zip.unicode-comment-control",
                        format!(
                            "entry {name:?} {where_} Unicode-comment extra contains control/format characters"
                        ),
                    );
                }
            }
            0x7855 => {
                // Old Unix UID/GID: exactly two 2-byte ids;
                // 0xffff is the -1 sentinel in either.
                if body.len() != 4
                    || u16le(body, 0) == Some(0xffff)
                    || u16le(body, 2) == Some(0xffff)
                {
                    f.refusal(
                        "zip.extra-malformed",
                        format!("entry {name:?} {where_} Unix UID/GID (0x7855) extra is malformed"),
                    );
                }
            }
            0x000d => {
                // Info-ZIP Unix: atime + mtime (8 bytes),
                // optionally uid + gid (12). Any other
                // length is a body readers split on, and
                // 0xffff uid/gid is the -1 sentinel.
                if !matches!(body.len(), 8 | 12)
                    || (body.len() == 12
                        && (u16le(body, 8) == Some(0xffff) || u16le(body, 10) == Some(0xffff)))
                {
                    f.refusal(
                        "zip.extra-malformed",
                        format!(
                            "entry {name:?} {where_} Unix (0x000d) extra is {} byte(s), not atime+mtime[+uid+gid]",
                            body.len()
                        ),
                    );
                } else if [0usize, 4]
                    .iter()
                    .any(|&at| u32le(body, at).is_some_and(|t| t > i32::MAX as u32))
                {
                    f.warning(
                        "zip.unix-time-range",
                        format!(
                            "entry {name:?} {where_} Unix (0x000d) extra carries a time past the signed 32-bit boundary; readers wrap or clamp it"
                        ),
                    );
                }
            }
            0x5855 => {
                // Info-ZIP Unix type-1 ("UX"): central is
                // exactly atime+mtime (8), local 8 or 12
                // (+uid/gid). Any other length is a body
                // readers split on.
                let shape_ok = (if where_ == "central" {
                    body.len() == 8
                } else {
                    matches!(body.len(), 8 | 12)
                }) && !(body.len() == 12
                    && (u16le(body, 8) == Some(0xffff) || u16le(body, 10) == Some(0xffff)));
                if !shape_ok {
                    f.refusal(
                        "zip.extra-malformed",
                        format!(
                            "entry {name:?} {where_} Unix type-1 (0x5855) extra is {} byte(s)",
                            body.len()
                        ),
                    );
                } else if [0usize, 4]
                    .iter()
                    .any(|&at| u32le(body, at).is_some_and(|t| t > i32::MAX as u32))
                {
                    f.warning(
                        "zip.unix-time-range",
                        format!(
                            "entry {name:?} {where_} Unix type-1 (0x5855) extra carries a time past the signed 32-bit boundary; readers wrap or clamp it"
                        ),
                    );
                }
            }
            0x756e => {
                // ASi Unix: CRC(4) + mode(2) + sizdev(4) +
                // uid(2) + gid(2) + link target, big-endian.
                // A symlink/special mode or escaping target
                // in the extra is a kind claim directory
                // readers ignore and ASi readers honour.
                if body.len() < 14 {
                    f.refusal(
                        "zip.extra-malformed",
                        format!(
                            "entry {name:?} {where_} ASi Unix (0x756e) extra is {} byte(s), not CRC+mode+sizdev+uid+gid[+target]",
                            body.len()
                        ),
                    );
                } else {
                    // Stored CRC over the rest: a forged CRC
                    // is ignored by ASi readers and honoured
                    // by others, a kind/identity split.
                    let stored_crc = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
                    if stored_crc != crc32(&body[4..]) {
                        f.refusal(
                            "zip.asi-crc",
                            format!(
                                "entry {name:?} {where_} ASi Unix extra CRC does not match its body; readers split on honouring it"
                            ),
                        );
                    }
                    let mode = u16::from_be_bytes([body[4], body[5]]) as u32;
                    // sizdev names a device; on any other
                    // kind it is forged identity metadata.
                    let sizdev = u32::from_be_bytes([body[6], body[7], body[8], body[9]]);
                    if sizdev != 0 && !matches!(mode & 0o170000, 0o020000 | 0o060000) {
                        f.warning(
                            "zip.asi-sizdev",
                            format!(
                                "entry {name:?} {where_} ASi Unix extra carries a device number on a non-device mode"
                            ),
                        );
                    }
                    if u16::from_be_bytes([body[10], body[11]]) == 0xffff
                        || u16::from_be_bytes([body[12], body[13]]) == 0xffff
                    {
                        f.refusal(
                            "zip.asi-sentinel-id",
                            format!(
                                "entry {name:?} {where_} ASi Unix extra carries uid/gid -1 sentinel"
                            ),
                        );
                    }
                    if std::str::from_utf8(&body[14..]).is_err() {
                        f.refusal(
                            "zip.asi-target-encoding",
                            format!(
                                "entry {name:?} {where_} ASi Unix extra link target is not valid UTF-8; readers decode it differently"
                            ),
                        );
                    }
                    let target = String::from_utf8_lossy(&body[14..]).into_owned();
                    match mode & 0o170000 {
                        0o120000 => {
                            let class =
                                crate::classify_link_target(name, Some("symlink"), &target);
                            if class.escapes() {
                                f.refusal(
                                    "zip.asi-link",
                                    format!(
                                        "entry {name:?} {where_} ASi Unix extra claims a symlink to {target:?} escaping the destination"
                                    ),
                                );
                            } else {
                                f.warning(
                                    "zip.asi-link",
                                    format!(
                                        "entry {name:?} {where_} ASi Unix extra claims a symlink (links are never extracted)"
                                    ),
                                );
                            }
                        }
                        0o020000 | 0o060000 | 0o010000 | 0o140000 => f.warning(
                            "zip.asi-special",
                            format!(
                                "entry {name:?} {where_} ASi Unix extra claims a special file mode"
                            ),
                        ),
                        0o040000 if !name.ends_with('/') => f.warning(
                            "zip.asi-kind-mismatch",
                            format!(
                                "entry {name:?} {where_} ASi Unix extra claims a directory mode"
                            ),
                        ),
                        0o100000 if name.ends_with('/') => f.warning(
                            "zip.asi-kind-mismatch",
                            format!(
                                "entry {name:?} {where_} ASi Unix extra claims a regular-file mode for a folder name"
                            ),
                        ),
                        t if t != 0
                            && !matches!(t, 0o040000 | 0o100000 | 0o120000) =>
                        {
                            f.warning(
                                "zip.asi-kind-mismatch",
                                format!(
                                    "entry {name:?} {where_} ASi Unix extra claims an undefined mode type ({t:o})"
                                ),
                            )
                        }
                        _ => {}
                    }
                    if mode & 0o6000 != 0 {
                        f.warning(
                            "zip.setuid-mode",
                            format!(
                                "entry {name:?} {where_} ASi Unix extra stores setuid/setgid mode bits (never applied)"
                            ),
                        );
                    }
                    if mode & 0o170000 != 0o120000 && !target.is_empty() {
                        f.warning(
                            "zip.asi-link",
                            format!(
                                "entry {name:?} {where_} ASi Unix extra carries a link target on a non-link mode"
                            ),
                        );
                    }
                }
            }
            0x0017 => {
                // Strong-encryption header: its presence is
                // an encryption claim flag-keyed classification
                // missed when bit 6 was clear, and strong
                // decryption is unsupported here either way.
                f.warning(
                    "zip.strong-encryption-extra",
                    format!(
                        "entry {name:?} {where_} carries a strong-encryption header extra (0x0017); strong encryption is not supported and flag-only readers call it plain"
                    ),
                );
            }
            0x0014 | 0x0015 | 0x0016 | 0x0019 | 0x0021 | 0x0022 | 0x0023 | 0x4453 | 0x000f
            | 0x0018 | 0x0020 => {
                // Certificate/policy extras (PKCS#7, X.509,
                // policy, record-hash families): a signature
                // claim this audit does not verify must not
                // read as a plain clean entry.
                f.warning(
                    "zip.security-extra",
                    format!(
                        "entry {name:?} {where_} carries a certificate/policy/security extra ({tag:#06x}); the claim is not verified here"
                    ),
                );
            }
            0x0007 | 0x0009 | 0x0065 | 0x0066 | 0x4690 | 0xa11e => {
                // AV-info, OS/2 EA, IBM S/390, POSZIP and
                // alignment extras: host/identity claims
                // readers split on, like the security and
                // alternate-name families above.
                f.warning(
                    "zip.identity-extra",
                    format!(
                        "entry {name:?} {where_} carries a host/identity extra ({tag:#06x}); readers split on the identity it claims"
                    ),
                );
            }
            0x2605 | 0x554e | 0x2705 | 0x2805 => {
                // Alternate-filename extras (ZipIt Macintosh,
                // Xceed Unicode): readers honouring them use
                // a name the directory never shows — the
                // Unicode-path twin split via another tag.
                f.warning(
                    "zip.alternate-name-extra",
                    format!(
                        "entry {name:?} {where_} carries an alternate-filename extra ({tag:#06x}); readers split on which name counts"
                    ),
                );
            }
            _ => {}
        }
        if tag == 0x7075 {
            let valid_shape = body.len() >= 5 && body[0] == 1;
            if !valid_shape {
                f.refusal(
                    "zip.unicode-path-malformed",
                    format!("entry {name:?} {where_} Unicode-path extra is malformed"),
                );
            } else if u32le(body, 1) != Some(crc32(name_bytes)) {
                f.refusal(
                    "zip.unicode-path-mismatch",
                    format!(
                        "entry {name:?} {where_} Unicode-path extra CRC does not match the header name"
                    ),
                );
            } else {
                match std::str::from_utf8(&body[5..]) {
                    Ok(twin) if twin != name => f.refusal(
                        "zip.unicode-path-mismatch",
                        format!(
                            "entry {name:?} {where_} Unicode-path extra names {twin:?} instead; extractors split on which name counts"
                        ),
                    ),
                    Ok(_) => {}
                    Err(_) => f.refusal(
                        "zip.unicode-path-malformed",
                        format!(
                            "entry {name:?} {where_} Unicode-path extra is not valid UTF-8"
                        ),
                    ),
                }
            }
        }
        // Record this extra's owner/time claims for the
        // cross-extra judgement below.
        match tag {
            0x7875 => {
                // version, uid-size, uid, gid-size, gid
                let mut p = 1usize;
                for sink in [&mut owner_uids, &mut owner_gids] {
                    if let Some(&size) = body.get(p) {
                        let size = size as usize;
                        if let Some(bytes) = body.get(p + 1..p + 1 + size) {
                            let mut v = 0u64;
                            for (i, b) in bytes.iter().enumerate().take(8) {
                                v |= (*b as u64) << (8 * i);
                            }
                            sink.push(v);
                        }
                        p += 1 + size;
                    }
                }
            }
            0x7855 => {
                if let (Some(uid), Some(gid)) = (u16le(body, 0), u16le(body, 2)) {
                    owner_uids.push(uid as u64);
                    owner_gids.push(gid as u64);
                }
            }
            0x000d => {
                if let Some(mtime) = u32le(body, 4) {
                    mtimes.push(mtime as i64);
                }
                if let (Some(uid), Some(gid)) = (u16le(body, 8), u16le(body, 10)) {
                    owner_uids.push(uid as u64);
                    owner_gids.push(gid as u64);
                }
            }
            0x5455 => {
                if body.first().is_some_and(|b| b & 0x01 != 0) {
                    if let Some(mtime) = u32le(body, 1) {
                        mtimes.push(mtime as i64);
                    }
                }
            }
            0x000a => {
                // NTFS: reserved, then subfields; tag 1
                // carries mtime/atime/ctime FILETIMEs.
                let mut p = 4usize;
                while p + 4 <= body.len() {
                    let sub_tag = u16le(body, p).unwrap_or(0);
                    let sub_len = u16le(body, p + 2).unwrap_or(0) as usize;
                    if sub_tag == 1 && sub_len >= 8 {
                        if let Some(bytes) = body.get(p + 4..p + 12) {
                            let filetime = u64::from_le_bytes(bytes.try_into().unwrap()) as i128;
                            let unix = (filetime - 116_444_736_000_000_000) / 10_000_000;
                            if let Ok(unix) = i64::try_from(unix) {
                                mtimes.push(unix);
                            }
                        }
                    }
                    p += 4 + sub_len;
                }
            }
            _ => {}
        }
        at += 4 + len;
    }
    let distinct = |values: &[u64]| {
        values
            .iter()
            .collect::<std::collections::HashSet<_>>()
            .len()
    };
    if distinct(&owner_uids) > 1 || distinct(&owner_gids) > 1 {
        f.warning(
            "zip.owner-extra-disagreement",
            format!(
                "entry {name:?} {where_} owner extras disagree on uid/gid ({owner_uids:?}/{owner_gids:?}); readers split on which owner counts"
            ),
        );
    }
    if mtimes.len() > 1 && mtimes.iter().max().unwrap() - mtimes.iter().min().unwrap() > 2 {
        f.warning(
            "zip.timestamp-extra-disagreement",
            format!(
                "entry {name:?} {where_} timestamp extras disagree on mtime ({mtimes:?}); readers split on which time counts"
            ),
        );
    }
    // UX is superseded by UT: carrying both is a timestamp
    // precedence split (extrafld.txt calls UX invalid when
    // UT is present).
    if seen.contains(&0x5855) && seen.contains(&0x5455) {
        f.warning(
            "zip.ux-ut-precedence",
            format!(
                "entry {name:?} {where_} carries both Unix type-1 (0x5855) and extended-timestamp (0x5455) extras; readers split on which timestamp counts"
            ),
        );
    }
}

/// Walk the central directory and cross-check it against the
/// EOCD and the local headers it points at. Contents are not
/// decoded; a clean audit does not prove CRCs.
pub fn audit_zip(data: &[u8]) -> ZipAudit {
    let mut f = Findings::default();
    let mut audit = ZipAudit::default();
    if crate::probe::eocd_candidates(data) >= 2 {
        f.refusal(
            "zip.ambiguous-eocd",
            "multiple end-of-central-directory (EOCD) records; the directory is ambiguous and readers split on which counts".into(),
        );
    }
    if (data.starts_with(b"MZ") || data.starts_with(b"\x7fELF") || data.starts_with(b"#!"))
        && crate::probe::find_eocd(data).is_some()
    {
        f.warning(
            "zip.sfx-prefix",
            "executable stub prefix before the ZIP data (self-extracting archive); the prefix is not part of the archive".into(),
        );
    }
    let Some(probe) = crate::probe::probe_zip(data) else {
        f.refusal(
            "zip.no-eocd",
            "no readable end-of-central-directory record".into(),
        );
        audit.findings = f.list;
        audit.findings_truncated = f.truncated;
        return audit;
    };
    audit.declared_entries = Some(probe.entries_total);
    audit.zip64 = probe.zip64;
    audit.multi_disk = probe.multi_disk;
    if probe.multi_disk {
        f.refusal(
            "zip.multi-disk",
            "central directory spans multiple disks; this file alone is incomplete".into(),
        );
    }
    if probe.strong_encryption {
        f.refusal(
            "zip.strong-encryption",
            "strong-encryption flag set; decryption is not supported".into(),
        );
    }
    if probe.directory_disagreement {
        f.refusal(
            "zip.eocd-zip64-mismatch",
            "classic directory record disagrees with the ZIP64 record; readers split on which counts".into(),
        );
    }
    if let Some(eocd) = crate::probe::find_eocd(data) {
        if probe
            .central_dir_offset
            .checked_add(probe.central_dir_size)
            .is_none_or(|end| end > eocd as u64)
        {
            f.refusal(
                "zip.cd-past-eocd",
                "declared central directory runs past the end-of-directory record".into(),
            );
        }
        // Archive comment control/format bytes, same rule
        // as entry/gzip comments.
        let comment = &data[eocd + 22..];
        if comment.iter().any(|&b| b < 0x20 && b != b'\t' || b == 0x7f)
            || std::str::from_utf8(comment)
                .is_ok_and(|t| t.chars().any(|c| crate::is_invisible_format(c)))
        {
            f.warning(
                "zip.comment-control",
                "archive comment contains control/format characters".into(),
            );
        }
        // No flag declares the archive comment's encoding:
        // non-ASCII bytes render differently under CP437
        // vs UTF-8/lossy readers, as with entry names.
        if comment.iter().any(|b| *b >= 0x80) {
            f.warning(
                "zip.comment-encoding-unknown",
                "archive comment is non-ASCII with no declared encoding; readers decode it differently".into(),
            );
        }
    }
    let Ok(mut pos) = usize::try_from(probe.central_dir_offset) else {
        f.refusal(
            "zip.cd-offset",
            "central directory offset out of range".into(),
        );
        audit.findings = f.list;
        audit.findings_truncated = f.truncated;
        return audit;
    };
    let cd_start = pos;
    let mut names: Vec<String> = Vec::new();
    let mut seen_names: HashMap<String, usize> = HashMap::new();
    // Aggregate declared totals and local data extents: many
    // allowance-sized entries can still bust the total budget,
    // and two entries aliasing one local data extent is the
    // ZIP spelling of the cabinet overlap shape.
    let mut aggregate_unpacked: Option<u64> = Some(0);
    let mut aggregate_packed: Option<u64> = Some(0);
    let mut extents: Vec<(u64, u64, String)> = Vec::new();
    while (audit.entries_walked as u64) < probe.entries_total {
        if audit.entries_walked >= MAX_AUDIT_ENTRIES {
            audit.scan_capped = true;
            f.warning(
                "zip.scan-capped",
                format!("audit stopped at {MAX_AUDIT_ENTRIES} entries; the rest were not examined"),
            );
            break;
        }
        if pos.checked_add(4).and_then(|end| data.get(pos..end)) != Some(b"PK\x01\x02".as_slice()) {
            f.refusal(
                "zip.cd-truncated",
                format!(
                    "central directory ends after {} of {} declared entries",
                    audit.entries_walked, probe.entries_total
                ),
            );
            break;
        }
        let fields = (
            u16le(data, pos + 8),  // flags
            u16le(data, pos + 10), // method
            u32le(data, pos + 20), // compressed
            u32le(data, pos + 24), // uncompressed
            u16le(data, pos + 28), // name len
            u16le(data, pos + 30), // extra len
            u16le(data, pos + 32), // comment len
            u16le(data, pos + 34), // disk start
            u32le(data, pos + 42), // local offset
            u32le(data, pos + 16), // crc32
        );
        let (
            Some(flags),
            Some(method),
            Some(comp),
            Some(uncomp),
            Some(nl),
            Some(el),
            Some(cl),
            Some(disk),
            Some(local_off),
            Some(cd_crc),
        ) = fields
        else {
            f.refusal(
                "zip.cd-truncated",
                "central directory entry is truncated".into(),
            );
            break;
        };
        let name_at = pos + 46;
        let Some(name_bytes) = data.get(name_at..name_at + nl as usize) else {
            f.refusal(
                "zip.cd-truncated",
                "central directory name is truncated".into(),
            );
            break;
        };
        let name = String::from_utf8_lossy(name_bytes).into_owned();
        // Extra and comment must actually be in the file: a
        // declared extra running over the EOCD silently
        // became an empty extra and audited clean.
        let (Some(extra), Some(comment)) = (
            data.get(name_at + nl as usize..name_at + nl as usize + el as usize),
            data.get(
                name_at + nl as usize + el as usize
                    ..name_at + nl as usize + el as usize + cl as usize,
            ),
        ) else {
            f.refusal(
                "zip.cd-truncated",
                format!("entry {name:?} extra/comment runs past end of file"),
            );
            break;
        };
        if std::str::from_utf8(name_bytes).is_ok()
            && flags & 0x0800 == 0
            && name_bytes.iter().any(|b| *b >= 0x80)
        {
            f.warning(
                "zip.name-encoding-unknown",
                format!(
                    "entry name {name:?} is non-ASCII without the UTF-8 flag; CP437 readers render a different name"
                ),
            );
        }
        if std::str::from_utf8(name_bytes).is_err() {
            if flags & 0x0800 != 0 {
                f.refusal(
                    "zip.name-not-utf8",
                    format!(
                        "entry name {name:?} claims UTF-8 (flag bit 11) but is not valid UTF-8"
                    ),
                );
            } else {
                f.warning(
                    "zip.name-encoding-unknown",
                    format!(
                        "entry name {name:?} is not valid UTF-8 and carries no UTF-8 flag; readers decode it differently (CP437 vs lossy)"
                    ),
                );
            }
        }
        let z64 = zip64_extra(
            extra,
            [
                uncomp == 0xffff_ffff,
                comp == 0xffff_ffff,
                local_off == 0xffff_ffff,
                disk == 0xffff,
            ],
        );
        // Extra-field subfields must tile the field exactly,
        // with at most one ZIP64 subfield: a truncated or
        // duplicated extra is a reader split (one reader
        // honours the first ZIP64 value, another the last,
        // a third rejects the entry).
        {
            let mut at = 0usize;
            let mut zip64_seen = 0usize;
            let mut malformed = false;
            while at < extra.len() {
                let (Some(tag), Some(len)) = (u16le(extra, at), u16le(extra, at + 2)) else {
                    malformed = true;
                    break;
                };
                if at + 4 + len as usize > extra.len() {
                    malformed = true;
                    break;
                }
                if tag == 0x0001 {
                    zip64_seen += 1;
                    // Body length is exactly the saturated
                    // fields' widths; extra values are a
                    // reader split (honoured or dropped).
                    let expected = 8 * [uncomp, comp, local_off]
                        .iter()
                        .filter(|v| **v == 0xffff_ffff)
                        .count()
                        + if disk == 0xffff { 4 } else { 0 };
                    if len as usize != expected {
                        malformed = true;
                    }
                }
                at += 4 + len as usize;
            }
            if malformed || zip64_seen > 1 {
                f.refusal(
                    "zip.extra-malformed",
                    format!(
                        "entry {name:?} extra field does not tile cleanly ({} ZIP64 subfield(s))",
                        zip64_seen
                    ),
                );
            }
        }
        judge_extra_singletons(extra, name_bytes, Some(comment), &name, "central", &mut f);
        // WinZip AES (method 99) is only readable with its
        // 0x9901 extra: vendor version AE-1/AE-2, vendor
        // "AE", strength 1-3, and the real compression
        // method. Without it the entry lists as encrypted
        // but no password can ever decrypt it; an AES extra
        // on a non-AES method is the mirror forgery.
        let mut aes_info: Option<(u16, u8, u16)> = None;
        {
            let mut aes_bodies: Vec<&[u8]> = Vec::new();
            let mut at = 0usize;
            while at + 4 <= extra.len() {
                let tag = u16le(extra, at).unwrap_or(0);
                let len = u16le(extra, at + 2).unwrap_or(0) as usize;
                if at + 4 + len > extra.len() {
                    break;
                }
                if tag == 0x9901 {
                    aes_bodies.push(&extra[at + 4..at + 4 + len]);
                }
                at += 4 + len;
            }
            if method == 99 {
                let valid = aes_bodies.len() == 1 && {
                    let body = aes_bodies[0];
                    body.len() == 7
                        && matches!(u16le(body, 0), Some(1 | 2))
                        && &body[2..4] == b"AE"
                        && (1..=3).contains(&body[4])
                        && u16le(body, 5)
                            .is_some_and(|actual| matches!(actual, 0 | 8 | 9 | 12 | 14 | 93 | 95))
                };
                if valid {
                    aes_info = Some((
                        u16le(aes_bodies[0], 0).unwrap_or(0),
                        aes_bodies[0][4],
                        u16le(aes_bodies[0], 5).unwrap_or(0),
                    ));
                    // Salt + password verifier (2) + auth
                    // code (10) wrap the data; less cannot
                    // decrypt with any password.
                    let salt = match aes_bodies[0][4] {
                        1 => 8u64,
                        2 => 12,
                        _ => 16,
                    };
                    let comp_now = z64[1].unwrap_or(comp as u64);
                    if !matches!(aes_info.map(|(_, _, a)| a), Some(0 | 8)) {
                        f.warning(
                            "zip.aes-actual-method",
                            format!(
                                "AES entry {name:?} actual compression method {} cannot be read here",
                                aes_info.map(|(_, _, a)| a).unwrap_or(0)
                            ),
                        );
                    }
                    if comp_now < salt + 12 {
                        f.refusal(
                            "zip.aes-too-small",
                            format!(
                                "AES entry {name:?} has {comp_now} packed bytes, less than its salt/verifier/auth overhead"
                            ),
                        );
                    }
                }
                if !valid {
                    f.refusal(
                        "zip.aes-extra-malformed",
                        format!(
                            "entry {name:?} uses WinZip AES method 99 without a well-formed AES extra field; it cannot be decrypted"
                        ),
                    );
                }
            } else if !aes_bodies.is_empty() {
                f.warning(
                    "zip.aes-extra-without-method",
                    format!("entry {name:?} carries a WinZip AES extra field but method {method}"),
                );
            }
        }
        let uncomp64 = z64[0].unwrap_or(uncomp as u64);
        let comp64 = z64[1].unwrap_or(comp as u64);
        let local64 = z64[2].unwrap_or(local_off as u64);
        aggregate_unpacked = aggregate_unpacked.and_then(|acc| acc.checked_add(uncomp64));
        aggregate_packed = aggregate_packed.and_then(|acc| acc.checked_add(comp64));
        if (uncomp == 0xffff_ffff && z64[0].is_none())
            || (comp == 0xffff_ffff && z64[1].is_none())
            || (local_off == 0xffff_ffff && z64[2].is_none())
        {
            f.refusal(
                "zip.zip64-extra-missing",
                format!("entry {name:?} saturates a classic field without a ZIP64 extra value"),
            );
        }
        // Shared classification with probe/listing:
        // method 99 AES, else strong bit, else bit 0.
        if method == 99 || flags & 0x0040 != 0 || flags & 0x0001 != 0 {
            audit.encrypted_entries += 1;
        }
        if method == 99 {
            audit.aes_entries += 1;
            if flags & 0x0001 == 0 {
                f.warning(
                    "zip.aes-without-encryption-flag",
                    format!("entry {name:?} uses WinZip AES method 99 without the encryption flag"),
                );
            }
        }
        if flags & 0x0040 != 0 {
            f.refusal(
                "zip.strong-encryption",
                format!("entry {name:?} sets the strong-encryption flag"),
            );
        }
        // Methods this app cannot decode list but cannot
        // be read here; auditing them clean quoted a
        // ready verdict no surface can honour.
        if !matches!(method, 0 | 8 | 99) {
            f.warning(
                "zip.unsupported-method",
                format!(
                    "entry {name:?} uses unsupported compression method {method}; it lists but cannot be read here"
                ),
            );
        }
        // General-purpose bits outside 0-6 (encryption /
        // options / descriptor / strong) and 11 (UTF-8) are
        // reserved; bit 13 masks local-header values, so a
        // directory/local cross-check cannot be trusted.
        if flags & 0x2000 != 0 {
            f.refusal(
                "zip.masked-local-values",
                format!(
                    "entry {name:?} masks its local-header values (flag bit 13); the local/directory cross-check cannot be trusted"
                ),
            );
        }
        if flags & 0x0020 != 0 {
            f.warning(
                "zip.patched-data",
                format!(
                    "entry {name:?} sets the patched-data flag; its payload is not a plain stream"
                ),
            );
        }
        let reserved_flags = flags & !(0x003f | 0x0040 | 0x0800 | 0x2000);
        if reserved_flags != 0 {
            f.warning(
                "zip.reserved-flags",
                format!(
                    "entry {name:?} sets reserved general-purpose flag bit(s) {reserved_flags:#06x}"
                ),
            );
        }
        // Bits 1/2 are compression-option bits defined only
        // for implode/deflate (bit 1 alone for LZMA's EOS
        // marker); bit 4 is reserved. Undefined for the
        // method carrying them is a non-canonical shape.
        {
            let actual = if method == 99 {
                aes_info.map(|(_, _, a)| a)
            } else {
                Some(method)
            };
            let allowed: u16 = match actual {
                Some(6 | 8 | 9) => 0x0006,
                Some(14) => 0x0002,
                _ => 0,
            };
            let undefined = flags & 0x0016 & !allowed;
            if undefined != 0 {
                f.warning(
                    "zip.undefined-flag-bits",
                    format!(
                        "entry {name:?} sets general-purpose flag bit(s) {undefined:#06x} undefined for method {method}"
                    ),
                );
            }
        }
        if disk != 0 || z64[3].is_some_and(|d| d != 0) {
            f.refusal(
                "zip.entry-other-disk",
                format!("entry {name:?} starts on another disk"),
            );
        }
        match classify_entry_name(&name) {
            NameClass::Unsafe(why) => {
                // Directory entries included: `../` is traversal
                // however it is spelled; the root spelling `./`
                // classifies Safe and is not caught here.
                f.refusal(
                    "zip.unsafe-name",
                    format!("unsafe entry name {name:?}: {why}"),
                );
            }
            NameClass::WindowsHostile(why) => f.warning(
                "zip.windows-hostile-name",
                format!("Windows-hostile entry name {name:?}: {why}"),
            ),
            NameClass::Safe => {}
        }
        if ratio_budget_refuses(uncomp64, Some(comp64)) {
            f.refusal(
                "zip.extreme-ratio",
                format!("entry {name:?} expands {uncomp64} from {comp64} packed bytes"),
            );
        }
        // Method-specific size arithmetic: stored entries
        // carry exactly their bytes, and encryption
        // overhead is not optional. Sizes that cannot
        // produce the declared content are forged, however
        // clean the extents look.
        if method == 0 && flags & 0x0001 == 0 && comp64 != uncomp64 {
            f.refusal(
                "zip.stored-size-mismatch",
                format!(
                    "stored entry {name:?} declares {comp64} packed vs {uncomp64} unpacked bytes"
                ),
            );
        }
        if flags & 0x0001 != 0 && method != 99 && comp64 < 12 {
            f.refusal(
                "zip.encrypted-too-small",
                format!(
                    "encrypted entry {name:?} has {comp64} packed bytes, less than the 12-byte encryption header"
                ),
            );
        }
        // Exact encryption overhead for stored payloads and
        // minimum stream sizes for the rest: sizes that
        // cannot produce the declared content are forged.
        {
            let overhead: u64 = if method == 99 {
                match aes_info {
                    Some((_, strength, _)) => {
                        (match strength {
                            1 => 8,
                            2 => 12,
                            _ => 16,
                        }) + 12
                    }
                    None => 0,
                }
            } else if flags & 0x0001 != 0 {
                12
            } else {
                0
            };
            let actual_method = if method == 99 {
                aes_info.map(|(_, _, actual)| actual)
            } else {
                Some(method)
            };
            if let Some(actual) = actual_method {
                if actual == 0 && overhead > 0 && comp64 != uncomp64.saturating_add(overhead) {
                    f.refusal(
                        "zip.encrypted-stored-size",
                        format!(
                            "encrypted stored entry {name:?} declares {comp64} packed vs {uncomp64} unpacked bytes; overhead is exactly {overhead}"
                        ),
                    );
                }
                let payload = comp64.saturating_sub(overhead);
                if actual != 0 && payload == 0 {
                    f.refusal(
                        "zip.method-too-small",
                        format!(
                            "entry {name:?} method {actual} has no packed stream bytes to decode"
                        ),
                    );
                } else if matches!(actual, 8 | 9) && payload < 2 {
                    f.refusal(
                        "zip.method-too-small",
                        format!(
                            "deflate entry {name:?} has {payload} packed byte(s); a deflate stream is at least 2"
                        ),
                    );
                } else if let Some(minimum) = match actual {
                    // Header floors: bzip2 "BZh[1-9]", ZIP
                    // LZMA 4-byte header + stream, zstd
                    // frame, xz stream header+footer+index.
                    12 => Some(4),
                    14 => Some(5),
                    93 => Some(6),
                    95 => Some(32),
                    _ => None,
                } {
                    if payload < minimum {
                        f.refusal(
                            "zip.method-too-small",
                            format!(
                                "entry {name:?} method {actual} has {payload} packed byte(s); its stream header alone is at least {minimum}"
                            ),
                        );
                    }
                }
            }
            if let Some((version, _, _)) = aes_info {
                if version == 2 && cd_crc != 0 {
                    f.refusal(
                        "zip.aes-ae2-crc",
                        format!(
                            "AE-2 entry {name:?} carries a non-zero CRC; AE-2 replaces it with the auth code"
                        ),
                    );
                }
            }
            if uncomp64 == 0 && cd_crc != 0 {
                f.refusal(
                    "zip.empty-crc",
                    format!("empty entry {name:?} carries a non-zero CRC"),
                );
            }
        }
        if name.ends_with('/') && (uncomp64 > 0 || comp64 > 0) {
            f.warning(
                "zip.dir-with-data",
                format!("directory entry {name:?} carries data bytes extraction would drop"),
            );
        }
        // Stored payloads are directly checkable: a CRC
        // mismatch and an escaping symlink target are
        // facts in the bytes, not only at read time.
        // Bounded: payloads past the cap are the read
        // path's to judge.
        if method == 0 && flags & 0x0001 == 0 && comp64 <= 4 * 1024 * 1024 {
            let local = local64 as usize;
            let payload_at = (|| {
                if data.get(local..local + 4)? != b"PK\x03\x04" {
                    return None;
                }
                let name_len = u16le(data, local + 26)? as usize;
                let extra_len = u16le(data, local + 28)? as usize;
                let start = local.checked_add(30 + name_len + extra_len)?;
                data.get(start..start.checked_add(comp64 as usize)?)
            })();
            if let Some(payload) = payload_at {
                if let Some(cd_crc) = u32le(data, pos + 16) {
                    if crc32(payload) != cd_crc {
                        f.refusal(
                            "zip.stored-crc-mismatch",
                            format!(
                                "stored entry {name:?} payload CRC does not match the directory CRC"
                            ),
                        );
                    }
                }
                let mode = u32le(data, pos + 38).map(|ext| ext >> 16).unwrap_or(0);
                if mode & 0o170000 == 0o120000 && payload.len() <= 4096 {
                    if let Ok(target) = std::str::from_utf8(payload) {
                        if matches!(
                            crate::classify_link_target(&name, Some("symlink"), target),
                            crate::LinkEscape::Absolute | crate::LinkEscape::Escapes
                        ) {
                            f.refusal(
                                "zip.escaping-link",
                                format!(
                                    "symlink entry {name:?} target {target:?} is absolute or escaping"
                                ),
                            );
                        }
                    }
                }
            }
        }
        // Deflate payloads are checkable the same way,
        // bounded: inflate capped at the declared size
        // (itself capped) and compare CRC/size. A CRC lie
        // otherwise only surfaced at read time.
        if method == 8
            && flags & 0x0001 == 0
            && comp64 <= 4 * 1024 * 1024
            && uncomp64 <= 4 * 1024 * 1024
        {
            let local = local64 as usize;
            let payload_at = (|| {
                if data.get(local..local + 4)? != b"PK\x03\x04" {
                    return None;
                }
                let name_len = u16le(data, local + 26)? as usize;
                let extra_len = u16le(data, local + 28)? as usize;
                let start = local.checked_add(30 + name_len + extra_len)?;
                data.get(start..start.checked_add(comp64 as usize)?)
            })();
            if let Some(payload) = payload_at {
                if let Ok((decoded, _)) =
                    crabby_core::archive::inflate_consumed_capped(payload, uncomp64)
                {
                    if let Some(cd_crc) = u32le(data, pos + 16) {
                        if crc32(&decoded) != cd_crc || decoded.len() as u64 != uncomp64 {
                            f.refusal(
                                "zip.deflate-crc-mismatch",
                                format!(
                                    "deflate entry {name:?} payload CRC does not match the directory CRC"
                                ),
                            );
                        }
                    }
                }
            }
        }
        // Unix mode in external attributes: symlink /
        // device / setuid entries are named here as the
        // tar/cpio audits name theirs. Judged regardless of
        // the version-made-by host byte: the listing derives
        // link/special kind from the mode either way, so a
        // host-0 symlink must not audit clean standalone.
        // Kind claims (Unix mode type, DOS directory bit)
        // that disagree with the name shape are named too.
        if let Some(ext) = u32le(data, pos + 38) {
            let mode = ext >> 16;
            match mode & 0o170000 {
                0o120000 => f.warning(
                    "zip.link",
                    format!("symlink entry {name:?} (links are never extracted)"),
                ),
                0o020000 | 0o060000 | 0o010000 | 0o140000 => f.warning(
                    "zip.special",
                    format!("special entry {name:?} (device/fifo/socket; list only)"),
                ),
                0o040000 if !name.ends_with('/') => f.warning(
                    "zip.kind-mismatch",
                    format!(
                        "entry {name:?} stores a directory mode but is not named like a folder"
                    ),
                ),
                0o100000 if name.ends_with('/') => f.warning(
                    "zip.kind-mismatch",
                    format!("entry {name:?} stores a regular-file mode but is named like a folder"),
                ),
                // Undefined type bits list as special in
                // the app; standalone they must not audit
                // clean either. Type 0 (permissions only,
                // Windows-created) is not a kind claim.
                t if t != 0
                    && !matches!(
                        t,
                        0o040000 | 0o100000 | 0o120000 | 0o020000 | 0o060000 | 0o010000
                            | 0o140000
                    ) =>
                {
                    f.warning(
                        "zip.unknown-mode-type",
                        format!(
                            "entry {name:?} stores an undefined Unix mode type ({t:o}); kind is unjudged by readers that ignore it"
                        ),
                    )
                }
                _ => {}
            }
            if mode & 0o6000 != 0 {
                f.warning(
                    "zip.setuid-mode",
                    format!("entry {name:?} stores setuid/setgid mode bits (never applied)"),
                );
            }
            if ext & 0x10 != 0 && !name.ends_with('/') {
                f.warning(
                    "zip.kind-mismatch",
                    format!(
                        "entry {name:?} sets the DOS directory attribute but is not named like a folder"
                    ),
                );
            }
            if ext & 0x08 != 0 {
                f.warning(
                    "zip.volume-label",
                    format!(
                        "entry {name:?} sets the DOS volume-label attribute (not a payload file)"
                    ),
                );
            }
            // A folder named like one but without the DOS
            // directory bit, from a DOS-host writer that
            // should have set it: kind readers split.
            let host = u16le(data, pos + 4).map(|v| v >> 8).unwrap_or(0);
            if name.ends_with('/') && ext & 0x10 == 0 && host == 0 {
                f.warning(
                    "zip.kind-mismatch",
                    format!("directory entry {name:?} does not set the DOS directory attribute"),
                );
            }
        }
        // Version-made-by (spec byte + host byte) and
        // internal attributes (only bit 0, text, defined):
        // unassigned values are fingerprint/non-canonical
        // shapes readers split on.
        if let Some(made_by) = u16le(data, pos + 4) {
            let (spec, host) = (made_by & 0xff, made_by >> 8);
            if spec > 63 || host > 30 {
                f.warning(
                    "zip.version-made-by",
                    format!("entry {name:?} version-made-by spec {spec} host {host} is unassigned"),
                );
            }
        }
        if let Some(internal) = u16le(data, pos + 36) {
            if internal & !1 != 0 {
                f.warning(
                    "zip.internal-attrs",
                    format!(
                        "entry {name:?} sets reserved internal-attribute bit(s) {:#06x}",
                        internal & !1
                    ),
                );
            }
        }
        // Version-needed beyond every defined feature, and
        // DOS timestamps that are not dates: stricter
        // readers refuse what the listing tolerates.
        if let Some(version_needed) = u16le(data, pos + 6) {
            if version_needed > 63 {
                f.warning(
                    "zip.version-needed",
                    format!(
                        "entry {name:?} needs ZIP version {version_needed}, beyond every defined feature"
                    ),
                );
            }
            // Feature minimums: a version claim below the
            // feature actually used splits readers that
            // honour the claim from readers that honour
            // the bytes.
            let mut minimum: u16 = match method {
                8 => 20,
                9 => 21,
                12 => 46,
                14 | 93 | 95 => 63,
                99 => 51,
                _ => 10,
            };
            if flags & 0x0008 != 0 {
                minimum = minimum.max(20);
            }
            if flags & 0x0040 != 0 {
                minimum = minimum.max(50);
            }
            // Folders and traditional encryption are 2.0
            // features; an AES entry's actual method carries
            // its own minimum past the 5.1 AES floor.
            if name.ends_with('/') {
                minimum = minimum.max(20);
            }
            if flags & 0x0001 != 0 && method != 99 {
                minimum = minimum.max(20);
            }
            if let Some((_, _, actual)) = aes_info {
                minimum = minimum.max(match actual {
                    8 => 20,
                    9 => 21,
                    12 => 46,
                    14 | 93 | 95 => 63,
                    _ => 10,
                });
            }
            // ZIP64 extra present (tiling judged above).
            let mut at = 0usize;
            while at + 4 <= extra.len() {
                let tag = u16le(extra, at).unwrap_or(0);
                let len = u16le(extra, at + 2).unwrap_or(0) as usize;
                if tag == 0x0001 {
                    minimum = minimum.max(45);
                }
                if at + 4 + len > extra.len() {
                    break;
                }
                at += 4 + len;
            }
            if version_needed < minimum {
                f.warning(
                    "zip.version-needed",
                    format!(
                        "entry {name:?} claims ZIP version {version_needed} but uses a feature needing {minimum}"
                    ),
                );
            }
        }
        if let Some(dos_date) = u16le(data, pos + 14) {
            let month = (dos_date >> 5) & 0x0f;
            let day = dos_date & 0x1f;
            let year = 1980 + (dos_date >> 9);
            let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
            let days_in_month = match month {
                1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
                4 | 6 | 9 | 11 => 30,
                2 if leap => 29,
                2 => 28,
                _ => 0,
            };
            if dos_date != 0 && (month == 0 || month > 12 || day == 0 || day > days_in_month) {
                f.warning(
                    "zip.bad-dos-date",
                    format!("entry {name:?} stores an invalid DOS date"),
                );
            }
        }
        if u16le(data, pos + 14) == Some(0) && u16le(data, pos + 12).is_some_and(|t| t != 0) {
            f.warning(
                "zip.bad-dos-date",
                format!(
                    "entry {name:?} stores a DOS time with a zero (unset) DOS date; readers split on the timestamp"
                ),
            );
        }
        if let Some(dos_time) = u16le(data, pos + 12) {
            let (hour, minute, second) = (
                dos_time >> 11,
                (dos_time >> 5) & 0x3f,
                (dos_time & 0x1f) * 2,
            );
            if hour > 23 || minute > 59 || second > 59 {
                f.warning(
                    "zip.bad-dos-time",
                    format!("entry {name:?} stores an invalid DOS time"),
                );
            }
        }
        // Entry comment control/format bytes: metadata
        // surfaces may show it verbatim (gzip comment rule).
        if comment.iter().any(|&b| b < 0x20 && b != b'\t' || b == 0x7f)
            || std::str::from_utf8(comment)
                .is_ok_and(|t| t.chars().any(|c| crate::is_invisible_format(c)))
        {
            f.warning(
                "zip.comment-control",
                format!("entry {name:?} comment contains control/format characters"),
            );
        }
        // Flag bit 11 declares the comment UTF-8 too, not
        // just the name; without it non-ASCII comment bytes
        // are the CP437-vs-UTF-8 split names are judged for.
        if flags & 0x0800 != 0 {
            if std::str::from_utf8(comment).is_err() {
                f.refusal(
                    "zip.comment-not-utf8",
                    format!(
                        "entry {name:?} comment claims UTF-8 (flag bit 11) but is not valid UTF-8"
                    ),
                );
            }
        } else if comment.iter().any(|b| *b >= 0x80) {
            f.warning(
                "zip.comment-encoding-unknown",
                format!(
                    "entry {name:?} comment is non-ASCII without the UTF-8 flag; readers decode it differently"
                ),
            );
        }
        // Destination key, not raw spelling: `a` (file) and
        // `a/` (directory) are one destination.
        let dest_key = name.trim_end_matches('/').to_string();
        let count = seen_names.entry(dest_key).or_default();
        *count += 1;
        if *count == 2 {
            audit.duplicate_names.push(name.clone());
            f.refusal(
                "zip.duplicate-name",
                format!("duplicate entry name {name:?} in central directory"),
            );
        }
        names.push(name.clone());
        // Cross-check the local header this entry points at:
        // signature, name agreement, and data extent staying
        // clear of the central directory.
        match usize::try_from(local64) {
            Ok(local)
                if local.checked_add(4).and_then(|end| data.get(local..end))
                    == Some(b"PK\x03\x04".as_slice()) =>
            {
                // Flags/method/sizes must agree with the
                // directory (sizes only when neither side is
                // saturated and no data descriptor defers
                // them): a reader following the local header
                // and a checker following the directory must
                // not see different entries.
                let local_flags = u16le(data, local + 6).unwrap_or(0);
                let local_method = u16le(data, local + 8).unwrap_or(0);
                if local_flags != flags || local_method != method {
                    f.refusal(
                        "zip.local-header-mismatch",
                        format!(
                            "entry {name:?}: local header flags/method ({local_flags:#x}/{local_method}) disagree with the directory ({flags:#x}/{method})"
                        ),
                    );
                }
                // Version-needed and DOS timestamp must agree
                // too: readers split on which header describes
                // the entry.
                let local_version = u16le(data, local + 4).unwrap_or(0);
                let cd_version = u16le(data, pos + 6).unwrap_or(0);
                if local_version != cd_version {
                    f.refusal(
                        "zip.local-header-mismatch",
                        format!(
                            "entry {name:?}: local version-needed {local_version} disagrees with the directory {cd_version}"
                        ),
                    );
                }
                let local_dos = (u16le(data, local + 10), u16le(data, local + 12));
                let cd_dos = (u16le(data, pos + 12), u16le(data, pos + 14));
                if local_dos != cd_dos {
                    f.warning(
                        "zip.local-header-mismatch",
                        format!("entry {name:?}: local DOS timestamp disagrees with the directory"),
                    );
                }
                // Effective local sizes (classic fields, or
                // the local ZIP64 extra when they saturate)
                // must agree with the directory's effective
                // sizes. With a data descriptor the local
                // fields may be zero, but a non-zero claim
                // that disagrees is a streaming-reader split
                // -- including when the directory saturates,
                // which the old compare skipped entirely.
                {
                    let local_nl0 = u16le(data, local + 26).unwrap_or(0) as usize;
                    let local_el0 = u16le(data, local + 28).unwrap_or(0) as usize;
                    let local_extra0 = data
                        .get(local + 30 + local_nl0..local + 30 + local_nl0 + local_el0)
                        .unwrap_or(&[]);
                    let local_comp_field = u32le(data, local + 18).unwrap_or(0);
                    let local_uncomp_field = u32le(data, local + 22).unwrap_or(0);
                    let lz64 = zip64_extra(
                        local_extra0,
                        [
                            local_uncomp_field == 0xffff_ffff,
                            local_comp_field == 0xffff_ffff,
                            false,
                            false,
                        ],
                    );
                    let local_comp = lz64[1].unwrap_or(local_comp_field as u64);
                    let local_uncomp = lz64[0].unwrap_or(local_uncomp_field as u64);
                    let descriptor = flags & 0x0008 != 0;
                    let comp_bad = local_comp != comp64 && !(descriptor && local_comp == 0);
                    let uncomp_bad = local_uncomp != uncomp64 && !(descriptor && local_uncomp == 0);
                    if comp_bad || uncomp_bad {
                        f.refusal(
                            "zip.local-header-mismatch",
                            format!(
                                "entry {name:?}: local header sizes ({local_comp}/{local_uncomp}) disagree with the directory ({comp64}/{uncomp64})"
                            ),
                        );
                    }
                }
                // Local CRC must agree with the directory CRC
                // (with a data descriptor the local field may
                // be zero, but a non-zero value that disagrees
                // is a reader split: streaming readers trust
                // the local/descriptor values, directory
                // readers trust the CD).
                let local_crc = u32le(data, local + 14).unwrap_or(0);
                if local_crc != cd_crc && (flags & 0x0008 == 0 || local_crc != 0) {
                    f.refusal(
                        "zip.local-header-mismatch",
                        format!(
                            "entry {name:?}: local header CRC {local_crc:#x} disagrees with the directory {cd_crc:#x}"
                        ),
                    );
                }
                let local_nl = u16le(data, local + 26).unwrap_or(0) as usize;
                let local_el = u16le(data, local + 28).unwrap_or(0) as usize;
                // Compare raw bytes: distinct non-UTF-8
                // names lossy-render identically, so a
                // string compare called them agreement.
                let local_name_bytes = data.get(local + 30..local + 30 + local_nl);
                if local_name_bytes != Some(name_bytes) {
                    f.refusal(
                        "zip.local-name-mismatch",
                        format!(
                            "entry {name:?}: local header name {:?} disagrees with the directory",
                            local_name_bytes
                                .map(|b| String::from_utf8_lossy(b).into_owned())
                                .unwrap_or_default()
                        ),
                    );
                }
                // Local extra field: tiling, and a ZIP64
                // subfield must agree with the directory
                // sizes (present only when the local classic
                // fields saturate; otherwise it is a pure
                // contradiction a streaming reader may
                // honour instead of the directory).
                if let Some(local_extra) =
                    data.get(local + 30 + local_nl..local + 30 + local_nl + local_el)
                {
                    judge_extra_singletons(local_extra, name_bytes, None, &name, "local", &mut f);
                    // Singleton extras present in both headers
                    // must agree: central-only and local-only
                    // readers otherwise see different
                    // timestamps/ownership/mode metadata.
                    {
                        fn bodies<'a>(extra: &'a [u8], want: u16) -> Vec<&'a [u8]> {
                            let mut out = Vec::new();
                            let mut at = 0usize;
                            while at + 4 <= extra.len() {
                                let tag = u16le(extra, at).unwrap_or(0);
                                let len = u16le(extra, at + 2).unwrap_or(0) as usize;
                                if at + 4 + len > extra.len() {
                                    break;
                                }
                                if tag == want {
                                    out.push(&extra[at + 4..at + 4 + len]);
                                }
                                at += 4 + len;
                            }
                            out
                        }
                        for tag in [
                            0x5455u16, 0x000a, 0x7875, 0x7855, 0x756e, 0x000d, 0x6375, 0x7075,
                            0x5855, 0x2605, 0x554e, 0x0017, 0x0014, 0x0015, 0x0016, 0x0019, 0x0021,
                            0x0022, 0x0023, 0x4453, 0x000f, 0x0018, 0x0020, 0x2705, 0x2805, 0x0007,
                            0x0009, 0x0065, 0x0066, 0x4690, 0xa11e,
                        ] {
                            let central = bodies(extra, tag);
                            let local_b = bodies(local_extra, tag);
                            // UT claiming mtime locally MUST
                            // carry it centrally too; local-only
                            // is a streaming-vs-directory
                            // timestamp split.
                            if tag == 0x5455
                                && central.is_empty()
                                && local_b
                                    .first()
                                    .is_some_and(|l| l.first().is_some_and(|b| b & 1 != 0))
                            {
                                f.warning(
                                    "zip.extra-local-mismatch",
                                    format!(
                                        "entry {name:?} extended-timestamp extra claims mtime in the local header only; directory readers see no timestamp"
                                    ),
                                );
                            }
                            // Ownership/mode/strong extras
                            // present on one side only:
                            // directory readers and streaming
                            // readers see different identity
                            // metadata. (Timestamp extras
                            // have spec'd one-sided shapes;
                            // name/comment twins are judged
                            // by their own arms.)
                            // Name/signature extras are in
                            // the same class: a Unicode-path,
                            // alternate-name, or certificate
                            // claim in one header only splits
                            // streaming vs directory readers
                            // on the name or signature.
                            if matches!(
                                tag,
                                0x000a
                                    | 0x7875
                                    | 0x7855
                                    | 0x756e
                                    | 0x0017
                                    | 0x7075
                                    | 0x2605
                                    | 0x554e
                                    | 0x0014
                                    | 0x0015
                                    | 0x0016
                                    | 0x0019
                                    | 0x0021
                                    | 0x0022
                                    | 0x0023
                                    | 0x4453
                                    | 0x000f
                                    | 0x0018
                                    | 0x0020
                                    | 0x2705
                                    | 0x2805
                                    | 0x0007
                                    | 0x0009
                                    | 0x0065
                                    | 0x0066
                                    | 0x4690
                                    | 0xa11e
                            ) && central.is_empty() != local_b.is_empty()
                            {
                                f.warning(
                                    "zip.extra-one-sided",
                                    format!(
                                        "entry {name:?} extra {tag:#06x} is present in only one header; readers split on the metadata"
                                    ),
                                );
                            }
                            if let (Some(c), Some(l)) = (central.first(), local_b.first()) {
                                // UT central copies may carry
                                // only mtime; compare the
                                // mtime claim, not raw length.
                                // UX central is atime+mtime;
                                // the local copy may append
                                // uid/gid past those 8 bytes.
                                let agree = if tag == 0x5455 {
                                    // Every time both copies
                                    // actually carry must
                                    // agree, not only mtime
                                    // (central may carry
                                    // mtime only).
                                    fn times<'a>(body: &'a [u8]) -> [Option<&'a [u8]>; 3] {
                                        let flags = body.first().copied().unwrap_or(0);
                                        let mut out = [None; 3];
                                        let mut at = 1usize;
                                        for (i, slot) in out.iter_mut().enumerate() {
                                            if flags & (1 << i) != 0 {
                                                *slot = body.get(at..at + 4);
                                                at += 4;
                                            }
                                        }
                                        out
                                    }
                                    let (ct, lt) = (times(c), times(l));
                                    (0..3).all(|i| {
                                        ct[i].is_none() || lt[i].is_none() || ct[i] == lt[i]
                                    })
                                } else if tag == 0x5855 {
                                    c.get(..8) == l.get(..8)
                                } else {
                                    c == l
                                };
                                if !agree {
                                    f.warning(
                                        "zip.extra-local-mismatch",
                                        format!(
                                            "entry {name:?} extra {tag:#06x} disagrees between local and central headers; readers split on the metadata"
                                        ),
                                    );
                                }
                            }
                        }
                    }
                    let local_comp_field = u32le(data, local + 18).unwrap_or(0);
                    let local_uncomp_field = u32le(data, local + 22).unwrap_or(0);
                    let mut at = 0usize;
                    let mut malformed = false;
                    let mut local_zip64_seen = 0usize;
                    let mut local_aes: Vec<(u16, u8, u16)> = Vec::new();
                    while at < local_extra.len() {
                        let (Some(tag), Some(len)) =
                            (u16le(local_extra, at), u16le(local_extra, at + 2))
                        else {
                            malformed = true;
                            break;
                        };
                        if at + 4 + len as usize > local_extra.len() {
                            malformed = true;
                            break;
                        }
                        if tag == 0x9901 {
                            let body = &local_extra[at + 4..at + 4 + len as usize];
                            if body.len() == 7 && &body[2..4] == b"AE" {
                                local_aes.push((
                                    u16le(body, 0).unwrap_or(0),
                                    body[4],
                                    u16le(body, 5).unwrap_or(0),
                                ));
                            } else {
                                malformed = true;
                            }
                        }
                        if tag == 0x0001 {
                            local_zip64_seen += 1;
                            let body = &local_extra[at + 4..at + 4 + len as usize];
                            // Exact body length, as in the
                            // directory: trailing values are a
                            // reader split.
                            let expected = 8 * [local_uncomp_field, local_comp_field]
                                .iter()
                                .filter(|v| **v == 0xffff_ffff)
                                .count();
                            if body.len() != expected {
                                malformed = true;
                            }
                            let mut off = 0usize;
                            let mut values: Vec<u64> = Vec::new();
                            while off + 8 <= body.len() {
                                values.push(u64le(body, off).unwrap_or(0));
                                off += 8;
                            }
                            let saturated = local_uncomp_field == 0xffff_ffff
                                || local_comp_field == 0xffff_ffff;
                            if !saturated && !body.is_empty() {
                                malformed = true;
                            }
                            // APPNOTE 4.5.3: the local ZIP64
                            // extra MUST include both sizes —
                            // both classic fields saturated,
                            // unlike the central copy where
                            // only saturated fields appear.
                            if local_uncomp_field != 0xffff_ffff || local_comp_field != 0xffff_ffff
                            {
                                malformed = true;
                            }
                            // Order: uncompressed, then
                            // compressed, each only when its
                            // classic field saturates.
                            let mut idx = 0usize;
                            if local_uncomp_field == 0xffff_ffff {
                                if values.get(idx) != Some(&uncomp64) {
                                    malformed = true;
                                }
                                idx += 1;
                            }
                            if local_comp_field == 0xffff_ffff && values.get(idx) != Some(&comp64) {
                                malformed = true;
                            }
                        }
                        at += 4 + len as usize;
                    }
                    if local_zip64_seen > 1 {
                        malformed = true;
                    }
                    // Local AES extra must agree with the
                    // central one a directory reader trusts.
                    if method == 99 {
                        match (aes_info, local_aes.as_slice()) {
                            (Some(cd_aes), [local_aes]) if cd_aes == *local_aes => {}
                            (Some(cd_aes), [local_aes]) if cd_aes != *local_aes => {
                                f.refusal(
                                    "zip.aes-local-mismatch",
                                    format!(
                                        "entry {name:?}: local AES extra {local_aes:?} disagrees with the directory {cd_aes:?}"
                                    ),
                                );
                            }
                            // WinZip AE stores the AES extra
                            // in both headers; central-only
                            // leaves streaming readers unable
                            // to learn strength/actual method.
                            (Some(_), []) => f.refusal(
                                "zip.aes-local-missing",
                                format!(
                                    "entry {name:?} carries its WinZip AES extra in the directory only, not the local header"
                                ),
                            ),
                            (Some(_), _) => f.refusal(
                                "zip.aes-local-mismatch",
                                format!("entry {name:?} carries duplicate local AES extras"),
                            ),
                            _ => {}
                        }
                    } else if !local_aes.is_empty() {
                        f.warning(
                            "zip.aes-extra-without-method",
                            format!(
                                "entry {name:?} carries a local WinZip AES extra but method {method}"
                            ),
                        );
                    }
                    if malformed {
                        f.refusal(
                            "zip.local-extra-malformed",
                            format!(
                                "entry {name:?} local extra field does not tile cleanly or its ZIP64 values disagree with the directory"
                            ),
                        );
                    }
                } else {
                    f.refusal(
                        "zip.local-extra-malformed",
                        format!("entry {name:?} local extra field runs past end of file"),
                    );
                }
                let data_start = (local as u64)
                    .saturating_add(30)
                    .saturating_add(local_nl as u64)
                    .saturating_add(local_el as u64);
                let mut data_end = data_start.saturating_add(comp64);
                // Data descriptor (flag bit 3): the values a
                // streaming reader trusts must agree with the
                // directory, and the descriptor bytes are part
                // of this entry's extent for overlap purposes.
                if flags & 0x0008 != 0 {
                    let desc_at = usize::try_from(data_end).unwrap_or(usize::MAX);
                    let has_sig = data.get(desc_at..desc_at.saturating_add(4))
                        == Some(b"PK\x07\x08".as_slice());
                    let values_at = if has_sig { desc_at + 4 } else { desc_at };
                    // CRC-32 is always 4 bytes; only the
                    // sizes widen to 8 in ZIP64. Reading
                    // three 8-byte fields accepted a forged
                    // descriptor spec readers parse as a
                    // different comp size, and refused the
                    // honest one.
                    let wide = comp == 0xffff_ffff || uncomp == 0xffff_ffff;
                    let size_field = |o: usize| -> Option<u64> {
                        let at = values_at.checked_add(o)?;
                        if wide {
                            u64le(data, at)
                        } else {
                            u32le(data, at).map(|v| v as u64)
                        }
                    };
                    let step = if wide { 8 } else { 4 };
                    match (
                        u32le(data, values_at).map(|v| v as u64),
                        size_field(4),
                        size_field(4 + step),
                    ) {
                        (Some(d_crc), Some(d_comp), Some(d_uncomp)) => {
                            if d_crc != cd_crc as u64 || d_comp != comp64 || d_uncomp != uncomp64 {
                                f.refusal(
                                    "zip.descriptor-mismatch",
                                    format!(
                                        "entry {name:?}: data descriptor (crc {d_crc:#x}, {d_comp}/{d_uncomp}) disagrees with the directory (crc {cd_crc:#x}, {comp64}/{uncomp64})"
                                    ),
                                );
                            }
                            data_end = (values_at as u64).saturating_add(4 + 2 * step as u64);
                        }
                        _ => f.refusal(
                            "zip.descriptor-truncated",
                            format!("entry {name:?} data descriptor runs past end of file"),
                        ),
                    }
                }
                if local >= cd_start {
                    f.refusal(
                        "zip.local-in-directory",
                        format!("entry {name:?} local header lies inside the central directory"),
                    );
                }
                if data_end > cd_start as u64 && local < cd_start {
                    f.refusal(
                        "zip.data-overlaps-directory",
                        format!("entry {name:?} data extent overlaps the central directory"),
                    );
                }
                if data_end > data.len() as u64 {
                    f.refusal(
                        "zip.data-past-eof",
                        format!("entry {name:?} data extent runs past end of file"),
                    );
                }
                // Whole local extent (header + data +
                // descriptor): a following local header
                // inside this span aliases these bytes, even
                // when this entry's data is empty.
                extents.push((local as u64, data_end, name.clone()));
            }
            _ => {
                if !probe.multi_disk {
                    f.refusal(
                        "zip.local-header-missing",
                        format!("entry {name:?} points at no local header (offset {local64})"),
                    );
                }
            }
        }
        audit.entries_walked += 1;
        match pos.checked_add(46 + nl as usize + el as usize + cl as usize) {
            Some(next) => pos = next,
            None => {
                f.refusal(
                    "zip.cd-truncated",
                    "central directory offset overflow".into(),
                );
                break;
            }
        }
    }
    // Overlapping local data extents (aliased bytes).
    extents.sort_by_key(|&(start, _, _)| start);
    // A complete local entry in a region no directory
    // record references (prefix before the first entry,
    // gaps, tail before the directory) is a smuggled
    // second payload: streaming readers extract it, the
    // directory audit otherwise called the file clean
    // (and probe reported encrypted_entries = 0 beside an
    // encrypted smuggled entry). A non-ZIP SFX stub has
    // no parseable local entry and stays unjudged.
    {
        let mut regions: Vec<(usize, usize)> = Vec::new();
        let mut cursor = 0u64;
        for (start, end, _) in &extents {
            if *start > cursor {
                regions.push((cursor as usize, *start as usize));
            }
            cursor = cursor.max(*end);
        }
        if cursor < cd_start as u64 {
            regions.push((cursor as usize, cd_start));
        }
        if let Some((at, name)) = crate::probe::smuggled_local_in(data, &regions, cd_start) {
            f.refusal(
                "zip.smuggled-local-entry",
                format!(
                    "unreferenced local entry {name:?} at offset {at} (complete entry no directory record names)"
                ),
            );
        }
    }
    let mut furthest: Option<(u64, &str)> = None;
    for (start, end, name) in &extents {
        if let Some((prev_end, prev_name)) = furthest {
            if *start < prev_end {
                f.refusal(
                    "zip.data-overlap",
                    format!(
                        "entries {prev_name:?} and {name:?} overlap in local data (aliased bytes)"
                    ),
                );
            } else if *start > prev_end {
                // Bytes no entry references, between two local
                // extents: a deleted entry's remains or a
                // smuggled second payload. (Bytes before the
                // first extent are the SFX-stub shape and are
                // not judged here.)
                f.warning(
                    "zip.unreferenced-bytes",
                    format!(
                        "{} unreferenced byte(s) between entries {prev_name:?} and {name:?} (gap no entry names)",
                        start - prev_end
                    ),
                );
            }
        }
        if furthest.is_none_or(|(prev_end, _)| *end > prev_end) {
            furthest = Some((*end, name.as_str()));
        }
    }
    // Unreferenced bytes after the last local extent, and
    // between the central directory and the EOCD (a ZIP64
    // record + locator exactly filling that gap is the one
    // legitimate shape).
    if let Some((furthest_end, _)) = furthest {
        if furthest_end < cd_start as u64 {
            f.warning(
                "zip.unreferenced-bytes",
                format!(
                    "{} unreferenced byte(s) between the last entry and the central directory (gap no entry names)",
                    cd_start as u64 - furthest_end
                ),
            );
        }
    } else if probe.entries_total == 0 && cd_start > 0 {
        f.warning(
            "zip.unreferenced-bytes",
            format!(
                "{cd_start} unreferenced byte(s) before the empty central directory (no entry names them)"
            ),
        );
    }
    if let Some(eocd) = crate::probe::find_eocd(data) {
        let cd_end = probe
            .central_dir_offset
            .saturating_add(probe.central_dir_size);
        if cd_end < eocd as u64 {
            let gap = eocd as u64 - cd_end;
            let zip64_shape = gap >= 76
                && data.get(cd_end as usize..cd_end as usize + 4) == Some(b"PK\x06\x06".as_slice())
                && data.get(eocd - 20..eocd - 16) == Some(b"PK\x06\x07".as_slice())
                && u64le(data, cd_end as usize + 4).is_some_and(|size| {
                    cd_end
                        .checked_add(12)
                        .and_then(|v| v.checked_add(size))
                        .is_some_and(|end| end == (eocd - 20) as u64)
                });
            if !zip64_shape {
                f.warning(
                    "zip.unreferenced-bytes",
                    format!(
                        "{gap} unreferenced byte(s) between the central directory and the end-of-directory record"
                    ),
                );
            }
        }
    }
    for parent in file_is_parent_names(names.iter().map(|n| (n.as_str(), n.ends_with('/')))) {
        f.refusal(
            "zip.file-is-parent",
            format!("{parent:?} is both a file and a parent directory"),
        );
    }
    // Aggregate declared totals against the shared budget.
    match (aggregate_unpacked, aggregate_packed) {
        (Some(total), Some(packed)) => {
            let limits = crate::extraction_limits();
            if total > limits.max_total_bytes {
                f.refusal(
                    "zip.aggregate-total",
                    format!(
                        "declared unpacked total {total} bytes, over the {} extraction budget",
                        limits.max_total_bytes
                    ),
                );
            } else if ratio_budget_refuses(total, Some(packed)) {
                f.refusal(
                    "zip.aggregate-ratio",
                    "aggregate expansion refuses the decompression-bomb ratio budget".into(),
                );
            }
        }
        _ => f.refusal(
            "zip.aggregate-overflow",
            "declared sizes overflow u64 in aggregate: the directory is forged".into(),
        ),
    }
    if !audit.scan_capped
        && audit.entries_walked as u64 == probe.entries_total
        && (pos as u64)
            != probe
                .central_dir_offset
                .saturating_add(probe.central_dir_size)
    {
        f.refusal(
            "zip.cd-size-mismatch",
            format!(
                "walked directory ends at {pos}, declared size ends at {}",
                probe
                    .central_dir_offset
                    .saturating_add(probe.central_dir_size)
            ),
        );
    }
    for group in find_name_collisions(names.iter().map(|n| n.as_str())) {
        f.refusal(
            "zip.windows-collision",
            format!(
                "names collide on Windows/macOS filesystems: {}",
                group.names.join(" / ")
            ),
        );
    }
    audit.findings = f.list;
    audit.findings_truncated = f.truncated;
    audit
}

// ------------------------------------------------------------ TAR

/// Parse pax extended-header records (`"len key=value\n"`).
/// Strict: every length must land exactly on the next record,
/// keys are non-empty ASCII without `=`/NUL, values carry no
/// NUL, and the record count is capped. Any deviation is an
/// error naming the offset — a lenient parse here is how a
/// forged `path=` slips past a checker that read a different
/// record boundary than the extractor.
/// Strict pax integer: decimal digits only. Rust's `u64`
/// parser also accepts a leading `+`, which no pax writer
/// emits and other tar readers reject (the round-6 octal
/// `+` shape in pax clothing).
pub(crate) fn pax_u64(text: &str) -> Option<u64> {
    // Canonical decimal: no leading zeros.
    if text.is_empty()
        || !text.bytes().all(|b| b.is_ascii_digit())
        || (text.len() > 1 && text.starts_with('0'))
    {
        return None;
    }
    text.parse().ok()
}

/// Strict pax timestamp: optional `-`, digits, optional
/// fractional part. Anything else is a forged override.
fn pax_time_ok(text: &str) -> bool {
    // Bounded: whole seconds within the representable
    // date range writers emit (year 0..=9999) and at
    // most nanosecond fraction digits. A 30-digit
    // override overflowed/clamped in readers that parse
    // it into time_t/i64 while auditing clean here.
    let (negative, text) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text),
    };
    let (whole, frac) = match text.split_once('.') {
        Some((w, f)) => (w, Some(f)),
        None => (text, None),
    };
    if whole.is_empty()
        || (whole.len() > 1 && whole.starts_with('0'))
        || (negative && whole == "0" && frac.is_none_or(|f| f.bytes().all(|b| b == b'0')))
        || !whole.bytes().all(|b| b.is_ascii_digit())
        || frac
            .is_some_and(|f| f.is_empty() || f.len() > 9 || !f.bytes().all(|b| b.is_ascii_digit()))
    {
        return false;
    }
    match whole.parse::<u64>() {
        Ok(v) if negative => v <= 62_135_596_800,
        Ok(v) => v <= 253_402_300_799,
        Err(_) => false,
    }
}

pub fn parse_pax_records(data: &[u8]) -> Result<BTreeMap<String, String>, String> {
    let pairs = parse_pax_pairs(data)?;
    let mut out = BTreeMap::new();
    for (key, value) in pairs {
        out.insert(key, value);
    }
    Ok(out)
}

/// Raw pax records in order, repeats preserved: sparse 0.0
/// chunk pairs repeat offset/numbytes keys, and collapsing
/// them into a map loses pairing/count the audit must judge.
pub(crate) fn parse_pax_pairs(data: &[u8]) -> Result<Vec<(String, String)>, String> {
    let mut out: Vec<(String, String)> = Vec::new();
    let mut seen_keys: HashSet<String> = HashSet::new();
    let mut pos = 0usize;
    while pos < data.len() {
        if out.len() >= 1024 {
            return Err("more than 1024 pax records".into());
        }
        let rest = &data[pos..];
        let space = rest
            .iter()
            .position(|&b| b == b' ')
            .ok_or_else(|| format!("pax record at {pos} has no length separator"))?;
        if space == 0 || space > 10 {
            return Err(format!("pax record at {pos} has a bogus length field"));
        }
        let len_text = std::str::from_utf8(&rest[..space])
            .map_err(|_| format!("pax record at {pos} length is not ASCII"))?;
        if !len_text.bytes().all(|b| b.is_ascii_digit())
            || (len_text.len() > 1 && len_text.starts_with('0'))
        {
            return Err(format!(
                "pax record at {pos} length is not canonical decimal"
            ));
        }
        let len: usize = len_text
            .parse()
            .map_err(|_| format!("pax record at {pos} length overflows"))?;
        // Length includes its own digits, the space, and \n.
        if len < space + 2 || pos + len > data.len() {
            return Err(format!(
                "pax record at {pos} declares {len} bytes, out of bounds"
            ));
        }
        let record = &data[pos..pos + len];
        if record.last() != Some(&b'\n') {
            return Err(format!("pax record at {pos} does not end with newline"));
        }
        let body = &record[space + 1..len - 1];
        let eq = body
            .iter()
            .position(|&b| b == b'=')
            .ok_or_else(|| format!("pax record at {pos} has no key=value"))?;
        let key = std::str::from_utf8(&body[..eq])
            .map_err(|_| format!("pax record at {pos} key is not UTF-8"))?;
        if key.is_empty() || !key.bytes().all(|b| b.is_ascii_graphic() && b != b'=') {
            return Err(format!("pax record at {pos} has a bogus key"));
        }
        let value = &body[eq + 1..];
        if value.contains(&0) {
            return Err(format!("pax record at {pos} value contains NUL"));
        }
        // Control bytes (an embedded newline above all) in a
        // value forge extra lines in every surface that
        // shows the override; no pax value needs them.
        if value.iter().any(|&b| b < 0x20 && b != b'\t' || b == 0x7f) {
            return Err(format!("pax record at {pos} value contains control bytes"));
        }
        // Pax values are UTF-8 by spec; a lossy rendering
        // of path=/linkpath= is a different name than the
        // one an extractor may read.
        let value = std::str::from_utf8(value)
            .map_err(|_| format!("pax record at {pos} value is not UTF-8"))?;
        // C1 controls and bidi/variation format
        // characters forge/repaint lines exactly as the
        // ASCII controls refused above.
        if value
            .chars()
            .any(|c| (c.is_control() && c != '\t') || crate::is_invisible_format(c))
        {
            return Err(format!(
                "pax record at {pos} value contains control/format characters"
            ));
        }
        // Duplicate keys are a checker/extractor split: one
        // reader takes the first path=, another the last.
        // Sparse 0.0 legitimately repeats offset/numbytes
        // pairs (one per chunk); those two keys may repeat,
        // with the map keeping the last pair and the audit
        // validating the values it can see.
        if seen_keys.contains(key) && !matches!(key, "GNU.sparse.offset" | "GNU.sparse.numbytes") {
            return Err(format!("pax record at {pos} duplicates key {key:?}"));
        }
        seen_keys.insert(key.to_string());
        out.push((key.to_string(), value.to_string()));
        pos += len;
    }
    Ok(out)
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct TarAudit {
    pub findings: Vec<Finding>,
    pub findings_truncated: bool,
    pub headers_walked: usize,
    pub duplicate_names: Vec<String>,
    pub scan_capped: bool,
    pub trailing_nonzero_bytes: usize,
}

fn tar_octal(field: &[u8]) -> Option<u64> {
    if field.first().is_some_and(|b| b & 0x80 != 0) {
        let mut v: u64 = (field[0] & 0x7f) as u64;
        for &b in &field[1..] {
            // checked_shl only rejects shift amounts;
            // bits shifted out wrapped 2^88 to 0.
            v = v.checked_mul(256)?.checked_add(b as u64)?;
        }
        return Some(v);
    }
    // Exact grammar, no trim/repair: optional leading
    // spaces, at least one octal digit, then only spaces
    // and/or NUL terminators. Blank fields, tabs, and
    // bytes smuggled after the NUL are not values other
    // readers agree on. (Checksum "%06o\\0 " and size
    // "%011o\\0" both fit.)
    let mut i = 0usize;
    while i < field.len() && field[i] == b' ' {
        i += 1;
    }
    let start = i;
    while i < field.len() && (b'0'..=b'7').contains(&field[i]) {
        i += 1;
    }
    if i == start {
        return None;
    }
    if field[i..].iter().any(|&b| b != b' ' && b != 0) {
        return None;
    }
    // A digit after terminator padding is a second value.
    let digits = std::str::from_utf8(&field[start..i]).ok()?;
    u64::from_str_radix(digits, 8).ok()
}

pub(crate) fn tar_cstr(field: &[u8]) -> String {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    String::from_utf8_lossy(&field[..end]).into_owned()
}

/// Walk tar headers with the same suspicion as the ZIP audit:
/// checksums, pax/GNU name overrides actually parsed, link
/// targets classified, duplicates and appended data named.
pub fn audit_tar(data: &[u8]) -> TarAudit {
    let mut f = Findings::default();
    let mut audit = TarAudit::default();
    if data.len() < 512 {
        f.refusal("tar.too-short", "shorter than one tar header block".into());
        audit.findings = f.list;
        audit.findings_truncated = f.truncated;
        return audit;
    }
    let mut pos = 0usize;
    // Pax and GNU overrides are separate slots in core,
    // and pax path/linkpath wins over GNU longname/
    // longlink regardless of header order; a single
    // last-wins slot judged the safe GNU name while core
    // listed the escaping pax name.
    let mut pending_pax_name: Option<String> = None;
    let mut pending_pax_link: Option<String> = None;
    let mut pending_gnu_name: Option<String> = None;
    let mut pending_gnu_link: Option<String> = None;
    let mut pending_pax_size: Option<u64> = None;
    let mut pending_sparse_realsize: Option<u64> = None;
    let mut pending_sparse10_realsize: Option<u64> = None;
    // Global pax (`g`) applies to every following entry
    // until overridden, per core; judging only the dummy
    // header names called a global ../evil clean.
    let mut global_name: Option<String> = None;
    let mut global_link: Option<String> = None;
    let mut global_pax_size: Option<u64> = None;
    let mut global_sparse_realsize: Option<u64> = None;
    let mut global_applied = false;
    // Pax owner overrides supersede the header uname/gname
    // for the next entry (x) or every following entry (g):
    // header-owner judging must not fire on a superseded
    // header identity.
    // (uname, gname, uid, gid) claims from pax headers,
    // judged against the following entry's effective
    // identity: a name claim in the override beside an id
    // claim in the entry header (or vice versa) is the
    // same owner split as both in one header.
    type OwnerClaims = (Option<String>, Option<String>, Option<u64>, Option<u64>);
    let mut pending_owner: OwnerClaims = (None, None, None, None);
    let mut global_owner: OwnerClaims = (None, None, None, None);
    let mut names: Vec<String> = Vec::new();
    let mut name_kinds: Vec<(String, bool)> = Vec::new();
    let mut aggregate: Option<u64> = Some(0);
    let mut seen: HashMap<String, usize> = HashMap::new();
    // Cap a stored name/link override: a 100 KB global pax
    // path cloned into every entry's name lists was
    // amplification from a ~10 MB input. Past the name cap
    // the entry is refusal-bound anyway; keep enough to
    // judge it unsafe, not enough to multiply.
    fn cap_override(name: Option<String>, f: &mut Findings) -> Option<String> {
        name.map(|mut n| {
            if n.len() > 4096 {
                f.refusal(
                    "tar.pax-name-too-long",
                    format!(
                        "pax/GNU name override is {} bytes, over the 4096-byte cap",
                        n.len()
                    ),
                );
                let mut end = 4097;
                while !n.is_char_boundary(end) {
                    end -= 1;
                }
                n.truncate(end);
            }
            n
        })
    }
    loop {
        if audit.headers_walked >= MAX_AUDIT_ENTRIES {
            audit.scan_capped = true;
            f.warning(
                "tar.scan-capped",
                format!("audit stopped at {MAX_AUDIT_ENTRIES} headers; the rest were not examined"),
            );
            break;
        }
        let Some(block) = data.get(pos..pos + 512) else {
            if pos != data.len() {
                f.refusal(
                    "tar.truncated",
                    format!("data ends mid-header at {pos} of {}", data.len()),
                );
            } else if audit.headers_walked > 0 {
                f.warning(
                    "tar.no-end-marker",
                    "no end-of-archive zero blocks: the stream may be truncated".into(),
                );
            }
            break;
        };
        if block.iter().all(|&b| b == 0) {
            if data.len() - pos < 1024 {
                f.warning(
                    "tar.short-end-marker",
                    "end-of-archive marker is a single zero block, not two".into(),
                );
            }
            audit.trailing_nonzero_bytes = data[pos..].iter().filter(|&&b| b != 0).count();
            if audit.trailing_nonzero_bytes > 0 {
                f.warning(
                    "tar.trailing-data",
                    format!(
                        "{} non-zero byte(s) after the end-of-archive marker (appended entries some readers still see)",
                        audit.trailing_nonzero_bytes
                    ),
                );
            }
            break;
        }
        // Header checksum (unsigned or signed sum).
        let stored = tar_octal(&block[148..156]);
        let unsigned: u64 = block
            .iter()
            .enumerate()
            .map(|(i, &b)| {
                if (148..156).contains(&i) {
                    0x20
                } else {
                    b as u64
                }
            })
            .sum();
        let signed: i64 = block
            .iter()
            .enumerate()
            .map(|(i, &b)| {
                if (148..156).contains(&i) {
                    0x20
                } else {
                    b as i8 as i64
                }
            })
            .sum();
        if stored.is_none_or(|s| s != unsigned && s as i64 != signed) {
            f.refusal(
                "tar.bad-checksum",
                format!("header at {pos} checksum mismatch; offsets past it cannot be trusted"),
            );
            break;
        }
        audit.headers_walked += 1;
        let typeflag = block[156];
        let Some(size) = tar_octal(&block[124..136]) else {
            f.refusal(
                "tar.bad-size",
                format!("header at {pos} size field does not parse"),
            );
            break;
        };
        // A pax size override is the authoritative extent
        // for the next real entry (header size is often 0
        // for large files); walking by the header size
        // mislands every following header and undercounts
        // the aggregate a forged override inflates.
        let is_override = matches!(typeflag, b'x' | b'g' | b'L' | b'K' | b'N');
        if is_override
            && (pending_pax_name.is_some()
                || pending_pax_link.is_some()
                || pending_gnu_name.is_some()
                || pending_gnu_link.is_some()
                || pending_pax_size.is_some()
                || pending_sparse_realsize.is_some())
        {
            f.warning(
                "tar.dangling-override",
                format!(
                    "override header at {pos} follows an unconsumed pax/GNU override; readers split on which applies"
                ),
            );
            // Core keeps per-kind pending slots: L then an
            // unrelated x still applies the longname, and
            // x size= then L still applies the size.
            // Clearing here judged the dummy header instead.
        }
        // A volume header consumes no override either:
        // letting it take the pending pax size hid the
        // whole following entry from the walk.
        let pax_size = if is_override || typeflag == b'V' {
            None
        } else {
            pending_pax_size.take().or(global_pax_size)
        };
        if let Some(pax) = pax_size {
            if size != 0 && pax != size {
                f.warning(
                    "tar.pax-size-mismatch",
                    format!(
                        "pax size override {pax} disagrees with header size {size}; readers split on which extent they walk"
                    ),
                );
            }
        }
        let effective_size = pax_size.unwrap_or(size);
        let data_at = pos + 512;
        let padded = effective_size.div_ceil(512).saturating_mul(512);
        let next = (data_at as u64).saturating_add(padded);
        if next > data.len() as u64 {
            f.refusal(
                "tar.truncated",
                format!("entry at {pos} declares {effective_size} bytes running past end of file"),
            );
            break;
        }
        let body = &data[data_at..data_at + effective_size as usize];
        if data[data_at + effective_size as usize..next as usize]
            .iter()
            .any(|&b| b != 0)
        {
            f.warning(
                "tar.nonzero-padding",
                format!("entry at {pos} has non-zero bytes in its block padding (smuggled data)"),
            );
        }
        if block[257..263].starts_with(b"ustar")
            && !(block[257..263] == *b"ustar " && block[263..265] == *b" \0")
            && !(block[257..263] == *b"ustar\0" && block[263..265] == *b"00")
        {
            f.warning(
                "tar.bad-magic-version",
                format!("header at {pos} has a malformed ustar magic/version"),
            );
        }
        // Only empty (v7) or ustar magics are defined; a
        // forged magic beside ustar-tail fields (prefix/
        // uname/dev) renames the entry for layout-assuming
        // readers while auditing under the plain name. A v7
        // header's tail is padding: non-zero bytes there
        // are the same smuggled shape. The ustar tail pad
        // (500..512) likewise carries no field.
        if !block[257..263].starts_with(b"ustar") {
            if block[257..265].iter().any(|&b| b != 0) {
                f.warning(
                    "tar.bad-magic-version",
                    format!(
                        "header at {pos} carries a non-ustar magic; readers split on the header layout"
                    ),
                );
            } else if block[265..512].iter().any(|&b| b != 0) && typeflag != b'S' {
                f.warning(
                    "tar.v7-tail",
                    format!(
                        "v7 header at {pos} carries ustar-tail fields; layout-assuming readers read a different entry"
                    ),
                );
            }
        } else if block[500..512].iter().any(|&b| b != 0) {
            f.warning(
                "tar.header-padding",
                format!("header at {pos} has non-zero bytes in its tail padding (smuggled data)"),
            );
        }
        let header_name = {
            let name = tar_cstr(&block[0..100]);
            // The prefix field exists only in ustar/GNU
            // headers; in v7/sparse layouts those bytes are
            // other fields and must not rename the entry.
            let prefix = if block[257..263].starts_with(b"ustar") && typeflag != b'S' {
                tar_cstr(&block[345..500])
            } else {
                String::new()
            };
            if prefix.is_empty() {
                name
            } else {
                format!("{prefix}/{name}")
            }
        };
        // Base-256 encoding for a value that fits the
        // field's octal capacity: readers split on signed
        // vs unsigned and on which fields may use it.
        for (field, what, octal_max) in [
            (&block[100..108], "mode", 0o7_777_777u64),
            (&block[108..116], "uid", 0o7_777_777),
            (&block[116..124], "gid", 0o7_777_777),
            (&block[124..136], "size", 0o77_777_777_777),
            (&block[136..148], "mtime", 0o77_777_777_777),
        ] {
            if field[0] & 0x80 != 0 && tar_octal(field).is_some_and(|v| v <= octal_max) {
                f.warning(
                    "tar.base256-small-field",
                    format!(
                        "header at {pos} {what} field uses base-256 for a value that fits octal; readers split on the encoding"
                    ),
                );
            }
        }
        // Non-zero bytes after a fixed field's NUL
        // terminator: C readers stop at the NUL, fixed-width
        // readers see a second value smuggled in the same
        // field (the GNU longname shape, in the header
        // itself). Prefix/uname/gname exist only in ustar
        // layouts, and the GNU sparse header reuses that
        // region for its sparse map, so both are gated.
        {
            let ustar = block[257..263].starts_with(b"ustar");
            let fields: [(&[u8], &str, bool); 5] = [
                (&block[0..100], "name", true),
                (&block[157..257], "link name", true),
                (&block[345..500], "prefix", ustar && typeflag != b'S'),
                (&block[265..297], "user name", ustar && typeflag != b'S'),
                (&block[297..329], "group name", ustar && typeflag != b'S'),
            ];
            for (field, what, judged) in fields {
                if !judged {
                    continue;
                }
                if let Some(nul) = field.iter().position(|&b| b == 0) {
                    if field[nul + 1..].iter().any(|&b| b != 0) {
                        f.warning(
                            "tar.field-after-nul",
                            format!(
                                "header at {pos} carries bytes after the {what} field's NUL terminator; readers split on the value"
                            ),
                        );
                    }
                }
            }
        }
        // Owner name fields and device numbers: control/
        // bidi/non-UTF-8 uname/gname repaint every
        // surface that shows them, and devmajor/devminor
        // on a non-device entry are forged identity
        // fields readers split on. ustar-only fields;
        // the GNU sparse header reuses the region.
        if block[257..263].starts_with(b"ustar") && typeflag != b'S' {
            for (field, what) in [
                (&block[265..297], "user name"),
                (&block[297..329], "group name"),
            ] {
                let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
                let raw = &field[..end];
                let judged = match std::str::from_utf8(raw) {
                    Ok(text) => text
                        .chars()
                        .any(|c| c.is_control() || crate::is_invisible_format(c)),
                    Err(_) => true,
                };
                if judged {
                    f.warning(
                        "tar.bad-owner-field",
                        format!(
                            "header at {pos} {what} field is not plain UTF-8 text; readers decode/show it differently"
                        ),
                    );
                }
            }
            if !matches!(typeflag, b'3' | b'4') {
                for (field, what) in [
                    (&block[329..337], "devmajor"),
                    (&block[337..345], "devminor"),
                ] {
                    let blank = field.iter().all(|&b| b == 0 || b == b' ');
                    if !blank && tar_octal(field).is_none_or(|v| v != 0) {
                        f.warning(
                            "tar.dev-fields",
                            format!("header at {pos} carries a {what} value on a non-device entry"),
                        );
                    }
                }
            }
        }
        if is_override || typeflag == b'V' {
            // Override/volume headers carry the same
            // mode/uid/gid/mtime fields as entries; garbage
            // or setuid there was never judged because the
            // parsing lived in the regular-entry arm.
            match tar_octal(&block[100..108]) {
                Some(mode) if mode & 0o6000 != 0 => f.warning(
                    "tar.setuid-mode",
                    format!(
                        "override header at {pos} stores setuid/setgid mode bits (never applied)"
                    ),
                ),
                Some(_) => {}
                None => f.refusal(
                    "tar.bad-mode",
                    format!("override header at {pos} mode field does not parse"),
                ),
            }
            if tar_octal(&block[108..116]).is_none()
                || tar_octal(&block[116..124]).is_none()
                || tar_octal(&block[136..148]).is_none()
            {
                f.warning(
                    "tar.bad-header-field",
                    format!("override header at {pos} uid/gid/mtime field does not parse"),
                );
            }
            // Header numeric ranges, as pax overrides are
            // bounded: uid/gid are u32 fields (a wider
            // base-256 value truncates, 2^32 to root) and
            // mtime past year 9999 overflowed/clamped.
            if tar_octal(&block[108..116]).is_some_and(|v| v >= u32::MAX as u64)
                || tar_octal(&block[116..124]).is_some_and(|v| v >= u32::MAX as u64)
                || tar_octal(&block[136..148]).is_some_and(|v| v > 253_402_300_799)
            {
                f.warning(
                    "tar.header-field-range",
                    format!(
                        "override header at {pos} uid/gid/mtime field is out of range; readers truncate or clamp it"
                    ),
                );
            }
            // Override-header identity: pre-pax readers
            // extract the override header itself under its
            // name/prefix/linkname, so those fields are
            // judged like a regular entry's.
            // Volume headers too: their name/linkname are
            // archive identity other readers surface.
            if is_override || typeflag == b'V' {
                match classify_entry_name(&header_name) {
                    NameClass::Unsafe(why) => f.refusal(
                        "tar.override-identity",
                        format!("override/volume header at {pos} name {header_name:?}: {why}"),
                    ),
                    NameClass::WindowsHostile(why) => f.warning(
                        "tar.override-identity",
                        format!(
                            "override/volume header at {pos} name {header_name:?} is Windows-hostile: {why}"
                        ),
                    ),
                    NameClass::Safe => {}
                }
                let linkname = tar_cstr(&block[157..257]);
                if !linkname.is_empty() {
                    f.warning(
                        "tar.override-identity",
                        format!(
                            "override/volume header at {pos} carries link target {linkname:?} on a non-link header"
                        ),
                    );
                }
            }
        }
        match typeflag {
            b'x' | b'g' => match parse_pax_records(body) {
                Ok(records) => {
                    // `x` overrides the next entry; `g`
                    // overrides every following entry. Pax
                    // sparse 0.1 carries the real name/size
                    // in GNU.sparse.* beside a dummy header.
                    let mut name = records
                        .get("path")
                        .or_else(|| records.get("GNU.sparse.name"))
                        .cloned();
                    if name.as_deref() == Some("") {
                        f.refusal(
                            "tar.pax-empty-path",
                            "pax path override is empty; the entry name is overridden to nothing"
                                .into(),
                        );
                        name = None;
                    }
                    let mut link = records.get("linkpath").cloned();
                    if link.as_deref() == Some("") {
                        f.refusal(
                            "tar.pax-empty-path",
                            "pax linkpath override is empty; the link target is overridden to nothing".into(),
                        );
                        link = None;
                    }
                    for key in ["mtime", "atime", "ctime"] {
                        if let Some(value) = records.get(key) {
                            if !pax_time_ok(value) {
                                f.refusal(
                                    "tar.pax-bad-time",
                                    format!("pax {key} override {value:?} is not a timestamp"),
                                );
                            }
                        }
                    }
                    let mut size = None;
                    if let Some(sz) = records.get("size") {
                        match pax_u64(sz) {
                            Some(parsed) => size = Some(parsed),
                            None => f.refusal(
                                "tar.pax-bad-size",
                                format!("pax size override {sz:?} is not a number"),
                            ),
                        }
                    }
                    // Sparse expanded size: the budget must
                    // judge the realsize, not stored extent.
                    let mut sparse = None;
                    for key in ["GNU.sparse.realsize", "SCHILY.realsize", "GNU.sparse.size"] {
                        if let Some(rs) = records.get(key) {
                            match pax_u64(rs) {
                                Some(parsed) => sparse = Some(parsed),
                                None => f.refusal(
                                    "tar.pax-bad-size",
                                    format!("pax sparse realsize {rs:?} is not a number"),
                                ),
                            }
                        }
                    }
                    // Sparse map/major shapes core refuses
                    // must not audit as a mere sparse warning.
                    // Sparse identity is a set: major/minor
                    // name a version (0.0, 0.1, or 1.0) and
                    // the 0.1/1.0 forms carry the real name
                    // and size beside a dummy header. A lone
                    // major/minor/name, an unknown pair, or a
                    // version with no realsize is a shape
                    // readers split on, not a sparse entry.
                    {
                        let major = records.get("GNU.sparse.major").map(String::as_str);
                        let minor = records.get("GNU.sparse.minor").map(String::as_str);
                        let has_name = records.contains_key("GNU.sparse.name");
                        if major.is_some() || minor.is_some() || has_name {
                            let version_ok = matches!(
                                (major, minor),
                                (Some("0"), Some("0"))
                                    | (Some("0"), Some("1"))
                                    | (Some("1"), Some("0"))
                            );
                            let name_ok =
                                matches!((major, minor), (Some("0"), Some("0"))) || has_name;
                            if !version_ok || !name_ok || sparse.is_none() {
                                f.refusal(
                                    "tar.sparse-identity",
                                    format!(
                                        "GNU sparse identity (major {major:?}, minor {minor:?}, name {}, realsize {}) is incomplete or not a version readers implement",
                                        if has_name { "present" } else { "absent" },
                                        if sparse.is_some() { "present" } else { "absent" },
                                    ),
                                );
                            }
                        }
                    }
                    // Identity overrides: non-numeric uid/gid
                    // and a non-UTF-8 hdrcharset (readers
                    // split on how path bytes decode) are
                    // forged overrides, not metadata.
                    for key in [
                        "uid",
                        "gid",
                        "SCHILY.devmajor",
                        "SCHILY.devminor",
                        "SUN.devmajor",
                        "SUN.devminor",
                    ] {
                        if let Some(value) = records.get(key) {
                            // ids/dev numbers are u32 fields
                            // in every reader; a wider value
                            // overflowed/clamped there.
                            let sentinel = pax_u64(value) == Some(u32::MAX as u64);
                            // Owner ids past the 16-bit range
                            // truncate to a different owner in
                            // narrow readers, as in ar/cpio.
                            let owner_range = matches!(key, "uid" | "gid")
                                && pax_u64(value).is_some_and(|v| v >= 65_535);
                            if sentinel
                                || owner_range
                                || pax_u64(value).is_none_or(|v| v > u32::MAX as u64)
                            {
                                f.refusal(
                                    "tar.pax-bad-id",
                                    format!("pax {key} override {value:?} is not a number"),
                                );
                            }
                        }
                    }
                    if let Some(comment) = records.get("comment") {
                        if comment
                            .chars()
                            .any(|c| c.is_control() || crate::is_invisible_format(c))
                        {
                            f.warning(
                                "tar.pax-comment-control",
                                "pax comment override contains control/format characters; surfaces showing it repaint"
                                    .into(),
                            );
                        }
                    }
                    if let Some(charset) = records.get("hdrcharset") {
                        if !charset.eq_ignore_ascii_case("UTF-8")
                            && !charset.eq_ignore_ascii_case("UTF8")
                        {
                            f.warning(
                                "tar.pax-hdrcharset",
                                format!(
                                    "pax hdrcharset {charset:?} is not UTF-8; readers split on how header bytes decode"
                                ),
                            );
                        }
                    }
                    // Owner-name overrides: empty overrides
                    // identity to nothing, and a root/wheel
                    // name beside a non-zero id is resolved
                    // to uid/gid 0 by owner-name-lookup
                    // extractors, overriding the audited id.
                    for (name_key, id_key, header_field) in [
                        ("uname", "uid", &block[108..116]),
                        ("gname", "gid", &block[116..124]),
                    ] {
                        if let Some(owner) = records.get(name_key) {
                            if owner
                                .chars()
                                .any(|c| c.is_control() || crate::is_invisible_format(c))
                            {
                                f.warning(
                                    "tar.pax-owner-control",
                                    format!(
                                        "pax {name_key} override contains control/format characters; surfaces showing it repaint"
                                    ),
                                );
                            }
                            if owner.is_empty() {
                                f.refusal(
                                    "tar.pax-empty-owner",
                                    format!(
                                        "pax {name_key} override is empty; the owner identity is overridden to nothing"
                                    ),
                                );
                            } else if matches!(owner.as_str(), "root" | "wheel") {
                                let id = records
                                    .get(id_key)
                                    .and_then(|v| pax_u64(v))
                                    .or_else(|| tar_octal(header_field));
                                if id.is_some_and(|v| v != 0) {
                                    f.warning(
                                        "tar.pax-owner-mismatch",
                                        format!(
                                            "pax {name_key}={owner:?} beside non-zero {id_key}; owner-name-lookup extractors resolve it to 0"
                                        ),
                                    );
                                }
                            }
                        }
                    }
                    // Privilege metadata keys: xattr/ACL/
                    // fflags records honouring extractors
                    // apply (capabilities, ACLs, immutable
                    // flags) — named like setuid mode bits.
                    for key in records.keys() {
                        if key.starts_with("SCHILY.xattr.")
                            || key.starts_with("SCHILY.acl.")
                            || key == "SCHILY.fflags"
                            || key == "SCHILY.ino"
                            || key == "SCHILY.nlink"
                            || key == "SCHILY.dev"
                            || key == "SCHILY.dir"
                            || key.starts_with("LIBARCHIVE.xattr.")
                            || key == "LIBARCHIVE.creationtime"
                            || key == "SUN.holes"
                            || key == "SUN.devmajor"
                            || key == "SUN.devminor"
                        {
                            f.warning(
                                "tar.pax-privilege-metadata",
                                format!(
                                    "pax {key} record carries privilege metadata honouring extractors apply (never applied here)"
                                ),
                            );
                        }
                    }
                    if let Some(filetype) = records.get("SCHILY.filetype") {
                        f.warning(
                            "tar.pax-filetype",
                            format!(
                                "pax SCHILY.filetype={filetype:?} is a kind claim honouring extractors apply over the typeflag"
                            ),
                        );
                    }
                    if records.contains_key("GNU.sparse.map") && sparse.is_none() {
                        f.refusal(
                            "tar.sparse-map",
                            "GNU.sparse.map without a sparse realsize: expanded size is undeclared and the aggregate undercounts it"
                                .into(),
                        );
                    }
                    if let Some(map) = records.get("GNU.sparse.map") {
                        // Exact grammar: whitespace inside the
                        // map is not trimmed into a clean pair.
                        let nums: Option<Vec<u64>> = map.split(',').map(pax_u64).collect();
                        match nums {
                            Some(nums) if nums.len() % 2 == 0 => {
                                let mut prev_end = 0u64;
                                for chunk in nums.chunks(2) {
                                    if chunk[1] == 0
                                        || chunk[0] < prev_end
                                        || chunk[0]
                                            .checked_add(chunk[1])
                                            .is_none_or(|end| sparse.is_some_and(|real| end > real))
                                    {
                                        f.refusal(
                                            "tar.sparse-map",
                                            "GNU.sparse.map chunk runs past the declared sparse size"
                                                .into(),
                                        );
                                        break;
                                    }
                                    prev_end = chunk[0].saturating_add(chunk[1]);
                                }
                            }
                            _ => f.refusal(
                                "tar.sparse-map",
                                format!("GNU.sparse.map {map:?} is not offset,length pairs"),
                            ),
                        }
                    }
                    // Sparse 0.0 repeated offset/numbytes
                    // pairs: counts must pair up, chunks must
                    // be ordered, non-overlapping, and inside
                    // the realsize. The map-collapsed view
                    // hid all of this.
                    {
                        let pairs = parse_pax_pairs(body).unwrap_or_default();
                        let offsets: Vec<Option<u64>> = pairs
                            .iter()
                            .filter(|(k, _)| k == "GNU.sparse.offset")
                            .map(|(_, v)| pax_u64(v))
                            .collect();
                        let numbytes: Vec<Option<u64>> = pairs
                            .iter()
                            .filter(|(k, _)| k == "GNU.sparse.numbytes")
                            .map(|(_, v)| pax_u64(v))
                            .collect();
                        if let Some(numblocks) = records.get("GNU.sparse.numblocks") {
                            if pax_u64(numblocks) != Some(offsets.len() as u64) {
                                f.refusal(
                                    "tar.sparse-map",
                                    format!(
                                        "GNU.sparse.numblocks={numblocks:?} does not match the {} sparse pair(s) carried",
                                        offsets.len()
                                    ),
                                );
                            }
                        }
                        if !offsets.is_empty() || !numbytes.is_empty() {
                            // Pairs are ordered adjacent
                            // offset,numbytes records; reversed
                            // or interleaved order is not a pair
                            // however the counts line up, and a
                            // pair set without realsize leaves
                            // the expanded size undeclared.
                            let sequence_ok = {
                                let keys: Vec<&str> = pairs
                                    .iter()
                                    .map(|(k, _)| k.as_str())
                                    .filter(|k| {
                                        matches!(*k, "GNU.sparse.offset" | "GNU.sparse.numbytes")
                                    })
                                    .collect();
                                keys.len() % 2 == 0
                                    && keys.chunks(2).all(|pair| {
                                        pair[0] == "GNU.sparse.offset"
                                            && pair[1] == "GNU.sparse.numbytes"
                                    })
                            };
                            let mut bad = !sequence_ok
                                || sparse.is_none()
                                || offsets.len() != numbytes.len()
                                || offsets.iter().any(|v| v.is_none())
                                || numbytes.iter().any(|v| v.is_none() || *v == Some(0));
                            let mut prev_end = 0u64;
                            if !bad {
                                for (off, num) in offsets.iter().zip(&numbytes) {
                                    let (off, num) = (off.unwrap(), num.unwrap());
                                    match off.checked_add(num) {
                                        Some(end)
                                            if off >= prev_end
                                                && sparse.is_none_or(|real| end <= real) =>
                                        {
                                            prev_end = end;
                                        }
                                        _ => {
                                            bad = true;
                                            break;
                                        }
                                    }
                                }
                            }
                            if bad {
                                f.refusal(
                                    "tar.sparse-map",
                                    "GNU.sparse offset/numbytes pairs are unpaired, overlapping, or run past the sparse size".into(),
                                );
                            }
                        }
                    }
                    let owner_claims: OwnerClaims = (
                        records.get("uname").cloned(),
                        records.get("gname").cloned(),
                        records.get("uid").and_then(|v| pax_u64(v)),
                        records.get("gid").and_then(|v| pax_u64(v)),
                    );
                    if typeflag == b'x' {
                        pending_owner = owner_claims;
                        // Replacement x clears the prior pax
                        // set whole; stale size/name slots
                        // walked/judged by overrides core
                        // no longer applies. GNU slots are
                        // a different kind and survive.
                        pending_pax_name = cap_override(name.take(), &mut f);
                        pending_pax_link = cap_override(link.take(), &mut f);
                        pending_pax_size = size;
                        pending_sparse_realsize = sparse;
                        pending_sparse10_realsize =
                            if records.get("GNU.sparse.major").map(String::as_str) == Some("1")
                                && records.get("GNU.sparse.minor").map(String::as_str) == Some("0")
                            {
                                sparse
                            } else {
                                None
                            };
                    } else {
                        // A second global header replacing a
                        // first that no entry consumed: the
                        // first global's overrides vanish in
                        // this walk while cumulative readers
                        // still apply them.
                        if !global_applied
                            && (global_name.is_some()
                                || global_link.is_some()
                                || global_pax_size.is_some()
                                || global_sparse_realsize.is_some()
                                || global_owner.0.is_some()
                                || global_owner.1.is_some()
                                || global_owner.2.is_some()
                                || global_owner.3.is_some())
                        {
                            f.warning(
                                "tar.replaced-global-pax",
                                "global pax header replaces an earlier unconsumed global pax header; readers split on which overrides apply".into(),
                            );
                        }
                        global_owner = owner_claims;
                        global_name = cap_override(name.take(), &mut f);
                        global_link = cap_override(link.take(), &mut f);
                        global_pax_size = size;
                        global_sparse_realsize = sparse;
                        global_applied = false;
                    }
                }
                Err(why) => f.refusal("tar.pax-malformed", why),
            },
            b'L' | b'K' | b'N' => {
                // `N` is the old GNU longname, judged as `L`.
                let what = if typeflag != b'K' {
                    "longname"
                } else {
                    "longlink"
                };
                let end = body.iter().position(|&b| b == 0).unwrap_or(body.len());
                if std::str::from_utf8(&body[..end]).is_err() {
                    f.warning(
                        "tar.name-encoding-unknown",
                        format!("GNU {what} is not valid UTF-8; readers decode it differently"),
                    );
                }
                if end == body.len() {
                    f.warning(
                        "tar.longname-unterminated",
                        format!("GNU {what} body has no NUL terminator"),
                    );
                } else if body[end + 1..].iter().any(|&b| b != 0) {
                    f.warning(
                        "tar.longname-embedded-nul",
                        format!(
                            "GNU {what} body carries bytes after its NUL terminator; readers split on which name counts"
                        ),
                    );
                }
                if typeflag != b'K' {
                    pending_gnu_name = cap_override(Some(tar_cstr(body)), &mut f);
                } else {
                    pending_gnu_link = cap_override(Some(tar_cstr(body)), &mut f);
                }
            }
            b'V' => {
                // Volume header: core skips it, it is not a
                // file destination and consumes no override.
                // Data bytes under it are a hidden entry
                // other readers extract.
                if effective_size > 0 {
                    f.warning(
                        "tar.volume-with-data",
                        format!(
                            "volume header {header_name:?} carries {effective_size} data byte(s) extraction would drop"
                        ),
                    );
                }
                f.info(
                    "tar.volume-header",
                    format!("volume header {header_name:?} (not a file entry)"),
                );
            }
            _ => {
                global_applied = true;
                if matches!(typeflag, b'5' | b'D') && effective_size > 0 {
                    f.warning(
                        "tar.dir-with-data",
                        format!(
                            "directory entry {header_name:?} carries {effective_size} data byte(s) extraction would drop"
                        ),
                    );
                }
                // Expanded size for sparse entries (pax
                // realsize, or the GNU sparse header's
                // realsize field) is what extraction
                // writes; the stored extent understates it.
                let sparse_realsize = pending_sparse_realsize
                    .take()
                    .or(global_sparse_realsize)
                    .or_else(|| {
                        if typeflag == b'S' {
                            tar_octal(&block[483..495])
                        } else {
                            None
                        }
                    });
                if sparse_realsize.is_some() && typeflag != b'S' {
                    f.warning(
                        "tar.sparse",
                        format!("sparse entry {header_name:?}: expanded size exceeds stored size"),
                    );
                }
                if let Some(realsize) = pending_sparse10_realsize.take() {
                    // Sparse 1.0 map at the start of the
                    // body: offset\nnumbytes\n pairs, blank
                    // line, then the stored chunks.
                    let text = String::from_utf8_lossy(body);
                    let mut lines = text.split('\n');
                    let mut chunks: Vec<(u64, u64)> = Vec::new();
                    let mut map_len = 0usize;
                    let mut map_bad = false;
                    loop {
                        match lines.next() {
                            Some("") => {
                                map_len += 1;
                                break;
                            }
                            Some(offset_line) => {
                                map_len += offset_line.len() + 1;
                                let Some(num_line) = lines.next() else {
                                    map_bad = true;
                                    break;
                                };
                                map_len += num_line.len() + 1;
                                match (pax_u64(offset_line), pax_u64(num_line)) {
                                    (Some(off), Some(num)) if num > 0 => chunks.push((off, num)),
                                    _ => {
                                        map_bad = true;
                                        break;
                                    }
                                }
                            }
                            None => {
                                map_bad = true;
                                break;
                            }
                        }
                    }
                    let mut prev_end = 0u64;
                    let mut stored_sum = 0u64;
                    for (off, num) in &chunks {
                        stored_sum = stored_sum.saturating_add(*num);
                        if *off < prev_end || off.checked_add(*num).is_none_or(|end| end > realsize)
                        {
                            map_bad = true;
                        }
                        prev_end = off.saturating_add(*num);
                    }
                    if map_bad
                        || chunks.is_empty()
                        || map_len > body.len()
                        || stored_sum != (body.len() - map_len) as u64
                    {
                        f.refusal(
                            "tar.sparse-map",
                            format!(
                                "pax sparse 1.0 entry {header_name:?} in-data sparse map is impossible (chunks past the realsize or not summing to the stored bytes)"
                            ),
                        );
                    }
                }
                if !matches!(typeflag, b'5' | b'D') {
                    let counted = sparse_realsize
                        .unwrap_or(effective_size)
                        .max(effective_size);
                    aggregate = aggregate.and_then(|acc| acc.checked_add(counted));
                }
                // Conflicting overrides: a safe global/pax
                // identity silently superseding a hostile
                // GNU longname/longlink (or vice versa) is
                // an order-dependent split, named either way.
                for (winner, loser, what) in [
                    (
                        pending_pax_name.as_ref().or(global_name.as_ref()),
                        pending_gnu_name.as_ref(),
                        "name",
                    ),
                    (
                        pending_pax_link.as_ref().or(global_link.as_ref()),
                        pending_gnu_link.as_ref(),
                        "link target",
                    ),
                ] {
                    if let (Some(winner), Some(loser)) = (winner, loser) {
                        if winner != loser {
                            f.warning(
                                "tar.override-conflict",
                                format!(
                                    "pax/global {what} {winner:?} supersedes GNU {what} {loser:?}; readers split on which counts"
                                ),
                            );
                        }
                    }
                }
                // Pax (per-entry, then global) beats GNU
                // longname, exactly as core applies them.
                let name = pending_pax_name
                    .take()
                    .or_else(|| global_name.clone())
                    .or_else(|| pending_gnu_name.take())
                    .unwrap_or_else(|| header_name.clone());
                pending_gnu_name = None;
                // Unsafe underlying header identity hidden
                // by a safe override: pre-pax readers
                // extract the header name itself.
                if name != header_name {
                    if let NameClass::Unsafe(why) = classify_entry_name(&header_name) {
                        f.refusal(
                            "tar.unsafe-underlying-name",
                            format!(
                                "underlying header name {header_name:?} is unsafe ({why}) though an override names {name:?}"
                            ),
                        );
                    }
                }
                names.push(name.clone());
                name_kinds.push((name.clone(), matches!(typeflag, b'5' | b'D')));
                if !matches!(typeflag, b'5' | b'D') && name.ends_with('/') {
                    f.warning(
                        "tar.folder-shaped-file",
                        format!("regular entry {name:?} is named like a folder and carries data"),
                    );
                }
                // Header name/prefix bytes that are not
                // UTF-8 lossy-render to a different name.
                let raw_name = &block[0..100];
                let raw_name = &raw_name[..raw_name.iter().position(|&b| b == 0).unwrap_or(100)];
                if std::str::from_utf8(raw_name).is_err() {
                    f.warning(
                        "tar.name-encoding-unknown",
                        format!(
                            "entry name {name:?} is not valid UTF-8; readers decode it differently"
                        ),
                    );
                }
                let ustar = block[257..263].starts_with(b"ustar");
                for (field, what) in [
                    (&block[345..500], "prefix"),
                    (&block[157..257], "link name"),
                    (&block[265..297], "user name"),
                    (&block[297..329], "group name"),
                ] {
                    // Prefix/uname/gname exist only in ustar
                    // headers; in v7 layouts those bytes are
                    // other fields.
                    if what != "link name" && !ustar {
                        continue;
                    }
                    let raw = &field[..field.iter().position(|&b| b == 0).unwrap_or(field.len())];
                    if !raw.is_empty() && std::str::from_utf8(raw).is_err() {
                        f.warning(
                            "tar.name-encoding-unknown",
                            format!(
                                "entry {name:?} {what} is not valid UTF-8; readers decode it differently"
                            ),
                        );
                    }
                }
                let link = pending_pax_link
                    .take()
                    .or_else(|| global_link.clone())
                    .or_else(|| pending_gnu_link.take())
                    .or_else(|| {
                        let raw = tar_cstr(&block[157..257]);
                        (!raw.is_empty()).then_some(raw)
                    });
                pending_gnu_link = None;
                {
                    let raw_link = tar_cstr(&block[157..257]);
                    if !raw_link.is_empty()
                        && link.as_deref() != Some(raw_link.as_str())
                        && classify_link_target(&name, Some("symlink"), &raw_link).escapes()
                    {
                        f.refusal(
                            "tar.unsafe-underlying-link",
                            format!(
                                "underlying header link target {raw_link:?} escapes though an override names {link:?}"
                            ),
                        );
                    }
                }
                // Destination key: `a` (file) + `a/` (dir)
                // is one destination.
                let count = seen
                    .entry(name.trim_end_matches('/').to_string())
                    .or_default();
                *count += 1;
                if *count == 2 {
                    audit.duplicate_names.push(name.clone());
                    f.refusal(
                        "tar.duplicate-name",
                        format!("duplicate entry name {name:?}"),
                    );
                }
                // Payload-root directory spellings are benign.
                let root_dir = matches!(typeflag, b'5' | b'D') && is_payload_root(&name);
                if !root_dir {
                    match classify_entry_name(&name) {
                        NameClass::Unsafe(why) => f.refusal(
                            "tar.unsafe-name",
                            format!("unsafe entry name {name:?}: {why}"),
                        ),
                        NameClass::WindowsHostile(why) => f.warning(
                            "tar.windows-hostile-name",
                            format!("Windows-hostile entry name {name:?}: {why}"),
                        ),
                        NameClass::Safe => {}
                    }
                }
                // Mode/uid/gid/mtime fields that do not parse
                // are not "mode 0": setuid detection and
                // ownership claims read them as something.
                match tar_octal(&block[100..108]) {
                    Some(mode) => {
                        if mode & 0o6000 != 0 {
                            f.warning(
                                "tar.setuid-mode",
                                format!(
                                    "entry {name:?} stores setuid/setgid mode bits (never applied)"
                                ),
                            );
                        }
                        // Mode type bits contradicting the
                        // typeflag: kind readers split on
                        // which claim counts. Permission-only
                        // mode (type 0) is the usual spelling.
                        let expected = match typeflag {
                            b'0' | 0 | b'7' | b'1' | b'S' => Some(0o100000),
                            b'5' | b'D' => Some(0o040000),
                            b'2' => Some(0o120000),
                            b'3' => Some(0o020000),
                            b'4' => Some(0o060000),
                            b'6' => Some(0o010000),
                            _ => None,
                        };
                        let mode_type = mode & 0o170000;
                        if mode > 0o177777
                            || expected.is_some_and(|e| mode_type != 0 && mode_type != e)
                        {
                            f.warning(
                                "tar.mode-type-mismatch",
                                format!(
                                    "entry {name:?} mode {mode:o} type bits contradict its typeflag; readers split on its kind"
                                ),
                            );
                        }
                    }
                    None => f.refusal(
                        "tar.bad-mode",
                        format!("entry {name:?} mode field does not parse"),
                    ),
                }
                // Header owner names (pax spelling judged in
                // the pax arm): uname=root beside a non-zero
                // uid is resolved to 0 by owner-name-lookup
                // extractors, unless a pax owner override
                // supersedes the header identity.
                if block[257..263].starts_with(b"ustar") && typeflag != b'S' {
                    // Effective identity: pax claim wins per
                    // field, header fills the rest. Judge
                    // the split shapes (name and id from
                    // different headers) and the plain
                    // header shape; both-in-pax was judged
                    // in the pax arm.
                    for (idx, field, id_field, what) in [
                        (0usize, &block[265..297], &block[108..116], "uname"),
                        (1, &block[297..329], &block[116..124], "gname"),
                    ] {
                        let pax_name = if idx == 0 {
                            pending_owner.0.clone().or_else(|| global_owner.0.clone())
                        } else {
                            pending_owner.1.clone().or_else(|| global_owner.1.clone())
                        };
                        let pax_id = if idx == 0 {
                            pending_owner.2.or(global_owner.2)
                        } else {
                            pending_owner.3.or(global_owner.3)
                        };
                        let name_from_pax = pax_name.is_some();
                        let owner = pax_name.unwrap_or_else(|| tar_cstr(field));
                        let id = pax_id.or_else(|| tar_octal(id_field));
                        if matches!(owner.as_str(), "root" | "wheel")
                            && id.is_some_and(|v| v != 0)
                            && !(name_from_pax && pax_id.is_some())
                        {
                            f.warning(
                                "tar.owner-mismatch",
                                format!(
                                    "entry {name:?} effective {what}={owner:?} beside a non-zero id; owner-name-lookup extractors resolve it to 0"
                                ),
                            );
                        }
                    }
                }
                pending_owner = (None, None, None, None);
                if tar_octal(&block[108..116]).is_none()
                    || tar_octal(&block[116..124]).is_none()
                    || tar_octal(&block[136..148]).is_none()
                {
                    f.warning(
                        "tar.bad-header-field",
                        format!("entry {name:?} uid/gid/mtime field does not parse"),
                    );
                }
                if tar_octal(&block[108..116]).is_some_and(|v| v >= u32::MAX as u64)
                    || tar_octal(&block[116..124]).is_some_and(|v| v >= u32::MAX as u64)
                    || tar_octal(&block[136..148]).is_some_and(|v| v > 253_402_300_799)
                {
                    f.warning(
                        "tar.header-field-range",
                        format!(
                            "entry {name:?} uid/gid/mtime field is out of range; readers truncate or clamp it"
                        ),
                    );
                }
                if !matches!(typeflag, b'1' | b'2') {
                    if let Some(target) = &link {
                        // A link identity field on a
                        // non-link entry: readers split on
                        // honouring vs ignoring it.
                        let class = classify_link_target(&name, Some("symlink"), target);
                        if class.escapes() {
                            f.refusal(
                                "tar.link-target-nonlink",
                                format!(
                                    "non-link entry {name:?} carries escaping link target {target:?}"
                                ),
                            );
                        } else {
                            f.warning(
                                "tar.link-target-nonlink",
                                format!("non-link entry {name:?} carries link target {target:?}"),
                            );
                        }
                    }
                }
                match typeflag {
                    b'1' | b'2' => {
                        let kind = if typeflag == b'1' {
                            "hardlink"
                        } else {
                            "symlink"
                        };
                        let target = link.as_deref().unwrap_or("");
                        let class = classify_link_target(&name, Some(kind), target);
                        if effective_size > 0 {
                            f.warning(
                                "tar.link-with-data",
                                format!(
                                    "{kind} entry {name:?} carries {effective_size} data byte(s) extraction would drop"
                                ),
                            );
                        }
                        if class.escapes() {
                            f.refusal(
                                "tar.escaping-link",
                                format!("{kind} {name:?} -> {target:?} escapes the destination"),
                            );
                        } else {
                            f.warning(
                                "tar.link",
                                format!("{kind} entry {name:?} (links are never extracted)"),
                            );
                        }
                    }
                    b'3' | b'4' | b'6' => {
                        if effective_size > 0 {
                            f.warning(
                                "tar.special-with-data",
                                format!(
                                    "special entry {name:?} carries {effective_size} data byte(s) extraction would drop"
                                ),
                            );
                        }
                        f.warning(
                            "tar.special",
                            format!("special entry {name:?} (device/fifo; list only)"),
                        )
                    }
                    b'S' => {
                        f.warning(
                            "tar.sparse",
                            format!("GNU sparse entry {name:?}: expanded size exceeds stored size"),
                        );
                        // Old GNU sparse map (4 entries at
                        // 386) and isextended: chunks must
                        // be ordered, inside the realsize,
                        // and sum to the stored extent.
                        let realsize = tar_octal(&block[483..495]);
                        let mut prev_end = 0u64;
                        let mut stored_sum = 0u64;
                        let mut map_bad = false;
                        for i in 0..4 {
                            let at = 386 + i * 24;
                            let offset = tar_octal(&block[at..at + 12]);
                            let numbytes = tar_octal(&block[at + 12..at + 24]);
                            match (offset, numbytes) {
                                (Some(0), Some(0)) | (None, None) => {}
                                (Some(off), Some(num)) if num > 0 => {
                                    stored_sum = stored_sum.saturating_add(num);
                                    if off < prev_end
                                        || off.checked_add(num).is_none_or(|end| {
                                            realsize.is_some_and(|real| end > real)
                                        })
                                    {
                                        map_bad = true;
                                    }
                                    prev_end = off.saturating_add(num);
                                }
                                _ => map_bad = true,
                            }
                        }
                        if map_bad || stored_sum != effective_size {
                            f.refusal(
                                "tar.sparse-map",
                                format!(
                                    "GNU sparse entry {name:?} sparse map is impossible (chunks past the realsize or not summing to the stored size)"
                                ),
                            );
                        }
                        if block[482] != 0 {
                            let next_block = data.get(pos + 512..pos + 1024);
                            if next_block.is_none_or(|b| b.iter().all(|&x| x == 0)) {
                                f.refusal(
                                    "tar.sparse-map",
                                    format!(
                                        "GNU sparse entry {name:?} claims an extended sparse header that is absent"
                                    ),
                                );
                            }
                        }
                    }
                    b'7' => f.warning(
                        "tar.contiguous",
                        format!(
                            "contiguous-file entry {name:?} (typeflag 7; readers split on treating it as a regular file)"
                        ),
                    ),
                    b'0' | 0 | b'5' | b'D' => {}
                    other => f.warning(
                        "tar.unknown-typeflag",
                        format!("entry {name:?} has unknown typeflag {:?}", other as char),
                    ),
                }
            }
        }
        pos = next as usize;
    }
    for group in find_name_collisions(names.iter().map(|n| n.as_str())) {
        f.refusal(
            "tar.windows-collision",
            format!(
                "names collide on Windows/macOS filesystems: {}",
                group.names.join(" / ")
            ),
        );
    }
    for parent in file_is_parent_names(name_kinds.iter().map(|(n, d)| (n.as_str(), *d))) {
        f.refusal(
            "tar.file-is-parent",
            format!("{parent:?} is both a file and a parent directory"),
        );
    }
    if pending_pax_name.is_some()
        || pending_pax_link.is_some()
        || pending_gnu_name.is_some()
        || pending_gnu_link.is_some()
        || pending_pax_size.is_some()
        || pending_sparse_realsize.is_some()
    {
        f.warning(
            "tar.dangling-override",
            "pax/GNU override header with no following entry; the override names nothing".into(),
        );
    }
    // A global pax no entry ever consumed: judge its
    // overrides themselves, not just their absence. A
    // hostile global path/link/size with no following entry
    // audited clean while the x equivalent at least warned.
    if !global_applied
        && (global_name.is_some()
            || global_link.is_some()
            || global_pax_size.is_some()
            || global_sparse_realsize.is_some())
    {
        f.warning(
            "tar.dangling-global-pax",
            "global pax header with no following entry; its overrides name nothing".into(),
        );
        if let Some(name) = &global_name {
            if let NameClass::Unsafe(why) = classify_entry_name(name) {
                f.refusal(
                    "tar.unsafe-name",
                    format!("unsafe global pax path {name:?}: {why}"),
                );
            }
        }
        if let Some(link) = &global_link {
            let class = classify_link_target("", Some("symlink"), link);
            if class.escapes() {
                f.refusal(
                    "tar.escaping-link",
                    format!("global pax linkpath {link:?} escapes the destination"),
                );
            }
        }
        let declared = global_pax_size
            .unwrap_or(0)
            .max(global_sparse_realsize.unwrap_or(0));
        if declared > crate::extraction_limits().max_total_bytes {
            f.refusal(
                "tar.aggregate-total",
                format!(
                    "dangling global pax declares {declared} bytes, over the extraction budget"
                ),
            );
        }
    }
    match aggregate {
        Some(total) if total > crate::extraction_limits().max_total_bytes => f.refusal(
            "tar.aggregate-total",
            format!(
                "declared unpacked total {total} bytes, over the {} extraction budget",
                crate::extraction_limits().max_total_bytes
            ),
        ),
        None => f.refusal(
            "tar.aggregate-overflow",
            "declared sizes overflow u64 in aggregate: the headers are forged".into(),
        ),
        _ => {}
    }
    audit.findings = f.list;
    audit.findings_truncated = f.truncated;
    audit
}

// ------------------------------------------------------------ gzip

#[derive(Clone, Debug, Default, PartialEq)]
pub struct GzipAudit {
    pub findings: Vec<Finding>,
    pub findings_truncated: bool,
    pub header_len: Option<usize>,
    pub original_name: Option<String>,
    /// Trailer ISIZE (uncompressed size mod 2^32) when present.
    /// Quoted as declared only: verifying it needs inflation.
    pub declared_isize: Option<u32>,
}

/// Audit the first gzip member's header strictly: reserved
/// flags, extra-field subfield walk, header CRC, and a
/// present trailer, plus trailing/concatenated-member
/// shape past it. The deflate body and trailer CRC are
/// explicitly *not* verified here (the shape walk inflates
/// through the same ratio cap as open to find member
/// boundaries; it does not check CRC/ISIZE).
/// Judge one gzip extra subfield beyond tiling/duplicates:
/// reserved SI2=0 ids, and the dictzip `RA` random-access
/// table (VER/CHLEN/CHCNT + CHCNT compressed-chunk sizes).
/// Returns the RA chunk-size sum when a well-formed RA
/// table is present, for checking against the member's
/// actual deflate extent.
fn judge_gzip_subfield(
    sub_id: [u8; 2],
    body: &[u8],
    where_: &str,
    f: &mut Findings,
) -> Option<(u16, u16, u64)> {
    if !sub_id.iter().all(|b| b.is_ascii_graphic()) {
        f.warning(
            "gzip.reserved-subfield",
            format!(
                "{where_} extra subfield id is not printable ASCII; readers split on the subfield identity"
            ),
        );
    }
    if sub_id[1] == 0 {
        f.warning(
            "gzip.reserved-subfield",
            format!(
                "{where_} extra subfield {:?} uses a reserved SI2=0 id",
                String::from_utf8_lossy(&sub_id)
            ),
        );
    }
    if &sub_id != b"RA" {
        return None;
    }
    let shape = (|| {
        let ver = u16le(body, 0)?;
        let chlen = u16le(body, 2)?;
        let chcnt = u16le(body, 4)? as usize;
        if ver != 1 || chlen == 0 || chcnt == 0 || body.len() != 6 + 2 * chcnt {
            return None;
        }
        let mut sum: u64 = 0;
        for i in 0..chcnt {
            let chunk = u16le(body, 6 + 2 * i)? as u64;
            if chunk == 0 {
                return None;
            }
            sum = sum.checked_add(chunk)?;
        }
        Some((chlen, chcnt as u16, sum))
    })();
    if shape.is_none() {
        f.refusal(
            "gzip.dictzip-ra",
            format!(
                "{where_} dictzip RA table does not carry the version/chunk extents it declares"
            ),
        );
    }
    shape
}

pub fn audit_gzip(data: &[u8]) -> GzipAudit {
    let mut f = Findings::default();
    let mut audit = GzipAudit::default();
    if data.len() < 18 || data[0] != 0x1f || data[1] != 0x8b {
        f.refusal("gzip.bad-magic", "not a gzip member".into());
        audit.findings = f.list;
        audit.findings_truncated = f.truncated;
        return audit;
    }
    if data[2] != 8 {
        f.refusal(
            "gzip.bad-method",
            format!("compression method {} is not deflate (8)", data[2]),
        );
    }
    let flags = data[3];
    if flags & 0xe0 != 0 {
        f.refusal(
            "gzip.reserved-flags",
            format!("reserved flag bits set ({flags:#04x})"),
        );
    }
    if flags & 0x01 != 0 {
        f.warning(
            "gzip.ftext",
            "FTEXT flag set; text-mode readers may translate the payload".into(),
        );
    }
    // XFL is defined only as 0 (none), 2 (maximum), and
    // 4 (fastest); OS ids are assigned 0-18 plus 255
    // (unknown). Other values are shapes readers split
    // on and a fingerprint channel in a clean header.
    if !matches!(data[8], 0 | 2 | 4) {
        f.warning(
            "gzip.header-xfl",
            format!("undefined XFL value {}", data[8]),
        );
    }
    if (19..=254).contains(&data[9]) {
        f.warning("gzip.header-os", format!("unassigned OS id {}", data[9]));
    }
    // MTIME past the signed-32-bit boundary wraps to
    // pre-1970 in readers that store it in time_t/i32.
    if u32le(data, 4).is_some_and(|mtime| mtime > i32::MAX as u32) {
        f.warning(
            "gzip.header-mtime-range",
            "gzip MTIME is past the signed 32-bit boundary; readers wrap or clamp it".into(),
        );
    }
    let mut pos = 10usize;
    // BGZF `BC` subfield BSIZE claims, judged once the
    // member extent is known (first and later members).
    let mut first_bgzf: Option<u16> = None;
    let mut first_ra: Option<(u16, u16, u64)> = None;
    if flags & 0x04 != 0 {
        match u16le(data, pos) {
            Some(xlen) => {
                let xlen = xlen as usize;
                let extra = data.get(pos + 2..pos + 2 + xlen);
                match extra {
                    Some(extra) => {
                        // Subfields: SI1 SI2 LEN(2) data[LEN].
                        let mut at = 0usize;
                        let mut seen_subfields: HashSet<[u8; 2]> = HashSet::new();
                        while at < extra.len() {
                            if at + 4 > extra.len() {
                                f.refusal(
                                    "gzip.extra-truncated",
                                    "extra field ends mid-subfield header".into(),
                                );
                                break;
                            }
                            let sub_id = [extra[at], extra[at + 1]];
                            if seen_subfields.contains(&sub_id) {
                                f.warning(
                                    "gzip.duplicate-extra",
                                    format!(
                                        "extra field repeats subfield {:?}; readers split on first vs last",
                                        String::from_utf8_lossy(&sub_id)
                                    ),
                                );
                            }
                            seen_subfields.insert(sub_id);
                            let sub_len = u16le(extra, at + 2).unwrap_or(0) as usize;
                            if at + 4 + sub_len > extra.len() {
                                f.refusal(
                                    "gzip.extra-truncated",
                                    "extra subfield runs past the extra field".into(),
                                );
                                break;
                            }
                            if &sub_id == b"BC" {
                                if sub_len != 2 {
                                    f.refusal(
                                        "gzip.bgzf-bsize",
                                        "BGZF BC subfield length is not 2".into(),
                                    );
                                } else {
                                    first_bgzf = u16le(extra, at + 4);
                                }
                            }
                            if let Some(ra) = judge_gzip_subfield(
                                sub_id,
                                &extra[at + 4..at + 4 + sub_len],
                                "first member",
                                &mut f,
                            ) {
                                first_ra = Some(ra);
                            }
                            at += 4 + sub_len;
                        }
                    }
                    None => f.refusal(
                        "gzip.extra-truncated",
                        "extra field runs past end of file".into(),
                    ),
                }
                if xlen == 0 {
                    f.warning(
                        "gzip.empty-extra",
                        "FEXTRA flag set but the extra field is empty".into(),
                    );
                }
                if first_bgzf.is_some() && first_ra.is_some() {
                    f.warning(
                        "gzip.random-access-conflict",
                        "member claims both BGZF (BC) and dictzip (RA) random access; the tables describe different chunking".into(),
                    );
                }
                pos += 2 + xlen;
            }
            None => f.refusal("gzip.truncated", "header ends inside extra length".into()),
        }
    }
    fn read_cstr(data: &[u8], pos: &mut usize, what: &str, f: &mut Findings) -> Option<String> {
        let start = *pos;
        while *pos < data.len() && data[*pos] != 0 {
            *pos += 1;
            if *pos - start > 4096 {
                f.refusal(
                    "gzip.field-too-long",
                    format!("{what} field over 4096 bytes"),
                );
                // Advance to the real terminator: leaving
                // pos mid-field made header_len point inside
                // the name and the next field parse from its
                // tail (a coerced parse).
                while *pos < data.len() && data[*pos] != 0 {
                    *pos += 1;
                }
                if *pos < data.len() {
                    *pos += 1;
                }
                return None;
            }
        }
        if *pos >= data.len() {
            f.refusal("gzip.truncated", format!("header ends inside {what} field"));
            return None;
        }
        if std::str::from_utf8(&data[start..*pos]).is_err() {
            f.warning(
                "gzip.name-encoding-unknown",
                format!("{what} field is not valid UTF-8; readers decode it differently"),
            );
        } else if data[start..*pos].iter().any(|&b| b >= 0x80) {
            // RFC 1952 fields are ISO-8859-1; UTF-8 bytes
            // render as different text to spec readers.
            f.warning(
                "gzip.name-encoding-split",
                format!(
                    "{what} field carries non-ASCII bytes; ISO-8859-1 and UTF-8 readers render different text"
                ),
            );
        }
        // Control bytes (terminal escapes, forged lines) in
        // archive-controlled header metadata every surface
        // may show verbatim.
        if data[start..*pos].iter().any(|&b| b < 0x20 || b == 0x7f) {
            f.warning(
                "gzip.field-control",
                format!("{what} field contains control bytes"),
            );
        }
        // Bidi/format controls repaint the name/comment
        // exactly as in ZIP comments (judged there).
        if std::str::from_utf8(&data[start..*pos])
            .is_ok_and(|text| text.chars().any(|c| crate::is_invisible_format(c)))
        {
            f.warning(
                "gzip.field-control",
                format!("{what} field contains bidi/format control characters"),
            );
        }
        let s = String::from_utf8_lossy(&data[start..*pos]).into_owned();
        *pos += 1;
        Some(s)
    }
    if flags & 0x08 != 0 {
        audit.original_name = read_cstr(data, &mut pos, "original name", &mut f);
        if let Some(name) = &audit.original_name {
            // RFC 1952 FNAME is a bare file name (directory
            // components removed); a stored path splits
            // readers on basename vs path.
            if name.contains(['/', '\\']) {
                f.warning(
                    "gzip.original-name-path",
                    format!("stored original name {name:?} carries directory components"),
                );
            }
            match classify_entry_name(name) {
                NameClass::Unsafe(why) => f.warning(
                    "gzip.unsafe-original-name",
                    format!("stored original name {name:?} is unsafe: {why}"),
                ),
                NameClass::WindowsHostile(why) => f.warning(
                    "gzip.windows-hostile-original-name",
                    format!("stored original name {name:?} is Windows-hostile: {why}"),
                ),
                NameClass::Safe => {}
            }
        }
    }
    if audit.original_name.as_deref() == Some("") {
        f.warning(
            "gzip.empty-original-name",
            "original-name flag set but the stored name is empty".into(),
        );
    }
    if flags & 0x10 != 0 {
        if read_cstr(data, &mut pos, "comment", &mut f).as_deref() == Some("") {
            f.warning(
                "gzip.empty-comment",
                "comment flag set but the stored comment is empty".into(),
            );
        }
    }
    if flags & 0x02 != 0 {
        match u16le(data, pos) {
            Some(stored) => {
                if stored != crc32(&data[..pos.min(data.len())]) as u16 {
                    f.refusal("gzip.header-crc", "header CRC16 mismatch".into());
                }
                pos += 2;
            }
            None => f.refusal("gzip.truncated", "header ends inside header CRC".into()),
        }
    }
    audit.header_len = (pos <= data.len()).then_some(pos);
    if let Some(bsize) = first_bgzf {
        // BSIZE is the whole member size minus one; a
        // forged value sends BGZF random-access readers
        // to the wrong member boundary.
        let member_len = if pos <= data.len() {
            crabby_core::archive::inflate_consumed_capped(
                &data[pos..],
                crate::wrapper_decode_cap(data.len() as u64),
            )
            .ok()
            .map(|(decoded, consumed)| {
                // BGZF blocks are at most 64 KiB decoded
                // too: virtual offsets cannot address past
                // it, however honest BSIZE is.
                if decoded.len() > 65536 {
                    f.refusal(
                        "gzip.bgzf-oversize",
                        format!(
                            "BGZF block decodes to {} bytes, over the 64 KiB block limit",
                            decoded.len()
                        ),
                    );
                }
                pos + consumed + 8
            })
        } else {
            None
        };
        match member_len {
            Some(len) if len != bsize as usize + 1 => f.refusal(
                "gzip.bgzf-bsize",
                format!("BGZF BSIZE {bsize} does not describe the {len}-byte member"),
            ),
            None if bsize as usize + 1 > data.len() => f.refusal(
                "gzip.bgzf-bsize",
                format!("BGZF BSIZE {bsize} runs past the {}-byte file", data.len()),
            ),
            _ => {}
        }
    }
    // Later members get the same header judging as the
    // first: a concatenated member's stored name/flags are
    // decoded as part of the file, so judging only member
    // one called a forged second header clean.
    {
        let mut member_at = pos;
        let mut member_start = 0usize;
        let mut pending_bgzf: Option<u16> = None;
        let mut pending_ra: Option<(u16, u16, u64)> = first_ra;
        let mut decoded_total: u64 = 0;
        let mut members_judged = 0usize;
        for _ in 0..1000 {
            if member_at >= data.len() {
                break;
            }
            let remaining =
                crate::wrapper_decode_cap(data.len() as u64).saturating_sub(decoded_total);
            let Ok((decoded, consumed)) =
                crabby_core::archive::inflate_consumed_capped(&data[member_at..], remaining)
            else {
                break;
            };
            decoded_total = decoded_total.saturating_add(decoded.len() as u64);
            if let Some(bsize) = pending_bgzf.take() {
                let len = (member_at - member_start) + consumed + 8;
                if len != bsize as usize + 1 {
                    f.refusal(
                        "gzip.bgzf-bsize",
                        format!(
                            "later member BGZF BSIZE {bsize} does not describe the {len}-byte member"
                        ),
                    );
                }
                if decoded.len() > 65536 {
                    f.refusal(
                        "gzip.bgzf-oversize",
                        format!(
                            "later member BGZF block decodes to {} bytes, over the 64 KiB block limit",
                            decoded.len()
                        ),
                    );
                }
            }
            // The RA chunk sizes must sum to the member's
            // actual deflate extent, or random-access
            // readers land at wrong chunk offsets.
            if let Some((chlen, chcnt, sum)) = pending_ra.take() {
                // CHLEN is the uncompressed chunk length:
                // decoded must fill every chunk but the
                // last, which may be short.
                let decoded_len = decoded.len() as u64;
                let capacity = chlen as u64 * chcnt as u64;
                let floor = chlen as u64 * (chcnt as u64 - 1);
                if decoded_len > capacity || (decoded_len <= floor && decoded_len > 0) {
                    f.refusal(
                        "gzip.dictzip-ra",
                        format!(
                            "dictzip RA table (CHLEN {chlen} x CHCNT {chcnt}) does not describe the {decoded_len}-byte decoded member"
                        ),
                    );
                }
                if sum != consumed as u64 {
                    f.refusal(
                        "gzip.dictzip-ra",
                        format!(
                            "dictzip RA chunk sizes sum to {sum}, not the member's {consumed}-byte deflate body"
                        ),
                    );
                }
            }
            let next = member_at + consumed + 8;
            if next >= data.len() || data.len() - next < 18 {
                break;
            }
            if data[next] != 0x1f || data[next + 1] != 0x8b {
                break;
            }
            if data[next + 2] != 8 {
                f.refusal(
                    "gzip.bad-method",
                    format!(
                        "later member compression method {} is not deflate (8)",
                        data[next + 2]
                    ),
                );
            }
            let mflags = data[next + 3];
            if mflags & 0x01 != 0 {
                f.warning(
                    "gzip.ftext",
                    "later member FTEXT flag set; text-mode readers may translate the payload"
                        .into(),
                );
            }
            if !matches!(data[next + 8], 0 | 2 | 4) {
                f.warning(
                    "gzip.header-xfl",
                    format!("later member undefined XFL value {}", data[next + 8]),
                );
            }
            if (19..=254).contains(&data[next + 9]) {
                f.warning(
                    "gzip.header-os",
                    format!("later member unassigned OS id {}", data[next + 9]),
                );
            }
            if u32le(data, next + 4).is_some_and(|mtime| mtime > i32::MAX as u32) {
                f.warning(
                    "gzip.header-mtime-range",
                    "later member gzip MTIME is past the signed 32-bit boundary; readers wrap or clamp it".into(),
                );
            }
            if mflags & 0xe0 != 0 {
                f.refusal(
                    "gzip.reserved-flags",
                    format!("later member reserved flag bits set ({mflags:#04x})"),
                );
            }
            let mut at = next + 10;
            if mflags & 0x04 != 0 {
                match u16le(data, at) {
                    Some(xlen) => {
                        // Same subfield tiling/duplicate
                        // judging as the first member.
                        let xlen = xlen as usize;
                        match data.get(at + 2..at + 2 + xlen) {
                            Some(extra) => {
                                let mut sub_at = 0usize;
                                let mut seen_subfields: HashSet<[u8; 2]> = HashSet::new();
                                while sub_at < extra.len() {
                                    if sub_at + 4 > extra.len() {
                                        f.refusal(
                                            "gzip.extra-truncated",
                                            "later member extra field ends mid-subfield header"
                                                .into(),
                                        );
                                        break;
                                    }
                                    let sub_id = [extra[sub_at], extra[sub_at + 1]];
                                    if seen_subfields.contains(&sub_id) {
                                        f.warning(
                                            "gzip.duplicate-extra",
                                            format!(
                                                "later member extra field repeats subfield {:?}; readers split on first vs last",
                                                String::from_utf8_lossy(&sub_id)
                                            ),
                                        );
                                    }
                                    seen_subfields.insert(sub_id);
                                    let sub_len = u16le(extra, sub_at + 2).unwrap_or(0) as usize;
                                    if sub_at + 4 + sub_len > extra.len() {
                                        f.refusal(
                                            "gzip.extra-truncated",
                                            "later member extra subfield runs past the extra field"
                                                .into(),
                                        );
                                        break;
                                    }
                                    if &sub_id == b"BC" {
                                        if sub_len != 2 {
                                            f.refusal(
                                                "gzip.bgzf-bsize",
                                                "later member BGZF BC subfield length is not 2"
                                                    .into(),
                                            );
                                        } else {
                                            pending_bgzf = u16le(extra, sub_at + 4);
                                        }
                                    }
                                    if let Some(ra) = judge_gzip_subfield(
                                        sub_id,
                                        &extra[sub_at + 4..sub_at + 4 + sub_len],
                                        "later member",
                                        &mut f,
                                    ) {
                                        pending_ra = Some(ra);
                                    }
                                    sub_at += 4 + sub_len;
                                }
                            }
                            None => f.refusal(
                                "gzip.extra-truncated",
                                "later member extra field runs past end of file".into(),
                            ),
                        }
                        if xlen == 0 {
                            f.warning(
                                "gzip.empty-extra",
                                "later member FEXTRA flag set but the extra field is empty".into(),
                            );
                        }
                        if pending_bgzf.is_some() && pending_ra.is_some() {
                            f.warning(
                                "gzip.random-access-conflict",
                                "later member claims both BGZF (BC) and dictzip (RA) random access"
                                    .into(),
                            );
                        }
                        at += 2 + xlen;
                    }
                    None => break,
                }
            }
            let mut header_ok = true;
            if mflags & 0x08 != 0 {
                match read_cstr(data, &mut at, "original name", &mut f) {
                    Some(name) => {
                        if name.contains(['/', '\\']) {
                            f.warning(
                                "gzip.original-name-path",
                                format!(
                                    "later member stored original name {name:?} carries directory components"
                                ),
                            );
                        }
                        if name.is_empty() {
                            f.warning(
                                "gzip.empty-original-name",
                                "later member original-name flag set but the stored name is empty"
                                    .into(),
                            );
                        }
                        match classify_entry_name(&name) {
                            NameClass::Unsafe(why) => f.warning(
                                "gzip.unsafe-original-name",
                                format!(
                                    "later member stored original name {name:?} is unsafe: {why}"
                                ),
                            ),
                            NameClass::WindowsHostile(why) => f.warning(
                                "gzip.windows-hostile-original-name",
                                format!(
                                    "later member stored original name {name:?} is Windows-hostile: {why}"
                                ),
                            ),
                            NameClass::Safe => {}
                        }
                    }
                    None => header_ok = false,
                }
            }
            if header_ok && mflags & 0x10 != 0 {
                match read_cstr(data, &mut at, "comment", &mut f) {
                    Some(comment) => {
                        if comment.is_empty() {
                            f.warning(
                                "gzip.empty-comment",
                                "later member comment flag set but the stored comment is empty"
                                    .into(),
                            );
                        }
                    }
                    None => header_ok = false,
                }
            }
            if !header_ok || at > data.len() {
                break;
            }
            if mflags & 0x02 != 0 {
                match u16le(data, at) {
                    Some(stored) => {
                        if stored != crc32(&data[next..at]) as u16 {
                            f.refusal(
                                "gzip.header-crc",
                                "later member header CRC16 mismatch".into(),
                            );
                        }
                        at += 2;
                    }
                    None => break,
                }
            }
            member_start = next;
            member_at = at;
            members_judged += 1;
        }
        if members_judged >= 1000 && member_at < data.len() {
            f.warning(
                "gzip.member-scan-capped",
                "later-member header judging stopped at 1000 members; the rest were not examined"
                    .into(),
            );
        }
    }
    // Trailing bytes / concatenated members past the first
    // member (bounded shape walk; the listing path names
    // the same shapes, this audit must not call them clean
    // standalone).
    for warning in crate::gzip_shape_warnings(data) {
        let code = if warning.starts_with("concatenated") {
            "gzip.concatenated-members"
        } else if warning.starts_with("truncated") {
            "gzip.truncated-trailer"
        } else {
            "gzip.trailing-data"
        };
        f.warning(code, warning);
    }
    if data.len() < pos + 9 {
        f.refusal(
            "gzip.truncated",
            "no room for deflate body plus 8-byte trailer".into(),
        );
    } else {
        // The trailer is only the last 8 bytes when no
        // trailing/concatenated shape was found; quoting
        // garbage bytes as ISIZE would be a false claim.
        if !f.list.iter().any(|x| {
            matches!(
                x.code,
                "gzip.trailing-data" | "gzip.concatenated-members" | "gzip.truncated-trailer"
            )
        }) {
            audit.declared_isize = u32le(data, data.len() - 4);
        }
        f.info(
            "gzip.body-unverified",
            "deflate body and trailer CRC/ISIZE not verified by this audit".into(),
        );
    }
    audit.findings = f.list;
    audit.findings_truncated = f.truncated;
    audit
}

// ------------------------------------------------------------ ar

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ArAudit {
    pub findings: Vec<Finding>,
    pub findings_truncated: bool,
    pub members_walked: usize,
    pub thin: bool,
    pub scan_capped: bool,
}

fn ar_decimal(field: &[u8]) -> Option<u64> {
    let text = std::str::from_utf8(field).ok()?.trim_matches(' ');
    if text.is_empty() {
        // Blank is not zero: a blank size walked into the
        // next member as if the header were well-formed.
        return None;
    }
    if !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

/// Walk an `ar` member table (`.a`/`.deb`): header shape,
/// declared sizes against EOF, GNU long-name table and BSD
/// `#1/` names resolved, duplicates and unsafe names named.
/// Thin archives reference external files and are refused as
/// self-contained evidence.
pub fn audit_ar(data: &[u8]) -> ArAudit {
    let mut f = Findings::default();
    let mut audit = ArAudit::default();
    audit.thin = data.starts_with(b"!<thin>\n");
    if !audit.thin && !data.starts_with(b"!<arch>\n") {
        f.refusal("ar.bad-magic", "not an ar archive".into());
        audit.findings = f.list;
        audit.findings_truncated = f.truncated;
        return audit;
    }
    if audit.thin {
        f.refusal(
            "ar.thin",
            "thin ar archive: members are external files, not in this image".into(),
        );
    }
    let mut pos = 8usize;
    let mut long_names: Vec<u8> = Vec::new();
    let mut long_name_cache: HashMap<usize, String> = HashMap::new();
    let mut aggregate: Option<u64> = Some(0);
    let mut seen: HashMap<String, usize> = HashMap::new();
    let mut names: Vec<String> = Vec::new();
    let mut tables_seen: Vec<&str> = Vec::new();
    // Symbol-table member offsets, judged against the
    // member boundaries the walk actually finds.
    let mut member_starts: HashSet<usize> = HashSet::new();
    let mut table_starts: HashSet<usize> = HashSet::new();
    let mut symbol_offsets: Vec<u64> = Vec::new();
    while pos < data.len() {
        if audit.members_walked >= MAX_AUDIT_ENTRIES {
            audit.scan_capped = true;
            f.warning(
                "ar.scan-capped",
                format!("audit stopped at {MAX_AUDIT_ENTRIES} members; the rest were not examined"),
            );
            break;
        }
        let Some(header) = data.get(pos..pos + 60) else {
            f.refusal(
                "ar.truncated",
                format!("member header at {pos} is truncated"),
            );
            break;
        };
        if &header[58..60] != b"`\n" {
            f.refusal(
                "ar.bad-header",
                format!("member header at {pos} lacks the `\\n terminator"),
            );
            break;
        }
        let raw_name = String::from_utf8_lossy(&header[0..16])
            .trim_end_matches(' ')
            .to_string();
        let Some(size) = ar_decimal(&header[48..58]) else {
            f.refusal(
                "ar.bad-size",
                format!("member {raw_name:?} size field does not parse"),
            );
            break;
        };
        let body_at = pos + 60;
        let Some(body) = data.get(body_at..body_at.saturating_add(size as usize)) else {
            f.refusal(
                "ar.truncated",
                format!("member {raw_name:?} declares {size} bytes running past end of file"),
            );
            break;
        };
        audit.members_walked += 1;
        member_starts.insert(pos);
        aggregate = aggregate.and_then(|acc| acc.checked_add(size));
        // Mode field (octal) and the other numeric header
        // fields must parse; setuid bits are named, not
        // silently read as mode 0.
        let mode_text = String::from_utf8_lossy(&header[40..48]);
        // Digits-only octal: from_str_radix accepts a
        // leading '+', which core's parser rejects.
        let mode_trimmed = mode_text.trim_matches(' ');
        let mode_parsed = if !mode_trimmed.is_empty()
            && mode_trimmed.bytes().all(|b| (b'0'..=b'7').contains(&b))
        {
            u32::from_str_radix(mode_trimmed, 8).ok()
        } else {
            None
        };
        match mode_parsed {
            Some(mode) => {
                if mode > 0o177777 {
                    f.warning(
                        "ar.mode-range",
                        format!(
                            "member {raw_name:?} stores mode {mode:o} past st_mode; readers truncate it"
                        ),
                    );
                }
                if mode & 0o6000 != 0 {
                    f.warning(
                        "ar.setuid-mode",
                        format!(
                            "member {raw_name:?} stores setuid/setgid mode bits (never applied)"
                        ),
                    );
                }
                // Mode is a full st_mode: a non-regular,
                // non-zero type (dir/link/device) is a kind
                // claim extractors create differently.
                // Type 0 (permissions only) is not a claim.
                let kind = mode & 0o170000;
                if kind != 0 && kind != 0o100000 {
                    f.warning(
                        "ar.mode-type",
                        format!(
                            "member {raw_name:?} stores a non-regular mode type ({kind:o}); ar members are files"
                        ),
                    );
                }
            }
            None => f.refusal(
                "ar.bad-mode",
                format!("member {raw_name:?} mode field does not parse"),
            ),
        }
        if ar_decimal(&header[16..28]).is_none()
            || ar_decimal(&header[28..34]).is_none()
            || ar_decimal(&header[34..40]).is_none()
        {
            f.warning(
                "ar.bad-header-field",
                format!("member {raw_name:?} mtime/uid/gid field does not parse"),
            );
        }
        // Header mtime range, as tar/pax times are bounded:
        // a 12-digit value past year 9999 overflowed or
        // clamped in readers.
        // uid/gid 65535 is the -1/nobody sentinel in
        // 16-bit readers and anything past it truncates
        // there: identity claims readers split on.
        if ar_decimal(&header[28..34]).is_some_and(|v| v >= 65_535)
            || ar_decimal(&header[34..40]).is_some_and(|v| v >= 65_535)
        {
            f.warning(
                "ar.owner-range",
                format!(
                    "member {raw_name:?} uid/gid field is the -1 sentinel or past 16-bit owner ids; readers truncate or split on the owner"
                ),
            );
        }
        if ar_decimal(&header[16..28]).is_some_and(|v| v > i32::MAX as u64) {
            f.warning(
                "ar.header-field-range",
                format!(
                    "member {raw_name:?} mtime field is out of range; readers truncate or clamp it"
                ),
            );
        }
        // Short name-field grammar: the field is
        // `name[/]` plus space padding. Junk after the
        // terminator or an internal slash splits readers
        // on where the name ends (tables and #1//offset
        // spellings are judged by their own arms).
        if !matches!(
            raw_name.as_str(),
            "//" | "/" | "/SYM64/" | "__.SYMDEF" | "__.SYMDEF SORTED"
        ) && !raw_name.starts_with("#1/")
            && !raw_name.starts_with('/')
            && (raw_name.contains(' ')
                || raw_name.chars().any(|c| c.is_control())
                || raw_name
                    .strip_suffix('/')
                    .unwrap_or(&raw_name)
                    .contains('/'))
        {
            f.warning(
                "ar.name-field-grammar",
                format!(
                    "member name field {raw_name:?} is not name[/] plus padding; readers split on the name"
                ),
            );
        }
        // Odd-size members are padded with a single '\n';
        // anything else means the next header offset is a
        // guess readers split on.
        if size % 2 == 1 {
            match data.get(body_at + size as usize) {
                Some(b'\n') => {}
                _ => f.warning(
                    "ar.bad-padding",
                    format!("member {raw_name:?} odd-size padding byte is not a newline"),
                ),
            }
        }
        // Resolve the member name across the three spellings.
        if matches!(
            raw_name.as_str(),
            "//" | "/" | "/SYM64/" | "__.SYMDEF" | "__.SYMDEF SORTED"
        ) {
            table_starts.insert(pos);
            // Both GNU and SYM64 (or BSD) symbol tables in
            // one archive: linkers split on which index
            // counts.
            let symbol_table = raw_name != "//";
            if raw_name == "//"
                && audit.members_walked > 1
                && !(audit.members_walked == 2 && tables_seen.iter().any(|t| *t != "//"))
            {
                // GNU ar places // first (or second, after
                // the symbol table); a late table is missed
                // by index-first readers and honoured by
                // walkers, the symbol-table split.
                f.warning(
                    "ar.longname-table-late",
                    "long-name table is not the first member (or second after the symbol table); readers split on whether name offsets resolve".into(),
                );
            }
            if symbol_table && audit.members_walked > 1 {
                f.warning(
                    "ar.symbol-table-late",
                    "symbol table is not the first member; linkers split on whether the index counts"
                        .into(),
                );
            }
            if symbol_table
                && tables_seen
                    .iter()
                    .any(|t| *t != "//" && *t != raw_name.as_str())
            {
                f.warning(
                    "ar.duplicate-table",
                    "multiple symbol tables (GNU/SYM64/BSD) in one archive; linkers split on which index counts".into(),
                );
            }
            if tables_seen.contains(&raw_name.as_str()) {
                f.warning(
                    "ar.duplicate-table",
                    format!(
                        "duplicate {raw_name:?} table member; name offsets resolve against different tables before/after it"
                    ),
                );
            }
            // GNU tables carry zero owner identity; a
            // uid/gid claim on the index itself is forged
            // metadata extractors may apply to the table.
            if matches!(raw_name.as_str(), "/" | "//" | "/SYM64/")
                && (ar_decimal(&header[28..34]).is_some_and(|v| v != 0)
                    || ar_decimal(&header[34..40]).is_some_and(|v| v != 0)
                    || ar_decimal(&header[16..28]).is_some_and(|v| v != 0)
                    || ar_decimal(&header[40..48]).is_some_and(|v| v != 0))
            {
                f.warning(
                    "ar.table-identity",
                    format!(
                        "GNU table {raw_name:?} carries uid/gid/mtime/mode identity fields; index members claim no owner, time, or mode"
                    ),
                );
            }
            tables_seen.push(match raw_name.as_str() {
                "//" => "//",
                "/" => "/",
                "/SYM64/" => "/SYM64/",
                _ => "__.SYMDEF",
            });
        }
        // Raw header name bytes that are not UTF-8 (long/BSD
        // names are judged at resolution below).
        {
            let raw = &header[0..16];
            let raw = &raw[..raw.iter().rposition(|&b| b != b' ').map_or(0, |i| i + 1)];
            if !raw.is_empty() && std::str::from_utf8(raw).is_err() {
                f.warning(
                    "ar.name-encoding-unknown",
                    format!("member name {raw_name:?} is not valid UTF-8; readers decode it differently"),
                );
            }
        }
        let mut name = raw_name.clone();
        let mut folder_shaped = false;
        if raw_name == "//" {
            // Validate the table whole, not only referenced
            // entries: unreferenced hostile entries are
            // index metadata table-listing readers surface,
            // as the whole symbol-string set is judged.
            if body.is_empty() {
                f.warning(
                    "ar.longname-table-entry",
                    "long-name table is empty; name offsets into it resolve nowhere".into(),
                );
            }
            if !body.is_empty() {
                if body.last() != Some(&b'\n') {
                    f.refusal(
                        "ar.longname-table-entry",
                        "long-name table does not end with a newline terminator".into(),
                    );
                }
                let pieces: Vec<&[u8]> = body.split(|&b| b == b'\n').collect();
                // Duplicate (exact or fold) entries are
                // index content like duplicate symbols:
                // table readers surface both spellings of
                // one destination.
                let mut seen_longnames: HashSet<String> = HashSet::new();
                let mut seen_longname_folds: HashSet<String> = HashSet::new();
                for (i, entry) in pieces.iter().enumerate() {
                    // Only the empty tail past the final
                    // newline is not an entry.
                    if entry.is_empty() && i + 1 == pieces.len() {
                        continue;
                    }
                    let Some(name_bytes) = entry.strip_suffix(b"/") else {
                        f.refusal(
                            "ar.longname-table-entry",
                            "long-name table entry has no terminating slash".into(),
                        );
                        continue;
                    };
                    if name_bytes.is_empty()
                        || name_bytes.contains(&0)
                        || name_bytes.iter().any(|&b| b < 0x20 || b == 0x7f)
                        || std::str::from_utf8(name_bytes).is_err()
                    {
                        f.refusal(
                            "ar.longname-table-entry",
                            "long-name table carries an empty or control/non-UTF-8 entry".into(),
                        );
                        continue;
                    }
                    let entry_name = String::from_utf8_lossy(name_bytes).into_owned();
                    if !seen_longnames.insert(entry_name.clone())
                        || !seen_longname_folds
                            .insert(crate::analysis::destination_fold(&entry_name))
                    {
                        f.warning(
                            "ar.longname-table-entry",
                            format!(
                                "long-name table carries a duplicate entry {entry_name:?}; readers split on which offset names it"
                            ),
                        );
                    }
                    match classify_entry_name(&entry_name) {
                        NameClass::Unsafe(why) => f.refusal(
                            "ar.longname-table-entry",
                            format!("long-name table entry {entry_name:?}: {why}"),
                        ),
                        NameClass::WindowsHostile(why) => f.warning(
                            "ar.longname-table-entry",
                            format!(
                                "long-name table entry {entry_name:?} is Windows-hostile: {why}"
                            ),
                        ),
                        NameClass::Safe => {}
                    }
                }
            }
            long_names = body.to_vec();
            // A replacement table invalidates every cached
            // offset resolution from the previous table.
            long_name_cache.clear();
            name = String::new();
        } else if raw_name == "__.SYMDEF" || raw_name == "__.SYMDEF SORTED" {
            name = String::new();
            // BSD ranlib table: LE u32 byte size of the
            // (string-offset, member-offset) struct array,
            // the array, LE u32 string-table size, strings.
            let read_le = |at: usize| -> Option<u32> {
                body.get(at..at + 4)
                    .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
            };
            let malformed = match read_le(0) {
                Some(ranlib_size) => {
                    let ranlib_size = ranlib_size as usize;
                    if ranlib_size % 8 != 0
                        || 4 + ranlib_size + 4 > body.len()
                        || read_le(4 + ranlib_size)
                            .is_none_or(|ss| 4 + ranlib_size + 4 + ss as usize != body.len())
                    {
                        true
                    } else {
                        // String offsets must land inside the
                        // string table on a NUL-terminated,
                        // non-empty symbol; an offset past
                        // the table is an index linkers
                        // cannot read, however clean the
                        // member offsets look.
                        let strings_at = 4 + ranlib_size + 4;
                        let strings = &body[strings_at..];
                        let mut bad = false;
                        // Whole string table, not only the
                        // referenced symbols (as GNU/longname
                        // tables are judged): unreferenced
                        // empty/control/format symbols are
                        // still index content linkers read.
                        {
                            let mut parts: Vec<&[u8]> = strings.split(|&b| b == 0).collect();
                            if strings.last() == Some(&0) {
                                parts.pop();
                            }
                            if strings.is_empty()
                                || parts.iter().any(|part| {
                                    part.is_empty()
                                        || part.iter().any(|&b| b < 0x20 || b == 0x7f)
                                        || std::str::from_utf8(part).is_err()
                                        || std::str::from_utf8(part).is_ok_and(|t| {
                                            t.chars().any(|c| crate::is_invisible_format(c))
                                        })
                                })
                            {
                                bad = true;
                            }
                        }
                        let mut seen_syms: HashSet<&[u8]> = HashSet::new();
                        let mut referenced: HashSet<u32> = HashSet::new();
                        let mut prev_sym: Option<&[u8]> = None;
                        for i in 0..ranlib_size / 8 {
                            if let Some(off) = read_le(4 + i * 8 + 4) {
                                symbol_offsets.push(off as u64);
                            }
                            // String offsets land on a symbol
                            // boundary (start, or just past a
                            // previous NUL); mid-symbol forges
                            // a suffix symbol no writer wrote.
                            if let Some(so) = read_le(4 + i * 8) {
                                referenced.insert(so);
                                if so > 0 && strings.get(so as usize - 1).is_some_and(|&b| b != 0) {
                                    bad = true;
                                }
                            }
                            match read_le(4 + i * 8).and_then(|so| strings.get(so as usize..)) {
                                Some(rest) => {
                                    let end = rest.iter().position(|&b| b == 0);
                                    match end {
                                        Some(end) if end > 0 => {
                                            // __.SYMDEF SORTED promises
                                            // sorted symbols for
                                            // binary-search linkers.
                                            if raw_name == "__.SYMDEF SORTED"
                                                && prev_sym.is_some_and(|prev| prev >= &rest[..end])
                                            {
                                                bad = true;
                                            }
                                            prev_sym = Some(&rest[..end]);
                                            if !seen_syms.insert(&rest[..end]) {
                                                f.warning(
                                                    "ar.symbol-duplicate",
                                                    "BSD symbol table carries a duplicate symbol name; linkers split on which member provides it"
                                                        .into(),
                                                );
                                            }
                                            if std::str::from_utf8(&rest[..end]).is_err()
                                                || rest[..end]
                                                    .iter()
                                                    .any(|&b| b < 0x20 || b == 0x7f)
                                                || std::str::from_utf8(&rest[..end]).is_ok_and(
                                                    |t| {
                                                        t.chars()
                                                            .any(|c| crate::is_invisible_format(c))
                                                    },
                                                )
                                            {
                                                bad = true;
                                            }
                                        }
                                        _ => bad = true,
                                    }
                                }
                                None => bad = true,
                            }
                        }
                        // Every string in the table is index
                        // content; one no ranlib entry
                        // references is a symbol linkers
                        // split on (table scanners see it,
                        // index readers do not).
                        {
                            let mut at = 0usize;
                            for part in strings.split(|&b| b == 0) {
                                if part.is_empty() && at >= strings.len() {
                                    break;
                                }
                                if !referenced.contains(&(at as u32)) {
                                    bad = true;
                                }
                                at += part.len() + 1;
                                if at > strings.len() {
                                    break;
                                }
                            }
                        }
                        bad
                    }
                }
                None => true,
            };
            if malformed {
                f.refusal(
                    "ar.symbol-table-malformed",
                    "BSD __.SYMDEF table does not carry the ranlib/string extents it declares"
                        .into(),
                );
            }
        } else if raw_name == "/" || raw_name == "/SYM64/" {
            name = String::new(); // symbol table, not a file
                                  // The table is a big-endian count, that many
                                  // member offsets, then NUL-terminated symbol
                                  // strings. A count claiming offsets/strings the
                                  // member does not carry is an index readers
                                  // split on (linkers trust it, listers ignore it).
            let wide = raw_name == "/SYM64/";
            let width = if wide { 8 } else { 4 };
            let read_be = |at: usize| -> Option<u64> {
                let bytes = body.get(at..at + width)?;
                Some(bytes.iter().fold(0u64, |acc, &b| (acc << 8) | b as u64))
            };
            match read_be(0) {
                Some(count) => {
                    if count == 0 {
                        f.warning(
                            "ar.symbol-table-empty",
                            "symbol table declares zero symbols; it indexes nothing".into(),
                        );
                    }
                    let offsets_end = width as u64 + count.saturating_mul(width as u64);
                    if offsets_end > body.len() as u64 {
                        f.refusal(
                            "ar.symbol-table-malformed",
                            format!(
                                "symbol table claims {count} symbol(s) but the member carries {} byte(s)",
                                body.len()
                            ),
                        );
                    } else {
                        for i in 0..count {
                            if let Some(off) = read_be(width + i as usize * width) {
                                symbol_offsets.push(off);
                            }
                        }
                        let strings = &body[offsets_end as usize..];
                        // Exact string set: empty symbols
                        // (leading/doubled NUL) are symbols
                        // too, and control/non-UTF-8 bytes
                        // repaint linker/log surfaces. Only
                        // the final terminator's empty tail
                        // is not a symbol.
                        let parts: Vec<&[u8]> = if strings.is_empty() {
                            Vec::new()
                        } else {
                            let mut parts: Vec<&[u8]> = strings.split(|&b| b == 0).collect();
                            if strings.last() == Some(&0) {
                                parts.pop();
                            }
                            parts
                        };
                        let found = parts.len();
                        if parts.iter().any(|part| {
                            part.is_empty()
                                || part.iter().any(|&b| b < 0x20 || b == 0x7f)
                                || std::str::from_utf8(part).is_err()
                                || std::str::from_utf8(part)
                                    .is_ok_and(|t| t.chars().any(|c| crate::is_invisible_format(c)))
                        }) {
                            f.refusal(
                                "ar.symbol-table-malformed",
                                "symbol table carries an empty or control/format symbol name"
                                    .into(),
                            );
                        }
                        // GNU indexes are sorted for binary
                        // search; an unsorted table splits
                        // linkers on whether a symbol exists.
                        if parts.windows(2).any(|w| w[0] > w[1]) {
                            f.warning(
                                "ar.symbol-order",
                                "GNU symbol table symbols are not sorted; binary-search linkers miss symbols".into(),
                            );
                        }
                        {
                            let mut seen_syms: HashSet<&[u8]> = HashSet::new();
                            if strings
                                .split(|&b| b == 0)
                                .filter(|part| !part.is_empty())
                                .any(|part| !seen_syms.insert(part))
                            {
                                f.warning(
                                    "ar.symbol-duplicate",
                                    "symbol table carries a duplicate symbol name; linkers split on which member provides it".into(),
                                );
                            }
                        }
                        if found as u64 != count
                            || (!strings.is_empty() && strings.last() != Some(&0))
                        {
                            f.refusal(
                                "ar.symbol-table-malformed",
                                format!(
                                    "symbol table claims {count} symbol(s) but carries {found} terminated string(s)"
                                ),
                            );
                        }
                    }
                }
                None => f.refusal(
                    "ar.symbol-table-malformed",
                    "symbol table is shorter than its count field".into(),
                ),
            }
        } else if let Some(offset) = raw_name.strip_prefix('/').and_then(|d| {
            // Exact grammar: digits only (`/+0` is not an
            // offset spelling; parse::<usize> repaired it).
            (!d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()))
                .then(|| d.parse::<usize>().ok())
                .flatten()
        }) {
            // Valid offsets land on a table entry boundary
            // (start, or just past a previous entry's
            // newline); a mid-entry offset resolves to a
            // suffix name no writer wrote.
            if offset > 0 && long_names.get(offset - 1).is_some_and(|&b| b != b'\n') {
                f.refusal(
                    "ar.longname-mid-entry",
                    format!("long member name table offset {offset} lands inside a table entry"),
                );
            }
            if let Some(cached) = long_name_cache.get(&offset) {
                name = cached.clone();
            } else {
                match long_names.get(offset..) {
                    Some(rest) => {
                        // Cap the terminator scan: an unterminated
                        // table re-scanned/re-cloned per member
                        // was quadratic amplification. A name
                        // past the cap is refusal-bound anyway.
                        let scan = &rest[..rest.len().min(MAX_ENTRY_NAME_BYTES + 1)];
                        // GNU table entries end "/\n". No
                        // newline (or a NUL before it) is a
                        // forged table core refuses; judging
                        // the prefix called it a safe name.
                        let end = scan.iter().position(|&b| b == b'\n');
                        match end {
                            None => f.refusal(
                                "ar.longname-unterminated",
                                format!(
                                    "long member name at table offset {offset} has no /\\n terminator"
                                ),
                            ),
                            Some(end) if !scan[..end].ends_with(b"/") => f.refusal(
                                "ar.longname-unterminated",
                                format!(
                                    "long member name at table offset {offset} has no terminating slash before the newline"
                                ),
                            ),
                            Some(end) if scan[..end].contains(&0) => f.refusal(
                                "ar.longname-embedded-nul",
                                format!(
                                    "long member name at table offset {offset} contains an embedded NUL; readers split on the name"
                                ),
                            ),
                            _ => {}
                        }
                        let end = end.unwrap_or(scan.len());
                        if std::str::from_utf8(&scan[..end]).is_err() {
                            f.warning(
                                "ar.name-encoding-unknown",
                                "long member name is not valid UTF-8; readers decode it differently"
                                    .into(),
                            );
                        }
                        folder_shaped = scan[..end].ends_with(b"//");
                        // Strip the one GNU terminator slash,
                        // not every trailing slash.
                        name = String::from_utf8_lossy(&scan[..end])
                            .strip_suffix('/')
                            .unwrap_or(&String::from_utf8_lossy(&scan[..end]))
                            .to_string();
                        long_name_cache.insert(offset, name.clone());
                    }
                    None => f.refusal(
                        "ar.longname-out-of-range",
                        format!("member name table offset {offset} is out of range"),
                    ),
                }
            }
        } else if let Some(n) = raw_name.strip_prefix("#1/").and_then(|d| {
            (!d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()))
                .then(|| d.parse::<usize>().ok())
                .flatten()
        }) {
            // BSD style: first n body bytes are the name.
            if n > body.len() {
                f.refusal(
                    "ar.bsd-name-truncated",
                    format!("BSD member name length {n} exceeds member size"),
                );
            } else {
                if std::str::from_utf8(&body[..n]).is_err() {
                    f.warning(
                        "ar.name-encoding-unknown",
                        "BSD member name is not valid UTF-8; readers decode it differently".into(),
                    );
                }
                folder_shaped = body[..n].ends_with(b"/");
                name = String::from_utf8_lossy(&body[..n])
                    .strip_suffix('/')
                    .map(str::to_string)
                    .unwrap_or_else(|| String::from_utf8_lossy(&body[..n]).into_owned());
            }
        } else if raw_name.starts_with("#1/") {
            // Malformed BSD marker (#1/12x): not a literal
            // safe member name; core refuses it.
            f.refusal(
                "ar.bsd-name-malformed",
                format!("member name {raw_name:?} is a malformed BSD #1/ name"),
            );
            name = raw_name.clone();
        } else if raw_name.starts_with('/')
            && raw_name.len() > 1
            && !matches!(raw_name.as_str(), "//" | "/SYM64/")
        {
            f.refusal(
                "ar.longname-malformed",
                format!("member name {raw_name:?} is a malformed long-name table offset"),
            );
            name = raw_name.clone();
        } else {
            // GNU spelling ends names with one '/'; a second
            // slash is a folder-shaped member name.
            folder_shaped = raw_name.ends_with("//");
            name = raw_name.strip_suffix('/').unwrap_or(&raw_name).to_string();
        }
        if folder_shaped && !name.is_empty() {
            f.warning(
                "ar.folder-shaped-member",
                format!(
                    "member {name:?} is named like a folder but ar members are files; its kind is ambiguous"
                ),
            );
        }
        if name.is_empty()
            && !matches!(
                raw_name.as_str(),
                "//" | "/" | "/SYM64/" | "__.SYMDEF" | "__.SYMDEF SORTED"
            )
        {
            // A member with no name (blank header, empty BSD
            // or long-table name) is not a clean member; the
            // symbol/long-name tables above are the only
            // nameless members ar defines.
            f.refusal("ar.blank-name", format!("member at {pos} has a blank name"));
        }
        if !name.is_empty() {
            let count = seen.entry(name.clone()).or_default();
            *count += 1;
            if *count == 2 {
                f.refusal(
                    "ar.duplicate-name",
                    format!("duplicate member name {name:?}"),
                );
            }
            // Classify/fold only the first occurrence: a
            // table of identical over-long names re-judged
            // per member was the amplification.
            if *count == 1 {
                names.push(name.clone());
            }
            match if *count == 1 {
                classify_entry_name(&name)
            } else {
                NameClass::Safe
            } {
                NameClass::Unsafe(why) => f.refusal(
                    "ar.unsafe-name",
                    format!("unsafe member name {name:?}: {why}"),
                ),
                NameClass::WindowsHostile(why) => f.warning(
                    "ar.windows-hostile-name",
                    format!("Windows-hostile member name {name:?}: {why}"),
                ),
                NameClass::Safe => {}
            }
        }
        // Members are 2-byte aligned, padded with '\n'.
        pos = body_at + size as usize + (size as usize % 2);
    }
    for off in &symbol_offsets {
        if usize::try_from(*off)
            .ok()
            .is_none_or(|o| !member_starts.contains(&o) || table_starts.contains(&o))
        {
            f.refusal(
                "ar.symbol-table-malformed",
                format!("symbol table offset {off} does not land on a non-table member header"),
            );
            break;
        }
    }
    for group in find_name_collisions(names.iter().map(|n| n.as_str())) {
        f.refusal(
            "ar.windows-collision",
            format!(
                "names collide on Windows/macOS filesystems: {}",
                group.names.join(" / ")
            ),
        );
    }
    for parent in file_is_parent_names(names.iter().map(|n| (n.as_str(), false))) {
        f.refusal(
            "ar.file-is-parent",
            format!("{parent:?} is both a file and a parent directory"),
        );
    }
    match aggregate {
        Some(total) if total > crate::extraction_limits().max_total_bytes => f.refusal(
            "ar.aggregate-total",
            format!(
                "declared member total {total} bytes, over the {} extraction budget",
                crate::extraction_limits().max_total_bytes
            ),
        ),
        None => f.refusal(
            "ar.aggregate-overflow",
            "declared member sizes overflow u64 in aggregate".into(),
        ),
        _ => {}
    }
    audit.findings = f.list;
    audit.findings_truncated = f.truncated;
    audit
}

// ------------------------------------------------------------ cpio

#[derive(Clone, Debug, Default, PartialEq)]
pub struct CpioAudit {
    pub findings: Vec<Finding>,
    pub findings_truncated: bool,
    pub entries_walked: usize,
    pub trailer_seen: bool,
    pub scan_capped: bool,
}

fn cpio_hex(field: &[u8]) -> Option<u64> {
    let text = std::str::from_utf8(field).ok()?;
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u64::from_str_radix(text, 16).ok()
}

/// Walk a cpio odc (070707) archive with the same judging
/// as newc where the format carries the facts: core lists
/// odc, so refusing every odc archive (clean included) as
/// bad magic was a false refusal, and its hostile shapes
/// were never judged. Layout is core's: 76-byte octal
/// header, NUL-terminated name, unpadded data.
fn audit_cpio_odc(data: &[u8]) -> CpioAudit {
    let mut f = Findings::default();
    let mut audit = CpioAudit::default();
    let mut pos = 0usize;
    let mut aggregate: Option<u64> = Some(0);
    // Hardlink groups keyed by (dev, ino), as in newc:
    // (members, carrier size, stored sum, claimed nlink,
    // carrier hash, carriers disagree). Resolved bytes are
    // carrier x members, not the stored sum.
    let mut hardlink_groups: HashMap<(u64, u64), (u64, u64, u64, u64, Option<u64>, bool)> =
        HashMap::new();
    let mut inodes: HashMap<u64, String> = HashMap::new();
    // (dev key, ino) -> (first name, its nlink), for
    // inode reuse beside a single-link claim.
    let mut seen_inodes: HashMap<(u64, u64, u64), (String, u64)> = HashMap::new();
    let mut seen: HashMap<String, usize> = HashMap::new();
    let mut names: Vec<String> = Vec::new();
    let mut name_kinds: Vec<(String, bool)> = Vec::new();
    let octal = |field: &[u8]| -> Option<u64> {
        let text = std::str::from_utf8(field).ok()?.trim_matches(' ');
        if text.is_empty() || !text.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
            return None;
        }
        u64::from_str_radix(text, 8).ok()
    };
    while pos < data.len() {
        if audit.entries_walked >= MAX_AUDIT_ENTRIES {
            audit.scan_capped = true;
            f.warning(
                "cpio.scan-capped",
                format!("audit stopped at {MAX_AUDIT_ENTRIES} entries; the rest were not examined"),
            );
            break;
        }
        let Some(header) = data.get(pos..pos + 76) else {
            if data[pos..].iter().all(|&b| b == 0) {
                break;
            }
            f.refusal(
                "cpio.truncated",
                format!("odc header at {pos} is truncated"),
            );
            break;
        };
        if header.iter().all(|&b| b == 0) {
            break;
        }
        if !header.starts_with(b"070707") {
            f.refusal(
                "cpio.bad-magic",
                format!("odc entry at {pos} lacks 070707 magic; offsets cannot be trusted"),
            );
            break;
        }
        // Every field must parse, not only the walked ones:
        // a non-octal dev/uid/gid/rdev/mtime is a forged
        // header core refuses.
        let fields = (
            octal(&header[6..12]),  // dev
            octal(&header[12..18]), // ino
            octal(&header[18..24]), // mode
            octal(&header[24..30]), // uid
            octal(&header[30..36]), // gid
            octal(&header[36..42]), // nlink
            octal(&header[42..48]), // rdev
            octal(&header[48..59]), // mtime
            octal(&header[59..65]), // namesize
            octal(&header[65..76]), // filesize
        );
        let (
            Some(dev),
            Some(ino),
            Some(mode),
            Some(uid),
            Some(gid),
            Some(nlink),
            Some(rdev),
            Some(mtime),
            Some(namesize),
            Some(filesize),
        ) = fields
        else {
            f.refusal(
                "cpio.bad-field",
                format!("odc header at {pos} has a non-octal field"),
            );
            break;
        };
        if namesize == 0 || namesize > 4096 {
            f.refusal(
                "cpio.bad-namesize",
                format!("odc entry at {pos} declares namesize {namesize}"),
            );
            break;
        }
        let name_at = pos + 76;
        let Some(name_bytes) = data.get(name_at..name_at + namesize as usize) else {
            f.refusal("cpio.truncated", format!("odc name at {pos} is truncated"));
            break;
        };
        if name_bytes.last() != Some(&0) {
            f.refusal(
                "cpio.name-not-terminated",
                format!("odc entry name at {pos} lacks its NUL terminator"),
            );
            break;
        }
        let name = String::from_utf8_lossy(&name_bytes[..name_bytes.len() - 1]).into_owned();
        if std::str::from_utf8(&name_bytes[..name_bytes.len() - 1]).is_err() {
            f.warning(
                "cpio.name-encoding-unknown",
                format!("entry name {name:?} is not valid UTF-8; readers decode it differently"),
            );
        }
        if name_bytes[..name_bytes.len() - 1].contains(&0) {
            f.refusal(
                "cpio.name-embedded-nul",
                format!("odc entry name at {pos} contains an embedded NUL"),
            );
        }
        let data_at = name_at + namesize as usize;
        let Some(body) = data.get(data_at..data_at.saturating_add(filesize as usize)) else {
            f.refusal(
                "cpio.truncated",
                format!("odc entry {name:?} declares {filesize} bytes running past end of file"),
            );
            break;
        };
        audit.entries_walked += 1;
        aggregate = aggregate.and_then(|acc| acc.checked_add(filesize));
        if name == "TRAILER!!!" {
            audit.trailer_seen = true;
            if filesize > 0 || mode != 0 {
                f.warning(
                    "cpio.trailer-with-data",
                    format!(
                        "trailer entry carries {filesize} data byte(s) / mode {mode:#o}; not a plain terminator"
                    ),
                );
            }
            if uid != 0 || gid != 0 || nlink != 1 || dev != 0 || rdev != 0 || mtime != 0 || ino != 0
            {
                f.warning(
                    "cpio.trailer-identity",
                    "trailer entry carries identity fields (uid/gid/nlink/dev/rdev/mtime/ino); not a plain terminator".into(),
                );
            }
            let mut next = data_at + filesize as usize;
            while next < data.len() && data[next] == 0 {
                next += 1;
            }
            if next >= data.len() {
                break;
            }
            if data[next..].starts_with(b"070707") {
                audit.trailer_seen = false;
                pos = next;
                continue;
            }
            if data[next..].starts_with(b"070701") || data[next..].starts_with(b"070702") {
                f.refusal(
                    "cpio.mixed-variants",
                    "concatenated cpio segments mix odc and newc variants; core refuses the set"
                        .into(),
                );
                break;
            }
            let trailing = data[next..].iter().filter(|&&b| b != 0).count();
            f.warning(
                "cpio.trailing-data",
                format!("{trailing} non-zero byte(s) after the cpio trailer"),
            );
            break;
        }
        if dev > 0xffff || rdev > 0xffff {
            // odc dev/rdev are historical dev_t values
            // (8-bit major/minor); wider values truncate
            // to a different device in narrow readers.
            f.warning(
                "cpio.dev-range",
                format!(
                    "odc entry {name:?} dev/rdev past the historical 16-bit dev_t range; readers truncate it"
                ),
            );
        }
        if mtime > i32::MAX as u64 {
            // Past the signed 32-bit boundary, as newc and
            // gzip mtimes are judged: signed readers wrap.
            f.warning(
                "cpio.header-field-range",
                format!(
                    "odc entry {name:?} mtime is past the signed 32-bit boundary; readers wrap or clamp it"
                ),
            );
        }
        if mode > 0o177777 {
            f.warning(
                "cpio.mode-range",
                format!(
                    "odc entry {name:?} stores mode {mode:o} past st_mode; readers truncate it"
                ),
            );
        }
        if nlink == 0 {
            f.warning(
                "cpio.bad-nlink",
                format!("entry {name:?} claims nlink 0; no real file has zero links"),
            );
        }
        // odc uid/gid fields are wider than the 16-bit
        // owner ids historical readers apply: 65535 is
        // the -1 sentinel, past it truncates.
        if uid >= 65_535 || gid >= 65_535 {
            f.warning(
                "cpio.owner-range",
                format!(
                    "entry {name:?} carries uid/gid at/past the 16-bit -1 sentinel; readers split on the owner"
                ),
            );
        }
        if !matches!(mode & 0o170000, 0o020000 | 0o060000) && rdev != 0 {
            f.warning(
                "cpio.rdev-fields",
                format!("entry {name:?} carries rdev fields on a non-device entry"),
            );
        }
        if nlink > 1 && mode & 0o170000 == 0o100000 && ino == 0 {
            f.warning(
                "cpio.hardlink-no-identity",
                format!(
                    "entry {name:?} claims nlink {nlink} with inode 0; its hardlink data cannot be resolved"
                ),
            );
        }
        if mode & 0o170000 == 0o040000 && filesize > 0 {
            f.warning(
                "cpio.dir-with-data",
                format!(
                    "directory entry {name:?} carries {filesize} data byte(s) extraction would drop"
                ),
            );
        }
        if mode & 0o170000 == 0o100000 && name.ends_with('/') {
            f.warning(
                "cpio.folder-shaped-file",
                format!("regular entry {name:?} is named like a folder"),
            );
        }
        if mode & 0o170000 == 0o100000 && ino != 0 {
            // Sharing dev+ino is the hardlink identity
            // shape; beside an nlink=1 claim it is inode
            // reuse ino-keying readers alias.
            match seen_inodes.get(&(dev, 0, ino)) {
                Some((first, first_nlink)) if *first_nlink == 1 || nlink == 1 => {
                    f.warning(
                        "cpio.inode-reuse",
                        format!(
                            "entries {first:?} and {name:?} share dev/inode {ino} beside a single-link claim; readers split on whether they alias"
                        ),
                    );
                }
                Some(_) => {}
                None => {
                    seen_inodes.insert((dev, 0, ino), (name.clone(), nlink));
                }
            }
        }
        if nlink > 1 && mode & 0o170000 == 0o100000 && ino != 0 {
            let group = hardlink_groups.entry((dev, ino)).or_default();
            group.0 += 1;
            group.1 = group.1.max(filesize);
            group.2 = group.2.saturating_add(filesize);
            if group.3 != 0 && group.3 != nlink {
                group.5 = true;
            }
            group.3 = nlink;
            if filesize > 0 {
                let hash = body.iter().fold(0xcbf29ce484222325u64, |acc, &b| {
                    (acc ^ b as u64).wrapping_mul(0x100000001b3)
                });
                match group.4 {
                    Some(first) if first != hash => group.5 = true,
                    None => group.4 = Some(hash),
                    _ => {}
                }
            }
            if let Some(first) = inodes.get(&ino) {
                f.info(
                    "cpio.hardlink-set",
                    format!("{name:?} is a hardlink of {first:?} (inode {ino})"),
                );
            } else {
                inodes.insert(ino, name.clone());
            }
        }
        names.push(name.clone());
        name_kinds.push((name.clone(), mode & 0o170000 == 0o040000));
        let count = seen
            .entry(name.trim_end_matches('/').to_string())
            .or_default();
        *count += 1;
        if *count == 2 {
            f.refusal(
                "cpio.duplicate-name",
                format!("duplicate entry name {name:?}"),
            );
        }
        let root_dir = mode & 0o170000 == 0o040000 && is_payload_root(&name);
        if !root_dir {
            match classify_entry_name(&name) {
                NameClass::Unsafe(why) => f.refusal(
                    "cpio.unsafe-name",
                    format!("unsafe entry name {name:?}: {why}"),
                ),
                NameClass::WindowsHostile(why) => f.warning(
                    "cpio.windows-hostile-name",
                    format!("Windows-hostile entry name {name:?}: {why}"),
                ),
                NameClass::Safe => {}
            }
        }
        match mode & 0o170000 {
            0o120000 => {
                if body.contains(&0) || std::str::from_utf8(body).is_err() {
                    f.warning(
                        "cpio.link-target-encoding",
                        format!(
                            "symlink {name:?} target contains NUL or non-UTF-8 bytes; readers split on the target"
                        ),
                    );
                }
                let target = String::from_utf8_lossy(body).into_owned();
                let class = classify_link_target(&name, Some("symlink"), &target);
                if class.escapes() {
                    f.refusal(
                        "cpio.escaping-link",
                        format!("symlink {name:?} -> {target:?} escapes the destination"),
                    );
                } else {
                    f.warning(
                        "cpio.link",
                        format!("symlink entry {name:?} (links are never extracted)"),
                    );
                }
            }
            0o020000 | 0o060000 | 0o010000 | 0o140000 => f.warning(
                "cpio.special",
                format!("special entry {name:?} (device/fifo/socket; list only)"),
            ),
            0o100000 | 0o040000 => {}
            other => f.warning(
                "cpio.unknown-mode",
                format!("entry {name:?} has unknown mode type {other:#o}; kind cannot be trusted"),
            ),
        }
        if mode & 0o6000 != 0 {
            f.warning(
                "cpio.setuid-mode",
                format!("entry {name:?} stores setuid/setgid mode bits (never applied)"),
            );
        }
        pos = data_at + filesize as usize;
    }
    for group in find_name_collisions(names.iter().map(|n| n.as_str())) {
        f.refusal(
            "cpio.windows-collision",
            format!(
                "names collide on Windows/macOS filesystems: {}",
                group.names.join(" / ")
            ),
        );
    }
    for parent in file_is_parent_names(name_kinds.iter().map(|(n, d)| (n.as_str(), *d))) {
        f.refusal(
            "cpio.file-is-parent",
            format!("{parent:?} is both a file and a parent directory"),
        );
    }
    if !audit.trailer_seen && !audit.scan_capped {
        f.refusal(
            "cpio.no-trailer",
            "no TRAILER!!! terminator: archive is truncated or not really cpio".into(),
        );
    }
    for (members, carrier, stored, claimed, _hash, disagree) in hardlink_groups.values() {
        if *disagree {
            f.warning(
                "cpio.hardlink-carriers",
                "a hardlink set's data carriers or claimed link counts disagree; members resolve to different contents by reader".into(),
            );
        }
        if *members != *claimed {
            f.warning(
                "cpio.hardlink-count",
                format!(
                    "hardlink set claims nlink {claimed} but carries {members} member(s) in this archive"
                ),
            );
        }
        if *members > 1 {
            let resolved = carrier.checked_mul(*members);
            aggregate = match (aggregate, resolved) {
                (Some(total), Some(resolved)) => {
                    total.checked_add(resolved.saturating_sub(*stored))
                }
                _ => None,
            };
        }
    }
    match aggregate {
        Some(total) if total > crate::extraction_limits().max_total_bytes => f.refusal(
            "cpio.aggregate-total",
            format!(
                "declared unpacked total {total} bytes, over the {} extraction budget",
                crate::extraction_limits().max_total_bytes
            ),
        ),
        None => f.refusal(
            "cpio.aggregate-overflow",
            "declared sizes overflow u64 in aggregate".into(),
        ),
        _ => {}
    }
    audit.findings = f.list;
    audit.findings_truncated = f.truncated;
    audit
}

/// Walk a cpio newc/CRC archive: header fields, name/data
/// extents and 4-byte padding, hardlink inode reuse, link and
/// special modes, and the mandatory `TRAILER!!!` terminator
/// (its absence means truncation, however clean the prefix).
pub fn audit_cpio(data: &[u8]) -> CpioAudit {
    if data.starts_with(b"070707") {
        return audit_cpio_odc(data);
    }
    let mut f = Findings::default();
    let mut audit = CpioAudit::default();
    if !(data.starts_with(b"070701") || data.starts_with(b"070702")) {
        f.refusal(
            "cpio.bad-magic",
            "not a cpio newc/odc archive (binary forms are not audited here)".into(),
        );
        audit.findings = f.list;
        audit.findings_truncated = f.truncated;
        return audit;
    }
    let mut pos = 0usize;
    let mut aggregate: Option<u64> = Some(0);
    let mut seen: HashMap<String, usize> = HashMap::new();
    let mut names: Vec<String> = Vec::new();
    let mut inodes: HashMap<u64, String> = HashMap::new();
    // (dev key, ino) -> (first name, its nlink), for
    // inode reuse beside a single-link claim.
    let mut seen_inodes: HashMap<(u64, u64, u64), (String, u64)> = HashMap::new();
    // Hardlink groups keyed by (devMajor, devMinor, ino):
    // (members, carrier size, stored sum, claimed nlink,
    // first carrier body hash, carriers disagree). Core
    // resolves empty siblings to the carrier size, so the
    // aggregate must count carrier x members, not stored
    // bytes; a set whose member count contradicts its
    // claimed nlink, or whose data carriers disagree, is
    // forged whatever the aggregate says.
    let mut hardlink_groups: HashMap<(u64, u64, u64), (u64, u64, u64, u64, Option<u64>, bool)> =
        HashMap::new();
    let mut name_kinds: Vec<(String, bool)> = Vec::new();
    // One variant per segment: newc and CRC entries mixed
    // in a segment split readers on the check field.
    let mut segment_magic: Option<&[u8]> = None;
    while pos < data.len() {
        if audit.entries_walked >= MAX_AUDIT_ENTRIES {
            audit.scan_capped = true;
            f.warning(
                "cpio.scan-capped",
                format!("audit stopped at {MAX_AUDIT_ENTRIES} entries; the rest were not examined"),
            );
            break;
        }
        let Some(header) = data.get(pos..pos + 110) else {
            // Zero padding after the trailer is ordinary.
            if data[pos..].iter().all(|&b| b == 0) {
                break;
            }
            f.refusal("cpio.truncated", format!("header at {pos} is truncated"));
            break;
        };
        if header.iter().all(|&b| b == 0) {
            break;
        }
        if !header.starts_with(b"070701") && !header.starts_with(b"070702") {
            f.refusal(
                "cpio.bad-magic",
                format!("entry at {pos} lacks newc magic; offsets cannot be trusted"),
            );
            break;
        }
        match segment_magic {
            None => {
                segment_magic = Some(if header.starts_with(b"070702") {
                    b"070702".as_slice()
                } else {
                    b"070701".as_slice()
                })
            }
            Some(magic) if !header.starts_with(magic) => {
                f.refusal(
                    "cpio.mixed-variants",
                    "cpio segment mixes newc (070701) and CRC (070702) entries; readers split on the check field".into(),
                );
            }
            _ => {}
        }
        // 13 fields of 8 hex digits after the magic; every
        // field must parse, not only the ones the walk uses
        // (a non-hex uid/check is a forged header).
        let field = |i: usize| cpio_hex(&header[6 + i * 8..6 + (i + 1) * 8]);
        if (0..13).any(|i| field(i).is_none()) {
            f.refusal(
                "cpio.bad-field",
                format!("header at {pos} has a non-hex field"),
            );
            break;
        }
        let (Some(ino), Some(mode), Some(nlink), Some(filesize), Some(namesize)) =
            (field(0), field(1), field(4), field(6), field(11))
        else {
            f.refusal(
                "cpio.bad-field",
                format!("header at {pos} has a non-hex field"),
            );
            break;
        };
        let check = field(12).unwrap_or(0);
        if namesize == 0 || namesize > 4096 {
            f.refusal(
                "cpio.bad-namesize",
                format!("entry at {pos} declares namesize {namesize}"),
            );
            break;
        }
        let name_at = pos + 110;
        let Some(name_bytes) = data.get(name_at..name_at + namesize as usize) else {
            f.refusal("cpio.truncated", format!("name at {pos} is truncated"));
            break;
        };
        if name_bytes.last() != Some(&0) {
            f.refusal(
                "cpio.name-not-terminated",
                format!("entry name at {pos} lacks its NUL terminator"),
            );
            break;
        }
        let name = String::from_utf8_lossy(&name_bytes[..name_bytes.len() - 1]).into_owned();
        let data_at = (name_at + namesize as usize).div_ceil(4) * 4;
        let Some(body) = data.get(data_at..data_at.saturating_add(filesize as usize)) else {
            f.refusal(
                "cpio.truncated",
                format!("entry {name:?} declares {filesize} bytes running past end of file"),
            );
            break;
        };
        audit.entries_walked += 1;
        aggregate = aggregate.and_then(|acc| acc.checked_add(filesize));
        // rdevmajor/rdevminor name the device a device
        // node refers to; on any other kind they are
        // forged identity fields.
        if !matches!(mode & 0o170000, 0o020000 | 0o060000)
            && (field(9).unwrap_or(0) != 0 || field(10).unwrap_or(0) != 0)
        {
            f.warning(
                "cpio.rdev-fields",
                format!("entry {name:?} carries rdev fields on a non-device entry"),
            );
        }
        // uid/gid u32::MAX is the -1 sentinel ("no owner"),
        // and ids past the 16-bit owner range truncate to
        // a different owner in narrow readers (ar rule).
        if field(2).unwrap_or(0) >= 65_535 || field(3).unwrap_or(0) >= 65_535 {
            f.warning(
                "cpio.owner-sentinel",
                format!(
                    "entry {name:?} carries uid/gid sentinel or past the 16-bit owner range; readers split on the owner"
                ),
            );
        }
        // Device numbers are encoded 12-bit major /
        // 20-bit minor in Linux dev_t; wider major/minor
        // fields name a device no reader can reproduce.
        if field(7).unwrap_or(0) > 0xfff
            || field(8).unwrap_or(0) > 0xf_ffff
            || field(9).unwrap_or(0) > 0xfff
            || field(10).unwrap_or(0) > 0xf_ffff
        {
            f.warning(
                "cpio.dev-range",
                format!(
                    "entry {name:?} dev/rdev major/minor past the encoded dev_t range; readers truncate it"
                ),
            );
        }
        // Identity/range fields beyond uid/gid: mtime past
        // the signed boundary wraps, mode bits past
        // st_mode truncate, ino u32::MAX is the -1
        // sentinel (odc mtime/mode already judged).
        if field(5).unwrap_or(0) > i32::MAX as u64 {
            f.warning(
                "cpio.mtime-range",
                format!(
                    "entry {name:?} mtime is past the signed 32-bit boundary; readers wrap or clamp it"
                ),
            );
        }
        if mode > 0o177777 {
            f.warning(
                "cpio.mode-range",
                format!("entry {name:?} stores mode {mode:o} past st_mode; readers truncate it"),
            );
        }
        if ino == u32::MAX as u64 {
            f.warning(
                "cpio.ino-sentinel",
                format!("entry {name:?} carries inode -1 sentinel; hardlink identity is forged"),
            );
        }
        if header.starts_with(b"070701") && check != 0 {
            f.warning(
                "cpio.check-field",
                format!(
                    "entry {name:?} is newc (070701) but its check field is {check:#x}, not zero"
                ),
            );
        }
        if std::str::from_utf8(&name_bytes[..name_bytes.len() - 1]).is_err() {
            f.warning(
                "cpio.name-encoding-unknown",
                format!("entry name {name:?} is not valid UTF-8; readers decode it differently"),
            );
        }
        // Name/data padding to the 4-byte boundary must be
        // zero; non-zero padding is smuggled bytes.
        let name_pad = &data[name_at + namesize as usize..data_at];
        let data_end = data_at + filesize as usize;
        let data_pad_end = data_end.div_ceil(4) * 4;
        let data_pad = data
            .get(data_end..data_pad_end.min(data.len()))
            .unwrap_or(&[]);
        if name_pad.iter().chain(data_pad.iter()).any(|&b| b != 0) {
            f.warning(
                "cpio.nonzero-padding",
                format!("entry {name:?} has non-zero bytes in its alignment padding"),
            );
        }
        if name_bytes[..name_bytes.len() - 1].contains(&0) {
            f.refusal(
                "cpio.name-embedded-nul",
                format!("entry name at {pos} contains an embedded NUL"),
            );
        }
        // 070702 (CRC) form: check field is the sum of the
        // file data bytes mod 2^32. Never verified before,
        // so a corrupt payload audited clean.
        if header.starts_with(b"070702") {
            let sum = body.iter().fold(0u32, |acc, &b| acc.wrapping_add(b as u32));
            if sum as u64 != check {
                f.refusal(
                    "cpio.checksum-mismatch",
                    format!(
                        "entry {name:?} data checksum mismatch (stored {check:#x}, computed {sum:#x})"
                    ),
                );
            }
        }
        if mode & 0o170000 == 0o040000 && filesize > 0 {
            f.warning(
                "cpio.dir-with-data",
                format!(
                    "directory entry {name:?} carries {filesize} data byte(s) extraction would drop"
                ),
            );
        }
        if name == "TRAILER!!!" {
            audit.trailer_seen = true;
            if filesize > 0 || mode != 0 {
                f.warning(
                    "cpio.trailer-with-data",
                    format!(
                        "trailer entry carries {filesize} data byte(s) / mode {mode:#o}; not a plain terminator"
                    ),
                );
            }
            if field(0).unwrap_or(0) != 0
                || field(2).unwrap_or(0) != 0
                || field(3).unwrap_or(0) != 0
                || nlink != 1
                || field(5).unwrap_or(0) != 0
                || field(7).unwrap_or(0) != 0
                || field(8).unwrap_or(0) != 0
            {
                f.warning(
                    "cpio.trailer-identity",
                    "trailer entry carries identity fields (ino/uid/gid/nlink/mtime/dev); not a plain terminator".into(),
                );
            }
            segment_magic = None;
            // Concatenated archives (initramfs) list merged
            // in core: walk the next segment too, or its
            // structural shapes audit as mere trailing data.
            let mut next = (data_at + filesize as usize).div_ceil(4) * 4;
            while next < data.len() && data[next] == 0 {
                next += 1;
            }
            if next >= data.len() {
                break;
            }
            if data[next..].starts_with(b"070701") || data[next..].starts_with(b"070702") {
                audit.trailer_seen = false;
                pos = next;
                continue;
            }
            if data[next..].starts_with(b"070707") {
                f.refusal(
                    "cpio.mixed-variants",
                    "concatenated cpio segments mix newc and odc variants; core refuses the set"
                        .into(),
                );
                break;
            }
            let trailing = data[next..].iter().filter(|&&b| b != 0).count();
            f.warning(
                "cpio.trailing-data",
                format!("{trailing} non-zero byte(s) after the cpio trailer"),
            );
            break;
        }
        if nlink == 0 {
            f.warning(
                "cpio.bad-nlink",
                format!("entry {name:?} claims nlink 0; no real file has zero links"),
            );
        }
        names.push(name.clone());
        name_kinds.push((name.clone(), mode & 0o170000 == 0o040000));
        if mode & 0o170000 == 0o100000 && name.ends_with('/') {
            f.warning(
                "cpio.folder-shaped-file",
                format!("regular entry {name:?} is named like a folder; its kind is ambiguous"),
            );
        }
        // Destination key: `a` (file) + `a/` (dir) is one
        // destination.
        let count = seen
            .entry(name.trim_end_matches('/').to_string())
            .or_default();
        *count += 1;
        if *count == 2 {
            f.refusal(
                "cpio.duplicate-name",
                format!("duplicate entry name {name:?}"),
            );
        }
        // Payload-root directory (`.` in initramfs images)
        // is benign; a file with no destination is not.
        let root_dir = mode & 0o170000 == 0o040000 && is_payload_root(&name);
        if !root_dir {
            match classify_entry_name(&name) {
                NameClass::Unsafe(why) => f.refusal(
                    "cpio.unsafe-name",
                    format!("unsafe entry name {name:?}: {why}"),
                ),
                NameClass::WindowsHostile(why) => f.warning(
                    "cpio.windows-hostile-name",
                    format!("Windows-hostile entry name {name:?}: {why}"),
                ),
                NameClass::Safe => {}
            }
        }
        match mode & 0o170000 {
            0o120000 => {
                if body.contains(&0) || std::str::from_utf8(body).is_err() {
                    f.warning(
                        "cpio.link-target-encoding",
                        format!(
                            "symlink {name:?} target contains NUL or non-UTF-8 bytes; readers split on the target"
                        ),
                    );
                }
                let target = String::from_utf8_lossy(body).into_owned();
                let class = classify_link_target(&name, Some("symlink"), &target);
                if class.escapes() {
                    f.refusal(
                        "cpio.escaping-link",
                        format!("symlink {name:?} -> {target:?} escapes the destination"),
                    );
                } else {
                    f.warning(
                        "cpio.link",
                        format!("symlink entry {name:?} (links are never extracted)"),
                    );
                }
            }
            0o020000 | 0o060000 | 0o010000 | 0o140000 => f.warning(
                "cpio.special",
                format!("special entry {name:?} (device/fifo/socket; list only)"),
            ),
            0o100000 | 0o040000 => {}
            other => f.warning(
                "cpio.unknown-mode",
                format!("entry {name:?} has unknown mode type {other:#o}; kind cannot be trusted"),
            ),
        }
        if mode & 0o6000 != 0 {
            f.warning(
                "cpio.setuid-mode",
                format!("entry {name:?} stores setuid/setgid mode bits (never applied)"),
            );
        }
        if nlink > 1 && mode & 0o170000 == 0o100000 && ino == 0 {
            // Core lists these as hardlinks with no identity
            // to resolve data from: dangling by construction.
            f.warning(
                "cpio.hardlink-no-identity",
                format!(
                    "entry {name:?} claims nlink {nlink} with inode 0; its hardlink data cannot be resolved"
                ),
            );
        }
        // Hardlink sets share an inode; only the last usually
        // carries data. Name the set so a reader does not
        // mistake the empty members for empty files.
        if mode & 0o170000 == 0o100000 && ino != 0 {
            match seen_inodes.get(&(field(7).unwrap_or(0), field(8).unwrap_or(0), ino)) {
                Some((first, first_nlink)) if *first_nlink == 1 || nlink == 1 => {
                    f.warning(
                        "cpio.inode-reuse",
                        format!(
                            "entries {first:?} and {name:?} share dev/inode {ino} beside a single-link claim; readers split on whether they alias"
                        ),
                    );
                }
                Some(_) => {}
                None => {
                    seen_inodes.insert(
                        (field(7).unwrap_or(0), field(8).unwrap_or(0), ino),
                        (name.clone(), nlink),
                    );
                }
            }
        }
        if nlink > 1 && mode & 0o170000 == 0o100000 && ino != 0 {
            let group = hardlink_groups
                .entry((field(7).unwrap_or(0), field(8).unwrap_or(0), ino))
                .or_default();
            group.0 += 1;
            group.1 = group.1.max(filesize);
            group.2 = group.2.saturating_add(filesize);
            if group.3 != 0 && group.3 != nlink {
                group.5 = true;
            }
            group.3 = nlink;
            if filesize > 0 {
                // FNV-1a over the carrier body: two carriers
                // in one set must carry the same bytes, or
                // members resolve to different contents by
                // reader.
                let hash = body.iter().fold(0xcbf2_9ce4_8422_2325u64, |acc, &b| {
                    (acc ^ b as u64).wrapping_mul(0x0000_0100_0000_01b3)
                });
                match group.4 {
                    Some(first) if first != hash => group.5 = true,
                    None => group.4 = Some(hash),
                    _ => {}
                }
            }
            if let Some(first) = inodes.get(&ino) {
                f.info(
                    "cpio.hardlink-set",
                    format!("{name:?} is a hardlink of {first:?} (inode {ino})"),
                );
            } else {
                inodes.insert(ino, name.clone());
            }
        }
        pos = (data_at + filesize as usize).div_ceil(4) * 4;
    }
    for group in find_name_collisions(names.iter().map(|n| n.as_str())) {
        f.refusal(
            "cpio.windows-collision",
            format!(
                "names collide on Windows/macOS filesystems: {}",
                group.names.join(" / ")
            ),
        );
    }
    for parent in file_is_parent_names(name_kinds.iter().map(|(n, d)| (n.as_str(), *d))) {
        f.refusal(
            "cpio.file-is-parent",
            format!("{parent:?} is both a file and a parent directory"),
        );
    }
    for (members, carrier, stored, claimed, _hash, disagree) in hardlink_groups.values() {
        if *disagree {
            f.warning(
                "cpio.hardlink-carriers",
                "a hardlink set's data carriers or claimed link counts disagree; members resolve to different contents by reader".into(),
            );
        }
        if *members != *claimed {
            f.warning(
                "cpio.hardlink-count",
                format!(
                    "hardlink set claims nlink {claimed} but carries {members} member(s) in this archive"
                ),
            );
        }
        if *members > 1 {
            let resolved = carrier.checked_mul(*members);
            aggregate = match (aggregate, resolved) {
                (Some(total), Some(resolved)) => {
                    total.checked_add(resolved.saturating_sub(*stored))
                }
                _ => None,
            };
        }
    }
    if !audit.trailer_seen && !audit.scan_capped {
        f.refusal(
            "cpio.no-trailer",
            "no TRAILER!!! terminator: archive is truncated or not really cpio".into(),
        );
    }
    match aggregate {
        Some(total) if total > crate::extraction_limits().max_total_bytes => f.refusal(
            "cpio.aggregate-total",
            format!(
                "declared unpacked total {total} bytes, over the {} extraction budget",
                crate::extraction_limits().max_total_bytes
            ),
        ),
        None => f.refusal(
            "cpio.aggregate-overflow",
            "declared sizes overflow u64 in aggregate".into(),
        ),
        _ => {}
    }
    audit.findings = f.list;
    audit.findings_truncated = f.truncated;
    audit
}

// ------------------------------------------------------------ dispatch

/// Whole-archive strict audit result. `kind` names what was
/// examined; findings speak for themselves; there is
/// deliberately no `is_safe`/`is_ready` boolean to misuse.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct StrictAudit {
    pub kind: &'static str,
    pub findings: Vec<Finding>,
    pub findings_truncated: bool,
    /// Entries/headers/members actually examined, when the
    /// format walk counts them.
    pub entries_examined: Option<usize>,
    pub scan_capped: bool,
}

impl StrictAudit {
    pub fn refusals(&self) -> usize {
        self.findings
            .iter()
            .filter(|f| f.severity == Severity::Refusal)
            .count()
    }
    pub fn warnings(&self) -> usize {
        self.findings
            .iter()
            .filter(|f| f.severity == Severity::Warning)
            .count()
    }
    /// One-line verdict that never overclaims: "no findings in
    /// the structure examined", with caps stated.
    pub fn summary(&self) -> String {
        // Forged audits must not quote impossible facts
        // as a clean verdict: an invented kind, an
        // examined count past the audit cap, or findings
        // past the findings cap came from no real walk.
        let known_kind = [
            "ZIP",
            "TAR",
            "gzip",
            "xz",
            "bzip2",
            "zstd",
            "7z",
            "RAR",
            "ar",
            "cpio",
            "cpio (newc)",
            "ISO",
            "CAB",
            "LZ4",
            "RPM",
            "DEB",
            "unrecognized",
        ]
        .iter()
        .any(|known| known.eq_ignore_ascii_case(self.kind));
        if !known_kind
            || self.entries_examined.is_some_and(|n| n > MAX_AUDIT_ENTRIES)
            || self.findings.len() > MAX_FINDINGS
        {
            return "inconsistent strict audit (not a real walk)".into();
        }
        let examined = match self.entries_examined {
            Some(n) => format!(", {n} examined"),
            None => String::new(),
        };
        let capped = if self.scan_capped {
            " (scan capped; prefix only)"
        } else {
            ""
        };
        let truncated = if self.findings_truncated {
            " (findings truncated; counts are a floor)"
        } else {
            ""
        };
        let kind = crate::sanitize_metadata_line(self.kind);
        let kind = if kind.trim().is_empty() {
            "archive".to_string()
        } else {
            kind
        };
        if self.findings.is_empty() {
            format!("{kind}: no findings in the structure examined{examined}{capped}{truncated}")
        } else {
            let info = self
                .findings
                .iter()
                .filter(|f| f.severity == Severity::Info)
                .count();
            format!(
                "{kind}: {} refusal(s), {} warning(s), {info} info finding(s){examined}{capped}{truncated}",
                self.refusals(),
                self.warnings()
            )
        }
    }
}

/// Walk one format through the same listing builder the app
/// opens it with, then judge that listing as extraction
/// destinations. Round 1 did this for CAB/LZ4/RPM/DEB only;
/// 7z/RAR/gzip/xz/bzip2/zstd/ISO were signature-only, so a
/// truncated magic audited refusal-free and a hostile tar
/// payload inside a wrapper produced no findings at all.
/// Decoding is bounded by the same caps as open (gzip/LZ4
/// ratio-bounded during decode, package payloads
/// ratio-checked in core; xz/bzip2/zstd core decoders cap
/// at 4 GiB — a capped variant is owed from core, see
/// proof2), so the audit cannot be made to allocate a bomb
/// the open path would not. A structure the reader refuses
/// is a refusal finding here, never a clean signature.
fn audit_listing(
    kind: &'static str,
    archive_kind: crate::ArchiveKind,
    file_name: &str,
    data: &[u8],
    f: &mut Findings,
) -> Option<usize> {
    if archive_kind == crate::ArchiveKind::Deb {
        let a = audit_ar(data);
        for finding in a.findings {
            f.push(finding.severity, finding.code, finding.message);
        }
        f.truncated |= a.findings_truncated;
        f.info(
            "audit.deb-payload-walked",
            "DEB package: ar members and data payload walked; maintainer scripts are listed only, never executed".into(),
        );
    }
    // A forged ZIP64 directory can declare an entry count
    // no allocation may trust; the listing builder must
    // never be handed it (capacity-overflow abort).
    if archive_kind == crate::ArchiveKind::Core(crate::ArchiveFormat::Zip) {
        if let Some(probe) = crate::probe::probe_zip(data) {
            if probe.entries_total > crate::MAX_LISTED_ENTRIES as u64 {
                f.refusal(
                    "audit.too-many-entries",
                    format!(
                        "ZIP directory declares {} entries, over the {} entry cap; listing not attempted",
                        probe.entries_total,
                        crate::MAX_LISTED_ENTRIES
                    ),
                );
                return None;
            }
        }
    }
    let examined = match crate::build_entries(archive_kind, file_name, data, None) {
        Ok(entries) => {
            let examined = entries.len();
            if examined > crate::MAX_LISTED_ENTRIES {
                f.refusal(
                    "audit.too-many-entries",
                    format!(
                        "{kind} lists {examined} entries, over the {} entry cap",
                        crate::MAX_LISTED_ENTRIES
                    ),
                );
            }
            let dest = audit_destinations(&entries);
            for finding in dest.findings {
                f.push(finding.severity, finding.code, finding.message);
            }
            f.truncated |= dest.findings_truncated;
            // Whole-archive ratio: per-entry packed sizes are
            // unknown for wrapper/package/solid formats, so
            // judge the total against the archive bytes
            // exactly as extract / convert / integrity do.
            if let Some(total) = dest.totals.total_unpacked {
                if crate::ratio_budget_refuses(total, Some(data.len() as u64)) {
                    f.refusal(
                        "audit.extreme-ratio",
                        format!(
                            "{kind} unpacks to {total} bytes from {} archive bytes; decompression-bomb ratio budget refuses it",
                            data.len()
                        ),
                    );
                }
            }
            Some(examined)
        }
        Err(e) => {
            f.refusal(
                "audit.unreadable",
                format!("{kind} structure unreadable: {e}"),
            );
            None
        }
    };
    // Structural walk of the inner payload, not only the
    // listing: a wrapper tar / DEB data tar / RPM cpio with
    // appended entries, setuid modes, or a bad checksum
    // audited clean while the plain format was refused.
    {
        let inner: Option<(Vec<u8>, bool)> = match archive_kind {
            crate::ArchiveKind::Core(crate::ArchiveFormat::Gzip) => {
                crabby_core::tar::gunzip_capped(data, crate::wrapper_decode_cap(data.len() as u64))
                    .ok()
                    .map(|inner| (inner, true))
            }
            crate::ArchiveKind::Core(crate::ArchiveFormat::Xz) => crabby_core::xz::decode_xz(data)
                .ok()
                .map(|inner| (inner, true)),
            crate::ArchiveKind::Core(crate::ArchiveFormat::Bzip2) => {
                crabby_core::bzip2::decode_bzip2(data)
                    .ok()
                    .map(|inner| (inner, true))
            }
            crate::ArchiveKind::Core(crate::ArchiveFormat::Zstd) => {
                crabby_core::zstd::decode_zstd(data)
                    .ok()
                    .map(|inner| (inner, true))
            }
            crate::ArchiveKind::Lz4 => crabby_core::lz4::decode_lz4_capped(
                data,
                crate::wrapper_decode_cap(data.len() as u64),
            )
            .ok()
            .map(|inner| (inner, true)),
            crate::ArchiveKind::Deb => crabby_core::deb::deb_payload(data)
                .ok()
                .map(|inner| (inner, true)),
            crate::ArchiveKind::Rpm => crabby_core::rpm::rpm_payload(data)
                .ok()
                .map(|inner| (inner, false)),
            _ => None,
        };
        if let Some((inner, is_tar)) = inner {
            if is_tar && crabby_core::tar::looks_like_tar(&inner) {
                let a = audit_tar(&inner);
                for finding in a.findings {
                    f.push(
                        finding.severity,
                        finding.code,
                        format!("inner tar: {}", finding.message),
                    );
                }
                f.truncated |= a.findings_truncated;
            } else if !is_tar {
                let a = audit_cpio(&inner);
                for finding in a.findings {
                    f.push(
                        finding.severity,
                        finding.code,
                        format!("inner cpio: {}", finding.message),
                    );
                }
                f.truncated |= a.findings_truncated;
            }
        }
    }
    // Stream/package shape facts beyond the listing.
    for warning in crate::shape_warnings(archive_kind, data) {
        f.warning("audit.shape", warning);
    }
    match archive_kind {
        crate::ArchiveKind::Deb => {
            if let Ok(info) = crabby_core::deb::deb_info(data) {
                if !info.maintainer_scripts.is_empty() {
                    f.warning(
                        "audit.maintainer-scripts",
                        format!(
                            "maintainer scripts present ({}); listed only, never executed",
                            info.maintainer_scripts.join(", ")
                        ),
                    );
                }
                if !info.unverified_signatures.is_empty() {
                    f.info(
                        "audit.unverified-signatures",
                        format!(
                            "package signatures present but not verified (no keyring): {}",
                            info.unverified_signatures.join(", ")
                        ),
                    );
                }
                if !info.unknown_members.is_empty() {
                    f.warning(
                        "audit.unknown-members",
                        format!(
                            "unknown package members (not interpreted): {}",
                            info.unknown_members.join(", ")
                        ),
                    );
                }
            }
        }
        crate::ArchiveKind::Rpm => {
            if let Ok(info) = crabby_core::rpm::rpm_info(data) {
                if !info.unverified_signatures.is_empty() {
                    f.info(
                        "audit.unverified-signatures",
                        format!(
                            "package signatures present but not verified (no keyring): {}",
                            info.unverified_signatures.join(", ")
                        ),
                    );
                }
            }
        }
        _ => {}
    }
    examined
}

/// A truncated signature prefix: `data` is a strict prefix
/// of a known magic (or the magic with nothing after it).
/// Naming the format and refusing beats "unrecognized" for
/// bytes that are plainly a cut-off archive.
fn truncated_signature(data: &[u8]) -> Option<&'static str> {
    const MAGICS: &[(&[u8], &str)] = &[
        (b"PK\x03\x04", "ZIP"),
        (b"PK\x05\x06", "ZIP"),
        (&[0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c], "7z"),
        (b"Rar!\x1a\x07\x00", "RAR"),
        (b"Rar!\x1a\x07\x01\x00", "RAR"),
        (&[0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00], "xz"),
        (b"BZh", "bzip2"),
        (&[0x28, 0xb5, 0x2f, 0xfd], "zstd"),
        (&[0x1f, 0x8b], "gzip"),
        (b"MSCF", "CAB"),
        (&[0x04, 0x22, 0x4d, 0x18], "LZ4"),
        (&[0xed, 0xab, 0xee, 0xdb], "RPM"),
        (b"!<arch>\n", "ar"),
        (b"!<thin>\n", "ar"),
        (b"070701", "cpio (newc)"),
        (b"070702", "cpio (newc)"),
    ];
    if data.is_empty() {
        return None;
    }
    MAGICS
        .iter()
        .find(|(magic, _)| magic.starts_with(data) || data == *magic)
        .map(|(_, kind)| *kind)
}

/// Audit raw archive bytes by magic. `file_name` is used only
/// for the split-volume finding and single-file wrapper
/// naming. Detection order matches `ArchiveKind::detect`
/// (the order the app opens with), so the audit can never
/// judge a decoy structure the listing path would not see;
/// SFX ZIP (EOCD without leading PK) and bare TAR, which
/// detection reaches through core, are walked the same way.
pub fn audit_archive_bytes(file_name: &str, data: &[u8]) -> StrictAudit {
    let mut out = StrictAudit::default();
    if let Some(split) = crate::probe::detect_split_volume(file_name) {
        if !split.is_first {
            out.findings.push(Finding::new(
                Severity::Refusal,
                "split.not-first-volume",
                format!(
                    "split volume {} ({}); this file alone is incomplete",
                    split
                        .index
                        .map(|i| i.to_string())
                        .unwrap_or_else(|| "unknown".into()),
                    split.scheme
                ),
            ));
        } else {
            out.findings.push(Finding::new(
                Severity::Warning,
                "split.first-volume",
                format!(
                    "first volume of a split set ({}); later volumes are needed",
                    split.scheme
                ),
            ));
        }
    }
    let mut f = Findings::default();
    let (kind, examined, capped) = match crate::ArchiveKind::detect(data) {
        Some(archive_kind) => {
            let kind = archive_kind.label();
            // Structural walk first (independent reading),
            // then the listing walk; findings merge through
            // the bounded sink.
            let mut walked = None;
            let mut capped = false;
            match archive_kind {
                crate::ArchiveKind::Core(crate::ArchiveFormat::Zip) => {
                    let a = audit_zip(data);
                    walked = Some(a.entries_walked);
                    capped = a.scan_capped;
                    for finding in a.findings {
                        f.push(finding.severity, finding.code, finding.message);
                    }
                    f.truncated |= a.findings_truncated;
                }
                crate::ArchiveKind::Core(crate::ArchiveFormat::Tar) => {
                    let a = audit_tar(data);
                    walked = Some(a.headers_walked);
                    capped = a.scan_capped;
                    for finding in a.findings {
                        f.push(finding.severity, finding.code, finding.message);
                    }
                    f.truncated |= a.findings_truncated;
                }
                crate::ArchiveKind::Core(crate::ArchiveFormat::Gzip) => {
                    let a = audit_gzip(data);
                    for finding in a.findings {
                        f.push(finding.severity, finding.code, finding.message);
                    }
                    f.truncated |= a.findings_truncated;
                }
                crate::ArchiveKind::Core(crate::ArchiveFormat::Ar) => {
                    let a = audit_ar(data);
                    walked = Some(a.members_walked);
                    capped = a.scan_capped;
                    for finding in a.findings {
                        f.push(finding.severity, finding.code, finding.message);
                    }
                    f.truncated |= a.findings_truncated;
                }
                crate::ArchiveKind::Core(crate::ArchiveFormat::Cpio) => {
                    let a = audit_cpio(data);
                    walked = Some(a.entries_walked);
                    capped = a.scan_capped;
                    for finding in a.findings {
                        f.push(finding.severity, finding.code, finding.message);
                    }
                    f.truncated |= a.findings_truncated;
                }
                _ => {}
            }
            let listed = audit_listing(kind, archive_kind, file_name, data, &mut f);
            (kind, listed.or(walked), capped)
        }
        None if crate::probe::probe_zip(data).is_some()
            || data.starts_with(b"PK\x03\x04")
            || data.starts_with(b"PK\x05\x06")
            || data.starts_with(b"PK\x07\x08") =>
        {
            // SFX/prepended-stub ZIP or a forged EOCD core's
            // detector declined: the ZIP walk still judges it.
            let a = audit_zip(data);
            let walked = a.entries_walked;
            let capped = a.scan_capped;
            for finding in a.findings {
                f.push(finding.severity, finding.code, finding.message);
            }
            f.truncated |= a.findings_truncated;
            ("ZIP", Some(walked), capped)
        }
        None if crate::probe::probe_tar(data).is_some() => {
            let a = audit_tar(data);
            let walked = a.headers_walked;
            let capped = a.scan_capped;
            for finding in a.findings {
                f.push(finding.severity, finding.code, finding.message);
            }
            f.truncated |= a.findings_truncated;
            ("TAR", Some(walked), capped)
        }
        None => match truncated_signature(data) {
            Some(kind) => {
                f.refusal(
                    "audit.truncated-signature",
                    format!("{kind} signature with no readable structure after it"),
                );
                (kind, None, false)
            }
            None => {
                f.refusal(
                    "audit.unrecognized",
                    "no recognized archive structure in these bytes".into(),
                );
                ("unrecognized", None, false)
            }
        },
    };
    // Name/content mismatch: the extension is what
    // callers and other tools judge by; a tar wearing a
    // .zip name must not audit as plain tar.
    {
        let lower = file_name
            .rsplit(['/', '\\', '\u{ff0f}', '\u{ff3c}'])
            .next()
            .unwrap_or(file_name)
            .replace('\u{ff0e}', ".")
            .trim_end_matches(['.', ' '])
            .to_ascii_lowercase();
        let expected = [
            (".tar.gz", "gzip"),
            (".tar.xz", "xz"),
            (".tar.bz2", "bzip2"),
            (".tar.zst", "zstd"),
            (".tar.lz4", "LZ4"),
            (".tgz", "gzip"),
            (".txz", "xz"),
            (".tbz2", "bzip2"),
            (".tbz", "bzip2"),
            (".zip", "ZIP"),
            (".jar", "ZIP"),
            (".war", "ZIP"),
            (".ear", "ZIP"),
            (".apk", "ZIP"),
            (".epub", "ZIP"),
            (".cbz", "ZIP"),
            (".tar", "TAR"),
            (".gz", "gzip"),
            (".xz", "xz"),
            (".bz2", "bzip2"),
            (".zst", "zstd"),
            (".zstd", "zstd"),
            (".7z", "7z"),
            (".rar", "RAR"),
            (".deb", "DEB"),
            (".rpm", "RPM"),
            (".cab", "CAB"),
            (".iso", "ISO"),
            (".cpio", "cpio"),
            (".lz4", "LZ4"),
            (".ar", "ar"),
            (".a", "ar"),
            (".tar.zstd", "zstd"),
            (".tzst", "zstd"),
            (".tlz4", "LZ4"),
            (".tar.lzma", "xz"),
            (".docx", "ZIP"),
            (".xlsx", "ZIP"),
            (".pptx", "ZIP"),
            (".odt", "ZIP"),
            (".ipa", "ZIP"),
            (".vsix", "ZIP"),
            (".crx", "ZIP"),
            (".xpi", "ZIP"),
            (".nupkg", "ZIP"),
            (".whl", "ZIP"),
            (".zipx", "ZIP"),
            (".cb7", "7z"),
            (".cbr", "RAR"),
            (".ova", "TAR"),
            (".crate", "gzip"),
            (".gem", "TAR"),
            (".tbz", "bzip2"),
        ]
        .iter()
        .find(|(ext, _)| lower.ends_with(ext))
        .map(|(_, kind)| *kind);
        if let Some(expected) = expected {
            if kind != expected && kind != "unrecognized" {
                f.warning(
                    "audit.name-content-mismatch",
                    format!(
                        "file name {file_name:?} claims {expected} but the content is {kind}; readers judging by name and by content split"
                    ),
                );
            }
        }
    }
    out.kind = kind;
    out.findings.extend(f.list);
    out.findings_truncated = f.truncated;
    out.entries_examined = examined;
    out.scan_capped = capped;
    out
}

impl ArchiveDoc {
    /// Strict structural audit of this doc: destination shape
    /// of the listing plus, when the bytes are retained, the
    /// format walk. RAR docs retain a volume set instead of
    /// bytes, so their byte-level walk is reported as not
    /// examined rather than silently skipped.
    pub fn strict_audit(&self) -> StrictAudit {
        let dest = audit_destinations(&self.entries);
        // Merge through the severity-evicting sink: filling
        // the cap with destination warnings first and then
        // breaking dropped structural refusals from the byte
        // walk (the crowding Findings::push exists to stop).
        let mut sink = Findings::default();
        sink.truncated = dest.findings_truncated;
        for finding in dest.findings {
            sink.push(finding.severity, finding.code, finding.message);
        }
        let mut out = StrictAudit {
            kind: self.format.label(),
            findings: Vec::new(),
            findings_truncated: false,
            entries_examined: Some(self.entries.len()),
            scan_capped: false,
        };
        if self.format == crate::ArchiveKind::Core(crate::ArchiveFormat::Rar) {
            sink.info(
                "audit.bytes-not-retained",
                "RAR volume-set bytes not re-walked; listing shape only".into(),
            );
        } else {
            let bytes = audit_archive_bytes(&self.display_name, self.retained_bytes());
            // The byte walk's split finding duplicates the
            // probe's, and its destination findings duplicate
            // the listing audit above (the package walk now
            // judges the same listing); keep the structural
            // findings only, and drop exact duplicates.
            let mut seen: std::collections::HashSet<(&'static str, String)> = sink
                .list
                .iter()
                .map(|f| (f.code, f.message.clone()))
                .collect();
            for finding in bytes.findings.into_iter().filter(|f| {
                !f.code.starts_with("split.")
                    && !f.code.starts_with("dest.")
                    && seen.insert((f.code, f.message.clone()))
            }) {
                sink.push(finding.severity, finding.code, finding.message);
            }
            sink.truncated |= bytes.findings_truncated;
            out.scan_capped = bytes.scan_capped;
        }
        out.findings = sink.list;
        out.findings_truncated = sink.truncated;
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        create_archive, sample_archive, CompressionLevel, CreateFormat, CreateSpec, Encryption,
    };

    fn entry(name: &str, size: u64) -> EntryView {
        EntryView {
            index: 0,
            name: name.into(),
            size,
            packed_size: Some(size),
            is_dir: name.ends_with('/'),
            modified_unix: None,
            method: "Stored".into(),
            encryption: Encryption::No,
            decryptable: false,
            is_link: false,
            link_kind: None,
            link_target: None,
            special: None,
            crc32: None,
            solid: false,
            split: false,
            detail: String::new(),
        }
    }

    fn codes(findings: &[Finding]) -> Vec<&'static str> {
        findings.iter().map(|f| f.code).collect()
    }

    #[test]
    fn audit_recognizes_cab_rpm_lz4_deb() {
        for (name, bytes, kind) in [
            ("a.cab", b"MSCF".to_vec(), "CAB"),
            ("a.rpm", vec![0xed, 0xab, 0xee, 0xdb], "RPM"),
            ("a.lz4", vec![0x04, 0x22, 0x4d, 0x18], "LZ4"),
        ] {
            let audit = audit_archive_bytes(name, &bytes);
            assert_eq!(audit.kind, kind, "{name}");
            // Magic alone is a truncated structure, not a
            // clean signature: the walk must refuse it.
            assert!(audit.refusals() > 0, "{name}: {:?}", audit.findings);
        }
        let doc = crate::sample_deb_archive();
        let audit = doc.strict_audit();
        assert_eq!(audit.kind, "DEB");
        assert!(audit
            .findings
            .iter()
            .any(|f| f.code == "audit.deb-payload-walked"));
    }

    #[test]
    fn name_classification_table() {
        for (name, want) in [
            ("docs/readme.txt", NameClass::Safe),
            ("../evil", NameClass::Unsafe("")),
            ("a/.. /evil", NameClass::Unsafe("")),
            ("a/.. ./evil", NameClass::Unsafe("")),
            ("/abs", NameClass::Unsafe("")),
            ("C:\\evil", NameClass::Unsafe("")),
            ("evil\u{202e}txt.exe", NameClass::Unsafe("")),
            ("a\u{200b}b.txt", NameClass::Unsafe("")),
            ("CON.txt", NameClass::WindowsHostile("")),
            ("dir\\NUL", NameClass::WindowsHostile("")),
            ("trailing. /x", NameClass::WindowsHostile("")),
            ("", NameClass::Unsafe("")),
        ] {
            let got = classify_entry_name(name);
            assert_eq!(
                std::mem::discriminant(&got),
                std::mem::discriminant(&want),
                "{name:?} -> {got:?}"
            );
        }
        let deep = (0..70)
            .map(|i| format!("d{i}"))
            .collect::<Vec<_>>()
            .join("/");
        assert!(matches!(classify_entry_name(&deep), NameClass::Unsafe(_)));
        let long_comp = "x".repeat(300);
        assert!(matches!(
            classify_entry_name(&long_comp),
            NameClass::WindowsHostile(_)
        ));
    }

    #[test]
    fn windows_fold_collisions() {
        assert!(names_collide_windows("Docs/Readme.txt", "docs/README.txt"));
        assert!(names_collide_windows("a.txt ", "A.txt"));
        assert!(names_collide_windows("dir./x", "DIR/x"));
        assert!(names_collide_windows("a\\b.txt", "a/b.txt"));
        assert!(!names_collide_windows("a.txt", "a.txt"));
        assert!(!names_collide_windows("a.txt", "b.txt"));
        // Fold is idempotent.
        for name in ["Docs./Read Me. ", "A\\B/C.txt", "x"] {
            assert_eq!(windows_fold(&windows_fold(name)), windows_fold(name));
        }
        let groups = find_name_collisions(["a.txt", "A.txt", "b.txt", "a.txt", "B.TXT "]);
        assert_eq!(groups.len(), 2);
    }

    #[test]
    fn declared_totals_never_wrap() {
        let entries = vec![entry("a", u64::MAX - 1), entry("b", 100), entry("c/", 5)];
        let t = declared_totals(&entries);
        assert_eq!(t.total_unpacked, None);
        assert_eq!(t.largest, Some(u64::MAX - 1));
        assert_eq!((t.files, t.directories), (2, 1));
        let ok = declared_totals(&[entry("a", 10), entry("b", 20)]);
        assert_eq!(ok.total_unpacked, Some(30));
    }

    #[test]
    fn destination_audit_names_every_shape() {
        let mut link = entry("escape", 0);
        link.is_link = true;
        link.link_kind = Some("symlink");
        link.link_target = Some("../../etc/passwd".into());
        let entries = vec![
            entry("Docs/a.txt", 10),
            entry("docs/A.txt", 10),
            entry("dup.txt", 1),
            entry("dup.txt", 2),
            entry("parent", 1),
            entry("parent/child.txt", 1),
            entry("../evil", 1),
            link,
        ];
        let audit = audit_destinations(&entries);
        assert!(!audit.is_shape_clean());
        let found = codes(&audit.findings);
        for want in [
            "dest.duplicate",
            "dest.windows-collision",
            "dest.file-is-parent",
            "dest.unsafe-name",
            "dest.escaping-link",
        ] {
            assert!(found.contains(&want), "{want} in {found:?}");
        }
        let clean = audit_destinations(&[entry("a.txt", 1), entry("dir/", 0)]);
        assert!(clean.is_shape_clean(), "{:?}", clean.findings);
    }

    #[test]
    fn create_audit_beyond_preflight() {
        let items = vec![
            CreateItem {
                archive_name: "dir".into(),
                data: b"dropped".to_vec(),
                is_dir: true,
                modified_unix: None,
            },
            CreateItem {
                archive_name: "evil\u{202e}x".into(),
                data: vec![],
                is_dir: false,
                modified_unix: None,
            },
        ];
        let audit = audit_create_items(&items);
        assert!(!audit.is_ready());
        assert!(codes(&audit.findings).contains(&"create.dir-with-data"));
        assert!(!audit_create_items(&[]).is_ready());
        let ok = audit_create_items(&[CreateItem {
            archive_name: "a.txt".into(),
            data: b"hi".to_vec(),
            is_dir: false,
            modified_unix: None,
        }]);
        assert!(ok.is_ready(), "{:?}", ok.findings);
        assert_eq!(ok.total_bytes, Some(2));
    }

    fn zip_bytes() -> Vec<u8> {
        create_archive(
            CreateSpec::default(),
            &[
                CreateItem {
                    archive_name: "a.txt".into(),
                    data: b"alpha".to_vec(),
                    is_dir: false,
                    modified_unix: None,
                },
                CreateItem {
                    archive_name: "b.txt".into(),
                    data: b"beta beta".to_vec(),
                    is_dir: false,
                    modified_unix: None,
                },
            ],
        )
        .unwrap()
    }

    #[test]
    fn zip_audit_clean_and_forged() {
        let bytes = zip_bytes();
        let audit = audit_zip(&bytes);
        assert_eq!(audit.entries_walked, 2);
        assert_eq!(audit.declared_entries, Some(2));
        assert!(audit.findings.is_empty(), "{:?}", audit.findings);

        // EOCD count forged upward: directory ends early.
        let mut forged = bytes.clone();
        let eocd = forged.len() - 22;
        forged[eocd + 8..eocd + 10].copy_from_slice(&9u16.to_le_bytes());
        forged[eocd + 10..eocd + 12].copy_from_slice(&9u16.to_le_bytes());
        let audit = audit_zip(&forged);
        assert!(codes(&audit.findings).contains(&"zip.cd-truncated"));

        // EOCD count forged downward: walked size disagrees.
        let mut forged = bytes.clone();
        let eocd = forged.len() - 22;
        forged[eocd + 8..eocd + 10].copy_from_slice(&1u16.to_le_bytes());
        forged[eocd + 10..eocd + 12].copy_from_slice(&1u16.to_le_bytes());
        let audit = audit_zip(&forged);
        assert!(codes(&audit.findings).contains(&"zip.cd-size-mismatch"));

        // Local header name tampered (same length).
        let mut forged = bytes.clone();
        let at = forged.windows(5).position(|w| w == b"a.txt").unwrap();
        forged[at] = b'z';
        let audit = audit_zip(&forged);
        assert!(
            codes(&audit.findings).contains(&"zip.local-name-mismatch"),
            "{:?}",
            audit.findings
        );

        // Duplicate names in the directory.
        let dup = create_archive(
            CreateSpec {
                format: CreateFormat::Tar,
                level: CompressionLevel::Normal,
            },
            &[CreateItem {
                archive_name: "x".into(),
                data: vec![],
                is_dir: false,
                modified_unix: None,
            }],
        )
        .unwrap();
        assert!(audit_zip(&dup)
            .findings
            .iter()
            .any(|f| f.code == "zip.no-eocd"));
    }

    #[test]
    fn pax_records_strict() {
        let rec = |kv: &str| {
            let mut len = kv.len() + 3;
            loop {
                let s = format!("{len} {kv}\n");
                if s.len() == len {
                    return s.into_bytes();
                }
                len = s.len();
            }
        };
        let mut data = rec("path=docs/a.txt");
        data.extend(rec("size=123"));
        let parsed = parse_pax_records(&data).unwrap();
        assert_eq!(parsed["path"], "docs/a.txt");
        for bad in [
            &b"30 path=x\n"[..],      // length past end
            &b"9 path=x"[..],         // no newline
            &b"x path=x\n"[..],       // non-decimal length
            &b"10path=x\n"[..],       // no separator space at len
            &b"11 =value\n"[..],      // empty key
            &b"12 key\0=v\n"[..],     // NUL in key area
            &b"9999999999 k=v\n"[..], // huge length
            &b"5 k=v\n"[..],          // length too small for record
        ] {
            assert!(parse_pax_records(bad).is_err(), "{bad:?}");
        }
        assert!(parse_pax_records(b"").unwrap().is_empty());
    }

    fn tar_block(name: &str, size: u64, typeflag: u8, link: &str) -> Vec<u8> {
        let mut b = vec![0u8; 512];
        b[..name.len()].copy_from_slice(name.as_bytes());
        b[100..108].copy_from_slice(format!("{:07o}\0", 0o644).as_bytes());
        b[124..136].copy_from_slice(format!("{size:011o}\0").as_bytes());
        b[156] = typeflag;
        b[157..157 + link.len()].copy_from_slice(link.as_bytes());
        b[257..263].copy_from_slice(b"ustar\0");
        for i in 148..156 {
            b[i] = b' ';
        }
        let sum: u64 = b.iter().map(|&x| x as u64).sum();
        b[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        b
    }

    #[test]
    fn tar_audit_shapes() {
        // Clean tar via the writer.
        let bytes = create_archive(
            CreateSpec {
                format: CreateFormat::Tar,
                level: CompressionLevel::Normal,
            },
            &[CreateItem {
                archive_name: "a.txt".into(),
                data: b"hi".to_vec(),
                is_dir: false,
                modified_unix: None,
            }],
        )
        .unwrap();
        let audit = audit_tar(&bytes);
        assert!(audit.findings.is_empty(), "{:?}", audit.findings);

        // Escaping symlink + duplicate + appended data.
        let mut d = tar_block("link", 0, b'2', "../../etc/passwd");
        d.extend(tar_block("a.txt", 0, b'0', ""));
        d.extend(tar_block("a.txt", 0, b'0', ""));
        d.extend_from_slice(&[0u8; 1024]);
        d.extend(tar_block("smuggled.txt", 0, b'0', ""));
        let audit = audit_tar(&d);
        let found = codes(&audit.findings);
        assert!(found.contains(&"tar.escaping-link"), "{found:?}");
        assert!(found.contains(&"tar.duplicate-name"), "{found:?}");
        assert!(found.contains(&"tar.trailing-data"), "{found:?}");
        assert!(audit.trailing_nonzero_bytes > 0);

        // Malformed pax header.
        let body = b"99 path=evil\n";
        let mut d = tar_block("pax", body.len() as u64, b'x', "");
        d.extend_from_slice(body);
        d.resize(d.len() + (512 - body.len() % 512) % 512, 0);
        d.extend(tar_block("a.txt", 0, b'0', ""));
        d.extend_from_slice(&[0u8; 1024]);
        let audit = audit_tar(&d);
        assert!(codes(&audit.findings).contains(&"tar.pax-malformed"));

        // Bad checksum stops the walk with a refusal.
        let mut d = tar_block("a.txt", 0, b'0', "");
        d[0] = b'Z';
        let audit = audit_tar(&d);
        assert!(codes(&audit.findings).contains(&"tar.bad-checksum"));
        assert_eq!(audit.headers_walked, 0);
    }

    #[test]
    fn gzip_audit_shapes() {
        let bytes = crate::create_archive(
            CreateSpec {
                format: CreateFormat::TarGz,
                level: CompressionLevel::Normal,
            },
            &[CreateItem {
                archive_name: "a.txt".into(),
                data: b"hello".to_vec(),
                is_dir: false,
                modified_unix: None,
            }],
        )
        .unwrap();
        let audit = audit_gzip(&bytes);
        assert!(
            audit
                .findings
                .iter()
                .all(|f| f.severity != Severity::Refusal),
            "{:?}",
            audit.findings
        );
        assert!(audit.header_len.is_some());
        assert!(audit.declared_isize.is_some());

        let mut reserved = bytes.clone();
        reserved[3] |= 0x80;
        assert!(codes(&audit_gzip(&reserved).findings).contains(&"gzip.reserved-flags"));

        // Header CRC present but wrong.
        let mut d = vec![0x1f, 0x8b, 8, 0x02, 0, 0, 0, 0, 0, 3, 0, 0];
        d.extend_from_slice(&[0u8; 9]);
        assert!(codes(&audit_gzip(&d).findings).contains(&"gzip.header-crc"));
        // Correct header CRC passes that check.
        let crc = crc32(&d[..10]) as u16;
        d[10..12].copy_from_slice(&crc.to_le_bytes());
        assert!(!codes(&audit_gzip(&d).findings).contains(&"gzip.header-crc"));

        // Truncated extra field.
        let mut d = vec![0x1f, 0x8b, 8, 0x04, 0, 0, 0, 0, 0, 3, 100, 0, 1, 2];
        d.extend_from_slice(&[0u8; 9]);
        assert!(codes(&audit_gzip(&d).findings).contains(&"gzip.extra-truncated"));
    }

    fn ar_member(name: &str, data: &[u8]) -> Vec<u8> {
        // GNU index/long-name tables claim no mode.
        let table = matches!(name, "/" | "//" | "/SYM64/");
        let mut out = format!(
            "{name:<16}{:<12}{:<6}{:<6}{:<8o}{:<10}`\n",
            0,
            0,
            0,
            if table { 0 } else { 0o100644 },
            data.len()
        )
        .into_bytes();
        out.extend_from_slice(data);
        if data.len() % 2 == 1 {
            out.push(b'\n');
        }
        out
    }

    #[test]
    fn ar_audit_shapes() {
        let mut d = b"!<arch>\n".to_vec();
        d.extend(ar_member("debian-binary/", b"2.0\n"));
        d.extend(ar_member("data.tar.xz/", b"nested"));
        let audit = audit_ar(&d);
        assert_eq!(audit.members_walked, 2);
        assert!(audit.findings.is_empty(), "{:?}", audit.findings);

        // Duplicate + unsafe + truncated member.
        let mut d = b"!<arch>\n".to_vec();
        d.extend(ar_member("a.txt/", b"1"));
        d.extend(ar_member("a.txt/", b"2"));
        d.extend(ar_member("../evil/", b"3"));
        let audit = audit_ar(&d);
        let found = codes(&audit.findings);
        assert!(found.contains(&"ar.duplicate-name"), "{found:?}");
        assert!(found.contains(&"ar.unsafe-name"), "{found:?}");

        let mut d = b"!<arch>\n".to_vec();
        d.extend(ar_member("big/", b"1234"));
        d.truncate(d.len() - 2);
        assert!(codes(&audit_ar(&d).findings).contains(&"ar.truncated"));

        let thin = audit_ar(b"!<thin>\n");
        assert!(thin.thin);
        assert!(codes(&thin.findings).contains(&"ar.thin"));

        // GNU long-name table resolution.
        let mut d = b"!<arch>\n".to_vec();
        d.extend(ar_member("//", b"very/long/name.txt/\n"));
        d.extend(ar_member("/0", b"data"));
        let audit = audit_ar(&d);
        assert!(audit.findings.is_empty(), "{:?}", audit.findings);
        // Out-of-range long-name offset.
        let mut d = b"!<arch>\n".to_vec();
        d.extend(ar_member("/999", b"data"));
        assert!(codes(&audit_ar(&d).findings).contains(&"ar.longname-out-of-range"));
    }

    fn cpio_entry(name: &str, mode: u32, ino: u32, nlink: u32, data: &[u8]) -> Vec<u8> {
        let mut out = format!(
            "070701{ino:08x}{mode:08x}{:08x}{:08x}{nlink:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}",
            0,
            0,
            // A plain trailer carries no mtime (proof13).
            if name == "TRAILER!!!" {
                0
            } else {
                1_700_000_000u64
            },
            data.len(),
            0,
            0,
            0,
            0,
            name.len() + 1,
            0
        )
        .into_bytes();
        out.extend_from_slice(name.as_bytes());
        out.push(0);
        while out.len() % 4 != 0 {
            out.push(0);
        }
        out.extend_from_slice(data);
        while out.len() % 4 != 0 {
            out.push(0);
        }
        out
    }

    #[test]
    fn cpio_audit_shapes() {
        let mut d = cpio_entry("init", 0o100755, 1, 1, b"#!/bin/sh\n");
        d.extend(cpio_entry("TRAILER!!!", 0, 0, 1, b""));
        let audit = audit_cpio(&d);
        assert!(audit.trailer_seen);
        assert!(audit.findings.is_empty(), "{:?}", audit.findings);

        // Missing trailer = truncation refusal.
        let d = cpio_entry("init", 0o100755, 1, 1, b"x");
        let audit = audit_cpio(&d);
        assert!(!audit.trailer_seen);
        assert!(codes(&audit.findings).contains(&"cpio.no-trailer"));

        // Escaping symlink + hardlink set + duplicate.
        let mut d = cpio_entry("link", 0o120777, 2, 1, b"../../etc/passwd");
        d.extend(cpio_entry("a", 0o100644, 7, 2, b"data"));
        d.extend(cpio_entry("b", 0o100644, 7, 2, b""));
        d.extend(cpio_entry("a", 0o100644, 8, 1, b"x"));
        d.extend(cpio_entry("TRAILER!!!", 0, 0, 1, b""));
        let audit = audit_cpio(&d);
        let found = codes(&audit.findings);
        assert!(found.contains(&"cpio.escaping-link"), "{found:?}");
        assert!(found.contains(&"cpio.hardlink-set"), "{found:?}");
        assert!(found.contains(&"cpio.duplicate-name"), "{found:?}");
    }

    #[test]
    fn dispatch_and_doc_audit_honesty() {
        let audit = audit_archive_bytes("x.zip", &zip_bytes());
        assert_eq!(audit.kind, "ZIP");
        assert_eq!(audit.refusals(), 0);
        assert!(audit.summary().contains("no findings"));

        let audit = audit_archive_bytes("x.bin", b"not an archive at all");
        assert_eq!(audit.kind, "unrecognized");
        assert_eq!(audit.refusals(), 1);

        // Split volume naming is a finding even with clean bytes.
        let audit = audit_archive_bytes("x.zip.002", &zip_bytes());
        assert!(codes(&audit.findings).contains(&"split.not-first-volume"));

        // 7z: walked through the listing builder, not
        // signature-only — a clean 7z examines its entries
        // and a bare magic refuses (proof2).
        let bytes = create_archive(
            CreateSpec {
                format: CreateFormat::SevenZip,
                level: CompressionLevel::Normal,
            },
            &[CreateItem {
                archive_name: "a.txt".into(),
                data: b"hi".to_vec(),
                is_dir: false,
                modified_unix: None,
            }],
        )
        .unwrap();
        let audit = audit_archive_bytes("x.7z", &bytes);
        assert_eq!(audit.kind, "7z");
        assert_eq!(audit.entries_examined, Some(1));
        assert!(!codes(&audit.findings).contains(&"audit.signature-only"));
        assert_eq!(audit.refusals(), 0, "{:?}", audit.findings);

        // Doc-level audit on the sample: shape + structure.
        let doc = sample_archive();
        let audit = doc.strict_audit();
        assert_eq!(audit.entries_examined, Some(doc.entries.len()));
        assert!(
            audit
                .findings
                .iter()
                .all(|f| f.severity != Severity::Refusal),
            "{:?}",
            audit.findings
        );
    }

    #[test]
    fn crc32_known_vectors() {
        assert_eq!(crc32(b""), 0);
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
        assert_eq!(crc32(b"hello"), 0x3610_a686);
    }
}
