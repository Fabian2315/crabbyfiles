//! Archive editing (Swoop-D): rename, delete, add, and
//! replace entries, producing a new verified archive.
//!
//! The README's honest caveat was "there is no in-place edit
//! (rename/delete/add inside an existing archive) yet —
//! convert-to-new-file is the editing surface". This module
//! is that editing surface, built to the convert standard:
//!
//! - [`ArchiveDoc::edit_plan`] is a listing-only preflight:
//!   every refusal is named before anything is decoded —
//!   conflicting operations on one entry, renames onto an
//!   existing/colliding/unsafe name, link/special entries
//!   that would be carried over, undecryptable or unknown
//!   encryption, the shared decompression-bomb budget, and
//!   the in-memory caps. Deleting a directory deletes its
//!   subtree; renaming a directory renames its subtree.
//! - [`ArchiveDoc::edit_with_password`] decode-verifies every
//!   kept entry (CRC + listed size, via the same read path as
//!   extract/convert), builds the new archive, then reopens
//!   and integrity-tests the exact output bytes before
//!   reporting success.
//! - The output is a new file, never an in-place rewrite:
//!   [`ArchiveDoc::edit_to_file`] refuses to overwrite
//!   anything, least of all the source archive, and a failed
//!   write removes the partial file. That is deliberate —
//!   the original stays intact until the user deletes it,
//!   which is the only honest "undo" an archive editor has.
//! - Encryption does not carry over (no encrypted writer is
//!   offered by policy): kept password-protected entries
//!   need the password and land unencrypted, counted in the
//!   plan/report so callers must surface it, exactly like
//!   convert. The agent facade refuses encrypted entries
//!   outright instead (an agent never strips protection).
//! - Names, directory entries, and modification times carry
//!   over for kept entries; permissions, ownership, and
//!   comments do not (same as convert).

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

use crabby_core::archive::{ArchiveError, ExtractionBudget};

use crate::analysis::{
    destination_fold, destination_key, is_payload_root, subtree_suffix, unsafe_entry_name,
    windows_hostile_name,
};
use crate::{
    bounded_problem_summary, cap_problems, create_archive, format_size, preflight_create,
    warnings_suffix, ArchiveDoc, ArchiveFormat, CreateFormat, CreateItem, CreateSpec, Encryption,
    PayloadCache, Result, MAX_CREATE_BYTES, MAX_CREATE_ITEMS,
};

/// One editing operation against the opened archive.
/// Indexes are entry indexes into [`ArchiveDoc::entries`]
/// (the listing the user/agent saw), never names, so a
/// duplicate-named archive edits the exact row chosen.
#[derive(Clone, PartialEq, Eq)]
pub enum EditOp {
    /// Rename one entry. Renaming a directory entry renames
    /// every entry under its prefix with it.
    Rename { index: usize, new_name: String },
    /// Delete one entry. Deleting a directory entry deletes
    /// its whole subtree.
    Delete { index: usize },
    /// Add a new file/directory entry (appended after the
    /// kept entries, in operation order).
    Add(CreateItem),
    /// Replace one file entry's contents (and modification
    /// time), keeping its name. Replacing a directory is
    /// refused; add/delete entries instead.
    Replace {
        index: usize,
        data: Vec<u8>,
        modified_unix: Option<i64>,
    },
}

/// Manual Debug: replacement/addition data is payload,
/// never log material.
impl std::fmt::Debug for EditOp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EditOp::Rename { index, new_name } => f
                .debug_struct("Rename")
                .field("index", index)
                .field("new_name", new_name)
                .finish(),
            EditOp::Delete { index } => f.debug_struct("Delete").field("index", index).finish(),
            EditOp::Add(item) => f.debug_tuple("Add").field(item).finish(),
            EditOp::Replace {
                index,
                data,
                modified_unix,
            } => f
                .debug_struct("Replace")
                .field("index", index)
                .field("data_len", &data.len())
                .field("modified_unix", modified_unix)
                .finish(),
        }
    }
}

impl EditOp {
    fn target_index(&self) -> Option<usize> {
        match self {
            EditOp::Rename { index, .. }
            | EditOp::Delete { index }
            | EditOp::Replace { index, .. } => Some(*index),
            EditOp::Add(_) => None,
        }
    }
    fn verb(&self) -> &'static str {
        match self {
            EditOp::Rename { .. } => "rename",
            EditOp::Delete { .. } => "delete",
            EditOp::Add(_) => "add",
            EditOp::Replace { .. } => "replace",
        }
    }
}

/// Listing-only preflight for an edit: the resulting entry
/// set and every reason it cannot be built.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct EditPlan {
    /// Resulting entries as (name, is_dir, size), in output
    /// order: kept originals first (renames applied), then
    /// additions in operation order.
    pub resulting: Vec<(String, bool, u64)>,
    pub kept: usize,
    pub renamed: usize,
    pub deleted: usize,
    pub added: usize,
    pub replaced: usize,
    pub total_unpacked: u64,
    /// Kept password-protected entries. They edit only with
    /// the password and the output is NOT encrypted.
    pub encrypted: usize,
    /// Non-refusal warnings (e.g. replaced encrypted entry
    /// whose protection does not carry over).
    pub warnings: Vec<String>,
    /// Human-readable refusal reasons; empty means ready.
    pub problems: Vec<String>,
}

impl EditPlan {
    pub fn is_ready(&self) -> bool {
        // A default/forged plan resolved nothing; a
        // delete-everything edit legitimately results empty.
        // Internally inconsistent counts are not ready,
        // and neither is a resulting set the writer would
        // refuse (unsafe/Windows-hostile/folder-shaped
        // names, fold duplicates, data-carrying folders)
        // or whose sizes do not sum to the quoted total.
        if !self.problems.is_empty()
            || (self.resulting.is_empty() && self.deleted == 0)
            || self
                .kept
                .checked_add(self.added)
                .is_none_or(|n| n != self.resulting.len())
            || self.renamed > self.kept
            || self.replaced > self.kept
            || self
                .renamed
                .checked_add(self.replaced)
                .is_none_or(|n| n > self.kept)
            || self.encrypted > self.kept
            // Kept + deleted are originals from one
            // listing, bounded by the listing cap.
            || self
                .kept
                .checked_add(self.deleted)
                .is_none_or(|n| n > crate::MAX_LISTED_ENTRIES)
            || self.resulting.len() > crate::MAX_CREATE_ITEMS
            || self.total_unpacked > crate::MAX_CREATE_BYTES
        {
            return false;
        }
        let mut total: u64 = 0;
        let mut folds: HashSet<String> = HashSet::new();
        for (name, is_dir, size) in &self.resulting {
            total = match total.checked_add(*size) {
                Some(total) => total,
                None => return false,
            };
            if *is_dir && *size > 0 {
                return false;
            }
            let key = destination_key(name);
            let root_dir = *is_dir && is_payload_root(name);
            if !root_dir
                && (key.is_empty()
                    || name.contains('\\')
                    || unsafe_entry_name(name)
                    || windows_hostile_name(&key))
            {
                return false;
            }
            if !is_dir
                && (name.ends_with(['/', '\\'])
                    || name
                        .rsplit(['/', '\\'])
                        .next()
                        .is_some_and(|last| last == "."))
            {
                return false;
            }
            if !folds.insert(destination_fold(name)) {
                return false;
            }
        }
        // File-is-parent and aggregate name bytes, as
        // create preflight judges: individually safe
        // names can still form an unwritable set.
        let name_bytes: u64 = self
            .resulting
            .iter()
            .map(|(name, _, _)| name.len() as u64)
            .sum();
        if name_bytes > crate::MAX_CREATE_NAME_BYTES {
            return false;
        }
        let file_folds: HashSet<String> = self
            .resulting
            .iter()
            .filter(|(_, is_dir, _)| !is_dir)
            .map(|(name, _, _)| destination_fold(name))
            .collect();
        for (name, _, _) in &self.resulting {
            let fold = destination_fold(name);
            let mut ancestor = fold.as_str();
            while let Some((parent, _)) = ancestor.rsplit_once('/') {
                if file_folds.contains(parent) {
                    return false;
                }
                ancestor = parent;
            }
        }
        total == self.total_unpacked
    }
    pub fn summary(&self) -> String {
        if self.is_ready() {
            format!(
                "Ready: {} entr{} after edit ({} kept, {} renamed, {} deleted, {} added, {} replaced), {}{}",
                self.resulting.len(),
                if self.resulting.len() == 1 { "y" } else { "ies" },
                self.kept,
                self.renamed,
                self.deleted,
                self.added,
                self.replaced,
                format_size(self.total_unpacked),
                if self.encrypted > 0 {
                    format!(
                        "; {} password-protected (output will not be encrypted)",
                        self.encrypted
                    )
                } else {
                    String::new()
                }
            ) + &crate::warnings_suffix(&self.warnings)
        } else {
            format!("Cannot edit: {}", bounded_problem_summary(&self.problems))
        }
    }
}

/// What a finished edit actually did. The output was reopened
/// and integrity-tested before this report exists.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct EditReport {
    pub kept: usize,
    pub renamed: usize,
    pub deleted: usize,
    pub added: usize,
    pub replaced: usize,
    /// Unpacked bytes in the new archive.
    pub bytes_in: u64,
    /// Size of the new archive.
    pub bytes_out: u64,
    pub encrypted_decrypted: usize,
    pub verified_entries: usize,
    pub warnings: Vec<String>,
}

impl EditReport {
    pub fn summary(&self, format: CreateFormat) -> String {
        // A forged report whose verified count does not
        // describe its entry counts must not claim the
        // reopening verification it lacks.
        let expected = self.kept.checked_add(self.added).filter(|_| {
            self.renamed <= self.kept
                && self.replaced <= self.kept
                && self
                    .renamed
                    .checked_add(self.replaced)
                    .is_some_and(|n| n <= self.kept)
        });
        // A zero-byte output, or decryption past the kept
        // count, cannot have been reopened and verified.
        // (A delete-everything edit legitimately verifies
        // zero entries in a non-empty archive.)
        let plausible = self.bytes_out > 0
            && self.bytes_out <= crate::MAX_ARCHIVE_BYTES
            && self.bytes_in <= crate::MAX_CREATE_BYTES
            && expected.is_some_and(|n| n <= crate::MAX_CREATE_ITEMS)
            && self
                .kept
                .checked_add(self.deleted)
                .is_some_and(|n| n <= crate::MAX_LISTED_ENTRIES)
            && self.encrypted_decrypted <= self.kept
            && (expected != Some(0) || self.bytes_in == 0);
        let verified = if plausible && expected == Some(self.verified_entries) {
            format!("{} entries verified by reopening", self.verified_entries)
        } else {
            format!(
                "{} entries claimed verified (inconsistent with entry counts; not verified)",
                self.verified_entries
            )
        };
        format!(
            "Edited archive written as {} ({}, {}): {} kept, {} renamed, {} deleted, {} added, {} replaced{}",
            format.label(),
            format_size(self.bytes_out),
            verified,
            self.kept,
            self.renamed,
            self.deleted,
            self.added,
            self.replaced,
            if self.encrypted_decrypted > 0 && self.encrypted_decrypted <= self.kept {
                format!(
                    " — {} entr{} decrypted; the new archive is NOT password-protected",
                    self.encrypted_decrypted,
                    if self.encrypted_decrypted == 1 {
                        "y was"
                    } else {
                        "ies were"
                    }
                )
            } else {
                String::new()
            }
        ) + &warnings_suffix(&self.warnings)
    }
}

/// Output file name for an edit: source stem plus
/// `-edited.<ext>` (same stem rules as `converted_name`).
pub fn edited_name(display_name: &str, spec: CreateSpec) -> String {
    // Replace the suffix converted_name appended, not an
    // earlier "-converted." inside the stem itself.
    let converted = crate::converted_name(display_name, spec);
    match converted.rfind("-converted.") {
        Some(at) => format!("{}-edited.{}", &converted[..at], &converted[at + 11..]),
        None => converted,
    }
}

/// The writable spec that keeps an opened archive's format
/// where one exists (ZIP/TAR/TAR.GZ/TAR.XZ/TAR.BZ2/7Z); read-only
/// containers (RAR/ar/cpio/ISO/CAB/RPM/DEB, single-file
/// wrappers incl. LZ4) edit into ZIP, which the plan/report
/// format label states.
pub fn edit_spec_for(format: crate::ArchiveKind, level: crate::CompressionLevel) -> CreateSpec {
    let format = match format.core_format() {
        Some(ArchiveFormat::Zip) => CreateFormat::Zip,
        Some(ArchiveFormat::Tar) => CreateFormat::Tar,
        Some(ArchiveFormat::Gzip) => CreateFormat::TarGz,
        Some(ArchiveFormat::Xz) => CreateFormat::TarXz,
        Some(ArchiveFormat::Bzip2) => CreateFormat::TarBz2,
        Some(ArchiveFormat::SevenZip) => CreateFormat::SevenZip,
        _ => CreateFormat::Zip,
    };
    CreateSpec { format, level }
}

/// Directory prefix of an entry name (`docs/` for `docs/` and
/// for the parent of `docs/a.txt` is not implied — only an
/// explicit directory entry owns a subtree).
fn dir_prefix(name: &str) -> String {
    if name.ends_with('/') {
        name.to_string()
    } else {
        format!("{name}/")
    }
}

/// One resulting entry during plan/execute: either a kept
/// original (possibly renamed/replaced) or an addition.
enum Resulting {
    Kept {
        index: usize,
        name: String,
        replacement: Option<(Vec<u8>, Option<i64>)>,
    },
    Added(CreateItem),
}

impl ArchiveDoc {
    /// Resolve `ops` against the listing into the resulting
    /// entry set plus every preflight problem. Shared by
    /// plan and execute so they can never disagree.
    fn resolve_edit(&self, ops: &[EditOp]) -> (Vec<Resulting>, EditPlan) {
        let mut plan = EditPlan::default();
        if self.probe.needs_other_volumes() {
            plan.problems.push(
                "split/multi-disk archive: open the first volume with all volumes present".into(),
            );
            return (Vec::new(), plan);
        }
        if ops.is_empty() {
            plan.problems.push("no edit operations given".into());
            return (Vec::new(), plan);
        }
        // Cap before any per-op work or payload cloning:
        // edit_plan is a listing-only preflight, so an
        // unbounded ops slice (or add/replace payloads past
        // the in-memory cap) must refuse by name instead of
        // being cloned into the resolved set first.
        if ops.len() > MAX_CREATE_ITEMS {
            plan.problems.push(format!(
                "more than {MAX_CREATE_ITEMS} edit operations in one edit"
            ));
            return (Vec::new(), plan);
        }
        let payload_bytes: u64 = ops.iter().fold(0u64, |acc, op| {
            let n = match op {
                EditOp::Add(item) => item.data.len() as u64,
                EditOp::Replace { data, .. } => data.len() as u64,
                _ => 0,
            };
            acc.saturating_add(n)
        });
        if payload_bytes > MAX_CREATE_BYTES {
            plan.problems.push(format!(
                "added/replaced data is {}, over the {} in-memory edit cap",
                format_size(payload_bytes),
                format_size(MAX_CREATE_BYTES)
            ));
            return (Vec::new(), plan);
        }
        // One operation per entry: rename+delete on the same
        // row is a caller bug, named rather than ordered.
        let mut targeted: HashSet<usize> = HashSet::new();
        for op in ops {
            if let Some(index) = op.target_index() {
                if index >= self.entries.len() {
                    plan.problems
                        .push(format!("{}: no entry with index {index}", op.verb()));
                } else if !targeted.insert(index) {
                    plan.problems.push(format!(
                        "entry {} ({}) has more than one edit operation",
                        index, self.entries[index].name
                    ));
                }
            }
        }
        // Expand directory rename/delete to their subtrees.
        // A subtree member with its own operation conflicts:
        // the directory operation already decides its fate.
        let mut deleted: HashSet<usize> = HashSet::new();
        let mut renames: Vec<(usize, String)> = Vec::new(); // (index, new name) incl. subtree
                                                            // Cumulative subtree-expansion budget: nested
                                                            // directory renames each built one string per
                                                            // descendant with no running total (~100M strings
                                                            // from a capped ops slice).
        let mut expansion: usize = 0;
        // Distinct descendants cannot exceed the listing:
        // cumulative expansion past it must revisit entries
        // (overlapping directory ops, already a conflict).
        let expansion_cap = self.entries.len().max(1);
        let mut expansion_capped = false;
        let mut conflict_problems = 0usize;
        let mut replacements: Vec<(usize, Vec<u8>, Option<i64>)> = Vec::new();
        let mut additions: Vec<CreateItem> = Vec::new();
        for op in ops {
            match op {
                EditOp::Delete { index } => {
                    let Some(entry) = self.entries.get(*index) else {
                        continue;
                    };
                    deleted.insert(*index);
                    if entry.is_dir {
                        // Destination-fold subtree: `./docs/`
                        // owns `docs/a.txt` (the RPM/DEB
                        // payload spelling) and `Docs/` owns
                        // `docs/a.txt` (case/normalization
                        // equivalence); a raw prefix match
                        // left the children behind.
                        for (other_pos, other) in self.entries.iter().enumerate() {
                            if expansion_capped {
                                break;
                            }
                            let in_subtree = subtree_suffix(&entry.name, &other.name).is_some();
                            if other_pos != *index && in_subtree {
                                expansion += 1;
                                if expansion > expansion_cap {
                                    expansion_capped = true;
                                    plan.problems.insert(
                                        0,
                                        format!(
                                            "too many subtree entries expanded by directory edits (cap {expansion_cap}); split the edit"
                                        ),
                                    );
                                    break;
                                }
                                if targeted.contains(&other_pos) && conflict_problems < 64 {
                                    conflict_problems += 1;
                                    plan.problems.push(format!(
                                        "{} is inside deleted folder {} but also has its own edit operation",
                                        other.name, entry.name
                                    ));
                                }
                                deleted.insert(other_pos);
                            }
                        }
                    }
                }
                EditOp::Rename { index, new_name } => {
                    let Some(entry) = self.entries.get(*index) else {
                        continue;
                    };
                    // No silent trimming: surrounding
                    // whitespace is part of the typed name
                    // (and Windows-hostile), not noise to
                    // discard on the user's behalf.
                    // Cap before subtree expansion builds a
                    // rename string per descendant.
                    if new_name.len() > 4096 {
                        plan.problems.push(format!(
                            "rename of {}: new name is {} bytes, over the 4096-byte cap",
                            entry.name,
                            new_name.len()
                        ));
                        continue;
                    }
                    if new_name.trim().is_empty() {
                        plan.problems
                            .push(format!("rename of {}: new name is empty", entry.name));
                        continue;
                    }
                    if new_name.trim() != new_name.as_str() {
                        plan.problems.push(format!(
                            "rename of {}: new name {new_name:?} has leading/trailing whitespace",
                            entry.name
                        ));
                        continue;
                    }
                    // Same destination in another spelling
                    // (`./a.txt`, `a//b.txt` for `a/b.txt`) is
                    // a no-op, not a rename.
                    if destination_key(new_name) == destination_key(&entry.name) {
                        plan.problems.push(format!(
                            "rename of {}: new name is the same name",
                            entry.name
                        ));
                        continue;
                    }
                    if destination_key(new_name).is_empty() {
                        plan.problems.push(format!(
                            "rename of {}: new name {new_name:?} has no destination component",
                            entry.name
                        ));
                        continue;
                    }
                    if !entry.is_dir && (new_name.ends_with('/') || new_name.ends_with('\\')) {
                        plan.problems.push(format!(
                            "rename of {}: new name {new_name:?} is a folder shape; files cannot be renamed into folders",
                            entry.name
                        ));
                        continue;
                    }
                    // Absolute and backslash spellings are
                    // refused, not repaired: destination_key
                    // turned `/etc/passwd` into `etc/passwd`
                    // and `a\\b.txt` into `a/b.txt`, a
                    // different name than the user typed
                    // (create refuses backslash outright).
                    if new_name.starts_with(['/', '\\']) || new_name.contains('\\') {
                        plan.problems.push(format!(
                            "rename of {}: new name {new_name:?} is absolute or uses backslash separators",
                            entry.name
                        ));
                        continue;
                    }
                    // Canonicalize spelling noise (`x//y`,
                    // `x/./y`) in the plan the user approves,
                    // instead of storing it verbatim.
                    let new_name = destination_key(new_name);
                    if entry.is_dir {
                        let new_prefix = dir_prefix(&new_name);
                        renames.push((*index, new_prefix.clone()));
                        for (other_pos, other) in self.entries.iter().enumerate() {
                            if expansion_capped {
                                break;
                            }
                            let suffix = subtree_suffix(&entry.name, &other.name);
                            if other_pos != *index {
                                if let Some(suffix) = suffix {
                                    expansion += 1;
                                    if expansion > expansion_cap {
                                        expansion_capped = true;
                                        plan.problems.insert(
                                            0,
                                            format!(
                                                "too many subtree entries expanded by directory edits (cap {expansion_cap}); split the edit"
                                            ),
                                        );
                                        break;
                                    }
                                    if targeted.contains(&other_pos) && conflict_problems < 64 {
                                        conflict_problems += 1;
                                        plan.problems.push(format!(
                                            "{} is inside renamed folder {} but also has its own edit operation",
                                            other.name, entry.name
                                        ));
                                    }
                                    renames.push((other_pos, format!("{new_prefix}{suffix}")));
                                }
                            }
                        }
                    } else if new_name.ends_with('/') || new_name.ends_with('\\') {
                        // A file renamed to a directory shape
                        // became a folder in the output,
                        // silently for empty files.
                        plan.problems.push(format!(
                            "rename of {}: new name {new_name:?} is a folder shape; files cannot be renamed into folders",
                            entry.name
                        ));
                        continue;
                    } else {
                        renames.push((*index, new_name));
                    }
                }
                EditOp::Replace {
                    index,
                    data,
                    modified_unix,
                } => {
                    let Some(entry) = self.entries.get(*index) else {
                        continue;
                    };
                    if entry.is_dir {
                        plan.problems.push(format!(
                            "replace of {}: folders cannot be replaced; add or delete entries instead",
                            entry.name
                        ));
                        continue;
                    }
                    replacements.push((*index, data.clone(), *modified_unix));
                }
                EditOp::Add(item) => additions.push(item.clone()),
            }
        }
        // Two directory renames whose subtrees overlap both
        // claim the shared entries; name it instead of letting
        // one rename silently win.
        {
            let mut rename_seen: HashSet<usize> = HashSet::new();
            for (index, _) in &renames {
                if !rename_seen.insert(*index) {
                    if let Some(entry) = self.entries.get(*index) {
                        plan.problems.push(format!(
                            "{} is renamed by more than one folder rename",
                            entry.name
                        ));
                    }
                }
            }
        }
        if expansion_capped {
            // Refused already: do not build the resulting
            // set (or overlap-scan 100k renames) for a plan
            // that cannot run.
            plan.deleted = deleted.len();
            plan.renamed = renames.len();
            return (Vec::new(), plan);
        }
        plan.deleted = deleted.len();
        plan.renamed = 0; // counted over resulting kept entries below
        plan.replaced = replacements.len();
        plan.added = additions.len();

        // Build the resulting set in output order, judging
        // kept entries by the convert rules.
        // Index maps, not per-entry linear scans: a directory
        // rename over a 100k-entry listing was quadratic.
        let rename_map: HashMap<usize, &str> =
            renames.iter().map(|(i, n)| (*i, n.as_str())).collect();
        let replacement_map: HashMap<usize, usize> = replacements
            .iter()
            .enumerate()
            .map(|(pos, (i, _, _))| (*i, pos))
            .collect();
        let rename_of = |index: usize| rename_map.get(&index).map(|n| n.to_string());
        let zip_kinds = self.zip_encryptions();
        let mut resulting: Vec<Resulting> = Vec::new();
        let mut shells: Vec<CreateItem> = Vec::new();
        let mut seen_dirs: HashSet<String> = HashSet::new();
        let mut budget = ExtractionBudget::default();
        let mut budget_problem: Option<String> = None;
        for (entry_pos, entry) in self.entries.iter().enumerate() {
            if deleted.contains(&entry_pos) {
                continue;
            }
            let replacement = replacement_map
                .get(&entry_pos)
                .map(|&pos| (replacements[pos].1.clone(), replacements[pos].2));
            let name = rename_of(entry_pos).unwrap_or_else(|| entry.name.clone());
            // Duplicate directory entries dedupe like
            // convert/extract instead of blocking the edit.
            if entry.is_dir
                && replacement.is_none()
                && !entry.is_refused_kind()
                && !entry.dir_carries_payload()
                && !seen_dirs.insert(destination_key(&name))
            {
                continue;
            }
            let size = match &replacement {
                Some((data, _)) => data.len() as u64,
                None if entry.is_dir => 0,
                // Refused kinds carry no bytes over; their
                // declared sizes are not edit bytes.
                None if entry.is_refused_kind() => 0,
                None => entry.size,
            };
            plan.kept += 1;
            if rename_of(entry_pos).is_some() {
                // Renames count resulting kept entries:
                // duplicate directory entries dedupe out of
                // the resulting set, and counting their
                // renames pushed renamed past kept, planning
                // a valid edit not-ready with no problem.
                plan.renamed += 1;
            }
            plan.total_unpacked = plan.total_unpacked.saturating_add(size);
            plan.resulting.push((name.clone(), entry.is_dir, size));
            // A replaced entry's old target/bytes are never
            // carried, so link/special/payload-dir shape
            // cannot block replacement (same exemption
            // encryption already had).
            if replacement.is_none()
                && (entry.is_link || entry.link_kind.is_some() || entry.link_target.is_some())
            {
                plan.problems.push(format!(
                    "{}; links are never carried into a new archive (delete the link entry to edit the rest)",
                    crate::link_refusal(entry)
                ));
            }
            if replacement.is_none() {
                if let Some(kind) = entry.special {
                    plan.problems.push(format!(
                        "{} is a {kind} entry; special files are never carried into a new archive (delete it to edit the rest)",
                        entry.name
                    ));
                }
            }
            if replacement.is_none() && entry.split && self.volume_count <= 1 {
                plan.problems.push(format!(
                    "{} is split across volumes this archive does not hold",
                    entry.name
                ));
            }
            if replacement.is_none() && entry.dir_carries_payload() {
                plan.problems.push(format!(
                    "{} is a directory entry carrying payload bytes editing would drop (delete it to edit the rest)",
                    entry.name
                ));
            }
            if replacement.is_some() && entry.encryption.is_encrypted() && !entry.is_dir {
                plan.warnings.push(format!(
                    "{} was password-protected; its replacement is not encrypted",
                    entry.name
                ));
            }
            // A replaced entry's old bytes are never decoded,
            // so its encryption cannot block the edit; a kept
            // encrypted entry must be decryptable.
            if replacement.is_none() {
                if !self.entry_method_readable(entry) {
                    plan.problems.push(format!(
                        "{} uses compression method {} which cannot be read here",
                        entry.name, entry.method
                    ));
                }
                match &entry.encryption {
                    // An encrypted empty directory carries no
                    // data to decrypt: never counted, never
                    // blocking (same rule as convert/extract).
                    Encryption::Yes if entry.is_dir => {}
                    Encryption::Yes => {
                        plan.encrypted += 1;
                        if !self.entry_decryptable(entry_pos, entry, zip_kinds.as_deref()) {
                            plan.problems.push(format!(
                                "{} is password-protected with encryption that cannot be decrypted here",
                                entry.name
                            ));
                        }
                    }
                    Encryption::Unknown(_) if entry.is_dir => {}
                    Encryption::Unknown(why) => {
                        plan.problems.push(format!(
                            "{}: encryption state unknown ({why}); refusing to guess",
                            entry.name
                        ));
                    }
                    Encryption::No => {}
                }
                if budget_problem.is_none() {
                    if let Err(e) = budget
                        .check_entry(if entry.is_dir { 0 } else { entry.size }, entry.packed_size)
                    {
                        budget_problem = Some(e.to_string());
                    }
                }
            }
            shells.push(CreateItem {
                archive_name: name.clone(),
                data: Vec::new(),
                is_dir: entry.is_dir,
                // A replacement carries its own mtime into
                // the writer; the plan must judge that one,
                // not the replaced entry's.
                modified_unix: match &replacement {
                    Some((_, mtime)) => *mtime,
                    None => entry.modified_unix,
                },
            });
            resulting.push(Resulting::Kept {
                index: entry_pos,
                name,
                replacement,
            });
        }
        for item in additions {
            // Duplicate payload-free directory additions
            // dedupe like kept duplicate dirs and create
            // preflight, instead of planning not-ready
            // with no problem named.
            if item.is_dir
                && item.data.is_empty()
                && !seen_dirs.insert(destination_key(&item.archive_name))
            {
                plan.added = plan.added.saturating_sub(1);
                continue;
            }
            if item.is_dir && !item.data.is_empty() {
                // The writer refuses this; the plan must not
                // call it ready and count bytes that would drop.
                plan.problems.push(format!(
                    "{} is a folder carrying {} byte(s) that would be dropped",
                    item.archive_name,
                    item.data.len()
                ));
            }
            // A folder's dropped data is not edit bytes.
            let added_size = if item.is_dir {
                0
            } else {
                item.data.len() as u64
            };
            plan.total_unpacked = plan.total_unpacked.saturating_add(added_size);
            plan.resulting
                .push((item.archive_name.clone(), item.is_dir, added_size));
            shells.push(CreateItem {
                archive_name: item.archive_name.clone(),
                data: Vec::new(),
                is_dir: item.is_dir,
                modified_unix: item.modified_unix,
            });
            resulting.push(Resulting::Added(item));
        }
        if resulting.is_empty() && plan.problems.is_empty() {
            plan.problems
                .push("edit would leave an empty archive; delete the file instead".into());
        }
        if let Some(problem) = budget_problem {
            plan.problems.push(problem);
        }
        if resulting.len() > MAX_CREATE_ITEMS {
            plan.problems
                .push(format!("more than {MAX_CREATE_ITEMS} entries after edit"));
        }
        if self.effective_archive_size() > 0 {
            // Whole-archive bomb ratio over the kept original
            // bytes (additions/replacements are already in
            // memory and judged by the cap below).
            // Saturating: declared sizes are attacker-chosen;
            // a wrapping sum could launder a bomb past the
            // whole-archive ratio (and panicked in debug).
            let kept_original: u64 = self
                .entries
                .iter()
                .enumerate()
                .filter(|(pos, e)| !deleted.contains(pos) && !e.is_dir)
                .filter(|(pos, _)| !replacement_map.contains_key(pos))
                .map(|(_, e)| e)
                .fold(0u64, |acc, e| acc.saturating_add(e.size));
            if let Err(e) = ExtractionBudget::default()
                .check_archive_ratio(kept_original, self.effective_archive_size())
            {
                plan.problems.push(e.to_string());
            }
        }
        if plan.total_unpacked > MAX_CREATE_BYTES {
            plan.problems.push(format!(
                "edited archive unpacks to {}, over the {} in-memory edit cap",
                format_size(plan.total_unpacked),
                format_size(MAX_CREATE_BYTES)
            ));
        }
        if !shells.is_empty() {
            for problem in preflight_create(&shells).problems {
                plan.problems.push(problem.to_string());
            }
        }
        cap_problems(&mut plan.problems);
        (resulting, plan)
    }

    /// Listing-only edit preflight. Never decodes, never writes.
    pub fn edit_plan(&self, ops: &[EditOp]) -> EditPlan {
        self.resolve_edit(ops).1
    }

    /// Apply `ops`, producing a new archive of `spec`'s
    /// format in memory, verified by reopening.
    pub fn edit(&self, ops: &[EditOp], spec: CreateSpec) -> Result<(Vec<u8>, EditReport)> {
        self.edit_with_password(ops, spec, None)
    }

    /// [`ArchiveDoc::edit`] with a password for kept
    /// decryptable encrypted entries (output not encrypted).
    pub fn edit_with_password(
        &self,
        ops: &[EditOp],
        spec: CreateSpec,
        password: Option<&[u8]>,
    ) -> Result<(Vec<u8>, EditReport)> {
        let (resulting, plan) = self.resolve_edit(ops);
        if !plan.is_ready() {
            return Err(ArchiveError::UnsafePath(format!(
                "cannot edit: {}",
                plan.problems.join("; ")
            )));
        }
        let mut items: Vec<CreateItem> = Vec::with_capacity(resulting.len());
        // One payload cache for the whole edit: DEB/RPM/LZ4/
        // CAB kept entries decode/list once, not per entry
        // (convert got this in round 1; edit was quadratic).
        let mut cache = PayloadCache::default();
        for item in resulting {
            match item {
                Resulting::Added(item) => items.push(item),
                Resulting::Kept {
                    index,
                    name,
                    replacement,
                } => {
                    let entry = &self.entries[index];
                    let (data, modified_unix) = match replacement {
                        Some((data, mtime)) => (data, mtime),
                        None if entry.is_dir => (Vec::new(), entry.modified_unix),
                        None => (
                            self.read_entry_cached(index, password, &mut cache)?,
                            entry.modified_unix,
                        ),
                    };
                    items.push(CreateItem {
                        archive_name: name,
                        data,
                        is_dir: entry.is_dir,
                        modified_unix,
                    });
                }
            }
        }
        let bytes = create_archive(spec, &items)?;
        let reopened =
            ArchiveDoc::open_bytes(format!("edited.{}", spec.format.extension()), bytes.clone())
                .map_err(|_| ArchiveError::Invalid("edited archive does not reopen"))?;
        if !crate::verify_reopened(&reopened, &items, plan.total_unpacked) {
            return Err(ArchiveError::Invalid(
                "edited archive failed reopen verification",
            ));
        }
        let report = EditReport {
            kept: plan.kept,
            renamed: plan.renamed,
            deleted: plan.deleted,
            added: plan.added,
            replaced: plan.replaced,
            bytes_in: plan.total_unpacked,
            bytes_out: bytes.len() as u64,
            encrypted_decrypted: plan.encrypted,
            verified_entries: reopened.entries.len(),
            // Package/container metadata the edit drops is
            // named exactly as convert names it, plus any
            // modification times the output format clamped.
            warnings: {
                let mut warnings = plan.warnings.clone();
                warnings
                    .extend(self.conversion_warnings(&(0..self.entries.len()).collect::<Vec<_>>()));
                warnings.extend(crate::mtime_clamp_warnings(&items, &reopened));
                warnings
            },
        };
        Ok((bytes, report))
    }

    /// Apply `ops` and write the result to `out`, which must
    /// not exist yet and must not be this archive's own path.
    /// A failed write removes the partial file.
    pub fn edit_to_file(
        &self,
        ops: &[EditOp],
        spec: CreateSpec,
        out: &Path,
        password: Option<&[u8]>,
    ) -> Result<EditReport> {
        if let Some(source) = &self.path {
            let same = source == out
                || (source.canonicalize().ok().is_some()
                    && source.canonicalize().ok() == out.canonicalize().ok());
            if same {
                return Err(ArchiveError::Invalid(
                    "edited archive would overwrite its own source",
                ));
            }
        }
        let (bytes, report) = self.edit_with_password(ops, spec, password)?;
        use std::io::Write as _;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(out)?;
        if let Err(e) = file.write_all(&bytes).and_then(|()| file.sync_all()) {
            drop(file);
            let _ = fs::remove_file(out);
            return Err(e.into());
        }
        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{sample_archive, CompressionLevel};

    fn doc_with(items: Vec<CreateItem>) -> ArchiveDoc {
        let bytes = create_archive(CreateSpec::default(), &items).unwrap();
        ArchiveDoc::open_bytes("test.zip".into(), bytes).unwrap()
    }
    fn file(name: &str, data: &str) -> CreateItem {
        CreateItem {
            archive_name: name.into(),
            data: data.as_bytes().to_vec(),
            is_dir: false,
            modified_unix: Some(1_700_000_000),
        }
    }
    fn dir(name: &str) -> CreateItem {
        CreateItem {
            archive_name: name.into(),
            data: Vec::new(),
            is_dir: true,
            modified_unix: Some(1_700_000_000),
        }
    }
    fn names(doc: &ArchiveDoc) -> Vec<String> {
        doc.entries.iter().map(|e| e.name.clone()).collect()
    }
    fn reopen(bytes: Vec<u8>) -> ArchiveDoc {
        ArchiveDoc::open_bytes("edited.zip".into(), bytes).unwrap()
    }

    #[test]
    fn rename_delete_add_replace_round_trip() {
        let doc = doc_with(vec![
            dir("docs/"),
            file("docs/a.txt", "alpha"),
            file("docs/b.txt", "beta"),
            file("top.txt", "top"),
        ]);
        let ops = vec![
            EditOp::Rename {
                index: 1,
                new_name: "docs/renamed.txt".into(),
            },
            EditOp::Delete { index: 2 },
            EditOp::Replace {
                index: 3,
                data: b"TOP2".to_vec(),
                modified_unix: Some(1_700_000_100),
            },
            EditOp::Add(file("new.txt", "new")),
        ];
        let plan = doc.edit_plan(&ops);
        assert!(plan.is_ready(), "{}", plan.summary());
        assert_eq!(
            (
                plan.kept,
                plan.renamed,
                plan.deleted,
                plan.added,
                plan.replaced
            ),
            (3, 1, 1, 1, 1)
        );
        let (bytes, report) = doc.edit(&ops, CreateSpec::default()).unwrap();
        assert_eq!(report.verified_entries, 4);
        let out = reopen(bytes);
        assert_eq!(
            names(&out),
            vec!["docs/", "docs/renamed.txt", "top.txt", "new.txt"]
        );
        assert_eq!(out.read_entry(1).unwrap(), b"alpha");
        assert_eq!(out.read_entry(2).unwrap(), b"TOP2");
        assert_eq!(out.entries[2].modified_unix, Some(1_700_000_100));
        // Original untouched.
        assert_eq!(names(&doc).len(), 4);
    }

    #[test]
    fn directory_rename_and_delete_take_subtree() {
        let doc = doc_with(vec![
            dir("docs/"),
            file("docs/a.txt", "a"),
            dir("docs/sub/"),
            file("docs/sub/b.txt", "b"),
            file("keep.txt", "k"),
        ]);
        let (bytes, report) = doc
            .edit(
                &[EditOp::Rename {
                    index: 0,
                    new_name: "papers".into(),
                }],
                CreateSpec::default(),
            )
            .unwrap();
        assert_eq!(report.renamed, 4);
        assert_eq!(
            names(&reopen(bytes)),
            vec![
                "papers/",
                "papers/a.txt",
                "papers/sub/",
                "papers/sub/b.txt",
                "keep.txt"
            ]
        );
        let (bytes, report) = doc
            .edit(&[EditOp::Delete { index: 0 }], CreateSpec::default())
            .unwrap();
        assert_eq!(report.deleted, 4);
        assert_eq!(names(&reopen(bytes)), vec!["keep.txt"]);
    }

    #[test]
    fn edit_refusals_are_named() {
        let doc = doc_with(vec![file("a.txt", "a"), file("B.txt", "b")]);
        // Rename onto existing + case-colliding names.
        let plan = doc.edit_plan(&[EditOp::Rename {
            index: 0,
            new_name: "b.txt".into(),
        }]);
        assert!(!plan.is_ready(), "{}", plan.summary());
        // Unsafe rename target.
        let plan = doc.edit_plan(&[EditOp::Rename {
            index: 0,
            new_name: "../evil.txt".into(),
        }]);
        assert!(!plan.is_ready());
        // Conflicting ops on one entry.
        let plan = doc.edit_plan(&[
            EditOp::Delete { index: 0 },
            EditOp::Rename {
                index: 0,
                new_name: "c.txt".into(),
            },
        ]);
        assert!(plan.problems.iter().any(|p| p.contains("more than one")));
        // Bad index, empty ops, delete-everything.
        assert!(!doc.edit_plan(&[EditOp::Delete { index: 99 }]).is_ready());
        assert!(!doc.edit_plan(&[]).is_ready());
        let plan = doc.edit_plan(&[EditOp::Delete { index: 0 }, EditOp::Delete { index: 1 }]);
        assert!(plan.problems.iter().any(|p| p.contains("empty archive")));
        // Add colliding with a kept entry.
        let plan = doc.edit_plan(&[EditOp::Add(file("a.txt", "x"))]);
        assert!(!plan.is_ready());
        // Replace a folder.
        let doc2 = doc_with(vec![dir("d/"), file("d/a.txt", "a")]);
        let plan = doc2.edit_plan(&[EditOp::Replace {
            index: 0,
            data: vec![],
            modified_unix: None,
        }]);
        assert!(plan.problems.iter().any(|p| p.contains("folders")));
    }

    #[test]
    fn edit_to_file_never_overwrites() {
        let dir = std::env::temp_dir().join(format!(
            "crabby-archive-edit-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let src = dir.join("src.zip");
        let bytes = create_archive(
            CreateSpec::default(),
            &[file("a.txt", "a"), file("b.txt", "b")],
        )
        .unwrap();
        fs::write(&src, &bytes).unwrap();
        let doc = ArchiveDoc::open_path(&src).unwrap();
        let ops = [EditOp::Delete { index: 1 }];
        // Onto itself and onto an existing file both refuse.
        assert!(doc
            .edit_to_file(&ops, CreateSpec::default(), &src, None)
            .is_err());
        let out = dir.join("src-edited.zip");
        let report = doc
            .edit_to_file(&ops, CreateSpec::default(), &out, None)
            .unwrap();
        assert_eq!(report.deleted, 1);
        assert!(doc
            .edit_to_file(&ops, CreateSpec::default(), &out, None)
            .is_err());
        assert_eq!(fs::read(&src).unwrap(), bytes, "source untouched");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn edit_formats_and_names() {
        assert_eq!(
            edited_name("photos.tar.gz", CreateSpec::default()),
            "photos-edited.zip"
        );
        assert_eq!(
            edit_spec_for(
                crate::ArchiveKind::Core(ArchiveFormat::SevenZip),
                CompressionLevel::Fast
            )
            .format,
            CreateFormat::SevenZip
        );
        assert_eq!(
            edit_spec_for(
                crate::ArchiveKind::Core(ArchiveFormat::Rar),
                CompressionLevel::Fast
            )
            .format,
            CreateFormat::Zip
        );
        // TAR edit round-trips through the tar writer.
        let doc = doc_with(vec![file("a.txt", "a"), file("b.txt", "b")]);
        let spec = CreateSpec {
            format: CreateFormat::Tar,
            level: CompressionLevel::Normal,
        };
        let (bytes, _) = doc.edit(&[EditOp::Delete { index: 0 }], spec).unwrap();
        let out = ArchiveDoc::open_bytes("edited.tar".into(), bytes).unwrap();
        assert_eq!(names(&out), vec!["b.txt"]);
        // Sample archive edits too (GUI demo surface).
        let sample = sample_archive();
        assert!(sample.edit_plan(&[EditOp::Delete { index: 0 }]).is_ready());
    }
}

#[cfg(test)]
mod chunk4_tests {
    use super::*;
    use crate::{CompressionLevel, Encryption, EntryView};

    fn entry(index: usize, name: &str, size: u64) -> EntryView {
        EntryView {
            index,
            name: name.into(),
            size,
            packed_size: Some(1),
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

    fn forged_doc(entries: Vec<EntryView>) -> ArchiveDoc {
        ArchiveDoc {
            path: None,
            display_name: "forged.zip".into(),
            format: crate::ArchiveKind::Core(ArchiveFormat::Zip),
            entries,
            archive_size: 100,
            volume_count: 1,
            probe: Default::default(),
            data: Vec::new(),
            rar_set: None,
        }
    }

    #[test]
    fn edit_plan_forged_sizes_do_not_overflow() {
        // Two entries whose declared sizes sum past u64::MAX:
        // the kept-original ratio sum used to wrap (panic in
        // debug) and could launder the bomb check.
        let doc = forged_doc(vec![
            entry(0, "a.bin", u64::MAX - 1),
            entry(1, "b.bin", u64::MAX - 1),
        ]);
        let plan = doc.edit_plan(&[EditOp::Add(CreateItem {
            archive_name: "c.txt".into(),
            data: b"x".to_vec(),
            is_dir: false,
            modified_unix: None,
        })]);
        assert!(!plan.is_ready(), "{}", plan.summary());
    }

    #[test]
    fn edit_plan_add_dir_with_data_not_ready() {
        let doc = forged_doc(vec![entry(0, "a.txt", 1)]);
        let plan = doc.edit_plan(&[EditOp::Add(CreateItem {
            archive_name: "dir".into(),
            data: b"dropped".to_vec(),
            is_dir: true,
            modified_unix: None,
        })]);
        assert!(!plan.is_ready());
        assert!(plan.problems.iter().any(|p| p.contains("dropped")));
    }

    #[test]
    fn edit_plan_overlapping_folder_renames_named() {
        let doc = forged_doc(vec![
            entry(0, "docs/", 0),
            entry(1, "docs/sub/", 0),
            entry(2, "docs/sub/a.txt", 1),
        ]);
        let plan = doc.edit_plan(&[
            EditOp::Rename {
                index: 0,
                new_name: "papers".into(),
            },
            EditOp::Rename {
                index: 1,
                new_name: "chapters".into(),
            },
        ]);
        assert!(!plan.is_ready(), "{}", plan.summary());
        let _ = CompressionLevel::Normal;
    }
}
