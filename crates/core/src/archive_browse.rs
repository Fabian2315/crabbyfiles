//! Archive-as-folder browsing model: the virtual directory tree
//! behind Explorer's archive view.
//!
//! Previously the app rebuilt rows for one virtual directory by
//! re-normalizing every entry name and linear-searching the row
//! list for each entry — O(entries x rows) per navigation, so a
//! flat 100k-entry archive was quadratic — and the aggregation
//! silently lied about hostile listings:
//!
//! - duplicate file entries (legal in ZIP/TAR) summed their
//!   sizes into one row while the row pointed at the last entry,
//!   so the displayed size matched neither extraction result
//!   (extraction writes duplicates in order; last wins) nor any
//!   single entry;
//! - a path that is both a file and a folder (`a` plus `a/b`)
//!   rendered as whichever kind arrived first;
//! - sibling names equivalent on Windows/macOS (`Readme` vs
//!   `README`, NFC vs NFD) were shown as unrelated rows even
//!   though extraction onto those volumes collides;
//! - folder sizes used unchecked `+=` on attacker-controlled
//!   declared sizes (debug panic / release wrap);
//! - unsafe names vanished with no reason recorded.
//!
//! [`ArchiveTree::build`] indexes the listing once (hash map by
//! normalized path, arena of nodes, parents always created
//! before children so aggregation is one reverse pass). Every
//! directory view is then O(children log children) for the sort
//! the build already did — in fact children are pre-sorted, so a
//! view is O(children). Rows report duplicates, file/folder
//! conflicts, equivalent siblings, and size overflow explicitly
//! instead of hiding them, and [`ArchiveTree::diagnostics`]
//! names every skipped entry and why.
//!
//! Honest limits: the tree is built from the in-memory listing
//! (the archive itself is still read whole by the caller);
//! equivalence uses [`crate::unicode_norm::equivalence_key`]
//! (canonical decomposition + case fold, not NTFS upcase
//! tables); a file/folder conflict row navigates as a folder
//! and its file entry stays reachable through extraction
//! selection, it is not separately openable from the row.

use std::collections::HashMap;

use crate::archive::ArchiveEntry;
use crate::unicode_norm::equivalence_key;

/// Deepest entry path (components) the browser will index.
/// Real archives nest tens of levels; a hostile listing with
/// thousands of components per entry would make every stored
/// full path quadratic in depth.
pub const MAX_ARCHIVE_DEPTH: usize = 256;
/// Most tree nodes (explicit + implicit folders) one listing
/// may create. Bounds implicit-folder blowup from many deep,
/// disjoint paths; entries past the budget are skipped and
/// reported, never silently dropped.
pub const MAX_ARCHIVE_NODES: usize = 1_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BrowseLimits {
    pub max_depth: usize,
    pub max_nodes: usize,
}

impl Default for BrowseLimits {
    fn default() -> Self {
        BrowseLimits {
            max_depth: MAX_ARCHIVE_DEPTH,
            max_nodes: MAX_ARCHIVE_NODES,
        }
    }
}

/// Why an entry is hidden from the virtual folder (and, through
/// the shared normalizer, never extracted either).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnsafeReason {
    /// A `..` component anywhere in the name.
    Traversal,
    /// A Windows drive-letter prefix (`C:...`).
    DriveLetter,
    /// Nothing left after dropping empty / `.` components.
    Empty,
    /// A control character (U+0000-U+001F, U+007F) in a
    /// component: unprintable, and NUL/newline names cannot be
    /// created or safely displayed.
    ControlChar,
    /// More components than [`BrowseLimits::max_depth`].
    TooDeep,
    /// Indexing it would exceed [`BrowseLimits::max_nodes`].
    NodeBudget,
}

/// Normalize an entry name to a safe relative path (`a/b/c`).
///
/// Legacy semantics preserved: backslashes are separators,
/// empty and `.` components drop, and a leading `/` (or UNC
/// `//`) is made relative rather than escaping the root — the
/// entry is shown under the archive root, matching where
/// extraction writes it. Drive letters and any `..` reject.
pub fn normalize_archive_entry_name(name: &str) -> Result<String, UnsafeReason> {
    let replaced = name.replace('\\', "/");
    let bytes = replaced.as_bytes();
    if bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic() {
        return Err(UnsafeReason::DriveLetter);
    }
    let mut parts: Vec<&str> = Vec::new();
    for part in replaced.split('/') {
        match part {
            "" | "." => {}
            ".." => return Err(UnsafeReason::Traversal),
            p => {
                if p.chars().any(|c| c.is_control()) {
                    return Err(UnsafeReason::ControlChar);
                }
                parts.push(p);
            }
        }
    }
    if parts.is_empty() {
        Err(UnsafeReason::Empty)
    } else {
        Ok(parts.join("/"))
    }
}

/// One row in a virtual directory listing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrowseRow {
    pub name: String,
    /// Normalized full path inside the archive (`docs/readme.txt`).
    pub full: String,
    /// Navigable as a folder: explicit directory entry, implicit
    /// folder, or a file/folder conflict (see the flag).
    pub is_dir: bool,
    /// The effective (last) file entry is a symlink.
    pub is_symlink: bool,
    /// Effective size: for a file, the last duplicate's size
    /// (what extraction leaves on disk); for a folder, the sum
    /// of effective sizes under it. Saturates at `u64::MAX`
    /// with `size_overflow` set instead of wrapping.
    pub size: u64,
    pub modified_unix: Option<i64>,
    /// Index into the listing of the effective file entry;
    /// `None` for a pure folder. Set on a conflict row too.
    pub index: Option<usize>,
    /// Raw entries at or under this row (duplicates and explicit
    /// directory entries included; 1 for a plain file).
    pub count: usize,
    /// This row or anything under it is password-protected.
    pub encrypted: bool,
    /// Extra file entries beyond the first, at or under this
    /// row: shadowed duplicates extraction overwrites.
    pub duplicates: usize,
    /// A file entry and folder contents share this exact path.
    pub file_and_dir_conflict: bool,
    /// Another sibling is equivalent under case/normalization
    /// folding, so the two collide on Windows/macOS volumes.
    pub equivalent_sibling: bool,
    /// The effective size sum saturated.
    pub size_overflow: bool,
}

/// What the build hid or flagged, for an honest status line.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BrowseDiagnostics {
    /// Listing indices skipped as unsafe, with the reason.
    pub skipped: Vec<(usize, UnsafeReason)>,
    /// Paths carrying more than one file entry.
    pub duplicate_paths: usize,
    /// Paths that are both a file and a folder.
    pub conflict_paths: usize,
    /// Sibling groups (size > 1) equivalent under folding.
    pub equivalent_groups: usize,
}

impl BrowseDiagnostics {
    pub fn unsafe_count(&self) -> usize {
        self.skipped.len()
    }
}

struct Node {
    name: String,
    full: String,
    children: Vec<usize>,
    explicit_dir: bool,
    /// Effective (last) file entry at this exact path.
    file_index: Option<usize>,
    file_size: u64,
    file_is_symlink: bool,
    file_entries: usize,
    dir_entries: usize,
    own_encrypted: bool,
    own_modified: Option<i64>,
    // Aggregates, filled by the reverse pass in `finalize`.
    size: u64,
    size_overflow: bool,
    count: usize,
    encrypted: bool,
    modified: Option<i64>,
    duplicates: usize,
    equivalent_sibling: bool,
}

impl Node {
    fn new(name: String, full: String) -> Node {
        Node {
            name,
            full,
            children: Vec::new(),
            explicit_dir: false,
            file_index: None,
            file_size: 0,
            file_is_symlink: false,
            file_entries: 0,
            dir_entries: 0,
            own_encrypted: false,
            own_modified: None,
            size: 0,
            size_overflow: false,
            count: 0,
            encrypted: false,
            modified: None,
            duplicates: 0,
            equivalent_sibling: false,
        }
    }

    fn is_dir(&self) -> bool {
        self.explicit_dir || !self.children.is_empty()
    }

    fn conflict(&self) -> bool {
        self.file_index.is_some() && self.is_dir()
    }
}

/// How a search hit matched, best first. Ordering is the
/// ranking: exact name beats name prefix beats name substring
/// beats a match only in a parent path component.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SearchMatchKind {
    ExactName,
    NamePrefix,
    NameSubstring,
    PathSubstring,
}

/// One ranked search hit: the same row the folder listing
/// shows (flags for duplicates/conflicts/encryption intact),
/// plus how it matched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchHit {
    pub row: BrowseRow,
    pub kind: SearchMatchKind,
}

/// A bounded search result that stays honest about its cap:
/// `total` counts every match even when `hits` was truncated
/// to the caller's limit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchReport {
    pub hits: Vec<SearchHit>,
    pub total: usize,
}

impl SearchReport {
    /// True when matches exist beyond the returned hits.
    pub fn truncated(&self) -> bool {
        self.total > self.hits.len()
    }
}

/// The indexed virtual folder tree for one archive listing.
pub struct ArchiveTree {
    nodes: Vec<Node>,
    by_path: HashMap<String, usize>,
    diagnostics: BrowseDiagnostics,
}

impl ArchiveTree {
    pub fn build(entries: &[ArchiveEntry]) -> ArchiveTree {
        ArchiveTree::build_with_limits(entries, BrowseLimits::default())
    }

    pub fn build_with_limits(entries: &[ArchiveEntry], limits: BrowseLimits) -> ArchiveTree {
        let mut tree = ArchiveTree {
            nodes: vec![Node::new(String::new(), String::new())],
            by_path: HashMap::new(),
            diagnostics: BrowseDiagnostics::default(),
        };
        tree.by_path.insert(String::new(), 0);
        for (index, entry) in entries.iter().enumerate() {
            if let Err(reason) = tree.insert(index, entry, limits) {
                tree.diagnostics.skipped.push((index, reason));
            }
        }
        tree.finalize();
        tree
    }

    fn insert(
        &mut self,
        index: usize,
        entry: &ArchiveEntry,
        limits: BrowseLimits,
    ) -> Result<(), UnsafeReason> {
        let norm = normalize_archive_entry_name(&entry.name)?;
        let parts: Vec<&str> = norm.split('/').collect();
        if parts.len() > limits.max_depth {
            return Err(UnsafeReason::TooDeep);
        }
        // Walk/create the component chain. Nodes created by this
        // entry are contiguous at the arena tail; if the node
        // budget runs out mid-chain they are rolled back so no
        // empty implicit folders leak into the listing.
        let arena_mark = self.nodes.len();
        let mut created: Vec<(usize, String)> = Vec::new(); // (parent, full)
        let mut parent = 0usize;
        let mut full = String::new();
        for part in &parts {
            if !full.is_empty() {
                full.push('/');
            }
            full.push_str(part);
            if let Some(&existing) = self.by_path.get(&full) {
                parent = existing;
                continue;
            }
            if self.nodes.len() >= limits.max_nodes {
                for (p, f) in created.iter().rev() {
                    self.nodes[*p].children.retain(|&c| c < arena_mark);
                    self.by_path.remove(f);
                }
                self.nodes.truncate(arena_mark);
                return Err(UnsafeReason::NodeBudget);
            }
            let idx = self.nodes.len();
            self.nodes.push(Node::new(part.to_string(), full.clone()));
            self.by_path.insert(full.clone(), idx);
            self.nodes[parent].children.push(idx);
            created.push((parent, full.clone()));
            parent = idx;
        }
        let node = &mut self.nodes[parent];
        node.own_encrypted |= entry.encrypted;
        if entry.modified_unix > node.own_modified {
            node.own_modified = entry.modified_unix;
        }
        if entry.is_dir {
            node.explicit_dir = true;
            node.dir_entries += 1;
        } else {
            // Last duplicate wins, matching extraction order.
            node.file_index = Some(index);
            node.file_size = entry.size;
            node.file_is_symlink = entry
                .mode
                .map(|m| m & 0o170000 == 0o120000)
                .unwrap_or(false);
            node.file_entries += 1;
        }
        Ok(())
    }

    fn finalize(&mut self) {
        // Parents are always created before children, so reverse
        // arena order aggregates children before their parents.
        for i in (0..self.nodes.len()).rev() {
            let mut size = if self.nodes[i].file_index.is_some() {
                self.nodes[i].file_size
            } else {
                0
            };
            let mut overflow = false;
            let mut count = self.nodes[i].file_entries + self.nodes[i].dir_entries;
            let mut encrypted = self.nodes[i].own_encrypted;
            let mut modified = self.nodes[i].own_modified;
            let mut duplicates = self.nodes[i].file_entries.saturating_sub(1);
            for k in 0..self.nodes[i].children.len() {
                let child = self.nodes[i].children[k];
                let (csize, coverflow, ccount, cenc, cmod, cdup) = {
                    let c = &self.nodes[child];
                    (
                        c.size,
                        c.size_overflow,
                        c.count,
                        c.encrypted,
                        c.modified,
                        c.duplicates,
                    )
                };
                match size.checked_add(csize) {
                    Some(sum) => size = sum,
                    None => {
                        size = u64::MAX;
                        overflow = true;
                    }
                }
                overflow |= coverflow;
                count += ccount;
                encrypted |= cenc;
                if cmod > modified {
                    modified = cmod;
                }
                duplicates += cdup;
            }
            let node = &mut self.nodes[i];
            node.size = size;
            node.size_overflow = overflow;
            node.count = count;
            node.encrypted = encrypted;
            node.modified = modified;
            node.duplicates = duplicates;
        }
        // Equivalent siblings + deterministic child order.
        let mut equivalent_groups = 0usize;
        for i in 0..self.nodes.len() {
            if self.nodes[i].children.len() > 1 {
                let mut groups: HashMap<String, Vec<usize>> = HashMap::new();
                for &child in &self.nodes[i].children {
                    groups
                        .entry(equivalence_key(&self.nodes[child].name))
                        .or_default()
                        .push(child);
                }
                for group in groups.values() {
                    if group.len() > 1 {
                        equivalent_groups += 1;
                        for &child in group {
                            self.nodes[child].equivalent_sibling = true;
                        }
                    }
                }
            }
            let mut children = std::mem::take(&mut self.nodes[i].children);
            let nodes = &self.nodes;
            children.sort_by(|&a, &b| {
                nodes[b]
                    .is_dir()
                    .cmp(&nodes[a].is_dir())
                    .then_with(|| {
                        nodes[a]
                            .name
                            .to_lowercase()
                            .cmp(&nodes[b].name.to_lowercase())
                    })
                    .then_with(|| nodes[a].full.cmp(&nodes[b].full))
            });
            self.nodes[i].children = children;
        }
        self.diagnostics.equivalent_groups = equivalent_groups;
        self.diagnostics.duplicate_paths = self.nodes.iter().filter(|n| n.file_entries > 1).count();
        self.diagnostics.conflict_paths = self.nodes.iter().filter(|n| n.conflict()).count();
    }

    fn row(&self, idx: usize) -> BrowseRow {
        let n = &self.nodes[idx];
        BrowseRow {
            name: n.name.clone(),
            full: n.full.clone(),
            is_dir: n.is_dir(),
            is_symlink: n.file_is_symlink,
            size: n.size,
            modified_unix: n.modified,
            index: n.file_index,
            count: n.count,
            encrypted: n.encrypted,
            duplicates: n.duplicates,
            file_and_dir_conflict: n.conflict(),
            equivalent_sibling: n.equivalent_sibling,
            size_overflow: n.size_overflow,
        }
    }

    pub fn diagnostics(&self) -> &BrowseDiagnostics {
        &self.diagnostics
    }

    /// Rows visible in virtual directory `dir` (`""` = root),
    /// folders first then case-insensitive name. Unknown or
    /// file-only directories yield no rows.
    pub fn children(&self, dir: &str) -> Vec<BrowseRow> {
        match self.by_path.get(dir) {
            Some(&idx) => self.nodes[idx]
                .children
                .iter()
                .map(|&c| self.row(c))
                .collect(),
            None => Vec::new(),
        }
    }

    /// The row for one exact normalized path, if indexed.
    pub fn lookup(&self, path: &str) -> Option<BrowseRow> {
        self.by_path.get(path).map(|&idx| self.row(idx))
    }

    /// True when `dir` is a navigable virtual folder (root
    /// included); false for files and unknown paths.
    pub fn is_dir_path(&self, dir: &str) -> bool {
        dir.is_empty()
            || self
                .by_path
                .get(dir)
                .map(|&idx| self.nodes[idx].is_dir())
                .unwrap_or(false)
    }

    /// Ranked search over the whole archive (see
    /// [`ArchiveTree::search_report`]), rows only.
    pub fn search(&self, query: &str, limit: usize) -> Vec<BrowseRow> {
        self.search_report(query, limit)
            .hits
            .into_iter()
            .map(|hit| hit.row)
            .collect()
    }

    /// Case-insensitive search over full paths across the whole
    /// archive (folders and files, implicit folders included;
    /// unsafe/skipped entries are never hits because they were
    /// never indexed). Whitespace-separated terms must all
    /// match (AND). Hits rank by match quality — exact name,
    /// then name prefix, then name substring, then a match
    /// only in a parent component — then shallower depth, then
    /// path, so the row a user most likely wants is first
    /// instead of whichever path sorts first. At most `limit`
    /// hits are returned, but `total` always counts every
    /// match so a capped result is never presented as complete.
    /// An empty/whitespace query matches nothing rather than
    /// dumping the listing.
    pub fn search_report(&self, query: &str, limit: usize) -> SearchReport {
        let terms: Vec<String> = query
            .split_whitespace()
            .map(|term| term.to_lowercase())
            .collect();
        if terms.is_empty() {
            return SearchReport {
                hits: Vec::new(),
                total: 0,
            };
        }
        let mut ranked: Vec<(SearchMatchKind, usize, usize)> = Vec::new();
        for (i, node) in self.nodes.iter().enumerate().skip(1) {
            let name = node.name.to_lowercase();
            let full = node.full.to_lowercase();
            // A hit's kind is its weakest term: every term must
            // match somewhere, and one parent-only term keeps
            // the row below rows matching in their own name.
            let mut kind = SearchMatchKind::ExactName;
            let mut matched = true;
            for term in &terms {
                let term_kind = if &name == term {
                    SearchMatchKind::ExactName
                } else if name.starts_with(term.as_str()) {
                    SearchMatchKind::NamePrefix
                } else if name.contains(term.as_str()) {
                    SearchMatchKind::NameSubstring
                } else if full.contains(term.as_str()) {
                    SearchMatchKind::PathSubstring
                } else {
                    matched = false;
                    break;
                };
                kind = kind.max(term_kind);
            }
            if matched {
                let depth = node.full.matches('/').count();
                ranked.push((kind, depth, i));
            }
        }
        let total = ranked.len();
        ranked.sort_by(|&(ka, da, a), &(kb, db, b)| {
            ka.cmp(&kb)
                .then_with(|| da.cmp(&db))
                .then_with(|| self.nodes[a].full.cmp(&self.nodes[b].full))
        });
        ranked.truncate(limit);
        SearchReport {
            hits: ranked
                .into_iter()
                .map(|(kind, _, i)| SearchHit {
                    row: self.row(i),
                    kind,
                })
                .collect(),
            total,
        }
    }
}

/// Parent virtual directory of `dir`, or `None` at the root.
pub fn parent_dir(dir: &str) -> Option<String> {
    if dir.is_empty() {
        None
    } else {
        Some(
            dir.rsplit_once('/')
                .map(|(p, _)| p.to_string())
                .unwrap_or_default(),
        )
    }
}

/// Breadcrumb chain for `dir`: `""`, then each ancestor prefix
/// down to `dir` itself.
pub fn breadcrumbs(dir: &str) -> Vec<String> {
    let mut out = vec![String::new()];
    if dir.is_empty() {
        return out;
    }
    let mut prefix = String::new();
    for part in dir.split('/') {
        if !prefix.is_empty() {
            prefix.push('/');
        }
        prefix.push_str(part);
        out.push(prefix.clone());
    }
    out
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

    #[test]
    fn normalize_legacy_and_hostile_corpus() {
        let ok = [
            ("a/b.txt", "a/b.txt"),
            ("./a//b/", "a/b"),
            ("a\\b.txt", "a/b.txt"),
            ("/etc/passwd", "etc/passwd"),
            ("\\\\server\\share\\f.txt", "server/share/f.txt"),
            ("a/./b/./c", "a/b/c"),
            ("sp ace/trailing.", "sp ace/trailing."),
        ];
        for (raw, want) in ok {
            assert_eq!(
                normalize_archive_entry_name(raw).as_deref(),
                Ok(want),
                "{raw:?}"
            );
        }
        let bad = [
            ("../evil", UnsafeReason::Traversal),
            ("a/../../evil", UnsafeReason::Traversal),
            ("a/..\\evil", UnsafeReason::Traversal),
            ("C:\\evil", UnsafeReason::DriveLetter),
            ("c:evil", UnsafeReason::DriveLetter),
            ("", UnsafeReason::Empty),
            ("/", UnsafeReason::Empty),
            (".", UnsafeReason::Empty),
            ("./", UnsafeReason::Empty),
            ("a/b\0c", UnsafeReason::ControlChar),
            ("a/line\nbreak", UnsafeReason::ControlChar),
            ("tab\tname", UnsafeReason::ControlChar),
            ("del\u{7f}name", UnsafeReason::ControlChar),
        ];
        for (raw, want) in bad {
            assert_eq!(normalize_archive_entry_name(raw), Err(want), "{raw:?}");
        }
    }

    #[test]
    fn implicit_folders_aggregate_like_before() {
        let entries = vec![
            entry("docs/readme.txt", 10, false),
            entry("docs/deep/spec.md", 20, false),
            entry("docs/", 0, true),
            entry("top.txt", 5, false),
            entry("../evil.txt", 99, false),
            entry("img/logo.png", 7, false),
        ];
        let tree = ArchiveTree::build(&entries);
        let root = tree.children("");
        let names: Vec<&str> = root.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, ["docs", "img", "top.txt"]);
        assert!(root[0].is_dir);
        assert_eq!(root[0].size, 30);
        assert_eq!(root[0].count, 3);
        assert_eq!(root[0].index, None);
        let in_docs = tree.children("docs");
        let names: Vec<&str> = in_docs.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, ["deep", "readme.txt"]);
        assert_eq!(in_docs[1].index, Some(0));
        assert_eq!(in_docs[1].full, "docs/readme.txt");
        assert_eq!(
            tree.diagnostics().skipped,
            vec![(4, UnsafeReason::Traversal)]
        );
        assert!(tree.is_dir_path("docs/deep"));
        assert!(!tree.is_dir_path("top.txt"));
        assert!(!tree.is_dir_path("nope"));
        assert!(tree.children("top.txt").is_empty());
        assert!(tree.children("nope").is_empty());
    }

    #[test]
    fn duplicates_last_wins_and_size_is_not_summed() {
        let entries = vec![
            entry("a.txt", 100, false),
            entry("dir/b.txt", 10, false),
            entry("a.txt", 3, false),
            entry("dir/b.txt", 20, false),
            entry("dir/b.txt", 30, false),
        ];
        let tree = ArchiveTree::build(&entries);
        let root = tree.children("");
        let a = root.iter().find(|r| r.name == "a.txt").unwrap();
        assert_eq!(a.index, Some(2), "extraction leaves the last copy");
        assert_eq!(a.size, 3, "not 103");
        assert_eq!(a.count, 2);
        assert_eq!(a.duplicates, 1);
        let dir = root.iter().find(|r| r.name == "dir").unwrap();
        assert_eq!(dir.size, 30, "folder sums effective sizes only");
        assert_eq!(dir.count, 3);
        assert_eq!(dir.duplicates, 2);
        assert_eq!(tree.diagnostics().duplicate_paths, 2);
    }

    #[test]
    fn file_and_dir_conflict_is_order_independent() {
        for entries in [
            vec![entry("a", 5, false), entry("a/b.txt", 7, false)],
            vec![entry("a/b.txt", 7, false), entry("a", 5, false)],
            vec![entry("a/", 0, true), entry("a", 5, false)],
        ] {
            let tree = ArchiveTree::build(&entries);
            let root = tree.children("");
            assert_eq!(root.len(), 1);
            let a = &root[0];
            assert!(a.is_dir, "navigable either way: {entries:?}");
            assert!(a.file_and_dir_conflict);
            assert_eq!(
                a.index,
                Some(if entries[0].is_dir || entries[0].name.contains('/') {
                    1
                } else {
                    0
                })
            );
            assert_eq!(tree.diagnostics().conflict_paths, 1);
        }
        // Size includes both the file and the folder contents.
        let tree = ArchiveTree::build(&[entry("a", 5, false), entry("a/b.txt", 7, false)]);
        assert_eq!(tree.children("")[0].size, 12);
        assert_eq!(tree.children("a")[0].name, "b.txt");
    }

    #[test]
    fn equivalent_siblings_flagged_case_and_normalization() {
        let entries = vec![
            entry("Readme.md", 1, false),
            entry("README.md", 2, false),
            entry("unique.txt", 3, false),
            // NFC vs NFD spellings of the same name.
            entry("caf\u{e9}.txt", 4, false),
            entry("cafe\u{301}.txt", 5, false),
            entry("sub/Readme.md", 6, false),
        ];
        let tree = ArchiveTree::build(&entries);
        let root = tree.children("");
        assert_eq!(root.len(), 6, "distinct rows, flagged not merged");
        let flagged: Vec<&str> = root
            .iter()
            .filter(|r| r.equivalent_sibling)
            .map(|r| r.name.as_str())
            .collect();
        assert_eq!(flagged.len(), 4, "{flagged:?}");
        assert!(
            !root
                .iter()
                .find(|r| r.name == "unique.txt")
                .unwrap()
                .equivalent_sibling
        );
        // Same name in a different folder is not a sibling clash.
        let sub = tree.children("sub");
        assert!(!sub[0].equivalent_sibling);
        assert_eq!(tree.diagnostics().equivalent_groups, 2);
    }

    #[test]
    fn hostile_sizes_saturate_with_overflow_flag() {
        let entries = vec![
            entry("dir/a", u64::MAX - 1, false),
            entry("dir/b", 100, false),
            entry("small", 1, false),
        ];
        let tree = ArchiveTree::build(&entries);
        let root = tree.children("");
        let dir = root.iter().find(|r| r.name == "dir").unwrap();
        assert_eq!(dir.size, u64::MAX);
        assert!(dir.size_overflow);
        let small = root.iter().find(|r| r.name == "small").unwrap();
        assert!(!small.size_overflow);
    }

    #[test]
    fn encryption_and_mtime_aggregate_from_subtree() {
        let mut secret = entry("docs/secret.txt", 10, false);
        secret.encrypted = true;
        secret.modified_unix = Some(1_800_000_000);
        let mut old = entry("docs/plain.txt", 5, false);
        old.modified_unix = Some(1_600_000_000);
        let tree = ArchiveTree::build(&[secret, old, entry("top.txt", 1, false)]);
        let root = tree.children("");
        let docs = root.iter().find(|r| r.name == "docs").unwrap();
        assert!(docs.encrypted);
        assert_eq!(docs.modified_unix, Some(1_800_000_000));
        assert!(!root.iter().find(|r| r.name == "top.txt").unwrap().encrypted);
    }

    #[test]
    fn symlink_row_uses_effective_entry() {
        let mut link = entry("link", 4, false);
        link.mode = Some(0o120777);
        let tree = ArchiveTree::build(&[link, entry("link", 9, false)]);
        let root = tree.children("");
        assert!(!root[0].is_symlink, "last duplicate is a plain file");
        assert_eq!(root[0].size, 9);
    }

    #[test]
    fn depth_and_node_budgets_skip_with_reasons_and_no_leaks() {
        let deep = format!("{}/leaf.txt", vec!["d"; 300].join("/"));
        let tree = ArchiveTree::build(&[entry(&deep, 1, false), entry("ok.txt", 1, false)]);
        assert_eq!(tree.diagnostics().skipped, vec![(0, UnsafeReason::TooDeep)]);
        assert_eq!(tree.children("").len(), 1);

        let limits = BrowseLimits {
            max_depth: 256,
            max_nodes: 4, // root + 3
        };
        let entries = vec![
            entry("a/b/c.txt", 1, false),
            entry("x/y/z.txt", 1, false),
            entry("a/other.txt", 1, false),
        ];
        let tree = ArchiveTree::build_with_limits(&entries, limits);
        assert_eq!(
            tree.diagnostics().skipped,
            vec![(1, UnsafeReason::NodeBudget), (2, UnsafeReason::NodeBudget)]
        );
        let root = tree.children("");
        assert_eq!(root.len(), 1, "no leaked implicit x/ folder");
        assert_eq!(root[0].name, "a");
        assert_eq!(tree.children("a")[0].name, "b");
    }

    #[test]
    fn search_is_bounded_sorted_and_case_insensitive() {
        let entries = vec![
            entry("Docs/Report.PDF", 1, false),
            entry("docs/report-notes.txt", 1, false),
            entry("img/report.png", 1, false),
            entry("other.bin", 1, false),
        ];
        let tree = ArchiveTree::build(&entries);
        let hits = tree.search("REPORT", 10);
        let paths: Vec<&str> = hits.iter().map(|r| r.full.as_str()).collect();
        assert_eq!(
            paths,
            ["Docs/Report.PDF", "docs/report-notes.txt", "img/report.png"]
        );
        assert_eq!(tree.search("report", 2).len(), 2);
        assert!(tree.search("  ", 10).is_empty());
        assert!(tree.search("report", 0).is_empty());
        assert!(tree.search("missing", 10).is_empty());
    }

    #[test]
    fn chief1241b_search_ranks_and_reports_truncation() {
        let entries = vec![
            entry("z/report", 1, false),
            entry("a/report-final.txt", 1, false),
            entry("b/final-report.txt", 1, false),
            entry("report/notes.txt", 1, false),
            entry("deep/nested/report.txt", 1, false),
            entry("../report-evil.txt", 1, false),
        ];
        let tree = ArchiveTree::build(&entries);
        let report = tree.search_report("REPORT", 3);
        // Exact names first (the implicit report/ folder is
        // shallower than z/report), then name prefixes; total
        // counts every indexed match including the parent-only
        // one, never the skipped unsafe entry.
        let paths: Vec<&str> = report.hits.iter().map(|h| h.row.full.as_str()).collect();
        assert_eq!(paths, ["report", "z/report", "a/report-final.txt"]);
        assert_eq!(report.hits[0].kind, SearchMatchKind::ExactName);
        assert_eq!(report.hits[2].kind, SearchMatchKind::NamePrefix);
        assert_eq!(report.total, 6);
        assert!(report.truncated());
        let all = tree.search_report("report", 100);
        assert_eq!(all.hits[4].kind, SearchMatchKind::NameSubstring);
        assert_eq!(all.hits[5].kind, SearchMatchKind::PathSubstring);
        assert_eq!(all.hits[5].row.full, "report/notes.txt");
        assert!(!all.truncated());
        // Zero limit returns no hits but keeps the honest total.
        let none = tree.search_report("report", 0);
        assert!(none.hits.is_empty());
        assert_eq!(none.total, 6);
        assert!(none.truncated());
    }

    #[test]
    fn chief1241b_search_terms_are_anded() {
        let entries = vec![
            entry("docs/2026-report.pdf", 1, false),
            entry("docs/2025-report.pdf", 1, false),
            entry("img/2026.png", 1, false),
        ];
        let tree = ArchiveTree::build(&entries);
        let report = tree.search_report("  report   2026 ", 10);
        assert_eq!(report.total, 1);
        assert_eq!(report.hits[0].row.full, "docs/2026-report.pdf");
        assert_eq!(tree.search_report("report missing", 10).total, 0);
        assert_eq!(tree.search_report("", 10).total, 0);
    }

    #[test]
    fn sort_is_deterministic_with_case_ties() {
        let entries = vec![
            entry("b.txt", 1, false),
            entry("A.txt", 1, false),
            entry("a.txt", 1, false),
            entry("B.txt", 1, false),
            entry("z/", 0, true),
        ];
        let tree = ArchiveTree::build(&entries);
        let names: Vec<String> = tree.children("").into_iter().map(|r| r.name).collect();
        assert_eq!(names, ["z", "A.txt", "a.txt", "B.txt", "b.txt"]);
    }

    #[test]
    fn large_flat_listing_indexes_once() {
        // 50k siblings: the old row builder was quadratic here.
        let entries: Vec<ArchiveEntry> = (0..50_000)
            .map(|i| entry(&format!("dir/file-{i:05}.txt"), i as u64, false))
            .collect();
        let tree = ArchiveTree::build(&entries);
        let root = tree.children("");
        assert_eq!(root.len(), 1);
        assert_eq!(root[0].count, 50_000);
        assert_eq!(root[0].size, (0..50_000u64).sum::<u64>());
        let files = tree.children("dir");
        assert_eq!(files.len(), 50_000);
        assert_eq!(files[0].name, "file-00000.txt");
        assert_eq!(files[49_999].name, "file-49999.txt");
        assert_eq!(tree.search("file-49999", 5).len(), 1);
    }

    #[test]
    fn breadcrumbs_and_parent() {
        assert_eq!(breadcrumbs(""), [""]);
        assert_eq!(breadcrumbs("a/b/c"), ["", "a", "a/b", "a/b/c"]);
        assert_eq!(parent_dir(""), None);
        assert_eq!(parent_dir("a").as_deref(), Some(""));
        assert_eq!(parent_dir("a/b").as_deref(), Some("a"));
    }

    #[test]
    fn empty_and_root_only_listings() {
        let tree = ArchiveTree::build(&[]);
        assert!(tree.children("").is_empty());
        assert_eq!(tree.diagnostics().unsafe_count(), 0);
        let tree = ArchiveTree::build(&[entry("/", 0, true), entry("./", 0, true)]);
        assert!(tree.children("").is_empty());
        assert_eq!(tree.diagnostics().unsafe_count(), 2);
    }
}
