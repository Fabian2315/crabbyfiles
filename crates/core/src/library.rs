//! Library: tags/ratings/comments, collections, session, recents/favorites,
//! folder compare/sync planning, and auto-organize rules.
//!
//! Persistence is our own TOML-ish sidecar format (std only, no crates):
//! a line-based format with `[[section]]` headers, `key = value` pairs,
//! quoted strings with backslash escapes, integers, booleans, and arrays
//! of quoted strings. It is human-editable and diff-friendly, like the
//! plain-text settings power users love in XYplorer/Directory Opus.
//!
//! ```text
//! # crabby-library v1
//! [[item]]
//! path = "/home/user/photo.jpg"
//! tags = ["family", "2026"]
//! rating = 5
//! color = "red"
//! comment = "Best one"
//! updated = 1765584000
//!
//! [[collection]]
//! name = "Big PDFs"
//! query = "ext:pdf size:>10mb"
//! roots = ["/home/user/Documents"]
//!
//! [[recent]]
//! path = "/home/user/Documents"
//!
//! [[favorite]]
//! path = "/home/user/Projects"
//! ```

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use crate::entry::{format_date_utc, now_unix, SortKey};
use crate::grouping::{CollapsedGroups, GroupKey, SortSpec};
use crate::search::SearchIndex;
use crate::sha256::hash_file;

// ---------------------------------------------------------------------------
// Small TOML-ish value codec (shared by library + session formats)
// ---------------------------------------------------------------------------

/// Escape a string for the sidecar format.
pub fn quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{{{:x}}}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Parse a quoted string produced by [`quote`]. Returns `None` on malformed
/// input (unterminated, bad escape, trailing garbage).
pub fn unquote(text: &str) -> Option<String> {
    let text = text.trim();
    let mut chars = text.chars();
    if chars.next()? != '"' {
        return None;
    }
    let mut out = String::new();
    loop {
        match chars.next()? {
            '"' => {
                return if chars.as_str().trim().is_empty() {
                    Some(out)
                } else {
                    None
                }
            }
            '\\' => match chars.next()? {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                'u' => {
                    if chars.next()? != '{' {
                        return None;
                    }
                    let mut hex = String::new();
                    loop {
                        match chars.next()? {
                            '}' => break,
                            c if c.is_ascii_hexdigit() && hex.len() < 6 => hex.push(c),
                            _ => return None,
                        }
                    }
                    let code = u32::from_str_radix(&hex, 16).ok()?;
                    out.push(char::from_u32(code)?);
                }
                _ => return None,
            },
            c => out.push(c),
        }
    }
}

fn quote_array(values: &[String]) -> String {
    let inner: Vec<String> = values.iter().map(|v| quote(v)).collect();
    format!("[{}]", inner.join(", "))
}

/// Parse `["a", "b"]` (array of quoted strings).
pub fn unquote_array(text: &str) -> Option<Vec<String>> {
    let text = text.trim();
    let inner = text.strip_prefix('[')?.strip_suffix(']')?.trim();
    if inner.is_empty() {
        return Some(Vec::new());
    }
    let mut out = Vec::new();
    let mut rest = inner;
    loop {
        rest = rest.trim_start();
        if !rest.starts_with('"') {
            return None;
        }
        // Find the closing quote, honoring escapes.
        let bytes = rest.as_bytes();
        let mut i = 1;
        let mut closed = None;
        while i < bytes.len() {
            match bytes[i] {
                b'\\' => i += 2,
                b'"' => {
                    closed = Some(i);
                    break;
                }
                _ => i += 1,
            }
        }
        let end = closed?;
        out.push(unquote(&rest[..=end])?);
        rest = rest[end + 1..].trim_start();
        if rest.is_empty() {
            return Some(out);
        }
        rest = rest.strip_prefix(',')?;
        if rest.trim().is_empty() {
            return Some(out); // trailing comma tolerated
        }
    }
}

/// One parsed `[[section]]` block: header name + ordered key/value pairs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Section {
    pub name: String,
    pub pairs: Vec<(String, String)>,
}

impl Section {
    pub fn get(&self, key: &str) -> Option<&str> {
        // Last occurrence wins, matching how a hand-edited file
        // is read top-to-bottom (and FolderViewStore's
        // duplicate-section rule): an appended correction line
        // must override the stale value above it, not be
        // silently ignored.
        self.pairs
            .iter()
            .rev()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }
    pub fn get_string(&self, key: &str) -> Option<String> {
        self.get(key).and_then(unquote)
    }
    pub fn get_int(&self, key: &str) -> Option<i64> {
        self.get(key)?.trim().parse().ok()
    }
    pub fn get_bool(&self, key: &str) -> Option<bool> {
        match self.get(key)?.trim() {
            "true" => Some(true),
            "false" => Some(false),
            _ => None,
        }
    }
    pub fn get_array(&self, key: &str) -> Option<Vec<String>> {
        self.get(key).and_then(unquote_array)
    }
}

/// Parse the sidecar format into sections. Unknown keys are preserved in
/// `pairs`; malformed lines are skipped rather than failing the whole file
/// (a hand-edited sidecar should never brick the library). A leading
/// `[section]` (single bracket) is also accepted.
pub fn parse_sections(text: &str) -> Vec<Section> {
    // A UTF-8 BOM (Windows Notepad's default save) must not
    // swallow the first header/comment line.
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut sections: Vec<Section> = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(name) = line
            .strip_prefix("[[")
            .and_then(|s| s.strip_suffix("]]"))
            .or_else(|| line.strip_prefix('[').and_then(|s| s.strip_suffix(']')))
        {
            sections.push(Section {
                name: name.trim().to_string(),
                pairs: Vec::new(),
            });
            continue;
        }
        if let Some((key, value)) = line.split_once('=') {
            if sections.is_empty() {
                sections.push(Section {
                    name: String::new(),
                    pairs: Vec::new(),
                });
            }
            if let Some(section) = sections.last_mut() {
                section
                    .pairs
                    .push((key.trim().to_string(), value.trim().to_string()));
            }
        }
        // Lines without '=' are ignored (tolerant parser).
    }
    sections
}

static WRITE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Atomic replace: unique sibling temp file (two Explorer
/// windows saving at once must not share one temp name), bytes
/// flushed to disk before the rename, temp removed on failure,
/// and the parent directory synced on Unix so the rename itself
/// survives a crash. A crash can leave the old file or the new
/// file, never a truncated one.
fn write_atomic(path: &Path, contents: &str) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    // Exclusive create with retry: a pre-planted file/symlink
    // at a guessed temp name must never be written through,
    // and owner-only on Unix (sidecars can hold paths/tokens).
    let mut tmp = PathBuf::new();
    let mut created = None;
    for _ in 0..16 {
        let seq = WRITE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0);
        tmp = path.with_extension(format!("tmp-crabby-{}-{seq}-{nanos}", std::process::id()));
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&tmp) {
            Ok(file) => {
                created = Some(file);
                break;
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    let mut file = match created {
        Some(file) => file,
        None => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "could not create a unique temp file",
            ))
        }
    };
    let result = (|| -> io::Result<()> {
        file.write_all(contents.as_bytes())?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, path)?;
        #[cfg(unix)]
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                if let Ok(dir) = fs::File::open(parent) {
                    let _ = dir.sync_all();
                }
            }
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

/// Largest sidecar/session file read back. Beyond this the file
/// is treated as corrupt (a hand-edited or runaway file must not
/// be loaded whole into memory at startup).
pub const MAX_SIDECAR_BYTES: u64 = 16 * 1024 * 1024;

/// Preserve an unreadable/oversized sidecar beside the original
/// before defaults are used and a later save overwrites it.
/// Copies (never moves) to `<name>.corrupt-backup`, or a unique
/// sibling when that already exists. Best-effort.
pub fn preserve_unreadable(path: &Path) {
    if fs::symlink_metadata(path).is_err() {
        return;
    }
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "sidecar".into());
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let first = parent.join(format!("{name}.corrupt-backup"));
    let dest = if fs::symlink_metadata(&first).is_err() {
        first
    } else {
        let seq = WRITE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        parent.join(format!(
            "{name}.corrupt-backup-{}-{seq}",
            std::process::id()
        ))
    };
    // Bounded, exclusive copy: preserving must not duplicate a
    // runaway multi-GB file, nor write through a planted link.
    let Ok(mut input) = fs::File::open(path) else {
        return;
    };
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    if let Ok(mut output) = opts.open(&dest) {
        use std::io::Read;
        let _ = io::copy(
            &mut std::io::Read::by_ref(&mut input).take(MAX_SIDECAR_BYTES * 4),
            &mut output,
        );
    }
}

/// Read a sidecar with the size cap; on any non-NotFound failure
/// the original is preserved first (see [`preserve_unreadable`]).
fn read_sidecar(path: &Path) -> io::Result<String> {
    match fs::metadata(path) {
        Ok(meta) if meta.len() > MAX_SIDECAR_BYTES => {
            preserve_unreadable(path);
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "sidecar {} is {} bytes (cap {MAX_SIDECAR_BYTES}); preserved as .corrupt-backup",
                    path.display(),
                    meta.len()
                ),
            ));
        }
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(e),
        Err(e) => {
            preserve_unreadable(path);
            return Err(e);
        }
    }
    // Bounded read: the length check above is not a guarantee
    // against a file growing (or a special file reporting 0).
    let read = (|| -> io::Result<String> {
        use std::io::Read;
        let mut bytes = Vec::new();
        fs::File::open(path)?
            .take(MAX_SIDECAR_BYTES + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_SIDECAR_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("sidecar {} exceeds cap {MAX_SIDECAR_BYTES}", path.display()),
            ));
        }
        String::from_utf8(bytes).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    })();
    match read {
        Ok(text) => Ok(text),
        Err(e) => {
            if e.kind() != io::ErrorKind::NotFound {
                preserve_unreadable(path);
            }
            Err(e)
        }
    }
}

// ---------------------------------------------------------------------------
// Tags / ratings / comments
// ---------------------------------------------------------------------------

/// Per-path user metadata: tags, star rating, color label, comment.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ItemMeta {
    pub tags: Vec<String>,
    /// 0 = unrated, 1..=5 stars.
    pub rating: u8,
    /// Color label name (e.g. "red"), Finder-style.
    pub color: Option<String>,
    pub comment: String,
    pub updated_unix: i64,
}

impl ItemMeta {
    pub fn is_empty(&self) -> bool {
        self.tags.is_empty() && self.rating == 0 && self.color.is_none() && self.comment.is_empty()
    }
    fn touch(&mut self) {
        self.updated_unix = now_unix();
    }
}

/// A saved search presented as a virtual folder (collection / smart folder).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Collection {
    pub name: String,
    /// Everything-style query, see [`crate::search`].
    pub query: String,
    /// Roots indexed when the collection is evaluated.
    pub roots: Vec<PathBuf>,
}

impl Collection {
    pub fn new(name: impl Into<String>, query: impl Into<String>, roots: Vec<PathBuf>) -> Self {
        Collection {
            name: name.into(),
            query: query.into(),
            roots,
        }
    }

    /// Evaluate against an already-built index (fast path for the UI, which
    /// keeps one index of the user's folders).
    pub fn evaluate_in(&self, index: &SearchIndex) -> Vec<PathBuf> {
        index
            .search(&self.query)
            .into_iter()
            .filter(|e| self.roots.is_empty() || self.roots.iter().any(|r| e.path.starts_with(r)))
            .map(|e| e.path.clone())
            .collect()
    }

    /// Build a fresh index over the roots and evaluate.
    pub fn evaluate(&self) -> Vec<PathBuf> {
        let mut index = SearchIndex::new();
        for root in &self.roots {
            index.add_tree(root);
        }
        self.evaluate_in(&index)
    }
}

/// Recent locations, most recent first, de-duplicated, capped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recents {
    pub items: Vec<PathBuf>,
    pub capacity: usize,
}

impl Default for Recents {
    fn default() -> Self {
        Recents {
            items: Vec::new(),
            capacity: 50,
        }
    }
}

impl Recents {
    pub fn push(&mut self, path: PathBuf) {
        self.items.retain(|p| p != &path);
        self.items.insert(0, path);
        self.items.truncate(self.capacity.max(1));
    }
    pub fn remove(&mut self, path: &Path) {
        self.items.retain(|p| p != path);
    }
    pub fn clear(&mut self) {
        self.items.clear();
    }
}

/// Pinned favorites, user-ordered.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Favorites {
    pub items: Vec<PathBuf>,
}

impl Favorites {
    pub fn add(&mut self, path: PathBuf) -> bool {
        if self.items.contains(&path) {
            return false;
        }
        self.items.push(path);
        true
    }
    pub fn remove(&mut self, path: &Path) -> bool {
        let before = self.items.len();
        self.items.retain(|p| p != path);
        self.items.len() != before
    }
    /// Returns true if now pinned.
    pub fn toggle(&mut self, path: PathBuf) -> bool {
        if self.items.contains(&path) {
            self.remove(&path);
            false
        } else {
            self.add(path);
            true
        }
    }
    pub fn contains(&self, path: &Path) -> bool {
        self.items.iter().any(|p| p == path)
    }
    /// Move the favorite at `from` to index `to` (clamped). False if invalid.
    pub fn reorder(&mut self, from: usize, to: usize) -> bool {
        if from >= self.items.len() {
            return false;
        }
        let item = self.items.remove(from);
        let to = to.min(self.items.len());
        self.items.insert(to, item);
        true
    }
}

/// The whole library sidecar: item metadata + collections + recents +
/// favorites, persisted as one human-editable file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LibraryStore {
    pub items: BTreeMap<PathBuf, ItemMeta>,
    pub collections: Vec<Collection>,
    pub recents: Recents,
    pub favorites: Favorites,
}

impl LibraryStore {
    pub fn new() -> Self {
        Self::default()
    }

    // -- item metadata ------------------------------------------------------

    pub fn meta(&self, path: &Path) -> Option<&ItemMeta> {
        self.items.get(path)
    }

    fn meta_mut(&mut self, path: &Path) -> &mut ItemMeta {
        self.items.entry(path.to_path_buf()).or_default()
    }

    /// Replace tags (trimmed, de-duplicated case-insensitively, empties dropped).
    pub fn set_tags(&mut self, path: &Path, tags: &[&str]) {
        let mut clean: Vec<String> = Vec::new();
        for tag in tags {
            let tag = tag.trim();
            if !tag.is_empty() && !clean.iter().any(|t| t.eq_ignore_ascii_case(tag)) {
                clean.push(tag.to_string());
            }
        }
        let meta = self.meta_mut(path);
        meta.tags = clean;
        meta.touch();
        self.prune_empty(path);
    }

    pub fn add_tag(&mut self, path: &Path, tag: &str) {
        let tag = tag.trim();
        if tag.is_empty() {
            return;
        }
        let meta = self.meta_mut(path);
        if !meta.tags.iter().any(|t| t.eq_ignore_ascii_case(tag)) {
            meta.tags.push(tag.to_string());
        }
        meta.touch();
    }

    pub fn remove_tag(&mut self, path: &Path, tag: &str) {
        if let Some(meta) = self.items.get_mut(path) {
            meta.tags.retain(|t| !t.eq_ignore_ascii_case(tag.trim()));
            meta.touch();
        }
        self.prune_empty(path);
    }

    /// Set star rating, clamped to 0..=5 (0 clears).
    pub fn set_rating(&mut self, path: &Path, rating: u8) {
        let meta = self.meta_mut(path);
        meta.rating = rating.min(5);
        meta.touch();
        self.prune_empty(path);
    }

    pub fn set_color(&mut self, path: &Path, color: Option<&str>) {
        let meta = self.meta_mut(path);
        meta.color = color
            .map(|c| c.trim().to_string())
            .filter(|c| !c.is_empty());
        meta.touch();
        self.prune_empty(path);
    }

    pub fn set_comment(&mut self, path: &Path, comment: &str) {
        let meta = self.meta_mut(path);
        meta.comment = comment.to_string();
        meta.touch();
        self.prune_empty(path);
    }

    fn prune_empty(&mut self, path: &Path) {
        if self.items.get(path).map(|m| m.is_empty()).unwrap_or(false) {
            self.items.remove(path);
        }
    }

    /// Paths carrying `tag` (case-insensitive), sorted.
    pub fn query_by_tag(&self, tag: &str) -> Vec<PathBuf> {
        self.items
            .iter()
            .filter(|(_, m)| m.tags.iter().any(|t| t.eq_ignore_ascii_case(tag.trim())))
            .map(|(p, _)| p.clone())
            .collect()
    }

    /// Paths with rating >= `min_rating` (and rated at all), best first.
    pub fn query_by_rating(&self, min_rating: u8) -> Vec<PathBuf> {
        let mut hits: Vec<(&PathBuf, u8)> = self
            .items
            .iter()
            .filter(|(_, m)| m.rating >= min_rating.max(1))
            .map(|(p, m)| (p, m.rating))
            .collect();
        hits.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
        hits.into_iter().map(|(p, _)| p.clone()).collect()
    }

    /// All tags with use counts, most used first.
    pub fn all_tags(&self) -> Vec<(String, usize)> {
        let mut counts: BTreeMap<String, usize> = BTreeMap::new();
        for meta in self.items.values() {
            for tag in &meta.tags {
                *counts.entry(tag.clone()).or_insert(0) += 1;
            }
        }
        let mut tags: Vec<(String, usize)> = counts.into_iter().collect();
        tags.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        tags
    }

    /// Drop metadata for paths that no longer exist. Returns count removed.
    pub fn prune_missing(&mut self) -> usize {
        let before = self.items.len();
        self.items.retain(|p, _| p.exists());
        self.recents.items.retain(|p| p.exists());
        self.favorites.items.retain(|p| p.exists());
        before - self.items.len()
    }

    /// Follow a rename/move so metadata, recents and favorites stay attached.
    pub fn rename_path(&mut self, old: &Path, new: &Path) {
        if let Some(meta) = self.items.remove(old) {
            self.items.insert(new.to_path_buf(), meta);
        }
        for list in [&mut self.recents.items, &mut self.favorites.items] {
            for entry in list.iter_mut() {
                if entry == old {
                    *entry = new.to_path_buf();
                }
            }
        }
    }

    // -- collections ----------------------------------------------------------

    /// Insert or replace (by name) a collection.
    pub fn upsert_collection(&mut self, collection: Collection) {
        if let Some(existing) = self
            .collections
            .iter_mut()
            .find(|c| c.name == collection.name)
        {
            *existing = collection;
        } else {
            self.collections.push(collection);
        }
    }

    pub fn remove_collection(&mut self, name: &str) -> bool {
        let before = self.collections.len();
        self.collections.retain(|c| c.name != name);
        self.collections.len() != before
    }

    pub fn collection(&self, name: &str) -> Option<&Collection> {
        self.collections.iter().find(|c| c.name == name)
    }

    /// Rename the collection at `index`. Refuses (false, nothing
    /// changed) on an out-of-range index, an empty/whitespace
    /// name, or a name another collection already carries
    /// (case-insensitive: sidebar rows must stay unambiguous).
    /// Renaming to its own name (any case) is allowed.
    pub fn rename_collection(&mut self, index: usize, new_name: &str) -> bool {
        let new_name = new_name.trim();
        if new_name.is_empty() || index >= self.collections.len() {
            return false;
        }
        if self
            .collections
            .iter()
            .enumerate()
            .any(|(i, c)| i != index && c.name.eq_ignore_ascii_case(new_name))
        {
            return false;
        }
        self.collections[index].name = new_name.to_string();
        true
    }

    /// Replace the query (and optionally roots) of the
    /// collection at `index`. Empty queries refuse: a saved
    /// search with no query would match the whole index.
    pub fn update_collection(
        &mut self,
        index: usize,
        query: &str,
        roots: Option<Vec<PathBuf>>,
    ) -> bool {
        let query = query.trim();
        if query.is_empty() || index >= self.collections.len() {
            return false;
        }
        self.collections[index].query = query.to_string();
        if let Some(roots) = roots {
            self.collections[index].roots = roots;
        }
        true
    }

    /// Duplicate the collection at `index` directly below it,
    /// named `"<name> copy"`, then `"<name> copy 2"`, ... until
    /// unique. Returns the new index.
    pub fn duplicate_collection(&mut self, index: usize) -> Option<usize> {
        let source = self.collections.get(index)?.clone();
        let mut name = format!("{} copy", source.name);
        let mut n = 2usize;
        while self
            .collections
            .iter()
            .any(|c| c.name.eq_ignore_ascii_case(&name))
        {
            name = format!("{} copy {n}", source.name);
            n += 1;
        }
        let mut copy = source;
        copy.name = name;
        self.collections.insert(index + 1, copy);
        Some(index + 1)
    }

    /// Move the collection at `index` one step (`delta` -1/+1)
    /// in sidebar order. Returns the new index, or `None` at
    /// the edge / out of range (nothing changed).
    pub fn move_collection(&mut self, index: usize, delta: isize) -> Option<usize> {
        if index >= self.collections.len() {
            return None;
        }
        let target = index.checked_add_signed(delta)?;
        if target >= self.collections.len() {
            return None;
        }
        self.collections.swap(index, target);
        Some(target)
    }

    /// Remove the collection at `index`, returning it so the
    /// caller can report/undo. Name-based removal stays for
    /// the sidebar shortcut.
    pub fn remove_collection_at(&mut self, index: usize) -> Option<Collection> {
        if index >= self.collections.len() {
            return None;
        }
        Some(self.collections.remove(index))
    }

    // -- persistence ----------------------------------------------------------

    pub fn serialize(&self) -> String {
        let mut out = String::from("# crabby-library v1\n");
        for (path, meta) in &self.items {
            out.push_str("\n[[item]]\n");
            out.push_str(&format!("path = {}\n", quote(&path.to_string_lossy())));
            if !meta.tags.is_empty() {
                out.push_str(&format!("tags = {}\n", quote_array(&meta.tags)));
            }
            if meta.rating > 0 {
                out.push_str(&format!("rating = {}\n", meta.rating));
            }
            if let Some(color) = &meta.color {
                out.push_str(&format!("color = {}\n", quote(color)));
            }
            if !meta.comment.is_empty() {
                out.push_str(&format!("comment = {}\n", quote(&meta.comment)));
            }
            out.push_str(&format!("updated = {}\n", meta.updated_unix));
        }
        for collection in &self.collections {
            out.push_str("\n[[collection]]\n");
            out.push_str(&format!("name = {}\n", quote(&collection.name)));
            out.push_str(&format!("query = {}\n", quote(&collection.query)));
            let roots: Vec<String> = collection
                .roots
                .iter()
                .map(|r| r.to_string_lossy().into_owned())
                .collect();
            out.push_str(&format!("roots = {}\n", quote_array(&roots)));
        }
        for recent in &self.recents.items {
            out.push_str("\n[[recent]]\n");
            out.push_str(&format!("path = {}\n", quote(&recent.to_string_lossy())));
        }
        for favorite in &self.favorites.items {
            out.push_str("\n[[favorite]]\n");
            out.push_str(&format!("path = {}\n", quote(&favorite.to_string_lossy())));
        }
        out
    }

    /// Parse a sidecar. Tolerant: malformed entries are skipped.
    pub fn parse(text: &str) -> LibraryStore {
        let mut store = LibraryStore::new();
        for section in parse_sections(text) {
            match section.name.as_str() {
                "item" => {
                    if let Some(path) = section.get_string("path") {
                        let meta = ItemMeta {
                            tags: section.get_array("tags").unwrap_or_default(),
                            rating: section
                                .get_int("rating")
                                .map(|r| r.clamp(0, 5) as u8)
                                .unwrap_or(0),
                            color: section.get_string("color"),
                            comment: section.get_string("comment").unwrap_or_default(),
                            updated_unix: section.get_int("updated").unwrap_or(0),
                        };
                        if !meta.is_empty() {
                            store.items.insert(PathBuf::from(path), meta);
                        }
                    }
                }
                "collection" => {
                    if let (Some(name), Some(query)) =
                        (section.get_string("name"), section.get_string("query"))
                    {
                        let roots = section
                            .get_array("roots")
                            .unwrap_or_default()
                            .into_iter()
                            .map(PathBuf::from)
                            .collect();
                        store.upsert_collection(Collection { name, query, roots });
                    }
                }
                "recent" => {
                    if let Some(path) = section.get_string("path") {
                        let path = PathBuf::from(path);
                        if !store.recents.items.contains(&path) {
                            store.recents.items.push(path);
                        }
                    }
                }
                "favorite" => {
                    if let Some(path) = section.get_string("path") {
                        store.favorites.add(PathBuf::from(path));
                    }
                }
                _ => {}
            }
        }
        store.recents.items.truncate(store.recents.capacity.max(1));
        store
    }

    /// Load from `path`; a missing file yields an empty store.
    pub fn load(path: &Path) -> io::Result<LibraryStore> {
        match read_sidecar(path) {
            Ok(text) => Ok(LibraryStore::parse(&text)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(LibraryStore::new()),
            Err(e) => Err(e),
        }
    }

    /// Atomically save to `path` (temp file + rename).
    pub fn save(&self, path: &Path) -> io::Result<()> {
        write_atomic(path, &self.serialize())
    }
}

// ---------------------------------------------------------------------------
// Session save / restore
// ---------------------------------------------------------------------------

/// How a pane shows its listing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ViewMode {
    #[default]
    Details,
    List,
    Grid,
    Columns,
    Gallery,
}

impl ViewMode {
    pub fn as_str(self) -> &'static str {
        match self {
            ViewMode::Details => "details",
            ViewMode::List => "list",
            ViewMode::Grid => "grid",
            ViewMode::Columns => "columns",
            ViewMode::Gallery => "gallery",
        }
    }
    pub fn from_str(s: &str) -> Option<ViewMode> {
        match s.to_ascii_lowercase().as_str() {
            "details" => Some(ViewMode::Details),
            "list" => Some(ViewMode::List),
            "grid" | "icons" => Some(ViewMode::Grid),
            "columns" => Some(ViewMode::Columns),
            "gallery" => Some(ViewMode::Gallery),
            _ => None,
        }
    }
}

fn sort_key_str(key: SortKey) -> &'static str {
    match key {
        SortKey::Name => "name",
        SortKey::Type => "type",
        SortKey::Size => "size",
        SortKey::Modified => "modified",
        SortKey::Extension => "extension",
    }
}

/// Per-tab listing arrangement persisted with the session:
/// sort/group/view for the tab's folder, plus the tab's own
/// scroll offset and selection. Sort/group also live in the
/// per-folder store; the tab copy is what lets a restored tab
/// reopen exactly as it was left even if the folder store was
/// reset, and scroll/selection exist nowhere else.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TabViewState {
    pub sort_spec: SortSpec,
    pub group_key: GroupKey,
    pub collapsed_groups: CollapsedGroups,
    pub mode: ViewMode,
    pub show_hidden: bool,
    /// Vertical scroll offset in pixels (clamped on normalize;
    /// the app re-clamps against the actual listing height).
    pub scroll_px: u32,
    /// Selected entry paths, most-recently-recorded order kept,
    /// deduped and capped on normalize.
    pub selected: Vec<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TabState {
    pub path: PathBuf,
    pub pinned: bool,
    /// Locked tabs refuse close (single and bulk) and open
    /// navigation in a new tab instead of leaving the locked
    /// folder (XYplorer-style). Pinning is ordering only;
    /// locking is protection.
    pub locked: bool,
    pub title: Option<String>,
    /// Back/forward navigation history; `history[hist_idx]` is the
    /// current folder. Restored so Back works after a relaunch.
    pub history: Vec<PathBuf>,
    pub hist_idx: usize,
    pub view_state: TabViewState,
}

/// Most history entries kept per tab, live and in the session.
pub const SESSION_HISTORY_CAP: usize = 50;
/// Most recently-closed tabs kept for Ctrl+Shift+T reopen.
pub const SESSION_CLOSED_CAP: usize = 10;
/// Most open tabs restored from a session file. The live tab
/// strip allows more; a session claiming thousands is corrupt
/// or hostile, and restoring it is a startup hang.
pub const SESSION_MAX_TABS: usize = 64;
/// Most selected paths persisted per tab.
pub const SESSION_TAB_SELECTION_CAP: usize = 256;
/// Longest path (bytes) accepted from a session file. Generous
/// for Windows extended-length paths, far below sidecar abuse.
pub const SESSION_PATH_MAX_BYTES: usize = 8192;
/// Current session format version written by `Session::serialize`.
/// v2 adds locked tabs + per-tab view state; v1 readers ignore
/// the unknown keys and still restore tabs/history/pins.
pub const SESSION_FORMAT_VERSION: u32 = 2;

fn session_path_usable(path: &Path) -> bool {
    !path.as_os_str().is_empty() && path.as_os_str().len() <= SESSION_PATH_MAX_BYTES
}

/// Strip control and bidi/format characters from a restored tab
/// title (a session file is untrusted input; a title must not
/// be able to spoof its neighbours in the tab strip).
fn clean_tab_title(title: &str) -> Option<String> {
    let cleaned: String = title
        .chars()
        .filter(|c| {
            !c.is_control()
                && !matches!(
                    c,
                    '\u{200b}'..='\u{200f}'
                        | '\u{202a}'..='\u{202e}'
                        | '\u{2060}'..='\u{2064}'
                        | '\u{2066}'..='\u{2069}'
                        | '\u{feff}'
                )
        })
        .take(200)
        .collect();
    let cleaned = cleaned.trim().to_string();
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

/// Push a navigation onto a back/forward history: navigating to
/// the current folder is a no-op (`false`), navigating after
/// going Back truncates the forward branch, and the history is
/// capped at [`SESSION_HISTORY_CAP`] by dropping the oldest
/// entries. This is the one history model both the live app and
/// session restore use, so the cap cannot drift between them.
pub fn history_navigate(history: &mut Vec<PathBuf>, hist_idx: &mut usize, path: PathBuf) -> bool {
    if history.get(*hist_idx) == Some(&path) {
        return false;
    }
    history.truncate(hist_idx.saturating_add(1).min(history.len()));
    history.push(path);
    if history.len() > SESSION_HISTORY_CAP {
        let drop = history.len() - SESSION_HISTORY_CAP;
        history.drain(..drop);
    }
    *hist_idx = history.len() - 1;
    true
}

/// Step a back/forward history by `delta` (negative = Back).
/// Returns the folder landed on, or `None` at either end (the
/// cursor does not move). Oversized deltas clamp to the ends
/// instead of wrapping.
pub fn history_step(history: &[PathBuf], hist_idx: &mut usize, delta: isize) -> Option<PathBuf> {
    if history.is_empty() {
        return None;
    }
    let cur = (*hist_idx).min(history.len() - 1);
    let next = cur.saturating_add_signed(delta).min(history.len() - 1);
    if next == cur {
        *hist_idx = cur;
        return None;
    }
    *hist_idx = next;
    Some(history[next].clone())
}

impl TabState {
    pub fn new(path: PathBuf) -> Self {
        TabState {
            history: vec![path.clone()],
            hist_idx: 0,
            path,
            pinned: false,
            locked: false,
            title: None,
            view_state: TabViewState::default(),
        }
    }

    pub fn can_back(&self) -> bool {
        self.hist_idx > 0 && !self.history.is_empty()
    }

    pub fn can_forward(&self) -> bool {
        self.hist_idx + 1 < self.history.len()
    }

    /// Navigate this tab, applying branch-truncation/dedupe/cap
    /// rules; `path` stays in sync with the cursor.
    pub fn navigate_to(&mut self, path: PathBuf) -> bool {
        let moved = history_navigate(&mut self.history, &mut self.hist_idx, path);
        if let Some(current) = self.history.get(self.hist_idx) {
            self.path = current.clone();
        }
        moved
    }

    pub fn back(&mut self) -> Option<PathBuf> {
        let landed = history_step(&self.history, &mut self.hist_idx, -1)?;
        self.path = landed.clone();
        Some(landed)
    }

    pub fn forward(&mut self) -> Option<PathBuf> {
        let landed = history_step(&self.history, &mut self.hist_idx, 1)?;
        self.path = landed.clone();
        Some(landed)
    }

    /// Drop history entries (and selections) whose folder no
    /// longer exists, remapping the cursor to the nearest
    /// surviving entry at or before it, else the first
    /// survivor. If nothing survives the tab lands on
    /// `fallback`. Restore must never strand the user in a dead
    /// folder, and Back must skip dead folders rather than
    /// landing on a substituted home folder repeatedly.
    pub fn prune_missing(&mut self, exists: impl Fn(&Path) -> bool, fallback: &Path) {
        let old_idx = self.hist_idx.min(self.history.len().saturating_sub(1));
        let mut kept: Vec<PathBuf> = Vec::new();
        let mut new_idx: Option<usize> = None;
        for (i, entry) in self.history.iter().enumerate() {
            if !exists(entry) {
                continue;
            }
            if kept.last() == Some(entry) {
                // Consecutive duplicate after pruning: the cursor
                // still counts as landing on this entry.
                if i <= old_idx {
                    new_idx = Some(kept.len() - 1);
                }
                continue;
            }
            kept.push(entry.clone());
            if i <= old_idx {
                new_idx = Some(kept.len() - 1);
            }
        }
        if kept.is_empty() {
            kept.push(fallback.to_path_buf());
            new_idx = Some(0);
        }
        self.hist_idx = new_idx.unwrap_or(0);
        self.history = kept;
        self.path = self.history[self.hist_idx].clone();
        self.view_state.selected.retain(|p| exists(p));
    }

    /// Clamp/dedupe history and keep `path` in sync with the
    /// history cursor. Safe on hand-edited or old-format data:
    /// empty/oversized entries are dropped, consecutive
    /// duplicates collapse *with the cursor remapped* (a plain
    /// `dedup` leaves the cursor pointing at the wrong folder
    /// when a duplicate sat before it), and the cap trims a
    /// window around the cursor instead of always the front.
    pub fn normalize(&mut self) {
        let old_idx = self.hist_idx;
        let mut kept: Vec<PathBuf> = Vec::new();
        let mut new_idx: Option<usize> = None;
        for (i, entry) in self.history.iter().enumerate() {
            if !session_path_usable(entry) {
                continue;
            }
            if kept.last() == Some(entry) {
                if i <= old_idx {
                    new_idx = Some(kept.len() - 1);
                }
                continue;
            }
            kept.push(entry.clone());
            if i <= old_idx {
                new_idx = Some(kept.len() - 1);
            }
        }
        if kept.is_empty() {
            // Keep the non-empty-history invariant even for a
            // tab Session::normalize will drop as unusable.
            kept.push(self.path.clone());
            new_idx = Some(0);
        }
        self.history = kept;
        self.hist_idx = new_idx.unwrap_or(0);
        if self.history.len() > SESSION_HISTORY_CAP {
            let keep_from = self
                .hist_idx
                .saturating_sub(SESSION_HISTORY_CAP / 2)
                .min(self.history.len() - SESSION_HISTORY_CAP);
            self.history.drain(..keep_from);
            self.history.truncate(SESSION_HISTORY_CAP);
            self.hist_idx -= keep_from;
        }
        self.hist_idx = self.hist_idx.min(self.history.len() - 1);
        self.path = self.history[self.hist_idx].clone();
        self.title = self.title.as_deref().and_then(clean_tab_title);
        // Selection: usable paths only, deduped, capped.
        let mut selected: Vec<PathBuf> = Vec::new();
        for entry in self.view_state.selected.drain(..) {
            if session_path_usable(&entry) && !selected.contains(&entry) {
                selected.push(entry);
                if selected.len() >= SESSION_TAB_SELECTION_CAP {
                    break;
                }
            }
        }
        self.view_state.selected = selected;
        self.view_state.scroll_px = self.view_state.scroll_px.min(1 << 30);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaneState {
    pub path: PathBuf,
    /// Primary sort level, kept for older session readers; the
    /// full multi-key spec is `sort_spec` (serialized alongside).
    pub sort: SortKey,
    pub ascending: bool,
    /// Full multi-key sort incl. secondary levels + folder
    /// placement. On parse this wins over `sort`/`ascending`;
    /// legacy sessions without it synthesize a single-level spec.
    pub sort_spec: SortSpec,
    /// Group-by key + collapsed groups for this pane's folder.
    pub group_key: GroupKey,
    pub collapsed_groups: CollapsedGroups,
    pub view: ViewMode,
    pub show_hidden: bool,
    pub selected: Option<PathBuf>,
}

impl PaneState {
    pub fn new(path: PathBuf) -> Self {
        PaneState {
            path,
            sort: SortKey::Name,
            ascending: true,
            sort_spec: SortSpec::default(),
            group_key: GroupKey::None,
            collapsed_groups: CollapsedGroups::new(),
            view: ViewMode::Details,
            show_hidden: false,
            selected: None,
        }
    }

    /// Keep the legacy primary fields in sync with `sort_spec`
    /// before serializing, so older builds still restore the
    /// primary level.
    pub fn sync_primary(&mut self) {
        if let Some(first) = self.sort_spec.levels.first() {
            self.sort = first.key;
            self.ascending = first.ascending;
        }
    }
}

// ---------------------------------------------------------------------------
// Per-folder view state (sort spec + group-by + collapsed groups)
// ---------------------------------------------------------------------------

/// The remembered listing arrangement for one folder: full
/// multi-key sort, group-by key, and collapsed groups. Explorer
/// remembers these per folder; the app applies the stored state
/// when a folder is (re)entered and records changes made in it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FolderViewState {
    pub sort_spec: SortSpec,
    pub group_key: GroupKey,
    pub collapsed_groups: CollapsedGroups,
    /// Details columns shown in list view (visibility + widths).
    pub columns: crate::detail_columns::ColumnLayout,
}

impl FolderViewState {
    pub fn is_default(&self) -> bool {
        *self == FolderViewState::default()
    }
}

/// Most folders with remembered view state. Beyond this the
/// least-recently-recorded folders are forgotten, so the sidecar
/// cannot grow without bound over years of browsing.
pub const FOLDER_VIEW_CAP: usize = 512;

/// Per-folder view states, most-recently-recorded last. Persisted
/// as `[[folder_view]]` sections in its own sidecar file.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FolderViewStore {
    entries: Vec<(PathBuf, FolderViewState)>,
}

impl FolderViewStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn get(&self, path: &Path) -> Option<&FolderViewState> {
        self.entries
            .iter()
            .rev()
            .find(|(p, _)| p == path)
            .map(|(_, s)| s)
    }

    /// Record `state` for `path` (most-recent position). A default
    /// state removes the entry instead of storing noise, so
    /// resetting a folder to defaults forgets it.
    pub fn remember(&mut self, path: PathBuf, state: FolderViewState) {
        self.entries.retain(|(p, _)| p != &path);
        if state.is_default() {
            return;
        }
        self.entries.push((path, state));
        if self.entries.len() > FOLDER_VIEW_CAP {
            let drop = self.entries.len() - FOLDER_VIEW_CAP;
            self.entries.drain(..drop);
        }
    }

    pub fn forget(&mut self, path: &Path) {
        self.entries.retain(|(p, _)| p != path);
    }

    pub fn serialize(&self) -> String {
        let mut out = String::from("# crabby-folder-views v1\n");
        for (path, state) in &self.entries {
            out.push_str("\n[[folder_view]]\n");
            out.push_str(&format!("path = {}\n", quote(&path.to_string_lossy())));
            out.push_str(&format!(
                "sort_spec = {}\n",
                quote(&state.sort_spec.serialize())
            ));
            out.push_str(&format!("group_by = {}\n", quote(state.group_key.as_str())));
            let collapsed: Vec<String> = state
                .collapsed_groups
                .ids()
                .map(|s| s.to_string())
                .collect();
            out.push_str(&format!("collapsed = {}\n", quote_array(&collapsed)));
            out.push_str(&format!(
                "columns = {}\n",
                quote(&state.columns.serialize())
            ));
        }
        out
    }

    /// Parse the sidecar; tolerant of malformed sections (skipped),
    /// duplicate paths (last wins), and oversized files (capped).
    pub fn parse(text: &str) -> FolderViewStore {
        let mut store = FolderViewStore::new();
        for section in parse_sections(text) {
            if section.name != "folder_view" {
                continue;
            }
            let Some(path) = section.get_string("path") else {
                continue;
            };
            if path.is_empty() || path.len() > 4096 {
                continue;
            }
            let state = FolderViewState {
                sort_spec: section
                    .get_string("sort_spec")
                    .map(|s| SortSpec::parse(&s))
                    .unwrap_or_default(),
                group_key: section
                    .get_string("group_by")
                    .and_then(|s| GroupKey::from_str(&s))
                    .unwrap_or(GroupKey::None),
                collapsed_groups: section
                    .get_array("collapsed")
                    .map(|ids| CollapsedGroups::parse(&ids.join("\n")))
                    .unwrap_or_default(),
                columns: section
                    .get_string("columns")
                    .map(|c| crate::detail_columns::ColumnLayout::parse(&c))
                    .unwrap_or_default(),
            };
            store.remember(PathBuf::from(path), state);
        }
        store
    }

    pub fn load(path: &Path) -> io::Result<FolderViewStore> {
        match read_sidecar(path) {
            Ok(text) => Ok(FolderViewStore::parse(&text)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(FolderViewStore::new()),
            Err(e) => Err(e),
        }
    }

    pub fn save(&self, path: &Path) -> io::Result<()> {
        write_atomic(path, &self.serialize())
    }
}

/// Restorable window session: tabs, panes (dual-pane), sort/view per pane,
/// theme, and window size.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    pub tabs: Vec<TabState>,
    pub active_tab: usize,
    pub panes: Vec<PaneState>,
    pub active_pane: usize,
    /// Theme name, e.g. "light" / "dark" / "system".
    pub theme: String,
    pub window_size: Option<(u32, u32)>,
    /// Recently closed tabs, oldest first; reopen pops the last.
    pub closed_tabs: Vec<TabState>,
    /// Dual-pane splitter position, permille of the content width
    /// (500 = even split, clamped 250..=750).
    pub dual_split_permille: u16,
}

impl Default for Session {
    fn default() -> Self {
        Session {
            tabs: Vec::new(),
            active_tab: 0,
            panes: Vec::new(),
            active_pane: 0,
            theme: "system".to_string(),
            window_size: None,
            closed_tabs: Vec::new(),
            dual_split_permille: 500,
        }
    }
}

impl Session {
    /// Clamp active indices into range (after restore or tab close).
    pub fn normalize(&mut self) {
        // Tabs/panes/closed tabs with an empty or absurd path
        // are corrupt entries, not folders: drop them (remapping
        // the active index) instead of restoring dead tabs.
        // Duplicate tabs are *not* dropped: two tabs on one
        // folder is a legitimate user state.
        if !self.tabs.is_empty() {
            let active = self.active_tab.min(self.tabs.len() - 1);
            let mut kept: Vec<TabState> = Vec::new();
            let mut new_active = 0;
            for (i, tab) in self.tabs.drain(..).enumerate() {
                if !session_path_usable(&tab.path)
                    && !tab.history.iter().any(|p| session_path_usable(p))
                {
                    continue;
                }
                if i <= active {
                    new_active = kept.len();
                }
                kept.push(tab);
            }
            self.tabs = kept;
            self.active_tab = new_active;
        }
        self.closed_tabs.retain(|tab| {
            session_path_usable(&tab.path) || tab.history.iter().any(|p| session_path_usable(p))
        });
        self.panes.retain(|pane| session_path_usable(&pane.path));
        // Pinned tabs form the leading group (the tab strip's
        // invariant). A hand-edited or old session with pinned
        // tabs scattered through the list is stable-partitioned
        // here, with the active index remapped, so restore
        // order and the saved active tab cannot diverge.
        if !self.tabs.is_empty() {
            let active = self.active_tab.min(self.tabs.len() - 1);
            let order: Vec<usize> = (0..self.tabs.len())
                .filter(|&i| self.tabs[i].pinned)
                .chain((0..self.tabs.len()).filter(|&i| !self.tabs[i].pinned))
                .collect();
            self.active_tab = order.iter().position(|&i| i == active).unwrap_or(0);
            let mut tabs: Vec<Option<TabState>> = self.tabs.drain(..).map(Some).collect();
            self.tabs = order
                .into_iter()
                .map(|i| tabs[i].take().expect("permutation"))
                .collect();
        }
        // Caps for hand-edited/corrupt sessions: restoring
        // thousands of tabs or a 100000px window is a hang, not a
        // session. Keep the active tab when trimming.
        if self.tabs.len() > SESSION_MAX_TABS {
            let active = self.active_tab.min(self.tabs.len() - 1);
            let keep_from = active
                .saturating_sub(SESSION_MAX_TABS / 2)
                .min(self.tabs.len() - SESSION_MAX_TABS);
            self.tabs.drain(..keep_from);
            self.tabs.truncate(SESSION_MAX_TABS);
            self.active_tab = active - keep_from;
        }
        self.panes.truncate(2);
        if let Some((w, h)) = self.window_size {
            self.window_size = Some((w.clamp(320, 16384), h.clamp(240, 16384)));
        }
        self.theme = self
            .theme
            .chars()
            .filter(|c| !c.is_control())
            .take(32)
            .collect();
        self.active_tab = self.active_tab.min(self.tabs.len().saturating_sub(1));
        self.active_pane = self.active_pane.min(self.panes.len().saturating_sub(1));
        for tab in self.tabs.iter_mut().chain(self.closed_tabs.iter_mut()) {
            tab.normalize();
        }
        for pane in self.panes.iter_mut() {
            if pane
                .selected
                .as_ref()
                .is_some_and(|p| !session_path_usable(p))
            {
                pane.selected = None;
            }
        }
        if self.closed_tabs.len() > SESSION_CLOSED_CAP {
            let drop = self.closed_tabs.len() - SESSION_CLOSED_CAP;
            self.closed_tabs.drain(..drop);
        }
        self.dual_split_permille = self.dual_split_permille.clamp(250, 750);
    }

    /// Record a closed tab for reopen (Ctrl+Shift+T). Closing
    /// the same tab state twice in a row records it once, and
    /// only the closed stack is touched (no whole-session
    /// renormalization side effects on open tabs).
    pub fn push_closed(&mut self, mut tab: TabState) {
        tab.normalize();
        if self.closed_tabs.last() == Some(&tab) {
            return;
        }
        self.closed_tabs.push(tab);
        if self.closed_tabs.len() > SESSION_CLOSED_CAP {
            let drop = self.closed_tabs.len() - SESSION_CLOSED_CAP;
            self.closed_tabs.drain(..drop);
        }
    }

    /// Pop the most recently closed tab, if any.
    pub fn pop_closed(&mut self) -> Option<TabState> {
        self.closed_tabs.pop()
    }

    pub fn serialize(&self) -> String {
        // Serialize the normalized form: what lands on disk is
        // always within caps, pinned-first, cursor-synced, so a
        // corrupt in-memory state cannot write a session file
        // that restores differently than it was saved.
        let mut normalized = self.clone();
        normalized.normalize();
        let this = &normalized;
        let mut out = format!("# crabby-session v{SESSION_FORMAT_VERSION}\n\n[session]\n");
        out.push_str(&format!("theme = {}\n", quote(&this.theme)));
        out.push_str(&format!("active_tab = {}\n", this.active_tab));
        out.push_str(&format!("active_pane = {}\n", this.active_pane));
        if let Some((w, h)) = this.window_size {
            out.push_str(&format!("window_width = {w}\nwindow_height = {h}\n"));
        }
        out.push_str(&format!(
            "dual_split_permille = {}\n",
            this.dual_split_permille
        ));
        let write_tab = |out: &mut String, header: &str, tab: &TabState| {
            out.push_str(header);
            out.push_str(&format!("path = {}\n", quote(&tab.path.to_string_lossy())));
            out.push_str(&format!("pinned = {}\n", tab.pinned));
            if tab.locked {
                out.push_str("locked = true\n");
            }
            if let Some(title) = &tab.title {
                out.push_str(&format!("title = {}\n", quote(title)));
            }
            let history: Vec<String> = tab
                .history
                .iter()
                .map(|p| p.to_string_lossy().into_owned())
                .collect();
            out.push_str(&format!("history = {}\n", quote_array(&history)));
            out.push_str(&format!("hist_idx = {}\n", tab.hist_idx));
            // Per-tab view state only when non-default, so a
            // plain session stays small and v1 readers see the
            // same file shape they always did.
            let view = &tab.view_state;
            if *view != TabViewState::default() {
                out.push_str(&format!(
                    "sort_spec = {}\n",
                    quote(&view.sort_spec.serialize())
                ));
                out.push_str(&format!("group_by = {}\n", quote(view.group_key.as_str())));
                let collapsed: Vec<String> =
                    view.collapsed_groups.ids().map(|s| s.to_string()).collect();
                out.push_str(&format!("collapsed = {}\n", quote_array(&collapsed)));
                out.push_str(&format!("view = {}\n", quote(view.mode.as_str())));
                out.push_str(&format!("show_hidden = {}\n", view.show_hidden));
                out.push_str(&format!("scroll_px = {}\n", view.scroll_px));
                let selected: Vec<String> = view
                    .selected
                    .iter()
                    .map(|p| p.to_string_lossy().into_owned())
                    .collect();
                out.push_str(&format!("selected = {}\n", quote_array(&selected)));
            }
        };
        for tab in &this.tabs {
            write_tab(&mut out, "\n[[tab]]\n", tab);
        }
        for tab in &this.closed_tabs {
            write_tab(&mut out, "\n[[closed_tab]]\n", tab);
        }
        for pane in &this.panes {
            out.push_str("\n[[pane]]\n");
            out.push_str(&format!("path = {}\n", quote(&pane.path.to_string_lossy())));
            out.push_str(&format!("sort = {}\n", quote(sort_key_str(pane.sort))));
            out.push_str(&format!("ascending = {}\n", pane.ascending));
            out.push_str(&format!(
                "sort_spec = {}\n",
                quote(&pane.sort_spec.serialize())
            ));
            out.push_str(&format!("group_by = {}\n", quote(pane.group_key.as_str())));
            let collapsed: Vec<String> =
                pane.collapsed_groups.ids().map(|s| s.to_string()).collect();
            out.push_str(&format!("collapsed = {}\n", quote_array(&collapsed)));
            out.push_str(&format!("view = {}\n", quote(pane.view.as_str())));
            out.push_str(&format!("show_hidden = {}\n", pane.show_hidden));
            if let Some(selected) = &pane.selected {
                out.push_str(&format!(
                    "selected = {}\n",
                    quote(&selected.to_string_lossy())
                ));
            }
        }
        out
    }

    /// Format version declared by a session text's header
    /// (`# crabby-session vN`), if present. Absent means a
    /// pre-versioning or hand-written file, read as v1 shape.
    pub fn declared_version(text: &str) -> Option<u32> {
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        for line in text.lines().take(8) {
            let line = line.trim();
            if let Some(rest) = line.strip_prefix("# crabby-session v") {
                return rest
                    .trim()
                    .split_whitespace()
                    .next()
                    .and_then(|v| v.parse().ok());
            }
            if !line.is_empty() && !line.starts_with('#') {
                break;
            }
        }
        None
    }

    /// Parse a session; tolerant of malformed entries, indices
    /// normalized. A truncated tail (crash mid-write is already
    /// prevented by atomic save, but hand edits and disk damage
    /// happen) loses only the incomplete section: earlier tabs
    /// still restore. A newer-than-known format version is read
    /// best-effort by known keys — unknown sections/keys are
    /// ignored, never guessed at — and callers can check
    /// [`Session::declared_version`] to warn. Collection is
    /// bounded during parse, not only in `normalize`, so a
    /// hostile file cannot build unbounded vectors first.
    pub fn parse(text: &str) -> Session {
        // Collect somewhat past the restore caps so normalize
        // can keep the window around the active tab / most
        // recent closed tabs instead of blindly the first ones.
        const PARSE_TAB_CAP: usize = 512;
        const PARSE_HISTORY_CAP: usize = 512;
        let mut session = Session::default();
        let (mut width, mut height) = (None, None);
        for section in parse_sections(text) {
            match section.name.as_str() {
                "session" | "" => {
                    if let Some(theme) = section.get_string("theme") {
                        session.theme = theme;
                    }
                    if let Some(v) = section.get_int("active_tab") {
                        session.active_tab = v.max(0) as usize;
                    }
                    if let Some(v) = section.get_int("active_pane") {
                        session.active_pane = v.max(0) as usize;
                    }
                    width = section.get_int("window_width").map(|v| v.max(0) as u32);
                    height = section.get_int("window_height").map(|v| v.max(0) as u32);
                    if let Some(v) = section.get_int("dual_split_permille") {
                        session.dual_split_permille = v.clamp(0, 1000) as u16;
                    }
                }
                "tab" | "closed_tab" => {
                    let is_closed = section.name == "closed_tab";
                    if is_closed {
                        if session.closed_tabs.len() >= PARSE_TAB_CAP {
                            // Keep the most recent closed tabs.
                            session.closed_tabs.drain(..PARSE_TAB_CAP / 2);
                        }
                    } else if session.tabs.len() >= PARSE_TAB_CAP {
                        continue;
                    }
                    if let Some(path) = section.get_string("path") {
                        let path = PathBuf::from(path);
                        let mut history: Vec<PathBuf> = section
                            .get_array("history")
                            .map(|items| items.into_iter().map(PathBuf::from).collect())
                            .filter(|h: &Vec<PathBuf>| !h.is_empty())
                            .unwrap_or_else(|| vec![path.clone()]);
                        let mut hist_idx = section
                            .get_int("hist_idx")
                            .map(|v| v.max(0) as usize)
                            .unwrap_or_else(|| history.len() - 1);
                        if history.len() > PARSE_HISTORY_CAP {
                            // Window around the cursor, remapped.
                            let cursor = hist_idx.min(history.len() - 1);
                            let keep_from = cursor
                                .saturating_sub(PARSE_HISTORY_CAP / 2)
                                .min(history.len() - PARSE_HISTORY_CAP);
                            history.drain(..keep_from);
                            history.truncate(PARSE_HISTORY_CAP);
                            hist_idx = cursor - keep_from;
                        }
                        let tab = TabState {
                            hist_idx,
                            history,
                            path,
                            pinned: section.get_bool("pinned").unwrap_or(false),
                            locked: section.get_bool("locked").unwrap_or(false),
                            title: section.get_string("title"),
                            view_state: TabViewState {
                                sort_spec: section
                                    .get_string("sort_spec")
                                    .map(|s| SortSpec::parse(&s))
                                    .unwrap_or_default(),
                                group_key: section
                                    .get_string("group_by")
                                    .and_then(|s| GroupKey::from_str(&s))
                                    .unwrap_or(GroupKey::None),
                                collapsed_groups: section
                                    .get_array("collapsed")
                                    .map(|ids| CollapsedGroups::parse(&ids.join("\n")))
                                    .unwrap_or_default(),
                                mode: section
                                    .get_string("view")
                                    .and_then(|s| ViewMode::from_str(&s))
                                    .unwrap_or_default(),
                                show_hidden: section.get_bool("show_hidden").unwrap_or(false),
                                scroll_px: section
                                    .get_int("scroll_px")
                                    .map(|v| v.clamp(0, 1 << 30) as u32)
                                    .unwrap_or(0),
                                selected: section
                                    .get_array("selected")
                                    .map(|items| {
                                        items
                                            .into_iter()
                                            .take(SESSION_TAB_SELECTION_CAP * 2)
                                            .map(PathBuf::from)
                                            .collect()
                                    })
                                    .unwrap_or_default(),
                            },
                        };
                        if is_closed {
                            session.closed_tabs.push(tab);
                        } else {
                            session.tabs.push(tab);
                        }
                    }
                }
                "pane" => {
                    if session.panes.len() >= 8 {
                        continue;
                    }
                    if let Some(path) = section.get_string("path") {
                        let sort = section
                            .get_string("sort")
                            .and_then(|s| SortKey::from_str(&s))
                            .unwrap_or(SortKey::Name);
                        let ascending = section.get_bool("ascending").unwrap_or(true);
                        // Full spec wins; legacy sessions (primary
                        // only) synthesize a single-level spec.
                        let sort_spec = section
                            .get_string("sort_spec")
                            .map(|s| SortSpec::parse(&s))
                            .unwrap_or_else(|| SortSpec::single(sort, ascending));
                        let mut pane = PaneState {
                            path: PathBuf::from(path),
                            sort,
                            ascending,
                            sort_spec,
                            group_key: section
                                .get_string("group_by")
                                .and_then(|s| GroupKey::from_str(&s))
                                .unwrap_or(GroupKey::None),
                            collapsed_groups: section
                                .get_array("collapsed")
                                .map(|ids| CollapsedGroups::parse(&ids.join("\n")))
                                .unwrap_or_default(),
                            view: section
                                .get_string("view")
                                .and_then(|s| ViewMode::from_str(&s))
                                .unwrap_or_default(),
                            show_hidden: section.get_bool("show_hidden").unwrap_or(false),
                            selected: section.get_string("selected").map(PathBuf::from),
                        };
                        pane.sync_primary();
                        session.panes.push(pane);
                    }
                }
                _ => {}
            }
        }
        if let (Some(w), Some(h)) = (width, height) {
            if w > 0 && h > 0 {
                session.window_size = Some((w, h));
            }
        }
        session.normalize();
        session
    }

    pub fn load(path: &Path) -> io::Result<Session> {
        match read_sidecar(path) {
            Ok(text) => Ok(Session::parse(&text)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Session::default()),
            Err(e) => Err(e),
        }
    }

    pub fn save(&self, path: &Path) -> io::Result<()> {
        write_atomic(path, &self.serialize())
    }
}

// ---------------------------------------------------------------------------
// Folder compare / sync plan
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompareOptions {
    /// Compare SHA-256 content hashes. When true, equal hashes mean "same"
    /// even if mtimes differ, and different hashes mean "changed" even if
    /// size and mtime match.
    pub hash: bool,
    /// mtime differences within this many seconds count as same (FAT/exFAT
    /// 2-second granularity, cross-filesystem copies). Ignored with `hash`
    /// except as a fast path.
    pub mtime_tolerance_secs: i64,
}

impl Default for CompareOptions {
    fn default() -> Self {
        CompareOptions {
            hash: false,
            mtime_tolerance_secs: 2,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiffKind {
    OnlyLeft,
    OnlyRight,
    Changed,
    Same,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffEntry {
    /// Path relative to both roots.
    pub rel_path: PathBuf,
    pub kind: DiffKind,
    pub is_dir: bool,
    pub left_size: Option<u64>,
    pub right_size: Option<u64>,
    pub left_modified: Option<i64>,
    pub right_modified: Option<i64>,
}

struct TreeEntry {
    is_dir: bool,
    size: u64,
    modified: i64,
}

fn walk_tree(root: &Path) -> BTreeMap<PathBuf, TreeEntry> {
    let mut out = BTreeMap::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let read = match fs::read_dir(&dir) {
            Ok(r) => r,
            Err(_) => continue,
        };
        for item in read.flatten() {
            let path = item.path();
            let meta = match item.metadata() {
                Ok(m) => m,
                Err(_) => continue,
            };
            let is_dir = meta.is_dir() && !meta.file_type().is_symlink();
            if let Ok(rel) = path.strip_prefix(root) {
                out.insert(
                    rel.to_path_buf(),
                    TreeEntry {
                        is_dir,
                        size: if is_dir { 0 } else { meta.len() },
                        modified: meta
                            .modified()
                            .ok()
                            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                            .map(|d| d.as_secs() as i64)
                            .unwrap_or(0),
                    },
                );
            }
            if is_dir {
                stack.push(path);
            }
        }
    }
    out
}

/// Diff two folder trees recursively. Results sorted by relative path and
/// include `Same` entries (filter them out for a changes-only view).
pub fn compare_trees(left: &Path, right: &Path, options: CompareOptions) -> Vec<DiffEntry> {
    let left_tree = walk_tree(left);
    let right_tree = walk_tree(right);
    let mut rels: Vec<&PathBuf> = left_tree.keys().chain(right_tree.keys()).collect();
    rels.sort();
    rels.dedup();

    let mut diff = Vec::new();
    for rel in rels {
        let l = left_tree.get(rel);
        let r = right_tree.get(rel);
        let kind = match (l, r) {
            (Some(_), None) => DiffKind::OnlyLeft,
            (None, Some(_)) => DiffKind::OnlyRight,
            (Some(l), Some(r)) => {
                if l.is_dir != r.is_dir {
                    DiffKind::Changed
                } else if l.is_dir {
                    DiffKind::Same
                } else if l.size != r.size {
                    DiffKind::Changed
                } else if options.hash {
                    match (hash_file(&left.join(rel)), hash_file(&right.join(rel))) {
                        (Ok(a), Ok(b)) if a == b => DiffKind::Same,
                        (Ok(_), Ok(_)) => DiffKind::Changed,
                        // Unreadable: fall back to mtime comparison.
                        _ => mtime_kind(l, r, options.mtime_tolerance_secs),
                    }
                } else {
                    mtime_kind(l, r, options.mtime_tolerance_secs)
                }
            }
            (None, None) => unreachable!(),
        };
        diff.push(DiffEntry {
            rel_path: rel.clone(),
            kind,
            is_dir: l
                .map(|e| e.is_dir)
                .unwrap_or_else(|| r.map(|e| e.is_dir).unwrap_or(false)),
            left_size: l.map(|e| e.size),
            right_size: r.map(|e| e.size),
            left_modified: l.map(|e| e.modified),
            right_modified: r.map(|e| e.modified),
        });
    }
    diff
}

fn mtime_kind(l: &TreeEntry, r: &TreeEntry, tolerance: i64) -> DiffKind {
    if (l.modified - r.modified).abs() <= tolerance.max(0) {
        DiffKind::Same
    } else {
        DiffKind::Changed
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncDirection {
    /// Make right match left.
    LeftToRight,
    /// Make left match right.
    RightToLeft,
    /// Copy one-sided files both ways; changed files become conflicts.
    Bidirectional,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncActionKind {
    Copy,
    Delete,
    /// Both sides changed differently; needs a human (or newer-wins) call.
    Conflict,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncAction {
    pub kind: SyncActionKind,
    pub rel_path: PathBuf,
    /// Source for Copy; the file to remove for Delete; left file for Conflict.
    pub from: PathBuf,
    /// Destination for Copy; right file for Conflict; same as `from` for Delete.
    pub to: PathBuf,
    pub is_dir: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SyncPlan {
    pub actions: Vec<SyncAction>,
}

impl SyncPlan {
    pub fn copies(&self) -> usize {
        self.actions
            .iter()
            .filter(|a| a.kind == SyncActionKind::Copy)
            .count()
    }
    pub fn deletes(&self) -> usize {
        self.actions
            .iter()
            .filter(|a| a.kind == SyncActionKind::Delete)
            .count()
    }
    pub fn conflicts(&self) -> usize {
        self.actions
            .iter()
            .filter(|a| a.kind == SyncActionKind::Conflict)
            .count()
    }

    /// Execute the plan. Conflicts are skipped. Returns actions performed.
    /// Directory copies create the directory; file copies create parents.
    /// Deletes run deepest-first so folders empty out before removal.
    pub fn execute(&self) -> io::Result<usize> {
        let mut done = 0;
        for action in self
            .actions
            .iter()
            .filter(|a| a.kind == SyncActionKind::Copy)
        {
            if action.is_dir {
                fs::create_dir_all(&action.to)?;
            } else {
                if let Some(parent) = action.to.parent() {
                    fs::create_dir_all(parent)?;
                }
                fs::copy(&action.from, &action.to)?;
            }
            done += 1;
        }
        let mut deletes: Vec<&SyncAction> = self
            .actions
            .iter()
            .filter(|a| a.kind == SyncActionKind::Delete)
            .collect();
        deletes.sort_by_key(|a| std::cmp::Reverse(a.rel_path.components().count()));
        for action in deletes {
            if action.is_dir {
                let _ = fs::remove_dir(&action.from);
            } else {
                fs::remove_file(&action.from)?;
            }
            done += 1;
        }
        Ok(done)
    }
}

/// Build a sync plan from a diff. `delete_extras` mirrors deletions in
/// one-way modes (ignored for Bidirectional, which never deletes).
pub fn plan_sync(
    diff: &[DiffEntry],
    left: &Path,
    right: &Path,
    direction: SyncDirection,
    delete_extras: bool,
) -> SyncPlan {
    let mut actions = Vec::new();
    fn copy(
        actions: &mut Vec<SyncAction>,
        rel: &Path,
        from_root: &Path,
        to_root: &Path,
        is_dir: bool,
    ) {
        actions.push(SyncAction {
            kind: SyncActionKind::Copy,
            rel_path: rel.to_path_buf(),
            from: from_root.join(rel),
            to: to_root.join(rel),
            is_dir,
        });
    }
    fn delete(actions: &mut Vec<SyncAction>, rel: &Path, root: &Path, is_dir: bool) {
        actions.push(SyncAction {
            kind: SyncActionKind::Delete,
            rel_path: rel.to_path_buf(),
            from: root.join(rel),
            to: root.join(rel),
            is_dir,
        });
    }
    for entry in diff {
        let rel = &entry.rel_path;
        match (direction, entry.kind) {
            (_, DiffKind::Same) => {}
            (SyncDirection::LeftToRight, DiffKind::OnlyLeft | DiffKind::Changed) => {
                copy(&mut actions, rel, left, right, entry.is_dir)
            }
            (SyncDirection::LeftToRight, DiffKind::OnlyRight) => {
                if delete_extras {
                    delete(&mut actions, rel, right, entry.is_dir);
                }
            }
            (SyncDirection::RightToLeft, DiffKind::OnlyRight | DiffKind::Changed) => {
                copy(&mut actions, rel, right, left, entry.is_dir)
            }
            (SyncDirection::RightToLeft, DiffKind::OnlyLeft) => {
                if delete_extras {
                    delete(&mut actions, rel, left, entry.is_dir);
                }
            }
            (SyncDirection::Bidirectional, DiffKind::OnlyLeft) => {
                copy(&mut actions, rel, left, right, entry.is_dir)
            }
            (SyncDirection::Bidirectional, DiffKind::OnlyRight) => {
                copy(&mut actions, rel, right, left, entry.is_dir)
            }
            (SyncDirection::Bidirectional, DiffKind::Changed) => {
                if !entry.is_dir {
                    actions.push(SyncAction {
                        kind: SyncActionKind::Conflict,
                        rel_path: rel.clone(),
                        from: left.join(rel),
                        to: right.join(rel),
                        is_dir: false,
                    });
                }
            }
        }
    }
    SyncPlan { actions }
}

// ---------------------------------------------------------------------------
// Auto-organize rules
// ---------------------------------------------------------------------------

/// One auto-organize rule: match by extension / name / age, move into a
/// destination template. First matching rule wins.
///
/// Template placeholders: `{ext}` (lowercase, no dot), `{name}` (full file
/// name), `{stem}`, `{parent}` (containing folder name), and `{year}`,
/// `{month}`, `{day}` from the file's modified date (UTC). The expanded
/// template is a path relative to the organized folder unless absolute;
/// if it does not end with `{name}`/a file name, the file name is appended
/// when the template ends with `/` or has no extension-bearing final part
/// matching the file... simpler: if the template contains `{name}` it is
/// the full destination, otherwise the file name is appended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrganizeRule {
    pub name: String,
    /// Lowercase extensions without dot; empty = any.
    pub extensions: Vec<String>,
    /// Case-insensitive substring of the file name; None = any.
    pub name_contains: Option<String>,
    /// Only files modified at least this many days before `now`.
    pub older_than_days: Option<i64>,
    /// Only files at least this large.
    pub min_size: Option<u64>,
    pub dest_template: String,
}

impl OrganizeRule {
    pub fn new(name: impl Into<String>, dest_template: impl Into<String>) -> Self {
        OrganizeRule {
            name: name.into(),
            extensions: Vec::new(),
            name_contains: None,
            older_than_days: None,
            min_size: None,
            dest_template: dest_template.into(),
        }
    }
    pub fn with_extensions(mut self, exts: &[&str]) -> Self {
        self.extensions = exts
            .iter()
            .map(|e| e.trim_start_matches('.').to_ascii_lowercase())
            .collect();
        self
    }

    pub fn matches(&self, path: &Path, size: u64, modified_unix: i64, now_unix: i64) -> bool {
        if !self.extensions.is_empty() {
            let ext = path
                .extension()
                .map(|e| e.to_string_lossy().to_ascii_lowercase())
                .unwrap_or_default();
            if !self.extensions.contains(&ext) {
                return false;
            }
        }
        if let Some(needle) = &self.name_contains {
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().to_ascii_lowercase())
                .unwrap_or_default();
            if !name.contains(&needle.to_ascii_lowercase()) {
                return false;
            }
        }
        if let Some(days) = self.older_than_days {
            if modified_unix > now_unix - days * 86_400 {
                return false;
            }
        }
        if let Some(min) = self.min_size {
            if size < min {
                return false;
            }
        }
        true
    }

    /// Expand the destination template for one file (relative to `base`
    /// unless the template is absolute).
    pub fn destination(&self, base: &Path, path: &Path, modified_unix: i64) -> PathBuf {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let stem = path
            .file_stem()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let ext = path
            .extension()
            .map(|e| e.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        let parent = path
            .parent()
            .and_then(|p| p.file_name())
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let date = format_date_utc(modified_unix); // YYYY-MM-DD
        let (year, month, day) = (
            date.get(0..4).unwrap_or("1970"),
            date.get(5..7).unwrap_or("01"),
            date.get(8..10).unwrap_or("01"),
        );
        let expanded = self
            .dest_template
            .replace("{year}", year)
            .replace("{month}", month)
            .replace("{day}", day)
            .replace("{ext}", &ext)
            .replace("{stem}", &stem)
            .replace("{parent}", &parent)
            .replace("{name}", &name);
        let dest = PathBuf::from(&expanded);
        let dest = if dest.is_absolute() {
            dest
        } else {
            base.join(dest)
        };
        if self.dest_template.contains("{name}") {
            dest
        } else {
            dest.join(&name)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrganizeMove {
    pub from: PathBuf,
    pub to: PathBuf,
    pub rule: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OrganizePlan {
    pub moves: Vec<OrganizeMove>,
    /// Files no rule matched.
    pub unmatched: Vec<PathBuf>,
}

impl OrganizePlan {
    /// Execute moves, creating destination folders and unique-ifying name
    /// collisions with ` (1)`, ` (2)`, ... Returns moves performed.
    /// Cross-device moves fall back to copy + delete.
    pub fn execute(&self) -> io::Result<usize> {
        let mut done = 0;
        for mv in &self.moves {
            if mv.from == mv.to {
                continue;
            }
            if let Some(parent) = mv.to.parent() {
                fs::create_dir_all(parent)?;
            }
            let dest = unique_path(&mv.to);
            match fs::rename(&mv.from, &dest) {
                Ok(()) => {}
                Err(_) => {
                    fs::copy(&mv.from, &dest)?;
                    fs::remove_file(&mv.from)?;
                }
            }
            done += 1;
        }
        Ok(done)
    }
}

/// `path` if free, else `stem (n).ext` for the smallest free n >= 1.
pub fn unique_path(path: &Path) -> PathBuf {
    if !path.exists() {
        return path.to_path_buf();
    }
    let parent = path.parent().map(|p| p.to_path_buf()).unwrap_or_default();
    let stem = path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let ext = path
        .extension()
        .map(|e| format!(".{}", e.to_string_lossy()))
        .unwrap_or_default();
    for n in 1.. {
        let candidate = parent.join(format!("{stem} ({n}){ext}"));
        if !candidate.exists() {
            return candidate;
        }
    }
    unreachable!()
}

/// Dry-run plan: scan `dir` (top level, or recursive) and match rules.
/// Files already at their destination are left unmatched (no-op moves are
/// not planned). Nothing is moved until [`OrganizePlan::execute`].
pub fn plan_organize(
    dir: &Path,
    rules: &[OrganizeRule],
    recursive: bool,
    now: i64,
) -> OrganizePlan {
    let mut files: Vec<PathBuf> = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(current) = stack.pop() {
        let read = match fs::read_dir(&current) {
            Ok(r) => r,
            Err(_) => continue,
        };
        for item in read.flatten() {
            let path = item.path();
            let meta = match item.metadata() {
                Ok(m) => m,
                Err(_) => continue,
            };
            if meta.is_dir() && !meta.file_type().is_symlink() {
                if recursive {
                    stack.push(path);
                }
            } else if meta.is_file() {
                files.push(path);
            }
        }
    }
    files.sort();

    let mut plan = OrganizePlan::default();
    for path in files {
        let meta = match fs::metadata(&path) {
            Ok(m) => m,
            Err(_) => continue,
        };
        let modified = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let matched = rules
            .iter()
            .find(|rule| rule.matches(&path, meta.len(), modified, now));
        match matched {
            Some(rule) => {
                let dest = rule.destination(dir, &path, modified);
                if dest == path {
                    plan.unmatched.push(path);
                } else {
                    plan.moves.push(OrganizeMove {
                        from: path,
                        to: dest,
                        rule: rule.name.clone(),
                    });
                }
            }
            None => plan.unmatched.push(path),
        }
    }
    plan
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entry::testutil::TempDir;

    #[test]
    fn quote_round_trips() {
        for s in [
            "plain",
            "with \"quotes\" and \\backslash",
            "line\nbreak\ttab",
            "unicode ☃ emoji 🗂",
            "",
            "control\u{1}char",
        ] {
            assert_eq!(unquote(&quote(s)).as_deref(), Some(s), "for {s:?}");
        }
        assert_eq!(unquote("\"unterminated"), None);
        assert_eq!(unquote("\"bad \\q escape\""), None);
        assert_eq!(unquote("no quotes"), None);
        assert_eq!(
            unquote_array("[\"a\", \"b,c\", \"d\\\"e\"]").unwrap(),
            vec!["a", "b,c", "d\"e"]
        );
        assert_eq!(unquote_array("[]").unwrap().len(), 0);
        assert_eq!(unquote_array("[unquoted]"), None);
    }

    #[test]
    fn tags_ratings_comments_and_queries() {
        let mut store = LibraryStore::new();
        let a = PathBuf::from("/x/photo.jpg");
        let b = PathBuf::from("/x/report.pdf");
        let c = PathBuf::from("/x/photo2.jpg");
        store.set_tags(&a, &["Family", "2026", "family", "  "]);
        store.add_tag(&b, "work");
        store.add_tag(&c, "family");
        store.set_rating(&a, 5);
        store.set_rating(&b, 3);
        store.set_rating(&c, 9); // clamped to 5
        store.set_color(&a, Some("red"));
        store.set_comment(&b, "Q4 \"final\" draft\nreally");

        assert_eq!(store.meta(&a).unwrap().tags, vec!["Family", "2026"]);
        assert_eq!(store.meta(&c).unwrap().rating, 5);
        assert_eq!(store.query_by_tag("FAMILY"), vec![a.clone(), c.clone()]);
        assert_eq!(store.query_by_rating(4), vec![a.clone(), c.clone()]);
        assert_eq!(store.query_by_rating(1).len(), 3);
        assert_eq!(store.all_tags().len(), 4);
        assert!(store.all_tags().iter().all(|(_, n)| *n == 1));

        store.remove_tag(&a, "2026");
        assert_eq!(store.meta(&a).unwrap().tags, vec!["Family"]);
        // Clearing everything prunes the entry.
        store.set_tags(&b, &[]);
        store.set_rating(&b, 0);
        store.set_comment(&b, "");
        assert!(store.meta(&b).is_none());
    }

    #[test]
    fn library_persistence_round_trip() {
        let dir = TempDir::new("library");
        let mut store = LibraryStore::new();
        let weird = dir.path().join("sp ace \"quoted\".txt");
        store.set_tags(&weird, &["alpha", "beta"]);
        store.set_rating(&weird, 4);
        store.set_color(&weird, Some("blue"));
        store.set_comment(&weird, "multi\nline ☃");
        store.upsert_collection(Collection::new(
            "Big PDFs",
            "ext:pdf size:>10mb",
            vec![dir.path().to_path_buf()],
        ));
        store.recents.push(dir.path().join("one"));
        store.recents.push(dir.path().join("two"));
        store.recents.push(dir.path().join("one")); // dedup, back to front
        store.favorites.add(dir.path().join("pinned"));
        assert!(!store.favorites.add(dir.path().join("pinned")));

        let file = dir.path().join("library.toml");
        store.save(&file).unwrap();
        let loaded = LibraryStore::load(&file).unwrap();
        assert_eq!(loaded, store);
        assert_eq!(loaded.recents.items[0], dir.path().join("one"));
        assert_eq!(LibraryStore::parse(&store.serialize()), store);

        // Missing file -> empty store, not an error.
        assert_eq!(
            LibraryStore::load(&dir.path().join("nope.toml")).unwrap(),
            LibraryStore::new()
        );
        // Garbage is tolerated.
        let junk = LibraryStore::parse("not a file\n[[item]]\npath = 42\nrating = x\n");
        assert!(junk.items.is_empty());
    }

    #[test]
    fn rename_and_prune_follow_files() {
        let dir = TempDir::new("library-rename");
        let old = dir.write("old.txt", b"hi");
        let new = dir.path().join("new.txt");
        let mut store = LibraryStore::new();
        store.set_rating(&old, 5);
        store.recents.push(old.clone());
        store.favorites.add(old.clone());
        fs::rename(&old, &new).unwrap();
        store.rename_path(&old, &new);
        assert_eq!(store.meta(&new).unwrap().rating, 5);
        assert_eq!(store.recents.items, vec![new.clone()]);
        assert!(store.favorites.contains(&new));

        store.set_rating(&dir.path().join("ghost.txt"), 1);
        assert_eq!(store.prune_missing(), 1);
        assert!(store.meta(&new).is_some());
    }

    #[test]
    fn collection_evaluates_via_search_index() {
        let dir = TempDir::new("collection");
        dir.write("docs/report.pdf", b"%PDF");
        dir.write("docs/notes.txt", b"hi");
        dir.write("pics/photo.jpg", b"jpg");
        let pdfs = Collection::new("PDFs", "ext:pdf", vec![dir.path().to_path_buf()]);
        assert_eq!(pdfs.evaluate(), vec![dir.path().join("docs/report.pdf")]);

        let mut index = SearchIndex::new();
        index.add_tree(dir.path());
        let photos = Collection::new("Photos", "photo", vec![dir.path().join("pics")]);
        assert_eq!(
            photos.evaluate_in(&index),
            vec![dir.path().join("pics/photo.jpg")]
        );
        // Root filter excludes matches outside the roots.
        let wrong_root = Collection::new("Nope", "report", vec![dir.path().join("pics")]);
        assert!(wrong_root.evaluate_in(&index).is_empty());

        // Saved searches may use content: phrases.
        dir.write("docs/plan.md", b"the launch checklist for spring\n");
        let launch = Collection::new(
            "Launch",
            "content:\"launch checklist\"",
            vec![dir.path().to_path_buf()],
        );
        assert_eq!(launch.evaluate(), vec![dir.path().join("docs/plan.md")]);
    }

    #[test]
    fn recents_and_favorites_behavior() {
        let mut recents = Recents {
            items: Vec::new(),
            capacity: 3,
        };
        for name in ["a", "b", "c", "d"] {
            recents.push(PathBuf::from(name));
        }
        assert_eq!(
            recents.items,
            vec![PathBuf::from("d"), PathBuf::from("c"), PathBuf::from("b")]
        );
        recents.push(PathBuf::from("c"));
        assert_eq!(recents.items[0], PathBuf::from("c"));
        assert_eq!(recents.items.len(), 3);

        let mut favs = Favorites::default();
        assert!(favs.toggle(PathBuf::from("/a")));
        assert!(favs.toggle(PathBuf::from("/b")));
        assert!(!favs.toggle(PathBuf::from("/a")));
        assert_eq!(favs.items, vec![PathBuf::from("/b")]);
        favs.add(PathBuf::from("/c"));
        favs.add(PathBuf::from("/d"));
        assert!(favs.reorder(2, 0));
        assert_eq!(
            favs.items,
            vec![
                PathBuf::from("/d"),
                PathBuf::from("/b"),
                PathBuf::from("/c")
            ]
        );
        assert!(!favs.reorder(9, 0));
    }

    #[test]
    fn session_round_trip() {
        let dir = TempDir::new("session");
        let session = Session {
            tabs: vec![
                TabState {
                    pinned: true,
                    title: Some("Home".into()),
                    ..TabState::new(PathBuf::from("/home/user"))
                },
                TabState::new(PathBuf::from("/home/user/Downloads")),
            ],
            active_tab: 1,
            panes: vec![
                PaneState {
                    path: PathBuf::from("/home/user"),
                    sort: SortKey::Modified,
                    ascending: false,
                    sort_spec: SortSpec::parse("modified:desc,size:desc,name:asc,folders=last"),
                    group_key: GroupKey::Extension,
                    collapsed_groups: CollapsedGroups::parse("ext:txt\nfolders"),
                    view: ViewMode::Grid,
                    show_hidden: true,
                    selected: Some(PathBuf::from("/home/user/file.txt")),
                },
                PaneState::new(PathBuf::from("/mnt/data")),
            ],
            active_pane: 1,
            theme: "dark".into(),
            window_size: Some((1440, 900)),
            closed_tabs: vec![TabState::new(PathBuf::from("/home/user/Pictures"))],
            dual_split_permille: 625,
        };
        assert_eq!(Session::parse(&session.serialize()), session);
        let file = dir.path().join("session.toml");
        session.save(&file).unwrap();
        assert_eq!(Session::load(&file).unwrap(), session);

        // Out-of-range indices normalize; junk tolerated.
        let mut broken = Session::parse("[[tab]]\npath = \"/x\"\n[session]\nactive_tab = 99\n");
        broken.normalize();
        assert_eq!(broken.active_tab, 0);
        assert_eq!(Session::parse("garbage"), Session::default());
    }

    #[test]
    fn session_legacy_pane_synthesizes_sort_spec() {
        // Pre-Leap-6 session: primary sort only, no group keys.
        let legacy = "# crabby-session v1\n\n[[pane]]\npath = \"/home/user\"\n\
                      sort = \"size\"\nascending = false\nview = \"grid\"\n";
        let session = Session::parse(legacy);
        let pane = &session.panes[0];
        assert_eq!(pane.sort_spec, SortSpec::single(SortKey::Size, false));
        assert_eq!(pane.group_key, GroupKey::None);
        assert!(pane.collapsed_groups.is_empty());
        // Re-serializing upgrades the file without losing the pane.
        let upgraded = Session::parse(&session.serialize());
        assert_eq!(upgraded.panes[0].sort_spec, pane.sort_spec);
    }

    #[test]
    fn folder_view_store_round_trip_cap_and_forget() {
        let dir = TempDir::new("folder-views");
        let mut store = FolderViewStore::new();
        let downloads = PathBuf::from("/home/user/Downloads");
        let mut columns = crate::detail_columns::ColumnLayout::default();
        columns.toggle(crate::detail_columns::DetailColumn::Tags);
        columns.set_width(crate::detail_columns::DetailColumn::Size, 140);
        let state = FolderViewState {
            sort_spec: SortSpec::parse("modified:desc,name:asc"),
            group_key: GroupKey::Modified,
            collapsed_groups: CollapsedGroups::parse("long-ago\nlast-year"),
            columns,
        };
        store.remember(downloads.clone(), state.clone());
        // Default state is never stored; remembering it forgets.
        store.remember(PathBuf::from("/home/user"), FolderViewState::default());
        assert_eq!(store.len(), 1);
        assert_eq!(store.get(&downloads), Some(&state));
        assert_eq!(FolderViewStore::parse(&store.serialize()), store);
        let file = dir.path().join("folder-views.toml");
        store.save(&file).unwrap();
        assert_eq!(FolderViewStore::load(&file).unwrap(), store);
        assert_eq!(
            FolderViewStore::load(&dir.path().join("nope.toml")).unwrap(),
            FolderViewStore::new()
        );
        store.remember(downloads.clone(), FolderViewState::default());
        assert!(store.is_empty());
        // Corrupt sections are skipped, duplicates last-wins.
        let junk = FolderViewStore::parse(
            "junk\n[[folder_view]]\npath = 42\n[[folder_view]]\n\
             path = \"/a\"\ngroup_by = \"bogus\"\n[[folder_view]]\n\
             path = \"/a\"\ngroup_by = \"size\"\ncollapsed = [\"tiny\"]\n",
        );
        assert_eq!(junk.len(), 1);
        assert_eq!(junk.get(Path::new("/a")).unwrap().group_key, GroupKey::Size);
        // Cap: oldest folders are forgotten past FOLDER_VIEW_CAP.
        let mut big = FolderViewStore::new();
        for i in 0..FOLDER_VIEW_CAP + 5 {
            big.remember(
                PathBuf::from(format!("/f/{i}")),
                FolderViewState {
                    group_key: GroupKey::Name,
                    ..Default::default()
                },
            );
        }
        assert_eq!(big.len(), FOLDER_VIEW_CAP);
        assert!(big.get(Path::new("/f/0")).is_none());
        assert!(big
            .get(&PathBuf::from(format!("/f/{}", FOLDER_VIEW_CAP + 4)))
            .is_some());
    }

    #[test]
    fn session_history_closed_tabs_and_old_format() {
        // Old v1 file without history/closed/split still parses.
        let old = Session::parse("[[tab]]\npath = \"/home/user\"\npinned = true\n");
        assert_eq!(old.tabs[0].history, [PathBuf::from("/home/user")]);
        assert_eq!(old.tabs[0].hist_idx, 0);
        assert!(old.closed_tabs.is_empty());
        assert_eq!(old.dual_split_permille, 500);

        let mut tab = TabState::new(PathBuf::from("/a"));
        tab.history = vec![
            PathBuf::from("/a"),
            PathBuf::from("/a/b"),
            PathBuf::from("/a/b"),
            PathBuf::from("/a/b/c"),
        ];
        tab.hist_idx = 1;
        let mut session = Session {
            tabs: vec![tab],
            dual_split_permille: 9999,
            ..Default::default()
        };
        for i in 0..(SESSION_CLOSED_CAP + 3) {
            session.push_closed(TabState::new(PathBuf::from(format!("/closed{i}"))));
        }
        session.normalize();
        // Consecutive duplicates collapsed, cursor/path in sync.
        assert_eq!(session.tabs[0].history.len(), 3);
        assert_eq!(session.tabs[0].path, PathBuf::from("/a/b"));
        assert_eq!(session.dual_split_permille, 750);
        assert_eq!(session.closed_tabs.len(), SESSION_CLOSED_CAP);
        assert_eq!(
            session.pop_closed().unwrap().path,
            PathBuf::from(format!("/closed{}", SESSION_CLOSED_CAP + 2))
        );
        // Round-trips through the text format.
        let back = Session::parse(&session.serialize());
        assert_eq!(back, session);
    }

    #[test]
    fn session_history_model_branch_dedupe_cap_and_steps() {
        let mut tab = TabState::new(PathBuf::from("/a"));
        assert!(tab.navigate_to(PathBuf::from("/b")));
        assert!(tab.navigate_to(PathBuf::from("/c")));
        // Same-folder navigation is a no-op, not a duplicate.
        assert!(!tab.navigate_to(PathBuf::from("/c")));
        assert_eq!(tab.history.len(), 3);
        assert_eq!(tab.back(), Some(PathBuf::from("/b")));
        assert!(tab.can_forward());
        // Navigating after Back truncates the forward branch.
        assert!(tab.navigate_to(PathBuf::from("/d")));
        assert_eq!(
            tab.history,
            [
                PathBuf::from("/a"),
                PathBuf::from("/b"),
                PathBuf::from("/d")
            ]
        );
        assert!(!tab.can_forward());
        assert_eq!(tab.forward(), None);
        assert_eq!(tab.path, PathBuf::from("/d"));
        // Ends clamp; oversized deltas do not wrap.
        let mut idx = tab.hist_idx;
        assert_eq!(
            history_step(&tab.history, &mut idx, isize::MIN),
            Some(PathBuf::from("/a"))
        );
        assert_eq!(history_step(&tab.history, &mut idx, -1), None);
        assert_eq!(idx, 0);
        assert_eq!(
            history_step(&tab.history, &mut idx, isize::MAX),
            Some(PathBuf::from("/d"))
        );
        // Cap: oldest entries drop, cursor stays on current.
        let mut tab = TabState::new(PathBuf::from("/0"));
        for i in 1..(SESSION_HISTORY_CAP + 20) {
            tab.navigate_to(PathBuf::from(format!("/{i}")));
        }
        assert_eq!(tab.history.len(), SESSION_HISTORY_CAP);
        assert_eq!(tab.hist_idx, SESSION_HISTORY_CAP - 1);
        assert_eq!(
            tab.path,
            PathBuf::from(format!("/{}", SESSION_HISTORY_CAP + 19))
        );
        assert_eq!(tab.history[0], PathBuf::from("/20"));
    }

    #[test]
    fn session_normalize_remaps_cursor_over_duplicates() {
        // Duplicate before the cursor: a plain dedup would
        // leave hist_idx pointing at /c instead of /b.
        let mut tab = TabState::new(PathBuf::from("/b"));
        tab.history = vec![
            PathBuf::from("/a"),
            PathBuf::from("/b"),
            PathBuf::from("/b"),
            PathBuf::from("/c"),
        ];
        tab.hist_idx = 2;
        tab.normalize();
        assert_eq!(tab.history.len(), 3);
        assert_eq!(tab.hist_idx, 1);
        assert_eq!(tab.path, PathBuf::from("/b"));
        // Empty/oversized entries drop with the same remap.
        tab.history = vec![
            PathBuf::from(""),
            PathBuf::from("/a"),
            PathBuf::from("/".to_string() + &"x".repeat(SESSION_PATH_MAX_BYTES)),
            PathBuf::from("/b"),
        ];
        tab.hist_idx = 3;
        tab.normalize();
        assert_eq!(tab.history, [PathBuf::from("/a"), PathBuf::from("/b")]);
        assert_eq!(tab.path, PathBuf::from("/b"));
        // Cap trims a window around an early cursor instead of
        // discarding the folder the user is actually on.
        let mut tab = TabState::new(PathBuf::from("/0"));
        tab.history = (0..200).map(|i| PathBuf::from(format!("/{i}"))).collect();
        tab.hist_idx = 3;
        tab.normalize();
        assert_eq!(tab.history.len(), SESSION_HISTORY_CAP);
        assert_eq!(tab.path, PathBuf::from("/3"));
    }

    #[test]
    fn session_prune_missing_dead_folders() {
        let alive = |p: &Path| matches!(p.to_str(), Some("/a" | "/c" | "/home"));
        let mut tab = TabState::new(PathBuf::from("/dead"));
        tab.history = vec![
            PathBuf::from("/a"),
            PathBuf::from("/dead"),
            PathBuf::from("/c"),
        ];
        tab.hist_idx = 1;
        tab.view_state.selected = vec![PathBuf::from("/a"), PathBuf::from("/gone")];
        tab.prune_missing(alive, Path::new("/home"));
        // Cursor lands on nearest survivor at-or-before it.
        assert_eq!(tab.history, [PathBuf::from("/a"), PathBuf::from("/c")]);
        assert_eq!(tab.path, PathBuf::from("/a"));
        assert_eq!(tab.view_state.selected, [PathBuf::from("/a")]);
        // Nothing survives: fallback, single-entry history.
        let mut tab = TabState::new(PathBuf::from("/dead"));
        tab.prune_missing(|_| false, Path::new("/home"));
        assert_eq!(tab.history, [PathBuf::from("/home")]);
        assert_eq!(tab.path, PathBuf::from("/home"));
        assert!(!tab.can_back() && !tab.can_forward());
    }

    #[test]
    fn session_v2_locked_and_view_state_round_trip() {
        let mut tab = TabState::new(PathBuf::from("/home/user"));
        tab.locked = true;
        tab.pinned = true;
        tab.view_state = TabViewState {
            sort_spec: SortSpec::parse("size:desc,name:asc"),
            group_key: GroupKey::Modified,
            collapsed_groups: CollapsedGroups::parse("last-year"),
            mode: ViewMode::Grid,
            show_hidden: true,
            scroll_px: 1234,
            selected: vec![
                PathBuf::from("/home/user/b.txt"),
                PathBuf::from("/home/user/a.txt"),
                PathBuf::from("/home/user/b.txt"),
            ],
        };
        let session = Session {
            tabs: vec![tab],
            ..Default::default()
        };
        let text = session.serialize();
        assert!(text.starts_with("# crabby-session v2"), "{text}");
        assert_eq!(Session::declared_version(&text), Some(2));
        let back = Session::parse(&text);
        assert!(back.tabs[0].locked && back.tabs[0].pinned);
        assert_eq!(back.tabs[0].view_state.scroll_px, 1234);
        assert_eq!(back.tabs[0].view_state.mode, ViewMode::Grid);
        // Selection deduped in recorded order.
        assert_eq!(
            back.tabs[0].view_state.selected,
            [
                PathBuf::from("/home/user/b.txt"),
                PathBuf::from("/home/user/a.txt")
            ]
        );
        // A v1 reader shape (unknown keys present) and a future
        // version both parse best-effort by known keys.
        let future = text.replace("# crabby-session v2", "# crabby-session v99")
            + "\n[[future_thing]]\npath = \"/nope\"\n";
        assert_eq!(Session::declared_version(&future), Some(99));
        let back = Session::parse(&future);
        assert_eq!(back.tabs.len(), 1);
        assert_eq!(back.tabs[0].path, PathBuf::from("/home/user"));
    }

    #[test]
    fn session_hostile_recovery() {
        // BOM + CRLF (Notepad save) still restores.
        let bom = "\u{feff}# crabby-session v1\r\n[[tab]]\r\npath = \"/a\"\r\npinned = true\r\n";
        let session = Session::parse(bom);
        assert_eq!(session.tabs.len(), 1);
        assert!(session.tabs[0].pinned);
        // Truncated tail loses only the incomplete section.
        let truncated = "[[tab]]\npath = \"/a\"\n[[tab]]\npath = \"/b\n[[tab]]\npath = \"/c\"\n";
        let session = Session::parse(truncated);
        let paths: Vec<_> = session.tabs.iter().map(|t| t.path.clone()).collect();
        assert_eq!(paths, [PathBuf::from("/a"), PathBuf::from("/c")]);
        // Unterminated history array falls back to the tab path.
        let session = Session::parse("[[tab]]\npath = \"/a\"\nhistory = [\"/x\", \"/y\"\n");
        assert_eq!(session.tabs[0].history, [PathBuf::from("/a")]);
        // Duplicate keys: last wins (appended correction).
        let session = Session::parse("[[tab]]\npath = \"/stale\"\npath = \"/fresh\"\n");
        assert_eq!(session.tabs[0].path, PathBuf::from("/fresh"));
        // Empty-path and missing-path tabs drop; duplicate tabs
        // on one folder are legitimate and kept.
        let session = Session::parse(
            "[[tab]]\npath = \"\"\n[[tab]]\ntitle = \"no path\"\n\
             [[tab]]\npath = \"/a\"\n[[tab]]\npath = \"/a\"\n",
        );
        assert_eq!(session.tabs.len(), 2);
        // Scattered pinned tabs stable-partition to the front,
        // active index remapped to the same tab.
        let session = Session::parse(
            "[session]\nactive_tab = 2\n[[tab]]\npath = \"/u1\"\n\
             [[tab]]\npath = \"/p1\"\npinned = true\n[[tab]]\npath = \"/u2\"\n",
        );
        assert_eq!(session.tabs[0].path, PathBuf::from("/p1"));
        assert_eq!(session.tabs[session.active_tab].path, PathBuf::from("/u2"));
        // Hostile title: control/bidi chars stripped, capped.
        let session =
            Session::parse("[[tab]]\npath = \"/a\"\ntitle = \"evil\\u{202e}name\\nnext\"\n");
        assert_eq!(session.tabs[0].title.as_deref(), Some("evilnamenext"));
        // Negative/huge indices and scroll clamp, never wrap.
        let session = Session::parse(
            "[session]\nactive_tab = -5\n[[tab]]\npath = \"/a\"\n\
             hist_idx = 999999999\nscroll_px = -42\n",
        );
        assert_eq!(session.active_tab, 0);
        assert_eq!(session.tabs[0].hist_idx, 0);
        assert_eq!(session.tabs[0].view_state.scroll_px, 0);
        // Thousands of tabs/history entries: bounded restore,
        // active tab preserved.
        let mut text = String::from("[session]\nactive_tab = 400\n");
        for i in 0..600 {
            text.push_str(&format!("[[tab]]\npath = \"/t{i}\"\n"));
        }
        let session = Session::parse(&text);
        assert_eq!(session.tabs.len(), SESSION_MAX_TABS);
        assert_eq!(
            session.tabs[session.active_tab].path,
            PathBuf::from("/t400")
        );
        let history: Vec<String> = (0..2000).map(|i| format!("\"/h{i}\"")).collect();
        let text = format!(
            "[[tab]]\npath = \"/h10\"\nhistory = [{}]\nhist_idx = 10\n",
            history.join(", ")
        );
        let session = Session::parse(&text);
        assert_eq!(session.tabs[0].history.len(), SESSION_HISTORY_CAP);
        assert_eq!(session.tabs[0].path, PathBuf::from("/h10"));
    }

    #[test]
    fn session_closed_stack_dedupe_and_non_utf8() {
        let mut session = Session::default();
        let tab = TabState::new(PathBuf::from("/a"));
        session.push_closed(tab.clone());
        session.push_closed(tab);
        assert_eq!(session.closed_tabs.len(), 1);
        session.push_closed(TabState::new(PathBuf::from("/b")));
        assert_eq!(session.pop_closed().unwrap().path, PathBuf::from("/b"));
        // Non-UTF8 session file: load errors (caller defaults)
        // and the original is preserved as .corrupt-backup.
        let dir = TempDir::new("session-nonutf8");
        let file = dir.path().join("session.toml");
        fs::write(&file, [0xff, 0xfe, 0x00, 0x61]).unwrap();
        assert!(Session::load(&file).is_err());
        assert!(dir.path().join("session.toml.corrupt-backup").exists());
        assert!(file.exists());
    }

    #[test]
    fn compare_and_sync_plan() {
        let dir = TempDir::new("compare");
        let left = dir.mkdir("left");
        let right = dir.mkdir("right");
        dir.write("left/same.txt", b"same");
        dir.write("right/same.txt", b"same");
        dir.write("left/only-left.txt", b"L");
        dir.write("right/only-right.txt", b"R");
        dir.write("left/changed.txt", b"newer longer");
        dir.write("right/changed.txt", b"old");
        dir.write("left/sub/deep.txt", b"deep");

        let diff = compare_trees(&left, &right, CompareOptions::default());
        let kind_of = |rel: &str| {
            diff.iter()
                .find(|d| d.rel_path == Path::new(rel))
                .map(|d| d.kind)
        };
        assert_eq!(kind_of("same.txt"), Some(DiffKind::Same));
        assert_eq!(kind_of("only-left.txt"), Some(DiffKind::OnlyLeft));
        assert_eq!(kind_of("only-right.txt"), Some(DiffKind::OnlyRight));
        assert_eq!(kind_of("changed.txt"), Some(DiffKind::Changed));
        assert_eq!(kind_of("sub/deep.txt"), Some(DiffKind::OnlyLeft));

        // Mirror left -> right with deletes, then trees match.
        let plan = plan_sync(&diff, &left, &right, SyncDirection::LeftToRight, true);
        assert_eq!(plan.deletes(), 1);
        assert!(plan.copies() >= 3);
        plan.execute().unwrap();
        let after = compare_trees(&left, &right, CompareOptions::default());
        assert!(after.iter().all(|d| d.kind == DiffKind::Same), "{after:?}");

        // Bidirectional: one-sided copies both ways, changed = conflict.
        dir.write("left/new-left.txt", b"NL");
        dir.write("right/new-right.txt", b"NR");
        dir.write("left/same.txt", b"edited on left!");
        let diff = compare_trees(&left, &right, CompareOptions::default());
        let plan = plan_sync(&diff, &left, &right, SyncDirection::Bidirectional, false);
        assert_eq!(plan.conflicts(), 1);
        assert_eq!(plan.deletes(), 0);
        plan.execute().unwrap();
        assert!(right.join("new-left.txt").exists());
        assert!(left.join("new-right.txt").exists());
        // Conflict untouched.
        assert_eq!(fs::read(right.join("same.txt")).unwrap(), b"same");
    }

    #[test]
    fn compare_hash_detects_same_size_change() {
        let dir = TempDir::new("compare-hash");
        let left = dir.mkdir("l");
        let right = dir.mkdir("r");
        dir.write("l/data.bin", b"AAAA");
        dir.write("r/data.bin", b"BBBB");
        let no_hash = compare_trees(&left, &right, CompareOptions::default());
        assert_eq!(no_hash[0].kind, DiffKind::Same); // same size + mtime window
        let hashed = compare_trees(
            &left,
            &right,
            CompareOptions {
                hash: true,
                ..Default::default()
            },
        );
        assert_eq!(hashed[0].kind, DiffKind::Changed);
    }

    #[test]
    fn organize_plan_and_execute() {
        let dir = TempDir::new("organize");
        let root = dir.mkdir("inbox");
        dir.write("inbox/photo.jpg", b"jpg");
        dir.write("inbox/report.pdf", b"pdf");
        dir.write("inbox/notes.txt", b"txt");
        dir.write("inbox/big.iso", &[0u8; 2048]);
        let now = now_unix();
        let rules = vec![
            OrganizeRule::new("images", "Pictures/{year}").with_extensions(&["jpg", "png"]),
            OrganizeRule::new("docs", "Documents").with_extensions(&["pdf"]),
            OrganizeRule {
                min_size: Some(1024),
                ..OrganizeRule::new("big", "Big/{ext}")
            },
        ];
        let plan = plan_organize(&root, &rules, false, now);
        assert_eq!(plan.moves.len(), 3);
        assert_eq!(plan.unmatched, vec![root.join("notes.txt")]);
        let year = &format_date_utc(now)[0..4];
        assert!(plan
            .moves
            .iter()
            .any(|m| m.to == root.join(format!("Pictures/{year}/photo.jpg"))));
        assert!(plan
            .moves
            .iter()
            .any(|m| m.to == root.join("Big/iso/big.iso")));

        // Dry run moved nothing.
        assert!(root.join("photo.jpg").exists());
        assert_eq!(plan.execute().unwrap(), 3);
        assert!(root.join(format!("Pictures/{year}/photo.jpg")).exists());
        assert!(root.join("Documents/report.pdf").exists());
        assert!(root.join("notes.txt").exists());

        // Age + name rules, {name} template, collision unique-ifying.
        dir.write("inbox/old-backup.zip", b"z");
        dir.write("inbox/Archive/old-backup.zip", b"existing");
        let mut old_rule = OrganizeRule::new("old", "Archive/{name}");
        old_rule.name_contains = Some("backup".into());
        old_rule.older_than_days = Some(30);
        // Not old enough relative to now...
        let plan = plan_organize(&root, &[old_rule.clone()], false, now);
        assert!(plan.moves.is_empty());
        // ...but old enough 60 days from now.
        let plan = plan_organize(&root, &[old_rule], false, now + 60 * 86_400);
        assert_eq!(plan.moves.len(), 1);
        plan.execute().unwrap();
        assert!(root.join("Archive/old-backup (1).zip").exists());
    }

    #[test]
    fn session_normalize_caps_corrupt_values() {
        let mut session = Session::default();
        for i in 0..200 {
            session
                .tabs
                .push(TabState::new(PathBuf::from(format!("/tmp/t{i}"))));
        }
        session.active_tab = 150;
        session.panes = (0..5)
            .map(|_| PaneState::new(PathBuf::from("/tmp")))
            .collect();
        session.window_size = Some((999_999, 1));
        session.normalize();
        assert_eq!(session.tabs.len(), 64);
        assert!(session.tabs[session.active_tab].path.ends_with("t150"));
        assert_eq!(session.panes.len(), 2);
        assert_eq!(session.window_size, Some((16384, 240)));
    }

    #[test]
    fn oversized_sidecar_preserved_not_loaded() {
        let dir = crate::entry::testutil::TempDir::new("sidecarbig");
        let path = dir.path().join("library.toml");
        // Sparse-ish oversized file without writing 16 MiB of data
        // through the test helper: set_len extends with zeros,
        // which is also invalid UTF-8-free but over the cap.
        let file = fs::File::create(&path).unwrap();
        file.set_len(MAX_SIDECAR_BYTES + 1).unwrap();
        drop(file);
        assert!(LibraryStore::load(&path).is_err());
        assert!(dir.path().join("library.toml.corrupt-backup").exists());
        assert!(path.exists(), "original kept in place");
    }

    #[test]
    fn write_atomic_leaves_no_temp() {
        let dir = crate::entry::testutil::TempDir::new("atomicwrite");
        let path = dir.path().join("session.toml");
        let mut session = Session::default();
        session.tabs.push(TabState::new(dir.path().to_path_buf()));
        session.save(&path).unwrap();
        session.save(&path).unwrap();
        let names: Vec<String> = fs::read_dir(dir.path())
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, ["session.toml"]);
        assert_eq!(Session::load(&path).unwrap().tabs.len(), 1);
    }

    #[test]
    fn collection_management_rename_update_duplicate_move_remove() {
        let mut store = LibraryStore::new();
        store.upsert_collection(Collection::new(
            "Reports",
            "ext:pdf",
            vec![PathBuf::from("/docs")],
        ));
        store.upsert_collection(Collection::new("Photos", "ext:jpg", Vec::new()));
        // Rename: empty and duplicate (case-insensitive) refuse.
        assert!(!store.rename_collection(0, "  "));
        assert!(!store.rename_collection(0, "photos"));
        assert!(!store.rename_collection(9, "X"));
        assert!(store.rename_collection(0, "Quarterly reports"));
        assert_eq!(store.collections[0].name, "Quarterly reports");
        // Update query; empty refuses and changes nothing.
        assert!(!store.update_collection(0, " ", None));
        assert!(store.update_collection(0, "ext:pdf size:>1mb", None));
        assert_eq!(store.collections[0].query, "ext:pdf size:>1mb");
        assert_eq!(store.collections[0].roots, [PathBuf::from("/docs")]);
        // Duplicate lands below with a unique copy name.
        assert_eq!(store.duplicate_collection(0), Some(1));
        assert_eq!(store.collections[1].name, "Quarterly reports copy");
        assert_eq!(store.duplicate_collection(0), Some(1));
        assert_eq!(store.collections[1].name, "Quarterly reports copy 2");
        assert_eq!(store.duplicate_collection(99), None);
        // Move swaps in sidebar order; edges refuse.
        assert_eq!(store.move_collection(0, -1), None);
        assert_eq!(store.move_collection(0, 1), Some(1));
        assert_eq!(store.collections[1].name, "Quarterly reports");
        assert_eq!(store.move_collection(99, 1), None);
        // Remove returns the collection; round-trips through parse.
        let removed = store.remove_collection_at(1).unwrap();
        assert_eq!(removed.name, "Quarterly reports");
        assert_eq!(store.remove_collection_at(99), None);
        let back = LibraryStore::parse(&store.serialize());
        assert_eq!(back.collections, store.collections);
    }
}
