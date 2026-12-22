//! Persistent search index: crawl roots once, store every entry
//! (path, size, mtime, kind) in our own binary format, then answer
//! Everything-style queries (see [`crate::search`]) instantly.
//!
//! Folder sizes are computed during the crawl: a folder entry's
//! `size` is the recursive total of the files under it, so `size:`
//! and `empty:` operators work on folders too.
//!
//! Two ways to bring a loaded index up to date:
//! - [`FileIndex::update`] — incremental: a directory whose mtime is
//!   unchanged since the crawl is not re-read; its stored subtree is
//!   reused. Adding/removing/renaming a child bumps the parent
//!   directory's mtime, so structural changes are always seen. The
//!   one blind spot is editing a file's contents in place (no
//!   directory mtime changes), which only a refresh notices.
//!   Directories modified within a couple of seconds of the crawl
//!   are never pruned: filesystem timestamp granularity (coarse
//!   kernel ticks, FAT's 2 s) could otherwise hide a change made
//!   in the same tick as the crawl.
//! - [`FileIndex::refresh`] — full re-crawl, diffed against the
//!   stored entries (added/removed/changed/unchanged counts).
//!
//! Content search: small text/code/markdown files (see
//! [`IndexOptions`]) are tokenized into an inverted index
//! (term -> documents + token positions), so `content:word` and
//! `content:"exact phrase"` queries answer from the index with a
//! snippet around the match. Unchanged files reuse their stored
//! tokens on update/refresh instead of being re-read.
//!
//! Memory layout (the index must stay small next to the app even
//! on a multi-million-file profile; see
//! [`FileIndex::estimated_memory_bytes`] and
//! [`INDEX_MEMORY_BUDGET_BYTES`]):
//! - Entries store only a `Box<Path>` plus packed flags/size/mtime/
//!   kind (40 bytes); name and extension are derived from the path
//!   on demand instead of duplicated `String`s.
//! - Content terms are interned once in a dictionary; documents
//!   hold flattened `(term id, position offset)` arenas and a
//!   flattened positions arena — no per-term `String`/`Vec`
//!   allocations, no duplicated path (documents reference their
//!   entry by `u32` index). The inverted index is a flattened
//!   posting arena keyed by term id with `u32` doc ids.
//! - Hard caps bound every dimension (entries, total path bytes,
//!   content docs, excerpt bytes, distinct terms, doc-term pairs,
//!   stored positions) and are enforced identically when building
//!   and when loading, so an oversized index file written by an
//!   older version cannot blow up RAM: excess entries/documents/
//!   terms are parsed through and skipped, and the index reports
//!   itself truncated.
//!
//! On-disk format v3 (all integers little-endian): `CRABIDX1`
//! magic, version u32, built_unix i64, roots, entries (path, size
//! u64, modified i64 + nanos u32, kind u8, flags u8), the term
//! dictionary (each term string once), then content documents
//! (entry index, text excerpt, per-term id + position lists),
//! CRC-32 trailer over everything before it. Version 1 (no
//! content section) and version 2 (term strings repeated per
//! document) files still load, under the same caps. Saves are
//! atomic (write temp sibling, rename) and streamed, as is
//! loading, so the serialized bytes never sit in RAM next to the
//! parsed index. Paths are stored as lossy UTF-8.

use std::borrow::Cow;
use std::collections::HashMap;
use std::fs;
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use crate::archive::crc32_update;
use crate::entry::{natural_cmp, now_unix, Kind};
use crate::search::{
    is_indexable_text, make_snippet, parse_query, read_text_file, tokenize_content, MatchFields,
    Snippet, MAX_CONTENT_BYTES,
};

const MAGIC: &[u8; 8] = b"CRABIDX1";
const VERSION: u32 = 3;
/// Text excerpt kept per content document for snippet generation
/// (matches deeper in the file fall back to reading it).
const EXCERPT_CHARS: usize = 1024;
/// Distinct terms stored per content document; later terms in a
/// huge-vocabulary file are not content-searchable.
const MAX_TERMS_PER_DOC: usize = 512;
/// Positions stored per term per document (phrase matching beyond
/// this many occurrences of one word is not attempted).
const MAX_POSITIONS_PER_TERM: usize = 32;
/// Hard cap on distinct interned terms across all documents.
const MAX_DISTINCT_TERMS: usize = 250_000;
/// Hard cap on total dictionary term bytes.
const MAX_TERM_BYTES: usize = 4 * 1024 * 1024;
/// Hard cap on total (document, term) pairs across all documents.
const MAX_CONTENT_TERM_PAIRS: usize = 1_200_000;
/// Hard cap on total stored token positions across all documents.
const MAX_CONTENT_POSITIONS: usize = 2_000_000;
/// Hard cap on total indexed path bytes. Together with the entry
/// cap this bounds entry storage regardless of path length.
const MAX_INDEXED_PATH_BYTES: usize = 32 * 1024 * 1024;
/// Sanity caps for strings read from disk (a path/term/excerpt in
/// a real index is far smaller; anything bigger is corrupt).
const MAX_PATH_STRING_BYTES: usize = 64 * 1024;
const MAX_TERM_STRING_BYTES: usize = 1024;
const MAX_EXCERPT_STRING_BYTES: usize = 64 * 1024;
/// Allowance per heap allocation in memory estimates (allocator
/// header + size-class rounding).
const ALLOC_OVERHEAD: usize = 16;

const FLAG_DIR: u8 = 1;
const FLAG_HIDDEN: u8 = 2;
const FLAG_SYMLINK: u8 = 4;

/// One indexed file or folder. Compact by design: the path is the
/// only allocation; name/extension/flags are derived or packed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexedEntry {
    pub path: Box<Path>,
    /// File size; for folders, the recursive total under them.
    pub size: u64,
    pub modified_unix: i64,
    /// Sub-second part of the mtime, for change detection.
    pub modified_nanos: u32,
    pub kind: Kind,
    flags: u8,
}

impl IndexedEntry {
    fn new(path: PathBuf, meta: &fs::Metadata) -> IndexedEntry {
        let is_symlink = meta.file_type().is_symlink();
        let is_dir = if is_symlink {
            fs::metadata(&path).map(|m| m.is_dir()).unwrap_or(false)
        } else {
            meta.is_dir()
        };
        let extension = path
            .extension()
            .map(|e| e.to_string_lossy().to_lowercase())
            .unwrap_or_default();
        let kind = if is_dir {
            Kind::Folder
        } else if is_symlink && extension.is_empty() {
            Kind::Link
        } else {
            Kind::from_extension(&extension)
        };
        let (modified_unix, modified_nanos) = match meta.modified() {
            Ok(t) => match t.duration_since(std::time::UNIX_EPOCH) {
                Ok(d) => (d.as_secs() as i64, d.subsec_nanos()),
                Err(e) => {
                    let d = e.duration();
                    (-(d.as_secs() as i64) - 1, 1_000_000_000 - d.subsec_nanos())
                }
            },
            Err(_) => (0, 0),
        };
        let name = path.file_name().map(|n| n.to_string_lossy());
        let mut flags = 0u8;
        if is_dir {
            flags |= FLAG_DIR;
        }
        if name
            .as_deref()
            .is_some_and(|n| n.starts_with('.') && n.len() > 1)
        {
            flags |= FLAG_HIDDEN;
        }
        if is_symlink {
            flags |= FLAG_SYMLINK;
        }
        IndexedEntry {
            // Symlinked dirs are not descended, so their size stays 0.
            size: if is_dir { 0 } else { meta.len() },
            path: path.into_boxed_path(),
            modified_unix,
            modified_nanos,
            kind,
            flags,
        }
    }

    pub fn is_dir(&self) -> bool {
        self.flags & FLAG_DIR != 0
    }
    pub fn is_hidden(&self) -> bool {
        self.flags & FLAG_HIDDEN != 0
    }
    pub fn is_symlink(&self) -> bool {
        self.flags & FLAG_SYMLINK != 0
    }

    /// File name derived from the path (the whole path for a root).
    /// Borrows in the common UTF-8 case; allocates only for
    /// non-UTF-8 names.
    pub fn name(&self) -> Cow<'_, str> {
        match self.path.file_name() {
            Some(name) => match name.to_str() {
                Some(name) => Cow::Borrowed(name),
                None => Cow::Owned(name.to_string_lossy().into_owned()),
            },
            None => self.path.to_string_lossy(),
        }
    }

    /// Lowercase extension without the dot; empty when none.
    /// Borrows when the stored extension is already lowercase
    /// ASCII, which is the overwhelmingly common case.
    pub fn extension(&self) -> Cow<'_, str> {
        match self.path.extension() {
            Some(ext) => match ext.to_str() {
                Some(ext) if ext.bytes().all(|b| !b.is_ascii_uppercase() && b.is_ascii()) => {
                    Cow::Borrowed(ext)
                }
                _ => Cow::Owned(ext.to_string_lossy().to_lowercase()),
            },
            None => Cow::Borrowed(""),
        }
    }

    fn same_state(&self, other: &IndexedEntry) -> bool {
        self.is_dir() == other.is_dir()
            && self.size == other.size
            && self.modified_unix == other.modified_unix
            && self.modified_nanos == other.modified_nanos
            && self.kind == other.kind
    }
}

/// What a crawl saw.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct CrawlStats {
    pub entries: usize,
    pub dirs: usize,
    pub files: usize,
    /// Entries/roots that could not be read or stat'ed.
    pub skipped: usize,
    /// Sum of all file sizes under the roots.
    pub total_bytes: u64,
    /// Files whose contents were tokenized into the content index.
    pub content_docs: usize,
    /// Bytes of text tokenized (stored excerpts).
    pub content_bytes: u64,
    /// True when a cap stopped the crawl/content phase early; the
    /// index is usable but incomplete (status must say so).
    pub truncated: bool,
    /// Directories pruned by the skip-list (caches, VCS, build
    /// output, AppData, ...).
    pub skipped_dirs: usize,
}

/// What an incremental update / refresh changed.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct UpdateStats {
    pub added: usize,
    pub removed: usize,
    pub changed: usize,
    pub unchanged: usize,
    /// Directories reused without re-reading (mtime unchanged).
    pub pruned_dirs: usize,
    /// Directories actually re-read.
    pub rescanned_dirs: usize,
    pub skipped: usize,
    pub truncated: bool,
}

#[derive(Debug)]
pub enum IndexError {
    Io(io::Error),
    Corrupt(String),
    UnsupportedVersion(u32),
    Cancelled,
}

impl std::fmt::Display for IndexError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            IndexError::Io(e) => write!(f, "index io error: {e}"),
            IndexError::Corrupt(m) => write!(f, "corrupt index: {m}"),
            IndexError::UnsupportedVersion(v) => write!(f, "unsupported index version {v}"),
            IndexError::Cancelled => write!(f, "index crawl cancelled"),
        }
    }
}
impl std::error::Error for IndexError {}
impl From<io::Error> for IndexError {
    fn from(e: io::Error) -> Self {
        IndexError::Io(e)
    }
}

/// Crawl options.
#[derive(Debug, Clone)]
pub struct IndexOptions {
    /// Paths never indexed (e.g. the index file itself when it lives
    /// under a root).
    pub skip_paths: Vec<PathBuf>,
    /// Tokenize small text/code/markdown files for `content:` search.
    pub index_content: bool,
    /// Largest file whose contents are indexed.
    pub max_content_bytes: u64,
    /// Hard cap on indexed entries. Bounds RAM regardless of how
    /// huge the roots are (a 2M-file profile previously used
    /// gigabytes). 0 = default cap.
    pub max_entries: usize,
    /// Hard cap on content documents.
    pub max_content_docs: usize,
    /// Hard cap on total stored excerpt bytes.
    pub max_content_excerpt_bytes: usize,
    /// Prune well-known cache/build/VCS/AppData directories.
    pub skip_junk_dirs: bool,
}

/// Default caps, sized so the whole index stays within
/// [`INDEX_MEMORY_BUDGET_BYTES`] even when every cap is hit at
/// once (see the memory-estimate test).
pub const DEFAULT_MAX_ENTRIES: usize = 300_000;
pub const DEFAULT_MAX_CONTENT_DOCS: usize = 6_000;
pub const DEFAULT_MAX_CONTENT_EXCERPT_BYTES: usize = 8 * 1024 * 1024;
/// Upper bound the default caps are sized to keep the in-RAM
/// index under, leaving the rest of the app's budget to the UI.
pub const INDEX_MEMORY_BUDGET_BYTES: usize = 100 * 1024 * 1024;

/// Directory names never descended into (unless a root itself):
/// caches, build output, VCS internals, package stores and the
/// Windows per-user AppData tree, which alone can hold millions
/// of files nobody searches by name.
const JUNK_DIRS: &[&str] = &[
    "node_modules",
    ".git",
    ".hg",
    ".svn",
    "target",
    ".cache",
    ".cargo",
    ".rustup",
    ".nuget",
    ".gradle",
    ".m2",
    "AppData",
    "__pycache__",
    ".venv",
    ".next",
    ".nuxt",
    ".turbo",
    "$Recycle.Bin",
    "System Volume Information",
    ".Trash",
    "CacheStorage",
    "Code Cache",
    "GPUCache",
];

impl Default for IndexOptions {
    fn default() -> Self {
        IndexOptions {
            skip_paths: Vec::new(),
            index_content: true,
            max_content_bytes: MAX_CONTENT_BYTES,
            max_entries: DEFAULT_MAX_ENTRIES,
            max_content_docs: DEFAULT_MAX_CONTENT_DOCS,
            max_content_excerpt_bytes: DEFAULT_MAX_CONTENT_EXCERPT_BYTES,
            skip_junk_dirs: true,
        }
    }
}

/// Term dictionary: each distinct term stored once, looked up
/// through a compact open-addressing table of `u32` ids (no
/// duplicated key strings like a `HashMap<String, _>` would hold).
#[derive(Debug, Clone, Default)]
struct Interner {
    terms: Vec<Box<str>>,
    /// Hash slots: 0 = empty, otherwise term id + 1.
    slots: Vec<u32>,
    term_bytes: usize,
}

fn term_hash(term: &str) -> u64 {
    // FxHash-style multiply-rotate; terms are short and local.
    let mut hash = 0u64;
    for &b in term.as_bytes() {
        hash = (hash.rotate_left(5) ^ b as u64).wrapping_mul(0x517c_c1b7_2722_0a95);
    }
    hash
}

impl Interner {
    fn len(&self) -> usize {
        self.terms.len()
    }

    fn get(&self, term: &str) -> Option<u32> {
        if self.slots.is_empty() {
            return None;
        }
        let mask = self.slots.len() - 1;
        let mut slot = term_hash(term) as usize & mask;
        loop {
            let id = self.slots[slot];
            if id == 0 {
                return None;
            }
            if &*self.terms[(id - 1) as usize] == term {
                return Some(id - 1);
            }
            slot = (slot + 1) & mask;
        }
    }

    /// Intern `term`, returning its id, or `None` when a
    /// dictionary cap is full and the term is new.
    fn intern(&mut self, term: &str) -> Option<u32> {
        if let Some(id) = self.get(term) {
            return Some(id);
        }
        if self.terms.len() >= MAX_DISTINCT_TERMS || self.term_bytes + term.len() > MAX_TERM_BYTES {
            return None;
        }
        if (self.terms.len() + 1) * 10 > self.slots.len() * 7 {
            self.grow();
        }
        let id = self.terms.len() as u32;
        self.term_bytes += term.len();
        self.terms.push(term.into());
        self.insert_slot(id);
        Some(id)
    }

    fn insert_slot(&mut self, id: u32) {
        let mask = self.slots.len() - 1;
        let mut slot = term_hash(&self.terms[id as usize]) as usize & mask;
        while self.slots[slot] != 0 {
            slot = (slot + 1) & mask;
        }
        self.slots[slot] = id + 1;
    }

    /// Pre-size for about `terms` distinct terms so growth does
    /// not repeatedly copy the dictionary/slots.
    fn reserve(&mut self, terms: usize) {
        let terms = terms.min(MAX_DISTINCT_TERMS);
        self.terms.reserve(terms.saturating_sub(self.terms.len()));
        let mut size = 1024usize;
        while terms * 10 > size * 7 {
            size *= 2;
        }
        if size > self.slots.len() {
            self.slots = vec![0; size];
            for id in 0..self.terms.len() as u32 {
                self.insert_slot(id);
            }
        }
    }

    fn grow(&mut self) {
        let mut size = 1024usize;
        while (self.terms.len() + 1) * 10 > size * 7 {
            size *= 2;
        }
        self.slots = vec![0; size];
        for id in 0..self.terms.len() as u32 {
            self.insert_slot(id);
        }
    }

    fn estimated_bytes(&self) -> usize {
        self.terms.capacity() * std::mem::size_of::<Box<str>>()
            + self.term_bytes
            + self.terms.len() * ALLOC_OVERHEAD
            + self.slots.capacity() * std::mem::size_of::<u32>()
    }
}

/// One document in the content index. Its terms and positions are
/// slices of the store's flattened arenas starting at
/// `term_start`/`pos_start` and ending where the next document
/// starts, so a document needs no per-term allocations at all.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ContentDoc {
    /// Index into `FileIndex::entries` (no duplicated path).
    entry: u32,
    term_start: u32,
    pos_start: u32,
    /// First [`EXCERPT_CHARS`] chars of the text, for snippets.
    excerpt: Box<str>,
}

/// One (term, positions) pair in a document: 8 bytes. The
/// position count is derived from the next pair's `pos_start`
/// (or the document's position end for the last pair).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DocTerm {
    term: u32,
    /// Absolute offset into the store's positions arena.
    pos_start: u32,
}

/// All content-search state: documents sorted by entry index,
/// flattened term/position arenas, the term dictionary, and a
/// flattened inverted index (posting arena + per-term offsets).
#[derive(Debug, Clone, Default)]
struct ContentStore {
    docs: Vec<ContentDoc>,
    doc_terms: Vec<DocTerm>,
    positions: Vec<u32>,
    interner: Interner,
    /// Doc indices per term, flattened; term `t` owns
    /// `postings[posting_offsets[t]..posting_offsets[t + 1]]`.
    postings: Vec<u32>,
    posting_offsets: Vec<u32>,
}

impl ContentStore {
    fn term_range(&self, doc: usize) -> (usize, usize) {
        let start = self.docs[doc].term_start as usize;
        let end = self
            .docs
            .get(doc + 1)
            .map(|d| d.term_start as usize)
            .unwrap_or(self.doc_terms.len());
        (start, end)
    }

    fn pos_range(&self, doc: usize) -> (usize, usize) {
        let start = self.docs[doc].pos_start as usize;
        let end = self
            .docs
            .get(doc + 1)
            .map(|d| d.pos_start as usize)
            .unwrap_or(self.positions.len());
        (start, end)
    }

    /// Positions of `term` in document `doc`, if present. Doc
    /// terms are sorted by term id, so this is a binary search.
    fn positions_of(&self, doc: usize, term: u32) -> Option<&[u32]> {
        let (start, end) = self.term_range(doc);
        let terms = &self.doc_terms[start..end];
        let i = terms.binary_search_by(|t| t.term.cmp(&term)).ok()?;
        let pos_start = terms[i].pos_start as usize;
        let pos_end = if i + 1 < terms.len() {
            terms[i + 1].pos_start as usize
        } else {
            self.pos_range(doc).1
        };
        Some(&self.positions[pos_start..pos_end])
    }

    /// Append a document whose terms are sorted by term id with
    /// unique, ascending positions. Callers enforce the caps and
    /// append in entry order.
    fn append_doc(&mut self, entry: u32, excerpt: Box<str>, terms: &[(u32, &[u32])]) {
        self.docs.push(ContentDoc {
            entry,
            term_start: self.doc_terms.len() as u32,
            pos_start: self.positions.len() as u32,
            excerpt,
        });
        for &(term, positions) in terms {
            self.doc_terms.push(DocTerm {
                term,
                pos_start: self.positions.len() as u32,
            });
            self.positions.extend_from_slice(positions);
        }
    }

    fn excerpt_bytes(&self) -> usize {
        self.docs.iter().map(|d| d.excerpt.len()).sum()
    }

    /// Sort/deduplicate documents by entry, drop dictionary terms
    /// no document uses, build the inverted index, and release
    /// spare capacity. Idempotent.
    fn finalize(&mut self) {
        let sorted_unique = self.docs.windows(2).all(|w| w[0].entry < w[1].entry);
        if !sorted_unique {
            self.reorder_docs();
        }
        self.prune_unused_terms();
        if self.interner.slots.is_empty() && !self.interner.terms.is_empty() {
            self.interner.grow();
        }
        // Counting sort of doc ids by term into the posting arena.
        let term_count = self.interner.len();
        self.posting_offsets = vec![0; term_count + 1];
        for pair in &self.doc_terms {
            self.posting_offsets[pair.term as usize + 1] += 1;
        }
        for i in 0..term_count {
            self.posting_offsets[i + 1] += self.posting_offsets[i];
        }
        self.postings = vec![0; self.doc_terms.len()];
        let mut cursor = self.posting_offsets[..term_count].to_vec();
        for doc in 0..self.docs.len() {
            let (start, end) = self.term_range(doc);
            for pair in &self.doc_terms[start..end] {
                let slot = &mut cursor[pair.term as usize];
                self.postings[*slot as usize] = doc as u32;
                *slot += 1;
            }
        }
        shrink_vec(&mut self.docs);
        shrink_vec(&mut self.doc_terms);
        shrink_vec(&mut self.positions);
        shrink_vec(&mut self.interner.terms);
        shrink_vec(&mut self.postings);
        shrink_vec(&mut self.posting_offsets);
    }

    /// Rebuild the arenas with documents sorted by entry index,
    /// keeping the first document per entry.
    fn reorder_docs(&mut self) {
        let mut order: Vec<u32> = (0..self.docs.len() as u32).collect();
        order.sort_by_key(|&doc| self.docs[doc as usize].entry);
        let mut docs = Vec::with_capacity(self.docs.len());
        let mut doc_terms = Vec::with_capacity(self.doc_terms.len());
        let mut positions = Vec::with_capacity(self.positions.len());
        let mut last_entry: Option<u32> = None;
        for &doc in &order {
            let doc = doc as usize;
            if last_entry == Some(self.docs[doc].entry) {
                continue;
            }
            last_entry = Some(self.docs[doc].entry);
            let (term_start, term_end) = self.term_range(doc);
            let (pos_start, pos_end) = self.pos_range(doc);
            let pos_base = positions.len() as u32;
            docs.push(ContentDoc {
                entry: self.docs[doc].entry,
                term_start: doc_terms.len() as u32,
                pos_start: pos_base,
                excerpt: std::mem::take(&mut self.docs[doc].excerpt),
            });
            for pair in &self.doc_terms[term_start..term_end] {
                doc_terms.push(DocTerm {
                    term: pair.term,
                    pos_start: pos_base + (pair.pos_start - pos_start as u32),
                });
            }
            positions.extend_from_slice(&self.positions[pos_start..pos_end]);
        }
        self.docs = docs;
        self.doc_terms = doc_terms;
        self.positions = positions;
    }

    /// Interning can leave unused terms behind (a document that
    /// hit a global cap after its terms were interned, a skipped
    /// document in a loaded file). Drop them and remap term ids
    /// so the dictionary only holds terms that can match.
    fn prune_unused_terms(&mut self) {
        let mut used = vec![false; self.interner.len()];
        for pair in &self.doc_terms {
            used[pair.term as usize] = true;
        }
        if used.iter().all(|&u| u) {
            return;
        }
        let mut remap = vec![u32::MAX; self.interner.len()];
        let mut terms: Vec<Box<str>> = Vec::new();
        let mut term_bytes = 0usize;
        for (old_id, term) in self.interner.terms.drain(..).enumerate() {
            if used[old_id] {
                remap[old_id] = terms.len() as u32;
                term_bytes += term.len();
                terms.push(term);
            }
        }
        for pair in &mut self.doc_terms {
            pair.term = remap[pair.term as usize];
        }
        // Doc terms were sorted by old id; remapping preserves
        // relative order, so they stay sorted by new id.
        self.interner.terms = terms;
        self.interner.term_bytes = term_bytes;
        self.interner.slots = Vec::new();
        if !self.interner.terms.is_empty() {
            self.interner.grow();
        }
    }

    fn estimated_bytes(&self) -> usize {
        self.docs.capacity() * std::mem::size_of::<ContentDoc>()
            + self.excerpt_bytes()
            + self.docs.len() * ALLOC_OVERHEAD
            + self.doc_terms.capacity() * std::mem::size_of::<DocTerm>()
            + self.positions.capacity() * std::mem::size_of::<u32>()
            + self.interner.estimated_bytes()
            + self.postings.capacity() * std::mem::size_of::<u32>()
            + self.posting_offsets.capacity() * std::mem::size_of::<u32>()
    }
}

/// Release spare capacity only when it is substantial:
/// `shrink_to_fit` copies into a new allocation, so shrinking a
/// nearly-full vec raises peak RAM to save a little plateau RAM.
fn shrink_vec<T>(vec: &mut Vec<T>) {
    if vec.capacity() > vec.len() + vec.len() / 4 + 1024 {
        vec.shrink_to_fit();
    }
}

/// Sort a document's collected terms by term id, merging
/// duplicates (possible in a loaded file) and capping positions.
fn normalize_terms(terms: &mut Vec<(u32, Vec<u32>)>) {
    terms.sort_by_key(|&(term, _)| term);
    let mut merged: Vec<(u32, Vec<u32>)> = Vec::with_capacity(terms.len());
    for (term, mut positions) in terms.drain(..) {
        match merged.last_mut() {
            Some((last_term, last_positions)) if *last_term == term => {
                last_positions.append(&mut positions);
            }
            _ => merged.push((term, positions)),
        }
    }
    for (_, positions) in &mut merged {
        positions.sort_unstable();
        positions.dedup();
        positions.truncate(MAX_POSITIONS_PER_TERM);
    }
    merged.retain(|(_, positions)| !positions.is_empty());
    *terms = merged;
}

/// First `max_chars` chars of `text`, also bounded by
/// `max_bytes`, as an exact-size boxed string.
fn excerpt_prefix(text: &str, max_chars: usize, max_bytes: usize) -> Box<str> {
    let mut end = 0usize;
    for (chars, (i, c)) in text.char_indices().enumerate() {
        if chars >= max_chars || i + c.len_utf8() > max_bytes {
            break;
        }
        end = i + c.len_utf8();
    }
    text[..end].into()
}

/// A search result: the entry plus a content snippet when the
/// query had `content:` terms.
#[derive(Debug, Clone)]
pub struct SearchHit<'a> {
    pub entry: &'a IndexedEntry,
    pub snippet: Option<Snippet>,
}

/// A relevance-ranked search result with its score breakdown,
/// so callers can explain ordering instead of treating it as
/// magic. Scores are comparable only within one query.
#[derive(Debug, Clone)]
pub struct RankedHit<'a> {
    pub entry: &'a IndexedEntry,
    pub snippet: Option<Snippet>,
    /// Total relevance score (higher is better).
    pub score: i64,
    /// Name-match component (exact/prefix/boundary/substring).
    pub name_score: i64,
    /// Content-occurrence component (0 without `content:`).
    pub content_score: i64,
    /// Recency component from mtime (decays over ~2 weeks).
    pub recency_score: i64,
    /// Raw content phrase occurrences (0 without `content:`).
    pub content_occurrences: usize,
}

fn recency_score(modified_unix: i64, now_unix: i64) -> i64 {
    if modified_unix <= 0 {
        return 0;
    }
    // Future mtimes (clock skew, touched archives, timezone
    // round-trips) get a day of grace, then decay like age:
    // a file dated years ahead must not pin recency at the
    // maximum and outrank everything genuinely recent.
    let delta = now_unix - modified_unix;
    let age_secs = if delta >= 0 {
        delta
    } else {
        (-delta - 86_400).max(0)
    };
    let age_days = age_secs as f64 / 86_400.0;
    (120.0 / (1.0 + age_days / 14.0)) as i64
}

/// A persistent, queryable index over one or more roots.
/// Entries are kept sorted by path.
#[derive(Debug, Clone, Default)]
pub struct FileIndex {
    roots: Vec<PathBuf>,
    entries: Vec<IndexedEntry>,
    built_unix: i64,
    content: ContentStore,
    /// True when a cap cut the crawl/content/load short; the
    /// index is usable but incomplete.
    truncated: bool,
}

/// Path-free management snapshot of a [`FileIndex`]: everything
/// the index/cache dialog and the agent `files.index_status`
/// verb report, without exposing root paths to callers that
/// only need counts. `roots` is carried for the local UI,
/// which already knows them; agent reporting uses `root_count`
/// only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexStatus {
    pub roots: Vec<PathBuf>,
    /// Number of roots covered. Kept separate from `roots` so
    /// path-free reporting (agent verb) can strip the paths and
    /// still report the count.
    pub root_count: usize,
    pub entries: usize,
    pub files: usize,
    pub folders: usize,
    pub symlinks: usize,
    pub hidden: usize,
    pub total_bytes: u64,
    pub content_docs: usize,
    pub content_terms: usize,
    pub built_unix: i64,
    pub truncated: bool,
    pub estimated_memory_bytes: usize,
}

impl IndexStatus {
    pub fn root_count(&self) -> usize {
        self.root_count
    }
    /// Age of the stored crawl in seconds at `now_unix`
    /// (never negative: a clock step backwards reads as fresh).
    pub fn age_secs(&self, now_unix: i64) -> i64 {
        (now_unix - self.built_unix).max(0)
    }
    /// True when the crawl is older than the app's daily
    /// full-refresh threshold.
    pub fn is_stale(&self, now_unix: i64) -> bool {
        self.age_secs(now_unix) > 86_400
    }
}

impl FileIndex {
    /// Management snapshot (see [`IndexStatus`]).
    pub fn status(&self) -> IndexStatus {
        let mut files = 0usize;
        let mut folders = 0usize;
        let mut symlinks = 0usize;
        let mut hidden = 0usize;
        for entry in &self.entries {
            if entry.is_dir() {
                folders += 1;
            } else {
                files += 1;
            }
            if entry.is_symlink() {
                symlinks += 1;
            }
            if entry.is_hidden() {
                hidden += 1;
            }
        }
        IndexStatus {
            root_count: self.roots.len(),
            roots: self.roots.clone(),
            entries: self.entries.len(),
            files,
            folders,
            symlinks,
            hidden,
            total_bytes: self.total_bytes(),
            content_docs: self.content_doc_count(),
            content_terms: self.content_term_count(),
            built_unix: self.built_unix,
            truncated: self.truncated,
            estimated_memory_bytes: self.estimated_memory_bytes(),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    pub fn roots(&self) -> &[PathBuf] {
        &self.roots
    }
    pub fn entries(&self) -> &[IndexedEntry] {
        &self.entries
    }
    /// When the stored data was crawled (Unix seconds).
    pub fn built_unix(&self) -> i64 {
        self.built_unix
    }
    /// Whether a cap made this index incomplete.
    pub fn is_truncated(&self) -> bool {
        self.truncated
    }
    pub fn entry(&self, path: &Path) -> Option<&IndexedEntry> {
        self.entries
            .binary_search_by(|e| e.path.as_ref().cmp(path))
            .ok()
            .map(|i| &self.entries[i])
    }
    /// Recursive size of an indexed folder (its stored `size`).
    pub fn folder_size(&self, path: &Path) -> Option<u64> {
        self.entry(path).filter(|e| e.is_dir()).map(|e| e.size)
    }
    pub fn total_bytes(&self) -> u64 {
        self.entries
            .iter()
            .filter(|e| !e.is_dir())
            .map(|e| e.size)
            .sum()
    }
    /// Files with indexed contents (searchable via `content:`).
    pub fn content_doc_count(&self) -> usize {
        self.content.docs.len()
    }
    /// Distinct terms in the content index.
    pub fn content_term_count(&self) -> usize {
        self.content.interner.len()
    }

    /// Estimated heap bytes held by this index: vector capacities,
    /// string/path payloads, and a per-allocation overhead
    /// allowance. The default caps keep this under
    /// [`INDEX_MEMORY_BUDGET_BYTES`] even on a huge profile.
    pub fn estimated_memory_bytes(&self) -> usize {
        let roots: usize = self
            .roots
            .iter()
            .map(|r| r.as_os_str().len() + ALLOC_OVERHEAD)
            .sum::<usize>()
            + self.roots.capacity() * std::mem::size_of::<PathBuf>();
        let entries = self.entries.capacity() * std::mem::size_of::<IndexedEntry>()
            + self
                .entries
                .iter()
                .map(|e| e.path.as_os_str().len() + ALLOC_OVERHEAD)
                .sum::<usize>();
        roots + entries + self.content.estimated_bytes()
    }

    /// Crawl `roots` from scratch.
    pub fn build(roots: &[PathBuf]) -> (FileIndex, CrawlStats) {
        Self::build_with(
            roots,
            &IndexOptions::default(),
            &|_| {},
            &AtomicBool::new(false),
        )
        .expect("uncancellable crawl")
    }

    /// Crawl with progress (entries seen so far, called periodically)
    /// and cooperative cancellation. Symlinked dirs are recorded but
    /// not descended; hidden entries are indexed.
    pub fn build_with(
        roots: &[PathBuf],
        options: &IndexOptions,
        progress: &dyn Fn(usize),
        cancel: &AtomicBool,
    ) -> Result<(FileIndex, CrawlStats), IndexError> {
        let (entries, mut stats, _) = crawl(roots, options, None, progress, cancel)?;
        let (content, content_truncated) =
            build_content(&entries, options, None, progress, cancel)?;
        stats.truncated |= content_truncated;
        stats.content_docs = content.docs.len();
        stats.content_bytes = content.excerpt_bytes() as u64;
        let index = FileIndex {
            roots: roots.to_vec(),
            entries,
            built_unix: now_unix(),
            content,
            truncated: stats.truncated,
        };
        Ok((index, stats))
    }

    /// Incremental update: reuse subtrees of directories whose mtime
    /// is unchanged. See the module docs for the in-place-edit
    /// blind spot.
    pub fn update(
        &mut self,
        roots: &[PathBuf],
        options: &IndexOptions,
        progress: &dyn Fn(usize),
        cancel: &AtomicBool,
    ) -> Result<UpdateStats, IndexError> {
        self.rebuild(roots, options, true, progress, cancel)
    }

    /// Full re-crawl diffed against the stored entries; also notices
    /// in-place file edits.
    pub fn refresh(
        &mut self,
        roots: &[PathBuf],
        options: &IndexOptions,
        progress: &dyn Fn(usize),
        cancel: &AtomicBool,
    ) -> Result<UpdateStats, IndexError> {
        self.rebuild(roots, options, false, progress, cancel)
    }

    fn rebuild(
        &mut self,
        roots: &[PathBuf],
        options: &IndexOptions,
        prune: bool,
        progress: &dyn Fn(usize),
        cancel: &AtomicBool,
    ) -> Result<UpdateStats, IndexError> {
        let old = std::mem::take(&mut self.entries);
        let mut old_content = std::mem::take(&mut self.content);
        // The inverted index is derived state and not needed to
        // reuse documents; dropping it (and the lookup slots)
        // lowers the old+new peak while rebuilding. It is
        // rebuilt by `finalize` if the rebuild fails.
        drop(std::mem::take(&mut old_content.postings));
        drop(std::mem::take(&mut old_content.posting_offsets));
        drop(std::mem::take(&mut old_content.interner.slots));
        let crawled = crawl(
            roots,
            options,
            if prune {
                Some((&old, self.built_unix))
            } else {
                None
            },
            progress,
            cancel,
        )
        .and_then(|(entries, crawl_stats, pruned)| {
            // Unchanged files reuse their stored tokens; only new or
            // edited text files are re-read.
            let (content, content_truncated) = build_content(
                &entries,
                options,
                Some((&old, &old_content)),
                progress,
                cancel,
            )?;
            Ok((entries, crawl_stats, pruned, content, content_truncated))
        });
        let (entries, crawl_stats, pruned, content, content_truncated) = match crawled {
            Ok(v) => v,
            Err(e) => {
                self.entries = old; // stay usable on failure/cancel
                old_content.finalize();
                self.content = old_content;
                return Err(e);
            }
        };
        // Both entry lists are sorted by path: diff with a merge
        // walk instead of hash maps duplicating every path.
        let mut stats = UpdateStats {
            pruned_dirs: pruned,
            rescanned_dirs: crawl_stats.dirs.saturating_sub(pruned),
            skipped: crawl_stats.skipped,
            truncated: crawl_stats.truncated || content_truncated,
            ..Default::default()
        };
        let (mut old_i, mut new_i) = (0usize, 0usize);
        while old_i < old.len() && new_i < entries.len() {
            match old[old_i].path.cmp(&entries[new_i].path) {
                std::cmp::Ordering::Less => {
                    stats.removed += 1;
                    old_i += 1;
                }
                std::cmp::Ordering::Greater => {
                    stats.added += 1;
                    new_i += 1;
                }
                std::cmp::Ordering::Equal => {
                    if old[old_i].same_state(&entries[new_i]) {
                        stats.unchanged += 1;
                    } else {
                        stats.changed += 1;
                    }
                    old_i += 1;
                    new_i += 1;
                }
            }
        }
        stats.removed += old.len() - old_i;
        stats.added += entries.len() - new_i;
        // Release the old index before installing the new one so
        // peak RAM is not old + new for longer than the crawl.
        drop(old);
        drop(old_content);
        self.entries = entries;
        self.content = content;
        self.truncated = stats.truncated;
        self.roots = roots.to_vec();
        self.built_unix = now_unix();
        Ok(stats)
    }

    /// Run an Everything-style query (see [`crate::search`]).
    /// Results are sorted by name (natural order), then path.
    pub fn search(&self, query_text: &str) -> Vec<&IndexedEntry> {
        self.search_limit(query_text, usize::MAX).0
    }

    /// Like [`FileIndex::search`] but caps returned results;
    /// also returns the total match count.
    pub fn search_limit(&self, query_text: &str, limit: usize) -> (Vec<&IndexedEntry>, usize) {
        let (hits, total) = self.search_hits_limit(query_text, limit);
        (hits.into_iter().map(|h| h.entry).collect(), total)
    }

    /// Search with content snippets. `content:` phrases are answered
    /// from the inverted index (all phrases must match); results
    /// are ranked by match count, then name. Without content terms
    /// this is the plain name/operator search, sorted by name.
    pub fn search_hits_limit(&self, query_text: &str, limit: usize) -> (Vec<SearchHit<'_>>, usize) {
        let query = parse_query(query_text);
        let phrases = query.content_phrases();
        let excluded = self.content_excluded_entries(&query.negated_content_phrases());
        // Entry index -> occurrence score, for content queries.
        let content_scores: Option<HashMap<u32, usize>> = if phrases.is_empty() {
            None
        } else {
            Some(self.content_match_scores(&phrases))
        };
        let mut scored: Vec<(u32, &IndexedEntry, usize)> = self
            .entries
            .iter()
            .enumerate()
            .filter(|(_, e)| {
                let name = e.name();
                let extension = e.extension();
                query.matches_fields(&MatchFields {
                    name: &name,
                    path: &e.path,
                    is_dir: e.is_dir(),
                    size: e.size,
                    modified_unix: e.modified_unix,
                    extension: &extension,
                })
            })
            .filter_map(|(i, e)| {
                if excluded.contains(&(i as u32)) {
                    return None;
                }
                match &content_scores {
                    None => Some((i as u32, e, 0)),
                    Some(scores) => scores.get(&(i as u32)).map(|&s| (i as u32, e, s)),
                }
            })
            .collect();
        let total = scored.len();
        let by_rank = |(_, a, sa): &(u32, &IndexedEntry, usize),
                       (_, b, sb): &(u32, &IndexedEntry, usize)| {
            sb.cmp(sa)
                .then_with(|| natural_cmp(&a.name(), &b.name()))
                .then_with(|| a.path.cmp(&b.path))
        };
        // Only the first `limit` results are shown: partition
        // them out instead of sorting every match (a common
        // substring can match most of a 300k-entry index).
        if limit > 0 && limit < scored.len() {
            scored.select_nth_unstable_by(limit, by_rank);
            scored.truncate(limit);
        }
        scored.sort_by(by_rank);
        scored.truncate(limit);
        let hits = scored
            .into_iter()
            .enumerate()
            .map(|(i, (entry_idx, entry, _))| SearchHit {
                entry,
                snippet: if phrases.is_empty() {
                    None
                } else {
                    self.snippet_for(entry_idx, &entry.path, &phrases, i < 60)
                },
            })
            .collect();
        (hits, total)
    }

    /// Relevance-ranked search: name match quality, content
    /// occurrences and mtime recency combined, with the score
    /// breakdown per hit. Operator terms (`ext:`, `size:`,
    /// `modified:`, `path:`, `kind:`, `content:`) filter as in
    /// [`FileIndex::search`]; plain terms must substring/wildcard
    /// match the name (fuzzy subsequence is the overlay's job).
    /// Pure-operator queries rank by recency. Ties break by
    /// natural name order, then path, so ordering is stable.
    pub fn search_ranked_limit(
        &self,
        query_text: &str,
        limit: usize,
        now_unix: i64,
    ) -> (Vec<RankedHit<'_>>, usize) {
        let query = parse_query(query_text);
        let phrases = query.content_phrases();
        let excluded = self.content_excluded_entries(&query.negated_content_phrases());
        let content_scores: Option<HashMap<u32, usize>> = if phrases.is_empty() {
            None
        } else {
            Some(self.content_match_scores(&phrases))
        };
        let mut scored: Vec<(u32, &IndexedEntry, i64, i64, i64, usize)> = Vec::new();
        for (i, e) in self.entries.iter().enumerate() {
            let name = e.name();
            let extension = e.extension();
            if !query.matches_fields(&MatchFields {
                name: &name,
                path: &e.path,
                is_dir: e.is_dir(),
                size: e.size,
                modified_unix: e.modified_unix,
                extension: &extension,
            }) {
                continue;
            }
            if excluded.contains(&(i as u32)) {
                continue;
            }
            let occurrences = match &content_scores {
                None => 0,
                Some(scores) => match scores.get(&(i as u32)) {
                    Some(&n) => n,
                    None => continue,
                },
            };
            let name_lower = name.to_lowercase();
            // None = no positive name terms (pure-operator or
            // content query): neutral score, recency decides.
            // OR groups score their best alternative and duplicate
            // terms already collapsed at parse time.
            let name_score: i64 = query.name_score(&name_lower).unwrap_or(100);
            let content_score = ((occurrences as i64) * 30).min(240);
            let recency = recency_score(e.modified_unix, now_unix);
            let mut total = name_score + content_score + recency;
            if e.is_hidden() {
                total -= 40;
            }
            if e.is_dir() {
                total += 5;
            }
            scored.push((i as u32, e, total, name_score, recency, occurrences));
        }
        let total_matches = scored.len();
        let by_rank = |a: &(u32, &IndexedEntry, i64, i64, i64, usize),
                       b: &(u32, &IndexedEntry, i64, i64, i64, usize)| {
            b.2.cmp(&a.2)
                .then_with(|| natural_cmp(&a.1.name(), &b.1.name()))
                .then_with(|| a.1.path.cmp(&b.1.path))
        };
        if limit > 0 && limit < scored.len() {
            scored.select_nth_unstable_by(limit, by_rank);
            scored.truncate(limit);
        }
        scored.sort_by(by_rank);
        scored.truncate(limit);
        let hits = scored
            .into_iter()
            .enumerate()
            .map(
                |(i, (entry_idx, entry, score, name_score, recency, occurrences))| RankedHit {
                    entry,
                    snippet: if phrases.is_empty() {
                        None
                    } else {
                        self.snippet_for(entry_idx, &entry.path, &phrases, i < 60)
                    },
                    score,
                    name_score,
                    content_score: ((occurrences as i64) * 30).min(240),
                    recency_score: recency,
                    content_occurrences: occurrences,
                },
            )
            .collect();
        (hits, total_matches)
    }

    /// Entries whose body matches any negated phrase
    /// (`!content:x`): excluded from results. Union, not the
    /// AND semantics of positive phrases.
    fn content_excluded_entries(&self, phrases: &[&[String]]) -> std::collections::HashSet<u32> {
        let mut excluded = std::collections::HashSet::new();
        for phrase in phrases {
            for doc in self.phrase_scores(phrase).into_keys() {
                excluded.insert(self.content.docs[doc].entry);
            }
        }
        excluded
    }

    /// Entries matching every phrase, with total occurrence count.
    fn content_match_scores(&self, phrases: &[&[String]]) -> HashMap<u32, usize> {
        let mut scores: Option<HashMap<usize, usize>> = None;
        for phrase in phrases {
            let phrase_scores = self.phrase_scores(phrase);
            scores = Some(match scores {
                None => phrase_scores,
                Some(mut acc) => {
                    acc.retain(|doc, _| phrase_scores.contains_key(doc));
                    for (doc, score) in &mut acc {
                        *score += phrase_scores[doc];
                    }
                    acc
                }
            });
            if scores.as_ref().is_some_and(|s| s.is_empty()) {
                break;
            }
        }
        scores
            .unwrap_or_default()
            .into_iter()
            .map(|(doc, score)| (self.content.docs[doc].entry, score))
            .collect()
    }

    /// Occurrences of one phrase per document (doc index -> count).
    fn phrase_scores(&self, phrase: &[String]) -> HashMap<usize, usize> {
        let mut out: HashMap<usize, usize> = HashMap::new();
        if phrase.is_empty() {
            return out;
        }
        let Some(term_ids) = phrase
            .iter()
            .map(|term| self.content.interner.get(term))
            .collect::<Option<Vec<u32>>>()
        else {
            return out;
        };
        let first = term_ids[0] as usize;
        let docs = &self.content.postings[self.content.posting_offsets[first] as usize
            ..self.content.posting_offsets[first + 1] as usize];
        for &doc in docs {
            let doc = doc as usize;
            let Some(positions) = self.content.positions_of(doc, term_ids[0]) else {
                continue;
            };
            if term_ids.len() == 1 {
                out.insert(doc, positions.len());
                continue;
            }
            let Some(others) = term_ids[1..]
                .iter()
                .map(|&term| self.content.positions_of(doc, term))
                .collect::<Option<Vec<_>>>()
            else {
                continue;
            };
            let count = positions
                .iter()
                .filter(|&&start| {
                    others
                        .iter()
                        .enumerate()
                        .all(|(i, pos)| pos.binary_search(&(start + 1 + i as u32)).is_ok())
                })
                .count();
            if count > 0 {
                out.insert(doc, count);
            }
        }
        out
    }

    fn snippet_for(
        &self,
        entry_idx: u32,
        path: &Path,
        phrases: &[&[String]],
        allow_file_read: bool,
    ) -> Option<Snippet> {
        if let Ok(i) = self
            .content
            .docs
            .binary_search_by(|d| d.entry.cmp(&entry_idx))
        {
            if let Some(snippet) = make_snippet(&self.content.docs[i].excerpt, phrases) {
                return Some(snippet);
            }
        }
        // Match is past the stored excerpt: read the file (bounded
        // to the first hits so a keystroke never reads hundreds).
        if allow_file_read {
            if let Some(text) = read_text_file(path, MAX_CONTENT_BYTES) {
                return make_snippet(&text, phrases);
            }
        }
        None
    }

    /// Serialize to the binary format.
    pub fn to_bytes(&self) -> Vec<u8> {
        // Pre-size from the payload so serialization does not hold
        // two copies of the buffer while growing.
        let mut capacity = 64usize;
        for root in &self.roots {
            capacity += 4 + root.as_os_str().len();
        }
        for e in &self.entries {
            capacity += 30 + e.path.as_os_str().len();
        }
        for term in &self.content.interner.terms {
            capacity += 4 + term.len();
        }
        for doc in &self.content.docs {
            capacity += 12 + doc.excerpt.len();
        }
        capacity += self.content.doc_terms.len() * 8 + self.content.positions.len() * 4;
        let mut out = Vec::with_capacity(capacity);
        self.write_to(&mut out).expect("writing to a Vec");
        out
    }

    /// Stream the binary format to `out`, appending the CRC
    /// trailer. Used by [`FileIndex::save`] so the serialized
    /// form never sits in RAM next to the index.
    fn write_to<W: Write>(&self, out: W) -> io::Result<()> {
        let mut w = CrcWriter {
            inner: out,
            crc_state: 0xFFFF_FFFF,
        };
        w.write_all(MAGIC)?;
        w.u32(VERSION)?;
        w.i64(self.built_unix)?;
        w.u32(self.roots.len() as u32)?;
        for root in &self.roots {
            w.string(&root.to_string_lossy())?;
        }
        w.u32(self.entries.len() as u32)?;
        for e in &self.entries {
            w.string(&e.path.to_string_lossy())?;
            w.u64(e.size)?;
            w.i64(e.modified_unix)?;
            w.u32(e.modified_nanos)?;
            w.write_all(&[kind_to_u8(e.kind), e.flags])?;
        }
        // Term dictionary (v3): each term string once, documents
        // below reference terms by id.
        w.u32(self.content.interner.len() as u32)?;
        for term in &self.content.interner.terms {
            w.string(term)?;
        }
        w.u32(self.content.docs.len() as u32)?;
        for doc in 0..self.content.docs.len() {
            w.u32(self.content.docs[doc].entry)?;
            w.string(&self.content.docs[doc].excerpt)?;
            let (start, end) = self.content.term_range(doc);
            w.u32((end - start) as u32)?;
            for i in start..end {
                let pair = self.content.doc_terms[i];
                let pos_end = if i + 1 < end {
                    self.content.doc_terms[i + 1].pos_start
                } else {
                    self.content.pos_range(doc).1 as u32
                };
                w.u32(pair.term)?;
                w.u32(pos_end - pair.pos_start)?;
                for &pos in &self.content.positions[pair.pos_start as usize..pos_end as usize] {
                    w.u32(pos)?;
                }
            }
        }
        let crc = w.crc_state ^ 0xFFFF_FFFF;
        w.inner.write_all(&crc.to_le_bytes())
    }

    /// Parse the binary format; validates magic, version, CRC and
    /// every length. The same caps as a fresh crawl are enforced:
    /// excess entries/documents/terms in an oversized (e.g. older)
    /// index are parsed through and skipped, never stored.
    pub fn from_bytes(bytes: &[u8]) -> Result<FileIndex, IndexError> {
        Self::parse(io::Cursor::new(bytes), bytes.len() as u64)
    }

    fn parse<R: Read>(inner: R, total_len: u64) -> Result<FileIndex, IndexError> {
        if total_len < (MAGIC.len() + 4) as u64 {
            return Err(IndexError::Corrupt("too short".into()));
        }
        let mut r = Reader {
            inner,
            remaining: total_len - 4,
            crc_state: 0xFFFF_FFFF,
        };
        if r.bytes(MAGIC.len())? != MAGIC {
            return Err(IndexError::Corrupt("bad magic".into()));
        }
        let version = r.u32()?;
        if !(1..=VERSION).contains(&version) {
            return Err(IndexError::UnsupportedVersion(version));
        }
        let built_unix = r.i64()?;
        let root_count = r.u32()?;
        if root_count > 1024 {
            return Err(IndexError::Corrupt(format!(
                "root count {root_count} too large"
            )));
        }
        let mut roots = Vec::with_capacity(root_count as usize);
        for _ in 0..root_count {
            roots.push(PathBuf::from(r.string(MAX_PATH_STRING_BYTES)?));
        }
        // Entries: keep at most the default cap (and path-byte
        // budget); parse through and drop the rest.
        let entry_count = r.u32()?;
        let mut entries: Vec<IndexedEntry> =
            Vec::with_capacity((entry_count as usize).min(DEFAULT_MAX_ENTRIES));
        let mut path_bytes = 0usize;
        let mut truncated = false;
        for _ in 0..entry_count {
            let path = r.string(MAX_PATH_STRING_BYTES)?;
            let size = r.u64()?;
            let modified_unix = r.i64()?;
            let modified_nanos = r.u32()?;
            let kind = kind_from_u8(r.u8()?);
            let flags = r.u8()?;
            if entries.len() >= DEFAULT_MAX_ENTRIES
                || path_bytes + path.len() > MAX_INDEXED_PATH_BYTES
            {
                truncated = true;
                continue;
            }
            path_bytes += path.len();
            entries.push(IndexedEntry {
                path: PathBuf::from(path).into_boxed_path(),
                size,
                modified_unix,
                modified_nanos,
                kind,
                flags: flags & (FLAG_DIR | FLAG_HIDDEN | FLAG_SYMLINK),
            });
        }
        // Content documents reference entries by their index in
        // the file. Entries we write are sorted, so kept entries
        // are normally already in order and the mapping is the
        // identity; sort/deduplicate (with a remap) only when a
        // foreign file is not.
        let kept = entries.len();
        let sorted_unique = entries.windows(2).all(|w| w[0].path < w[1].path);
        let remap: Option<Vec<u32>> = if sorted_unique {
            None
        } else {
            let mut indexed: Vec<(u32, IndexedEntry)> = entries
                .into_iter()
                .enumerate()
                .map(|(i, e)| (i as u32, e))
                .collect();
            indexed.sort_by(|a, b| a.1.path.cmp(&b.1.path));
            let mut remap = vec![u32::MAX; kept];
            let mut sorted = Vec::with_capacity(kept);
            for (orig, entry) in indexed {
                if sorted
                    .last()
                    .is_some_and(|last: &IndexedEntry| last.path == entry.path)
                {
                    truncated = true;
                    continue;
                }
                remap[orig as usize] = sorted.len() as u32;
                sorted.push(entry);
            }
            entries = sorted;
            Some(remap)
        };
        let map_entry = |orig: u32| -> Option<u32> {
            match &remap {
                None => ((orig as usize) < kept).then_some(orig),
                Some(remap) => remap.get(orig as usize).copied().filter(|&i| i != u32::MAX),
            }
        };

        let mut content = ContentStore::default();
        if version >= 2 {
            // v3 dictionary: file term id -> stored term id.
            // Only the first dictionary-cap ids can ever be
            // stored, so the mapping is bounded too.
            let mut dict_map: Vec<u32> = Vec::new();
            if version >= 3 {
                let dict_count = r.u32()?;
                content.interner.reserve(dict_count as usize);
                dict_map.reserve((dict_count as usize).min(MAX_DISTINCT_TERMS));
                for _ in 0..dict_count {
                    let term = r.string(MAX_TERM_STRING_BYTES)?;
                    if dict_map.len() >= MAX_DISTINCT_TERMS {
                        truncated = true;
                        continue;
                    }
                    match content.interner.intern(&term) {
                        Some(id) => dict_map.push(id),
                        None => {
                            truncated = true;
                            dict_map.push(u32::MAX);
                        }
                    }
                }
            }
            let doc_count = r.u32()?;
            content
                .docs
                .reserve((doc_count as usize).min(DEFAULT_MAX_CONTENT_DOCS));
            content
                .doc_terms
                .reserve((doc_count as usize * 128).min(MAX_CONTENT_TERM_PAIRS));
            content
                .positions
                .reserve((doc_count as usize * 256).min(MAX_CONTENT_POSITIONS));
            if version < 3 {
                content.interner.reserve(32_768);
            }
            let mut excerpt_bytes = 0usize;
            for _ in 0..doc_count {
                let entry_orig = r.u32()?;
                let excerpt = r.string(MAX_EXCERPT_STRING_BYTES)?;
                let term_count = r.u32()?;
                let entry = map_entry(entry_orig);
                let keep = entry.is_some() && content.docs.len() < DEFAULT_MAX_CONTENT_DOCS;
                if !keep {
                    truncated = true;
                }
                let mut terms: Vec<(u32, Vec<u32>)> = Vec::new();
                for _ in 0..term_count {
                    // Resolve the term id (v2 stores the string
                    // per document; v3 stores a dictionary id).
                    let term_id = if version >= 3 {
                        let file_id = r.u32()?;
                        dict_map
                            .get(file_id as usize)
                            .copied()
                            .filter(|&id| id != u32::MAX)
                    } else {
                        let term = r.string(MAX_TERM_STRING_BYTES)?;
                        if keep && terms.len() < MAX_TERMS_PER_DOC {
                            match content.interner.intern(&term) {
                                Some(id) => Some(id),
                                None => {
                                    truncated = true;
                                    None
                                }
                            }
                        } else {
                            None
                        }
                    };
                    let pos_count = r.u32()?;
                    let keep_term = keep && term_id.is_some() && terms.len() < MAX_TERMS_PER_DOC;
                    if keep && term_id.is_some() && terms.len() >= MAX_TERMS_PER_DOC {
                        truncated = true;
                    }
                    if keep_term {
                        let kept_positions = (pos_count as usize).min(MAX_POSITIONS_PER_TERM);
                        let mut positions = Vec::with_capacity(kept_positions);
                        for _ in 0..kept_positions {
                            positions.push(r.u32()?);
                        }
                        if pos_count as usize > kept_positions {
                            r.skip((pos_count as u64 - kept_positions as u64) * 4)?;
                        }
                        terms.push((term_id.unwrap(), positions));
                    } else {
                        r.skip(pos_count as u64 * 4)?;
                    }
                }
                if !keep {
                    continue;
                }
                normalize_terms(&mut terms);
                let pairs = terms.len();
                let positions: usize = terms.iter().map(|(_, p)| p.len()).sum();
                if content.doc_terms.len() + pairs > MAX_CONTENT_TERM_PAIRS
                    || content.positions.len() + positions > MAX_CONTENT_POSITIONS
                {
                    truncated = true;
                    continue;
                }
                let remaining_excerpt =
                    DEFAULT_MAX_CONTENT_EXCERPT_BYTES.saturating_sub(excerpt_bytes);
                let full = excerpt_prefix(&excerpt, EXCERPT_CHARS, usize::MAX);
                let excerpt = if full.len() > remaining_excerpt {
                    truncated = true;
                    excerpt_prefix(&full, EXCERPT_CHARS, remaining_excerpt)
                } else {
                    full
                };
                excerpt_bytes += excerpt.len();
                let term_slices: Vec<(u32, &[u32])> =
                    terms.iter().map(|(id, p)| (*id, p.as_slice())).collect();
                content.append_doc(entry.unwrap(), excerpt, &term_slices);
            }
        }
        if r.remaining != 0 {
            return Err(IndexError::Corrupt("trailing bytes".into()));
        }
        // CRC trailer (not itself covered by the CRC).
        let mut crc_bytes = [0u8; 4];
        r.inner
            .read_exact(&mut crc_bytes)
            .map_err(|e| IndexError::Corrupt(format!("missing crc: {e}")))?;
        if u32::from_le_bytes(crc_bytes) != (r.crc_state ^ 0xFFFF_FFFF) {
            return Err(IndexError::Corrupt("crc mismatch".into()));
        }
        content.finalize();
        shrink_vec(&mut entries);
        Ok(FileIndex {
            roots,
            entries,
            built_unix,
            content,
            truncated,
        })
    }

    /// Save atomically (temp sibling + rename), creating parent
    /// dirs. Streamed: the serialized bytes are never held in RAM.
    pub fn save(&self, path: &Path) -> Result<(), IndexError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let tmp = path.with_extension("bin.tmp");
        let result = (|| -> io::Result<()> {
            let file = fs::File::create(&tmp)?;
            let mut writer = BufWriter::with_capacity(64 * 1024, file);
            self.write_to(&mut writer)?;
            writer.flush()
        })();
        if let Err(e) = result {
            let _ = fs::remove_file(&tmp);
            return Err(e.into());
        }
        fs::rename(&tmp, path)?;
        Ok(())
    }

    /// Load from disk, streaming the parse so the file bytes are
    /// never held in RAM next to the index.
    pub fn load(path: &Path) -> Result<FileIndex, IndexError> {
        let file = fs::File::open(path)?;
        let total_len = file.metadata()?.len();
        Self::parse(BufReader::with_capacity(64 * 1024, file), total_len)
    }
}

/// Writer that accumulates the CRC of everything written.
struct CrcWriter<W: Write> {
    inner: W,
    crc_state: u32,
}
impl<W: Write> Write for CrcWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.crc_state = crc32_update(self.crc_state, &buf[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}
impl<W: Write> CrcWriter<W> {
    fn u32(&mut self, v: u32) -> io::Result<()> {
        self.write_all(&v.to_le_bytes())
    }
    fn u64(&mut self, v: u64) -> io::Result<()> {
        self.write_all(&v.to_le_bytes())
    }
    fn i64(&mut self, v: i64) -> io::Result<()> {
        self.write_all(&v.to_le_bytes())
    }
    fn string(&mut self, s: &str) -> io::Result<()> {
        self.u32(s.len() as u32)?;
        self.write_all(s.as_bytes())
    }
}

/// Streaming reader bounded by the body length (everything
/// before the CRC trailer), accumulating the CRC as it goes.
/// Every allocation is bounded by a caller-supplied cap and by
/// the remaining body length, so a corrupt or oversized file
/// cannot force a huge allocation before the CRC is checked.
struct Reader<R: Read> {
    inner: R,
    remaining: u64,
    crc_state: u32,
}
impl<R: Read> Reader<R> {
    fn take_exact(&mut self, buf: &mut [u8]) -> Result<(), IndexError> {
        if buf.len() as u64 > self.remaining {
            return Err(IndexError::Corrupt("unexpected end".into()));
        }
        self.inner.read_exact(buf).map_err(|e| {
            if e.kind() == io::ErrorKind::UnexpectedEof {
                IndexError::Corrupt("unexpected end".into())
            } else {
                IndexError::Io(e)
            }
        })?;
        self.crc_state = crc32_update(self.crc_state, buf);
        self.remaining -= buf.len() as u64;
        Ok(())
    }
    fn bytes(&mut self, n: usize) -> Result<Vec<u8>, IndexError> {
        let mut buf = vec![0u8; n];
        self.take_exact(&mut buf)?;
        Ok(buf)
    }
    fn skip(&mut self, mut n: u64) -> Result<(), IndexError> {
        if n > self.remaining {
            return Err(IndexError::Corrupt("unexpected end".into()));
        }
        let mut buf = [0u8; 8192];
        while n > 0 {
            let chunk = (n as usize).min(buf.len());
            self.take_exact(&mut buf[..chunk])?;
            n -= chunk as u64;
        }
        Ok(())
    }
    fn u8(&mut self) -> Result<u8, IndexError> {
        let mut buf = [0u8; 1];
        self.take_exact(&mut buf)?;
        Ok(buf[0])
    }
    fn u32(&mut self) -> Result<u32, IndexError> {
        let mut buf = [0u8; 4];
        self.take_exact(&mut buf)?;
        Ok(u32::from_le_bytes(buf))
    }
    fn u64(&mut self) -> Result<u64, IndexError> {
        let mut buf = [0u8; 8];
        self.take_exact(&mut buf)?;
        Ok(u64::from_le_bytes(buf))
    }
    fn i64(&mut self) -> Result<i64, IndexError> {
        let mut buf = [0u8; 8];
        self.take_exact(&mut buf)?;
        Ok(i64::from_le_bytes(buf))
    }
    fn string(&mut self, max_len: usize) -> Result<String, IndexError> {
        let len = self.u32()? as usize;
        if len > max_len {
            return Err(IndexError::Corrupt(format!(
                "string of {len} bytes too large"
            )));
        }
        let bytes = self.bytes(len)?;
        String::from_utf8(bytes).map_err(|_| IndexError::Corrupt("string is not utf-8".into()))
    }
}

fn kind_to_u8(kind: Kind) -> u8 {
    match kind {
        Kind::Folder => 0,
        Kind::Image => 1,
        Kind::Video => 2,
        Kind::Audio => 3,
        Kind::Document => 4,
        Kind::Spreadsheet => 5,
        Kind::Presentation => 6,
        Kind::Archive => 7,
        Kind::Code => 8,
        Kind::Text => 9,
        Kind::Executable => 10,
        Kind::Link => 11,
        Kind::Other => 12,
    }
}
fn kind_from_u8(v: u8) -> Kind {
    match v {
        0 => Kind::Folder,
        1 => Kind::Image,
        2 => Kind::Video,
        3 => Kind::Audio,
        4 => Kind::Document,
        5 => Kind::Spreadsheet,
        6 => Kind::Presentation,
        7 => Kind::Archive,
        8 => Kind::Code,
        9 => Kind::Text,
        10 => Kind::Executable,
        11 => Kind::Link,
        _ => Kind::Other,
    }
}

/// Tokenize eligible text files into content documents. When `old`
/// is given, files whose size/mtime/kind are unchanged reuse their
/// stored document (terms remapped through the dictionary) instead
/// of being re-read. Both entry lists and the old documents are
/// sorted, so reuse lookup is a merge walk — no path hash maps.
fn build_content(
    entries: &[IndexedEntry],
    options: &IndexOptions,
    old: Option<(&[IndexedEntry], &ContentStore)>,
    progress: &dyn Fn(usize),
    cancel: &AtomicBool,
) -> Result<(ContentStore, bool), IndexError> {
    let mut store = ContentStore::default();
    if !options.index_content {
        return Ok((store, false));
    }
    let max_docs = if options.max_content_docs == 0 {
        DEFAULT_MAX_CONTENT_DOCS
    } else {
        options.max_content_docs
    };
    let max_excerpt = if options.max_content_excerpt_bytes == 0 {
        DEFAULT_MAX_CONTENT_EXCERPT_BYTES
    } else {
        options.max_content_excerpt_bytes
    };
    let mut excerpt_bytes = 0usize;
    let mut truncated = false;
    let (old_entries, old_store): (&[IndexedEntry], Option<&ContentStore>) = match old {
        Some((entries, store)) => (entries, Some(store)),
        None => (&[], None),
    };
    let mut old_entry_i = 0usize;
    let mut old_doc_i = 0usize;
    // Reserve arenas from the old store's sizes (or a modest
    // starting chunk) to avoid doubling copies at peak.
    match old_store {
        Some(old_store) => {
            store.docs.reserve(old_store.docs.len().min(max_docs));
            store
                .doc_terms
                .reserve(old_store.doc_terms.len().min(MAX_CONTENT_TERM_PAIRS));
            store
                .positions
                .reserve(old_store.positions.len().min(MAX_CONTENT_POSITIONS));
            store.interner.reserve(old_store.interner.len());
        }
        None => {
            store.docs.reserve(max_docs.min(1024));
            store.doc_terms.reserve(65_536);
            store.positions.reserve(131_072);
        }
    }

    for (i, entry) in entries.iter().enumerate() {
        if i % 512 == 0 {
            if cancel.load(Ordering::Relaxed) {
                return Err(IndexError::Cancelled);
            }
            // Honest progress during the content phase too (this
            // phase previously ran silent for tens of minutes),
            // and yield so background indexing stays polite.
            progress(entries.len());
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        if store.docs.len() >= max_docs {
            truncated = true;
            break;
        }
        if entry.is_dir()
            || entry.is_symlink()
            || !is_indexable_text(&entry.path, entry.size, options.max_content_bytes)
        {
            continue;
        }
        // Merge-walk the old index to this entry.
        while old_entry_i < old_entries.len() && old_entries[old_entry_i].path < entry.path {
            old_entry_i += 1;
        }
        let reusable = old_store.and_then(|old_store| {
            let prev = old_entries.get(old_entry_i)?;
            if prev.path != entry.path || !prev.same_state(entry) {
                return None;
            }
            while old_doc_i < old_store.docs.len()
                && (old_store.docs[old_doc_i].entry as usize) < old_entry_i
            {
                old_doc_i += 1;
            }
            let doc = old_store.docs.get(old_doc_i)?;
            (doc.entry as usize == old_entry_i).then_some((old_store, old_doc_i))
        });
        if let Some((old_store, doc_idx)) = reusable {
            let (term_start, term_end) = old_store.term_range(doc_idx);
            let kept_terms = (term_end - term_start).min(MAX_TERMS_PER_DOC);
            let kept_positions: usize = (0..kept_terms)
                .map(|j| {
                    let pair = old_store.doc_terms[term_start + j];
                    let pos_end = if term_start + j + 1 < term_end {
                        old_store.doc_terms[term_start + j + 1].pos_start
                    } else {
                        old_store.pos_range(doc_idx).1 as u32
                    };
                    ((pos_end - pair.pos_start) as usize).min(MAX_POSITIONS_PER_TERM)
                })
                .sum();
            if store.doc_terms.len() + kept_terms > MAX_CONTENT_TERM_PAIRS
                || store.positions.len() + kept_positions > MAX_CONTENT_POSITIONS
            {
                truncated = true;
                break;
            }
            // Remap term ids into the new dictionary.
            let mut terms: Vec<(u32, &[u32])> = Vec::with_capacity(kept_terms);
            for j in 0..kept_terms {
                let pair = old_store.doc_terms[term_start + j];
                let pos_end = if term_start + j + 1 < term_end {
                    old_store.doc_terms[term_start + j + 1].pos_start
                } else {
                    old_store.pos_range(doc_idx).1 as u32
                };
                let positions = &old_store.positions[pair.pos_start as usize
                    ..(pair.pos_start as usize
                        + ((pos_end - pair.pos_start) as usize).min(MAX_POSITIONS_PER_TERM))];
                match store
                    .interner
                    .intern(&old_store.interner.terms[pair.term as usize])
                {
                    Some(id) => terms.push((id, positions)),
                    None => truncated = true,
                }
            }
            terms.sort_by_key(|&(term, _)| term);
            terms.dedup_by_key(|&mut (term, _)| term);
            let remaining = max_excerpt.saturating_sub(excerpt_bytes);
            let full = excerpt_prefix(&old_store.docs[doc_idx].excerpt, EXCERPT_CHARS, usize::MAX);
            let excerpt = if full.len() > remaining {
                truncated = true;
                excerpt_prefix(&full, EXCERPT_CHARS, remaining)
            } else {
                full
            };
            excerpt_bytes += excerpt.len();
            store.append_doc(i as u32, excerpt, &terms);
            continue;
        }
        let Some(text) = read_text_file(&entry.path, options.max_content_bytes) else {
            continue;
        };
        // Collect this document's terms by interned id. The map
        // is per-document and bounded by the terms-per-doc cap;
        // terms beyond the cap are never interned, so they do
        // not pollute the dictionary.
        let mut doc_terms: HashMap<u32, Vec<u32>> = HashMap::new();
        for token in tokenize_content(&text) {
            let id = match store.interner.get(&token.term) {
                Some(id) => {
                    if !doc_terms.contains_key(&id) && doc_terms.len() >= MAX_TERMS_PER_DOC {
                        continue;
                    }
                    id
                }
                None => {
                    if doc_terms.len() >= MAX_TERMS_PER_DOC {
                        continue;
                    }
                    match store.interner.intern(&token.term) {
                        Some(id) => id,
                        None => {
                            truncated = true;
                            continue;
                        }
                    }
                }
            };
            let positions = doc_terms.entry(id).or_default();
            if positions.len() < MAX_POSITIONS_PER_TERM && positions.last() != Some(&token.position)
            {
                positions.push(token.position);
            }
        }
        let pairs = doc_terms.len();
        let positions: usize = doc_terms.values().map(|p| p.len()).sum();
        if store.doc_terms.len() + pairs > MAX_CONTENT_TERM_PAIRS
            || store.positions.len() + positions > MAX_CONTENT_POSITIONS
        {
            truncated = true;
            break;
        }
        let mut terms: Vec<(u32, Vec<u32>)> = doc_terms.into_iter().collect();
        terms.sort_by_key(|&(term, _)| term);
        let remaining = max_excerpt.saturating_sub(excerpt_bytes);
        let full = excerpt_prefix(&text, EXCERPT_CHARS, usize::MAX);
        let excerpt = if full.len() > remaining {
            truncated = true;
            excerpt_prefix(&full, EXCERPT_CHARS, remaining)
        } else {
            full
        };
        excerpt_bytes += excerpt.len();
        let term_slices: Vec<(u32, &[u32])> =
            terms.iter().map(|(id, p)| (*id, p.as_slice())).collect();
        store.append_doc(i as u32, excerpt, &term_slices);
    }
    store.finalize();
    Ok((store, truncated))
}

/// Core crawl. When `old` is given (sorted by path), directories
/// whose mtime matches the stored entry reuse their stored subtree
/// without being re-read; returns how many dirs were pruned.
///
/// No path-keyed hash maps: the directory stack holds entry
/// indices, roots contained in other roots are dropped up front
/// (so subtrees are disjoint), duplicates from aliased roots are
/// removed by the final sort, and folder sizes come from a sweep
/// over the sorted entries.
fn crawl(
    roots: &[PathBuf],
    options: &IndexOptions,
    old: Option<(&[IndexedEntry], i64)>,
    progress: &dyn Fn(usize),
    cancel: &AtomicBool,
) -> Result<(Vec<IndexedEntry>, CrawlStats, usize), IndexError> {
    // Exclusions prune whole subtrees: a path is skipped when it is
    // an excluded path or lives under one.
    let skip_paths: &[PathBuf] = &options.skip_paths;
    let skipped = |path: &Path| skip_paths.iter().any(|root| path.starts_with(root));
    let max_entries = if options.max_entries == 0 {
        DEFAULT_MAX_ENTRIES
    } else {
        options.max_entries
    };
    let junk = |path: &Path| {
        options.skip_junk_dirs
            && path
                .file_name()
                .map(|n| JUNK_DIRS.iter().any(|j| n == *j))
                .unwrap_or(false)
    };
    // Reserve from the old index size when rebuilding so the
    // entry vec does not double-copy its way up next to the old
    // index; a fresh crawl starts modestly.
    let reserve = old
        .map(|(old, _)| old.len().min(max_entries))
        .unwrap_or_else(|| max_entries.min(8192));
    let mut entries: Vec<IndexedEntry> = Vec::with_capacity(reserve);
    let mut path_bytes = 0usize;
    let mut stats = CrawlStats::default();
    let mut pruned = 0usize;
    // Dirs still to read, as indices into `entries` (their own
    // entries are already recorded).
    let mut stack: Vec<u32> = Vec::new();

    fn record(entry: IndexedEntry, entries: &mut Vec<IndexedEntry>, stack: &mut Vec<u32>) {
        if entry.is_dir() && !entry.is_symlink() {
            stack.push(entries.len() as u32);
        }
        entries.push(entry);
    }
    // Whether one more entry with this path length fits the caps.
    let fits = |entries: &[IndexedEntry], path_bytes: usize, path_len: usize| {
        entries.len() < max_entries && path_bytes + path_len <= MAX_INDEXED_PATH_BYTES
    };

    // Drop roots contained in another root (or duplicated): their
    // subtrees are crawled through the containing root anyway.
    // A contained root that does not exist is kept, so it is
    // still reported as skipped.
    let roots: Vec<&PathBuf> = roots
        .iter()
        .enumerate()
        .filter(|(i, root)| {
            !roots.iter().enumerate().any(|(j, other)| {
                j != *i
                    && root.starts_with(other)
                    && (other != *root || j < *i)
                    && (other == *root || fs::symlink_metadata(root).is_ok())
            })
        })
        .map(|(_, root)| root)
        .collect();

    for root in roots {
        if skipped(root) {
            continue;
        }
        if !fits(&entries, path_bytes, root.as_os_str().len()) {
            stats.truncated = true;
            break;
        }
        match fs::symlink_metadata(root) {
            Ok(meta) => {
                path_bytes += root.as_os_str().len();
                let entry = IndexedEntry::new(root.clone(), &meta);
                record(entry, &mut entries, &mut stack);
            }
            Err(_) => stats.skipped += 1,
        }
    }

    while let Some(dir_idx) = stack.pop() {
        if cancel.load(Ordering::Relaxed) {
            return Err(IndexError::Cancelled);
        }
        let dir: Box<Path> = entries[dir_idx as usize].path.clone();
        // Incremental pruning: unchanged dir mtime => same children.
        if let Some((old, built_unix)) = old {
            if let Ok(i) = old.binary_search_by(|e| e.path.as_ref().cmp(dir.as_ref())) {
                let prev = &old[i];
                let current = &entries[dir_idx as usize];
                if prev.is_dir()
                    && prev.modified_unix < built_unix - 1
                    && current.modified_unix == prev.modified_unix
                    && current.modified_nanos == prev.modified_nanos
                {
                    // Stored subtree is a contiguous sorted range.
                    let start = old.partition_point(|e| e.path.as_ref() < dir.as_ref());
                    // Options may have changed since the stored
                    // crawl: a pruned copy must honour the current
                    // junk-dir exclusion too, not resurrect a
                    // subtree the new options skip.
                    let mut junk_prefix: Option<&Path> = None;
                    for e in &old[start..] {
                        if !e.path.starts_with(&dir) {
                            break;
                        }
                        if e.path == dir || skipped(&e.path) {
                            continue;
                        }
                        if junk_prefix.is_some_and(|prefix| e.path.starts_with(prefix)) {
                            continue;
                        }
                        if junk(&e.path) {
                            junk_prefix = Some(&e.path);
                            continue;
                        }
                        if !fits(&entries, path_bytes, e.path.as_os_str().len()) {
                            stats.truncated = true;
                            break;
                        }
                        path_bytes += e.path.as_os_str().len();
                        entries.push(e.clone());
                    }
                    pruned += 1;
                    if stats.truncated {
                        break;
                    }
                    continue;
                }
            }
        }
        let read = match fs::read_dir(&dir) {
            Ok(r) => r,
            Err(_) => {
                stats.skipped += 1;
                continue;
            }
        };
        for item in read {
            let item = match item {
                Ok(i) => i,
                Err(_) => {
                    stats.skipped += 1;
                    continue;
                }
            };
            let path = item.path();
            if skipped(&path) {
                continue;
            }
            if junk(&path) {
                stats.skipped_dirs += 1;
                continue;
            }
            if !fits(&entries, path_bytes, path.as_os_str().len()) {
                stats.truncated = true;
                break;
            }
            match item.metadata() {
                // DirEntry::metadata does not traverse symlinks.
                Ok(meta) => {
                    path_bytes += path.as_os_str().len();
                    let entry = IndexedEntry::new(path, &meta);
                    record(entry, &mut entries, &mut stack);
                    if entries.len() % 2048 == 0 {
                        progress(entries.len());
                        // Polite background crawl: brief yield so
                        // indexing never saturates a core.
                        std::thread::sleep(std::time::Duration::from_millis(1));
                        if cancel.load(Ordering::Relaxed) {
                            return Err(IndexError::Cancelled);
                        }
                    }
                }
                Err(_) => stats.skipped += 1,
            }
        }
        if stats.truncated {
            break;
        }
    }
    progress(entries.len());

    entries.sort_by(|a, b| a.path.cmp(&b.path));
    entries.dedup_by(|a, b| a.path == b.path);

    // Folder sizes: sweep the sorted entries with a stack of open
    // ancestor dirs; a file adds to its innermost indexed
    // ancestor, and a finished folder propagates its total up.
    let mut open: Vec<(u32, u64)> = Vec::new();
    for i in 0..entries.len() {
        while let Some(&(dir_idx, total)) = open.last() {
            if entries[i].path.starts_with(&entries[dir_idx as usize].path)
                && entries[i].path != entries[dir_idx as usize].path
            {
                break;
            }
            open.pop();
            entries[dir_idx as usize].size = total;
            if let Some((_, parent_total)) = open.last_mut() {
                *parent_total += total;
            }
        }
        if entries[i].is_dir() {
            stats.dirs += 1;
            entries[i].size = 0;
            if !entries[i].is_symlink() {
                open.push((i as u32, 0));
            }
        } else {
            stats.files += 1;
            stats.total_bytes += entries[i].size;
            if let Some((_, total)) = open.last_mut() {
                *total += entries[i].size;
            }
        }
    }
    while let Some((dir_idx, total)) = open.pop() {
        entries[dir_idx as usize].size = total;
        if let Some((_, parent_total)) = open.last_mut() {
            *parent_total += total;
        }
    }
    stats.entries = entries.len();
    shrink_vec(&mut entries);
    Ok((entries, stats, pruned))
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::archive::crc32;
    use crate::entry::testutil::TempDir;

    fn write_str(out: &mut Vec<u8>, s: &str) {
        out.extend_from_slice(&(s.len() as u32).to_le_bytes());
        out.extend_from_slice(s.as_bytes());
    }

    fn sample() -> TempDir {
        let dir = TempDir::new("index");
        dir.write("downloads/report-2026.pdf", &[0u8; 2048]);
        dir.write("downloads/report-draft.pdf", &[0u8; 100]);
        dir.write("photos/cat.jpg", &[0u8; 5000]);
        dir.write("photos/nested/dog.png", &[0u8; 10]);
        dir.write("notes.txt", b"hello");
        dir.write(".hidden-file", b"x");
        dir.mkdir("empty-folder");
        dir
    }

    fn names(results: Vec<&IndexedEntry>) -> Vec<String> {
        results.iter().map(|e| e.name().into_owned()).collect()
    }

    #[test]
    fn crawl_counts_kinds_and_folder_sizes() {
        let dir = sample();
        let (index, stats) = FileIndex::build(&[dir.path().to_path_buf()]);
        // root + downloads, photos, nested, empty-folder (5 dirs)
        // + 6 files
        assert_eq!(stats.entries, 11);
        assert_eq!(stats.dirs, 5);
        assert_eq!(stats.files, 6);
        assert_eq!(stats.total_bytes, 2048 + 100 + 5000 + 10 + 5 + 1);
        assert_eq!(index.folder_size(&dir.path().join("photos")), Some(5010));
        assert_eq!(index.folder_size(&dir.path().join("downloads")), Some(2148));
        assert_eq!(index.folder_size(dir.path()), Some(stats.total_bytes));
        let cat = index.entry(&dir.path().join("photos/cat.jpg")).unwrap();
        assert_eq!(cat.kind, Kind::Image);
        assert_eq!(&*cat.extension(), "jpg");
        assert!(index
            .entry(&dir.path().join(".hidden-file"))
            .unwrap()
            .is_hidden());
    }

    #[test]
    fn query_operators_over_index() {
        let dir = sample();
        let (index, _) = FileIndex::build(&[dir.path().to_path_buf()]);
        assert_eq!(
            names(index.search("report")),
            ["report-2026.pdf", "report-draft.pdf"]
        );
        assert_eq!(names(index.search("ext:jpg;png")), ["cat.jpg", "dog.png"]);
        assert_eq!(
            names(index.search("size:>1kb file:")),
            ["cat.jpg", "report-2026.pdf"]
        );
        // Folder sizes participate: photos (5010) and root, not downloads.
        let mut big_folders = names(index.search("size:>4kb folder:"));
        big_folders.sort();
        let mut expected = vec![
            dir.path()
                .file_name()
                .unwrap()
                .to_string_lossy()
                .into_owned(),
            "photos".to_string(),
        ];
        expected.sort();
        assert_eq!(big_folders, expected);
        assert!(names(index.search("empty: folder:")).contains(&"empty-folder".to_string()));
        assert_eq!(
            names(index.search("/photos/ file:")),
            ["cat.jpg", "dog.png"]
        );
        let (limited, total) = index.search_limit("ext:pdf;jpg;png;txt", 2);
        assert_eq!(limited.len(), 2);
        assert_eq!(total, 5);
    }

    #[test]
    fn ranked_search_name_content_recency() {
        let dir = TempDir::new("index-ranked");
        dir.write("report.pdf", b"x");
        dir.write("report-2026.pdf", b"x");
        dir.write("quarterly-report.pdf", b"x");
        dir.write("myreport.pdf", b"x");
        dir.write("many.txt", b"fox fox fox fox");
        dir.write("one.txt", b"a fox here");
        let (index, _) = FileIndex::build(&[dir.path().to_path_buf()]);
        let now = crate::entry::now_unix();
        let (hits, total) = index.search_ranked_limit("report", 10, now);
        assert_eq!(total, 4);
        let order: Vec<String> = hits.iter().map(|h| h.entry.name().into_owned()).collect();
        // Exact stem > prefix > word-boundary > bare substring.
        assert_eq!(
            order,
            [
                "report.pdf",
                "report-2026.pdf",
                "quarterly-report.pdf",
                "myreport.pdf"
            ]
        );
        assert!(hits[0].name_score > hits[1].name_score);
        assert!(hits.iter().all(|h| h.recency_score > 0));
        assert!(hits.windows(2).all(|w| w[0].score >= w[1].score));
        // Limit keeps the best, total still counts all.
        let (top, total) = index.search_ranked_limit("report", 2, now);
        assert_eq!((top.len(), total), (2, 4));
        assert_eq!(&*top[0].entry.name(), "report.pdf");
        // Content occurrences rank, snippet present.
        let (hits, _) = index.search_ranked_limit("content:fox", 10, now);
        assert_eq!(&*hits[0].entry.name(), "many.txt");
        assert_eq!(hits[0].content_occurrences, 4);
        assert!(hits[0].content_score > hits[1].content_score);
        assert!(hits[0].snippet.is_some());
        // Pure-operator query still returns ranked, explained hits.
        let (hits, total) = index.search_ranked_limit("ext:pdf modified:week kind:file", 10, now);
        assert_eq!(total, 4);
        assert!(hits.iter().all(|h| h.name_score == 100));
        // Old "now" far in future: recency decays toward zero.
        let (hits, _) = index.search_ranked_limit("report", 1, now + 365 * 86_400);
        assert!(hits[0].recency_score < 10);
    }

    #[test]
    fn binary_round_trip_and_corruption() {
        let dir = sample();
        let (index, _) = FileIndex::build(&[dir.path().to_path_buf()]);
        let bytes = index.to_bytes();
        let loaded = FileIndex::from_bytes(&bytes).unwrap();
        assert_eq!(loaded.len(), index.len());
        assert_eq!(loaded.roots(), index.roots());
        assert_eq!(loaded.entries(), index.entries());
        assert_eq!(loaded.built_unix(), index.built_unix());

        let file = dir.path().join("idx/search-index.bin");
        index.save(&file).unwrap();
        assert_eq!(FileIndex::load(&file).unwrap().len(), index.len());
        assert!(!file.with_extension("bin.tmp").exists());

        let mut bad = bytes.clone();
        bad[20] ^= 0xFF;
        assert!(matches!(
            FileIndex::from_bytes(&bad),
            Err(IndexError::Corrupt(_))
        ));
        assert!(FileIndex::from_bytes(&bytes[..bytes.len() / 2]).is_err());
        assert!(FileIndex::from_bytes(b"nope").is_err());
        assert!(FileIndex::from_bytes(&[]).is_err());
    }

    #[test]
    fn incremental_update_sees_structural_changes() {
        let dir = sample();
        let roots = vec![dir.path().to_path_buf()];
        let (mut index, _) = FileIndex::build(&roots);
        // Simulate an index crawled a while ago, so directory
        // mtimes are safely older than the crawl (prune margin).
        index.built_unix += 10;
        let opts = IndexOptions::default();
        let cancel = AtomicBool::new(false);

        // No changes: everything pruned/reused, nothing added/removed.
        let stats = index.update(&roots, &opts, &|_| {}, &cancel).unwrap();
        assert_eq!(stats.added, 0);
        assert_eq!(stats.removed, 0);
        assert!(stats.pruned_dirs >= 1, "root should prune: {stats:?}");

        // Add + delete files: parent dir mtimes change. Sleep past
        // a filesystem timestamp tick first so the new mtimes are
        // distinguishable from the crawled ones.
        std::thread::sleep(std::time::Duration::from_millis(30));
        dir.write("photos/bird.gif", &[0u8; 42]);
        fs::remove_file(dir.path().join("notes.txt")).unwrap();
        let stats = index.update(&roots, &opts, &|_| {}, &cancel).unwrap();
        assert_eq!(stats.added, 1, "{stats:?}");
        assert_eq!(stats.removed, 1, "{stats:?}");
        assert!(index.entry(&dir.path().join("photos/bird.gif")).is_some());
        assert!(index.entry(&dir.path().join("notes.txt")).is_none());
        assert_eq!(index.folder_size(&dir.path().join("photos")), Some(5052));
    }

    #[test]
    fn refresh_sees_in_place_edits() {
        let dir = sample();
        let roots = vec![dir.path().to_path_buf()];
        let (mut index, _) = FileIndex::build(&roots);
        let opts = IndexOptions::default();
        let cancel = AtomicBool::new(false);

        // In-place edit: no directory mtime changes, update() may
        // miss it (documented), refresh() must not.
        fs::write(dir.path().join("notes.txt"), &[0u8; 999]).unwrap();
        let stats = index.refresh(&roots, &opts, &|_| {}, &cancel).unwrap();
        assert!(stats.changed >= 1, "{stats:?}");
        assert_eq!(
            index.entry(&dir.path().join("notes.txt")).unwrap().size,
            999
        );
        assert_eq!(stats.added, 0);
        assert_eq!(stats.removed, 0);
    }

    #[test]
    fn skip_paths_and_missing_roots() {
        let dir = sample();
        let index_file = dir.path().join("search-index.bin");
        fs::write(&index_file, b"placeholder").unwrap();
        let opts = IndexOptions {
            skip_paths: vec![index_file.clone()],
            ..Default::default()
        };
        let (index, stats) = FileIndex::build_with(
            &[dir.path().to_path_buf(), dir.path().join("does-not-exist")],
            &opts,
            &|_| {},
            &AtomicBool::new(false),
        )
        .unwrap();
        assert!(index.entry(&index_file).is_none());
        assert_eq!(stats.skipped, 1);

        // Excluding a directory prunes its whole subtree.
        let sub = dir.path().join("photos");
        let opts = IndexOptions {
            skip_paths: vec![sub.clone()],
            ..Default::default()
        };
        let (index, _) = FileIndex::build_with(
            &[dir.path().to_path_buf()],
            &opts,
            &|_| {},
            &AtomicBool::new(false),
        )
        .unwrap();
        assert!(index.entry(&sub).is_none());
        assert!(index.entry(&sub.join("nested/dog.png")).is_none());
    }

    fn content_sample() -> TempDir {
        let dir = TempDir::new("index-content");
        dir.write(
            "notes/meeting.md",
            b"# Meeting\nThe quarterly budget review moved to Friday. Budget budget.\n",
        );
        dir.write("notes/todo.txt", b"buy milk, review the budget once\n");
        dir.write(
            "src/main.rs",
            b"fn quarterlyReport() { let budget_total = compute(); }\n",
        );
        dir.write("src/blob.bin", b"budget\0binary budget");
        dir.write("photo.jpg", b"budget");
        dir
    }

    #[test]
    fn content_search_word_phrase_and_ranking() {
        let dir = content_sample();
        let (index, stats) = FileIndex::build(&[dir.path().to_path_buf()]);
        // md + txt + rs indexed; .bin and .jpg are not text.
        assert_eq!(stats.content_docs, 3);
        assert_eq!(index.content_doc_count(), 3);
        assert!(index.content_term_count() > 10);

        // Word search ranks by occurrences: meeting.md (3) first.
        let hits = names(index.search("content:budget"));
        assert_eq!(hits, ["meeting.md", "main.rs", "todo.txt"]);
        // Phrase must be consecutive tokens.
        assert_eq!(
            names(index.search("content:\"quarterly budget review\"")),
            ["meeting.md"]
        );
        assert!(index.search("content:\"budget quarterly\"").is_empty());
        // Camel-case sub-word + snake-case parts.
        assert_eq!(
            names(index.search("content:quarterly")),
            ["main.rs", "meeting.md"]
        );
        assert_eq!(names(index.search("content:total")), ["main.rs"]);
        // Combined with name operators.
        assert_eq!(names(index.search("ext:md content:budget")), ["meeting.md"]);
        assert!(index.search("content:budget folder:").is_empty());
        assert!(index.search("content:nosuchword").is_empty());
    }

    #[test]
    fn content_snippets_and_round_trip() {
        let dir = content_sample();
        let (index, _) = FileIndex::build(&[dir.path().to_path_buf()]);
        let (hits, total) = index.search_hits_limit("content:\"budget review\"", 10);
        assert_eq!(total, 1);
        let snippet = hits[0].snippet.as_ref().expect("snippet");
        assert_eq!(
            &snippet.text[snippet.match_start..snippet.match_start + snippet.match_len],
            "budget review"
        );
        // Name-only queries carry no snippet.
        let (hits, _) = index.search_hits_limit("meeting", 10);
        assert!(hits[0].snippet.is_none());

        // v3 round-trip preserves content search.
        let loaded = FileIndex::from_bytes(&index.to_bytes()).unwrap();
        assert_eq!(loaded.content_doc_count(), 3);
        assert_eq!(
            names(loaded.search("content:\"quarterly budget\"")),
            ["meeting.md"]
        );

        // A v1 file (entries only) still loads, without content.
        let mut v1 = Vec::new();
        v1.extend_from_slice(MAGIC);
        v1.extend_from_slice(&1u32.to_le_bytes());
        v1.extend_from_slice(&index.built_unix.to_le_bytes());
        v1.extend_from_slice(&(index.roots.len() as u32).to_le_bytes());
        for root in &index.roots {
            write_str(&mut v1, &root.to_string_lossy());
        }
        v1.extend_from_slice(&(index.entries.len() as u32).to_le_bytes());
        for e in &index.entries {
            write_str(&mut v1, &e.path.to_string_lossy());
            v1.extend_from_slice(&e.size.to_le_bytes());
            v1.extend_from_slice(&e.modified_unix.to_le_bytes());
            v1.extend_from_slice(&e.modified_nanos.to_le_bytes());
            v1.push(kind_to_u8(e.kind));
            let mut flags = 0u8;
            if e.is_dir() {
                flags |= FLAG_DIR;
            }
            if e.is_hidden() {
                flags |= FLAG_HIDDEN;
            }
            if e.is_symlink() {
                flags |= FLAG_SYMLINK;
            }
            v1.push(flags);
        }
        let crc = crc32(&v1);
        v1.extend_from_slice(&crc.to_le_bytes());
        let loaded_v1 = FileIndex::from_bytes(&v1).unwrap();
        assert_eq!(loaded_v1.len(), index.len());
        assert_eq!(loaded_v1.content_doc_count(), 0);
        assert!(loaded_v1.search("content:budget").is_empty());
        assert_eq!(names(loaded_v1.search("meeting")), ["meeting.md"]);
    }

    #[test]
    fn content_refresh_and_options() {
        let dir = content_sample();
        let roots = vec![dir.path().to_path_buf()];
        let (mut index, _) = FileIndex::build(&roots);
        let cancel = AtomicBool::new(false);

        // Edit contents in place; refresh re-tokenizes the file.
        fs::write(
            dir.path().join("notes/todo.txt"),
            b"the zebra migration plan\n",
        )
        .unwrap();
        index
            .refresh(&roots, &IndexOptions::default(), &|_| {}, &cancel)
            .unwrap();
        assert_eq!(names(index.search("content:zebra")), ["todo.txt"]);
        assert!(!names(index.search("content:milk")).contains(&"todo.txt".to_string()));

        // index_content off: no documents, content search empty.
        let opts = IndexOptions {
            index_content: false,
            ..Default::default()
        };
        let (index, stats) = FileIndex::build_with(&roots, &opts, &|_| {}, &cancel).unwrap();
        assert_eq!(stats.content_docs, 0);
        assert!(index.search("content:budget").is_empty());

        // Size cap excludes larger text files.
        let opts = IndexOptions {
            max_content_bytes: 10,
            ..Default::default()
        };
        let (index, _) = FileIndex::build_with(&roots, &opts, &|_| {}, &cancel).unwrap();
        assert_eq!(index.content_doc_count(), 0);
    }

    #[test]
    fn cancellation() {
        let dir = sample();
        let cancel = AtomicBool::new(true);
        let result = FileIndex::build_with(
            &[dir.path().to_path_buf()],
            &IndexOptions::default(),
            &|_| {},
            &cancel,
        );
        assert!(matches!(result, Err(IndexError::Cancelled)));
    }
    #[test]
    fn bounded_on_huge_tree_and_junk_dirs_skipped() {
        // Regression: a 2.18M-file Windows profile drove RAM to
        // 3.9 GB and never finished. Caps + junk pruning must
        // bound entries, content docs and excerpt bytes.
        let dir = TempDir::new("index-bounded");
        for d in 0..40 {
            for f in 0..50 {
                dir.write(
                    &format!("docs/d{d}/file-{f}.txt"),
                    b"alpha beta gamma delta epsilon zeta eta theta",
                );
            }
        }
        for f in 0..500 {
            dir.write(&format!("node_modules/pkg/f{f}.js"), b"junk");
            dir.write(&format!("AppData/Local/f{f}.txt"), b"junk");
        }
        let opts = IndexOptions {
            max_entries: 600,
            max_content_docs: 25,
            max_content_excerpt_bytes: 4096,
            ..Default::default()
        };
        let (index, stats) = FileIndex::build_with(
            &[dir.path().to_path_buf()],
            &opts,
            &|_| {},
            &AtomicBool::new(false),
        )
        .unwrap();
        assert!(stats.truncated, "cap must report truncated: {stats:?}");
        assert!(index.len() <= 601, "entries bounded: {}", index.len());
        assert!(index.content_doc_count() <= 25);
        assert!(stats.content_bytes <= 4096 + 2048);
        assert!(stats.skipped_dirs >= 1);
        assert!(index.search("content:alpha").len() <= 25);
        // Serialized size is bounded too (persisted, not rebuilt).
        assert!(index.to_bytes().len() < 512 * 1024);
        // Junk contents are not indexed even without caps.
        let opts = IndexOptions::default();
        let (index, stats) = FileIndex::build_with(
            &[dir.path().to_path_buf()],
            &opts,
            &|_| {},
            &AtomicBool::new(false),
        )
        .unwrap();
        assert_eq!(stats.skipped_dirs, 2);
        assert!(index.search("f499").is_empty());
        assert!(!index.search("file-49").is_empty());
    }

    #[test]
    fn memory_estimate_under_budget_at_caps() {
        // Every cap hit at once: max entries with realistic
        // ~80-byte paths, max content docs with full excerpts,
        // max distinct terms, max doc-term pairs and max stored
        // positions. The estimate must stay under budget, which
        // is what keeps total app RSS under ~150 MB on a huge
        // profile (the UI itself idles in the tens of MB).
        assert!(std::mem::size_of::<IndexedEntry>() <= 40);
        assert!(std::mem::size_of::<ContentDoc>() <= 32);
        assert_eq!(std::mem::size_of::<DocTerm>(), 8);

        let mut entries = Vec::with_capacity(DEFAULT_MAX_ENTRIES);
        for i in 0..DEFAULT_MAX_ENTRIES {
            entries.push(IndexedEntry {
                path: PathBuf::from(format!(
                    "/home/user/documents/projects/alpha/beta/gamma/delta/epsilon/file-{i:06}.txt"
                ))
                .into_boxed_path(),
                size: 1024,
                modified_unix: 1_700_000_000,
                modified_nanos: 0,
                kind: Kind::Text,
                flags: 0,
            });
        }
        let mut content = ContentStore::default();
        for i in 0..MAX_DISTINCT_TERMS {
            content
                .interner
                .intern(&format!("term{i:06}"))
                .expect("dictionary cap");
        }
        let excerpt: Box<str> = "x".repeat(EXCERPT_CHARS).into_boxed_str();
        let terms_per_doc = MAX_CONTENT_TERM_PAIRS / DEFAULT_MAX_CONTENT_DOCS;
        let positions_per_doc = MAX_CONTENT_POSITIONS / DEFAULT_MAX_CONTENT_DOCS;
        for doc in 0..DEFAULT_MAX_CONTENT_DOCS {
            let mut terms: Vec<(u32, Vec<u32>)> = Vec::with_capacity(terms_per_doc);
            let mut positions_left = positions_per_doc;
            for j in 0..terms_per_doc {
                // Sorted, unique term ids spanning the dictionary.
                let term = (j * (MAX_DISTINCT_TERMS / terms_per_doc) + doc % 1250) as u32;
                let count = if positions_left > terms_per_doc - j {
                    2
                } else {
                    1
                };
                positions_left -= count;
                terms.push((term, (0..count as u32).collect()));
            }
            let term_slices: Vec<(u32, &[u32])> =
                terms.iter().map(|(id, p)| (*id, p.as_slice())).collect();
            content.append_doc(doc as u32, excerpt.clone(), &term_slices);
        }
        content.finalize();
        assert_eq!(content.docs.len(), DEFAULT_MAX_CONTENT_DOCS);
        assert_eq!(content.doc_terms.len(), MAX_CONTENT_TERM_PAIRS);
        assert!(content.positions.len() <= MAX_CONTENT_POSITIONS);
        let index = FileIndex {
            roots: vec![PathBuf::from("/home/user")],
            entries,
            built_unix: 0,
            content,
            truncated: true,
        };
        let estimate = index.estimated_memory_bytes();
        assert!(
            estimate <= INDEX_MEMORY_BUDGET_BYTES,
            "estimated {estimate} bytes at caps, budget {INDEX_MEMORY_BUDGET_BYTES}"
        );
    }

    #[test]
    fn oversized_v2_index_loads_under_caps() {
        // Regression: an index written under the old caps (400k
        // entries / 20k docs, term strings repeated per doc)
        // must load under the new caps instead of blowing RAM.
        let mut bytes = Vec::new();
        bytes.extend_from_slice(MAGIC);
        bytes.extend_from_slice(&2u32.to_le_bytes());
        bytes.extend_from_slice(&1_700_000_000i64.to_le_bytes());
        bytes.extend_from_slice(&1u32.to_le_bytes());
        write_str(&mut bytes, "/r");
        let entry_count = DEFAULT_MAX_ENTRIES + 100;
        bytes.extend_from_slice(&(entry_count as u32).to_le_bytes());
        for i in 0..entry_count {
            write_str(&mut bytes, &format!("/r/f{i:06}.txt"));
            bytes.extend_from_slice(&10u64.to_le_bytes());
            bytes.extend_from_slice(&1i64.to_le_bytes());
            bytes.extend_from_slice(&0u32.to_le_bytes());
            bytes.push(kind_to_u8(Kind::Text));
            bytes.push(0);
        }
        let doc_count = DEFAULT_MAX_CONTENT_DOCS + 500;
        bytes.extend_from_slice(&(doc_count as u32).to_le_bytes());
        for doc in 0..doc_count {
            bytes.extend_from_slice(&(doc as u32).to_le_bytes());
            if doc == 0 {
                // Oversized excerpt, too many terms, too many
                // positions for the first term.
                write_str(&mut bytes, &"alpha ".repeat(400));
                bytes.extend_from_slice(&600u32.to_le_bytes());
                for term in 0..600 {
                    write_str(&mut bytes, &format!("term{term}"));
                    if term == 0 {
                        bytes.extend_from_slice(&100u32.to_le_bytes());
                        for pos in 0..100u32 {
                            bytes.extend_from_slice(&pos.to_le_bytes());
                        }
                    } else {
                        bytes.extend_from_slice(&1u32.to_le_bytes());
                        bytes.extend_from_slice(&0u32.to_le_bytes());
                    }
                }
            } else {
                write_str(&mut bytes, "alpha beta gamma");
                bytes.extend_from_slice(&2u32.to_le_bytes());
                write_str(&mut bytes, "alpha");
                bytes.extend_from_slice(&1u32.to_le_bytes());
                bytes.extend_from_slice(&0u32.to_le_bytes());
                write_str(&mut bytes, "beta");
                bytes.extend_from_slice(&1u32.to_le_bytes());
                bytes.extend_from_slice(&1u32.to_le_bytes());
            }
        }
        let crc = crc32(&bytes);
        bytes.extend_from_slice(&crc.to_le_bytes());

        let index = FileIndex::from_bytes(&bytes).unwrap();
        assert_eq!(index.len(), DEFAULT_MAX_ENTRIES);
        assert_eq!(index.content_doc_count(), DEFAULT_MAX_CONTENT_DOCS);
        assert!(index.is_truncated());
        // 512 terms kept from doc 0, plus alpha/beta; the other
        // 88 doc-0 terms and all excess docs were skipped.
        assert_eq!(index.content_term_count(), MAX_TERMS_PER_DOC + 2);
        assert!(index.estimated_memory_bytes() <= INDEX_MEMORY_BUDGET_BYTES);
        // Kept content is still searchable, phrases included.
        let (_, total) = index.search_limit("content:\"alpha beta\"", 1);
        assert_eq!(total, DEFAULT_MAX_CONTENT_DOCS - 1);
        assert_eq!(index.search("content:term0").len(), 1);
        assert!(index.search("content:term599").is_empty());
    }

    #[test]
    fn status_snapshot_counts_and_staleness() {
        let dir = sample();
        let (index, stats) = FileIndex::build(&[dir.path().to_path_buf()]);
        let status = index.status();
        assert_eq!(status.root_count(), 1);
        assert_eq!(status.entries, stats.entries);
        assert_eq!(status.files, stats.files);
        assert_eq!(status.folders, stats.dirs);
        assert_eq!(status.total_bytes, stats.total_bytes);
        assert_eq!(status.hidden, 1);
        assert!(!status.truncated);
        assert!(status.estimated_memory_bytes > 0);
        assert_eq!(status.age_secs(status.built_unix - 10), 0);
        assert!(!status.is_stale(status.built_unix + 86_400));
        assert!(status.is_stale(status.built_unix + 86_401));
    }

    #[test]
    fn ranked_dedup_or_wildcard_and_future_recency() {
        let dir = TempDir::new("index-rank2");
        dir.write("report.pdf", b"x");
        dir.write("report-final.pdf", b"x");
        dir.write("cat.jpg", b"x");
        dir.write("dog.png", b"x");
        let (index, _) = FileIndex::build(&[dir.path().to_path_buf()]);
        let now = crate::entry::now_unix();
        // Duplicate query terms must not double the name score.
        let (single, _) = index.search_ranked_limit("report", 10, now);
        let (dup, _) = index.search_ranked_limit("report report report", 10, now);
        assert_eq!(single[0].name_score, dup[0].name_score);
        assert_eq!(single[0].score, dup[0].score);
        // OR alternatives score by the best matching alternative,
        // not the flat pure-operator score.
        let (hits, total) = index.search_ranked_limit("cat|dog", 10, now);
        assert_eq!(total, 2);
        assert!(hits.iter().all(|h| h.name_score > 100), "{hits:?}");
        // Prefix wildcards outrank contains wildcards.
        let (prefix, _) = index.search_ranked_limit("report*", 10, now);
        let (contains, _) = index.search_ranked_limit("*report*", 10, now);
        assert!(prefix[0].name_score > contains[0].name_score);
        // A far-future mtime must not pin recency at the maximum.
        let (hits, _) = index.search_ranked_limit("report", 10, now - 3650 * 86_400);
        assert!(hits.iter().all(|h| h.recency_score < 10), "{hits:?}");
        // Negated terms filter but do not score.
        let (hits, total) = index.search_ranked_limit("report !final", 10, now);
        assert_eq!(total, 1);
        assert_eq!(&*hits[0].entry.name(), "report.pdf");
    }

    #[test]
    fn negated_content_over_persistent_index() {
        let dir = TempDir::new("index-neg-content");
        dir.write("keep.txt", b"quarterly summary\n");
        dir.write("drop.txt", b"quarterly draft summary\n");
        let (index, _) = FileIndex::build(&[dir.path().to_path_buf()]);
        assert_eq!(
            names(index.search("content:quarterly !content:draft")),
            ["keep.txt"]
        );
        assert_eq!(names(index.search("!content:draft ext:txt")), ["keep.txt"]);
        let (hits, total) = index.search_ranked_limit(
            "content:quarterly !content:draft",
            10,
            crate::entry::now_unix(),
        );
        assert_eq!(total, 1);
        assert_eq!(&*hits[0].entry.name(), "keep.txt");
    }

    #[test]
    fn refresh_rename_delete_and_content_follow() {
        let dir = TempDir::new("index-rename");
        dir.write("old-name.txt", b"unique-needle-token\n");
        dir.write("gone.txt", b"bye\n");
        dir.write("stay.txt", b"stay\n");
        let roots = vec![dir.path().to_path_buf()];
        let (mut index, _) = FileIndex::build(&roots);
        assert_eq!(names(index.search("content:unique")), ["old-name.txt"]);
        fs::rename(
            dir.path().join("old-name.txt"),
            dir.path().join("new-name.txt"),
        )
        .unwrap();
        fs::remove_file(dir.path().join("gone.txt")).unwrap();
        let opts = IndexOptions::default();
        let stats = index
            .refresh(&roots, &opts, &|_| {}, &AtomicBool::new(false))
            .unwrap();
        // Rename reads as one removal + one addition; delete another removal.
        assert_eq!(stats.added, 1, "{stats:?}");
        assert_eq!(stats.removed, 2, "{stats:?}");
        assert!(index.search("old-name").is_empty());
        assert!(index.search("gone").is_empty());
        // Content index follows the renamed file, not the stale path.
        assert_eq!(names(index.search("content:unique")), ["new-name.txt"]);
        // Overlapping roots never duplicate results.
        let (index2, _) = FileIndex::build(&[
            dir.path().to_path_buf(),
            dir.path().to_path_buf(),
            dir.path().join("stay.txt"),
        ]);
        assert_eq!(index2.search("stay.txt").len(), 1);
        let paths: Vec<_> = index2.entries().iter().map(|e| &e.path).collect();
        let mut deduped = paths.clone();
        deduped.dedup();
        assert_eq!(paths.len(), deduped.len());
    }

    #[test]
    fn update_prune_respects_junk_toggle() {
        // Build with junk dirs included, then update with them
        // skipped: a pruned (unchanged-mtime) subtree must not
        // resurrect junk entries the new options exclude.
        let dir = TempDir::new("index-junk-toggle");
        dir.write("keep.txt", b"x");
        dir.write("node_modules/pkg/index.js", b"x");
        let roots = vec![dir.path().to_path_buf()];
        let include = IndexOptions {
            skip_junk_dirs: false,
            ..Default::default()
        };
        let (mut index, _) =
            FileIndex::build_with(&roots, &include, &|_| {}, &AtomicBool::new(false)).unwrap();
        assert!(index
            .entry(&dir.path().join("node_modules/pkg/index.js"))
            .is_some());
        index.built_unix += 10; // prune margin, as in incremental test
        let skip = IndexOptions {
            skip_junk_dirs: true,
            ..Default::default()
        };
        index
            .update(&roots, &skip, &|_| {}, &AtomicBool::new(false))
            .unwrap();
        assert!(
            index
                .entry(&dir.path().join("node_modules/pkg/index.js"))
                .is_none(),
            "junk subtree survived a pruned update"
        );
        assert!(index.entry(&dir.path().join("keep.txt")).is_some());
    }
}
