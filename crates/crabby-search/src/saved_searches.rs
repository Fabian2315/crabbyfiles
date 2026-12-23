//! Saved searches surface: the provider, shared store handle
//! and mutation paths behind the `Saved` category.
//!
//! [`SavedSearchStore`] (model + atomic line-format
//! persistence, `crate::file_search`) existed without any way
//! to reach it from the product. This module wires it end to
//! end: a [`SavedSearches`] handle shared by the provider
//! (results), the agent facade (list/save/delete verbs) and
//! the overlay host (Ctrl+S save, Delete, Enter records the
//! run), so every surface sees and mutates the same store.
//!
//! Honesty rules:
//! - Store-backed at the canonical default location
//!   (`crate::store_paths`), an explicit
//!   `--saved-searches PATH`, or the
//!   `CRABBY_SEARCH_SAVED_SEARCHES` override; opted out
//!   (`--no-saved-searches`) or with no usable per-user
//!   data directory the provider is labelled not wired and
//!   shows nothing, exactly like clipboard.
//! - The store file is stamp-checked (identity + length +
//!   mtime) on every read, like the clipboard store: edits
//!   made by another Crabby Search process or by hand appear
//!   without a restart, a deleted store clears its entries,
//!   and a store that becomes unreadable keeps the last
//!   loaded entries, labelled, until a readable store
//!   replaces it. Refresh is stamp-checking on query, not a
//!   filesystem watcher.
//! - A non-empty file that is not a Crabby saved-searches
//!   file (foreign header) is never overwritten and never
//!   parsed into entries: it shows as an empty, labelled
//!   store and every mutation refuses by name until the
//!   file is replaced or removed. The strict loader drops
//!   malformed lines inside a real store file; that stays
//!   the loader's documented behaviour.
//! - Mutations refresh first (so an external edit is not
//!   clobbered by a stale in-memory copy), apply, persist
//!   atomically, and roll the in-memory store back if the
//!   write fails. A writer racing the refresh-to-rename
//!   window can still lose an update; there is no lock file
//!   (the recents history store has the same limit).
//! - Demo entries are a labelled fixture: saves/deletes/runs
//!   mutate memory only and are never persisted.
//! - A saved name or query that looks like a credential
//!   (the clipboard detector shapes) marks the item
//!   sensitive, so agent reads mask it and agent execute
//!   refuses it without `can_read_sensitive`. Saved queries
//!   are otherwise visible to anyone who may query: do not
//!   save secrets as searches.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::SystemTime;

use crate::file_search::{SavedSearch, SavedSearchStore};
use crate::model::{
    relative_time, Category, ItemAction, Preview, Provider, SearchItem, SourceStatus,
};
use crate::providers::looks_sensitive;

/// First line of a real saved-searches store file; must match
/// `SavedSearchStore::serialize` / `deserialize`.
const STORE_HEADER: &str = "# crabby-search saved searches v1";

/// Bounded store read, matching `SavedSearchStore::load_or_empty`.
const MAX_STORE_BYTES: u64 = 1024 * 1024;

/// Identity of the store file at one moment, for change
/// detection without reading it (same shape as the clipboard
/// store stamp): length + mtime, plus filesystem identity
/// where the platform exposes one, so an atomic-rename save
/// landing with the same length and timestamp still counts.
#[derive(Clone, Copy, PartialEq, Eq)]
struct StoreStamp {
    len: u64,
    modified: Option<SystemTime>,
    identity: u128,
}

fn store_stamp(path: &Path) -> Option<StoreStamp> {
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    #[cfg(unix)]
    let identity = {
        use std::os::unix::fs::MetadataExt;
        ((meta.dev() as u128) << 64) | meta.ino() as u128
    };
    #[cfg(windows)]
    let identity = {
        use std::os::windows::fs::MetadataExt;
        meta.creation_time() as u128
    };
    #[cfg(not(any(unix, windows)))]
    let identity = 0u128;
    Some(StoreStamp {
        len: meta.len(),
        modified: meta.modified().ok(),
        identity,
    })
}

/// What one store load attempt found.
enum LoadOutcome {
    /// File missing (or removed): an empty store.
    Missing,
    /// A real (possibly empty) saved-searches file.
    Loaded(SavedSearchStore),
    /// Non-empty file without the store header: not ours.
    Foreign,
    /// Exists but could not be read.
    Unreadable,
}

fn load_store(path: &Path) -> LoadOutcome {
    use std::io::Read;
    match std::fs::File::open(path) {
        Ok(file) => {
            let mut bytes = Vec::new();
            if file.take(MAX_STORE_BYTES).read_to_end(&mut bytes).is_err() {
                return LoadOutcome::Unreadable;
            }
            if bytes.is_empty() {
                return LoadOutcome::Loaded(SavedSearchStore::default());
            }
            // Valid-prefix decode, like the store loader: a
            // hostile UTF-8 tail must not lose valid entries,
            // and replacement-char lines are never accepted.
            let text = match std::str::from_utf8(&bytes) {
                Ok(t) => t.to_string(),
                Err(e) => String::from_utf8_lossy(&bytes[..e.valid_up_to()]).into_owned(),
            };
            if text.split('\n').next() != Some(STORE_HEADER) {
                return LoadOutcome::Foreign;
            }
            LoadOutcome::Loaded(SavedSearchStore::deserialize(&text))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => LoadOutcome::Missing,
        Err(_) => LoadOutcome::Unreadable,
    }
}

struct Inner {
    store: SavedSearchStore,
    /// `Some` only for a store-backed handle.
    path: Option<PathBuf>,
    status: SourceStatus,
    /// Stamp of the last load attempt (recorded per attempt,
    /// so an unchanged unreadable/foreign file is not
    /// re-read on every keystroke).
    stamp: Option<StoreStamp>,
    /// A load has succeeded at least once (missing counts:
    /// first run is a real empty store), so a later
    /// unreadable file keeps the last loaded entries.
    loaded_once: bool,
    foreign: bool,
    refresh_failed: bool,
    /// Successful reloads after construction (diagnostic,
    /// carries no entry data).
    refreshes: usize,
    now_unix: i64,
}

impl Inner {
    fn refresh_if_changed(&mut self) {
        let Some(path) = self.path.clone() else {
            return;
        };
        let stamp = store_stamp(&path);
        if stamp == self.stamp && self.loaded_once {
            return;
        }
        // Record the attempt stamp first: an unchanged
        // unreadable or foreign file is not re-read per query.
        self.stamp = stamp;
        match load_store(&path) {
            LoadOutcome::Missing => {
                if self.loaded_once && (!self.store.is_empty() || self.foreign) {
                    self.refreshes += 1;
                }
                self.store = SavedSearchStore::default();
                self.foreign = false;
                self.refresh_failed = false;
                self.loaded_once = true;
            }
            LoadOutcome::Loaded(store) => {
                if self.loaded_once && store != self.store {
                    self.refreshes += 1;
                }
                self.store = store;
                self.foreign = false;
                self.refresh_failed = false;
                self.loaded_once = true;
            }
            LoadOutcome::Foreign => {
                // Never parsed, never overwritten. Entries
                // from a previous real store do not linger
                // behind a file that is no longer ours.
                self.store = SavedSearchStore::default();
                self.foreign = true;
                self.refresh_failed = false;
                self.loaded_once = true;
            }
            LoadOutcome::Unreadable => {
                if self.loaded_once {
                    // Keep the last loaded entries, labelled.
                    self.refresh_failed = true;
                } else {
                    self.store = SavedSearchStore::default();
                    self.refresh_failed = true;
                    self.loaded_once = true;
                }
            }
        }
    }

    fn note(&self) -> String {
        match self.status {
            SourceStatus::Demo => format!(
                "Demo fixture saved searches ({} entries, not persisted)",
                self.store.len()
            ),
            SourceStatus::NotWired => "Saved searches are off (opted out, or no per-user data \
                 directory); nothing is stored"
                .into(),
            _ if self.foreign => "Saved-searches file is not a Crabby saved-searches file; \
                 showing none and refusing to overwrite it"
                .into(),
            _ if self.refresh_failed => format!(
                "Live saved searches ({} entries); store unreadable, showing last loaded entries",
                self.store.len()
            ),
            _ => format!(
                "Live saved searches ({} entries, refreshes when the store changes)",
                self.store.len()
            ),
        }
    }

    /// Persist the in-memory store, rolling back to `before`
    /// on failure. Demo/not-wired handles never write.
    fn persist(&mut self, before: SavedSearchStore) -> Result<(), String> {
        let Some(path) = self.path.clone() else {
            return Ok(());
        };
        match self.store.save(&path) {
            Ok(()) => {
                self.stamp = store_stamp(&path);
                self.foreign = false;
                self.refresh_failed = false;
                self.loaded_once = true;
                Ok(())
            }
            Err(e) => {
                self.store = before;
                Err(format!("could not write saved-searches store: {e}"))
            }
        }
    }

    fn mutation_guard(&self) -> Result<(), String> {
        if self.status == SourceStatus::NotWired {
            return Err(
                "saved searches are not wired: no store path (opted out, or no \
                 per-user data directory; pass --saved-searches PATH)"
                    .into(),
            );
        }
        if self.foreign {
            return Err(
                "saved-searches file is not a Crabby saved-searches file; refusing to overwrite it"
                    .into(),
            );
        }
        Ok(())
    }
}

/// Shared saved-searches store: clone freely; every clone
/// sees the same entries. `Arc<Mutex<_>>` because the
/// provider trait is `Send`: the handle may cross to a host
/// thread even though the overlay uses it on one.
#[derive(Clone)]
pub struct SavedSearches {
    inner: Arc<Mutex<Inner>>,
}

/// Result of applying a saved search: the query to run and
/// whether the run was recorded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppliedSavedSearch {
    pub name: String,
    pub query: String,
    pub recorded: bool,
    /// Why the run was not recorded, when it was not.
    pub warning: Option<String>,
}

impl SavedSearches {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        // A poisoned lock means another holder panicked
        // mid-mutation; the store itself is still coherent
        // (mutations roll back on write failure), so recover
        // the guard instead of wedging every later query.
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Store-backed handle over `path` (missing file = empty
    /// store, created on first save).
    pub fn from_path(path: PathBuf, now_unix: i64) -> Self {
        let handle = Self {
            inner: Arc::new(Mutex::new(Inner {
                store: SavedSearchStore::default(),
                path: Some(path),
                status: SourceStatus::Live,
                stamp: None,
                loaded_once: false,
                foreign: false,
                refresh_failed: false,
                refreshes: 0,
                now_unix,
            })),
        };
        handle.lock().refresh_if_changed();
        handle
    }

    /// Labelled demo fixture; mutations stay in memory.
    pub fn demo(now_unix: i64) -> Self {
        let day = 86_400;
        let mut store = SavedSearchStore::default();
        // Fixture instants are relative to the demo clock so
        // relative-time labels stay deterministic in renders.
        let _ = store.upsert("Recent PDFs", "ext:pdf modified:week", now_unix - 30 * day);
        let _ = store.upsert("Shell notes", "file:terminal-notes", now_unix - 20 * day);
        let _ = store.upsert("Wi-Fi settings", "set:wifi", now_unix - 10 * day);
        let _ = store.record_run("Recent PDFs", now_unix - day);
        let _ = store.record_run("Recent PDFs", now_unix - 3_600);
        let _ = store.record_run("Shell notes", now_unix - 2 * day);
        Self {
            inner: Arc::new(Mutex::new(Inner {
                store,
                path: None,
                status: SourceStatus::Demo,
                stamp: None,
                loaded_once: true,
                foreign: false,
                refresh_failed: false,
                refreshes: 0,
                now_unix,
            })),
        }
    }

    /// No store path: honestly not wired, shows nothing.
    pub fn not_wired(now_unix: i64) -> Self {
        Self {
            inner: Arc::new(Mutex::new(Inner {
                store: SavedSearchStore::default(),
                path: None,
                status: SourceStatus::NotWired,
                stamp: None,
                loaded_once: true,
                foreign: false,
                refresh_failed: false,
                refreshes: 0,
                now_unix,
            })),
        }
    }

    pub fn status(&self) -> SourceStatus {
        let mut inner = self.lock();
        inner.refresh_if_changed();
        inner.status
    }

    pub fn note(&self) -> String {
        let mut inner = self.lock();
        inner.refresh_if_changed();
        inner.note()
    }

    pub fn is_wired(&self) -> bool {
        self.lock().status != SourceStatus::NotWired
    }

    /// Successful store reloads after construction.
    pub fn refresh_count(&self) -> usize {
        self.lock().refreshes
    }

    /// All saved searches, most recently run first.
    pub fn list(&self) -> Vec<SavedSearch> {
        let mut inner = self.lock();
        inner.refresh_if_changed();
        inner.store.list().into_iter().cloned().collect()
    }

    pub fn len(&self) -> usize {
        let mut inner = self.lock();
        inner.refresh_if_changed();
        inner.store.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Snapshot for undo: the store as it is right now.
    pub fn snapshot(&self) -> SavedSearchStore {
        let mut inner = self.lock();
        inner.refresh_if_changed();
        inner.store.clone()
    }

    /// Restore a snapshot (undo), persisting it. Refuses on
    /// a foreign file exactly like any other mutation.
    pub fn restore(&self, snapshot: SavedSearchStore) -> Result<(), String> {
        let mut inner = self.lock();
        inner.refresh_if_changed();
        inner.mutation_guard()?;
        let before = inner.store.clone();
        inner.store = snapshot;
        inner.persist(before)
    }

    /// Insert or replace by case-insensitive name. Returns
    /// the stored entry and whether it replaced an existing
    /// one. Validation is the store's (name/query caps,
    /// control/format characters, store cap).
    pub fn save(
        &self,
        name: &str,
        query: &str,
        now_unix: i64,
    ) -> Result<(SavedSearch, bool), String> {
        let mut inner = self.lock();
        inner.refresh_if_changed();
        inner.mutation_guard()?;
        let replaced = inner.store.get(name).is_some();
        let before = inner.store.clone();
        let entry = match inner.store.upsert(name, query, now_unix) {
            Ok(entry) => entry.clone(),
            Err(e) => return Err(e.to_string()),
        };
        inner.persist(before)?;
        Ok((entry, replaced))
    }

    /// Remove by case-insensitive name. `Ok(false)` = no such
    /// saved search (nothing written).
    pub fn delete(&self, name: &str) -> Result<bool, String> {
        let mut inner = self.lock();
        inner.refresh_if_changed();
        inner.mutation_guard()?;
        if inner.store.get(name).is_none() {
            return Ok(false);
        }
        let before = inner.store.clone();
        inner.store.remove(name);
        inner.persist(before)?;
        Ok(true)
    }

    /// Resolve a saved search to its query and record the
    /// run. The query is returned even when recording fails
    /// (unwritable store, incoherent clock): applying the
    /// search must not be held hostage by bookkeeping, but
    /// the failure is reported, never hidden.
    pub fn apply(&self, name: &str, now_unix: i64) -> Result<AppliedSavedSearch, String> {
        let mut inner = self.lock();
        inner.refresh_if_changed();
        let Some(entry) = inner.store.get(name).cloned() else {
            return Err(format!("no saved search named {name:?}"));
        };
        if inner.status == SourceStatus::NotWired {
            return Ok(AppliedSavedSearch {
                name: entry.name,
                query: entry.query,
                recorded: false,
                warning: Some("saved searches are not wired; run not recorded".into()),
            });
        }
        if inner.foreign {
            return Ok(AppliedSavedSearch {
                name: entry.name,
                query: entry.query,
                recorded: false,
                warning: Some("saved-searches file is not a Crabby file; run not recorded".into()),
            });
        }
        let before = inner.store.clone();
        if inner.store.record_run(name, now_unix).is_none() {
            return Ok(AppliedSavedSearch {
                name: entry.name,
                query: entry.query,
                recorded: false,
                warning: Some(
                    "run time is incoherent with the stored history; run not recorded".into(),
                ),
            });
        }
        match inner.persist(before) {
            Ok(()) => Ok(AppliedSavedSearch {
                name: entry.name,
                query: entry.query,
                recorded: true,
                warning: None,
            }),
            Err(e) => Ok(AppliedSavedSearch {
                name: entry.name,
                query: entry.query,
                recorded: false,
                warning: Some(e),
            }),
        }
    }

    fn items(&self) -> Vec<SearchItem> {
        let mut inner = self.lock();
        inner.refresh_if_changed();
        let status = inner.status;
        // Live labels advance with the wall clock; the demo
        // fixture stays frozen at its seeded instant.
        let now = if status == SourceStatus::Demo {
            inner.now_unix
        } else {
            inner.now_unix.max(crate::now_unix())
        };
        inner
            .store
            .list()
            .into_iter()
            .map(|entry| saved_item(entry, status, now))
            .collect()
    }
}

/// Stable item id for a saved search. Names may contain
/// tabs and other characters the history-id grammar refuses,
/// so the name is percent-encoded byte-wise outside a small
/// safe set; the action carries the real name.
pub fn saved_item_id(name: &str) -> String {
    let mut out = String::from("saved:");
    for byte in name.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b' ' | b'-' | b'_' | b'.' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

fn saved_item(entry: &SavedSearch, status: SourceStatus, now_unix: i64) -> SearchItem {
    let sensitive = looks_sensitive(&entry.name) || looks_sensitive(&entry.query);
    let last_run = if entry.last_run_unix > 0 {
        relative_time(now_unix, entry.last_run_unix)
    } else {
        "never".to_string()
    };
    SearchItem {
        id: saved_item_id(&entry.name),
        title: entry.name.clone(),
        subtitle: entry.query.clone(),
        category: Category::SavedSearch,
        keywords: vec![
            "saved search".to_string(),
            "saved".to_string(),
            entry.query.clone(),
        ],
        provider: "Saved searches".to_string(),
        status,
        action: ItemAction::ApplySavedSearch(entry.name.clone()),
        preview: Preview {
            heading: entry.name.clone(),
            body: vec![
                format!("Query: {}", entry.query),
                format!(
                    "Created {} · {} run{}",
                    relative_time(now_unix, entry.created_unix),
                    entry.run_count,
                    if entry.run_count == 1 { "" } else { "s" }
                ),
                "Enter replaces the current query with this saved search and records the run. \
                 Delete removes it (with confirmation). Nothing else executes."
                    .to_string(),
            ],
            meta: vec![
                ("Category".to_string(), "Saved search".to_string()),
                ("Source".to_string(), status.label().to_string()),
                ("Query".to_string(), entry.query.clone()),
                ("Runs".to_string(), entry.run_count.to_string()),
                ("Last run".to_string(), last_run),
            ],
        },
        sensitive,
        rank_hint: None,
    }
}

/// Provider over a shared [`SavedSearches`] handle.
pub struct SavedSearchesProvider {
    handle: SavedSearches,
}

impl SavedSearchesProvider {
    pub fn new(handle: SavedSearches) -> Self {
        Self { handle }
    }

    pub fn handle(&self) -> SavedSearches {
        self.handle.clone()
    }
}

impl Provider for SavedSearchesProvider {
    fn id(&self) -> &'static str {
        "saved"
    }
    fn label(&self) -> &'static str {
        "Saved"
    }
    fn category(&self) -> Category {
        Category::SavedSearch
    }
    fn status(&self) -> SourceStatus {
        self.handle.status()
    }
    fn note(&self) -> String {
        self.handle.note()
    }
    fn items(&self, _query: &str) -> Vec<SearchItem> {
        self.handle.items()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Engine;

    const NOW: i64 = 1_797_372_330;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("crabby-search-saved-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn save_list_apply_delete_round_trip_on_disk() {
        let dir = temp_dir("roundtrip");
        let path = dir.join("saved.crabby");
        let handle = SavedSearches::from_path(path.clone(), NOW);
        assert!(handle.is_empty());
        assert!(handle.note().contains("0 entries"));

        let (entry, replaced) = handle
            .save("Recent PDFs", "ext:pdf modified:week", NOW)
            .unwrap();
        assert!(!replaced);
        assert_eq!(entry.name, "Recent PDFs");
        // Replace is case-insensitive and keeps creation time.
        let (entry, replaced) = handle.save("recent pdfs", "ext:pdf", NOW + 60).unwrap();
        assert!(replaced);
        assert_eq!(entry.created_unix, NOW);
        assert_eq!(handle.len(), 1);

        let applied = handle.apply("RECENT PDFS", NOW + 120).unwrap();
        assert_eq!(applied.query, "ext:pdf");
        assert!(applied.recorded);
        assert_eq!(handle.list()[0].run_count, 1);
        assert_eq!(handle.list()[0].last_run_unix, NOW + 120);

        // A fresh handle over the same file sees the same store.
        let reopened = SavedSearches::from_path(path.clone(), NOW);
        assert_eq!(reopened.list(), handle.list());

        assert!(handle.delete("Recent PDFs").unwrap());
        assert!(!handle.delete("Recent PDFs").unwrap());
        assert!(SavedSearches::from_path(path, NOW).is_empty());
        assert!(handle.apply("Recent PDFs", NOW).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn external_edits_appear_and_deleted_store_clears() {
        let dir = temp_dir("refresh");
        let path = dir.join("saved.crabby");
        let handle = SavedSearches::from_path(path.clone(), NOW);
        handle.save("Mine", "file:mine", NOW).unwrap();
        assert_eq!(handle.refresh_count(), 0);

        // Another process rewrites the store: picked up on read.
        let other = SavedSearches::from_path(path.clone(), NOW);
        other.save("Theirs", "file:theirs", NOW).unwrap();
        let names: Vec<String> = handle.list().into_iter().map(|s| s.name).collect();
        assert_eq!(names.len(), 2);
        assert!(names.iter().any(|n| n == "Theirs"));
        assert!(handle.refresh_count() >= 1);

        // Unchanged store: no re-read churn.
        let refreshes = handle.refresh_count();
        let _ = handle.list();
        assert_eq!(handle.refresh_count(), refreshes);

        // Deleted store clears entries instead of lingering.
        std::fs::remove_file(&path).unwrap();
        assert!(handle.is_empty());
        // And saving recreates it.
        handle.save("Back", "file:back", NOW).unwrap();
        assert_eq!(handle.len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn foreign_file_is_never_parsed_or_overwritten() {
        let dir = temp_dir("foreign");
        let path = dir.join("saved.crabby");
        std::fs::write(&path, "someone else's file\nMine\tfile:mine\t1\t0\t0\n").unwrap();
        let handle = SavedSearches::from_path(path.clone(), NOW);
        assert!(handle.is_empty());
        assert!(handle.note().contains("not a Crabby saved-searches file"));
        assert!(handle.save("Mine", "file:mine", NOW).is_err());
        assert!(!handle.delete("Mine").unwrap_err().is_empty());
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "someone else's file\nMine\tfile:mine\t1\t0\t0\n"
        );
        // Replacing it with a real store recovers on refresh.
        let mut store = SavedSearchStore::default();
        store.upsert("Real", "file:real", NOW).unwrap();
        store.save(&path).unwrap();
        assert_eq!(handle.len(), 1);
        assert_eq!(handle.list()[0].name, "Real");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn not_wired_and_demo_are_honest() {
        let handle = SavedSearches::not_wired(NOW);
        assert!(!handle.is_wired());
        assert!(handle.is_empty());
        assert!(handle.note().contains("nothing is stored"));
        assert!(handle.save("X", "file:x", NOW).is_err());
        assert!(handle.delete("X").is_err());

        let demo = SavedSearches::demo(NOW);
        assert_eq!(demo.status(), SourceStatus::Demo);
        assert_eq!(demo.len(), 3);
        // Demo mutations work in memory and say so.
        demo.save("Scratch", "file:scratch", NOW).unwrap();
        assert_eq!(demo.len(), 4);
        assert!(demo.note().contains("not persisted"));
        let applied = demo.apply("Recent PDFs", NOW).unwrap();
        assert_eq!(applied.query, "ext:pdf modified:week");
        assert!(applied.recorded);
    }

    #[test]
    fn validation_and_sensitive_marking() {
        let dir = temp_dir("validate");
        let path = dir.join("saved.crabby");
        let handle = SavedSearches::from_path(path, NOW);
        assert!(handle.save("", "file:x", NOW).is_err());
        assert!(handle.save("X", "", NOW).is_err());
        assert!(handle.save(&"n".repeat(81), "file:x", NOW).is_err());
        assert!(handle.save("X", &"q".repeat(501), NOW).is_err());
        assert!(handle.save("bad\nname", "file:x", NOW).is_err());

        handle
            .save("Token hunt", "password=hunter2hunter2", NOW)
            .unwrap();
        handle.save("Plain", "file:plain", NOW).unwrap();
        let provider = SavedSearchesProvider::new(handle);
        let items = provider.items("");
        let token = items.iter().find(|i| i.title == "Token hunt").unwrap();
        assert!(token.sensitive);
        let plain = items.iter().find(|i| i.title == "Plain").unwrap();
        assert!(!plain.sensitive);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn provider_items_search_by_name_and_query() {
        let handle = SavedSearches::demo(NOW);
        let engine = Engine::new(vec![Box::new(SavedSearchesProvider::new(handle))]);
        let by_name = engine.search("recent pdfs", None, 10, NOW);
        assert_eq!(by_name[0].item.title, "Recent PDFs");
        assert_eq!(by_name[0].item.category, Category::SavedSearch);
        assert_eq!(
            by_name[0].item.action,
            ItemAction::ApplySavedSearch("Recent PDFs".into())
        );
        // Scoped prefix and query-text matching.
        let scoped = engine.search("saved:wifi", None, 10, NOW);
        assert_eq!(scoped.len(), 1);
        assert_eq!(scoped[0].item.title, "Wi-Fi settings");
        let by_query = engine.search("ext:pdf", Some(Category::SavedSearch), 10, NOW);
        assert!(by_query.iter().any(|r| r.item.title == "Recent PDFs"));
        // Tab in a name still yields a usable id.
        assert_eq!(saved_item_id("a\tb%c"), "saved:a%09b%25c");
    }

    #[test]
    fn restore_rolls_back_for_undo() {
        let dir = temp_dir("restore");
        let path = dir.join("saved.crabby");
        let handle = SavedSearches::from_path(path.clone(), NOW);
        handle.save("Keep", "file:keep", NOW).unwrap();
        let snapshot = handle.snapshot();
        handle.delete("Keep").unwrap();
        assert!(handle.is_empty());
        handle.restore(snapshot).unwrap();
        assert_eq!(handle.len(), 1);
        assert_eq!(SavedSearches::from_path(path, NOW).len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
