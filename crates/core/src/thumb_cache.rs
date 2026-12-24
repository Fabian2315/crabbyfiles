//! Byte-bounded LRU thumbnail cache.
//!
//! Replaces the app's ad-hoc `HashMap<PathBuf, Option<Image>>` that
//! cleared *everything* once it passed 256 entries (visible flicker
//! re-decoding a whole grid) and keyed only by path, so an edited
//! image kept showing its stale thumbnail until the clear. This
//! cache:
//!
//! - bounds total decoded bytes (the resource that actually matters
//!   for the ≤30 MiB idle budget) *and* entry count;
//! - evicts least-recently-used entries one at a time;
//! - keys by path + file size + mtime + target box, so editing a
//!   file or changing icon size naturally misses instead of serving
//!   a stale/wrong-size thumbnail;
//! - caches negative results (undecodable file) at a small fixed
//!   cost so scrolling a folder of corrupt images does not re-decode
//!   on every frame, while still bounding their count;
//! - refuses to cache a single thumbnail larger than the whole
//!   budget (caller still displays it; it just is not retained).
//!
//! Generic over the image type so core stays renderer-agnostic; the
//! caller supplies each value's decoded byte cost on insert.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};

use crate::entry::Entry;

/// Default decoded-thumbnail budget: 16 MiB. At 180×140 RGBA
/// (~100 KiB) that is ~160 grid thumbnails; the app may choose less.
pub const DEFAULT_THUMB_BUDGET_BYTES: usize = 16 * 1024 * 1024;
pub const DEFAULT_THUMB_MAX_ENTRIES: usize = 512;
/// Charged per negative (undecodable) entry.
pub const NEGATIVE_ENTRY_BYTES: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ThumbKey {
    pub path: PathBuf,
    pub size: u64,
    pub modified_unix: i64,
    pub target_w: u32,
    pub target_h: u32,
}

impl ThumbKey {
    pub fn new(path: PathBuf, size: u64, modified_unix: i64, target_w: u32, target_h: u32) -> Self {
        ThumbKey {
            path,
            size,
            modified_unix,
            target_w,
            target_h,
        }
    }

    pub fn for_entry(entry: &Entry, target_w: u32, target_h: u32) -> Self {
        ThumbKey::new(
            entry.path.clone(),
            entry.size,
            entry.modified_unix,
            target_w,
            target_h,
        )
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ThumbCacheStats {
    pub hits: u64,
    pub negative_hits: u64,
    pub misses: u64,
    pub evictions: u64,
    /// Inserts refused because one thumbnail exceeded the budget.
    pub oversized_rejected: u64,
}

struct Slot<V> {
    value: Option<V>,
    bytes: usize,
}

pub struct ThumbCache<V> {
    map: HashMap<ThumbKey, Slot<V>>,
    /// LRU order: front = least recently used.
    order: VecDeque<ThumbKey>,
    bytes: usize,
    budget_bytes: usize,
    max_entries: usize,
    stats: ThumbCacheStats,
}

impl<V> ThumbCache<V> {
    pub fn new(budget_bytes: usize, max_entries: usize) -> Self {
        ThumbCache {
            map: HashMap::new(),
            order: VecDeque::new(),
            bytes: 0,
            budget_bytes,
            max_entries: max_entries.max(1),
            stats: ThumbCacheStats::default(),
        }
    }

    pub fn with_defaults() -> Self {
        Self::new(DEFAULT_THUMB_BUDGET_BYTES, DEFAULT_THUMB_MAX_ENTRIES)
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    pub fn bytes(&self) -> usize {
        self.bytes
    }

    pub fn budget_bytes(&self) -> usize {
        self.budget_bytes
    }

    pub fn stats(&self) -> ThumbCacheStats {
        self.stats
    }

    /// Look up without affecting LRU order or stats (paint path may
    /// probe; use [`Self::get`] when the thumbnail is displayed).
    pub fn peek(&self, key: &ThumbKey) -> Option<&Option<V>> {
        self.map.get(key).map(|s| &s.value)
    }

    pub fn contains(&self, key: &ThumbKey) -> bool {
        self.map.contains_key(key)
    }

    /// Look up and mark most-recently-used. `Some(None)` is a cached
    /// negative (known undecodable); `None` is a miss.
    pub fn get(&mut self, key: &ThumbKey) -> Option<&Option<V>> {
        if !self.map.contains_key(key) {
            self.stats.misses += 1;
            return None;
        }
        if self.map[key].value.is_some() {
            self.stats.hits += 1;
        } else {
            self.stats.negative_hits += 1;
        }
        self.touch(key);
        self.map.get(key).map(|s| &s.value)
    }

    fn touch(&mut self, key: &ThumbKey) {
        if let Some(pos) = self.order.iter().position(|k| k == key) {
            if let Some(k) = self.order.remove(pos) {
                self.order.push_back(k);
            }
        }
    }

    /// Insert a decoded thumbnail costing `bytes`. Returns false if
    /// it alone exceeds the budget (not retained). Evicts LRU
    /// entries until both bounds hold.
    pub fn insert(&mut self, key: ThumbKey, value: V, bytes: usize) -> bool {
        self.insert_slot(key, Some(value), bytes)
    }

    /// Cache a negative result (undecodable / no thumbnail).
    pub fn insert_negative(&mut self, key: ThumbKey) -> bool {
        self.insert_slot(key, None, NEGATIVE_ENTRY_BYTES)
    }

    fn insert_slot(&mut self, key: ThumbKey, value: Option<V>, bytes: usize) -> bool {
        if bytes > self.budget_bytes {
            self.stats.oversized_rejected += 1;
            return false;
        }
        if let Some(old) = self.map.remove(&key) {
            self.bytes -= old.bytes;
            if let Some(pos) = self.order.iter().position(|k| k == &key) {
                self.order.remove(pos);
            }
        }
        self.bytes += bytes;
        self.map.insert(key.clone(), Slot { value, bytes });
        self.order.push_back(key);
        self.evict_to_bounds();
        true
    }

    fn evict_to_bounds(&mut self) {
        while self.bytes > self.budget_bytes || self.map.len() > self.max_entries {
            let Some(victim) = self.order.pop_front() else {
                break;
            };
            if let Some(slot) = self.map.remove(&victim) {
                self.bytes -= slot.bytes;
                self.stats.evictions += 1;
            }
        }
    }

    /// Drop every variant (sizes/staleness) of one path — e.g. after
    /// the file is edited, renamed over, or deleted. Returns count.
    pub fn invalidate_path(&mut self, path: &Path) -> usize {
        let keys: Vec<ThumbKey> = self
            .map
            .keys()
            .filter(|k| k.path == path)
            .cloned()
            .collect();
        for key in &keys {
            if let Some(slot) = self.map.remove(key) {
                self.bytes -= slot.bytes;
            }
            if let Some(pos) = self.order.iter().position(|k| k == key) {
                self.order.remove(pos);
            }
        }
        keys.len()
    }

    /// Shrink/grow the budget at runtime (memory pressure, settings),
    /// evicting immediately if over the new bound.
    pub fn set_budget(&mut self, budget_bytes: usize, max_entries: usize) {
        self.budget_bytes = budget_bytes;
        self.max_entries = max_entries.max(1);
        self.evict_to_bounds();
    }

    /// Management snapshot for the index/cache dialog: occupancy
    /// against both bounds plus lifetime counters. Negative
    /// (undecodable) entries are counted separately so the UI
    /// can say how much of the cache is known-bad files.
    pub fn snapshot(&self) -> ThumbCacheSnapshot {
        ThumbCacheSnapshot {
            entries: self.map.len(),
            negative_entries: self.map.values().filter(|s| s.value.is_none()).count(),
            bytes: self.bytes,
            budget_bytes: self.budget_bytes,
            max_entries: self.max_entries,
            stats: self.stats,
        }
    }

    /// Drop every entry, returning `(entries, bytes)` freed so
    /// the caller can report exactly what was cleared. Lifetime
    /// stats survive (they describe the session, not occupancy).
    pub fn clear(&mut self) -> (usize, usize) {
        let freed = (self.map.len(), self.bytes);
        self.map.clear();
        self.order.clear();
        self.bytes = 0;
        freed
    }
}

/// Occupancy + lifetime counters of a [`ThumbCache`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThumbCacheSnapshot {
    pub entries: usize,
    pub negative_entries: usize,
    pub bytes: usize,
    pub budget_bytes: usize,
    pub max_entries: usize,
    pub stats: ThumbCacheStats,
}

impl ThumbCacheSnapshot {
    /// Decoded (positive) entries retained.
    pub fn decoded_entries(&self) -> usize {
        self.entries - self.negative_entries
    }
    /// Occupancy as a percentage of the byte budget (0 when the
    /// budget is zero, never above 100 by construction).
    pub fn used_percent(&self) -> u32 {
        if self.budget_bytes == 0 {
            return 0;
        }
        ((self.bytes as u128 * 100) / self.budget_bytes as u128).min(100) as u32
    }
    /// Hit rate over lookups that resolved either way, as a
    /// percentage; `None` before the first lookup (the UI must
    /// not invent a rate).
    pub fn hit_percent(&self) -> Option<u32> {
        let lookups = self.stats.hits + self.stats.negative_hits + self.stats.misses;
        if lookups == 0 {
            return None;
        }
        Some(((self.stats.hits + self.stats.negative_hits) * 100 / lookups) as u32)
    }
}

/// Maximum thumbnail decodes in flight at once. Scrolling fast
/// through a 100k-image folder must not enqueue 100k jobs on the
/// worker channel (unbounded memory + minutes of stale decoding);
/// the paint path retries still-visible cells next frame, so a
/// refused request is deferred, never lost.
pub const DEFAULT_THUMB_MAX_PENDING: usize = 64;

/// Bounded set of thumbnail keys with a decode in flight.
/// Keyed by the full [`ThumbKey`], so an edited file (new
/// size/mtime) can be queued while its stale decode finishes, and
/// that stale result lands under the old key where it can never
/// be served for the new file state.
#[derive(Debug)]
pub struct PendingThumbs {
    keys: HashSet<ThumbKey>,
    cap: usize,
}

impl PendingThumbs {
    pub fn new(cap: usize) -> Self {
        PendingThumbs {
            keys: HashSet::new(),
            cap: cap.max(1),
        }
    }
    pub fn with_defaults() -> Self {
        Self::new(DEFAULT_THUMB_MAX_PENDING)
    }
    pub fn len(&self) -> usize {
        self.keys.len()
    }
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }
    pub fn cap(&self) -> usize {
        self.cap
    }
    pub fn contains(&self, key: &ThumbKey) -> bool {
        self.keys.contains(key)
    }
    /// Reserve a decode slot. False when already in flight or the
    /// cap is reached (caller retries on a later frame if the
    /// cell is still visible).
    pub fn try_begin(&mut self, key: ThumbKey) -> bool {
        if self.keys.contains(&key) || self.keys.len() >= self.cap {
            return false;
        }
        self.keys.insert(key)
    }
    /// Release the slot when the worker result lands.
    pub fn finish(&mut self, key: &ThumbKey) -> bool {
        self.keys.remove(key)
    }
    pub fn clear(&mut self) {
        self.keys.clear();
    }
}

impl Default for PendingThumbs {
    fn default() -> Self {
        Self::with_defaults()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(n: u64) -> ThumbKey {
        ThumbKey::new(
            PathBuf::from(format!("/photos/{n}.jpg")),
            1000 + n,
            42,
            180,
            140,
        )
    }

    #[test]
    fn byte_bound_holds_under_churn_and_lru_evicts_oldest() {
        let mut c: ThumbCache<Vec<u8>> = ThumbCache::new(1_000, 512);
        for n in 0..100u64 {
            assert!(c.insert(key(n), vec![0u8; 100], 100));
            assert!(c.bytes() <= 1_000, "bytes {}", c.bytes());
        }
        assert_eq!(c.len(), 10);
        assert!(c.peek(&key(0)).is_none());
        assert!(c.peek(&key(99)).is_some());
        assert_eq!(c.stats().evictions, 90);
    }

    #[test]
    fn get_refreshes_lru_order() {
        let mut c: ThumbCache<u32> = ThumbCache::new(300, 512);
        for n in 0..3 {
            c.insert(key(n), n as u32, 100);
        }
        assert_eq!(c.get(&key(0)), Some(&Some(0))); // now MRU
        c.insert(key(3), 3, 100); // evicts key(1), not key(0)
        assert!(c.peek(&key(0)).is_some());
        assert!(c.peek(&key(1)).is_none());
        assert_eq!(c.stats().hits, 1);
        assert_eq!(c.get(&key(42)), None);
        assert_eq!(c.stats().misses, 1);
    }

    #[test]
    fn stale_file_and_wrong_size_miss() {
        let mut c: ThumbCache<u32> = ThumbCache::with_defaults();
        c.insert(key(1), 7, 100);
        let edited = ThumbKey::new(PathBuf::from("/photos/1.jpg"), 2000, 99, 180, 140);
        assert!(
            c.get(&edited).is_none(),
            "edited file must not serve stale thumb"
        );
        let bigger = ThumbKey::new(PathBuf::from("/photos/1.jpg"), 1001, 42, 1600, 1100);
        assert!(c.get(&bigger).is_none());
        assert_eq!(c.invalidate_path(Path::new("/photos/1.jpg")), 1);
        assert!(c.is_empty());
        assert_eq!(c.bytes(), 0);
    }

    #[test]
    fn negative_entries_bounded_and_counted() {
        let mut c: ThumbCache<u32> = ThumbCache::new(640, 512);
        for n in 0..100u64 {
            c.insert_negative(key(n));
            assert!(c.bytes() <= 640);
        }
        assert_eq!(c.len(), 10);
        assert_eq!(c.get(&key(99)), Some(&None));
        assert_eq!(c.stats().negative_hits, 1);
    }

    #[test]
    fn oversized_single_thumbnail_not_retained() {
        let mut c: ThumbCache<u32> = ThumbCache::new(1_000, 512);
        assert!(!c.insert(key(1), 1, 1_001));
        assert!(c.is_empty());
        assert_eq!(c.stats().oversized_rejected, 1);
        // Exactly-at-budget is retained.
        assert!(c.insert(key(2), 2, 1_000));
        assert_eq!(c.bytes(), 1_000);
    }

    #[test]
    fn entry_cap_and_budget_shrink_evict() {
        let mut c: ThumbCache<u32> = ThumbCache::new(usize::MAX / 2, 4);
        for n in 0..10u64 {
            c.insert(key(n), n as u32, 10);
        }
        assert_eq!(c.len(), 4);
        c.set_budget(15, 512);
        assert_eq!(c.len(), 1);
        assert!(c.bytes() <= 15);
        // Re-inserting same key replaces cost, no double count.
        let before = c.bytes();
        c.insert(key(9), 99, 10);
        assert_eq!(c.bytes(), before);
        assert_eq!(c.peek(&key(9)), Some(&Some(99)));
    }

    #[test]
    fn hundred_k_inserts_stay_bounded() {
        let mut c: ThumbCache<u32> = ThumbCache::with_defaults();
        for n in 0..100_000u64 {
            c.insert(key(n), n as u32, 180 * 140 * 4);
        }
        assert!(c.bytes() <= DEFAULT_THUMB_BUDGET_BYTES);
        assert!(c.len() <= DEFAULT_THUMB_MAX_ENTRIES);
    }

    #[test]
    fn pending_is_bounded_deduped_and_frees_slots() {
        let mut pending = PendingThumbs::new(3);
        assert!(pending.try_begin(key(1)));
        assert!(!pending.try_begin(key(1)), "duplicate decode refused");
        assert!(pending.try_begin(key(2)));
        assert!(pending.try_begin(key(3)));
        assert!(
            !pending.try_begin(key(4)),
            "cap refuses, paint retries later"
        );
        assert_eq!(pending.len(), 3);
        assert!(pending.finish(&key(2)));
        assert!(!pending.finish(&key(2)), "double finish is a no-op");
        assert!(pending.try_begin(key(4)), "freed slot is reusable");
        // Edited file = different key, may queue beside the stale one.
        let edited = ThumbKey::new(PathBuf::from("/photos/1.jpg"), 2000, 99, 180, 140);
        pending.finish(&key(3));
        assert!(pending.try_begin(edited));
        assert!(pending.contains(&key(1)));
    }

    #[test]
    fn pending_cap_holds_under_huge_folder_churn() {
        let mut pending = PendingThumbs::with_defaults();
        let mut accepted = 0usize;
        for n in 0..100_000u64 {
            if pending.try_begin(key(n)) {
                accepted += 1;
            }
            assert!(pending.len() <= DEFAULT_THUMB_MAX_PENDING);
        }
        assert_eq!(accepted, DEFAULT_THUMB_MAX_PENDING);
    }

    #[test]
    fn snapshot_and_clear_report_exact_occupancy() {
        let mut cache: ThumbCache<u32> = ThumbCache::new(1000, 10);
        assert_eq!(cache.snapshot().hit_percent(), None);
        cache.insert(key(1), 1, 400);
        cache.insert_negative(key(2));
        assert!(cache.get(&key(1)).is_some());
        assert!(cache.get(&key(2)).is_some());
        assert!(cache.get(&key(3)).is_none());
        let snap = cache.snapshot();
        assert_eq!(snap.entries, 2);
        assert_eq!(snap.negative_entries, 1);
        assert_eq!(snap.decoded_entries(), 1);
        assert_eq!(snap.bytes, 400 + NEGATIVE_ENTRY_BYTES);
        assert_eq!(snap.used_percent(), 46);
        assert_eq!(snap.hit_percent(), Some(66));
        assert_eq!(cache.clear(), (2, 400 + NEGATIVE_ENTRY_BYTES));
        assert!(cache.is_empty());
        // Lifetime stats survive a clear.
        assert_eq!(cache.snapshot().stats.hits, 1);
    }
}
