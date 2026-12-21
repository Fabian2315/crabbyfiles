//! Content-addressed storage planning (Clipboard Leap-11).
//!
//! The history model holds whole entry texts in memory and
//! the store file is a flat serialisation. Before any real
//! content-addressed backend can be built, someone has to
//! answer planning questions over the current history:
//!
//! * How would entries chunk (fixed-size vs content-defined
//!   boundaries), and how much would chunk-level dedupe
//!   actually save on *this* history?
//! * Which tier (hot / warm / cold / archive) would each
//!   entry sit in given its age, pin state and copy count,
//!   and how many bytes would a tier migration move?
//! * If a byte quota had to hold tomorrow, which unpinned
//!   entries would an eviction policy sacrifice, in what
//!   order, and would that even be enough (pinned bytes
//!   alone may exceed the quota)?
//! * How fragmented is a hypothetical store, is compaction
//!   worth it, and what would an integrity scrub sample?
//!
//! Everything here is a pure plan: nothing is written,
//! moved or deleted. Chunk identity is an FNV-1a hash of
//! the chunk bytes — good enough for dedupe *estimates*,
//! explicitly not a cryptographic content address (the
//! Merkle root in the scrub plan uses SHA-256 from
//! `vault`, and even that is a planning fingerprint, not
//! a security boundary).
//!
//! Privacy: sensitive entries (effective sensitivity,
//! re-detected from the text) are excluded from every
//! history-wide plan and are not counted in any total, so
//! a plan cannot reveal how many secrets exist or how
//! large they are. Per-entry chunk planning refuses a
//! sensitive entry outright. Plans carry ids, sizes,
//! hashes of non-sensitive content and counts — never
//! entry text.
//!
//! Hostile-input bounds: histories are capped at
//! [`MAX_STORAGE_ENTRIES`] considered entries, chunk
//! plans at [`MAX_CHUNKS`], chunk sizes are clamped to a
//! documented range, and all byte arithmetic is checked
//! or saturating. No input can panic or allocate without
//! bound.

use crate::bundle::fnv1a64;
use crate::model::{Entry, History, MAX_ENTRY_BYTES};
use crate::vault::sha256;
use std::collections::{HashMap, HashSet};

/// Entries considered by one history-wide storage plan.
/// Histories larger than this are truncated (newest
/// first, as stored) and the plan says so.
pub const MAX_STORAGE_ENTRIES: usize = 5_000;
/// Chunks in one chunk plan (per entry or per raw blob).
pub const MAX_CHUNKS: usize = 65_536;
/// Smallest permitted chunk size; smaller requests are
/// refused rather than clamped silently.
pub const MIN_CHUNK_BYTES: usize = 64;
/// Largest permitted chunk size.
pub const MAX_CHUNK_BYTES: usize = 1024 * 1024;
/// Raw blob bytes accepted by [`plan_chunks`].
pub const MAX_CHUNK_INPUT_BYTES: usize = 16 * 1024 * 1024;
/// Total entry bytes one history-wide storage plan will
/// scan/chunk. A forged history past this is truncated
/// (and says so) instead of planned whole.
pub const MAX_STORAGE_PLAN_BYTES: u64 = 64 * 1024 * 1024;
/// Byte budget for entry text charged before the
/// sensitivity scan in one storage plan. Sensitive-
/// looking entries are not planned, so without this an
/// all-sensitive forged history was scanned whole and
/// reported untruncated. Flag-set sensitive entries are
/// O(1) and charged nothing, but the examined-entry cap
/// still bounds the walk itself.
pub const MAX_STORAGE_SCAN_BYTES: usize = 4 << 20;
/// Entries examined (including sensitive-skipped) in one
/// storage plan.
pub const MAX_STORAGE_EXAMINED_ENTRIES: usize = 20_000;
/// Assumed per-entry index overhead in stored-size
/// estimates (id, timestamps, flags, chunk list header).
pub const ENTRY_OVERHEAD_BYTES: u64 = 96;
/// Assumed per-chunk index overhead (hash + length +
/// refcount) in stored-size estimates.
pub const CHUNK_OVERHEAD_BYTES: u64 = 32;

// ---------------------------------------------------------------------
// Chunking
// ---------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChunkStrategy {
    /// Boundaries every `target_bytes`.
    Fixed,
    /// Boundaries where a rolling hash over the last
    /// window matches a mask, bounded by min/max sizes.
    /// Insertions shift only nearby chunks, which is the
    /// property that makes dedupe survive edits.
    ContentDefined,
}

impl ChunkStrategy {
    pub fn token(self) -> &'static str {
        match self {
            ChunkStrategy::Fixed => "fixed",
            ChunkStrategy::ContentDefined => "content-defined",
        }
    }
    pub fn from_token(token: &str) -> Option<ChunkStrategy> {
        match token.to_ascii_lowercase().as_str() {
            "fixed" => Some(ChunkStrategy::Fixed),
            "content-defined" | "cdc" => Some(ChunkStrategy::ContentDefined),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChunkConfig {
    pub strategy: ChunkStrategy,
    /// Fixed size, or the average target for CDC.
    pub target_bytes: usize,
    /// CDC only: no boundary before this many bytes.
    pub min_bytes: usize,
    /// CDC only: forced boundary at this many bytes.
    pub max_bytes: usize,
}

impl Default for ChunkConfig {
    fn default() -> Self {
        Self {
            strategy: ChunkStrategy::ContentDefined,
            target_bytes: 4_096,
            min_bytes: 1_024,
            max_bytes: 16_384,
        }
    }
}

impl ChunkConfig {
    pub fn fixed(size: usize) -> ChunkConfig {
        ChunkConfig {
            strategy: ChunkStrategy::Fixed,
            target_bytes: size,
            min_bytes: size,
            max_bytes: size,
        }
    }

    fn validate(&self) -> Result<(), String> {
        for (name, v) in [
            ("target", self.target_bytes),
            ("min", self.min_bytes),
            ("max", self.max_bytes),
        ] {
            if !(MIN_CHUNK_BYTES..=MAX_CHUNK_BYTES).contains(&v) {
                return Err(format!(
                    "chunk {name} size {v} outside {MIN_CHUNK_BYTES}..={MAX_CHUNK_BYTES}"
                ));
            }
        }
        if self.min_bytes > self.target_bytes || self.target_bytes > self.max_bytes {
            return Err("chunk sizes must satisfy min <= target <= max".into());
        }
        Ok(())
    }

    /// Mask for the CDC boundary test: boundary when
    /// `hash & mask == 0`, giving an average run of
    /// `mask + 1` bytes past the minimum. Rounded down to
    /// a power of two so the test stays a mask.
    fn boundary_mask(&self) -> u64 {
        let avg = (self.target_bytes - self.min_bytes).max(1) as u64;
        let mut mask = 1u64;
        while mask.saturating_mul(2) <= avg && mask < (1 << 24) {
            mask = mask.saturating_mul(2);
        }
        mask - 1
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Chunk {
    pub offset: usize,
    pub len: usize,
    /// FNV-1a of the chunk bytes (dedupe estimate only).
    pub hash: u64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ChunkPlan {
    pub chunks: Vec<Chunk>,
    pub total_bytes: usize,
    /// Distinct chunk hashes within this plan.
    pub unique_chunks: usize,
    /// Bytes that are repeats of an earlier chunk in the
    /// same plan (intra-blob dedupe).
    pub duplicate_bytes: usize,
    /// True when [`MAX_CHUNKS`] stopped the plan early;
    /// `total_bytes` still reports the full input size.
    pub truncated: bool,
}

impl ChunkPlan {
    pub fn average_chunk_bytes(&self) -> usize {
        if self.chunks.is_empty() {
            0
        } else {
            self.chunks.iter().map(|c| c.len).sum::<usize>() / self.chunks.len()
        }
    }
    pub fn smallest_chunk_bytes(&self) -> usize {
        self.chunks.iter().map(|c| c.len).min().unwrap_or(0)
    }
    pub fn largest_chunk_bytes(&self) -> usize {
        self.chunks.iter().map(|c| c.len).max().unwrap_or(0)
    }
}

/// Rolling polynomial hash over a sliding window, the
/// classic CDC boundary detector. Window is small and
/// fixed so per-byte work is bounded and branch-light.
const CDC_WINDOW: usize = 48;
const CDC_BASE: u64 = 257;

fn rolling_hashes(data: &[u8]) -> Vec<u64> {
    // One hash per position: hash of the window ending at
    // that position (shorter at the head). Callers cap the
    // input, so this allocation is bounded by
    // MAX_CHUNK_INPUT_BYTES * 8 worst case, and in
    // practice entry texts are <= MAX_ENTRY_BYTES.
    let mut out = Vec::with_capacity(data.len());
    let mut h: u64 = 0;
    let mut pow: u64 = 1; // BASE^(WINDOW-1), for eviction
    for _ in 1..CDC_WINDOW {
        pow = pow.wrapping_mul(CDC_BASE);
    }
    for (i, &b) in data.iter().enumerate() {
        if i >= CDC_WINDOW {
            h = h.wrapping_sub((data[i - CDC_WINDOW] as u64 + 1).wrapping_mul(pow));
        }
        h = h.wrapping_mul(CDC_BASE).wrapping_add(b as u64 + 1);
        out.push(h);
    }
    out
}

/// Plan chunk boundaries over a raw blob. This is a
/// byte-level primitive; entry/history wrappers enforce
/// the sensitive-content rules before calling it.
pub fn plan_chunks(data: &[u8], config: &ChunkConfig) -> Result<ChunkPlan, String> {
    config.validate()?;
    if data.len() > MAX_CHUNK_INPUT_BYTES {
        return Err(format!(
            "chunk input {} bytes exceeds {MAX_CHUNK_INPUT_BYTES}",
            data.len()
        ));
    }
    let mut bounds: Vec<usize> = Vec::new(); // chunk end offsets
    match config.strategy {
        ChunkStrategy::Fixed => {
            let mut end = config.target_bytes;
            while end < data.len() {
                bounds.push(end);
                end = end.saturating_add(config.target_bytes);
            }
        }
        ChunkStrategy::ContentDefined => {
            let hashes = rolling_hashes(data);
            let mask = config.boundary_mask();
            let mut start = 0usize;
            for i in 0..data.len() {
                let len = i + 1 - start;
                if len >= config.max_bytes || (len >= config.min_bytes && hashes[i] & mask == 0) {
                    bounds.push(i + 1);
                    start = i + 1;
                }
            }
        }
    }
    if bounds.last() != Some(&data.len()) && !data.is_empty() {
        bounds.push(data.len());
    }
    let truncated = bounds.len() > MAX_CHUNKS;
    bounds.truncate(MAX_CHUNKS);
    let mut chunks = Vec::with_capacity(bounds.len());
    let mut seen: HashSet<u64> = HashSet::new();
    let mut duplicate_bytes = 0usize;
    let mut start = 0usize;
    for end in bounds {
        let slice = &data[start..end];
        let hash = fnv1a64(slice);
        if !seen.insert(hash) {
            duplicate_bytes = duplicate_bytes.saturating_add(slice.len());
        }
        chunks.push(Chunk {
            offset: start,
            len: slice.len(),
            hash,
        });
        start = end;
    }
    Ok(ChunkPlan {
        unique_chunks: seen.len(),
        chunks,
        total_bytes: data.len(),
        duplicate_bytes,
        truncated,
    })
}

/// Chunk plan for one entry. Sensitive entries are
/// refused: chunk hashes of a secret are still a
/// fingerprint of the secret.
pub fn plan_entry_chunks(entry: &Entry, config: &ChunkConfig) -> Result<ChunkPlan, String> {
    // A hand-built entry past the model cap is not a
    // normal entry; refuse before sensitivity/chunk scans.
    if entry.text.len() > MAX_ENTRY_BYTES {
        return Err(format!(
            "entry is {} bytes; the limit is {MAX_ENTRY_BYTES}",
            entry.text.len()
        ));
    }
    if entry.is_sensitive() {
        return Err("sensitive entry refused: chunk plan withheld".into());
    }
    plan_chunks(entry.text.as_bytes(), config)
}

// ---------------------------------------------------------------------
// Tier placement
// ---------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StorageTier {
    Hot,
    Warm,
    Cold,
    Archive,
}

impl StorageTier {
    pub const ALL: [StorageTier; 4] = [
        StorageTier::Hot,
        StorageTier::Warm,
        StorageTier::Cold,
        StorageTier::Archive,
    ];
    pub fn token(self) -> &'static str {
        match self {
            StorageTier::Hot => "hot",
            StorageTier::Warm => "warm",
            StorageTier::Cold => "cold",
            StorageTier::Archive => "archive",
        }
    }
    /// Relative read-cost weight for planning comparisons
    /// (hot = 1). Arbitrary but monotone; documented as a
    /// planning weight, not a measured latency.
    pub fn read_cost_weight(self) -> u64 {
        match self {
            StorageTier::Hot => 1,
            StorageTier::Warm => 4,
            StorageTier::Cold => 16,
            StorageTier::Archive => 64,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TierPolicy {
    /// Age (seconds since creation) at which an unpinned,
    /// rarely-copied entry leaves the hot tier.
    pub warm_after_secs: i64,
    pub cold_after_secs: i64,
    pub archive_after_secs: i64,
    /// Copy count that keeps an entry one tier hotter
    /// than age alone would place it.
    pub frequent_copy_threshold: u32,
}

impl Default for TierPolicy {
    fn default() -> Self {
        Self {
            warm_after_secs: 7 * 86_400,
            cold_after_secs: 30 * 86_400,
            archive_after_secs: 180 * 86_400,
            frequent_copy_threshold: 5,
        }
    }
}

impl TierPolicy {
    fn validate(&self) -> Result<(), String> {
        if self.warm_after_secs < 0
            || self.cold_after_secs < self.warm_after_secs
            || self.archive_after_secs < self.cold_after_secs
        {
            return Err("tier ages must satisfy 0 <= warm <= cold <= archive".into());
        }
        Ok(())
    }
}

/// Tier for one entry. Pinned entries are always hot:
/// pinning is the user's explicit "keep this at hand".
/// Future-dated entries (clock skew) count as age zero.
pub fn tier_for(entry: &Entry, policy: &TierPolicy, now_unix: i64) -> StorageTier {
    if entry.pinned {
        return StorageTier::Hot;
    }
    let age = now_unix.saturating_sub(entry.created_unix).max(0);
    let mut tier = if age >= policy.archive_after_secs {
        StorageTier::Archive
    } else if age >= policy.cold_after_secs {
        StorageTier::Cold
    } else if age >= policy.warm_after_secs {
        StorageTier::Warm
    } else {
        StorageTier::Hot
    };
    if entry.copy_count >= policy.frequent_copy_threshold {
        tier = match tier {
            StorageTier::Archive => StorageTier::Cold,
            StorageTier::Cold => StorageTier::Warm,
            StorageTier::Warm => StorageTier::Hot,
            StorageTier::Hot => StorageTier::Hot,
        };
    }
    tier
}

// ---------------------------------------------------------------------
// Whole-history storage plan
// ---------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
pub struct EntryStorage {
    pub id: u64,
    pub bytes: u64,
    pub chunks: usize,
    /// Bytes of this entry's chunks that no earlier
    /// (newer) entry already contributed: the marginal
    /// stored cost of keeping this entry.
    pub marginal_bytes: u64,
    pub tier: StorageTier,
    pub pinned: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct TierTotals {
    pub tier: StorageTier,
    pub entries: usize,
    pub logical_bytes: u64,
    pub marginal_bytes: u64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct StoragePlan {
    /// Non-sensitive entries considered.
    pub entries: usize,
    /// True when the history exceeded the entry/byte
    /// plan caps (or carried oversized entries) and only
    /// part of it was planned.
    pub truncated: bool,
    pub logical_bytes: u64,
    pub total_chunks: usize,
    pub unique_chunks: usize,
    /// Unique chunk payload bytes.
    pub unique_chunk_bytes: u64,
    /// Estimated stored bytes: unique chunks + index
    /// overhead for chunks and entries.
    pub estimated_stored_bytes: u64,
    /// logical - unique chunk payload (never negative).
    pub dedupe_savings_bytes: u64,
    /// Savings as permille of logical bytes (0..=1000).
    pub dedupe_savings_permille: u32,
    pub tiers: Vec<TierTotals>,
    /// Bytes that would move if everything currently
    /// assumed hot were migrated to its planned tier.
    pub migration_bytes: u64,
    /// Weighted read cost if every entry were read once
    /// from its planned tier (planning weight only).
    pub weighted_read_cost: u64,
    /// Per-entry detail, newest first as stored.
    pub per_entry: Vec<EntryStorage>,
}

pub fn plan_storage(
    history: &History,
    chunks: &ChunkConfig,
    tiers: &TierPolicy,
    now_unix: i64,
) -> Result<StoragePlan, String> {
    chunks.validate()?;
    tiers.validate()?;
    // Bound the scan itself: at most MAX_STORAGE_ENTRIES
    // non-sensitive entries and MAX_STORAGE_PLAN_BYTES of
    // entry text are examined. Oversized hand-built
    // entries are skipped unexamined (truncated says so);
    // stopping early for either cap is truncation, never
    // a silent partial plan.
    let mut considered: Vec<&Entry> = Vec::new();
    let mut truncated = false;
    let mut considered_bytes: u64 = 0;
    let mut charged = 0usize;
    let mut examined = 0usize;
    for entry in &history.entries {
        if considered.len() >= MAX_STORAGE_ENTRIES || considered_bytes >= MAX_STORAGE_PLAN_BYTES {
            truncated = true;
            break;
        }
        examined += 1;
        if examined > MAX_STORAGE_EXAMINED_ENTRIES {
            truncated = true;
            break;
        }
        if entry.sensitive {
            continue;
        }
        if entry.text.len() > MAX_ENTRY_BYTES {
            truncated = true;
            continue;
        }
        if charged.saturating_add(entry.text.len()) > MAX_STORAGE_SCAN_BYTES {
            truncated = true;
            break;
        }
        charged = charged.saturating_add(entry.text.len());
        if entry.is_sensitive() {
            continue;
        }
        let bytes = entry.text.len() as u64;
        if considered_bytes.saturating_add(bytes) > MAX_STORAGE_PLAN_BYTES {
            truncated = true;
            break;
        }
        considered_bytes = considered_bytes.saturating_add(bytes);
        considered.push(entry);
    }
    let mut chunked_bytes: u64 = 0;
    let mut seen_chunks: HashMap<u64, u64> = HashMap::new(); // hash -> len
    let mut per_entry = Vec::with_capacity(considered.len());
    let mut logical: u64 = 0;
    let mut total_chunks = 0usize;
    let mut tier_map: HashMap<StorageTier, TierTotals> = HashMap::new();
    let mut migration: u64 = 0;
    let mut weighted: u64 = 0;
    for entry in &considered {
        let plan = plan_chunks(entry.text.as_bytes(), chunks)?;
        // Chunk truncation must surface: bytes past the
        // chunk cap were never chunked, so they cannot
        // count as dedupe savings.
        truncated = truncated || plan.truncated;
        chunked_bytes =
            chunked_bytes.saturating_add(plan.chunks.iter().map(|c| c.len as u64).sum::<u64>());
        let bytes = entry.text.len() as u64;
        logical = logical.saturating_add(bytes);
        total_chunks = total_chunks.saturating_add(plan.chunks.len());
        let mut marginal: u64 = 0;
        for chunk in &plan.chunks {
            if seen_chunks.insert(chunk.hash, chunk.len as u64).is_none() {
                marginal = marginal.saturating_add(chunk.len as u64);
            }
        }
        let tier = tier_for(entry, tiers, now_unix);
        if tier != StorageTier::Hot {
            migration = migration.saturating_add(marginal);
        }
        weighted = weighted.saturating_add(marginal.saturating_mul(tier.read_cost_weight()));
        let totals = tier_map.entry(tier).or_insert(TierTotals {
            tier,
            entries: 0,
            logical_bytes: 0,
            marginal_bytes: 0,
        });
        totals.entries += 1;
        totals.logical_bytes = totals.logical_bytes.saturating_add(bytes);
        totals.marginal_bytes = totals.marginal_bytes.saturating_add(marginal);
        per_entry.push(EntryStorage {
            id: entry.id,
            bytes,
            chunks: plan.chunks.len(),
            marginal_bytes: marginal,
            tier,
            pinned: entry.pinned,
        });
    }
    let unique_chunk_bytes: u64 = seen_chunks.values().copied().sum();
    let estimated = unique_chunk_bytes
        .saturating_add((seen_chunks.len() as u64).saturating_mul(CHUNK_OVERHEAD_BYTES))
        .saturating_add((considered.len() as u64).saturating_mul(ENTRY_OVERHEAD_BYTES));
    let savings = chunked_bytes.saturating_sub(unique_chunk_bytes);
    let permille = if logical == 0 {
        0
    } else {
        ((savings.saturating_mul(1000)) / logical).min(1000) as u32
    };
    let tiers_out = StorageTier::ALL
        .iter()
        .map(|t| {
            tier_map.remove(t).unwrap_or(TierTotals {
                tier: *t,
                entries: 0,
                logical_bytes: 0,
                marginal_bytes: 0,
            })
        })
        .collect();
    Ok(StoragePlan {
        entries: considered.len(),
        truncated,
        logical_bytes: logical,
        total_chunks,
        unique_chunks: seen_chunks.len(),
        unique_chunk_bytes,
        estimated_stored_bytes: estimated,
        dedupe_savings_bytes: savings,
        dedupe_savings_permille: permille,
        tiers: tiers_out,
        migration_bytes: migration,
        weighted_read_cost: weighted,
        per_entry,
    })
}

// ---------------------------------------------------------------------
// Quota / eviction planning
// ---------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvictionPolicy {
    /// Oldest creation first.
    OldestFirst,
    /// Least recently copied proxy: low copy count, then
    /// oldest. (The model tracks copy count, not last-copy
    /// time; this is labelled a proxy, not true LRU.)
    LeastCopiedFirst,
    /// Largest entries first: fewest evictions to fit.
    LargestFirst,
    /// Worst value density: bytes per copy, descending.
    LowestValueDensity,
}

impl EvictionPolicy {
    pub const ALL: [EvictionPolicy; 4] = [
        EvictionPolicy::OldestFirst,
        EvictionPolicy::LeastCopiedFirst,
        EvictionPolicy::LargestFirst,
        EvictionPolicy::LowestValueDensity,
    ];
    pub fn token(self) -> &'static str {
        match self {
            EvictionPolicy::OldestFirst => "oldest-first",
            EvictionPolicy::LeastCopiedFirst => "least-copied-first",
            EvictionPolicy::LargestFirst => "largest-first",
            EvictionPolicy::LowestValueDensity => "lowest-value-density",
        }
    }
    pub fn from_token(token: &str) -> Option<EvictionPolicy> {
        EvictionPolicy::ALL
            .into_iter()
            .find(|p| p.token() == token.to_ascii_lowercase())
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct QuotaPlan {
    pub quota_bytes: u64,
    /// Non-sensitive logical bytes before eviction.
    pub current_bytes: u64,
    /// Pinned non-sensitive bytes; never evictable.
    pub pinned_bytes: u64,
    /// Ids to evict, in eviction order.
    pub evict_ids: Vec<u64>,
    pub reclaimable_bytes: u64,
    /// Bytes remaining after the planned evictions.
    pub remaining_bytes: u64,
    /// True when evicting everything evictable still
    /// leaves the store over quota (pinned bytes alone
    /// exceed it). The plan never proposes evicting a pin.
    pub shortfall: bool,
    pub already_within_quota: bool,
}

pub fn plan_quota(history: &History, quota_bytes: u64, policy: EvictionPolicy) -> QuotaPlan {
    // No entry cap here: truncating silently reported
    // `already_within_quota` for histories past the cap
    // whose ignored tail was over quota. Entries are
    // already materialised; counting all of them is
    // linear and honest. Sums saturate on forged
    // histories instead of overflowing.
    let entries: Vec<&Entry> = history
        .entries
        .iter()
        .filter(|e| !e.is_sensitive())
        .collect();
    let current: u64 = entries
        .iter()
        .map(|e| e.text.len() as u64)
        .fold(0u64, u64::saturating_add);
    let pinned: u64 = entries
        .iter()
        .filter(|e| e.pinned)
        .map(|e| e.text.len() as u64)
        .fold(0u64, u64::saturating_add);
    if current <= quota_bytes {
        return QuotaPlan {
            quota_bytes,
            current_bytes: current,
            pinned_bytes: pinned,
            evict_ids: Vec::new(),
            reclaimable_bytes: 0,
            remaining_bytes: current,
            shortfall: false,
            already_within_quota: true,
        };
    }
    let mut candidates: Vec<&Entry> = entries.iter().copied().filter(|e| !e.pinned).collect();
    match policy {
        EvictionPolicy::OldestFirst => {
            candidates.sort_by(|a, b| a.created_unix.cmp(&b.created_unix).then(a.id.cmp(&b.id)));
        }
        EvictionPolicy::LeastCopiedFirst => {
            candidates.sort_by(|a, b| {
                a.copy_count
                    .cmp(&b.copy_count)
                    .then(a.created_unix.cmp(&b.created_unix))
                    .then(a.id.cmp(&b.id))
            });
        }
        EvictionPolicy::LargestFirst => {
            candidates.sort_by(|a, b| {
                b.text
                    .len()
                    .cmp(&a.text.len())
                    .then(a.created_unix.cmp(&b.created_unix))
                    .then(a.id.cmp(&b.id))
            });
        }
        EvictionPolicy::LowestValueDensity => {
            // bytes / (1 + copies), compared by cross
            // multiplication to stay in integers.
            candidates.sort_by(|a, b| {
                let lhs = (a.text.len() as u128) * (1 + b.copy_count as u128);
                let rhs = (b.text.len() as u128) * (1 + a.copy_count as u128);
                rhs.cmp(&lhs)
                    .then(a.created_unix.cmp(&b.created_unix))
                    .then(a.id.cmp(&b.id))
            });
        }
    }
    let mut remaining = current;
    let mut evict_ids = Vec::new();
    let mut reclaimable: u64 = 0;
    for entry in candidates {
        if remaining <= quota_bytes {
            break;
        }
        remaining = remaining.saturating_sub(entry.text.len() as u64);
        reclaimable = reclaimable.saturating_add(entry.text.len() as u64);
        evict_ids.push(entry.id);
    }
    QuotaPlan {
        quota_bytes,
        current_bytes: current,
        pinned_bytes: pinned,
        evict_ids,
        reclaimable_bytes: reclaimable,
        remaining_bytes: remaining,
        shortfall: remaining > quota_bytes,
        already_within_quota: false,
    }
}

/// Compare every eviction policy against one quota:
/// how many entries each sacrifices and whether it fits.
/// Ordered as [`EvictionPolicy::ALL`].
pub fn compare_quota_policies(
    history: &History,
    quota_bytes: u64,
) -> Vec<(EvictionPolicy, QuotaPlan)> {
    EvictionPolicy::ALL
        .iter()
        .map(|p| (*p, plan_quota(history, quota_bytes, *p)))
        .collect()
}

// ---------------------------------------------------------------------
// Compaction + integrity scrub planning
// ---------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
pub struct CompactionPlan {
    pub store_bytes: u64,
    pub live_bytes: u64,
    /// store - live (never negative; clamped inputs).
    pub dead_bytes: u64,
    /// Dead share of the store, permille.
    pub fragmentation_permille: u32,
    pub recommended: bool,
    /// Bytes a compaction would reclaim, minus a rewrite
    /// cost allowance of 1/16 of live bytes.
    pub net_reclaimable_bytes: u64,
    pub reason: String,
}

/// Decide whether compacting a store of `store_bytes`
/// holding `live_bytes` of live chunk payload is worth
/// it. Recommended when fragmentation reaches
/// `threshold_permille` (clamped 0..=1000) and the store
/// is at least 64 KiB (rewriting tiny stores is churn).
pub fn plan_compaction(
    store_bytes: u64,
    live_bytes: u64,
    threshold_permille: u32,
) -> CompactionPlan {
    let live = live_bytes.min(store_bytes);
    let dead = store_bytes - live;
    let frag = if store_bytes == 0 {
        0
    } else {
        ((dead.saturating_mul(1000)) / store_bytes).min(1000) as u32
    };
    let threshold = threshold_permille.min(1000);
    let recommended = frag >= threshold && store_bytes >= 64 * 1024 && dead > 0;
    let rewrite_allowance = live / 16;
    let net = dead.saturating_sub(rewrite_allowance);
    let reason = if store_bytes == 0 {
        "empty store; nothing to compact".to_string()
    } else if dead == 0 {
        "no dead bytes; store is already compact".to_string()
    } else if store_bytes < 64 * 1024 {
        "store below 64 KiB; compaction churn not worth it".to_string()
    } else if frag < threshold {
        format!("fragmentation {frag}/1000 below threshold {threshold}/1000")
    } else {
        format!("fragmentation {frag}/1000 at or above threshold {threshold}/1000")
    };
    CompactionPlan {
        store_bytes,
        live_bytes: live,
        dead_bytes: dead,
        fragmentation_permille: frag,
        recommended,
        net_reclaimable_bytes: net,
        reason,
    }
}

/// Merkle root over non-sensitive entry content hashes,
/// leaves ordered by entry id so the root is stable
/// regardless of history order. Empty history hashes the
/// empty string. Planning fingerprint only.
pub fn merkle_root(history: &History) -> [u8; 32] {
    // Every non-sensitive entry is a leaf: capping the
    // tree made `verify_merkle_root` return true after
    // an entry past the cap was modified.
    // Leaves bind the entry id, and the root binds the
    // leaf count: with bare content hashes and odd-leaf
    // duplication, adding a duplicate of the odd leaf
    // produced the identical tree, so verification passed
    // after an entry was added.
    let mut leaves: Vec<(u64, [u8; 32])> = history
        .entries
        .iter()
        .filter(|e| !e.is_sensitive())
        .map(|e| {
            let mut buf = Vec::with_capacity(8 + e.text.len());
            buf.extend_from_slice(&e.id.to_be_bytes());
            buf.extend_from_slice(e.text.as_bytes());
            (e.id, sha256(&buf))
        })
        .collect();
    leaves.sort_by_key(|(id, _)| *id);
    let leaf_count = leaves.len() as u64;
    if leaves.is_empty() {
        return sha256(b"");
    }
    let mut level: Vec<[u8; 32]> = leaves.into_iter().map(|(_, h)| h).collect();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            let right = if pair.len() == 2 { &pair[1] } else { &pair[0] };
            let mut buf = [0u8; 64];
            buf[..32].copy_from_slice(&pair[0]);
            buf[32..].copy_from_slice(right);
            next.push(sha256(&buf));
        }
        level = next;
    }
    let mut buf = [0u8; 40];
    buf[..8].copy_from_slice(&leaf_count.to_be_bytes());
    buf[8..].copy_from_slice(&level[0]);
    sha256(&buf)
}

pub fn merkle_root_hex(history: &History) -> String {
    merkle_root(history)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[derive(Clone, Debug, PartialEq)]
pub struct ScrubPlan {
    pub root_hex: String,
    /// Non-sensitive leaves in the tree.
    pub leaves: usize,
    /// Entry ids selected for this scrub pass,
    /// deterministic in `seed`.
    pub sample_ids: Vec<u64>,
    pub sample_permille: u32,
    /// Bytes the sample would read.
    pub sample_bytes: u64,
}

/// Plan an integrity scrub: a deterministic pseudo-random
/// sample (by entry id and seed) of non-sensitive
/// entries to re-hash and compare against the Merkle
/// root. Same seed + same history = same sample, so a
/// scrub can be resumed or audited.
pub fn plan_scrub(history: &History, sample_permille: u32, seed: u64) -> ScrubPlan {
    let permille = sample_permille.min(1000);
    let mut sample_ids = Vec::new();
    let mut sample_bytes: u64 = 0;
    let mut leaves = 0usize;
    for entry in history.entries.iter().filter(|e| !e.is_sensitive()) {
        leaves += 1;
        let roll = fnv1a64(&entry.id.to_le_bytes()) ^ seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        if (roll % 1000) < permille as u64 {
            sample_ids.push(entry.id);
            sample_bytes = sample_bytes.saturating_add(entry.text.len() as u64);
        }
    }
    sample_ids.sort_unstable();
    ScrubPlan {
        root_hex: merkle_root_hex(history),
        leaves,
        sample_ids,
        sample_permille: permille,
        sample_bytes,
    }
}

/// Verify a history still matches an expected Merkle
/// root hex (case-insensitive). Malformed expected
/// values simply do not match.
pub fn verify_merkle_root(history: &History, expected_hex: &str) -> bool {
    expected_hex.len() == 64
        && expected_hex.bytes().all(|b| b.is_ascii_hexdigit())
        && merkle_root_hex(history).eq_ignore_ascii_case(expected_hex)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{demo_history, Source};

    fn secret() -> String {
        ["sk", "-1234567890abcdef1234567890"].concat()
    }

    fn history_with(items: &[(&str, i64, bool, u32)]) -> History {
        let mut h = History::new(500);
        for (text, at, pinned, copies) in items {
            if let crate::model::AddOutcome::Added(id) = h.add(text, Source::Manual, *at) {
                if *pinned {
                    h.toggle_pin(id);
                }
                if let Some(e) = h.entries.iter_mut().find(|e| e.id == id) {
                    e.copy_count = *copies;
                }
            }
        }
        h
    }

    #[test]
    fn fixed_chunking_bounds_and_hashes() {
        let data = vec![b'a'; 10_000];
        let plan = plan_chunks(&data, &ChunkConfig::fixed(4096)).unwrap();
        assert_eq!(plan.chunks.len(), 3);
        assert_eq!(plan.chunks[0].len, 4096);
        assert_eq!(plan.chunks[2].len, 10_000 - 8192);
        assert_eq!(plan.total_bytes, 10_000);
        // First two chunks are identical runs of 'a'.
        assert_eq!(plan.unique_chunks, 2);
        assert_eq!(plan.duplicate_bytes, 4096);
        assert!(!plan.truncated);
    }

    #[test]
    fn cdc_boundaries_respect_min_max_and_survive_insertion() {
        // Deterministic pseudo-random bytes.
        let mut data = Vec::new();
        let mut x: u64 = 0x1234_5678;
        for _ in 0..200_000 {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
            data.push((x >> 33) as u8);
        }
        let cfg = ChunkConfig::default();
        let plan = plan_chunks(&data, &cfg).unwrap();
        assert!(plan.chunks.len() > 10);
        for (i, c) in plan.chunks.iter().enumerate() {
            assert!(c.len <= cfg.max_bytes, "chunk {i} too large");
            if i + 1 < plan.chunks.len() {
                assert!(c.len >= cfg.min_bytes, "chunk {i} too small");
            }
        }
        // Insert 10 bytes near the head: most later chunk
        // hashes must survive (the CDC property).
        let mut shifted = data[..100].to_vec();
        shifted.extend_from_slice(b"0123456789");
        shifted.extend_from_slice(&data[100..]);
        let plan2 = plan_chunks(&shifted, &cfg).unwrap();
        let hashes1: HashSet<u64> = plan.chunks.iter().map(|c| c.hash).collect();
        let shared = plan2
            .chunks
            .iter()
            .filter(|c| hashes1.contains(&c.hash))
            .count();
        assert!(
            shared * 2 > plan2.chunks.len(),
            "only {shared}/{} chunks survived insertion",
            plan2.chunks.len()
        );
    }

    #[test]
    fn chunk_config_validation_and_input_cap() {
        assert!(plan_chunks(b"x", &ChunkConfig::fixed(10)).is_err());
        let bad = ChunkConfig {
            strategy: ChunkStrategy::ContentDefined,
            target_bytes: 100,
            min_bytes: 200,
            max_bytes: 300,
        };
        assert!(plan_chunks(b"x", &bad).is_err());
        let huge = vec![0u8; MAX_CHUNK_INPUT_BYTES + 1];
        assert!(plan_chunks(&huge, &ChunkConfig::default()).is_err());
        let empty = plan_chunks(b"", &ChunkConfig::default()).unwrap();
        assert!(empty.chunks.is_empty());
        assert_eq!(empty.average_chunk_bytes(), 0);
    }

    #[test]
    fn sensitive_entry_chunk_plan_refused() {
        let h = history_with(&[
            (&secret(), 100, false, 0),
            ("plain text here", 101, false, 0),
        ]);
        let sec = h.entries.iter().find(|e| e.is_sensitive()).unwrap();
        assert!(plan_entry_chunks(sec, &ChunkConfig::default()).is_err());
        let plain = h.entries.iter().find(|e| !e.is_sensitive()).unwrap();
        assert!(plan_entry_chunks(plain, &ChunkConfig::default()).is_ok());
    }

    #[test]
    fn storage_plan_excludes_sensitive_from_every_total() {
        let now = 1_000_000;
        let plain = history_with(&[
            ("alpha alpha alpha alpha", now - 100, false, 0),
            ("beta beta beta", now - 200, true, 3),
        ]);
        let mut with_secret = plain.clone();
        with_secret.add(&secret(), Source::Manual, now - 50);
        let a = plan_storage(&plain, &ChunkConfig::default(), &TierPolicy::default(), now).unwrap();
        let b = plan_storage(
            &with_secret,
            &ChunkConfig::default(),
            &TierPolicy::default(),
            now,
        )
        .unwrap();
        assert_eq!(a.entries, b.entries);
        assert_eq!(a.logical_bytes, b.logical_bytes);
        assert_eq!(a.estimated_stored_bytes, b.estimated_stored_bytes);
        assert_eq!(a.per_entry.len(), b.per_entry.len());
    }

    #[test]
    fn storage_plan_dedupe_and_tiers() {
        let now = 10_000_000;
        // 64-byte unit: 256-byte fixed chunks align with
        // the repetition period and dedupe exactly.
        let repeated =
            "same content repeated for dedupe planning purposes here ok!!    ".repeat(40);
        let h = history_with(&[
            (&repeated, now - 100, false, 0),
            ("old unpinned entry", now - 200 * 86_400, false, 0),
            ("old pinned entry", now - 200 * 86_400, true, 0),
            ("old but frequent entry", now - 40 * 86_400, false, 9),
        ]);
        // A second copy of the repeated text cannot exist
        // (history dedupes), so dedupe shows up intra-entry.
        let plan = plan_storage(&h, &ChunkConfig::fixed(256), &TierPolicy::default(), now).unwrap();
        assert_eq!(plan.entries, 4);
        assert!(plan.dedupe_savings_bytes > 0);
        assert!(plan.dedupe_savings_permille > 0);
        let tier_of = |text: &str| {
            let id = h.entries.iter().find(|e| e.text == text).unwrap().id;
            plan.per_entry.iter().find(|p| p.id == id).unwrap().tier
        };
        assert_eq!(tier_of("old unpinned entry"), StorageTier::Archive);
        assert_eq!(tier_of("old pinned entry"), StorageTier::Hot);
        // 40 days = cold by age, frequent copies lift to warm.
        assert_eq!(tier_of("old but frequent entry"), StorageTier::Warm);
        assert!(plan.migration_bytes > 0);
        assert_eq!(plan.tiers.len(), 4);
        let tier_entries: usize = plan.tiers.iter().map(|t| t.entries).sum();
        assert_eq!(tier_entries, 4);
    }

    #[test]
    fn tier_policy_validation_and_future_dates() {
        let bad = TierPolicy {
            warm_after_secs: 100,
            cold_after_secs: 50,
            ..TierPolicy::default()
        };
        let h = demo_history(1_000_000);
        assert!(plan_storage(&h, &ChunkConfig::default(), &bad, 1_000_000).is_err());
        let future = history_with(&[("from the future", 9_999_999, false, 0)]);
        assert_eq!(
            tier_for(&future.entries[0], &TierPolicy::default(), 1_000),
            StorageTier::Hot
        );
    }

    #[test]
    fn quota_policies_evict_in_documented_order() {
        let h = history_with(&[
            ("aaaa", 100, false, 0),                 // oldest, small
            ("bbbbbbbbbbbbbbbbbbbb", 200, false, 0), // large
            ("cccccc", 300, false, 50),              // frequent
            ("pinned pinned pinned", 50, true, 0),
        ]);
        let total: u64 = h.entries.iter().map(|e| e.text.len() as u64).sum();
        let quota = total - 10;
        let oldest = plan_quota(&h, quota, EvictionPolicy::OldestFirst);
        assert!(!oldest.shortfall);
        assert!(oldest.remaining_bytes <= quota);
        // Oldest unpinned first: "aaaa" (4) then the large one.
        let id_of = |t: &str| h.entries.iter().find(|e| e.text == t).unwrap().id;
        assert_eq!(oldest.evict_ids[0], id_of("aaaa"));
        let largest = plan_quota(&h, quota, EvictionPolicy::LargestFirst);
        assert_eq!(largest.evict_ids, vec![id_of("bbbbbbbbbbbbbbbbbbbb")]);
        let least = plan_quota(&h, quota, EvictionPolicy::LeastCopiedFirst);
        assert!(!least.evict_ids.contains(&id_of("cccccc")));
        // Pinned never evicted by any policy.
        for (_, plan) in compare_quota_policies(&h, 0) {
            assert!(!plan.evict_ids.contains(&id_of("pinned pinned pinned")));
            assert!(plan.shortfall);
        }
    }

    #[test]
    fn quota_already_within_and_sensitive_ignored() {
        let mut h = history_with(&[("small", 100, false, 0)]);
        let plan = plan_quota(&h, 1_000_000, EvictionPolicy::OldestFirst);
        assert!(plan.already_within_quota);
        assert!(plan.evict_ids.is_empty());
        h.add(&secret(), Source::Manual, 200);
        let plan2 = plan_quota(&h, 1_000_000, EvictionPolicy::OldestFirst);
        assert_eq!(plan.current_bytes, plan2.current_bytes);
        // Even at quota 0 the secret is not listed.
        let zero = plan_quota(&h, 0, EvictionPolicy::OldestFirst);
        let sec_id = h.entries.iter().find(|e| e.is_sensitive()).unwrap().id;
        assert!(!zero.evict_ids.contains(&sec_id));
    }

    #[test]
    fn compaction_thresholds() {
        let p = plan_compaction(1_000_000, 500_000, 250);
        assert!(p.recommended);
        assert_eq!(p.fragmentation_permille, 500);
        assert_eq!(p.dead_bytes, 500_000);
        assert!(p.net_reclaimable_bytes < p.dead_bytes);
        assert!(!plan_compaction(1_000_000, 990_000, 250).recommended);
        assert!(!plan_compaction(1_000, 0, 0).recommended); // tiny store
        assert!(!plan_compaction(0, 0, 0).recommended);
        // live > store is clamped, never negative dead.
        let clamped = plan_compaction(100, 500, 0);
        assert_eq!(clamped.dead_bytes, 0);
        assert_eq!(clamped.live_bytes, 100);
    }

    #[test]
    fn merkle_root_stable_order_independent_and_sensitive_free() {
        let now = 500_000;
        let a = history_with(&[("one", now, false, 0), ("two", now + 1, false, 0)]);
        let b = history_with(&[("two", now + 1, false, 0), ("one", now, false, 0)]);
        // Ids differ by insertion order, but leaf order is
        // by id; contents per id differ, so roots may
        // differ. Same history twice must match exactly.
        assert_eq!(merkle_root_hex(&a), merkle_root_hex(&a.clone()));
        assert_ne!(merkle_root_hex(&a), merkle_root_hex(&b));
        let mut with_secret = a.clone();
        with_secret.add(&secret(), Source::Manual, now + 2);
        assert_eq!(merkle_root_hex(&a), merkle_root_hex(&with_secret));
        assert!(verify_merkle_root(&a, &merkle_root_hex(&a)));
        assert!(verify_merkle_root(
            &a,
            &merkle_root_hex(&a).to_ascii_uppercase()
        ));
        assert!(!verify_merkle_root(&a, "zz"));
        assert!(!verify_merkle_root(&a, &"0".repeat(64)));
        assert_eq!(merkle_root_hex(&History::new(10)).len(), 64);
    }

    #[test]
    fn scrub_sample_deterministic_and_bounded() {
        let h = demo_history(1_797_372_330);
        let all = plan_scrub(&h, 1000, 42);
        let none = plan_scrub(&h, 0, 42);
        assert_eq!(all.sample_ids.len(), all.leaves);
        assert!(none.sample_ids.is_empty());
        assert_eq!(all.root_hex, none.root_hex);
        let half1 = plan_scrub(&h, 500, 7);
        let half2 = plan_scrub(&h, 500, 7);
        assert_eq!(half1.sample_ids, half2.sample_ids);
        // Permille above 1000 clamps.
        assert_eq!(plan_scrub(&h, 5000, 7).sample_permille, 1000);
        // Sensitive demo entry is never sampled.
        let sec_id = h.entries.iter().find(|e| e.is_sensitive()).map(|e| e.id);
        if let Some(id) = sec_id {
            assert!(!all.sample_ids.contains(&id));
        }
    }

    #[test]
    fn tokens_round_trip() {
        for s in [ChunkStrategy::Fixed, ChunkStrategy::ContentDefined] {
            assert_eq!(ChunkStrategy::from_token(s.token()), Some(s));
        }
        for p in EvictionPolicy::ALL {
            assert_eq!(EvictionPolicy::from_token(p.token()), Some(p));
        }
        assert_eq!(EvictionPolicy::from_token("nope"), None);
    }
}
