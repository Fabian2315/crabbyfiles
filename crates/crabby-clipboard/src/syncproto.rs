//! Cross-device sync protocol planning (Clipboard
//! Leap-11), metadata only.
//!
//! `bundle::resolve_sync` resolves a three-way merge of
//! record sets and `collections::plan_sync` plans a
//! two-way record sync. Neither models the *protocol*
//! questions a real multi-device clipboard sync has to
//! answer before bytes move:
//!
//! * Causality: which side is actually newer when wall
//!   clocks disagree? Vector clocks per entry, with
//!   concurrent edits detected instead of silently
//!   last-writer-wins'd.
//! * Deletion: tombstones that propagate, delete-vs-edit
//!   conflicts, and when a tombstone may be garbage
//!   collected.
//! * Transfer shape: delta batches bounded by count and
//!   bytes, wire-size estimates including per-entry
//!   overhead, and a retry/backoff schedule with
//!   deterministic jitter.
//! * Clock skew: a guard that warns or refuses when the
//!   peer's clock is too far off for timestamp tie-breaks
//!   to mean anything.
//!
//! This module plans; it never opens a socket, never
//! serialises entry text, and manifests carry only ids,
//! content hashes, sizes, versions and timestamps.
//!
//! Privacy: a manifest built from a history excludes
//! sensitive entries entirely (not counted). A
//! caller-supplied manifest entry flagged sensitive is
//! withheld from the delta plan — it is never pushed,
//! pulled, or counted in wire estimates — because a
//! sensitive entry must not leave the device, and its
//! hash/size must not either. Withheld keys are reported
//! back to the caller who supplied them (they already
//! know), never invented for history-built manifests.
//!
//! Hostile-input bounds: manifest size, key length,
//! device count per clock, batch limits and backoff
//! attempts are all capped; arithmetic is checked or
//! saturating; duplicate keys and malformed device ids
//! are refused with reasons, never panics.

use crate::bundle::fnv1a64;
use crate::model::{History, MAX_ENTRY_BYTES};
use std::collections::{BTreeMap, HashMap, HashSet};

/// Entries in one manifest.
pub const MAX_MANIFEST_ENTRIES: usize = 5_000;
/// Largest byte count one manifest entry may declare.
/// Manifest counts are not held to the model entry cap:
/// delta planning deliberately batches an oversize entry
/// travelling alone, and a hash-equal pair whose declared
/// sizes diverge is a conflict to surface, not a manifest
/// to refuse unseen. But an unbounded count (`u64::MAX`)
/// is forged — no clipboard payload this crate moves
/// exceeds the 16 MiB interchange cap — so counts past
/// it refuse in `Manifest::new` and re-validation alike,
/// tombstones and sensitive entries included.
pub const MAX_MANIFEST_ENTRY_BYTES: u64 = 16 * 1024 * 1024;
/// Bytes in a manifest key.
pub const MAX_SYNC_KEY_BYTES: usize = 128;
/// Devices tracked in one vector clock.
pub const MAX_CLOCK_DEVICES: usize = 32;
/// Bytes in a device id.
pub const MAX_DEVICE_ID_BYTES: usize = 64;
/// Entries per transfer batch (hard cap).
pub const MAX_BATCH_ENTRIES: usize = 512;
/// Backoff attempts in one schedule.
pub const MAX_BACKOFF_ATTEMPTS: usize = 32;
/// Per-entry wire overhead estimate (key, hash, version,
/// framing) used in batch byte estimates.
pub const WIRE_OVERHEAD_PER_ENTRY: u64 = 160;

// ---------------------------------------------------------------------
// Device ids and vector clocks
// ---------------------------------------------------------------------

/// A device id is a short token: ASCII alphanumerics,
/// `-` and `_`, starting alphanumeric. Anything else is
/// refused rather than sanitised, so ids round-trip.
pub fn validate_device_id(id: &str) -> Result<(), String> {
    if id.is_empty() || id.len() > MAX_DEVICE_ID_BYTES {
        return Err(format!(
            "device id length {} outside 1..={MAX_DEVICE_ID_BYTES}",
            id.len()
        ));
    }
    let mut chars = id.chars();
    let first = chars.next().unwrap_or(' ');
    if !first.is_ascii_alphanumeric() {
        return Err("device id must start alphanumeric".into());
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err("device id may contain only [A-Za-z0-9_-]".into());
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClockOrder {
    Equal,
    /// Left happened-before right.
    Before,
    /// Left happened-after right.
    After,
    /// Neither dominates: concurrent edits.
    Concurrent,
}

/// A vector clock: per-device logical counters. Stored
/// sorted by device id for deterministic rendering and
/// comparison. Zero counters are pruned.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VectorClock {
    counters: BTreeMap<String, u64>,
}

impl VectorClock {
    pub fn new() -> VectorClock {
        VectorClock::default()
    }

    pub fn from_pairs(pairs: &[(&str, u64)]) -> Result<VectorClock, String> {
        if pairs.len() > MAX_CLOCK_DEVICES {
            return Err(format!(
                "vector clock has {} devices, cap is {MAX_CLOCK_DEVICES}",
                pairs.len()
            ));
        }
        let mut clock = VectorClock::new();
        let mut seen = HashSet::new();
        for (device, count) in pairs {
            validate_device_id(device)?;
            // A duplicate is a duplicate even when one copy
            // is zero: pruning the zero first let
            // `a:0,a:5` (and `a:5,a:0`) through, so two
            // spellings of a forged clock disagreed about
            // whether it was well-formed at all.
            if !seen.insert(*device) {
                return Err(format!("duplicate device {device} in vector clock"));
            }
            if *count == 0 {
                // Non-canonical: a zero counter renders
                // back as absence, so two spellings of one
                // clock would disagree. Refuse it.
                return Err(format!("zero counter for device {device} in vector clock"));
            }
            clock.counters.insert(device.to_string(), *count);
        }
        Ok(clock)
    }

    pub fn get(&self, device: &str) -> u64 {
        self.counters.get(device).copied().unwrap_or(0)
    }

    pub fn devices(&self) -> usize {
        self.counters.len()
    }

    pub fn is_empty(&self) -> bool {
        self.counters.is_empty()
    }

    /// Record a local event on `device`. Refuses a new
    /// device beyond the cap and counter overflow.
    pub fn tick(&mut self, device: &str) -> Result<u64, String> {
        validate_device_id(device)?;
        if !self.counters.contains_key(device) && self.counters.len() >= MAX_CLOCK_DEVICES {
            return Err(format!(
                "vector clock device cap {MAX_CLOCK_DEVICES} reached"
            ));
        }
        let entry = self.counters.entry(device.to_string()).or_insert(0);
        *entry = entry
            .checked_add(1)
            .ok_or_else(|| "vector clock counter overflow".to_string())?;
        Ok(*entry)
    }

    /// Pointwise maximum: the clock that has seen both.
    pub fn merge(&self, other: &VectorClock) -> Result<VectorClock, String> {
        let mut out = self.clone();
        for (device, count) in &other.counters {
            let slot = out.counters.entry(device.clone()).or_insert(0);
            *slot = (*slot).max(*count);
        }
        if out.counters.len() > MAX_CLOCK_DEVICES {
            return Err(format!(
                "merged vector clock exceeds {MAX_CLOCK_DEVICES} devices"
            ));
        }
        Ok(out)
    }

    pub fn compare(&self, other: &VectorClock) -> ClockOrder {
        let mut less = false;
        let mut greater = false;
        let devices: HashSet<&String> = self.counters.keys().chain(other.counters.keys()).collect();
        for device in devices {
            match self.get(device).cmp(&other.get(device)) {
                std::cmp::Ordering::Less => less = true,
                std::cmp::Ordering::Greater => greater = true,
                std::cmp::Ordering::Equal => {}
            }
        }
        match (less, greater) {
            (false, false) => ClockOrder::Equal,
            (true, false) => ClockOrder::Before,
            (false, true) => ClockOrder::After,
            (true, true) => ClockOrder::Concurrent,
        }
    }

    pub fn dominates(&self, other: &VectorClock) -> bool {
        self.compare(other) == ClockOrder::After
    }

    /// Sum of counters: a rough "how many events" measure
    /// for display, saturating.
    pub fn total_events(&self) -> u64 {
        self.counters
            .values()
            .copied()
            .fold(0u64, u64::saturating_add)
    }

    /// Compact rendering `device:count,device:count`,
    /// sorted by device. Bounded by the caps above.
    pub fn render(&self) -> String {
        self.counters
            .iter()
            .map(|(d, c)| format!("{d}:{c}"))
            .collect::<Vec<_>>()
            .join(",")
    }

    pub fn parse(text: &str) -> Result<VectorClock, String> {
        if text.is_empty() {
            return Ok(VectorClock::new());
        }
        if text.len() > MAX_CLOCK_DEVICES * (MAX_DEVICE_ID_BYTES + 24) {
            return Err("vector clock rendering too long".into());
        }
        let mut pairs = Vec::new();
        for part in text.split(',') {
            let (device, count) = part
                .rsplit_once(':')
                .ok_or_else(|| "vector clock part missing ':'".to_string())?;
            let count: u64 = count
                .parse()
                .map_err(|_| "vector clock counter not a number".to_string())?;
            pairs.push((device, count));
        }
        VectorClock::from_pairs(&pairs)
    }
}

// ---------------------------------------------------------------------
// Manifests
// ---------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
pub struct ManifestEntry {
    pub key: String,
    /// Content hash (FNV-1a planning fingerprint).
    pub hash: u64,
    pub bytes: u64,
    pub version: VectorClock,
    pub updated_unix: i64,
    /// Tombstone: the entry was deleted; the record
    /// remains so the deletion can propagate.
    pub deleted: bool,
    /// Caller-flagged sensitive: withheld from all sync
    /// planning (see module docs).
    pub sensitive: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Manifest {
    pub device: String,
    pub generated_unix: i64,
    pub entries: Vec<ManifestEntry>,
}

fn validate_key(key: &str) -> Result<(), String> {
    if key.is_empty() || key.len() > MAX_SYNC_KEY_BYTES {
        return Err(format!(
            "sync key length {} outside 1..={MAX_SYNC_KEY_BYTES}",
            key.len()
        ));
    }
    if key.bytes().any(|b| b.is_ascii_control()) {
        return Err("sync key contains control characters".into());
    }
    Ok(())
}

fn validate_entry_bytes(entry: &ManifestEntry) -> Result<(), String> {
    if entry.bytes > MAX_MANIFEST_ENTRY_BYTES {
        return Err(format!(
            "manifest entry {} declares {} bytes, over the {MAX_MANIFEST_ENTRY_BYTES}-byte cap",
            entry.key, entry.bytes
        ));
    }
    Ok(())
}

impl Manifest {
    pub fn new(
        device: &str,
        generated_unix: i64,
        entries: Vec<ManifestEntry>,
    ) -> Result<Manifest, String> {
        validate_device_id(device)?;
        if entries.len() > MAX_MANIFEST_ENTRIES {
            return Err(format!(
                "manifest has {} entries, cap is {MAX_MANIFEST_ENTRIES}",
                entries.len()
            ));
        }
        let mut seen = HashSet::new();
        for entry in &entries {
            validate_key(&entry.key)?;
            validate_entry_bytes(entry)?;
            if !seen.insert(entry.key.clone()) {
                return Err(format!("duplicate sync key {}", entry.key));
            }
        }
        Ok(Manifest {
            device: device.to_string(),
            generated_unix,
            entries,
        })
    }
}

/// Re-validate a (possibly hand-built) manifest: fields
/// are public, so `Manifest::new`'s duplicate/key/device
/// checks cannot be trusted. A duplicate key whose first
/// copy is sensitive and second is not previously planned
/// a push of the sensitive entry (last-wins map).
fn validate_manifest(manifest: &Manifest) -> Result<(), String> {
    validate_device_id(&manifest.device)?;
    if manifest.entries.len() > MAX_MANIFEST_ENTRIES {
        return Err(format!(
            "manifest has {} entries, cap is {MAX_MANIFEST_ENTRIES}",
            manifest.entries.len()
        ));
    }
    let mut seen = HashSet::new();
    for entry in &manifest.entries {
        validate_key(&entry.key)?;
        validate_entry_bytes(entry)?;
        if !seen.insert(entry.key.as_str()) {
            return Err(format!("duplicate sync key {}", entry.key));
        }
    }
    Ok(())
}

/// Build a manifest from history. Sensitive entries are
/// excluded entirely. Keys are entry ids rendered as
/// `e<id>`; the version clock ticks this device once
/// per copy plus one, so frequently-copied entries carry
/// a higher local counter (a planning approximation of
/// edit history, labelled as such).
pub fn manifest_from_history(
    history: &History,
    device: &str,
    now_unix: i64,
) -> Result<Manifest, String> {
    validate_device_id(device)?;
    // A history far past any legitimate size (count cap
    // plus pins) is refused from its length alone rather
    // than sensitivity-scanned whole.
    const MAX_MANIFEST_EXAMINED: usize = 20_000;
    if history.entries.len() > MAX_MANIFEST_EXAMINED {
        return Err(format!(
            "history holds {} entries, over the {MAX_MANIFEST_EXAMINED}-entry examination cap; refusing the manifest whole",
            history.entries.len()
        ));
    }
    // Forged-history invariants first, from lengths and
    // ids alone: an entry past the model cap must be
    // refused whole rather than sensitivity-scanned and
    // hashed unbounded, and duplicate ids would mint
    // duplicate manifest keys (`e<id>`) whose last-wins
    // reading could shadow a sensitive copy.
    let mut seen_ids = HashSet::new();
    for entry in &history.entries {
        if entry.text.len() > MAX_ENTRY_BYTES {
            return Err(format!(
                "entry {} is {} bytes, over the {MAX_ENTRY_BYTES}-byte model cap; refusing the manifest whole",
                entry.id,
                entry.text.len()
            ));
        }
        if !seen_ids.insert(entry.id) {
            return Err(format!(
                "duplicate entry id {} in history; refusing the manifest whole",
                entry.id
            ));
        }
    }
    // Refuse rather than truncate: a truncated manifest
    // makes the missing tail look deleted remotely, so
    // the delta planner would plan pull-deletes for
    // entries that still exist. One pass: counting first
    // sensitivity-scanned the whole history twice.
    let mut entries = Vec::new();
    for entry in history.entries.iter().filter(|e| !e.is_sensitive()) {
        if entries.len() >= MAX_MANIFEST_ENTRIES {
            return Err(format!(
                "history has more than {MAX_MANIFEST_ENTRIES} syncable entries, manifest cap is {MAX_MANIFEST_ENTRIES}; refusing a truncated manifest"
            ));
        }
        let mut version = VectorClock::new();
        // tick in bulk: set the counter directly.
        version
            .counters
            .insert(device.to_string(), entry.copy_count as u64 + 1);
        entries.push(ManifestEntry {
            key: format!("e{}", entry.id),
            hash: fnv1a64(entry.text.as_bytes()),
            bytes: entry.text.len() as u64,
            version,
            updated_unix: entry.created_unix,
            deleted: false,
            sensitive: false,
        });
    }
    Manifest::new(device, now_unix, entries)
}

// ---------------------------------------------------------------------
// Clock skew guard
// ---------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SkewVerdict {
    Ok,
    /// Tie-breaks by timestamp are unreliable; vector
    /// clocks still decide causality.
    Warn,
    /// Refuse to plan: timestamps are meaningless and
    /// tombstone GC horizons cannot be trusted.
    Refuse,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SkewAssessment {
    pub skew_secs: i64,
    pub verdict: SkewVerdict,
}

pub fn assess_clock_skew(
    local_now_unix: i64,
    remote_now_unix: i64,
    warn_after_secs: i64,
    refuse_after_secs: i64,
) -> SkewAssessment {
    let skew = remote_now_unix.saturating_sub(local_now_unix);
    let magnitude = skew.saturating_abs();
    let warn = warn_after_secs.max(0);
    let refuse = refuse_after_secs.max(warn);
    let verdict = if magnitude > refuse {
        SkewVerdict::Refuse
    } else if magnitude > warn {
        SkewVerdict::Warn
    } else {
        SkewVerdict::Ok
    };
    SkewAssessment {
        skew_secs: skew,
        verdict,
    }
}

// ---------------------------------------------------------------------
// Delta planning
// ---------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeltaAction {
    Push,
    Pull,
    PushDelete,
    PullDelete,
    Conflict,
    DeleteVsEdit,
    UpToDate,
    /// Both sides tombstoned and past the GC horizon:
    /// the tombstone itself may be dropped.
    CollectTombstone,
}

impl DeltaAction {
    pub fn token(self) -> &'static str {
        match self {
            DeltaAction::Push => "push",
            DeltaAction::Pull => "pull",
            DeltaAction::PushDelete => "push-delete",
            DeltaAction::PullDelete => "pull-delete",
            DeltaAction::Conflict => "conflict",
            DeltaAction::DeleteVsEdit => "delete-vs-edit",
            DeltaAction::UpToDate => "up-to-date",
            DeltaAction::CollectTombstone => "collect-tombstone",
        }
    }
    /// Whether this action moves payload bytes.
    pub fn moves_payload(self) -> bool {
        matches!(self, DeltaAction::Push | DeltaAction::Pull)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct DeltaStep {
    pub key: String,
    pub action: DeltaAction,
    /// Payload bytes that would move (0 for deletes,
    /// conflicts and no-ops).
    pub payload_bytes: u64,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct TransferBatch {
    pub index: usize,
    pub keys: Vec<String>,
    pub payload_bytes: u64,
    /// Payload + per-entry wire overhead.
    pub wire_bytes: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeltaConfig {
    pub max_batch_entries: usize,
    pub max_batch_bytes: u64,
    /// Tombstones older than this (both sides) may be
    /// collected.
    pub tombstone_gc_after_secs: i64,
    pub skew_warn_secs: i64,
    pub skew_refuse_secs: i64,
}

impl Default for DeltaConfig {
    fn default() -> Self {
        Self {
            max_batch_entries: 64,
            max_batch_bytes: 1024 * 1024,
            tombstone_gc_after_secs: 30 * 86_400,
            skew_warn_secs: 300,
            skew_refuse_secs: 86_400,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct DeltaPlan {
    pub steps: Vec<DeltaStep>,
    pub batches: Vec<TransferBatch>,
    pub push_bytes: u64,
    pub pull_bytes: u64,
    pub wire_bytes: u64,
    pub conflicts: usize,
    pub up_to_date: usize,
    /// Keys withheld because either side flagged them
    /// sensitive. Reported only for caller-supplied
    /// manifests (see module docs).
    pub withheld_sensitive_keys: Vec<String>,
    pub skew: SkewAssessment,
    /// Merged clock of everything both sides have seen:
    /// what the post-sync version baseline would be.
    pub merged_clock: VectorClock,
}

fn classify_pair(
    local: Option<&ManifestEntry>,
    remote: Option<&ManifestEntry>,
    now_unix: i64,
    gc_after: i64,
) -> (DeltaAction, u64, &'static str) {
    match (local, remote) {
        (None, None) => (DeltaAction::UpToDate, 0, "absent on both sides"),
        (Some(l), None) => {
            if l.deleted {
                (
                    DeltaAction::PushDelete,
                    0,
                    "local tombstone unknown remotely",
                )
            } else {
                (DeltaAction::Push, l.bytes, "only present locally")
            }
        }
        (None, Some(r)) => {
            if r.deleted {
                (
                    DeltaAction::PullDelete,
                    0,
                    "remote tombstone unknown locally",
                )
            } else {
                (DeltaAction::Pull, r.bytes, "only present remotely")
            }
        }
        (Some(l), Some(r)) => {
            if l.deleted && r.deleted {
                let age = now_unix
                    .saturating_sub(l.updated_unix.max(r.updated_unix))
                    .max(0);
                if age >= gc_after {
                    (
                        DeltaAction::CollectTombstone,
                        0,
                        "both tombstoned past GC horizon",
                    )
                } else {
                    (DeltaAction::UpToDate, 0, "both tombstoned")
                }
            } else if l.deleted || r.deleted {
                match l.version.compare(&r.version) {
                    ClockOrder::Concurrent => (
                        DeltaAction::DeleteVsEdit,
                        0,
                        "deletion concurrent with edit",
                    ),
                    ClockOrder::After => {
                        if l.deleted {
                            (DeltaAction::PushDelete, 0, "local deletion is newer")
                        } else {
                            (
                                DeltaAction::Push,
                                l.bytes,
                                "local edit postdates remote deletion",
                            )
                        }
                    }
                    ClockOrder::Before => {
                        if r.deleted {
                            (DeltaAction::PullDelete, 0, "remote deletion is newer")
                        } else {
                            (
                                DeltaAction::Pull,
                                r.bytes,
                                "remote edit postdates local deletion",
                            )
                        }
                    }
                    ClockOrder::Equal => (
                        DeltaAction::DeleteVsEdit,
                        0,
                        "same version, one side deleted",
                    ),
                }
            } else if l.hash == r.hash && l.bytes == r.bytes {
                (DeltaAction::UpToDate, 0, "identical content hash")
            } else if l.hash == r.hash {
                // Same hash, different size: the manifest
                // pair is internally inconsistent (forged or
                // corrupt); never call it up-to-date.
                (
                    DeltaAction::Conflict,
                    0,
                    "identical content hash, divergent size",
                )
            } else {
                match l.version.compare(&r.version) {
                    ClockOrder::After => (DeltaAction::Push, l.bytes, "local version dominates"),
                    ClockOrder::Before => (DeltaAction::Pull, r.bytes, "remote version dominates"),
                    ClockOrder::Concurrent => (
                        DeltaAction::Conflict,
                        0,
                        "concurrent edits, different content",
                    ),
                    ClockOrder::Equal => (
                        DeltaAction::Conflict,
                        0,
                        "same version, different content (hash divergence)",
                    ),
                }
            }
        }
    }
}

/// Plan the delta between two manifests. Pure planning:
/// no bytes move. Refuses when clock skew exceeds the
/// configured hard limit. Steps are sorted by key for
/// determinism; batches pack payload-moving and delete
/// steps in key order under the batch caps (a single
/// entry larger than the byte cap travels alone).
pub fn plan_delta(
    local: &Manifest,
    remote: &Manifest,
    config: &DeltaConfig,
    now_unix: i64,
) -> Result<DeltaPlan, String> {
    if config.max_batch_entries == 0 || config.max_batch_entries > MAX_BATCH_ENTRIES {
        return Err(format!(
            "batch entries {} outside 1..={MAX_BATCH_ENTRIES}",
            config.max_batch_entries
        ));
    }
    if config.max_batch_bytes == 0 {
        return Err("batch byte cap must be positive".into());
    }
    if config.tombstone_gc_after_secs < 0 {
        return Err("tombstone GC horizon must not be negative".into());
    }
    validate_manifest(local)?;
    validate_manifest(remote)?;
    let skew = assess_clock_skew(
        local.generated_unix,
        remote.generated_unix,
        config.skew_warn_secs,
        config.skew_refuse_secs,
    );
    if skew.verdict == SkewVerdict::Refuse {
        return Err(format!(
            "clock skew {}s exceeds refusal limit; sync planning refused",
            skew.skew_secs
        ));
    }
    let local_by_key: HashMap<&str, &ManifestEntry> =
        local.entries.iter().map(|e| (e.key.as_str(), e)).collect();
    let remote_by_key: HashMap<&str, &ManifestEntry> =
        remote.entries.iter().map(|e| (e.key.as_str(), e)).collect();
    let mut keys: Vec<&str> = local_by_key
        .keys()
        .chain(remote_by_key.keys())
        .copied()
        .collect();
    keys.sort_unstable();
    keys.dedup();
    if keys.len() > MAX_MANIFEST_ENTRIES * 2 {
        return Err("combined manifests too large to plan".into());
    }
    let mut steps = Vec::new();
    let mut withheld = Vec::new();
    let mut merged = VectorClock::new();
    for key in keys {
        let l = local_by_key.get(key).copied();
        let r = remote_by_key.get(key).copied();
        if l.map(|e| e.sensitive).unwrap_or(false) || r.map(|e| e.sensitive).unwrap_or(false) {
            withheld.push(key.to_string());
            continue;
        }
        for entry in [l, r].into_iter().flatten() {
            // A merged clock over the device cap means the
            // fleet is larger than the protocol allows;
            // surface it instead of truncating silently.
            merged = merged.merge(&entry.version)?;
        }
        let (action, payload, reason) =
            classify_pair(l, r, now_unix, config.tombstone_gc_after_secs);
        steps.push(DeltaStep {
            key: key.to_string(),
            action,
            payload_bytes: payload,
            reason: reason.to_string(),
        });
    }
    // Manifest byte counts are caller-supplied and
    // unchecked, so totals saturate rather than overflow.
    let push_bytes: u64 = steps
        .iter()
        .filter(|s| s.action == DeltaAction::Push)
        .fold(0u64, |acc, s| acc.saturating_add(s.payload_bytes));
    let pull_bytes: u64 = steps
        .iter()
        .filter(|s| s.action == DeltaAction::Pull)
        .fold(0u64, |acc, s| acc.saturating_add(s.payload_bytes));
    let conflicts = steps
        .iter()
        .filter(|s| matches!(s.action, DeltaAction::Conflict | DeltaAction::DeleteVsEdit))
        .count();
    let up_to_date = steps
        .iter()
        .filter(|s| s.action == DeltaAction::UpToDate)
        .count();
    // Batch the actionable steps (payload + deletes).
    let mut batches: Vec<TransferBatch> = Vec::new();
    let mut current: Vec<&DeltaStep> = Vec::new();
    let mut current_payload: u64 = 0;
    let flush = |batches: &mut Vec<TransferBatch>, current: &mut Vec<&DeltaStep>, payload: u64| {
        if current.is_empty() {
            return;
        }
        let wire =
            payload.saturating_add((current.len() as u64).saturating_mul(WIRE_OVERHEAD_PER_ENTRY));
        batches.push(TransferBatch {
            index: batches.len(),
            keys: current.iter().map(|s| s.key.clone()).collect(),
            payload_bytes: payload,
            wire_bytes: wire,
        });
        current.clear();
    };
    for step in steps.iter().filter(|s| {
        matches!(
            s.action,
            DeltaAction::Push
                | DeltaAction::Pull
                | DeltaAction::PushDelete
                | DeltaAction::PullDelete
        )
    }) {
        let would_exceed = current.len() >= config.max_batch_entries
            || (!current.is_empty()
                && current_payload.saturating_add(step.payload_bytes) > config.max_batch_bytes);
        if would_exceed {
            flush(&mut batches, &mut current, current_payload);
            current_payload = 0;
        }
        current_payload = current_payload.saturating_add(step.payload_bytes);
        current.push(step);
    }
    flush(&mut batches, &mut current, current_payload);
    let wire_bytes: u64 = batches
        .iter()
        .fold(0u64, |acc, b| acc.saturating_add(b.wire_bytes));
    Ok(DeltaPlan {
        steps,
        batches,
        push_bytes,
        pull_bytes,
        wire_bytes,
        conflicts,
        up_to_date,
        withheld_sensitive_keys: withheld,
        skew,
        merged_clock: merged,
    })
}

// ---------------------------------------------------------------------
// Conflict resolution planning
// ---------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConflictStrategy {
    /// Newer `updated_unix` wins; ties break by device
    /// id so both sides reach the same answer.
    LastWriterWins,
    /// Keep both: the loser is renamed with a device
    /// suffix instead of being overwritten.
    KeepBoth,
    /// No automatic resolution; a human decides.
    Manual,
}

impl ConflictStrategy {
    pub fn token(self) -> &'static str {
        match self {
            ConflictStrategy::LastWriterWins => "last-writer-wins",
            ConflictStrategy::KeepBoth => "keep-both",
            ConflictStrategy::Manual => "manual",
        }
    }
    pub fn from_token(token: &str) -> Option<ConflictStrategy> {
        match token.to_ascii_lowercase().as_str() {
            "last-writer-wins" | "lww" => Some(ConflictStrategy::LastWriterWins),
            "keep-both" => Some(ConflictStrategy::KeepBoth),
            "manual" => Some(ConflictStrategy::Manual),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct ConflictResolution {
    pub key: String,
    /// "local", "remote", "both" or "manual".
    pub winner: &'static str,
    /// For keep-both: the renamed key for the loser.
    pub renamed_key: Option<String>,
    pub reason: String,
}

/// Plan resolutions for the conflict steps of a delta.
/// Needs the manifests again for timestamps/devices.
/// Sensitive-flagged entries never appear (they were
/// withheld from the delta), and are skipped again here
/// defensively.
pub fn plan_conflict_resolutions(
    plan: &DeltaPlan,
    local: &Manifest,
    remote: &Manifest,
    strategy: ConflictStrategy,
) -> Vec<ConflictResolution> {
    // Hand-built manifests/plan: a duplicated key is
    // ambiguous (and may shadow a sensitive copy), so it
    // gets no resolution rather than a last-wins one.
    fn dup_keys<'a>(m: &'a Manifest) -> HashSet<&'a str> {
        let mut seen = HashSet::new();
        let mut dups = HashSet::new();
        for e in &m.entries {
            if !seen.insert(e.key.as_str()) {
                dups.insert(e.key.as_str());
            }
        }
        dups
    }
    // Forged manifests past the manifest cap get no
    // resolutions at all rather than unbounded maps.
    if local.entries.len() > MAX_MANIFEST_ENTRIES || remote.entries.len() > MAX_MANIFEST_ENTRIES {
        return Vec::new();
    }
    // Sanity-ceiling before hashing/cloning any key: a
    // manifest or plan step carrying a key orders of
    // magnitude past the sync-key cap is forged input,
    // and planning resolutions over megabyte keys is the
    // unbounded work the caps exist to prevent. No
    // resolutions is the safe answer, as with the cap
    // above. (A key merely past the cap still resolves:
    // the keep-both rename truncates it to the cap, the
    // round-5 contract.)
    const MAX_RESOLUTION_KEY_BYTES: usize = MAX_SYNC_KEY_BYTES * 8;
    let forged_key = |key: &str| {
        key.len() > MAX_RESOLUTION_KEY_BYTES || key.bytes().any(|b| b.is_ascii_control())
    };
    if local.entries.iter().any(|e| forged_key(&e.key))
        || remote.entries.iter().any(|e| forged_key(&e.key))
        || plan
            .steps
            .iter()
            .take(MAX_MANIFEST_ENTRIES * 2)
            .any(|step| forged_key(&step.key))
    {
        return Vec::new();
    }
    let dups = dup_keys(local)
        .union(&dup_keys(remote))
        .copied()
        .collect::<HashSet<_>>();
    let local_by_key: HashMap<&str, &ManifestEntry> =
        local.entries.iter().map(|e| (e.key.as_str(), e)).collect();
    let remote_by_key: HashMap<&str, &ManifestEntry> =
        remote.entries.iter().map(|e| (e.key.as_str(), e)).collect();
    let existing_keys: HashSet<&str> = local
        .entries
        .iter()
        .chain(remote.entries.iter())
        .map(|e| e.key.as_str())
        .collect();
    let mut renamed_keys: HashSet<String> = HashSet::new();
    let mut resolved_keys: HashSet<&str> = HashSet::new();
    let mut out = Vec::new();
    // A forged plan may repeat one conflict step without
    // bound: examine at most two manifests' worth of
    // steps and resolve each key once.
    for step in plan
        .steps
        .iter()
        .take(MAX_MANIFEST_ENTRIES * 2)
        .filter(|s| matches!(s.action, DeltaAction::Conflict | DeltaAction::DeleteVsEdit))
    {
        if !resolved_keys.insert(step.key.as_str()) {
            continue;
        }
        let (Some(l), Some(r)) = (
            local_by_key.get(step.key.as_str()).copied(),
            remote_by_key.get(step.key.as_str()).copied(),
        ) else {
            continue;
        };
        if l.sensitive || r.sensitive || dups.contains(step.key.as_str()) {
            continue;
        }
        // Re-derive the classification from the manifests:
        // a forged plan step must not manufacture a
        // conflict (and a winner) for entries that are
        // identical or merely dominating (proof19).
        let (actual, _, _) = classify_pair(
            Some(l),
            Some(r),
            l.updated_unix.max(r.updated_unix),
            i64::MAX,
        );
        if actual != step.action {
            continue;
        }
        let resolution = match strategy {
            ConflictStrategy::Manual => ConflictResolution {
                key: step.key.clone(),
                winner: "manual",
                renamed_key: None,
                reason: "manual strategy: human decides".into(),
            },
            ConflictStrategy::KeepBoth => {
                // The older side is renamed; a tombstone
                // side loses outright (nothing to keep).
                if l.deleted || r.deleted {
                    let winner = if l.deleted { "remote" } else { "local" };
                    ConflictResolution {
                        key: step.key.clone(),
                        winner,
                        renamed_key: None,
                        reason: "delete-vs-edit: surviving edit kept".into(),
                    }
                } else {
                    let loser_device = if l.updated_unix <= r.updated_unix {
                        &local.device
                    } else {
                        &remote.device
                    };
                    // Truncate the key part on a char
                    // boundary so the device suffix fits:
                    // slicing at the byte cap panicked when
                    // a multibyte character straddled it.
                    // A forged device id can be arbitrarily
                    // long; the renamed key must still fit
                    // the sync-key cap, so the device part
                    // is truncated to the device-id cap on a
                    // char boundary.
                    let mut device_end = loser_device.len().min(MAX_DEVICE_ID_BYTES);
                    while device_end > 0 && !loser_device.is_char_boundary(device_end) {
                        device_end -= 1;
                    }
                    let suffix = format!("-from-{}", &loser_device[..device_end]);
                    let mut budget = MAX_SYNC_KEY_BYTES.saturating_sub(suffix.len());
                    while budget > 0 && !step.key.is_char_boundary(budget) {
                        budget -= 1;
                    }
                    let head = &step.key[..budget.min(step.key.len())];
                    // The renamed key must not collide with
                    // an existing key on either side (or a
                    // rename already planned): applying it
                    // would shadow that entry. Append a
                    // counter until it is free, keeping the
                    // byte cap.
                    let mut renamed = format!("{head}{suffix}");
                    let mut counter = 2usize;
                    while existing_keys.contains(renamed.as_str())
                        || renamed_keys.contains(&renamed)
                    {
                        let counter_suffix = format!("{suffix}-{counter}");
                        let mut budget = MAX_SYNC_KEY_BYTES.saturating_sub(counter_suffix.len());
                        while budget > 0 && !step.key.is_char_boundary(budget) {
                            budget -= 1;
                        }
                        renamed = format!(
                            "{}{counter_suffix}",
                            &step.key[..budget.min(step.key.len())]
                        );
                        counter += 1;
                    }
                    renamed_keys.insert(renamed.clone());
                    ConflictResolution {
                        key: step.key.clone(),
                        winner: "both",
                        renamed_key: Some(renamed),
                        reason: "keep-both: older copy renamed".into(),
                    }
                }
            }
            ConflictStrategy::LastWriterWins => {
                let (winner, reason) = match l.updated_unix.cmp(&r.updated_unix) {
                    std::cmp::Ordering::Greater => ("local", "local timestamp newer"),
                    std::cmp::Ordering::Less => ("remote", "remote timestamp newer"),
                    std::cmp::Ordering::Equal => {
                        if local.device >= remote.device {
                            ("local", "timestamp tie broken by device id")
                        } else {
                            ("remote", "timestamp tie broken by device id")
                        }
                    }
                };
                ConflictResolution {
                    key: step.key.clone(),
                    winner,
                    renamed_key: None,
                    reason: reason.into(),
                }
            }
        };
        out.push(resolution);
    }
    out
}

// ---------------------------------------------------------------------
// Retry backoff
// ---------------------------------------------------------------------

/// Exponential backoff schedule in milliseconds with
/// deterministic jitter derived from `seed` (so two
/// devices do not retry in lockstep, and a schedule can
/// be reproduced in a bug report). Delay for attempt i
/// is `min(cap, base * 2^i)` plus jitter in
/// `[0, delay/4]`. Attempts are capped.
pub fn backoff_schedule(
    attempts: usize,
    base_ms: u64,
    cap_ms: u64,
    seed: u64,
) -> Result<Vec<u64>, String> {
    if attempts > MAX_BACKOFF_ATTEMPTS {
        return Err(format!(
            "backoff attempts {attempts} exceeds {MAX_BACKOFF_ATTEMPTS}"
        ));
    }
    if base_ms == 0 || cap_ms < base_ms {
        return Err("backoff requires 0 < base <= cap".into());
    }
    let mut out = Vec::with_capacity(attempts);
    let mut state = seed ^ 0xa076_1d64_78bd_642f;
    for i in 0..attempts {
        let shift = (i as u32).min(40);
        // Saturating multiplication, not a shift:
        // `checked_shl` only validates the shift amount,
        // so a huge base shifted left silently wraps to a
        // small (even zero) delay and a retry storm.
        let grown = base_ms.saturating_mul(1u64 << shift);
        let delay = grown.min(cap_ms);
        // xorshift64* for jitter; deterministic in seed.
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        let rand = state.wrapping_mul(0x2545_f491_4f6c_dd1d);
        let jitter = if delay >= 4 {
            rand % (delay / 4 + 1)
        } else {
            0
        };
        out.push(
            delay
                .saturating_add(jitter)
                .min(cap_ms.saturating_add(cap_ms / 4)),
        );
    }
    Ok(out)
}

/// Total worst-case wait of a schedule, saturating.
pub fn backoff_total_ms(schedule: &[u64]) -> u64 {
    schedule.iter().copied().fold(0u64, u64::saturating_add)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{demo_history, Source};

    fn clock(pairs: &[(&str, u64)]) -> VectorClock {
        VectorClock::from_pairs(pairs).unwrap()
    }

    fn entry(key: &str, hash: u64, version: VectorClock) -> ManifestEntry {
        ManifestEntry {
            key: key.into(),
            hash,
            bytes: 100,
            version,
            updated_unix: 1_000,
            deleted: false,
            sensitive: false,
        }
    }

    fn manifest(device: &str, entries: Vec<ManifestEntry>) -> Manifest {
        Manifest::new(device, 10_000, entries).unwrap()
    }

    #[test]
    fn vector_clock_ordering_merge_tick() {
        let a = clock(&[("phone", 2), ("laptop", 1)]);
        let b = clock(&[("phone", 3), ("laptop", 1)]);
        let c = clock(&[("phone", 1), ("laptop", 5)]);
        assert_eq!(a.compare(&b), ClockOrder::Before);
        assert_eq!(b.compare(&a), ClockOrder::After);
        assert_eq!(a.compare(&c), ClockOrder::Concurrent);
        assert_eq!(a.compare(&a.clone()), ClockOrder::Equal);
        assert!(b.dominates(&a));
        let merged = a.merge(&c).unwrap();
        assert_eq!(merged.get("phone"), 2);
        assert_eq!(merged.get("laptop"), 5);
        let mut ticked = a.clone();
        assert_eq!(ticked.tick("phone").unwrap(), 3);
        assert_eq!(ticked.tick("tablet").unwrap(), 1);
        assert_eq!(VectorClock::parse(&merged.render()).unwrap(), merged);
        assert!(VectorClock::parse("nonsense").is_err());
        assert!(VectorClock::from_pairs(&[("a", 1), ("a", 2)]).is_err());
    }

    #[test]
    fn device_id_validation() {
        assert!(validate_device_id("phone-1").is_ok());
        assert!(validate_device_id("").is_err());
        assert!(validate_device_id("-phone").is_err());
        assert!(validate_device_id("phone home").is_err());
        assert!(validate_device_id(&"x".repeat(65)).is_err());
    }

    #[test]
    fn delta_push_pull_uptodate_conflict() {
        let local = manifest(
            "laptop",
            vec![
                entry("only-local", 1, clock(&[("laptop", 1)])),
                entry("same", 7, clock(&[("laptop", 1)])),
                entry("newer-local", 2, clock(&[("laptop", 3)])),
                entry("clash", 3, clock(&[("laptop", 2)])),
            ],
        );
        let remote = manifest(
            "phone",
            vec![
                entry("only-remote", 4, clock(&[("phone", 1)])),
                entry("same", 7, clock(&[("phone", 1)])),
                entry("newer-local", 9, clock(&[("laptop", 1)])),
                entry("clash", 8, clock(&[("phone", 2)])),
            ],
        );
        let plan = plan_delta(&local, &remote, &DeltaConfig::default(), 10_000).unwrap();
        let action = |k: &str| plan.steps.iter().find(|s| s.key == k).unwrap().action;
        assert_eq!(action("only-local"), DeltaAction::Push);
        assert_eq!(action("only-remote"), DeltaAction::Pull);
        assert_eq!(action("same"), DeltaAction::UpToDate);
        assert_eq!(action("newer-local"), DeltaAction::Push);
        assert_eq!(action("clash"), DeltaAction::Conflict);
        assert_eq!(plan.conflicts, 1);
        assert_eq!(plan.push_bytes, 200);
        assert_eq!(plan.pull_bytes, 100);
        assert!(plan.wire_bytes > plan.push_bytes + plan.pull_bytes);
        assert_eq!(plan.merged_clock.get("laptop"), 3);
        assert_eq!(plan.merged_clock.get("phone"), 2);
    }

    #[test]
    fn tombstones_propagate_conflict_and_collect() {
        let mut dead_local = entry("gone", 1, clock(&[("laptop", 5)]));
        dead_local.deleted = true;
        let alive_remote = entry("gone", 1, clock(&[("laptop", 2)]));
        let mut dead_both_l = entry("old-gone", 1, clock(&[("laptop", 1)]));
        dead_both_l.deleted = true;
        dead_both_l.updated_unix = 0;
        let mut dead_both_r = dead_both_l.clone();
        dead_both_r.version = clock(&[("phone", 1)]);
        let mut edit = entry("fight", 2, clock(&[("phone", 3)]));
        edit.updated_unix = 9_000;
        let mut dead_fight = entry("fight", 1, clock(&[("laptop", 3)]));
        dead_fight.deleted = true;
        let local = manifest("laptop", vec![dead_local, dead_both_l, dead_fight]);
        let remote = manifest("phone", vec![alive_remote, dead_both_r, edit]);
        let now = 40 * 86_400;
        let plan = plan_delta(&local, &remote, &DeltaConfig::default(), now).unwrap();
        let action = |k: &str| plan.steps.iter().find(|s| s.key == k).unwrap().action;
        assert_eq!(action("gone"), DeltaAction::PushDelete);
        assert_eq!(action("old-gone"), DeltaAction::CollectTombstone);
        assert_eq!(action("fight"), DeltaAction::DeleteVsEdit);
    }

    #[test]
    fn sensitive_manifest_entries_withheld() {
        let mut secret_local = entry("secret", 42, clock(&[("laptop", 1)]));
        secret_local.sensitive = true;
        secret_local.bytes = 999_999;
        let local = manifest(
            "laptop",
            vec![secret_local, entry("ok", 1, clock(&[("laptop", 1)]))],
        );
        let remote = manifest("phone", vec![]);
        let plan = plan_delta(&local, &remote, &DeltaConfig::default(), 10_000).unwrap();
        assert_eq!(plan.withheld_sensitive_keys, vec!["secret".to_string()]);
        assert!(plan.steps.iter().all(|s| s.key != "secret"));
        assert_eq!(plan.push_bytes, 100);
        assert!(plan
            .batches
            .iter()
            .all(|b| !b.keys.contains(&"secret".into())));
    }

    #[test]
    fn manifest_from_history_excludes_sensitive() {
        let mut h = demo_history(1_797_372_330);
        let before = manifest_from_history(&h, "laptop", 1_797_372_330).unwrap();
        let secret = ["sk", "-1234567890abcdef1234567890"].concat();
        h.add(&secret, Source::Manual, 1_797_372_400);
        let after = manifest_from_history(&h, "laptop", 1_797_372_400).unwrap();
        assert_eq!(before.entries.len(), after.entries.len());
        assert!(after.entries.iter().all(|e| !e.sensitive));
    }

    #[test]
    fn batching_respects_caps_and_oversize_travels_alone() {
        let entries: Vec<ManifestEntry> = (0..10)
            .map(|i| {
                let mut e = entry(&format!("k{i}"), i, clock(&[("laptop", 1)]));
                e.bytes = 600_000;
                e
            })
            .collect();
        let local = manifest("laptop", entries);
        let remote = manifest("phone", vec![]);
        let cfg = DeltaConfig {
            max_batch_entries: 3,
            max_batch_bytes: 1_000_000,
            ..DeltaConfig::default()
        };
        let plan = plan_delta(&local, &remote, &cfg, 10_000).unwrap();
        // Byte cap binds first: 2 per batch would be 1.2MB.
        assert_eq!(plan.batches.len(), 10);
        assert!(plan.batches.iter().all(|b| b.keys.len() == 1));
        let cfg2 = DeltaConfig {
            max_batch_entries: 3,
            max_batch_bytes: u64::MAX / 4,
            ..DeltaConfig::default()
        };
        let plan2 = plan_delta(&local, &remote, &cfg2, 10_000).unwrap();
        assert_eq!(plan2.batches.len(), 4); // 3+3+3+1
        assert!(plan_delta(
            &local,
            &remote,
            &DeltaConfig {
                max_batch_entries: 0,
                ..DeltaConfig::default()
            },
            10_000
        )
        .is_err());
    }

    #[test]
    fn clock_skew_warns_and_refuses() {
        assert_eq!(
            assess_clock_skew(1000, 1100, 300, 3600).verdict,
            SkewVerdict::Ok
        );
        assert_eq!(
            assess_clock_skew(1000, 2000, 300, 3600).verdict,
            SkewVerdict::Warn
        );
        assert_eq!(
            assess_clock_skew(1000, 100_000, 300, 3600).verdict,
            SkewVerdict::Refuse
        );
        let local = manifest("laptop", vec![]);
        let mut remote = manifest("phone", vec![]);
        remote.generated_unix += 10 * 86_400;
        assert!(plan_delta(&local, &remote, &DeltaConfig::default(), 10_000).is_err());
    }

    #[test]
    fn conflict_strategies() {
        let mut l = entry("clash", 1, clock(&[("laptop", 2)]));
        l.updated_unix = 5_000;
        let mut r = entry("clash", 2, clock(&[("phone", 2)]));
        r.updated_unix = 6_000;
        let local = manifest("laptop", vec![l]);
        let remote = manifest("phone", vec![r]);
        let plan = plan_delta(&local, &remote, &DeltaConfig::default(), 10_000).unwrap();
        let lww =
            plan_conflict_resolutions(&plan, &local, &remote, ConflictStrategy::LastWriterWins);
        assert_eq!(lww[0].winner, "remote");
        let both = plan_conflict_resolutions(&plan, &local, &remote, ConflictStrategy::KeepBoth);
        assert_eq!(both[0].winner, "both");
        assert_eq!(both[0].renamed_key.as_deref(), Some("clash-from-laptop"));
        let manual = plan_conflict_resolutions(&plan, &local, &remote, ConflictStrategy::Manual);
        assert_eq!(manual[0].winner, "manual");
    }

    #[test]
    fn backoff_grows_caps_and_is_deterministic() {
        let s = backoff_schedule(8, 100, 5_000, 42).unwrap();
        assert_eq!(s.len(), 8);
        assert_eq!(s, backoff_schedule(8, 100, 5_000, 42).unwrap());
        assert_ne!(s, backoff_schedule(8, 100, 5_000, 43).unwrap());
        assert!(s.iter().all(|d| *d <= 5_000 + 1_250));
        assert!(s[7] >= s[0]);
        assert!(backoff_total_ms(&s) >= 5_000);
        assert!(backoff_schedule(MAX_BACKOFF_ATTEMPTS + 1, 100, 5_000, 1).is_err());
        assert!(backoff_schedule(4, 0, 5_000, 1).is_err());
        assert!(backoff_schedule(4, 5_000, 100, 1).is_err());
        assert!(backoff_schedule(0, 100, 5_000, 1).unwrap().is_empty());
    }

    #[test]
    fn manifest_validation_refuses_duplicates_and_bad_keys() {
        let dup = vec![
            entry("k", 1, clock(&[("laptop", 1)])),
            entry("k", 2, clock(&[("laptop", 1)])),
        ];
        assert!(Manifest::new("laptop", 0, dup).is_err());
        let bad = vec![entry("bad\nkey", 1, clock(&[("laptop", 1)]))];
        assert!(Manifest::new("laptop", 0, bad).is_err());
        assert!(Manifest::new("bad device", 0, vec![]).is_err());
    }

    #[test]
    fn tokens_round_trip() {
        for s in [
            ConflictStrategy::LastWriterWins,
            ConflictStrategy::KeepBoth,
            ConflictStrategy::Manual,
        ] {
            assert_eq!(ConflictStrategy::from_token(s.token()), Some(s));
        }
    }
}
