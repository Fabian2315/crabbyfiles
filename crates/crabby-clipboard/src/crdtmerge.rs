//! Leap-14 conflict-free history merge: a CRDT-style
//! two-way merge of clipboard histories from two devices
//! that diverged offline.
//!
//! `syncproto` plans deltas/conflicts and `exchange`
//! plans imports, but neither defines the merge itself.
//! This module does, with convergence guarantees a sync
//! layer can rely on:
//!
//! * entries are identified by content hash (ids are
//!   device-local and collide), so the same clip copied
//!   on both devices is one entry, not two;
//! * per-entry fields merge as join-semilattices:
//!   `pinned` is OR, `copy_count` is max, `created_unix`
//!   is max (most recent copy wins the recency slot),
//!   `source` follows the most recent copy;
//! * deletions are tombstones carrying the deleter's
//!   vector clock: a tombstone beats copies it causally
//!   saw, but a *concurrent* re-copy (clock not dominated)
//!   resurrects the entry — observed-remove semantics;
//! * merge is commutative, associative and idempotent
//!   (property-tested), so devices converge regardless of
//!   sync order or duplicate deliveries.
//!
//! Privacy: sensitive entries (re-detected, flag never
//! trusted) are excluded from both sides and from
//! tombstones — they never sync, and their absence is
//! not counted in the report. Reports are counts only.

use crate::model::{classify, looks_sensitive, Entry, History, Source, MAX_ENTRY_BYTES};
use crate::syncproto::{ClockOrder, VectorClock};
use std::collections::HashMap;

/// Entries considered per side.
pub const MAX_MERGE_ENTRIES: usize = 10_000;
/// Tombstones considered.
pub const MAX_TOMBSTONES: usize = 10_000;

/// Content identity: FNV-1a 64 over the exact text plus
/// length, rendered hex. Collisions across distinct texts
/// are treated as the same clip (the standard CRDT
/// trade-off; 64-bit makes it negligible at history scale).
pub fn content_key(text: &str) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in text.as_bytes() {
        hash ^= *b as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{:016x}:{}", hash, text.len())
}

/// A deletion marker with causal context.
#[derive(Clone, Debug, PartialEq)]
pub struct Tombstone {
    pub key: String,
    pub deleted_unix: i64,
    pub clock: VectorClock,
}

impl Tombstone {
    /// A tombstone for sensitive-looking text is inert
    /// (empty key): sensitive entries never sync, so no
    /// deletion marker is needed, and the content key
    /// (unsalted hash + exact length) would be a guessing
    /// oracle for the deleted secret once it leaves the
    /// history. Inert tombstones are dropped by
    /// `from_history` and `merge_replicas`, never
    /// exported. This is the only point where the
    /// plaintext is known, so it is where the refusal
    /// belongs.
    pub fn new(text: &str, deleted_unix: i64, clock: VectorClock) -> Tombstone {
        Tombstone {
            key: if looks_sensitive(text) {
                String::new()
            } else {
                content_key(text)
            },
            deleted_unix,
            clock,
        }
    }

    fn is_inert(&self) -> bool {
        self.key.is_empty()
    }
}

/// One device's syncable state.
#[derive(Clone, Debug)]
pub struct ReplicaState {
    pub device: String,
    pub clock: VectorClock,
    pub entries: Vec<Entry>,
    pub tombstones: Vec<Tombstone>,
}

impl ReplicaState {
    /// Snapshot a history for sync: sensitive entries are
    /// dropped here so they can never enter a merge.
    pub fn from_history(
        device: &str,
        history: &History,
        clock: VectorClock,
        tombstones: Vec<Tombstone>,
    ) -> ReplicaState {
        // One bounded pass collects both the syncable
        // entries and the sensitive keys. Filtering after
        // `take(MAX_MERGE_ENTRIES)` let a sensitive prefix
        // starve every syncable entry behind it, while the
        // sensitive-key scan walked the whole forged
        // history unbounded. Examination stops at twice
        // the merge cap or a 16 MiB sensitivity-scan
        // budget (flag-set entries are O(1) and uncharged);
        // entries past that are simply not snapshotted.
        const MAX_EXAMINED: usize = MAX_MERGE_ENTRIES * 2;
        const MAX_SCAN_BYTES: usize = 16 * 1024 * 1024;
        let mut entries: Vec<Entry> = Vec::new();
        let mut sensitive_keys: std::collections::HashSet<String> =
            std::collections::HashSet::new();
        let mut charged = 0usize;
        for entry in history.entries.iter().take(MAX_EXAMINED) {
            if entry.text.len() > MAX_ENTRY_BYTES {
                // Over the model cap: never scanned, hashed
                // or snapshotted.
                continue;
            }
            if !entry.sensitive {
                if charged.saturating_add(entry.text.len()) > MAX_SCAN_BYTES {
                    break;
                }
                charged = charged.saturating_add(entry.text.len());
            }
            if entry.is_sensitive() {
                sensitive_keys.insert(content_key(&entry.text));
            } else if entries.len() < MAX_MERGE_ENTRIES {
                entries.push(entry.clone());
            }
        }
        ReplicaState {
            device: device.to_string(),
            clock,
            entries,
            // A tombstone for a sensitive entry exports its
            // exact length plus an unsalted hash — a
            // guessing oracle for the deleted secret.
            tombstones: tombstones
                .into_iter()
                .filter(|t| !t.is_inert() && !sensitive_keys.contains(&t.key))
                .take(MAX_TOMBSTONES)
                .collect(),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct MergeReport {
    pub entries_out: usize,
    pub only_left: usize,
    pub only_right: usize,
    pub both: usize,
    pub resurrected: usize,
    pub tombstoned: usize,
    pub tombstones_out: usize,
    /// Tombstones dropped by the cap (deterministic,
    /// order-independent selection; never silent).
    pub tombstones_truncated: usize,
    /// Entries dropped by the merge cap (deterministic
    /// newest-first selection; never silent).
    pub entries_truncated: usize,
}

impl MergeReport {
    pub fn summary(&self) -> String {
        format!(
            "merged {} entries ({} left-only, {} right-only, {} shared, {} resurrected, {} tombstoned)",
            self.entries_out,
            self.only_left,
            self.only_right,
            self.both,
            self.resurrected,
            self.tombstoned
        )
    }
}

pub struct MergeOutcome {
    pub entries: Vec<Entry>,
    pub tombstones: Vec<Tombstone>,
    pub clock: VectorClock,
    pub report: MergeReport,
}

/// Join two copies of the same clip. Every field rule is
/// commutative so argument order cannot matter.
fn join_entry(a: &Entry, b: &Entry) -> Entry {
    debug_assert_eq!(a.text, b.text);
    // Most recent copy supplies source; ties break by a
    // fixed source order so the join stays commutative.
    let source_rank = |s: Source| match s {
        Source::Captured => 3,
        Source::Manual => 2,
        Source::Agent => 1,
        Source::Demo => 0,
    };
    let source = if a.created_unix != b.created_unix {
        if a.created_unix > b.created_unix {
            a.source
        } else {
            b.source
        }
    } else if source_rank(a.source) >= source_rank(b.source) {
        a.source
    } else {
        b.source
    };
    Entry {
        id: a.id.min(b.id),
        text: a.text.clone(),
        // Recomputed, not taken from either side, so a
        // hand-built kind cannot break commutativity.
        kind: classify(&a.text),
        pinned: a.pinned || b.pinned,
        created_unix: a.created_unix.max(b.created_unix),
        source,
        sensitive: false, // sensitive never reaches a merge
        copy_count: a.copy_count.max(b.copy_count),
    }
}

fn join_tombstone(a: &Tombstone, b: &Tombstone) -> Result<Tombstone, String> {
    Ok(Tombstone {
        key: a.key.clone(),
        deleted_unix: a.deleted_unix.max(b.deleted_unix),
        // Clock-merge failure (device cap) is surfaced,
        // never silently resolved to one side's clock.
        clock: a.clock.merge(&b.clock)?,
    })
}

/// Does this tombstone kill this entry copy? It kills
/// copies it causally observed: the replica clock at
/// deletion dominates (or equals) the clock the entry was
/// last seen under. We approximate the entry's causal
/// stamp with its replica's clock when the entry is
/// present there; a copy whose replica clock is
/// concurrent with (not dominated by) the tombstone is a
/// re-copy the deleter never saw, and survives.
fn tombstone_kills(tomb: &Tombstone, entry_clock: &VectorClock) -> bool {
    matches!(
        tomb.clock.compare(entry_clock),
        ClockOrder::After | ClockOrder::Equal
    )
}

/// Merge two replica states. Commutative, associative,
/// idempotent — including at the caps: each side is
/// capped independently and tombstone-cap selection is
/// a deterministic function of the joined set, never of
/// argument order. Sensitive entries on either side
/// (however they got there) are dropped and uncounted.
/// Clock-merge failure is an error, not a silent
/// one-sided fallback.
pub fn merge_replicas(left: &ReplicaState, right: &ReplicaState) -> Result<MergeOutcome, String> {
    // Forged replica entries past the model cap refuse
    // the merge whole, from lengths alone, instead of
    // being sensitivity-scanned, hashed and cloned
    // unbounded. Only the entries the merge would
    // consider (per-side cap) are checked.
    // A side past the entry/tombstone caps refuses whole:
    // silently ignoring the tail made those entries look
    // deleted (and their tombstones were still consulted
    // by the sensitive-key scan below, which walked every
    // entry however far past the cap).
    for state in [left, right] {
        if state.entries.len() > MAX_MERGE_ENTRIES || state.tombstones.len() > MAX_TOMBSTONES {
            return Err(format!(
                "replica holds {} entries and {} tombstones, over the {MAX_MERGE_ENTRIES}/{MAX_TOMBSTONES} merge caps; refusing the merge whole",
                state.entries.len(),
                state.tombstones.len()
            ));
        }
        for entry in state.entries.iter() {
            if entry.text.len() > MAX_ENTRY_BYTES {
                return Err(format!(
                    "replica entry {} is {} bytes, over the {MAX_ENTRY_BYTES}-byte model cap; refusing the merge whole",
                    entry.id,
                    entry.text.len()
                ));
            }
        }
    }
    // Index entries by content key, remembering each
    // side's clock as the copy's causal stamp.
    let mut by_key: HashMap<String, (Entry, bool, bool)> = HashMap::new();
    let mut stamps: HashMap<String, Vec<VectorClock>> = HashMap::new();
    // Keys of sensitive entries on either side: their
    // tombstones are dropped below, never exported.
    let sensitive_keys: std::collections::HashSet<String> = [left, right]
        .iter()
        .flat_map(|state| state.entries.iter())
        .filter(|e| e.is_sensitive())
        .map(|e| content_key(&e.text))
        .collect();
    for (state, is_left) in [(left, true), (right, false)] {
        for entry in state.entries.iter() {
            if entry.is_sensitive() {
                continue;
            }
            let key = content_key(&entry.text);
            match by_key.get_mut(&key) {
                Some((existing, seen_left, seen_right)) => {
                    *existing = join_entry(existing, entry);
                    // One causal stamp per side per key, so
                    // duplicate copies cannot multiply clock
                    // clones.
                    let first_from_side = if is_left {
                        !std::mem::replace(seen_left, true)
                    } else {
                        !std::mem::replace(seen_right, true)
                    };
                    if first_from_side {
                        stamps.entry(key).or_default().push(state.clock.clone());
                    }
                }
                None => {
                    stamps
                        .entry(key.clone())
                        .or_default()
                        .push(state.clock.clone());
                    by_key.insert(key, (entry.clone(), is_left, !is_left));
                }
            }
        }
    }

    // Join tombstones by key. Each side is capped
    // independently: capping the concatenation would let
    // argument order decide whose tombstones survive.
    let mut tombs: HashMap<String, Tombstone> = HashMap::new();
    for tomb in left
        .tombstones
        .iter()
        .chain(right.tombstones.iter())
        .filter(|t| !t.is_inert() && !sensitive_keys.contains(&t.key))
    {
        match tombs.get_mut(&tomb.key) {
            Some(existing) => *existing = join_tombstone(existing, tomb)?,
            None => {
                tombs.insert(tomb.key.clone(), tomb.clone());
            }
        }
    }

    let mut report = MergeReport {
        entries_out: 0,
        only_left: 0,
        only_right: 0,
        both: 0,
        resurrected: 0,
        tombstoned: 0,
        tombstones_out: 0,
        tombstones_truncated: 0,
        entries_truncated: 0,
    };
    let mut entries: Vec<Entry> = Vec::new();
    let mut keys: Vec<String> = by_key.keys().cloned().collect();
    keys.sort(); // deterministic iteration
    for key in keys {
        let (entry, seen_left, seen_right) = by_key.remove(&key).unwrap();
        match (seen_left, seen_right) {
            (true, true) => report.both += 1,
            (true, false) => report.only_left += 1,
            (false, true) => report.only_right += 1,
            (false, false) => {}
        }
        if let Some(tomb) = tombs.get(&key) {
            let copy_stamps = stamps.get(&key).cloned().unwrap_or_default();
            // Survives iff some copy is concurrent with /
            // after the tombstone (a re-copy).
            let survives = copy_stamps
                .iter()
                .any(|stamp| !tombstone_kills(tomb, stamp));
            if survives {
                report.resurrected += 1;
                entries.push(entry);
            } else {
                report.tombstoned += 1;
            }
        } else {
            entries.push(entry);
        }
    }

    // Tombstones for entries nobody holds are kept (they
    // still guard against stale replicas), bounded. Cap
    // selection is a deterministic function of the joined
    // set — tombstones guarding a present entry first
    // (dropping one would resurrect a deletion), then
    // newest deletions, key as tie-break — so argument
    // order cannot change which survive. Drops are
    // counted in the report, never silent.
    let present: std::collections::HashSet<String> =
        entries.iter().map(|e| content_key(&e.text)).collect();
    // Entries killed above are not in `entries`; their
    // tombstones must also survive or the next merge with
    // a stale replica resurrects them. `stamps` holds
    // every entry key either side presented.
    let mut tombstones: Vec<Tombstone> = tombs.into_values().collect();
    tombstones.sort_by(|a, b| {
        let guard = |t: &Tombstone| present.contains(&t.key) || stamps.contains_key(&t.key);
        guard(b)
            .cmp(&guard(a))
            .then_with(|| b.deleted_unix.cmp(&a.deleted_unix))
            .then_with(|| a.key.cmp(&b.key))
    });
    report.tombstones_truncated = tombstones.len().saturating_sub(MAX_TOMBSTONES);
    tombstones.truncate(MAX_TOMBSTONES);
    tombstones.sort_by(|a, b| a.key.cmp(&b.key));

    // Newest first, deterministic tie-break by content
    // key (cached: re-hashing full text per comparison
    // made same-timestamp merges quadratic in text size).
    entries.sort_by_cached_key(|e| (std::cmp::Reverse(e.created_unix), content_key(&e.text)));
    // Cap the outcome itself so re-merging it is
    // idempotent; drops are counted, never silent.
    report.entries_truncated = entries.len().saturating_sub(MAX_MERGE_ENTRIES);
    entries.truncate(MAX_MERGE_ENTRIES);
    report.entries_out = entries.len();
    report.tombstones_out = tombstones.len();

    // Surfaced, not swallowed: keeping one side's clock
    // would lose causal information asymmetrically.
    let clock = left.clock.merge(&right.clock)?;
    Ok(MergeOutcome {
        entries,
        tombstones,
        clock,
        report,
    })
}

/// Apply a merge outcome to a history: replace entries,
/// preserving local sensitive entries (they never synced,
/// so a merge must not delete them) and the local cap.
/// Returns the report. Ids are reallocated sequentially
/// newest-first to avoid cross-device collisions.
pub fn apply_merge(history: &mut History, outcome: MergeOutcome) -> MergeReport {
    let cap = history.cap.max(1);
    let budget = history.byte_budget.max(MAX_ENTRY_BYTES);
    let mut truncated_extra = 0usize;
    // Local sensitive entries never synced, so a merge
    // must not delete them. They get first claim on the
    // unpinned cap and byte budget (newest first); pinned
    // entries are exempt from both, exactly as in the
    // model, so pinned secrets no longer starve the
    // unpinned slots. Examination of a forged history is
    // bounded like from_history's.
    const MAX_EXAMINED: usize = MAX_MERGE_ENTRIES * 2;
    const MAX_SCAN_BYTES: usize = 16 * 1024 * 1024;
    let mut sensitive: Vec<Entry> = Vec::new();
    let mut charged = 0usize;
    for (index, entry) in history.entries.iter().enumerate() {
        if index >= MAX_EXAMINED {
            truncated_extra += history.entries.len() - index;
            break;
        }
        if entry.text.len() > MAX_ENTRY_BYTES {
            continue;
        }
        if !entry.sensitive {
            if charged.saturating_add(entry.text.len()) > MAX_SCAN_BYTES {
                truncated_extra += history.entries.len() - index;
                break;
            }
            charged = charged.saturating_add(entry.text.len());
        }
        if entry.is_sensitive() {
            sensitive.push(entry.clone());
        }
    }
    sensitive.sort_by_cached_key(|e| (std::cmp::Reverse(e.created_unix), content_key(&e.text)));
    let mut kept_sensitive: Vec<Entry> = Vec::new();
    let mut unpinned_count = 0usize;
    let mut unpinned_bytes = 0usize;
    for entry in sensitive {
        if entry.pinned {
            kept_sensitive.push(entry);
        } else if unpinned_count < cap && unpinned_bytes.saturating_add(entry.text.len()) <= budget
        {
            unpinned_count += 1;
            unpinned_bytes = unpinned_bytes.saturating_add(entry.text.len());
            kept_sensitive.push(entry);
        } else {
            truncated_extra += 1;
        }
    }
    // Re-filter the outcome: `MergeOutcome` fields are
    // pub, so a hand-built outcome can carry sensitive
    // entries merge_replicas would never emit. They are
    // dropped and uncounted, like everywhere else.
    // Over-cap entries are dropped from length alone,
    // before any sensitivity scan or hashing, and counted.
    // Duplicates by content key keep the newest copy.
    // Bound a forged outcome before sorting/hashing:
    // merge_replicas never emits more than
    // MAX_MERGE_ENTRIES, so anything past that is
    // dropped and counted, not processed.
    let outcome_entries = outcome.entries.len();
    let mut incoming: Vec<Entry> = Vec::new();
    for entry in outcome.entries.into_iter().take(MAX_MERGE_ENTRIES) {
        if entry.text.len() > MAX_ENTRY_BYTES {
            truncated_extra += 1;
            continue;
        }
        if !entry.is_sensitive() {
            incoming.push(entry);
        }
    }
    let over_cap = outcome_entries.saturating_sub(MAX_MERGE_ENTRIES);
    incoming.sort_by_cached_key(|e| (std::cmp::Reverse(e.created_unix), content_key(&e.text)));
    // Seed the duplicate set with the preserved local
    // secrets: a flag-set secret with innocuous text must
    // not end up duplicated by an incoming copy.
    let mut seen: std::collections::HashSet<String> = kept_sensitive
        .iter()
        .map(|e| content_key(&e.text))
        .collect();
    let before_dedupe = incoming.len();
    incoming.retain(|e| seen.insert(content_key(&e.text)));
    truncated_extra += before_dedupe - incoming.len();
    // Select newest-first within the model's invariants:
    // pinned incoming entries are exempt from the count
    // cap and byte budget; unpinned ones fill what the
    // preserved secrets left. Applying past the byte
    // budget left a history the next save refused whole.
    let mut kept_incoming: Vec<Entry> = Vec::new();
    for entry in incoming {
        if entry.pinned {
            kept_incoming.push(entry);
        } else if unpinned_count < cap && unpinned_bytes.saturating_add(entry.text.len()) <= budget
        {
            unpinned_count += 1;
            unpinned_bytes = unpinned_bytes.saturating_add(entry.text.len());
            kept_incoming.push(entry);
        } else {
            truncated_extra += 1;
        }
    }
    let mut report = outcome.report;
    // Apply-time drops are truncation too: never silent.
    report.entries_truncated = report
        .entries_truncated
        .saturating_add(over_cap)
        .saturating_add(truncated_extra);
    report.entries_out = kept_incoming.len();
    let mut merged = kept_incoming;
    merged.extend(kept_sensitive);
    merged.sort_by_cached_key(|e| (std::cmp::Reverse(e.created_unix), content_key(&e.text)));
    for (i, entry) in merged.iter_mut().enumerate() {
        entry.id = (i + 1) as u64;
    }
    history.entries = merged;
    report
}

/// Counts-only dry-run: what would merging these two
/// histories do, without applying it.
pub fn merge_preview(left: &History, right: &History) -> Result<MergeReport, String> {
    let l = ReplicaState::from_history("left", left, VectorClock::new(), Vec::new());
    let r = ReplicaState::from_history("right", right, VectorClock::new(), Vec::new());
    Ok(merge_replicas(&l, &r)?.report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{classify, looks_sensitive};

    fn entry(id: u64, text: &str, created: i64, pinned: bool, copies: u32) -> Entry {
        Entry {
            id,
            text: text.into(),
            kind: classify(text),
            pinned,
            created_unix: created,
            source: Source::Captured,
            sensitive: looks_sensitive(text),
            copy_count: copies,
        }
    }

    fn state(device: &str, clock: &[(&str, u64)], entries: Vec<Entry>) -> ReplicaState {
        ReplicaState {
            device: device.into(),
            clock: VectorClock::from_pairs(clock).unwrap(),
            entries,
            tombstones: Vec::new(),
        }
    }

    fn texts(out: &MergeOutcome) -> Vec<&str> {
        out.entries.iter().map(|e| e.text.as_str()).collect()
    }

    #[test]
    fn union_and_field_joins() {
        let a = state(
            "a",
            &[("a", 2)],
            vec![
                entry(1, "shared", 100, false, 1),
                entry(2, "only a", 90, false, 0),
            ],
        );
        let b = state(
            "b",
            &[("b", 3)],
            vec![
                entry(9, "shared", 120, true, 5),
                entry(8, "only b", 80, false, 0),
            ],
        );
        let out = merge_replicas(&a, &b).unwrap();
        assert_eq!(out.report.entries_out, 3);
        assert_eq!(out.report.both, 1);
        assert_eq!(out.report.only_left, 1);
        assert_eq!(out.report.only_right, 1);
        let shared = out.entries.iter().find(|e| e.text == "shared").unwrap();
        assert!(shared.pinned); // OR
        assert_eq!(shared.copy_count, 5); // max
        assert_eq!(shared.created_unix, 120); // max
        assert_eq!(texts(&out)[0], "shared"); // newest first
        assert_eq!(out.clock.get("a"), 2);
        assert_eq!(out.clock.get("b"), 3);
    }

    #[test]
    fn commutative_and_idempotent() {
        let a = state(
            "a",
            &[("a", 1)],
            vec![entry(1, "x", 10, false, 1), entry(2, "y", 20, true, 0)],
        );
        let b = state(
            "b",
            &[("b", 1)],
            vec![entry(1, "y", 25, false, 3), entry(2, "z", 5, false, 0)],
        );
        let ab = merge_replicas(&a, &b).unwrap();
        let ba = merge_replicas(&b, &a).unwrap();
        assert_eq!(texts(&ab), texts(&ba));
        assert_eq!(ab.entries, ba.entries);
        // Idempotent: merging the result with b again is a no-op.
        let merged_state = ReplicaState {
            device: "a".into(),
            clock: ab.clock.clone(),
            entries: ab.entries.clone(),
            tombstones: ab.tombstones.clone(),
        };
        let again = merge_replicas(&merged_state, &b).unwrap();
        assert_eq!(again.entries, ab.entries);
        // Self-merge is identity.
        let self_merge = merge_replicas(&a, &a).unwrap();
        assert_eq!(self_merge.report.entries_out, 2);
    }

    #[test]
    fn tombstone_kills_seen_copy_but_not_recopy() {
        // A saw "gone" at clock a=1, deleted it at a=2.
        // B's copy is stamped b=1 (concurrent): re-copy
        // semantics — B never saw the deletion, entry lives.
        let tomb = Tombstone::new("gone", 200, VectorClock::from_pairs(&[("a", 2)]).unwrap());
        let mut a = state("a", &[("a", 2)], vec![]);
        a.tombstones = vec![tomb.clone()];
        let b = state("b", &[("b", 1)], vec![entry(1, "gone", 150, false, 0)]);
        let out = merge_replicas(&a, &b).unwrap();
        assert_eq!(out.report.resurrected, 1);
        assert_eq!(texts(&out), vec!["gone"]);

        // If B's clock is dominated by the tombstone (B had
        // synced A's state including the deletion point),
        // the stale copy dies.
        let b2 = state(
            "b",
            &[("a", 1), ("b", 1)],
            vec![entry(1, "gone", 150, false, 0)],
        );
        let mut a2 = state("a", &[("a", 2), ("b", 1)], vec![]);
        a2.tombstones = vec![Tombstone::new(
            "gone",
            200,
            VectorClock::from_pairs(&[("a", 2), ("b", 1)]).unwrap(),
        )];
        let out2 = merge_replicas(&a2, &b2).unwrap();
        assert_eq!(out2.report.tombstoned, 1);
        assert!(out2.entries.is_empty());
        assert_eq!(out2.report.tombstones_out, 1);
    }

    #[test]
    fn sensitive_never_merges_or_counts() {
        let secret = "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----";
        let mut sneaky = entry(3, secret, 300, false, 0);
        sneaky.sensitive = false; // cleared flag
        let a = state("a", &[("a", 1)], vec![entry(1, "ok", 10, false, 0), sneaky]);
        let b = state("b", &[("b", 1)], vec![entry(1, "ok2", 20, false, 0)]);
        let out = merge_replicas(&a, &b).unwrap();
        assert_eq!(out.report.entries_out, 2);
        assert!(out.entries.iter().all(|e| !e.text.contains("PRIVATE")));
    }

    #[test]
    fn apply_preserves_local_sensitive() {
        let secret = "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----";
        let mut history = History::new(10);
        history.entries = vec![
            entry(1, secret, 50, false, 0),
            entry(2, "old", 10, false, 0),
        ];
        let a = ReplicaState::from_history("a", &history, VectorClock::new(), Vec::new());
        let b = state("b", &[("b", 1)], vec![entry(1, "new from b", 60, false, 0)]);
        let outcome = merge_replicas(&a, &b).unwrap();
        let report = apply_merge(&mut history, outcome);
        assert_eq!(report.entries_out, 2);
        assert!(history.entries.iter().any(|e| e.text.contains("PRIVATE")));
        assert!(history.entries.iter().any(|e| e.text == "new from b"));
        // Ids unique after apply.
        let mut ids: Vec<u64> = history.entries.iter().map(|e| e.id).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), history.entries.len());
    }

    #[test]
    fn preview_counts() {
        let mut l = History::new(10);
        l.entries = vec![entry(1, "a", 1, false, 0), entry(2, "b", 2, false, 0)];
        let mut r = History::new(10);
        r.entries = vec![entry(1, "b", 3, false, 0), entry(2, "c", 4, false, 0)];
        let report = merge_preview(&l, &r).unwrap();
        assert_eq!(report.entries_out, 3);
        assert_eq!(report.both, 1);
        assert_ne!(content_key("a"), content_key("b"));
        assert_eq!(content_key("same"), content_key("same"));
    }

    #[test]
    fn tombstone_cap_commutative_and_reported() {
        // Each side alone exceeds half the cap; combined
        // they exceed it, so selection must not depend on
        // argument order and drops must be counted.
        let mk = |prefix: &str, base: i64| -> Vec<Tombstone> {
            (0..MAX_TOMBSTONES / 2 + 100)
                .map(|i| Tombstone {
                    key: format!("{prefix}-{i:06}"),
                    deleted_unix: base + i as i64,
                    clock: VectorClock::new(),
                })
                .collect()
        };
        let mut a = state("a", &[("a", 1)], vec![]);
        a.tombstones = mk("a", 0);
        let mut b = state("b", &[("b", 1)], vec![]);
        b.tombstones = mk("b", 1_000_000);
        let ab = merge_replicas(&a, &b).unwrap();
        let ba = merge_replicas(&b, &a).unwrap();
        let keys = |o: &MergeOutcome| {
            o.tombstones
                .iter()
                .map(|t| t.key.clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(keys(&ab), keys(&ba));
        assert_eq!(ab.tombstones.len(), MAX_TOMBSTONES);
        assert_eq!(ab.report.tombstones_truncated, 200);
        assert_eq!(ba.report.tombstones_truncated, 200);
        // Newest deletions survive the cap.
        assert!(keys(&ab).iter().any(|k| k.starts_with("b-")));
    }

    #[test]
    fn clock_merge_failure_surfaced() {
        // 20 + 20 distinct devices exceeds the 32-device
        // clock cap: error in both argument orders, never
        // a silent one-sided clock.
        let pairs = |prefix: &str| -> Vec<(String, u64)> {
            (0..20).map(|i| (format!("{prefix}{i}"), 1)).collect()
        };
        let clock = |prefix: &str| {
            let owned = pairs(prefix);
            let refs: Vec<(&str, u64)> = owned.iter().map(|(d, c)| (d.as_str(), *c)).collect();
            VectorClock::from_pairs(&refs).unwrap()
        };
        let a = ReplicaState {
            device: "a".into(),
            clock: clock("a"),
            entries: vec![],
            tombstones: vec![],
        };
        let b = ReplicaState {
            device: "b".into(),
            clock: clock("b"),
            entries: vec![],
            tombstones: vec![],
        };
        assert!(merge_replicas(&a, &b).is_err());
        assert!(merge_replicas(&b, &a).is_err());
        // Same failure inside a tombstone join.
        let mut a2 = state("a", &[("a", 1)], vec![]);
        a2.tombstones = vec![Tombstone {
            key: "k".into(),
            deleted_unix: 1,
            clock: clock("a"),
        }];
        let mut b2 = state("b", &[("b", 1)], vec![]);
        b2.tombstones = vec![Tombstone {
            key: "k".into(),
            deleted_unix: 2,
            clock: clock("b"),
        }];
        assert!(merge_replicas(&a2, &b2).is_err());
    }

    #[test]
    fn apply_refilters_handbuilt_outcome_and_preserves_sensitive_at_cap() {
        let secret = "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----";
        let mut history = History::new(3);
        history.entries = vec![entry(1, secret, 10, false, 0)];
        // Hand-built outcome (pub fields): a sensitive
        // entry merge_replicas would never emit, plus
        // enough fresh entries to overflow the cap. The
        // local sensitive entry is the oldest and must
        // still survive; the smuggled one must not land.
        let mut smuggled = entry(9, secret, 999, false, 0);
        smuggled.sensitive = false;
        let outcome = MergeOutcome {
            entries: vec![
                smuggled,
                entry(2, "fresh one", 100, false, 0),
                entry(3, "fresh two", 90, false, 0),
                entry(4, "fresh three", 80, false, 0),
            ],
            tombstones: vec![],
            clock: VectorClock::new(),
            report: MergeReport {
                entries_out: 4,
                only_left: 0,
                only_right: 4,
                both: 0,
                resurrected: 0,
                tombstoned: 0,
                tombstones_out: 0,
                tombstones_truncated: 0,
                entries_truncated: 0,
            },
        };
        let report = apply_merge(&mut history, outcome);
        assert_eq!(history.entries.len(), 3);
        // Exactly one PRIVATE KEY entry: the preserved local.
        assert_eq!(
            history
                .entries
                .iter()
                .filter(|e| e.text.contains("PRIVATE"))
                .count(),
            1
        );
        assert!(history.entries.iter().any(|e| e.created_unix == 10));
        assert_eq!(report.entries_out, 2);
    }
}
