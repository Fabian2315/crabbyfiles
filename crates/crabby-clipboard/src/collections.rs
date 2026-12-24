//! Organisation depth over clipboard history: tag
//! collections, ranked search, entry diff/merge,
//! retention-policy planning, sync conflict resolution,
//! and accessibility announcements for clipboard ops.
//!
//! Privacy invariants, matching the rest of the crate:
//! sensitive entries (stored flag OR re-detection) are
//! never content-searched, never diffed/merged, never
//! included in collection exports, and their text never
//! appears in announcements. Ranked search and retention
//! planning are content-free for sensitive entries (they
//! are excluded, and the exclusion count is only reported
//! where the caller already holds the history).
//!
//! Everything here is a pure model/planner: nothing
//! mutates a `History` except `Collections`' own tag map,
//! and retention/sync produce plans a caller applies.

use crate::model::{Entry, EntryKind, History, MAX_ENTRY_BYTES};
use std::collections::HashMap;

/// Cap on tags per entry.
pub const MAX_TAGS_PER_ENTRY: usize = 16;
/// Cap on tag name bytes.
pub const MAX_TAG_BYTES: usize = 48;
/// Cap on distinct collections.
pub const MAX_COLLECTIONS: usize = 256;
/// Cap on distinct tagged entry records.
pub const MAX_TAGGED_ENTRIES: usize = 10_000;
/// Cap on lines per side in a diff.
pub const MAX_DIFF_LINES: usize = 2_000;
/// Cap on ranked-search query bytes.
pub const MAX_RANKED_QUERY_BYTES: usize = 4_096;
/// Cap on entries considered by planners.
pub const MAX_PLAN_ENTRIES: usize = 10_000;

// --------------------------------------------------------------------- tags

/// Normalise a tag: trim, lowercase, collapse internal
/// whitespace to `-`, strip a leading `#`. Rejects empty,
/// over-long and control-character tags.
pub fn normalize_tag(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().trim_start_matches('#').trim();
    if trimmed.is_empty() {
        return Err("tag must not be empty".into());
    }
    if trimmed.len() > MAX_TAG_BYTES {
        return Err(format!("tag exceeds {MAX_TAG_BYTES} bytes"));
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return Err("tag contains control characters".into());
    }
    // Invisible format/bidi characters (zero-width space,
    // bidi overrides, BOM) reorder or hide tag text at
    // render time; they have no legitimate tag use.
    if trimmed.chars().any(|c| {
        matches!(
            c,
            '\u{200b}'..='\u{200f}'
                | '\u{202a}'..='\u{202e}'
                | '\u{2060}'..='\u{2064}'
                | '\u{feff}'
        )
    }) {
        return Err("tag contains format-control characters".into());
    }
    // Tags may be hierarchical (`work/project`) but never
    // path traversal or absolute paths: a tag must not
    // become a filesystem path segment downstream.
    if trimmed.starts_with('/')
        || trimmed.contains('\\')
        || trimmed
            .split('/')
            .any(|segment| segment.is_empty() || segment == ".." || segment == ".")
    {
        return Err("tag must not contain path traversal".into());
    }
    let mut out = String::new();
    let mut last_dash = false;
    for c in trimmed.chars() {
        if c.is_whitespace() || c == '_' {
            if !last_dash && !out.is_empty() {
                out.push('-');
                last_dash = true;
            }
        } else {
            out.extend(c.to_lowercase());
            last_dash = false;
        }
    }
    let out = out.trim_matches('-').to_string();
    if out.is_empty() {
        return Err("tag must not be empty".into());
    }
    Ok(out)
}

/// In-memory tag collections keyed by entry id. Tags are
/// organisational metadata only; they never carry entry
/// text. Sensitive entries may be tagged (the tag is the
/// user's own label) but are withheld from exports.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Collections {
    tags: HashMap<u64, Vec<String>>,
    /// Distinct tags, maintained incrementally (rebuilding
    /// it per `tag` call was quadratic in record count).
    distinct: std::collections::HashSet<String>,
}

impl Collections {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn tag(&mut self, entry_id: u64, raw_tag: &str) -> Result<String, String> {
        let tag = normalize_tag(raw_tag)?;
        if !self.distinct.contains(&tag) && self.distinct.len() >= MAX_COLLECTIONS {
            return Err(format!("collection cap of {MAX_COLLECTIONS} reached"));
        }
        if !self.tags.contains_key(&entry_id) && self.tags.len() >= MAX_TAGGED_ENTRIES {
            return Err(format!("tagged-entry cap of {MAX_TAGGED_ENTRIES} reached"));
        }
        let entry_tags = self.tags.entry(entry_id).or_default();
        if entry_tags.contains(&tag) {
            return Ok(tag);
        }
        if entry_tags.len() >= MAX_TAGS_PER_ENTRY {
            return Err(format!("entry already has {MAX_TAGS_PER_ENTRY} tags"));
        }
        entry_tags.push(tag.clone());
        entry_tags.sort();
        self.distinct.insert(tag.clone());
        Ok(tag)
    }

    pub fn untag(&mut self, entry_id: u64, raw_tag: &str) -> Result<bool, String> {
        let tag = normalize_tag(raw_tag)?;
        let removed = match self.tags.get_mut(&entry_id) {
            Some(tags) => {
                let before = tags.len();
                tags.retain(|t| t != &tag);
                tags.len() != before
            }
            None => false,
        };
        if removed {
            if self.tags.get(&entry_id).is_some_and(|tags| tags.is_empty()) {
                self.tags.remove(&entry_id);
            }
            if !self.tags.values().any(|tags| tags.contains(&tag)) {
                self.distinct.remove(&tag);
            }
        }
        Ok(removed)
    }

    pub fn tags_for(&self, entry_id: u64) -> Vec<String> {
        self.tags.get(&entry_id).cloned().unwrap_or_default()
    }

    /// All collection names with member counts, sorted.
    pub fn collections(&self) -> Vec<(String, usize)> {
        let mut counts: HashMap<&String, usize> = HashMap::new();
        for tags in self.tags.values() {
            for tag in tags {
                *counts.entry(tag).or_default() += 1;
            }
        }
        let mut vec: Vec<(String, usize)> =
            counts.into_iter().map(|(k, v)| (k.clone(), v)).collect();
        vec.sort();
        vec
    }

    /// Entry ids in a collection, ascending.
    pub fn members(&self, raw_tag: &str) -> Result<Vec<u64>, String> {
        let tag = normalize_tag(raw_tag)?;
        let mut ids: Vec<u64> = self
            .tags
            .iter()
            .filter(|(_, tags)| tags.contains(&tag))
            .map(|(id, _)| *id)
            .collect();
        ids.sort_unstable();
        Ok(ids)
    }

    /// Drop tag records for ids no longer in history.
    /// Returns how many entry records were pruned.
    pub fn prune_to(&mut self, history: &History) -> usize {
        let live: std::collections::HashSet<u64> = history.entries.iter().map(|e| e.id).collect();
        let before = self.tags.len();
        self.tags.retain(|id, _| live.contains(id));
        self.distinct = self.tags.values().flatten().cloned().collect();
        before - self.tags.len()
    }

    /// Export one collection as `id<TAB>tags<TAB>preview`
    /// lines. Sensitive entries are withheld entirely
    /// (counted, never previewed).
    pub fn export_collection(
        &self,
        history: &History,
        raw_tag: &str,
    ) -> Result<(String, usize), String> {
        let ids = self.members(raw_tag)?;
        let mut out = String::new();
        let mut withheld = 0usize;
        // First entry per id (as `find` did), indexed once
        // instead of rescanning history per member.
        let mut by_id: HashMap<u64, &Entry> = HashMap::new();
        for entry in &history.entries {
            by_id.entry(entry.id).or_insert(entry);
        }
        for id in ids {
            let Some(entry) = by_id.get(&id).copied() else {
                continue;
            };
            if entry.is_sensitive() {
                withheld += 1;
                continue;
            }
            out.push_str(&format!(
                "{}\t{}\t{}\n",
                entry.id,
                self.tags_for(id).join(","),
                entry.preview()
            ));
        }
        Ok((out, withheld))
    }
}

// ------------------------------------------------------------ ranked search

/// One ranked-search hit. `reasons` are content-free
/// labels (`exact`, `prefix`, `substring`, `subsequence`,
/// `pinned`, `frequent`, `recent`) — never entry text.
#[derive(Clone, Debug, PartialEq)]
pub struct RankedHit {
    pub entry_id: u64,
    pub score: i64,
    pub reasons: Vec<&'static str>,
}

fn is_subsequence(needle: &str, haystack: &str) -> bool {
    let mut hay = haystack.chars();
    needle.chars().all(|n| hay.any(|h| h == n))
}

/// Rank non-sensitive entries against a query: exact >
/// prefix > word-prefix > substring > subsequence, boosted
/// by pin, copy count and recency. Sensitive entries are
/// excluded without being content-probed. An empty query
/// ranks by pin/frequency/recency alone (a "recent &
/// frequent" list). Deterministic: score desc, then
/// newest first, then id desc.
pub fn ranked_search(
    history: &History,
    query: &str,
    now_unix: i64,
    limit: usize,
) -> Result<Vec<RankedHit>, String> {
    if limit == 0 {
        return Err("ranked-search limit must be at least 1".into());
    }
    if query.len() > MAX_RANKED_QUERY_BYTES {
        return Err("ranked-search query too large".into());
    }
    // Refuse a forged-size history whole: ranking a
    // silent prefix would present a partial result as
    // complete (a match past the cap simply vanishes).
    if history.entries.len() > MAX_PLAN_ENTRIES {
        return Err(format!(
            "history holds {} entries, over the {MAX_PLAN_ENTRIES}-entry ranked-search cap; refusing the search whole",
            history.entries.len()
        ));
    }
    let q = query.trim().to_lowercase();
    let mut hits: Vec<(RankedHit, i64)> = Vec::new();
    for entry in &history.entries {
        // Length first: an over-cap hand-built entry is
        // skipped from its size alone, never scanned.
        if entry.text.len() > MAX_ENTRY_BYTES {
            continue;
        }
        if entry.is_sensitive() {
            continue;
        }
        let mut score: i64 = 0;
        let mut reasons: Vec<&'static str> = Vec::new();
        if !q.is_empty() {
            let text = entry.text.to_lowercase();
            let first_line = text.lines().next().unwrap_or("");
            if text.trim() == q {
                score += 1000;
                reasons.push("exact");
            } else if first_line.starts_with(&q) {
                score += 600;
                reasons.push("prefix");
            } else if text
                .split(|c: char| !c.is_alphanumeric())
                .any(|w| w.starts_with(&q))
            {
                score += 400;
                reasons.push("word-prefix");
            } else if text.contains(&q) {
                score += 250;
                reasons.push("substring");
            } else if is_subsequence(&q, &text) {
                score += 100;
                reasons.push("subsequence");
            } else {
                continue;
            }
            // Shorter entries are likelier to be the target.
            score += (200i64 - entry.text.chars().count() as i64).clamp(0, 200) / 4;
        }
        if entry.pinned {
            score += 50;
            reasons.push("pinned");
        }
        if entry.copy_count > 0 {
            score += (entry.copy_count.min(20) as i64) * 5;
            reasons.push("frequent");
        }
        let age_hours = (now_unix.saturating_sub(entry.created_unix)).max(0) / 3600;
        if age_hours < 24 {
            score += 24 - age_hours;
            reasons.push("recent");
        }
        hits.push((
            RankedHit {
                entry_id: entry.id,
                score,
                reasons,
            },
            entry.created_unix,
        ));
    }
    hits.sort_by(|a, b| {
        b.0.score
            .cmp(&a.0.score)
            .then_with(|| b.1.cmp(&a.1))
            .then_with(|| b.0.entry_id.cmp(&a.0.entry_id))
    });
    hits.truncate(limit.min(MAX_PLAN_ENTRIES));
    Ok(hits.into_iter().map(|(hit, _)| hit).collect())
}

// ---------------------------------------------------------------- diff/merge

/// One line of a diff.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DiffLine {
    Same(String),
    Removed(String),
    Added(String),
}

/// Line diff between two entries (LCS-based, bounded).
/// Sensitive entries on either side are refused, as is
/// an entry past the model cap (length first, unscanned).
pub fn diff_entries(a: &Entry, b: &Entry) -> Result<Vec<DiffLine>, String> {
    if a.text.len() > MAX_ENTRY_BYTES || b.text.len() > MAX_ENTRY_BYTES {
        return Err(format!(
            "diff entry exceeds the {MAX_ENTRY_BYTES}-byte model cap"
        ));
    }
    if a.is_sensitive() || b.is_sensitive() {
        return Err("refused: sensitive entries are not diffed".into());
    }
    diff_lines(&a.text, &b.text)
}

/// Line diff between two texts. Inputs over
/// `MAX_ENTRY_BYTES` bytes or `MAX_DIFF_LINES` lines per
/// side are refused rather than approximated.
pub fn diff_lines(a: &str, b: &str) -> Result<Vec<DiffLine>, String> {
    if a.len() > MAX_ENTRY_BYTES || b.len() > MAX_ENTRY_BYTES {
        return Err(format!(
            "diff input exceeds the {MAX_ENTRY_BYTES}-byte model cap"
        ));
    }
    let a_lines: Vec<&str> = a.lines().collect();
    let b_lines: Vec<&str> = b.lines().collect();
    if a_lines.len() > MAX_DIFF_LINES || b_lines.len() > MAX_DIFF_LINES {
        return Err(format!("diff exceeds {MAX_DIFF_LINES} lines per side"));
    }
    // LCS lengths table.
    let (n, m) = (a_lines.len(), b_lines.len());
    let mut lcs = vec![vec![0usize; m + 1]; n + 1];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            lcs[i][j] = if a_lines[i] == b_lines[j] {
                lcs[i + 1][j + 1] + 1
            } else {
                lcs[i + 1][j].max(lcs[i][j + 1])
            };
        }
    }
    let mut out = Vec::new();
    let (mut i, mut j) = (0, 0);
    while i < n && j < m {
        if a_lines[i] == b_lines[j] {
            out.push(DiffLine::Same(a_lines[i].to_string()));
            i += 1;
            j += 1;
        } else if lcs[i + 1][j] >= lcs[i][j + 1] {
            out.push(DiffLine::Removed(a_lines[i].to_string()));
            i += 1;
        } else {
            out.push(DiffLine::Added(b_lines[j].to_string()));
            j += 1;
        }
    }
    while i < n {
        out.push(DiffLine::Removed(a_lines[i].to_string()));
        i += 1;
    }
    while j < m {
        out.push(DiffLine::Added(b_lines[j].to_string()));
        j += 1;
    }
    Ok(out)
}

/// How two entries merge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MergeStrategy {
    /// Lines of A, then lines of B not already present.
    UnionLines,
    /// A then B separated by a blank line.
    Concatenate,
    /// Interleave lines A1 B1 A2 B2 …
    Interleave,
}

/// Merge two entries' text. Sensitive entries refused;
/// a merge whose result looks sensitive is refused.
/// Inputs and result are held to the model entry cap:
/// the merged text is meant to become one entry, so a
/// result past the cap is refused, not returned for a
/// caller to store. Input lengths are checked before
/// any sensitivity scan.
pub fn merge_entries(a: &Entry, b: &Entry, strategy: MergeStrategy) -> Result<String, String> {
    if a.text.len() > MAX_ENTRY_BYTES || b.text.len() > MAX_ENTRY_BYTES {
        return Err(format!(
            "merge entry exceeds the {MAX_ENTRY_BYTES}-byte model cap"
        ));
    }
    if a.is_sensitive() || b.is_sensitive() {
        return Err("refused: sensitive entries are not merged".into());
    }
    let merged = match strategy {
        MergeStrategy::UnionLines => {
            let mut seen: Vec<&str> = Vec::new();
            let mut out: Vec<&str> = Vec::new();
            for line in a.text.lines().chain(b.text.lines()) {
                if !seen.contains(&line) {
                    seen.push(line);
                    out.push(line);
                }
            }
            out.join("\n")
        }
        MergeStrategy::Concatenate => format!("{}\n\n{}", a.text.trim_end(), b.text.trim_start()),
        MergeStrategy::Interleave => {
            let a_lines: Vec<&str> = a.text.lines().collect();
            let b_lines: Vec<&str> = b.text.lines().collect();
            let mut out = Vec::new();
            for i in 0..a_lines.len().max(b_lines.len()) {
                if let Some(l) = a_lines.get(i) {
                    out.push(*l);
                }
                if let Some(l) = b_lines.get(i) {
                    out.push(*l);
                }
            }
            out.join("\n")
        }
    };
    // Result cap before the sensitivity scan of the
    // result: an over-cap merge refuses on size alone.
    // (Inputs are capped above, so building it was
    // already bounded.)
    if merged.len() > MAX_ENTRY_BYTES {
        return Err(format!(
            "merge result is {} bytes, over the {MAX_ENTRY_BYTES}-byte model cap",
            merged.len()
        ));
    }
    if crate::model::looks_sensitive(&merged) {
        return Err("refused: merge result looks sensitive".into());
    }
    Ok(merged)
}

// --------------------------------------------------------- retention planner

/// Retention rules evaluated by `plan_retention`.
/// `None` disables a rule. Pinned entries are always
/// exempt; sensitive entries expire on the sensitive rule
/// only (they are never kept by copy-count exemptions).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RetentionRules {
    pub max_age_secs: Option<i64>,
    pub sensitive_max_age_secs: Option<i64>,
    pub max_unpinned: Option<usize>,
    pub max_unpinned_bytes: Option<usize>,
    /// Entries copied at least this often are exempt from
    /// the age rule (not from sensitive expiry).
    pub frequent_copy_exemption: Option<u32>,
}

impl Default for RetentionRules {
    fn default() -> Self {
        Self {
            max_age_secs: Some(30 * 24 * 3600),
            sensitive_max_age_secs: Some(3600),
            max_unpinned: None,
            max_unpinned_bytes: None,
            frequent_copy_exemption: Some(5),
        }
    }
}

/// One planned expiry, with a content-free reason.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannedExpiry {
    pub entry_id: u64,
    pub reason: &'static str,
    pub bytes_reclaimed: usize,
}

/// Dry-run retention plan: which entries would expire and
/// why, oldest first. Mutates nothing.
pub fn plan_retention(
    history: &History,
    rules: RetentionRules,
    now_unix: i64,
) -> Vec<PlannedExpiry> {
    let mut plan: Vec<PlannedExpiry> = Vec::new();
    let mut planned: std::collections::HashSet<u64> = std::collections::HashSet::new();
    fn push(
        plan: &mut Vec<PlannedExpiry>,
        planned: &mut std::collections::HashSet<u64>,
        entry: &Entry,
        reason: &'static str,
    ) {
        if planned.insert(entry.id) {
            plan.push(PlannedExpiry {
                entry_id: entry.id,
                reason,
                bytes_reclaimed: entry.text.len(),
            });
        }
    }
    // Age rules. Pinned entries are always exempt,
    // sensitive ones included.
    for entry in &history.entries {
        if entry.pinned {
            continue;
        }
        let age = now_unix.saturating_sub(entry.created_unix);
        if entry.is_sensitive() {
            if let Some(limit) = rules.sensitive_max_age_secs.filter(|l| *l >= 0) {
                if age > limit {
                    push(&mut plan, &mut planned, entry, "sensitive-expired");
                }
            }
            continue;
        }
        // A negative age limit is an invalid rule, not
        // "expire everything"; a zero exemption threshold
        // is likewise invalid, not "exempt everything".
        if let Some(limit) = rules.max_age_secs.filter(|l| *l >= 0) {
            let exempt = rules
                .frequent_copy_exemption
                .filter(|threshold| *threshold > 0)
                .is_some_and(|threshold| entry.copy_count >= threshold);
            if age > limit && !exempt {
                push(&mut plan, &mut planned, entry, "age-expired");
            }
        }
    }
    // Count cap: oldest unpinned non-sensitive beyond cap.
    if let Some(cap) = rules.max_unpinned {
        // Sensitive entries expire only under the
        // sensitive-age rule, never by count/byte caps.
        let mut unpinned: Vec<&Entry> = history
            .entries
            .iter()
            .filter(|e| !e.pinned && !e.is_sensitive() && !planned.contains(&e.id))
            .collect();
        unpinned.sort_by_key(|e| e.created_unix);
        let excess = unpinned.len().saturating_sub(cap);
        for entry in unpinned.into_iter().take(excess) {
            push(&mut plan, &mut planned, entry, "over-count-cap");
        }
    }
    // Byte budget: oldest unpinned first until under.
    if let Some(budget) = rules.max_unpinned_bytes {
        let mut unpinned: Vec<&Entry> = history
            .entries
            .iter()
            .filter(|e| !e.pinned && !e.is_sensitive() && !planned.contains(&e.id))
            .collect();
        unpinned.sort_by_key(|e| e.created_unix);
        let mut total: usize = unpinned
            .iter()
            .fold(0usize, |acc, e| acc.saturating_add(e.text.len()));
        for entry in unpinned {
            if total <= budget {
                break;
            }
            total -= entry.text.len();
            push(&mut plan, &mut planned, entry, "over-byte-budget");
        }
    }
    plan.sort_by_key(|p| p.entry_id);
    plan
}

// -------------------------------------------------------------- sync planner

/// A sync-side view of an entry: identity is the content
/// fingerprint, not the local id (ids differ per device).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyncRecord {
    pub fingerprint: u64,
    pub created_unix: i64,
    pub pinned: bool,
    pub copy_count: u32,
    pub kind: EntryKind,
    pub bytes: usize,
}

/// Content fingerprint for sync identity (FNV-1a over
/// kind token + text). Non-cryptographic: identity for
/// dedupe, not a security boundary. Sensitive entries
/// must never be fingerprinted for sync — use
/// `sync_records`, which withholds them.
pub fn entry_fingerprint(entry: &Entry) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in entry
        .kind
        .label()
        .as_bytes()
        .iter()
        .chain(entry.text.as_bytes())
    {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// Sync records for a history, sensitive entries withheld
/// (count returned separately for the local caller).
pub fn sync_records(history: &History) -> (Vec<SyncRecord>, usize) {
    let mut withheld = 0;
    let mut records = Vec::new();
    for entry in &history.entries {
        if entry.is_sensitive() {
            withheld += 1;
            continue;
        }
        records.push(SyncRecord {
            fingerprint: entry_fingerprint(entry),
            created_unix: entry.created_unix,
            pinned: entry.pinned,
            copy_count: entry.copy_count,
            kind: entry.kind,
            bytes: entry.text.len(),
        });
    }
    (records, withheld)
}

/// One sync decision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SyncAction {
    /// Present remotely, missing locally: pull.
    Pull(u64),
    /// Present locally, missing remotely: push.
    Push(u64),
    /// Both sides, metadata differs: merged record wins
    /// (pin = either, copies = max, created = earliest).
    MergeMetadata(SyncRecord),
    /// Both sides identical: nothing to do.
    InSync(u64),
}

/// Plan a two-way sync between local and remote record
/// sets. Pure planner; applying it (moving actual text)
/// is the host's job, and sensitive entries never appear
/// because `sync_records` withholds them.
pub fn plan_sync(local: &[SyncRecord], remote: &[SyncRecord]) -> Vec<SyncAction> {
    // Duplicate fingerprints merge metadata instead of
    // last-wins shadowing (a pinned copy must not be
    // hidden by an unpinned duplicate).
    fn merged_map(records: &[SyncRecord]) -> HashMap<u64, SyncRecord> {
        let mut map: HashMap<u64, SyncRecord> = HashMap::new();
        for r in records {
            match map.get_mut(&r.fingerprint) {
                Some(existing) => {
                    existing.pinned |= r.pinned;
                    existing.copy_count = existing.copy_count.max(r.copy_count);
                    existing.created_unix = existing.created_unix.min(r.created_unix);
                    existing.bytes = existing.bytes.max(r.bytes);
                }
                None => {
                    map.insert(r.fingerprint, r.clone());
                }
            }
        }
        map
    }
    let local_map = merged_map(local);
    let remote_map = merged_map(remote);
    let mut actions = Vec::new();
    let mut fingerprints: Vec<u64> = local_map
        .keys()
        .chain(remote_map.keys())
        .copied()
        .collect::<std::collections::HashSet<_>>()
        .into_iter()
        .collect();
    fingerprints.sort_unstable();
    for fp in fingerprints {
        match (local_map.get(&fp), remote_map.get(&fp)) {
            // (merged maps own their records)
            (Some(_), None) => actions.push(SyncAction::Push(fp)),
            (None, Some(_)) => actions.push(SyncAction::Pull(fp)),
            (Some(l), Some(r)) => {
                // Kind/bytes are part of the record: a
                // forged/corrupt replica differing only
                // there is divergent, never InSync.
                if l.pinned == r.pinned
                    && l.copy_count == r.copy_count
                    && l.created_unix == r.created_unix
                    && l.kind == r.kind
                    && l.bytes == r.bytes
                {
                    actions.push(SyncAction::InSync(fp));
                } else {
                    actions.push(SyncAction::MergeMetadata(SyncRecord {
                        fingerprint: fp,
                        created_unix: l.created_unix.min(r.created_unix),
                        pinned: l.pinned || r.pinned,
                        copy_count: l.copy_count.max(r.copy_count),
                        kind: l.kind,
                        bytes: l.bytes.max(r.bytes),
                    }));
                }
            }
            (None, None) => unreachable!(),
        }
    }
    actions
}

// -------------------------------------------------------- a11y announcements

/// Clipboard operations a host announces to assistive
/// tech. Announcements are content-free for sensitive
/// entries by construction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClipboardOp {
    Captured,
    Copied,
    Pinned,
    Unpinned,
    Deleted,
    Transformed,
    Revealed,
    Hidden,
    ClearedUnpinned,
    ClearedSensitive,
}

/// Screen-reader announcement for an operation on an
/// entry (or a bulk op when `entry` is `None` with a
/// count). Sensitive entries are announced by kind and
/// masking only — never preview text.
pub fn announce(op: ClipboardOp, entry: Option<&Entry>, count: usize) -> String {
    let describe = |entry: &Entry| -> String {
        if entry.is_sensitive() {
            "sensitive entry (masked)".to_string()
        } else if entry.preview().split_whitespace().any(|token| {
            // An email address is a normal non-sensitive
            // entry but still personal data; announcements
            // speak the kind only, never the address.
            let token = token.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '@');
            match token.split_once('@') {
                Some((local, domain)) => {
                    !local.is_empty()
                        && domain.rsplit_once('.').is_some_and(|(_, tld)| {
                            tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_alphabetic())
                        })
                }
                None => false,
            }
        }) {
            format!("{} entry", entry.kind.label())
        } else {
            format!("{} entry: {}", entry.kind.label(), entry.preview())
        }
    };
    match op {
        ClipboardOp::Captured => entry.map_or("Clipboard captured".into(), |e| {
            format!("Captured {}", describe(e))
        }),
        ClipboardOp::Copied => entry.map_or("Copied to clipboard".into(), |e| {
            format!("Copied {}", describe(e))
        }),
        ClipboardOp::Pinned => entry.map_or("Pinned".into(), |e| format!("Pinned {}", describe(e))),
        ClipboardOp::Unpinned => {
            entry.map_or("Unpinned".into(), |e| format!("Unpinned {}", describe(e)))
        }
        ClipboardOp::Deleted => {
            entry.map_or("Deleted".into(), |e| format!("Deleted {}", describe(e)))
        }
        ClipboardOp::Transformed => entry.map_or("Transform applied".into(), |e| {
            format!("Transform applied, new {}", describe(e))
        }),
        ClipboardOp::Revealed => {
            "Sensitive entry revealed; it will hide again in 30 seconds".into()
        }
        ClipboardOp::Hidden => "Sensitive entry hidden".into(),
        ClipboardOp::ClearedUnpinned => {
            format!(
                "Cleared {count} unpinned {}",
                plural(count, "entry", "entries")
            )
        }
        ClipboardOp::ClearedSensitive => {
            format!(
                "Cleared {count} sensitive {}",
                plural(count, "entry", "entries")
            )
        }
    }
}

fn plural(count: usize, one: &'static str, many: &'static str) -> &'static str {
    if count == 1 {
        one
    } else {
        many
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Source;

    fn entry(id: u64, text: &str, created: i64) -> Entry {
        Entry {
            id,
            text: text.into(),
            kind: EntryKind::Text,
            pinned: false,
            created_unix: created,
            source: Source::Manual,
            sensitive: false,
            copy_count: 0,
        }
    }

    fn history(entries: Vec<Entry>) -> History {
        let mut h = History::new(200);
        h.entries = entries;
        h
    }

    #[test]
    fn tag_normalisation_and_collections() {
        assert_eq!(normalize_tag("  #Work Stuff ").unwrap(), "work-stuff");
        assert_eq!(normalize_tag("a_b").unwrap(), "a-b");
        assert!(normalize_tag("").is_err());
        assert!(normalize_tag(&"x".repeat(49)).is_err());
        let mut c = Collections::new();
        c.tag(1, "Work").unwrap();
        c.tag(1, "work").unwrap(); // dedupe
        c.tag(2, "work").unwrap();
        assert_eq!(c.tags_for(1), vec!["work"]);
        assert_eq!(c.members("WORK").unwrap(), vec![1, 2]);
        assert_eq!(c.collections(), vec![("work".to_string(), 2)]);
        assert!(c.untag(1, "work").unwrap());
        assert!(!c.untag(1, "work").unwrap());
    }

    #[test]
    fn collection_export_withholds_sensitive() {
        let h = history(vec![
            entry(1, "hello world", 0),
            entry(2, "ghp_1234567890abcdefghij", 0),
        ]);
        let mut c = Collections::new();
        c.tag(1, "x").unwrap();
        c.tag(2, "x").unwrap();
        let (out, withheld) = c.export_collection(&h, "x").unwrap();
        assert!(out.contains("hello world"));
        assert!(!out.contains("ghp_"));
        assert_eq!(withheld, 1);
        assert_eq!(c.prune_to(&history(vec![entry(1, "hi", 0)])), 1);
    }

    #[test]
    fn ranked_search_orders_and_excludes_sensitive() {
        let mut pinned = entry(3, "notes about rust", 100);
        pinned.pinned = true;
        let h = history(vec![
            entry(1, "rust", 100),
            entry(2, "rustacean guide", 100),
            pinned,
            entry(4, "ghp_1234567890abcdefghij rust", 100),
            entry(5, "unrelated", 100),
        ]);
        let hits = ranked_search(&h, "rust", 100, 10).unwrap();
        assert_eq!(hits[0].entry_id, 1); // exact
        assert!(hits.iter().all(|h| h.entry_id != 4 && h.entry_id != 5));
        let empty = ranked_search(&h, "", 100, 10).unwrap();
        assert_eq!(empty[0].entry_id, 3); // pinned first
        assert!(ranked_search(&h, &"x".repeat(5000), 0, 1).is_err());
    }

    #[test]
    fn diff_and_merge() {
        let a = entry(1, "one\ntwo\nthree", 0);
        let b = entry(2, "one\nTWO\nthree\nfour", 0);
        let diff = diff_entries(&a, &b).unwrap();
        assert!(diff.contains(&DiffLine::Removed("two".into())));
        assert!(diff.contains(&DiffLine::Added("TWO".into())));
        assert!(diff.contains(&DiffLine::Added("four".into())));
        assert_eq!(
            merge_entries(&a, &b, MergeStrategy::UnionLines).unwrap(),
            "one\ntwo\nthree\nTWO\nfour"
        );
        assert_eq!(
            merge_entries(&a, &b, MergeStrategy::Interleave).unwrap(),
            "one\none\ntwo\nTWO\nthree\nthree\nfour"
        );
        let secret = entry(3, "ghp_1234567890abcdefghij", 0);
        assert!(diff_entries(&a, &secret).is_err());
        assert!(merge_entries(&a, &secret, MergeStrategy::UnionLines).is_err());
        let big = "x\n".repeat(MAX_DIFF_LINES + 1);
        assert!(diff_lines(&big, "x").is_err());
    }

    #[test]
    fn retention_plan_rules() {
        let now = 100 * 24 * 3600;
        let mut pinned_old = entry(2, "pinned old", 0);
        pinned_old.pinned = true;
        let mut frequent_old = entry(3, "frequent old", 0);
        frequent_old.copy_count = 10;
        let h = history(vec![
            entry(1, "old", 0),
            pinned_old,
            frequent_old,
            entry(4, "fresh", now),
            entry(5, "ghp_1234567890abcdefghij", now - 7200),
        ]);
        let plan = plan_retention(&h, RetentionRules::default(), now);
        let ids: Vec<u64> = plan.iter().map(|p| p.entry_id).collect();
        assert_eq!(ids, vec![1, 5]);
        assert_eq!(plan[1].reason, "sensitive-expired");
        // Byte budget.
        let rules = RetentionRules {
            max_age_secs: None,
            sensitive_max_age_secs: None,
            max_unpinned: None,
            max_unpinned_bytes: Some(5),
            frequent_copy_exemption: None,
        };
        let h = history(vec![entry(1, "aaaa", 0), entry(2, "bbbb", 10)]);
        let plan = plan_retention(&h, rules, 100);
        assert_eq!(plan.len(), 1);
        assert_eq!(plan[0].entry_id, 1);
    }

    #[test]
    fn sync_plan() {
        let h = history(vec![
            entry(1, "alpha", 10),
            entry(2, "beta", 20),
            entry(3, "ghp_1234567890abcdefghij", 30),
        ]);
        let (local, withheld) = sync_records(&h);
        assert_eq!(withheld, 1);
        assert_eq!(local.len(), 2);
        let mut remote = local.clone();
        remote[0].pinned = true; // metadata conflict on alpha
        remote.remove(1); // beta missing remotely
        remote.push(SyncRecord {
            fingerprint: 999,
            created_unix: 40,
            pinned: false,
            copy_count: 0,
            kind: EntryKind::Text,
            bytes: 5,
        });
        let actions = plan_sync(&local, &remote);
        assert!(actions.iter().any(|a| matches!(a, SyncAction::Pull(999))));
        assert!(actions.iter().any(|a| matches!(a, SyncAction::Push(_))));
        assert!(actions.iter().any(|a| matches!(
            a,
            SyncAction::MergeMetadata(r) if r.pinned
        )));
        let same = plan_sync(&local, &local);
        assert!(same.iter().all(|a| matches!(a, SyncAction::InSync(_))));
    }

    #[test]
    fn announcements_mask_sensitive() {
        let secret = entry(1, "ghp_1234567890abcdefghij", 0);
        let msg = announce(ClipboardOp::Copied, Some(&secret), 0);
        assert!(!msg.contains("ghp_"));
        assert!(msg.contains("masked"));
        let plain = entry(2, "hello", 0);
        assert!(announce(ClipboardOp::Pinned, Some(&plain), 0).contains("hello"));
        assert_eq!(
            announce(ClipboardOp::ClearedUnpinned, None, 1),
            "Cleared 1 unpinned entry"
        );
        assert_eq!(
            announce(ClipboardOp::ClearedSensitive, None, 3),
            "Cleared 3 sensitive entries"
        );
    }
}
