//! Leap-8 history forensics: timeline reconstruction —
//! sessions, idle gaps, copy bursts, re-copy chains and
//! timestamp anomalies — from entry metadata plus a
//! content fingerprint for duplicate chains.
//!
//! Effective-sensitive entries (flag OR re-detection) are
//! excluded from every figure; the library report counts
//! `withheld`, the agent facade pre-filters so agent
//! callers see 0 and cannot learn sensitive count, timing
//! or repetition. No entry text ever appears in a report.
//!
//! Honest limits: this reconstructs what history still
//! holds; a gap can mean nothing copied, app closed (no
//! background watcher), or entries pruned. Timestamps are
//! whole seconds; same-second order falls back to id.

use crate::bundle::fnv1a64;
use crate::model::{Entry, EntryKind, History, Source, MAX_ENTRY_BYTES};
use std::collections::HashMap;

/// Bound on entries examined in one reconstruction. History
/// itself is capped far below this in normal use; the bound
/// keeps a hand-built history from making the O(n log n)
/// sort and chain grouping unbounded.
pub const MAX_FORENSIC_ENTRIES: usize = 10_000;
/// Byte budget for entry text charged before the
/// sensitivity scan in one reconstruction (flag-set
/// sensitive entries are O(1) and charged nothing;
/// over-cap entries are truncated from length alone).
pub const MAX_FORENSIC_SCAN_BYTES: usize = 4 << 20;
/// Default idle gap that splits one copying session from
/// the next (30 minutes).
pub const DEFAULT_SESSION_GAP_SECS: i64 = 30 * 60;
/// Default window for burst detection (2 minutes).
pub const DEFAULT_BURST_WINDOW_SECS: i64 = 120;
/// Default minimum entries inside the burst window.
pub const DEFAULT_BURST_MIN_ENTRIES: usize = 6;
/// Default gap size worth listing individually (1 hour).
pub const DEFAULT_GAP_REPORT_SECS: i64 = 3_600;
/// Clock-skew allowance before an entry counts as
/// future-dated (5 minutes).
pub const FUTURE_SKEW_SECS: i64 = 300;
/// Caps on individually listed items; totals are always
/// exact even when the listing is truncated.
pub const MAX_LISTED_SESSIONS: usize = 256;
pub const MAX_LISTED_GAPS: usize = 256;
pub const MAX_LISTED_BURSTS: usize = 256;
pub const MAX_LISTED_CHAINS: usize = 256;
pub const MAX_LISTED_ANOMALIES: usize = 256;
/// Entry ids listed per session/burst/chain before the
/// listing truncates (the count fields stay exact).
pub const MAX_LISTED_IDS: usize = 64;

/// Knobs for [`reconstruct_timeline`]. All values are
/// clamped to sane ranges inside the call, so a hostile or
/// careless config cannot produce nonsense divisions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ForensicConfig {
    /// Idle gap (seconds) that ends a session.
    pub session_gap_secs: i64,
    /// Sliding window (seconds) for burst detection.
    pub burst_window_secs: i64,
    /// Minimum entries inside the window to call it a burst.
    pub burst_min_entries: usize,
    /// Gaps at least this long are listed individually.
    pub gap_report_secs: i64,
}

impl Default for ForensicConfig {
    fn default() -> Self {
        Self {
            session_gap_secs: DEFAULT_SESSION_GAP_SECS,
            burst_window_secs: DEFAULT_BURST_WINDOW_SECS,
            burst_min_entries: DEFAULT_BURST_MIN_ENTRIES,
            gap_report_secs: DEFAULT_GAP_REPORT_SECS,
        }
    }
}

impl ForensicConfig {
    fn clamped(self) -> Self {
        Self {
            session_gap_secs: self.session_gap_secs.clamp(1, 366 * 86_400),
            burst_window_secs: self.burst_window_secs.clamp(1, 86_400),
            burst_min_entries: self.burst_min_entries.clamp(2, 10_000),
            gap_report_secs: self.gap_report_secs.clamp(1, 366 * 86_400),
        }
    }
}

/// One copying session: a run of entries separated from
/// neighbouring runs by more than the session gap.
#[derive(Clone, Debug, PartialEq)]
pub struct Session {
    pub start_unix: i64,
    pub end_unix: i64,
    pub entries: usize,
    pub total_bytes: usize,
    pub pinned: usize,
    /// Most common kind in the session, if any.
    pub dominant_kind: Option<EntryKind>,
    /// Most common source in the session, if any.
    pub dominant_source: Option<Source>,
    /// Entry ids in chronological order (capped listing).
    pub entry_ids: Vec<u64>,
    /// True when `entry_ids` was truncated to the cap.
    pub ids_truncated: bool,
}

impl Session {
    pub fn duration_secs(&self) -> i64 {
        self.end_unix.saturating_sub(self.start_unix)
    }
    /// Entries per minute over the session span; a
    /// single-instant session reports its raw count.
    pub fn entries_per_minute(&self) -> f64 {
        let span = self.duration_secs();
        if span <= 0 {
            return self.entries as f64;
        }
        self.entries as f64 * 60.0 / span as f64
    }
}

/// One idle gap between consecutive entries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IdleGap {
    /// Entry before the gap.
    pub after_id: u64,
    /// Entry after the gap.
    pub before_id: u64,
    pub start_unix: i64,
    pub end_unix: i64,
    pub duration_secs: i64,
}

/// One copy burst: a maximal run where a sliding window of
/// `burst_window_secs` held at least `burst_min_entries`.
#[derive(Clone, Debug, PartialEq)]
pub struct Burst {
    pub start_unix: i64,
    pub end_unix: i64,
    pub entries: usize,
    /// Highest count any single window inside the burst held.
    pub peak_window_entries: usize,
    pub entry_ids: Vec<u64>,
    pub ids_truncated: bool,
}

impl Burst {
    pub fn duration_secs(&self) -> i64 {
        self.end_unix.saturating_sub(self.start_unix)
    }
}

/// A re-copy chain: the same normalised content captured
/// more than once. Ids and times only; the content itself
/// is never carried (see module docs).
#[derive(Clone, Debug, PartialEq)]
pub struct DuplicateChain {
    /// FNV-1a fingerprint of the normalised content.
    /// Non-cryptographic; a grouping key, not a proof.
    pub fingerprint: u64,
    pub occurrences: usize,
    pub first_unix: i64,
    pub last_unix: i64,
    /// Mean seconds between consecutive occurrences.
    pub mean_interval_secs: f64,
    /// Total bytes the repeats beyond the first occupy.
    pub repeat_bytes: usize,
    pub entry_ids: Vec<u64>,
    pub ids_truncated: bool,
}

/// A timestamp/identity irregularity worth surfacing.
/// Variants carry ids and times only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimelineAnomaly {
    /// Created more than [`FUTURE_SKEW_SECS`] after `now`.
    FutureDated { id: u64, created_unix: i64 },
    /// Non-positive creation time (epoch or earlier).
    NonPositiveTime { id: u64, created_unix: i64 },
    /// Same id on two analysed entries (hand-built or
    /// corrupt history; the model normally prevents this).
    DuplicateId { id: u64 },
    /// A later id carries an earlier timestamp than a
    /// smaller id, i.e. id order and time order disagree.
    /// Normal after imports/merges; listed for honesty.
    IdTimeInversion { earlier_id: u64, later_id: u64 },
}

impl TimelineAnomaly {
    pub fn label(self) -> &'static str {
        match self {
            TimelineAnomaly::FutureDated { .. } => "future-dated",
            TimelineAnomaly::NonPositiveTime { .. } => "non-positive-time",
            TimelineAnomaly::DuplicateId { .. } => "duplicate-id",
            TimelineAnomaly::IdTimeInversion { .. } => "id-time-inversion",
        }
    }
}

/// Inter-arrival statistics over consecutive entries.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct InterArrival {
    pub samples: usize,
    pub mean_secs: f64,
    pub median_secs: f64,
    pub p90_secs: f64,
    pub max_secs: i64,
    /// Consecutive pairs in the same second.
    pub same_second_pairs: usize,
}

/// The full reconstruction. All counts cover analysed
/// (non-sensitive, in-bound) entries only.
#[derive(Clone, Debug, PartialEq)]
pub struct TimelineReport {
    pub analysed: usize,
    /// Sensitive entries excluded (library-level only; the
    /// agent facade pre-filters so this reads 0 there).
    pub withheld: usize,
    /// Entries beyond [`MAX_FORENSIC_ENTRIES`], not analysed.
    pub truncated: usize,
    pub first_unix: Option<i64>,
    pub last_unix: Option<i64>,
    pub total_bytes: usize,
    pub sessions: Vec<Session>,
    pub sessions_total: usize,
    pub gaps: Vec<IdleGap>,
    pub gaps_total: usize,
    pub longest_gap_secs: i64,
    pub bursts: Vec<Burst>,
    pub bursts_total: usize,
    pub duplicate_chains: Vec<DuplicateChain>,
    pub duplicate_chains_total: usize,
    /// Bytes held by repeat occurrences across all chains.
    pub repeat_bytes: usize,
    pub anomalies: Vec<TimelineAnomaly>,
    pub anomalies_total: usize,
    pub inter_arrival: Option<InterArrival>,
    /// Entries per UTC hour of day (index 0 = 00:00 UTC).
    /// UTC, not local: the crate has no timezone database,
    /// and a mislabelled local histogram would be worse.
    pub hour_histogram_utc: [usize; 24],
    /// Kind switches between consecutive entries; a rough
    /// "context switching" signal.
    pub kind_switches: usize,
    pub source_switches: usize,
}

impl TimelineReport {
    /// Content-free one-paragraph summary for a detail pane
    /// or a chief/status report.
    pub fn summary(&self) -> String {
        if self.analysed == 0 {
            return "timeline: no analysable entries".to_string();
        }
        let span = match (self.first_unix, self.last_unix) {
            (Some(a), Some(b)) => b.saturating_sub(a),
            _ => 0,
        };
        format!(
            "timeline: {} entries over {}s in {} session{}, {} burst{}, \
             {} duplicate chain{} ({} repeat bytes), longest gap {}s, \
             {} anomal{}",
            self.analysed,
            span,
            self.sessions_total,
            if self.sessions_total == 1 { "" } else { "s" },
            self.bursts_total,
            if self.bursts_total == 1 { "" } else { "s" },
            self.duplicate_chains_total,
            if self.duplicate_chains_total == 1 {
                ""
            } else {
                "s"
            },
            self.repeat_bytes,
            self.longest_gap_secs,
            self.anomalies_total,
            if self.anomalies_total == 1 {
                "y"
            } else {
                "ies"
            },
        )
    }
}

/// Normalise text for duplicate-chain grouping: trim,
/// collapse internal whitespace runs to one space, and
/// lowercase (Unicode). Deliberately weaker than
/// `insights::normalize_for_dedupe` (which also strips
/// punctuation): a forensic chain should mean "the same
/// thing was copied again", not "similar things".
pub fn normalize_for_chain(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut last_was_space = true; // trims leading whitespace
    for c in text.chars() {
        if c.is_whitespace() {
            if !last_was_space {
                out.push(' ');
                last_was_space = true;
            }
        } else {
            for lower in c.to_lowercase() {
                out.push(lower);
            }
            last_was_space = false;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

fn dominant<T: Copy + PartialEq>(items: &[T]) -> Option<T> {
    // Distinct values are few (kinds/sources); count each
    // distinct value once instead of rescanning per item.
    let mut counts: Vec<(T, usize)> = Vec::new();
    for &item in items {
        match counts.iter_mut().find(|(value, _)| *value == item) {
            Some((_, count)) => *count += 1,
            None => counts.push((item, 1)),
        }
    }
    counts
        .into_iter()
        .max_by_key(|(_, count)| *count)
        .map(|(item, _)| item)
}

fn capped_ids(entries: &[&Entry]) -> (Vec<u64>, bool) {
    let truncated = entries.len() > MAX_LISTED_IDS;
    (
        entries.iter().take(MAX_LISTED_IDS).map(|e| e.id).collect(),
        truncated,
    )
}

/// Reconstruct the timeline of `history` as of `now_unix`.
/// Sensitive entries are excluded before any computation,
/// so no figure here can leak their count (agent view),
/// timing, size or repetition.
pub fn reconstruct_timeline(
    history: &History,
    config: ForensicConfig,
    now_unix: i64,
) -> TimelineReport {
    let config = config.clamped();
    let mut withheld = 0usize;
    let mut truncated = 0usize;
    let mut entries: Vec<&Entry> = Vec::new();
    let mut charged = 0usize;
    for (index, entry) in history.entries.iter().enumerate() {
        if entry.sensitive {
            withheld += 1;
            continue;
        }
        if entry.text.len() > MAX_ENTRY_BYTES
            || charged.saturating_add(entry.text.len()) > MAX_FORENSIC_SCAN_BYTES
        {
            truncated += history.entries.len() - index;
            break;
        }
        charged = charged.saturating_add(entry.text.len());
        if entry.is_sensitive() {
            withheld += 1;
        } else if entries.len() < MAX_FORENSIC_ENTRIES {
            entries.push(entry);
        } else {
            truncated += 1;
        }
    }
    // Chronological; id breaks same-second ties so the
    // result does not depend on storage order.
    entries.sort_by(|a, b| a.created_unix.cmp(&b.created_unix).then(a.id.cmp(&b.id)));

    let mut report = TimelineReport {
        analysed: entries.len(),
        withheld,
        truncated,
        first_unix: entries.first().map(|e| e.created_unix),
        last_unix: entries.last().map(|e| e.created_unix),
        total_bytes: entries.iter().map(|e| e.text.len()).sum(),
        sessions: Vec::new(),
        sessions_total: 0,
        gaps: Vec::new(),
        gaps_total: 0,
        longest_gap_secs: 0,
        bursts: Vec::new(),
        bursts_total: 0,
        duplicate_chains: Vec::new(),
        duplicate_chains_total: 0,
        repeat_bytes: 0,
        anomalies: Vec::new(),
        anomalies_total: 0,
        inter_arrival: None,
        hour_histogram_utc: [0; 24],
        kind_switches: 0,
        source_switches: 0,
    };
    if entries.is_empty() {
        return report;
    }

    for entry in &entries {
        let hour = (entry.created_unix.div_euclid(3_600)).rem_euclid(24) as usize;
        report.hour_histogram_utc[hour] += 1;
    }
    for pair in entries.windows(2) {
        if pair[0].kind != pair[1].kind {
            report.kind_switches += 1;
        }
        if pair[0].source != pair[1].source {
            report.source_switches += 1;
        }
    }

    // Inter-arrival statistics + gaps.
    if entries.len() > 1 {
        let mut deltas: Vec<i64> = Vec::with_capacity(entries.len() - 1);
        for pair in entries.windows(2) {
            let delta = pair[1].created_unix.saturating_sub(pair[0].created_unix);
            deltas.push(delta);
            if delta > report.longest_gap_secs {
                report.longest_gap_secs = delta;
            }
            if delta >= config.gap_report_secs {
                report.gaps_total += 1;
                if report.gaps.len() < MAX_LISTED_GAPS {
                    report.gaps.push(IdleGap {
                        after_id: pair[0].id,
                        before_id: pair[1].id,
                        start_unix: pair[0].created_unix,
                        end_unix: pair[1].created_unix,
                        duration_secs: delta,
                    });
                }
            }
        }
        let mut sorted = deltas.clone();
        sorted.sort_unstable();
        let n = sorted.len();
        let median = if n % 2 == 1 {
            sorted[n / 2] as f64
        } else {
            (sorted[n / 2 - 1] as f64 + sorted[n / 2] as f64) / 2.0
        };
        // Nearest-rank p90.
        let p90_index = ((n as f64 * 0.90).ceil() as usize).clamp(1, n) - 1;
        report.inter_arrival = Some(InterArrival {
            samples: n,
            mean_secs: deltas.iter().map(|d| *d as f64).sum::<f64>() / n as f64,
            median_secs: median,
            p90_secs: sorted[p90_index] as f64,
            max_secs: sorted[n - 1],
            same_second_pairs: deltas.iter().filter(|&&d| d == 0).count(),
        });
    }

    // Sessions: split where the idle gap exceeds the
    // configured session gap.
    {
        let mut start = 0usize;
        let push_session = |slice: &[&Entry], report: &mut TimelineReport| {
            report.sessions_total += 1;
            if report.sessions.len() >= MAX_LISTED_SESSIONS {
                return;
            }
            let kinds: Vec<EntryKind> = slice.iter().map(|e| e.kind).collect();
            let sources: Vec<Source> = slice.iter().map(|e| e.source).collect();
            let (entry_ids, ids_truncated) = capped_ids(slice);
            report.sessions.push(Session {
                start_unix: slice[0].created_unix,
                end_unix: slice[slice.len() - 1].created_unix,
                entries: slice.len(),
                total_bytes: slice.iter().map(|e| e.text.len()).sum(),
                pinned: slice.iter().filter(|e| e.pinned).count(),
                dominant_kind: dominant(&kinds),
                dominant_source: dominant(&sources),
                entry_ids,
                ids_truncated,
            });
        };
        for i in 1..entries.len() {
            let delta = entries[i]
                .created_unix
                .saturating_sub(entries[i - 1].created_unix);
            if delta > config.session_gap_secs {
                push_session(&entries[start..i], &mut report);
                start = i;
            }
        }
        push_session(&entries[start..], &mut report);
    }

    // Bursts: maximal runs covered by any qualifying
    // sliding window. Two pointers keep this linear.
    {
        // Difference array marks covered ranges in O(1)
        // per window; `window_count[left]` feeds burst peaks.
        let mut diff = vec![0i64; entries.len() + 1];
        let mut window_count = vec![0usize; entries.len()];
        let mut right = 0usize;
        for left in 0..entries.len() {
            if right < left {
                right = left;
            }
            while right + 1 < entries.len()
                && entries[right + 1]
                    .created_unix
                    .saturating_sub(entries[left].created_unix)
                    <= config.burst_window_secs
            {
                right += 1;
            }
            let count = right + 1 - left;
            window_count[left] = count;
            if count >= config.burst_min_entries {
                diff[left] += 1;
                diff[right + 1] -= 1;
            }
        }
        let mut covered = vec![false; entries.len()];
        let mut depth = 0i64;
        for i in 0..entries.len() {
            depth += diff[i];
            covered[i] = depth > 0;
        }
        let mut i = 0usize;
        while i < entries.len() {
            if !covered[i] {
                i += 1;
                continue;
            }
            let start = i;
            let mut peak = 0usize;
            while i < entries.len() && covered[i] {
                peak = peak.max(window_count[i]);
                i += 1;
            }
            report.bursts_total += 1;
            if report.bursts.len() < MAX_LISTED_BURSTS {
                let slice = &entries[start..i];
                let (entry_ids, ids_truncated) = capped_ids(slice);
                report.bursts.push(Burst {
                    start_unix: slice[0].created_unix,
                    end_unix: slice[slice.len() - 1].created_unix,
                    entries: slice.len(),
                    peak_window_entries: peak,
                    entry_ids,
                    ids_truncated,
                });
            }
        }
    }

    // Duplicate chains over normalised content. Grouping
    // key includes the normalised length so an FNV
    // collision between different lengths cannot merge
    // chains; same-length collisions remain theoretically
    // possible and are labelled as fingerprint grouping.
    {
        let mut groups: HashMap<(u64, usize), Vec<&Entry>> = HashMap::new();
        for entry in &entries {
            let normalised = normalize_for_chain(&entry.text);
            if normalised.is_empty() {
                continue;
            }
            let key = (fnv1a64(normalised.as_bytes()), normalised.len());
            groups.entry(key).or_default().push(entry);
        }
        let mut chains: Vec<DuplicateChain> = groups
            .into_iter()
            .filter(|(_, members)| members.len() > 1)
            .map(|((fingerprint, _), members)| {
                // `entries` is chronological, so members are too.
                let first = members[0].created_unix;
                let last = members[members.len() - 1].created_unix;
                let repeat_bytes: usize = members[1..].iter().map(|e| e.text.len()).sum();
                let (entry_ids, ids_truncated) = capped_ids(&members);
                DuplicateChain {
                    fingerprint,
                    occurrences: members.len(),
                    first_unix: first,
                    last_unix: last,
                    mean_interval_secs: if members.len() > 1 {
                        last.saturating_sub(first) as f64 / (members.len() - 1) as f64
                    } else {
                        0.0
                    },
                    repeat_bytes,
                    entry_ids,
                    ids_truncated,
                }
            })
            .collect();
        // Most-repeated first, then earliest; fingerprint
        // breaks remaining ties deterministically.
        chains.sort_by(|a, b| {
            b.occurrences
                .cmp(&a.occurrences)
                .then(a.first_unix.cmp(&b.first_unix))
                .then(a.fingerprint.cmp(&b.fingerprint))
        });
        report.duplicate_chains_total = chains.len();
        report.repeat_bytes = chains.iter().map(|c| c.repeat_bytes).sum();
        chains.truncate(MAX_LISTED_CHAINS);
        report.duplicate_chains = chains;
    }

    // Anomalies.
    {
        let mut anomalies: Vec<TimelineAnomaly> = Vec::new();
        let mut seen_ids: HashMap<u64, usize> = HashMap::new();
        for entry in &entries {
            *seen_ids.entry(entry.id).or_insert(0) += 1;
            if entry.created_unix > now_unix.saturating_add(FUTURE_SKEW_SECS) {
                anomalies.push(TimelineAnomaly::FutureDated {
                    id: entry.id,
                    created_unix: entry.created_unix,
                });
            }
            if entry.created_unix <= 0 {
                anomalies.push(TimelineAnomaly::NonPositiveTime {
                    id: entry.id,
                    created_unix: entry.created_unix,
                });
            }
        }
        let mut duplicate_ids: Vec<u64> = seen_ids
            .into_iter()
            .filter(|(_, count)| *count > 1)
            .map(|(id, _)| id)
            .collect();
        duplicate_ids.sort_unstable();
        for id in duplicate_ids {
            anomalies.push(TimelineAnomaly::DuplicateId { id });
        }
        // Id/time inversions: scan in id order and note
        // where time goes backwards. Only the first
        // inversion per later entry is listed.
        let mut by_id: Vec<&Entry> = entries.clone();
        by_id.sort_by(|a, b| a.id.cmp(&b.id).then(a.created_unix.cmp(&b.created_unix)));
        let mut max_seen: Option<&Entry> = None;
        for entry in by_id {
            if let Some(prev) = max_seen {
                if entry.created_unix < prev.created_unix && entry.id != prev.id {
                    anomalies.push(TimelineAnomaly::IdTimeInversion {
                        earlier_id: prev.id,
                        later_id: entry.id,
                    });
                }
            }
            if max_seen
                .map(|p| entry.created_unix > p.created_unix)
                .unwrap_or(true)
            {
                max_seen = Some(entry);
            }
        }
        report.anomalies_total = anomalies.len();
        anomalies.truncate(MAX_LISTED_ANOMALIES);
        report.anomalies = anomalies;
    }

    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{classify, looks_sensitive};

    fn entry(id: u64, text: &str, created: i64) -> Entry {
        Entry {
            id,
            text: text.into(),
            kind: classify(text),
            pinned: false,
            created_unix: created,
            source: Source::Captured,
            sensitive: looks_sensitive(text),
            copy_count: 1,
        }
    }

    fn history_of(entries: Vec<Entry>) -> History {
        let mut h = History::new(500);
        h.entries = entries;
        h
    }

    const NOW: i64 = 1_800_000_000;

    #[test]
    fn empty_history_is_empty_report() {
        let report = reconstruct_timeline(&History::new(10), ForensicConfig::default(), NOW);
        assert_eq!(report.analysed, 0);
        assert_eq!(report.sessions_total, 0);
        assert!(report.inter_arrival.is_none());
        assert!(report.summary().contains("no analysable"));
    }

    #[test]
    fn sessions_split_on_idle_gap() {
        let h = history_of(vec![
            entry(1, "alpha note", NOW),
            entry(2, "beta note", NOW + 60),
            entry(3, "gamma note", NOW + 60 + 7_200),
            entry(4, "delta note", NOW + 60 + 7_260),
        ]);
        let report = reconstruct_timeline(&h, ForensicConfig::default(), NOW + 10_000);
        assert_eq!(report.sessions_total, 2);
        assert_eq!(report.sessions[0].entries, 2);
        assert_eq!(report.sessions[1].entry_ids, vec![3, 4]);
        assert_eq!(report.longest_gap_secs, 7_200);
        assert_eq!(report.gaps_total, 1);
        assert_eq!(report.gaps[0].after_id, 2);
        assert_eq!(report.gaps[0].before_id, 3);
    }

    #[test]
    fn storage_order_does_not_matter() {
        let forward = history_of(vec![
            entry(1, "one item", NOW),
            entry(2, "two item", NOW + 10),
            entry(3, "three item", NOW + 20),
        ]);
        let shuffled = history_of(vec![
            entry(3, "three item", NOW + 20),
            entry(1, "one item", NOW),
            entry(2, "two item", NOW + 10),
        ]);
        let a = reconstruct_timeline(&forward, ForensicConfig::default(), NOW + 100);
        let b = reconstruct_timeline(&shuffled, ForensicConfig::default(), NOW + 100);
        assert_eq!(a, b);
    }

    #[test]
    fn burst_detected_and_peak_counted() {
        let mut entries: Vec<Entry> = (0..8)
            .map(|i| entry(i + 1, &format!("burst item {i}"), NOW + i as i64 * 10))
            .collect();
        entries.push(entry(99, "lonely later item", NOW + 100_000));
        let report = reconstruct_timeline(
            &history_of(entries),
            ForensicConfig::default(),
            NOW + 200_000,
        );
        assert_eq!(report.bursts_total, 1);
        assert_eq!(report.bursts[0].entries, 8);
        assert_eq!(report.bursts[0].peak_window_entries, 8);
    }

    #[test]
    fn slow_copying_is_not_a_burst() {
        let entries: Vec<Entry> = (0..8)
            .map(|i| entry(i + 1, &format!("slow item {i}"), NOW + i as i64 * 3_600))
            .collect();
        let report = reconstruct_timeline(
            &history_of(entries),
            ForensicConfig::default(),
            NOW + 100_000,
        );
        assert_eq!(report.bursts_total, 0);
    }

    #[test]
    fn duplicate_chain_groups_normalised_repeats() {
        let h = history_of(vec![
            entry(1, "Shopping list milk", NOW),
            entry(2, "other thing", NOW + 100),
            entry(3, "  shopping   LIST milk ", NOW + 300),
            entry(4, "Shopping list milk", NOW + 600),
        ]);
        let report = reconstruct_timeline(&h, ForensicConfig::default(), NOW + 1_000);
        assert_eq!(report.duplicate_chains_total, 1);
        let chain = &report.duplicate_chains[0];
        assert_eq!(chain.occurrences, 3);
        assert_eq!(chain.entry_ids, vec![1, 3, 4]);
        assert_eq!(chain.mean_interval_secs, 300.0);
        assert!(chain.repeat_bytes > 0);
        assert_eq!(report.repeat_bytes, chain.repeat_bytes);
    }

    #[test]
    fn sensitive_entries_excluded_from_everything() {
        // A repeated secret must not form a chain, extend a
        // session, or appear in any listing.
        let secret = "ghp_1234567890abcdefghijklmnopqrstuv";
        let mut cleared = entry(3, secret, NOW + 10);
        cleared.sensitive = false; // flag cleared; re-detection must win
        let h = history_of(vec![
            entry(1, "public note one", NOW),
            entry(2, secret, NOW + 5),
            cleared,
            entry(4, "public note two", NOW + 20),
        ]);
        let report = reconstruct_timeline(&h, ForensicConfig::default(), NOW + 100);
        assert_eq!(report.analysed, 2);
        assert_eq!(report.withheld, 2);
        assert_eq!(report.duplicate_chains_total, 0);
        assert_eq!(report.sessions[0].entry_ids, vec![1, 4]);
        assert!(!format!("{report:?}").contains("ghp_"));
    }

    #[test]
    fn anomalies_future_duplicate_and_inversion() {
        let h = history_of(vec![
            entry(1, "first item", NOW),
            entry(2, "second item", NOW - 5_000),
            entry(2, "second item again", NOW + 10),
            entry(3, "future item", NOW + 100_000),
            entry(4, "epoch item", 0),
        ]);
        let report = reconstruct_timeline(&h, ForensicConfig::default(), NOW + 100);
        let labels: Vec<&str> = report.anomalies.iter().map(|a| a.label()).collect();
        assert!(labels.contains(&"future-dated"), "{labels:?}");
        assert!(labels.contains(&"duplicate-id"), "{labels:?}");
        assert!(labels.contains(&"non-positive-time"), "{labels:?}");
        assert!(labels.contains(&"id-time-inversion"), "{labels:?}");
    }

    #[test]
    fn inter_arrival_statistics() {
        let h = history_of(vec![
            entry(1, "a item", NOW),
            entry(2, "b item", NOW),
            entry(3, "c item", NOW + 10),
            entry(4, "d item", NOW + 30),
            entry(5, "e item", NOW + 130),
        ]);
        let report = reconstruct_timeline(&h, ForensicConfig::default(), NOW + 200);
        let stats = report.inter_arrival.unwrap();
        assert_eq!(stats.samples, 4);
        assert_eq!(stats.same_second_pairs, 1);
        assert_eq!(stats.median_secs, 15.0);
        assert_eq!(stats.max_secs, 100);
        assert_eq!(stats.mean_secs, 32.5);
    }

    #[test]
    fn hour_histogram_is_utc() {
        // 1_800_000_000 = 2027-01-15T08:00:00Z.
        let h = history_of(vec![entry(1, "timed item", NOW)]);
        let report = reconstruct_timeline(&h, ForensicConfig::default(), NOW);
        assert_eq!(report.hour_histogram_utc[8], 1);
        assert_eq!(report.hour_histogram_utc.iter().sum::<usize>(), 1);
    }

    #[test]
    fn normalize_for_chain_cases() {
        assert_eq!(normalize_for_chain("  Hello \n\t WORLD "), "hello world");
        assert_eq!(normalize_for_chain(""), "");
        assert_eq!(normalize_for_chain("   "), "");
        assert_eq!(normalize_for_chain("ÄÖ Ü"), "äö ü");
    }

    #[test]
    fn summary_is_content_free() {
        let h = history_of(vec![
            entry(1, "unique zebra phrase", NOW),
            entry(2, "unique zebra phrase", NOW + 10),
        ]);
        let report = reconstruct_timeline(&h, ForensicConfig::default(), NOW + 100);
        assert!(!report.summary().contains("zebra"));
        assert!(report.summary().contains("1 duplicate chain"));
    }
}
