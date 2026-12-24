//! Notes content near-duplicate detection + merge plan/apply.
//!
//! Leap-34 health only groups duplicate *titles*; two notes with
//! different titles and (nearly) identical bodies were invisible.
//! This module adds the missing content layer:
//!
//! - exact groups: identical normalised token streams (verified by
//!   token equality, never by hash alone);
//! - near pairs: word-3-gram shingle Jaccard + containment, found
//!   through an inverted shingle index (no O(n^2) all-pairs scan);
//! - clusters: union-find over exact + near links;
//! - a merge plan per cluster (survivor choice with reasons, tag /
//!   attachment / reminder union, notebook conflict flag, lines
//!   unique to the merged notes) and a confirmed apply that folds
//!   the union into the survivor and *trashes* the merged notes.
//!   Nothing is ever deleted, trashed notes are never scanned or
//!   merged, and apply refuses unconfirmed or stale plans.
//!
//! Honesty: similarity is a deterministic shingle heuristic over a
//! bounded token prefix of each note (truncation is counted and
//! reported, not hidden); it is not semantic duplicate detection.

use crate::model::{Attachment, Id, Reminder, Store};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

pub const MAX_DEDUP_NOTES: usize = 2_000;
pub const MAX_TOKENS_PER_NOTE: usize = 4_096;
pub const MAX_TOKEN_CHARS: usize = 64;
pub const SHINGLE_WORDS: usize = 3;
/// A shingle present in more notes than this is boilerplate; it is
/// skipped for candidate generation and counted, so a corpus of
/// near-identical templates cannot blow up the pair map.
pub const MAX_SHINGLE_POSTINGS: usize = 64;
pub const MAX_PAIRS: usize = 500;
pub const MAX_CLUSTERS: usize = 200;
pub const MAX_UNIQUE_LINES: usize = 200;
pub const MAX_UNIQUE_LINE_CHARS: usize = 512;
pub const DEFAULT_THRESHOLD_MILLI: u32 = 700;

/// Normalised tokens: lowercase alphanumeric runs (Unicode-aware),
/// each capped at [`MAX_TOKEN_CHARS`] chars, at most
/// [`MAX_TOKENS_PER_NOTE`] tokens. Second value: input had more
/// tokens than the cap (truncated).
pub fn normalize_tokens(text: &str) -> (Vec<String>, bool) {
    let mut tokens: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut truncated = false;
    let flush = |cur: &mut String, tokens: &mut Vec<String>| -> bool {
        if cur.is_empty() {
            return false;
        }
        if tokens.len() >= MAX_TOKENS_PER_NOTE {
            cur.clear();
            return true;
        }
        tokens.push(std::mem::take(cur));
        false
    };
    for ch in text.chars() {
        if ch.is_alphanumeric() {
            if cur.chars().count() < MAX_TOKEN_CHARS {
                cur.extend(ch.to_lowercase());
            }
        } else if flush(&mut cur, &mut tokens) {
            truncated = true;
            break;
        }
    }
    if !truncated && flush(&mut cur, &mut tokens) {
        truncated = true;
    }
    (tokens, truncated)
}

fn fnv1a(parts: &[&str]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for part in parts {
        for &b in part.as_bytes() {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
        h ^= 0xff;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

fn shingles(tokens: &[String]) -> HashSet<u64> {
    if tokens.is_empty() {
        return HashSet::new();
    }
    if tokens.len() < SHINGLE_WORDS {
        let refs: Vec<&str> = tokens.iter().map(String::as_str).collect();
        return HashSet::from([fnv1a(&refs)]);
    }
    tokens
        .windows(SHINGLE_WORDS)
        .map(|w| fnv1a(&[&w[0], &w[1], &w[2]]))
        .collect()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NearPair {
    pub a: Id,
    pub b: Id,
    /// |A∩B| / |A∪B| over shingle sets, per mille.
    pub jaccard_milli: u32,
    /// |A∩B| / min(|A|,|B|), per mille: 1000 when the smaller
    /// note's shingles are wholly contained in the larger.
    pub containment_milli: u32,
    pub shared_shingles: usize,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DedupReport {
    pub scanned: usize,
    pub skipped_trashed: usize,
    pub skipped_empty: usize,
    /// Notes whose token stream hit the cap; similarity for these
    /// covers the bounded prefix only.
    pub truncated_notes: usize,
    /// Boilerplate shingles skipped during candidate generation.
    pub skipped_common_shingles: usize,
    pub exact_groups: Vec<Vec<Id>>,
    pub pairs: Vec<NearPair>,
    pub pairs_truncated: bool,
    pub clusters: Vec<Vec<Id>>,
    pub clusters_truncated: bool,
}

impl DedupReport {
    pub fn summary(&self) -> String {
        format!(
            "{} live note(s) scanned: {} exact group(s), {} near pair(s), {} cluster(s) ({} trashed, {} empty skipped, {} truncated)",
            self.scanned,
            self.exact_groups.len(),
            self.pairs.len(),
            self.clusters.len(),
            self.skipped_trashed,
            self.skipped_empty,
            self.truncated_notes
        )
    }
}

/// Scan live notes for exact and near content duplicates.
/// `threshold_milli` is the minimum shingle Jaccard (1..=1000);
/// exact groups are always reported regardless of threshold.
pub fn find_duplicates(store: &Store, threshold_milli: u32) -> Result<DedupReport, String> {
    if !(1..=1000).contains(&threshold_milli) {
        return Err(format!(
            "threshold {threshold_milli} per mille out of range 1..=1000"
        ));
    }
    let mut report = DedupReport::default();
    // (id, tokens, shingle set) for scanned notes, in store order.
    let mut scanned: Vec<(Id, Vec<String>, HashSet<u64>)> = Vec::new();
    for note in &store.notes {
        if note.trashed {
            report.skipped_trashed += 1;
            continue;
        }
        if scanned.len() >= MAX_DEDUP_NOTES {
            break;
        }
        let (tokens, truncated) = normalize_tokens(&note.body);
        if tokens.is_empty() {
            report.skipped_empty += 1;
            continue;
        }
        if truncated {
            report.truncated_notes += 1;
        }
        let sh = shingles(&tokens);
        scanned.push((note.id, tokens, sh));
    }
    report.scanned = scanned.len();

    // Exact groups: bucket by (fingerprint, token count), then
    // split buckets by real token equality.
    let mut buckets: BTreeMap<(u64, usize), Vec<usize>> = BTreeMap::new();
    for (i, (_, tokens, _)) in scanned.iter().enumerate() {
        let refs: Vec<&str> = tokens.iter().map(String::as_str).collect();
        buckets
            .entry((fnv1a(&refs), tokens.len()))
            .or_default()
            .push(i);
    }
    let mut exact_links: Vec<(usize, usize)> = Vec::new();
    for idxs in buckets.values().filter(|v| v.len() > 1) {
        let mut groups: Vec<Vec<usize>> = Vec::new();
        for &i in idxs {
            match groups.iter_mut().find(|g| scanned[g[0]].1 == scanned[i].1) {
                Some(g) => g.push(i),
                None => groups.push(vec![i]),
            }
        }
        for g in groups.into_iter().filter(|g| g.len() > 1) {
            for w in g.windows(2) {
                exact_links.push((w[0], w[1]));
            }
            let mut ids: Vec<Id> = g.iter().map(|&i| scanned[i].0).collect();
            ids.sort_unstable();
            report.exact_groups.push(ids);
        }
    }
    report.exact_groups.sort();

    // Near pairs via inverted shingle index.
    let mut postings: HashMap<u64, Vec<usize>> = HashMap::new();
    for (i, (_, _, sh)) in scanned.iter().enumerate() {
        for &s in sh {
            postings.entry(s).or_default().push(i);
        }
    }
    let mut shared: BTreeMap<(usize, usize), usize> = BTreeMap::new();
    for idxs in postings.values() {
        if idxs.len() > MAX_SHINGLE_POSTINGS {
            report.skipped_common_shingles += 1;
            continue;
        }
        for x in 0..idxs.len() {
            for y in (x + 1)..idxs.len() {
                *shared.entry((idxs[x], idxs[y])).or_insert(0) += 1;
            }
        }
    }
    let mut pairs: Vec<NearPair> = Vec::new();
    let mut near_links: Vec<(usize, usize)> = Vec::new();
    for ((i, j), inter) in shared {
        let (a, b) = (scanned[i].2.len(), scanned[j].2.len());
        let union = a + b - inter;
        if union == 0 {
            continue;
        }
        let jaccard = (inter * 1000 / union) as u32;
        if jaccard < threshold_milli {
            continue;
        }
        let containment = (inter * 1000 / a.min(b).max(1)) as u32;
        let (lo, hi) = if scanned[i].0 <= scanned[j].0 {
            (scanned[i].0, scanned[j].0)
        } else {
            (scanned[j].0, scanned[i].0)
        };
        pairs.push(NearPair {
            a: lo,
            b: hi,
            jaccard_milli: jaccard,
            containment_milli: containment,
            shared_shingles: inter,
        });
        near_links.push((i, j));
    }
    pairs.sort_by(|x, y| {
        y.jaccard_milli
            .cmp(&x.jaccard_milli)
            .then((x.a, x.b).cmp(&(y.a, y.b)))
    });
    if pairs.len() > MAX_PAIRS {
        pairs.truncate(MAX_PAIRS);
        report.pairs_truncated = true;
    }
    report.pairs = pairs;

    // Clusters: union-find over exact + near links.
    let mut parent: Vec<usize> = (0..scanned.len()).collect();
    fn find(parent: &mut [usize], mut x: usize) -> usize {
        while parent[x] != x {
            parent[x] = parent[parent[x]];
            x = parent[x];
        }
        x
    }
    for (i, j) in exact_links.iter().chain(near_links.iter()) {
        let (ri, rj) = (find(&mut parent, *i), find(&mut parent, *j));
        if ri != rj {
            parent[ri.max(rj)] = ri.min(rj);
        }
    }
    let mut by_root: BTreeMap<usize, Vec<Id>> = BTreeMap::new();
    for i in 0..scanned.len() {
        let r = find(&mut parent, i);
        by_root.entry(r).or_default().push(scanned[i].0);
    }
    let mut clusters: Vec<Vec<Id>> = by_root
        .into_values()
        .filter(|g| g.len() > 1)
        .map(|mut g| {
            g.sort_unstable();
            g
        })
        .collect();
    clusters.sort();
    if clusters.len() > MAX_CLUSTERS {
        clusters.truncate(MAX_CLUSTERS);
        report.clusters_truncated = true;
    }
    report.clusters = clusters;
    Ok(report)
}

#[derive(Clone, Debug, PartialEq)]
pub struct MergePlan {
    pub survivor: Id,
    pub merged: Vec<Id>,
    pub survivor_reasons: Vec<&'static str>,
    pub tags_union: Vec<String>,
    pub pinned: bool,
    /// True only when every note in the cluster is archived.
    pub archived: bool,
    pub notebook_id: Option<Id>,
    /// Cluster spans more than one notebook; survivor's (or the
    /// first filed) notebook wins and the conflict is named.
    pub notebook_conflict: bool,
    /// Earliest not-done reminder in the cluster, if any.
    pub reminder: Option<Reminder>,
    pub attachments_to_add: Vec<Attachment>,
    /// Non-empty lines present in merged notes but not the
    /// survivor, bounded; appended to the survivor on apply.
    pub unique_lines: Vec<String>,
    pub unique_lines_truncated: bool,
}

fn attachment_key(a: &Attachment) -> String {
    match &a.sha256_hex {
        Some(h) if !h.is_empty() => format!("sha:{h}"),
        _ => format!("name:{}:{}", a.file_name.to_lowercase(), a.size_bytes),
    }
}

/// Plan merging one cluster (ids from [`DedupReport::clusters`]).
/// Survivor: pinned first, then most body tokens, then most
/// recently updated, then lowest id — deterministic.
pub fn plan_merge(store: &Store, cluster: &[Id]) -> Result<MergePlan, String> {
    let mut ids: Vec<Id> = cluster.to_vec();
    ids.sort_unstable();
    ids.dedup();
    if ids.len() < 2 {
        return Err("merge cluster needs at least two distinct notes".into());
    }
    let mut notes = Vec::with_capacity(ids.len());
    for id in &ids {
        let note = store
            .note(*id)
            .ok_or_else(|| format!("note {id} not found"))?;
        if note.trashed {
            return Err(format!("note {id} is trashed; refusing to merge"));
        }
        notes.push(note);
    }
    let token_counts: Vec<usize> = notes
        .iter()
        .map(|n| normalize_tokens(&n.body).0.len())
        .collect();
    let mut best = 0usize;
    for i in 1..notes.len() {
        let (n, b) = (notes[i], notes[best]);
        let better = (
            n.pinned,
            token_counts[i],
            n.updated_at,
            std::cmp::Reverse(n.id),
        ) > (
            b.pinned,
            token_counts[best],
            b.updated_at,
            std::cmp::Reverse(b.id),
        );
        if better {
            best = i;
        }
    }
    let survivor = notes[best];
    let mut reasons: Vec<&'static str> = Vec::new();
    if survivor.pinned && notes.iter().filter(|n| n.pinned).count() == 1 {
        reasons.push("only pinned note");
    }
    if token_counts[best] == *token_counts.iter().max().unwrap_or(&0)
        && token_counts
            .iter()
            .filter(|&&c| c == token_counts[best])
            .count()
            == 1
    {
        reasons.push("longest body");
    }
    if survivor.updated_at == notes.iter().map(|n| n.updated_at).max().unwrap_or(0)
        && notes
            .iter()
            .filter(|n| n.updated_at == survivor.updated_at)
            .count()
            == 1
    {
        reasons.push("most recently updated");
    }
    if reasons.is_empty() {
        reasons.push("deterministic tie-break (lowest id)");
    }

    let mut tags: BTreeSet<String> = BTreeSet::new();
    for n in &notes {
        tags.extend(n.tags.iter().cloned());
    }
    let notebooks: BTreeSet<Id> = notes.iter().filter_map(|n| n.notebook_id).collect();
    let notebook_id = survivor
        .notebook_id
        .or_else(|| notes.iter().find_map(|n| n.notebook_id));
    let reminder = notes
        .iter()
        .filter_map(|n| n.reminder.clone())
        .filter(|r| !r.done)
        .min_by_key(|r| r.at);
    let have: HashSet<String> = survivor.attachments.iter().map(attachment_key).collect();
    let mut seen = have;
    let mut attachments_to_add: Vec<Attachment> = Vec::new();
    for n in &notes {
        if n.id == survivor.id {
            continue;
        }
        for a in &n.attachments {
            if seen.insert(attachment_key(a)) {
                attachments_to_add.push(a.clone());
            }
        }
    }
    let survivor_lines: HashSet<&str> = survivor
        .body
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    let mut unique_lines: Vec<String> = Vec::new();
    let mut unique_seen: HashSet<String> = HashSet::new();
    let mut unique_lines_truncated = false;
    'outer: for n in &notes {
        if n.id == survivor.id {
            continue;
        }
        for line in n.body.lines() {
            let line = line.trim();
            if line.is_empty() || survivor_lines.contains(line) {
                continue;
            }
            if unique_lines.len() >= MAX_UNIQUE_LINES {
                unique_lines_truncated = true;
                break 'outer;
            }
            let capped: String = line.chars().take(MAX_UNIQUE_LINE_CHARS).collect();
            if unique_seen.insert(capped.clone()) {
                unique_lines.push(capped);
            }
        }
    }
    Ok(MergePlan {
        survivor: survivor.id,
        merged: ids.into_iter().filter(|&id| id != survivor.id).collect(),
        survivor_reasons: reasons,
        tags_union: tags.into_iter().collect(),
        pinned: notes.iter().any(|n| n.pinned),
        archived: notes.iter().all(|n| n.archived),
        notebook_id,
        notebook_conflict: notebooks.len() > 1,
        reminder,
        attachments_to_add,
        unique_lines,
        unique_lines_truncated,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MergeReport {
    pub survivor: Id,
    pub trashed: Vec<Id>,
    pub tags_added: usize,
    pub attachments_added: usize,
    pub lines_appended: usize,
}

/// Apply a merge plan. Requires explicit confirmation; refuses
/// stale plans (survivor/merged missing or already trashed).
/// Merged notes are trashed (recoverable), never deleted.
pub fn apply_merge(
    store: &mut Store,
    plan: &MergePlan,
    confirmed: bool,
    now: i64,
) -> Result<MergeReport, String> {
    if !confirmed {
        return Err("merge requires confirmation".into());
    }
    for id in std::iter::once(&plan.survivor).chain(plan.merged.iter()) {
        match store.note(*id) {
            None => return Err(format!("note {id} not found; plan is stale")),
            Some(n) if n.trashed => {
                return Err(format!("note {id} already trashed; plan is stale"))
            }
            Some(_) => {}
        }
    }
    let (tags_added, attachments_added, lines_appended) = {
        let s = store
            .note_mut(plan.survivor)
            .ok_or("survivor vanished during merge")?;
        let before_tags = s.tags.len();
        s.tags = plan.tags_union.clone();
        s.pinned = plan.pinned;
        s.archived = plan.archived;
        s.notebook_id = plan.notebook_id;
        if plan.reminder.is_some() {
            s.reminder = plan.reminder.clone();
        }
        let attachments_added = plan.attachments_to_add.len();
        s.attachments
            .extend(plan.attachments_to_add.iter().cloned());
        let lines_appended = plan.unique_lines.len();
        if lines_appended > 0 {
            if !s.body.ends_with('\n') {
                s.body.push('\n');
            }
            s.body.push_str("\n## Merged from duplicate notes\n\n");
            for line in &plan.unique_lines {
                s.body.push_str(line);
                s.body.push('\n');
            }
        }
        s.updated_at = now;
        (
            s.tags.len().saturating_sub(before_tags),
            attachments_added,
            lines_appended,
        )
    };
    let mut trashed = Vec::with_capacity(plan.merged.len());
    for id in &plan.merged {
        if let Some(n) = store.note_mut(*id) {
            n.trashed = true;
            n.pinned = false;
            n.updated_at = now;
            trashed.push(*id);
        }
    }
    Ok(MergeReport {
        survivor: plan.survivor,
        trashed,
        tags_added,
        attachments_added,
        lines_appended,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Note;

    fn note(id: Id, title: &str, body: &str) -> Note {
        Note {
            id,
            title: title.into(),
            body: body.into(),
            notebook_id: None,
            tags: Vec::new(),
            pinned: false,
            archived: false,
            trashed: false,
            created_at: 100,
            updated_at: 100,
            attachments: Vec::new(),
            reminder: None,
        }
    }

    fn store(notes: Vec<Note>) -> Store {
        let next = notes.iter().map(|n| n.id).max().unwrap_or(0) + 1;
        Store {
            notebooks: Vec::new(),
            notes,
            revisions: Vec::new(),
            next_id: next,
        }
    }

    const BODY: &str =
        "the quick brown fox jumps over the lazy dog near the river bank every morning";

    #[test]
    fn exact_groups_ignore_case_and_punctuation() {
        let s = store(vec![
            note(1, "A", BODY),
            note(
                2,
                "B",
                "The Quick, brown FOX! jumps over the lazy dog near the river bank every morning.",
            ),
            note(
                3,
                "C",
                "completely different content about cooking rice and beans",
            ),
        ]);
        let r = find_duplicates(&s, DEFAULT_THRESHOLD_MILLI).unwrap();
        assert_eq!(r.exact_groups, vec![vec![1, 2]]);
        assert_eq!(r.clusters, vec![vec![1, 2]]);
        assert_eq!(r.scanned, 3);
    }

    #[test]
    fn near_pair_and_containment() {
        let longer =
            format!("{BODY} and then walks home slowly through the quiet village streets at dusk");
        let s = store(vec![note(1, "A", BODY), note(2, "B", &longer)]);
        let r = find_duplicates(&s, 300).unwrap();
        assert_eq!(r.pairs.len(), 1);
        assert_eq!(r.pairs[0].containment_milli, 1000);
        assert!(r.pairs[0].jaccard_milli >= 300);
        // A strict threshold drops the pair but exact logic is apart.
        let strict = find_duplicates(&s, 1000).unwrap();
        assert!(strict.pairs.is_empty() && strict.clusters.is_empty());
    }

    #[test]
    fn threshold_validation_and_empty_trashed_skips() {
        let mut trashed = note(2, "T", BODY);
        trashed.trashed = true;
        let s = store(vec![note(1, "A", BODY), trashed, note(3, "E", "  !!!  ")]);
        assert!(find_duplicates(&s, 0).is_err());
        assert!(find_duplicates(&s, 1001).is_err());
        let r = find_duplicates(&s, 700).unwrap();
        assert_eq!((r.scanned, r.skipped_trashed, r.skipped_empty), (1, 1, 1));
        assert!(r.clusters.is_empty());
    }

    #[test]
    fn short_notes_and_unicode_tokens() {
        let s = store(vec![
            note(1, "A", "café Über"),
            note(2, "B", "CAFÉ über"),
            note(3, "C", "café under"),
        ]);
        let r = find_duplicates(&s, 700).unwrap();
        assert_eq!(r.exact_groups, vec![vec![1, 2]]);
        let (tokens, truncated) = normalize_tokens(&"word ".repeat(MAX_TOKENS_PER_NOTE + 5));
        assert_eq!(tokens.len(), MAX_TOKENS_PER_NOTE);
        assert!(truncated);
        let (long, _) = normalize_tokens(&"x".repeat(500));
        assert_eq!(long[0].chars().count(), MAX_TOKEN_CHARS);
    }

    #[test]
    fn boilerplate_shingles_do_not_explode_pairs() {
        // 80 notes sharing one boilerplate sentence plus unique tails:
        // shared shingles exceed the posting cap and are skipped.
        let notes: Vec<Note> = (1..=80)
            .map(|i| {
                note(
                    i,
                    "T",
                    &format!("{BODY} unique{i} tail{i} words{i} here{i} now{i}"),
                )
            })
            .collect();
        let r = find_duplicates(&store(notes), 700).unwrap();
        assert!(r.skipped_common_shingles > 0);
        assert!(r.pairs.len() <= MAX_PAIRS);
    }

    #[test]
    fn plan_and_apply_merge_unions_and_trashes() {
        let mut a = note(1, "A", BODY);
        a.tags = vec!["work".into()];
        a.notebook_id = Some(10);
        let mut b = note(2, "B", &format!("{BODY}\nextra line only here"));
        b.tags = vec!["home".into(), "work".into()];
        b.notebook_id = Some(20);
        b.pinned = true;
        b.reminder = Some(Reminder::once(500));
        b.attachments.push(Attachment {
            id: 9,
            file_name: "scan.pdf".into(),
            mime: "application/pdf".into(),
            size_bytes: 42,
            sha256_hex: Some("ab".repeat(32)),
            relative_path: "scan.pdf".into(),
        });
        let mut s = store(vec![a, b]);
        let plan = plan_merge(&s, &[2, 1]).unwrap();
        assert_eq!(plan.survivor, 2, "pinned + longest wins");
        assert_eq!(plan.merged, vec![1]);
        assert_eq!(plan.tags_union, vec!["home".to_string(), "work".into()]);
        assert!(plan.notebook_conflict);
        assert_eq!(plan.notebook_id, Some(20));
        assert_eq!(plan.attachments_to_add.len(), 0, "survivor already has it");
        assert!(apply_merge(&mut s, &plan, false, 999).is_err());
        let report = apply_merge(&mut s, &plan, true, 999).unwrap();
        assert_eq!(report.trashed, vec![1]);
        let survivor = s.note(2).unwrap();
        assert!(survivor.pinned && survivor.updated_at == 999);
        assert_eq!(survivor.tags, vec!["home".to_string(), "work".into()]);
        assert!(
            s.note(1).unwrap().trashed,
            "merged note trashed, not deleted"
        );
        assert_eq!(s.notes.len(), 2);
        // Stale plan refuses a second apply.
        assert!(apply_merge(&mut s, &plan, true, 1000).is_err());
    }

    #[test]
    fn apply_appends_unique_lines_and_attachments() {
        let mut a = note(1, "A", &format!("{BODY}\nshared line\nonly in a"));
        a.pinned = true;
        let mut b = note(2, "B", &format!("{BODY}\nshared line\nonly in b"));
        b.attachments.push(Attachment {
            id: 7,
            file_name: "photo.png".into(),
            mime: "image/png".into(),
            size_bytes: 10,
            sha256_hex: None,
            relative_path: "photo.png".into(),
        });
        let mut s = store(vec![a, b]);
        let plan = plan_merge(&s, &[1, 2]).unwrap();
        assert_eq!(plan.survivor, 1);
        assert_eq!(plan.unique_lines, vec!["only in b".to_string()]);
        let report = apply_merge(&mut s, &plan, true, 42).unwrap();
        assert_eq!((report.attachments_added, report.lines_appended), (1, 1));
        let body = &s.note(1).unwrap().body;
        assert!(body.contains("## Merged from duplicate notes"));
        assert!(body.contains("only in b") && body.contains("only in a"));
    }

    #[test]
    fn plan_refuses_bad_clusters() {
        let mut t = note(2, "T", BODY);
        t.trashed = true;
        let s = store(vec![note(1, "A", BODY), t]);
        assert!(plan_merge(&s, &[1]).is_err());
        assert!(plan_merge(&s, &[1, 1]).is_err());
        assert!(plan_merge(&s, &[1, 99]).is_err());
        assert!(plan_merge(&s, &[1, 2]).is_err(), "trashed member refused");
    }

    #[test]
    fn deterministic_output_order() {
        let s = store(vec![
            note(5, "E", BODY),
            note(3, "C", BODY),
            note(9, "I", "alpha beta gamma delta epsilon zeta eta theta"),
            note(7, "G", "alpha beta gamma delta epsilon zeta eta theta"),
        ]);
        let r1 = find_duplicates(&s, 700).unwrap();
        let r2 = find_duplicates(&s, 700).unwrap();
        assert_eq!(r1, r2);
        assert_eq!(r1.exact_groups, vec![vec![3, 5], vec![7, 9]]);
        assert!(r1.summary().contains("2 exact group(s)"));
    }
}
