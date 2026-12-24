//! Notes Leap-34: library health dashboard, tag taxonomy
//! cleanup (near-duplicate tag merge plan + confirmed apply),
//! hub-note graph stats, and checklist/reminder rollup.
//!
//! Audit substitutions: orphan/broken-link/backlink
//! primitives already exist (`links`); Leap-34 aggregates
//! them with stale/duplicate/untagged/empty detection into
//! one health report, and adds tag-similarity merging, which
//! did not exist. Honesty: similarity is a deterministic
//! edit-distance heuristic, merges only happen on confirmed
//! apply, trashed notes are never counted or edited, and
//! nothing is deleted by any function here.

use crate::links::{backlinks, broken_links, orphan_notes, parse_wiki_links};
use crate::markdown::checklist;
use crate::model::{Id, Store};
use std::collections::BTreeMap;

pub const MAX_HEALTH_ROWS: usize = 500;
pub const STALE_DAYS: i64 = 180;

fn clean(s: &str, max: usize) -> String {
    s.chars()
        .filter(|c| !c.is_control())
        .take(max)
        .collect::<String>()
        .trim()
        .to_string()
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NoteHealth {
    pub live_notes: usize,
    pub orphan_notes: usize,
    pub broken_link_targets: usize,
    pub duplicate_title_groups: usize,
    pub stale_notes: usize,
    pub untagged_notes: usize,
    pub empty_notes: usize,
    pub unfiled_notes: usize,
    pub rows: Vec<HealthRow>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HealthRow {
    pub note_id: Id,
    pub title: String,
    pub verdict: &'static str,
    pub detail: String,
}

impl NoteHealth {
    pub fn summary(&self) -> String {
        format!(
            "{} live note(s): {} orphan, {} broken link target(s), {} duplicate title group(s), {} stale ({}d+), {} untagged, {} empty, {} unfiled",
            self.live_notes,
            self.orphan_notes,
            self.broken_link_targets,
            self.duplicate_title_groups,
            self.stale_notes,
            STALE_DAYS,
            self.untagged_notes,
            self.empty_notes,
            self.unfiled_notes
        )
    }
    /// 0..=100, deterministic: starts at 100, each issue class
    /// deducts proportionally to affected share, capped.
    pub fn score(&self) -> i64 {
        if self.live_notes == 0 {
            return 100;
        }
        let n = self.live_notes as f64;
        let mut score = 100.0;
        score -= (self.orphan_notes as f64 / n * 20.0).min(20.0);
        score -= (self.broken_link_targets as f64 * 2.0).min(20.0);
        score -= (self.duplicate_title_groups as f64 * 3.0).min(15.0);
        score -= (self.stale_notes as f64 / n * 15.0).min(15.0);
        score -= (self.untagged_notes as f64 / n * 10.0).min(10.0);
        score -= (self.empty_notes as f64 / n * 10.0).min(10.0);
        score -= (self.unfiled_notes as f64 / n * 10.0).min(10.0);
        score.round().clamp(0.0, 100.0) as i64
    }
}

pub fn note_health(store: &Store, now: i64) -> NoteHealth {
    let live: Vec<_> = store.notes.iter().filter(|n| !n.trashed).collect();
    let orphans: Vec<Id> = orphan_notes(store);
    let broken = broken_links(store);
    let mut titles: BTreeMap<String, Vec<Id>> = BTreeMap::new();
    for note in &live {
        titles
            .entry(note.title.trim().to_ascii_lowercase())
            .or_default()
            .push(note.id);
    }
    let dup_groups: Vec<(&String, &Vec<Id>)> = titles
        .iter()
        .filter(|(t, ids)| !t.is_empty() && ids.len() > 1)
        .collect();
    let mut health = NoteHealth {
        live_notes: live.len(),
        orphan_notes: orphans.len(),
        broken_link_targets: broken.len(),
        duplicate_title_groups: dup_groups.len(),
        ..Default::default()
    };
    let push =
        |health: &mut NoteHealth, id: Id, title: &str, verdict: &'static str, detail: String| {
            if health.rows.len() < MAX_HEALTH_ROWS {
                health.rows.push(HealthRow {
                    note_id: id,
                    title: clean(title, 160),
                    verdict,
                    detail,
                });
            }
        };
    for note in &live {
        let age_days = (now - note.updated_at).max(0) / 86_400;
        if age_days >= STALE_DAYS && !note.archived {
            health.stale_notes += 1;
            push(
                &mut health,
                note.id,
                &note.title,
                "stale",
                format!("not edited in {age_days} day(s)"),
            );
        }
        if note.tags.is_empty() {
            health.untagged_notes += 1;
        }
        if note.body.trim().is_empty() {
            health.empty_notes += 1;
            push(
                &mut health,
                note.id,
                &note.title,
                "empty",
                "no body text".into(),
            );
        }
        if note.notebook_id.is_none() {
            health.unfiled_notes += 1;
        }
        if orphans.contains(&note.id) {
            push(
                &mut health,
                note.id,
                &note.title,
                "orphan",
                "no inbound or outbound wiki links".into(),
            );
        }
    }
    for (title, ids) in dup_groups {
        for id in ids {
            push(
                &mut health,
                *id,
                title,
                "duplicate-title",
                format!(
                    "{} notes share this title; wiki links to it are ambiguous",
                    ids.len()
                ),
            );
        }
    }
    for (target, _resolution, sources) in &broken {
        if let Some(first) = sources.first() {
            let title = store
                .note(*first)
                .map(|n| n.title.clone())
                .unwrap_or_default();
            push(
                &mut health,
                *first,
                &title,
                "broken-link",
                format!(
                    "[[{target}]] resolves to no note ({} source(s))",
                    sources.len()
                ),
            );
        }
    }
    health
}

// ------------------------------------------------------------ tag taxonomy

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TagMergeSuggestion {
    pub from_tag: String,
    pub to_tag: String,
    pub from_notes: usize,
    pub to_notes: usize,
    pub reason: String,
}

impl TagMergeSuggestion {
    pub fn summary(&self) -> String {
        format!(
            "merge #{} ({} note(s)) into #{} ({} note(s)): {}",
            self.from_tag, self.from_notes, self.to_tag, self.to_notes, self.reason
        )
    }
}

fn levenshtein(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    for i in 1..=a.len() {
        let mut cur = vec![i];
        for j in 1..=b.len() {
            let cost = if a[i - 1] == b[j - 1] { 0 } else { 1 };
            cur.push((prev[j] + 1).min(cur[j - 1] + 1).min(prev[j - 1] + cost));
        }
        prev = cur;
    }
    prev[b.len()]
}

pub fn tag_counts(store: &Store) -> BTreeMap<String, usize> {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for note in store.notes.iter().filter(|n| !n.trashed) {
        for tag in &note.tags {
            *counts.entry(tag.clone()).or_default() += 1;
        }
    }
    counts
}

/// Near-duplicate tags: plural/singular, separator variants
/// (`-`/`_`/none), or edit distance 1 on tags of 4+ chars.
/// The larger tag wins as the merge target.
pub fn tag_merge_suggestions(store: &Store) -> Vec<TagMergeSuggestion> {
    let counts = tag_counts(store);
    let tags: Vec<&String> = counts.keys().collect();
    let mut out = Vec::new();
    for i in 0..tags.len() {
        for j in (i + 1)..tags.len() {
            let (a, b) = (tags[i], tags[j]);
            let norm = |t: &str| t.replace(['-', '_'], "");
            let reason = if norm(a) == norm(b) {
                Some("separator variant".to_string())
            } else if format!("{a}s") == *b || format!("{b}s") == *a {
                Some("plural/singular variant".to_string())
            } else if a.len() >= 4 && b.len() >= 4 && levenshtein(a, b) == 1 {
                Some("edit distance 1 (likely typo)".to_string())
            } else {
                None
            };
            if let Some(reason) = reason {
                let (from, to) = if counts[a] <= counts[b] {
                    (a, b)
                } else {
                    (b, a)
                };
                out.push(TagMergeSuggestion {
                    from_tag: from.clone(),
                    to_tag: to.clone(),
                    from_notes: counts[from],
                    to_notes: counts[to],
                    reason,
                });
            }
        }
    }
    out.sort_by(|x, y| {
        y.from_notes
            .cmp(&x.from_notes)
            .then(x.from_tag.cmp(&y.from_tag))
    });
    out
}

/// Confirmed tag merge: retag live notes, dedupe + resort
/// tags. Trashed notes are untouched. Returns notes changed.
pub fn apply_tag_merge(store: &mut Store, from_tag: &str, to_tag: &str) -> Result<usize, String> {
    let from = from_tag.trim().trim_start_matches('#').to_ascii_lowercase();
    let to = to_tag.trim().trim_start_matches('#').to_ascii_lowercase();
    if from.is_empty() || to.is_empty() {
        return Err("both tags are required".into());
    }
    if from == to {
        return Err("source and target tags are the same".into());
    }
    let mut changed = 0usize;
    for note in store.notes.iter_mut().filter(|n| !n.trashed) {
        if note.tags.iter().any(|t| t == &from) {
            note.tags.retain(|t| t != &from);
            if !note.tags.iter().any(|t| t == &to) {
                note.tags.push(to.clone());
            }
            note.tags.sort();
            note.tags.dedup();
            changed += 1;
        }
    }
    if changed == 0 {
        return Err(format!("no live note carries #{from}"));
    }
    Ok(changed)
}

// ------------------------------------------------------------ hubs + rollup

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HubNote {
    pub note_id: Id,
    pub title: String,
    pub inbound: usize,
    pub outbound: usize,
}

impl HubNote {
    pub fn summary(&self) -> String {
        format!(
            "{}: {} inbound, {} outbound link(s)",
            self.title, self.inbound, self.outbound
        )
    }
}

/// Most-linked notes (inbound + outbound), ties by title.
pub fn hub_notes(store: &Store, limit: usize) -> Vec<HubNote> {
    let mut hubs: Vec<HubNote> = store
        .notes
        .iter()
        .filter(|n| !n.trashed)
        .map(|n| HubNote {
            note_id: n.id,
            title: clean(n.display_title(), 160),
            inbound: backlinks(store, n.id).len(),
            outbound: parse_wiki_links(&n.body).len(),
        })
        .filter(|h| h.inbound + h.outbound > 0)
        .collect();
    hubs.sort_by(|a, b| {
        (b.inbound + b.outbound)
            .cmp(&(a.inbound + a.outbound))
            .then(a.title.cmp(&b.title))
    });
    hubs.truncate(limit.min(MAX_HEALTH_ROWS));
    hubs
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChecklistRollup {
    pub notes_with_checklists: usize,
    pub items_total: usize,
    pub items_done: usize,
    pub reminders_pending: usize,
    pub reminders_overdue: usize,
}

impl ChecklistRollup {
    pub fn summary(&self) -> String {
        format!(
            "{} checklist note(s), {}/{} items done, {} reminder(s) pending, {} overdue",
            self.notes_with_checklists,
            self.items_done,
            self.items_total,
            self.reminders_pending,
            self.reminders_overdue
        )
    }
}

pub fn checklist_rollup(store: &Store, now: i64) -> ChecklistRollup {
    let mut rollup = ChecklistRollup::default();
    for note in store.notes.iter().filter(|n| !n.trashed) {
        let items = checklist(&note.body);
        if !items.is_empty() {
            rollup.notes_with_checklists += 1;
            rollup.items_total += items.len();
            rollup.items_done += items.iter().filter(|done| **done).count();
        }
        if let Some(reminder) = &note.reminder {
            if !reminder.done {
                rollup.reminders_pending += 1;
                if reminder.at <= now {
                    rollup.reminders_overdue += 1;
                }
            }
        }
    }
    rollup
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::demo_store;

    #[test]
    fn health_counts_and_score() {
        let now = 1_800_000_000;
        let mut store = demo_store(now);
        let before = note_health(&store, now);
        assert!(before.live_notes > 0);
        assert!((0..=100).contains(&before.score()));
        // Add an empty, stale, duplicate-titled note.
        let title = store.notes[0].title.clone();
        let mut note = store.notes[0].clone();
        note.id = 999_001;
        note.title = title;
        note.body = String::new();
        note.updated_at = now - 400 * 86_400;
        note.archived = false;
        note.trashed = false;
        store.notes.push(note);
        let after = note_health(&store, now);
        assert_eq!(after.empty_notes, before.empty_notes + 1);
        assert!(after.duplicate_title_groups >= 1);
        assert!(after.score() <= before.score());
    }

    #[test]
    fn tag_suggestions_and_merge() {
        let now = 1_800_000_000;
        let mut store = demo_store(now);
        for (i, note) in store.notes.iter_mut().take(3).enumerate() {
            note.trashed = false;
            note.tags = match i {
                0 => vec!["project".into()],
                1 => vec!["projects".into()],
                _ => vec!["projct".into()],
            };
        }
        let suggestions = tag_merge_suggestions(&store);
        assert!(suggestions
            .iter()
            .any(|s| s.from_tag == "projects" || s.to_tag == "projects"));
        let changed = apply_tag_merge(&mut store, "projects", "project").unwrap();
        assert_eq!(changed, 1);
        assert!(store.notes[1].tags.contains(&"project".to_string()));
        assert!(apply_tag_merge(&mut store, "project", "project").is_err());
        assert!(apply_tag_merge(&mut store, "nope", "project").is_err());
    }

    #[test]
    fn hubs_and_rollup() {
        let now = 1_800_000_000;
        let store = demo_store(now);
        let hubs = hub_notes(&store, 5);
        for pair in hubs.windows(2) {
            assert!(pair[0].inbound + pair[0].outbound >= pair[1].inbound + pair[1].outbound);
        }
        let rollup = checklist_rollup(&store, now);
        assert!(rollup.items_done <= rollup.items_total);
        assert!(rollup.reminders_overdue <= rollup.reminders_pending);
    }

    #[test]
    fn levenshtein_basics() {
        assert_eq!(levenshtein("project", "projct"), 1);
        assert_eq!(levenshtein("abc", "abc"), 0);
        assert!(levenshtein("abc", "xyz") >= 3);
    }
}
