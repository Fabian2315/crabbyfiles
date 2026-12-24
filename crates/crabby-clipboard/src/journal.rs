//! Bulk-curation planning and an undo/redo journal
//! (Clipboard Leap-10).
//!
//! History mutations elsewhere are one entry at a time
//! (pin, remove, clear) with no way back. Two missing
//! pieces live here:
//!
//! * `plan_bulk`: dry-run a bulk action over a set of ids
//!   and report, per id, whether it would apply, is
//!   already in the target state, is unknown/duplicated,
//!   or is withheld — before anything mutates. Planning
//!   is pure; the caller applies the applicable ids.
//! * `Journal`: a bounded undo/redo stack of recorded
//!   operations with the snapshots needed to invert them,
//!   compaction of consecutive no-ops, and validation
//!   against the live history so a diverged state fails
//!   loudly instead of corrupting order.
//!
//! Privacy: the journal never snapshots a sensitive entry
//! (effective sensitivity, re-detected). Recording the
//! removal of one is refused — undoing it would require
//! keeping the secret around, which is exactly what
//! removal is for — so such removals are irreversible by
//! design and the refusal says so. Bulk pin/move/copy-mark
//! of a sensitive entry is withheld (pinning exempts from
//! cap/budget/retention; the rest keep a secret prominent
//! or alive), while bulk unpin/remove of one applies:
//! deleting a secret is always allowed. Plans and journal
//! summaries carry ids and counts only, never text.

use crate::model::{Entry, History};

/// Ids in one bulk plan.
pub const MAX_BULK_IDS: usize = 512;
/// Operations retained in the journal.
pub const MAX_JOURNAL_OPS: usize = 256;
/// Snapshot text bytes retained across the journal.
pub const MAX_JOURNAL_SNAPSHOT_BYTES: usize = 4 * 1024 * 1024;
/// Most entries one cleared snapshot may hold.
pub const MAX_JOURNAL_SNAPSHOT_ENTRIES: usize = 8_192;

// ---------------------------------------------------------------------
// Bulk curation planning
// ---------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BulkAction {
    Pin,
    Unpin,
    Remove,
    MoveToFront,
    MarkCopied,
}

impl BulkAction {
    pub const ALL: [BulkAction; 5] = [
        BulkAction::Pin,
        BulkAction::Unpin,
        BulkAction::Remove,
        BulkAction::MoveToFront,
        BulkAction::MarkCopied,
    ];

    pub fn token(self) -> &'static str {
        match self {
            BulkAction::Pin => "pin",
            BulkAction::Unpin => "unpin",
            BulkAction::Remove => "remove",
            BulkAction::MoveToFront => "move-to-front",
            BulkAction::MarkCopied => "mark-copied",
        }
    }

    pub fn from_token(token: &str) -> Option<BulkAction> {
        BulkAction::ALL
            .into_iter()
            .find(|a| a.token() == token.to_ascii_lowercase())
    }

    /// Whether applying this to a sensitive entry is
    /// withheld. Removal and unpinning only ever reduce a
    /// secret's lifetime, so they apply.
    fn withholds_sensitive(self) -> bool {
        matches!(
            self,
            BulkAction::Pin | BulkAction::MoveToFront | BulkAction::MarkCopied
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BulkDisposition {
    Apply,
    AlreadyInState,
    UnknownId,
    DuplicateId,
    SensitiveWithheld,
}

impl BulkDisposition {
    pub fn label(self) -> &'static str {
        match self {
            BulkDisposition::Apply => "apply",
            BulkDisposition::AlreadyInState => "already-in-state",
            BulkDisposition::UnknownId => "unknown-id",
            BulkDisposition::DuplicateId => "duplicate-id",
            BulkDisposition::SensitiveWithheld => "sensitive-withheld",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct BulkStep {
    pub id: u64,
    pub disposition: BulkDisposition,
    /// True when applying this step cannot be undone via
    /// the journal (removing a sensitive entry, whose
    /// snapshot may not be kept).
    pub irreversible: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct BulkPlan {
    pub action: BulkAction,
    pub steps: Vec<BulkStep>,
    pub applicable: usize,
    pub already_in_state: usize,
    pub unknown: usize,
    pub duplicates: usize,
    pub withheld: usize,
    pub irreversible: usize,
}

impl BulkPlan {
    /// Ids the caller should actually apply, in plan order.
    pub fn applicable_ids(&self) -> Vec<u64> {
        self.steps
            .iter()
            .filter(|s| s.disposition == BulkDisposition::Apply)
            .map(|s| s.id)
            .collect()
    }

    pub fn summary(&self) -> String {
        format!(
            "{}: {} apply, {} already in state, {} unknown, {} duplicate, {} withheld{}",
            self.action.token(),
            self.applicable,
            self.already_in_state,
            self.unknown,
            self.duplicates,
            self.withheld,
            if self.irreversible > 0 {
                format!(", {} irreversible", self.irreversible)
            } else {
                String::new()
            }
        )
    }
}

/// Dry-run `action` over `ids` against `history`. Pure:
/// nothing mutates. Input order is preserved in the plan;
/// repeated ids after the first are `DuplicateId`.
pub fn plan_bulk(history: &History, ids: &[u64], action: BulkAction) -> Result<BulkPlan, String> {
    if ids.len() > MAX_BULK_IDS {
        return Err(format!("{} ids; the limit is {MAX_BULK_IDS}", ids.len()));
    }
    let mut seen: Vec<u64> = Vec::new();
    let mut steps = Vec::with_capacity(ids.len());
    for &id in ids {
        if seen.contains(&id) {
            steps.push(BulkStep {
                id,
                disposition: BulkDisposition::DuplicateId,
                irreversible: false,
            });
            continue;
        }
        seen.push(id);
        let Some(entry) = history.get(id) else {
            steps.push(BulkStep {
                id,
                disposition: BulkDisposition::UnknownId,
                irreversible: false,
            });
            continue;
        };
        let sensitive = entry.is_sensitive();
        let disposition = if sensitive && action.withholds_sensitive() {
            BulkDisposition::SensitiveWithheld
        } else {
            match action {
                BulkAction::Pin if entry.pinned => BulkDisposition::AlreadyInState,
                BulkAction::Unpin if !entry.pinned => BulkDisposition::AlreadyInState,
                BulkAction::MoveToFront if history.entries.first().map(|e| e.id) == Some(id) => {
                    BulkDisposition::AlreadyInState
                }
                _ => BulkDisposition::Apply,
            }
        };
        steps.push(BulkStep {
            id,
            disposition,
            irreversible: disposition == BulkDisposition::Apply
                && action == BulkAction::Remove
                && sensitive,
        });
    }
    let count = |d: BulkDisposition| steps.iter().filter(|s| s.disposition == d).count();
    Ok(BulkPlan {
        action,
        applicable: count(BulkDisposition::Apply),
        already_in_state: count(BulkDisposition::AlreadyInState),
        unknown: count(BulkDisposition::UnknownId),
        duplicates: count(BulkDisposition::DuplicateId),
        withheld: count(BulkDisposition::SensitiveWithheld),
        irreversible: steps.iter().filter(|s| s.irreversible).count(),
        steps,
    })
}

// ---------------------------------------------------------------------
// Undo/redo journal
// ---------------------------------------------------------------------

/// One recorded, invertible operation. Snapshots hold
/// whole entries — non-sensitive ones only, enforced at
/// record time.
#[derive(Clone, Debug, PartialEq)]
pub enum JournalOp {
    Added { entry: Entry, index: usize },
    Removed { entry: Entry, index: usize },
    PinChanged { id: u64, was: bool, now: bool },
    Moved { id: u64, from: usize, to: usize },
    ClearedUnpinned { removed: Vec<(usize, Entry)> },
    CopyCountChanged { id: u64, was: u32, now: u32 },
}

impl JournalOp {
    pub fn kind_label(&self) -> &'static str {
        match self {
            JournalOp::Added { .. } => "added",
            JournalOp::Removed { .. } => "removed",
            JournalOp::PinChanged { .. } => "pin-changed",
            JournalOp::Moved { .. } => "moved",
            JournalOp::ClearedUnpinned { .. } => "cleared-unpinned",
            JournalOp::CopyCountChanged { .. } => "copy-count-changed",
        }
    }

    /// Entry ids this op touches (ids only, safe to log).
    pub fn entry_ids(&self) -> Vec<u64> {
        match self {
            JournalOp::Added { entry, .. } | JournalOp::Removed { entry, .. } => vec![entry.id],
            JournalOp::PinChanged { id, .. }
            | JournalOp::Moved { id, .. }
            | JournalOp::CopyCountChanged { id, .. } => vec![*id],
            JournalOp::ClearedUnpinned { removed } => removed.iter().map(|(_, e)| e.id).collect(),
        }
    }

    fn snapshot_bytes(&self) -> usize {
        // Per-entry overhead counts too: a snapshot of
        // 200k one-byte entries is not 200 KB of journal.
        const ENTRY_OVERHEAD: usize = 256;
        match self {
            JournalOp::Added { entry, .. } | JournalOp::Removed { entry, .. } => {
                entry.text.len().saturating_add(ENTRY_OVERHEAD)
            }
            JournalOp::ClearedUnpinned { removed } => removed.iter().fold(0usize, |acc, (_, e)| {
                acc.saturating_add(e.text.len().saturating_add(ENTRY_OVERHEAD))
            }),
            _ => 0,
        }
    }

    fn validate_snapshot(&self) -> Result<(), String> {
        let check = |entry: &Entry| -> Result<(), String> {
            // Model invariants: undo must not resurrect
            // entries the model itself would refuse.
            if entry.id == 0
                || entry.text.trim().is_empty()
                || entry.text.len() > crate::model::MAX_ENTRY_BYTES
            {
                return Err(format!(
                    "entry {} violates model invariants; not snapshot",
                    entry.id
                ));
            }
            if entry.is_sensitive() {
                return Err(format!(
                    "entry {} is sensitive; the journal never snapshots secrets, \
                     so this operation is irreversible and unrecorded",
                    entry.id
                ));
            }
            Ok(())
        };
        match self {
            JournalOp::Added { entry, .. } | JournalOp::Removed { entry, .. } => check(entry),
            JournalOp::ClearedUnpinned { removed } => {
                if removed.len() > MAX_JOURNAL_SNAPSHOT_ENTRIES {
                    return Err(format!(
                        "cleared snapshot holds {} entries; the limit is \
                         {MAX_JOURNAL_SNAPSHOT_ENTRIES}",
                        removed.len()
                    ));
                }
                // Duplicate ids would half-apply undo/redo
                // and wedge the op on the stack forever;
                // duplicate texts wedge it the same way
                // (apply_inverse refuses to restore a text
                // already present), so both refuse here.
                let mut seen = std::collections::HashSet::new();
                let mut seen_texts = std::collections::HashSet::new();
                for (_, entry) in removed {
                    check(entry)?;
                    if entry.pinned {
                        return Err(format!(
                            "entry {} is pinned; a cleared-unpinned snapshot \
                             cannot contain it",
                            entry.id
                        ));
                    }
                    if !seen.insert(entry.id) {
                        return Err(format!(
                            "duplicate entry id {} in cleared snapshot",
                            entry.id
                        ));
                    }
                    if !seen_texts.insert(entry.text.as_str()) {
                        return Err("duplicate entry text in cleared snapshot".into());
                    }
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    fn apply_forward(&self, history: &mut History) -> Result<(), String> {
        match self {
            JournalOp::Added { entry, index } => insert_at(history, entry.clone(), *index),
            JournalOp::Removed { entry, .. } => remove_id(history, entry.id),
            JournalOp::PinChanged { id, was, now } => set_pinned(history, *id, *was, *now),
            JournalOp::Moved { id, from, to } => move_id(history, *id, *from, *to),
            JournalOp::ClearedUnpinned { removed } => {
                // Batch: per-entry position scans are
                // quadratic over a large snapshot.
                let ids: std::collections::HashSet<u64> =
                    removed.iter().map(|(_, e)| e.id).collect();
                let present: std::collections::HashSet<u64> =
                    history.entries.iter().map(|e| e.id).collect();
                if !ids.is_subset(&present) {
                    return Err("cleared entries not present; history diverged from journal".into());
                }
                history.entries.retain(|e| !ids.contains(&e.id));
                Ok(())
            }
            JournalOp::CopyCountChanged { id, was, now } => {
                set_copy_count(history, *id, *was, *now)
            }
        }
    }

    fn apply_inverse(&self, history: &mut History) -> Result<(), String> {
        match self {
            JournalOp::Added { entry, .. } => remove_id(history, entry.id),
            JournalOp::Removed { entry, index } => insert_at(history, entry.clone(), *index),
            JournalOp::PinChanged { id, was, now } => set_pinned(history, *id, *now, *was),
            JournalOp::Moved { id, from, to } => move_id(history, *id, *to, *from),
            JournalOp::ClearedUnpinned { removed } => {
                // Reinsert oldest index first so later
                // indices still line up. Presence is
                // pre-validated as a set: per-insert scans
                // are quadratic over a large snapshot.
                let present: std::collections::HashSet<u64> =
                    history.entries.iter().map(|e| e.id).collect();
                if removed.iter().any(|(_, e)| present.contains(&e.id)) {
                    return Err(
                        "cleared entry already present; history diverged from journal".into(),
                    );
                }
                // Same text live again under another id (or
                // twice in the snapshot): restoring would
                // break the model's text uniqueness.
                let live_texts: std::collections::HashSet<&str> =
                    history.entries.iter().map(|e| e.text.as_str()).collect();
                let mut snapshot_texts = std::collections::HashSet::new();
                if removed.iter().any(|(_, e)| {
                    live_texts.contains(e.text.as_str()) || !snapshot_texts.insert(e.text.as_str())
                }) {
                    return Err(
                        "cleared text already present; history diverged from journal".into(),
                    );
                }
                // The restored set alone must fit the cap
                // and byte budget: protecting every
                // restored id from eviction would otherwise
                // report a restore that leaves history over
                // both bounds.
                let cap = history.cap.max(1);
                let budget = history.byte_budget.max(crate::model::MAX_ENTRY_BYTES);
                let restored_bytes: usize = removed
                    .iter()
                    .fold(0usize, |acc, (_, e)| acc.saturating_add(e.text.len()));
                if removed.len() > cap || restored_bytes > budget {
                    return Err(
                        "cleared snapshot exceeds the history cap or byte budget;                          refusing to restore it whole"
                            .into(),
                    );
                }
                let restored: std::collections::HashSet<u64> =
                    removed.iter().map(|(_, e)| e.id).collect();
                let mut sorted: Vec<&(usize, Entry)> = removed.iter().collect();
                sorted.sort_by_key(|(index, _)| *index);
                for (index, entry) in sorted {
                    let at = (*index).min(history.entries.len());
                    history.entries.insert(at, entry.clone());
                }
                enforce_cap_protecting(history, &restored);
                Ok(())
            }
            JournalOp::CopyCountChanged { id, was, now } => {
                set_copy_count(history, *id, *now, *was)
            }
        }
    }
}

fn insert_at(history: &mut History, entry: Entry, index: usize) -> Result<(), String> {
    if history.get(entry.id).is_some() {
        return Err(format!(
            "entry {} already present; history diverged from journal",
            entry.id
        ));
    }
    // The same text may be live again under a different
    // id (re-copied after the removal): restoring the
    // snapshot would create duplicate-text entries,
    // breaking the uniqueness the model maintains.
    if history.entries.iter().any(|e| e.text == entry.text) {
        return Err(format!(
            "entry {} text already present; history diverged from journal",
            entry.id
        ));
    }
    let restored: std::collections::HashSet<u64> = [entry.id].into_iter().collect();
    let at = index.min(history.entries.len());
    history.entries.insert(at, entry);
    // Undo/redo into a full history respects the cap:
    // oldest unpinned entries are evicted, never the
    // entry just restored (reporting a restore that was
    // immediately evicted would be false-ready).
    enforce_cap_protecting(history, &restored);
    Ok(())
}

/// Evict oldest unpinned entries until the unpinned
/// count fits the history cap, protecting `restored`
/// ids. Pinned entries are exempt, as in the model.
fn enforce_cap_protecting(history: &mut History, restored: &std::collections::HashSet<u64>) {
    let cap = history.cap.max(1);
    let budget = history.byte_budget.max(crate::model::MAX_ENTRY_BYTES);
    loop {
        let unpinned = history.entries.iter().filter(|e| !e.pinned).count();
        if unpinned <= cap && history.unpinned_bytes() <= budget {
            return;
        }
        // Entries are newest-first: the oldest evictable
        // entry is the last unpinned, non-restored one.
        let Some(pos) = history
            .entries
            .iter()
            .rposition(|e| !e.pinned && !restored.contains(&e.id))
        else {
            return;
        };
        history.entries.remove(pos);
    }
}

fn remove_id(history: &mut History, id: u64) -> Result<(), String> {
    let Some(pos) = history.entries.iter().position(|e| e.id == id) else {
        return Err(format!(
            "entry {id} not present; history diverged from journal"
        ));
    };
    history.entries.remove(pos);
    Ok(())
}

fn set_pinned(history: &mut History, id: u64, expected: bool, pinned: bool) -> Result<(), String> {
    let Some(entry) = history.entries.iter_mut().find(|e| e.id == id) else {
        return Err(format!(
            "entry {id} not present; history diverged from journal"
        ));
    };
    // Divergence check: live state must be the state the
    // journal recorded, or undo/redo would silently
    // no-op and later resurrect a reverted state.
    if entry.pinned != expected {
        return Err(format!("entry {id} pin state diverged from journal"));
    }
    if pinned && entry.is_sensitive() {
        return Err(format!("entry {id} is sensitive; refusing to pin it"));
    }
    entry.pinned = pinned;
    Ok(())
}

fn move_id(history: &mut History, id: u64, expected: usize, to: usize) -> Result<(), String> {
    let Some(pos) = history.entries.iter().position(|e| e.id == id) else {
        return Err(format!(
            "entry {id} not present; history diverged from journal"
        ));
    };
    if pos != expected.min(history.entries.len().saturating_sub(1)) && pos != expected {
        return Err(format!("entry {id} position diverged from journal"));
    }
    // Moving a sensitive entry (to the front or anywhere)
    // keeps a secret prominent; bulk move withholds it
    // and the journal must not be the way around that.
    if history.entries[pos].is_sensitive() {
        return Err(format!("entry {id} is sensitive; refusing to move it"));
    }
    let entry = history.entries.remove(pos);
    let at = to.min(history.entries.len());
    history.entries.insert(at, entry);
    Ok(())
}

fn set_copy_count(history: &mut History, id: u64, expected: u32, count: u32) -> Result<(), String> {
    let Some(entry) = history.entries.iter_mut().find(|e| e.id == id) else {
        return Err(format!(
            "entry {id} not present; history diverged from journal"
        ));
    };
    if entry.copy_count != expected {
        return Err(format!("entry {id} copy count diverged from journal"));
    }
    // Rewriting a sensitive entry's copy count keeps it
    // alive/prominent in frecency-style ranking; bulk
    // mark-copied withholds it and the journal must not
    // be the way around that.
    if entry.is_sensitive() {
        return Err(format!(
            "entry {id} is sensitive; refusing to rewrite its copy count"
        ));
    }
    entry.copy_count = count;
    Ok(())
}

/// What one undo/redo did (ids and kind only).
#[derive(Clone, Debug, PartialEq)]
pub struct JournalReport {
    pub op_kind: &'static str,
    pub entry_ids: Vec<u64>,
    pub undo_depth: usize,
    pub redo_depth: usize,
}

/// Bounded undo/redo journal. Recording clears the redo
/// stack, as usual; when bounds are hit the oldest ops
/// are dropped and counted in `dropped`, so a host can
/// tell the trail is truncated rather than complete.
#[derive(Clone, Debug, Default)]
pub struct Journal {
    undo_stack: Vec<JournalOp>,
    redo_stack: Vec<JournalOp>,
    pub dropped: usize,
}

impl Journal {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn undo_depth(&self) -> usize {
        self.undo_stack.len()
    }

    pub fn redo_depth(&self) -> usize {
        self.redo_stack.len()
    }

    pub fn snapshot_bytes(&self) -> usize {
        self.undo_stack
            .iter()
            .chain(self.redo_stack.iter())
            .fold(0usize, |acc, op| acc.saturating_add(op.snapshot_bytes()))
    }

    /// Record an operation that has just been applied to
    /// history. Sensitive snapshots are refused (see
    /// module docs); no-op pin/move/copy changes are
    /// accepted but compacted away.
    pub fn record(&mut self, op: JournalOp) -> Result<(), String> {
        op.validate_snapshot()?;
        if op.snapshot_bytes() > MAX_JOURNAL_SNAPSHOT_BYTES {
            return Err("operation snapshot exceeds the journal byte bound".into());
        }
        self.redo_stack.clear();
        self.undo_stack.push(op);
        self.compact();
        while self.undo_stack.len() > MAX_JOURNAL_OPS
            || self.snapshot_bytes() > MAX_JOURNAL_SNAPSHOT_BYTES
        {
            self.undo_stack.remove(0);
            self.dropped += 1;
        }
        Ok(())
    }

    /// Merge consecutive same-entry pin/move/copy ops and
    /// drop net no-ops, so toggling pin five times is one
    /// undo step, not five.
    fn compact(&mut self) {
        // (op, resulted-from-a-merge): only a merged net
        // no-op may be dropped. A standalone was==now op
        // records divergence and must stay so undo can
        // report it (proof19).
        let mut out: Vec<(JournalOp, bool)> = Vec::with_capacity(self.undo_stack.len());
        for op in self.undo_stack.drain(..) {
            let merged = match (out.last_mut(), &op) {
                // Only merge a continuous chain: a second
                // op whose `was` does not equal the first
                // op's `now` records divergence, and merging
                // it away would erase that (proof19).
                (
                    Some((JournalOp::PinChanged { id, now, .. }, _)),
                    JournalOp::PinChanged {
                        id: next_id,
                        was: next_was,
                        now: next_now,
                    },
                ) if id == next_id && next_was == now => {
                    *now = *next_now;
                    true
                }
                (
                    Some((JournalOp::Moved { id, to, .. }, _)),
                    JournalOp::Moved {
                        id: next_id,
                        from: next_from,
                        to: next_to,
                    },
                ) if id == next_id && next_from == to => {
                    *to = *next_to;
                    true
                }
                (
                    Some((JournalOp::CopyCountChanged { id, now, .. }, _)),
                    JournalOp::CopyCountChanged {
                        id: next_id,
                        was: next_was,
                        now: next_now,
                    },
                ) if id == next_id && next_was == now => {
                    *now = *next_now;
                    true
                }
                _ => false,
            };
            if merged {
                if let Some((_, flag)) = out.last_mut() {
                    *flag = true;
                }
            } else {
                out.push((op, false));
            }
        }
        out.retain(|(op, merged)| {
            !merged
                || match op {
                    JournalOp::PinChanged { was, now, .. } => was != now,
                    JournalOp::Moved { from, to, .. } => from != to,
                    JournalOp::CopyCountChanged { was, now, .. } => was != now,
                    _ => true,
                }
        });
        self.undo_stack = out.into_iter().map(|(op, _)| op).collect();
    }

    /// Undo the most recent op against live history. On
    /// divergence the op stays on the stack and nothing
    /// is half-applied for single-entry ops; multi-entry
    /// clears validate presence first.
    pub fn undo(&mut self, history: &mut History) -> Result<JournalReport, String> {
        let Some(op) = self.undo_stack.last().cloned() else {
            return Err("nothing to undo".into());
        };
        if let JournalOp::ClearedUnpinned { removed } = &op {
            for (_, entry) in removed {
                if history.get(entry.id).is_some() {
                    return Err(format!(
                        "entry {} already present; history diverged from journal",
                        entry.id
                    ));
                }
            }
        }
        op.apply_inverse(history)?;
        self.undo_stack.pop();
        let report = JournalReport {
            op_kind: op.kind_label(),
            entry_ids: op.entry_ids(),
            undo_depth: self.undo_stack.len(),
            redo_depth: self.redo_stack.len() + 1,
        };
        self.redo_stack.push(op);
        Ok(report)
    }

    /// Redo the most recently undone op.
    pub fn redo(&mut self, history: &mut History) -> Result<JournalReport, String> {
        let Some(op) = self.redo_stack.last().cloned() else {
            return Err("nothing to redo".into());
        };
        if let JournalOp::ClearedUnpinned { removed } = &op {
            for (_, entry) in removed {
                if history.get(entry.id).is_none() {
                    return Err(format!(
                        "entry {} not present; history diverged from journal",
                        entry.id
                    ));
                }
            }
        }
        op.apply_forward(history)?;
        self.redo_stack.pop();
        let report = JournalReport {
            op_kind: op.kind_label(),
            entry_ids: op.entry_ids(),
            undo_depth: self.undo_stack.len() + 1,
            redo_depth: self.redo_stack.len(),
        };
        self.undo_stack.push(op);
        Ok(report)
    }

    /// Kinds of undoable ops, oldest first (for a history
    /// menu). Labels and ids only.
    pub fn undo_menu(&self) -> Vec<(&'static str, Vec<u64>)> {
        self.undo_stack
            .iter()
            .rev()
            .map(|op| (op.kind_label(), op.entry_ids()))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Source;

    fn entry(id: u64, text: &str) -> Entry {
        Entry {
            id,
            text: text.to_string(),
            kind: crate::model::classify(text),
            pinned: false,
            created_unix: 1_700_000_000,
            source: Source::Manual,
            sensitive: false,
            copy_count: 0,
        }
    }

    fn history() -> History {
        let mut h = History::new(200);
        h.entries = vec![entry(1, "alpha"), entry(2, "bravo"), entry(3, "charlie")];
        h.entries[0].pinned = true;
        h
    }

    #[test]
    fn bulk_plan_classifies_every_id() {
        let h = history();
        let plan = plan_bulk(&h, &[1, 2, 2, 99], BulkAction::Pin).unwrap();
        assert_eq!(plan.applicable_ids(), vec![2]);
        assert_eq!(plan.already_in_state, 1);
        assert_eq!(plan.duplicates, 1);
        assert_eq!(plan.unknown, 1);
        assert!(plan.summary().contains("pin: 1 apply"));
    }

    #[test]
    fn bulk_plan_withholds_sensitive_pin_but_allows_remove() {
        let mut h = history();
        h.entries.push(entry(9, "password: hunter2hunter2"));
        let pin = plan_bulk(&h, &[9], BulkAction::Pin).unwrap();
        assert_eq!(pin.withheld, 1);
        let remove = plan_bulk(&h, &[9], BulkAction::Remove).unwrap();
        assert_eq!(remove.applicable, 1);
        assert_eq!(remove.irreversible, 1);
        let unpin = plan_bulk(&h, &[9], BulkAction::Unpin).unwrap();
        assert_eq!(unpin.already_in_state, 1);
    }

    #[test]
    fn bulk_plan_is_bounded_and_pure() {
        let h = history();
        assert!(plan_bulk(&h, &vec![1; MAX_BULK_IDS + 1], BulkAction::Pin).is_err());
        let before = h.entries.clone();
        let _ = plan_bulk(&h, &[2, 3], BulkAction::Remove).unwrap();
        assert_eq!(h.entries, before);
    }

    #[test]
    fn undo_redo_round_trip_remove_and_pin() {
        let mut h = history();
        let mut journal = Journal::new();
        let removed = h.entries.remove(1);
        journal
            .record(JournalOp::Removed {
                entry: removed,
                index: 1,
            })
            .unwrap();
        h.entries[1].pinned = true;
        journal
            .record(JournalOp::PinChanged {
                id: 3,
                was: false,
                now: true,
            })
            .unwrap();
        journal.undo(&mut h).unwrap();
        assert!(!h.get(3).unwrap().pinned);
        journal.undo(&mut h).unwrap();
        assert_eq!(
            h.entries.iter().map(|e| e.id).collect::<Vec<_>>(),
            vec![1, 2, 3]
        );
        journal.redo(&mut h).unwrap();
        journal.redo(&mut h).unwrap();
        assert!(h.get(2).is_none());
        assert!(h.get(3).unwrap().pinned);
        assert!(journal.redo(&mut h).is_err());
    }

    #[test]
    fn recording_clears_redo_and_compacts_toggles() {
        let mut journal = Journal::new();
        for (was, now) in [(false, true), (true, false), (false, true)] {
            journal
                .record(JournalOp::PinChanged { id: 2, was, now })
                .unwrap();
        }
        assert_eq!(journal.undo_depth(), 1);
        journal
            .record(JournalOp::PinChanged {
                id: 2,
                was: true,
                now: false,
            })
            .unwrap();
        // Net no-op against the original state: compacted away.
        assert_eq!(journal.undo_depth(), 0);
    }

    #[test]
    fn sensitive_snapshots_are_refused() {
        let mut journal = Journal::new();
        let secret = entry(9, "password: hunter2hunter2");
        let err = journal
            .record(JournalOp::Removed {
                entry: secret,
                index: 0,
            })
            .unwrap_err();
        assert!(err.contains("irreversible"));
        assert!(!err.contains("hunter2"));
        assert_eq!(journal.undo_depth(), 0);
    }

    #[test]
    fn diverged_history_fails_without_losing_the_op() {
        let mut h = history();
        let mut journal = Journal::new();
        journal
            .record(JournalOp::PinChanged {
                id: 42,
                was: false,
                now: true,
            })
            .unwrap();
        assert!(journal.undo(&mut h).is_err());
        assert_eq!(journal.undo_depth(), 1);
    }

    #[test]
    fn clear_unpinned_undo_restores_order() {
        let mut h = history();
        let removed: Vec<(usize, Entry)> =
            vec![(1, h.entries[1].clone()), (2, h.entries[2].clone())];
        h.entries.retain(|e| e.pinned);
        let mut journal = Journal::new();
        journal
            .record(JournalOp::ClearedUnpinned { removed })
            .unwrap();
        journal.undo(&mut h).unwrap();
        assert_eq!(
            h.entries.iter().map(|e| e.id).collect::<Vec<_>>(),
            vec![1, 2, 3]
        );
    }

    #[test]
    fn journal_bounds_drop_oldest_and_count_it() {
        let mut journal = Journal::new();
        for i in 0..(MAX_JOURNAL_OPS + 10) {
            journal
                .record(JournalOp::CopyCountChanged {
                    id: 1000 + i as u64,
                    was: 0,
                    now: 1,
                })
                .unwrap();
        }
        assert_eq!(journal.undo_depth(), MAX_JOURNAL_OPS);
        assert_eq!(journal.dropped, 10);
    }
}
