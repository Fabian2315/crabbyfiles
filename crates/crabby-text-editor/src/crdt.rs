//! Sequence CRDT for collaborative text (Leap-14): an RGA
//! (Replicated Growable Array) with tombstones, causal
//! delivery buffering, version vectors, and stability-based
//! tombstone garbage collection. Complements `ot` (which
//! transforms concurrent ops against a central order): here
//! replicas converge with no server and ops may arrive in any
//! order, duplicated, or before their causal dependencies.
//!
//! Model: every inserted char is an element with a globally
//! unique id `(actor, seq)` and a predecessor link (the element
//! it was inserted after; `None` = document start). The visible
//! order is a deterministic depth-first walk: children of a
//! predecessor are ordered by descending Lamport timestamp
//! (then actor), which is the classic RGA tie-break and
//! makes concurrent inserts at the same spot converge. Deletes
//! tombstone in place; the char stays so later inserts anchored
//! on it still have a home.
//!
//! Causal delivery: an insert whose predecessor is unknown, or
//! a delete whose target is unknown, is buffered (bounded) and
//! retried after every successful integration. Duplicate ops
//! are idempotent no-ops. A version vector tracks the highest
//! contiguous seq integrated per actor; ops arriving with a seq
//! gap are still integrated (RGA does not need contiguity) but
//! the vector only advances across the gap once it fills — that
//! is what makes [`Crdt::collect_garbage`] safe: a tombstone is
//! dropped only when every known replica's vector (supplied by
//! the caller) has passed both the insert and the delete, and
//! no live element is anchored on it.
//!
//! Hostile-input rules: caps on elements, buffered ops, actors,
//! and op payload; checked seq arithmetic (a seq at `u64::MAX`
//! is refused, never wraps); unknown-actor floods are refused
//! past the actor cap; no panics on any op stream.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// Cap on elements (live + tombstoned) in one replica.
pub const MAX_ELEMENTS: usize = 200_000;
/// Cap on causally-buffered (not yet integrable) ops.
pub const MAX_PENDING: usize = 10_000;
/// Cap on distinct actors tracked (including this replica's
/// own id, whose slot is always reserved, and actors that so
/// far appear only in the pending buffer).
pub const MAX_ACTORS: usize = 1_024;
/// Cap on non-contiguous integrated op ids retained for
/// duplicate detection (`seen`/`ahead`). Contiguous ops are
/// covered by the version-vector frontier and pruned from
/// `seen`, so in-order streams never grow it; only ops that
/// arrive with a seq gap occupy it, and those are refused past
/// this cap instead of growing memory without bound (distinct
/// `Delete` ops included — deletes have no element cap).
pub const MAX_SEEN: usize = MAX_ELEMENTS;
/// Cap on chars in one local insert batch.
pub const MAX_BATCH: usize = 10_000;
/// Admission bound on a remote insert's Lamport timestamp
/// (proof24). The old bound (`u64::MAX - 1_000_000`) let one
/// admitted op pin the local clock at the bound, after
/// which every local insert refused forever. Half the u64
/// range is unreachable by legitimately incrementing clocks
/// (one tick per inserted char, elements capped far below),
/// so anything past it is forged. The same bound is
/// enforced by `integrate`, `decode_op`, and merge-state
/// clock adoption.
pub const MAX_TS: u64 = u64::MAX / 2;
/// Cap on clock value adopted from a remote op / merged
/// state. An admitted op at exactly [`MAX_TS`] would
/// otherwise still pin the clock at the local-insert limit;
/// adopting at most `MAX_TS - 1_000_000` leaves headroom
/// (more than [`MAX_ELEMENTS`]) for local inserts, whose
/// generated timestamps stay within [`MAX_TS`] and so
/// remain admissible by peers. Sibling ordering against a
/// forged near-bound element degrades, but convergence and
/// local liveness do not.
const MAX_ADOPTED_CLOCK: u64 = MAX_TS - 1_000_000;

/// Globally unique element/op id. Ordered by `(seq, actor)` for
/// the RGA sibling tie-break: a later insert at the same anchor
/// sorts before earlier siblings, matching typing intuition
/// (new text pushes older concurrent text right).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Id {
    pub actor: u32,
    pub seq: u64,
}

impl Ord for Id {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.seq.cmp(&other.seq).then(self.actor.cmp(&other.actor))
    }
}
impl PartialOrd for Id {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// One replicated operation. `Insert` carries the predecessor
/// anchor; `Delete` tombstones its target. Both carry their own
/// id (a delete's id is the deleter's next seq, so version
/// vectors cover deletes too).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    Insert {
        id: Id,
        after: Option<Id>,
        ch: char,
        /// Lamport timestamp: sibling ordering key. A replica
        /// that has observed text stamps new inserts higher
        /// than anything seen, so an insert lands before the
        /// existing sibling it was typed in front of, on every
        /// replica.
        ts: u64,
    },
    Delete {
        id: Id,
        target: Id,
    },
}

impl Op {
    pub fn id(&self) -> Id {
        match *self {
            Op::Insert { id, .. } | Op::Delete { id, .. } => id,
        }
    }
    /// The id that must already be integrated before this op can
    /// be (its causal dependency), if any.
    pub fn dependency(&self) -> Option<Id> {
        match *self {
            Op::Insert { after, .. } => after,
            Op::Delete { target, .. } => Some(target),
        }
    }
}

/// Outcome of integrating a (possibly remote) op.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Integrated {
    /// Applied now (and may have unblocked buffered ops).
    Applied,
    /// Already known with the same payload; idempotent no-op.
    Duplicate,
    /// The id is already known with a *different* payload
    /// (proof9). Silent first-wins diverged replicas that saw
    /// the payloads in opposite orders, and a buffered forged
    /// op poisoned the legitimate op's id forever; the host
    /// must treat this as a peer/protocol fault, not a retry.
    Conflict,
    /// Causal dependency missing; held in the pending buffer.
    Buffered,
    /// Refused: a cap was hit or the op is malformed.
    Refused,
}

#[derive(Clone, Debug)]
struct Element {
    id: Id,
    after: Option<Id>,
    ch: char,
    ts: u64,
    deleted_by: Option<Id>,
}

/// Counts-only summary for status/audit (never text).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CrdtStats {
    pub elements: usize,
    pub live: usize,
    pub tombstones: usize,
    pub pending: usize,
    pub actors: usize,
    pub applied_ops: u64,
    pub duplicate_ops: u64,
    pub conflict_ops: u64,
    pub refused_ops: u64,
}

impl CrdtStats {
    pub fn summary(&self) -> String {
        format!(
            "{} live, {} tombstones, {} pending, {} actors",
            self.live, self.tombstones, self.pending, self.actors
        )
    }
}

/// One replica. `actor` is this replica's own id for local ops.
pub struct Crdt {
    actor: u32,
    next_seq: u64,
    clock: u64,
    elements: HashMap<Id, Element>,
    /// children[anchor] keyed by descending (ts, actor, seq)
    /// (RGA order). A tree map, not a Vec: inserting each new
    /// highest-ts sibling at Vec position 0 was quadratic
    /// memmove within the element cap.
    children: HashMap<Option<Id>, BTreeMap<Reverse<(u64, u32, u64)>, Id>>,
    /// Buffered ops by id, plus an index from causal
    /// dependency to the op ids waiting on it. A plain Vec
    /// made the duplicate check, every drain pass, and GC's
    /// anchored-on check scan the whole buffer per op /
    /// per tombstone (quadratic at MAX_PENDING).
    pending: HashMap<Id, Op>,
    /// Delete op id -> target, for payload-conflict checks on
    /// duplicate deletes (the element only records the first
    /// deleter). Pruned with its tombstone at GC, after which
    /// a duplicate delete is unverifiable and stays Duplicate.
    delete_targets: HashMap<Id, Id>,
    waiting: HashMap<Id, Vec<Id>>,
    /// Maintained pending aggregates for admission checks:
    /// rescanning the buffer per integrate near a cap was
    /// quadratic in pending size.
    pending_actor_counts: HashMap<u32, usize>,
    pending_inserts: usize,
    seen: BTreeSet<Id>,
    /// Highest contiguous seq integrated per actor.
    vector: BTreeMap<u32, u64>,
    /// Integrated seqs above the contiguous frontier, per actor.
    ahead: BTreeMap<u32, BTreeSet<u64>>,
    stats: CrdtStats,
}

impl Crdt {
    pub fn new(actor: u32) -> Self {
        Crdt {
            actor,
            next_seq: 1,
            clock: 0,
            elements: HashMap::new(),
            children: HashMap::new(),
            pending: HashMap::new(),
            delete_targets: HashMap::new(),
            waiting: HashMap::new(),
            pending_actor_counts: HashMap::new(),
            pending_inserts: 0,
            seen: BTreeSet::new(),
            vector: BTreeMap::new(),
            ahead: BTreeMap::new(),
            stats: CrdtStats::default(),
        }
    }

    pub fn actor(&self) -> u32 {
        self.actor
    }

    fn fresh_id(&mut self) -> Option<Id> {
        let seq = self.next_seq;
        self.next_seq = seq.checked_add(1)?;
        Some(Id {
            actor: self.actor,
            seq,
        })
    }

    /// Visible element ids in document order (tombstones
    /// skipped, but their subtrees still walked).
    fn ordered_ids(&self) -> Vec<Id> {
        let mut out = Vec::with_capacity(self.elements.len());
        // Iterative DFS; depth is bounded by element count but a
        // hostile chain must not overflow the call stack.
        let mut stack: Vec<Id> = Vec::new();
        if let Some(roots) = self.children.get(&None) {
            stack.extend(roots.values().rev());
        }
        while let Some(id) = stack.pop() {
            out.push(id);
            if let Some(kids) = self.children.get(&Some(id)) {
                stack.extend(kids.values().rev());
            }
        }
        out
    }

    /// The current visible text.
    pub fn text(&self) -> String {
        let mut s = String::new();
        for id in self.ordered_ids() {
            if let Some(el) = self.elements.get(&id) {
                if el.deleted_by.is_none() {
                    s.push(el.ch);
                }
            }
        }
        s
    }

    pub fn live_len(&self) -> usize {
        self.elements
            .values()
            .filter(|e| e.deleted_by.is_none())
            .count()
    }

    /// Anchor for a local insert at visible char index `at`:
    /// the element just left of the caret (tombstone or not —
    /// anchoring on the nearest preceding element in full order
    /// keeps concurrent-insert ordering stable), or `None` at 0.
    fn anchor_at(&self, at: usize) -> Option<Option<Id>> {
        if at == 0 {
            return Some(None);
        }
        let mut live_seen = 0usize;
        let mut last: Option<Id> = None;
        for id in self.ordered_ids() {
            if live_seen == at {
                return Some(last);
            }
            last = Some(id);
            if self
                .elements
                .get(&id)
                .is_some_and(|e| e.deleted_by.is_none())
            {
                live_seen += 1;
            }
        }
        if live_seen == at {
            Some(last)
        } else {
            None // past the end
        }
    }

    /// Insert `text` at visible char index `at`. Returns the ops
    /// to broadcast (already integrated locally), or `None` if
    /// `at` is out of range / a cap refuses the batch whole.
    pub fn insert_local(&mut self, at: usize, text: &str) -> Option<Vec<Op>> {
        let chars: Vec<char> = text.chars().take(MAX_BATCH + 1).collect();
        if chars.len() > MAX_BATCH
            || self.elements.len().saturating_add(chars.len()) > MAX_ELEMENTS
            || self.seen.len().saturating_add(chars.len()) > MAX_SEEN
        {
            return None;
        }
        let mut anchor = self.anchor_at(at)?;
        // Pre-check seq space so a batch never half-applies.
        self.next_seq.checked_add(chars.len() as u64)?;
        // Pre-check clock space against the same bound
        // `integrate` enforces on peers: a remote ts at the
        // bound pinned the local clock and the next local
        // insert applied locally but was refused by every
        // peer (proof14). Refuse the batch whole instead.
        // Remote clock adoption is capped below MAX_TS
        // (proof24), so this only trips after ~1M local
        // inserts past a bound-ts op, never immediately.
        if self.clock.saturating_add(chars.len() as u64) > MAX_TS {
            return None;
        }
        let mut ops = Vec::with_capacity(chars.len());
        for ch in chars {
            let id = self.fresh_id()?;
            self.clock = self.clock.saturating_add(1);
            let op = Op::Insert {
                id,
                after: anchor,
                ch,
                ts: self.clock,
            };
            self.apply(op);
            ops.push(op);
            anchor = Some(id);
        }
        Some(ops)
    }

    /// Delete the visible char at index `at`. Returns the op to
    /// broadcast, or `None` if out of range.
    pub fn delete_local(&mut self, at: usize) -> Option<Op> {
        if self.seen.len() >= MAX_SEEN {
            return None;
        }
        let target = self
            .ordered_ids()
            .into_iter()
            .filter(|id| {
                self.elements
                    .get(id)
                    .is_some_and(|e| e.deleted_by.is_none())
            })
            .nth(at)?;
        let id = self.fresh_id()?;
        let op = Op::Delete { id, target };
        self.apply(op);
        Some(op)
    }

    /// Delete a visible char range `[start, end)`.
    pub fn delete_range_local(&mut self, start: usize, end: usize) -> Option<Vec<Op>> {
        if start > end
            || end > self.live_len()
            || self.seen.len().saturating_add(end - start) > MAX_SEEN
        {
            return None;
        }
        let targets: Vec<Id> = self
            .ordered_ids()
            .into_iter()
            .filter(|id| {
                self.elements
                    .get(id)
                    .is_some_and(|e| e.deleted_by.is_none())
            })
            .skip(start)
            .take(end - start)
            .collect();
        self.next_seq.checked_add(targets.len() as u64)?;
        let mut ops = Vec::with_capacity(targets.len());
        for target in targets {
            let id = self.fresh_id()?;
            let op = Op::Delete { id, target };
            self.apply(op);
            ops.push(op);
        }
        Some(ops)
    }

    /// Already integrated? Contiguous seqs are covered by the
    /// version-vector frontier; `seen` only retains the
    /// non-contiguous remainder, so it stays bounded by
    /// [`MAX_SEEN`] instead of growing with every applied op.
    fn is_seen(&self, id: Id) -> bool {
        self.seen.contains(&id) || self.vector.get(&id.actor).is_some_and(|&f| id.seq <= f)
    }

    fn note_integrated(&mut self, id: Id) {
        self.stats.applied_ops = self.stats.applied_ops.saturating_add(1);
        let frontier = self.vector.entry(id.actor).or_insert(0);
        if id.seq == frontier.saturating_add(1) {
            *frontier = id.seq;
            if let Some(set) = self.ahead.get_mut(&id.actor) {
                while set.remove(&frontier.saturating_add(1)) {
                    *frontier += 1;
                    // Now covered by the frontier; prune `seen`.
                    // Each seq is pruned once, so this is
                    // amortized O(1) per integrated op.
                    self.seen.remove(&Id {
                        actor: id.actor,
                        seq: *frontier,
                    });
                }
            }
        } else if id.seq > *frontier {
            self.seen.insert(id);
            self.ahead.entry(id.actor).or_default().insert(id.seq);
        }
        // Keep local seq ahead of anything echoed back to us.
        if id.actor == self.actor && id.seq >= self.next_seq {
            self.next_seq = id.seq.saturating_add(1);
        }
    }

    /// Integrate an op whose dependency is present (or a local
    /// op). Caller guarantees it is not a duplicate.
    fn apply(&mut self, op: Op) {
        match op {
            Op::Insert { id, after, ch, ts } => {
                // Cap adopted clock below MAX_TS (proof24):
                // a bound-ts op must not pin the clock at
                // the local-insert limit. Local ops arrive
                // with clock already advanced to ts, so the
                // max() keeps local monotonicity intact.
                self.clock = self.clock.max(ts.min(MAX_ADOPTED_CLOCK));
                self.elements.insert(
                    id,
                    Element {
                        id,
                        after,
                        ch,
                        ts,
                        deleted_by: None,
                    },
                );
                self.children
                    .entry(after)
                    .or_default()
                    .insert(Reverse((ts, id.actor, id.seq)), id);
            }
            Op::Delete { id, target } => {
                // Record only the delete that actually
                // tombstones: recording every redundant delete
                // grew delete_targets without bound (contiguous
                // seqs advance the frontier, so the seen cap
                // never trips; pruning waited on GC). Redundant
                // deletes are unverifiable duplicates, like
                // GC'd ones. The map is now bounded by elements.
                if let Some(el) = self.elements.get_mut(&target) {
                    if el.deleted_by.is_none() {
                        el.deleted_by = Some(id);
                        self.delete_targets.insert(id, target);
                    }
                }
            }
        }
        self.note_integrated(op.id());
    }

    fn dependency_met(&self, op: &Op) -> bool {
        match op.dependency() {
            None => true,
            Some(dep) => self.elements.contains_key(&dep),
        }
    }

    /// Would applying `op` right now breach a cap? Checked both
    /// at admission and again when a buffered op drains, so the
    /// pending buffer can never smuggle ops past the caps.
    fn apply_cap_refused(&self, op: &Op) -> bool {
        let actor = op.id().actor;
        if actor != self.actor
            && !self.vector.contains_key(&actor)
            && self.vector.len() + usize::from(!self.vector.contains_key(&self.actor)) >= MAX_ACTORS
        {
            return true;
        }
        if matches!(op, Op::Insert { .. }) && self.elements.len() >= MAX_ELEMENTS {
            return true;
        }
        // A non-contiguous op occupies `seen`/`ahead` until its
        // gap fills; refuse past the cap (deletes included).
        let frontier = self.vector.get(&actor).copied().unwrap_or(0);
        op.id().seq > frontier.saturating_add(1) && self.seen.len() >= MAX_SEEN
    }

    /// Admission check for an incoming op, reserving room for
    /// everything already buffered: pending actors count toward
    /// [`MAX_ACTORS`], pending inserts toward [`MAX_ELEMENTS`],
    /// and pending ops toward [`MAX_SEEN`], so a later drain
    /// cannot overshoot any cap. The exact pending scans only
    /// run near a cap, keeping the common path O(1).
    fn admission_cap_refused(&self, op: &Op) -> bool {
        if self.apply_cap_refused(op) {
            return true;
        }
        let actor = op.id().actor;
        if actor != self.actor
            && !self.vector.contains_key(&actor)
            && self.vector.len() + self.pending.len() + 1 >= MAX_ACTORS
        {
            // Distinct actors that exist only in the buffer
            // (maintained counts; distinct pending actors are
            // themselves bounded by the actor cap).
            let pending_only = self
                .pending_actor_counts
                .keys()
                .filter(|a| **a != self.actor && !self.vector.contains_key(a))
                .count();
            let tracked = self.vector.len()
                + usize::from(!self.vector.contains_key(&self.actor))
                + pending_only;
            if !self.pending_actor_counts.contains_key(&actor) && tracked >= MAX_ACTORS {
                return true;
            }
        }
        if matches!(op, Op::Insert { .. })
            && self.elements.len() + self.pending.len() >= MAX_ELEMENTS
        {
            if self.elements.len() + self.pending_inserts >= MAX_ELEMENTS {
                return true;
            }
        }
        let frontier = self.vector.get(&actor).copied().unwrap_or(0);
        op.id().seq > frontier.saturating_add(1) && self.seen.len() + self.pending.len() >= MAX_SEEN
    }

    /// Integrate a remote (or echoed) op with causal buffering.
    pub fn integrate(&mut self, op: Op) -> Integrated {
        // A Lamport ts past MAX_TS would pin the local clock
        // (proof24: the old near-u64::MAX bound admitted an
        // op after which every local insert refused).
        if op.id().seq == 0
            || op.id().seq == u64::MAX
            || matches!(op, Op::Insert { ts, .. } if ts > MAX_TS)
        {
            self.stats.refused_ops = self.stats.refused_ops.saturating_add(1);
            return Integrated::Refused;
        }
        if self.is_seen(op.id()) || self.pending.contains_key(&op.id()) {
            if self.payload_conflicts(&op) {
                self.stats.conflict_ops = self.stats.conflict_ops.saturating_add(1);
                return Integrated::Conflict;
            }
            self.stats.duplicate_ops = self.stats.duplicate_ops.saturating_add(1);
            return Integrated::Duplicate;
        }
        // Self-dependency (proof22): an op anchored on /
        // deleting itself waits on itself and buffered
        // forever instead of being refused. Checked after
        // the duplicate/conflict check so a forged
        // self-delete reusing a known id still surfaces
        // as a conflict (proof9).
        if op.dependency() == Some(op.id()) {
            self.stats.refused_ops = self.stats.refused_ops.saturating_add(1);
            return Integrated::Refused;
        }
        // Impossible / cyclic dependencies (proof23 batch
        // 2): a dependency on seq 0 or u64::MAX can never
        // integrate, and a cycle through pending ops waits
        // on itself forever. Both buffered permanently,
        // occupying MAX_PENDING slots.
        if let Some(dep) = op.dependency() {
            if dep.seq == 0 || dep.seq == u64::MAX {
                self.stats.refused_ops = self.stats.refused_ops.saturating_add(1);
                return Integrated::Refused;
            }
            let mut cursor = dep;
            for _ in 0..=self.pending.len() {
                if cursor == op.id() {
                    self.stats.refused_ops = self.stats.refused_ops.saturating_add(1);
                    return Integrated::Refused;
                }
                match self
                    .pending
                    .get(&cursor)
                    .and_then(|pending| pending.dependency())
                {
                    Some(next) => cursor = next,
                    None => break,
                }
            }
        }
        // Dependency seen but absent as an element: it was
        // garbage-collected (or never was an element). An
        // insert anchored on it can never drain — buffering
        // it forever was a false "pending"; refuse honestly.
        // A delete of it is already effected, so it applies
        // as a no-op and advances the frontier.
        // Admission caps first: the seen-but-absent delete
        // path below applied before this check, so deletes of
        // one GC'd element from unbounded distinct actors each
        // created vector/seen entries past MAX_ACTORS/MAX_SEEN.
        if self.admission_cap_refused(&op) {
            self.stats.refused_ops = self.stats.refused_ops.saturating_add(1);
            return Integrated::Refused;
        }
        if let Some(dep) = op.dependency() {
            if !self.elements.contains_key(&dep) && self.is_seen(dep) {
                if matches!(op, Op::Insert { .. }) {
                    self.stats.refused_ops = self.stats.refused_ops.saturating_add(1);
                    return Integrated::Refused;
                }
                let applied_id = op.id();
                self.apply(op);
                self.drain_pending(Some(applied_id));
                return Integrated::Applied;
            }
        }
        if !self.dependency_met(&op) {
            if self.pending.len() >= MAX_PENDING {
                self.stats.refused_ops = self.stats.refused_ops.saturating_add(1);
                return Integrated::Refused;
            }
            self.buffer_op(op);
            return Integrated::Buffered;
        }
        let applied_id = op.id();
        self.apply(op);
        // Deletes drain too (proof9): ops anchored on a delete
        // op's id resolve once it applies instead of pending
        // forever.
        self.drain_pending(Some(applied_id));
        Integrated::Applied
    }

    /// Buffer an op whose dependency is missing, indexed by
    /// that dependency so drains touch only unblocked ops.
    fn buffer_op(&mut self, op: Op) {
        if let Some(dep) = op.dependency() {
            self.waiting.entry(dep).or_default().push(op.id());
        }
        *self.pending_actor_counts.entry(op.id().actor).or_insert(0) += 1;
        if matches!(op, Op::Insert { .. }) {
            self.pending_inserts += 1;
        }
        self.pending.insert(op.id(), op);
    }

    fn take_pending(&mut self, id: Id) -> Option<Op> {
        let op = self.pending.remove(&id)?;
        if let Some(count) = self.pending_actor_counts.get_mut(&op.id().actor) {
            *count -= 1;
            if *count == 0 {
                self.pending_actor_counts.remove(&op.id().actor);
            }
        }
        if matches!(op, Op::Insert { .. }) {
            self.pending_inserts -= 1;
        }
        Some(op)
    }

    /// Retry buffered ops unblocked by `ready` (a newly
    /// integrated element id), cascading to ops they unblock.
    /// `None` retries everything whose dependency is present
    /// (defense in depth for ops buffered without admission).
    /// Caps are rechecked per op: a buffered op that would
    /// now breach [`MAX_ACTORS`]/[`MAX_ELEMENTS`]/[`MAX_SEEN`]
    /// is dropped and counted refused rather than applied.
    fn drain_pending(&mut self, ready: Option<Id>) {
        let mut queue: Vec<Id> = Vec::new();
        match ready {
            Some(id) => queue.push(id),
            None => {
                // Ops with no dependency should never buffer;
                // apply/drop them here so None really drains.
                let orphaned: Vec<Id> = self
                    .pending
                    .values()
                    .filter(|op| op.dependency().is_none())
                    .map(|op| op.id())
                    .collect();
                for id in orphaned {
                    if let Some(op) = self.take_pending(id) {
                        self.drain_one(op, &mut queue);
                    }
                }
                queue.extend(
                    self.waiting
                        .keys()
                        .filter(|dep| self.elements.contains_key(dep) || self.is_seen(**dep))
                        .copied()
                        .collect::<Vec<_>>(),
                );
            }
        }
        while let Some(dep) = queue.pop() {
            let Some(waiters) = self.waiting.remove(&dep) else {
                continue;
            };
            for id in waiters {
                if let Some(op) = self.take_pending(id) {
                    self.drain_one(op, &mut queue);
                }
            }
        }
    }

    fn drain_one(&mut self, op: Op, queue: &mut Vec<Id>) {
        if self.is_seen(op.id()) {
            return;
        }
        if self.apply_cap_refused(&op) {
            self.stats.refused_ops = self.stats.refused_ops.saturating_add(1);
            return;
        }
        // Dependency seen but absent as an element (a delete
        // op id, or GC'd): an insert anchored there can never
        // land — refuse it instead of pending forever; a
        // delete of it is already effected (proof9).
        if let Some(dep) = op.dependency() {
            if !self.elements.contains_key(&dep) && self.is_seen(dep) {
                if matches!(op, Op::Insert { .. }) {
                    self.stats.refused_ops = self.stats.refused_ops.saturating_add(1);
                    return;
                }
                let id = op.id();
                self.apply(op);
                queue.push(id);
                return;
            }
        }
        let id = op.id();
        self.apply(op);
        queue.push(id);
    }

    /// True when `op`'s id is known with a different payload.
    /// Unverifiable ids (GC'd, frontier-only) are not conflicts.
    fn payload_conflicts(&self, op: &Op) -> bool {
        if let Some(known) = self.pending.get(&op.id()) {
            return known != op;
        }
        match *op {
            Op::Insert { id, after, ch, ts } => match self.elements.get(&id) {
                Some(el) => el.after != after || el.ch != ch || el.ts != ts,
                // Known id, no element: it was a delete (or GC'd).
                None => self.delete_targets.contains_key(&id),
            },
            Op::Delete { id, target } => match self.delete_targets.get(&id) {
                Some(known) => *known != target,
                None => self.elements.contains_key(&id),
            },
        }
    }

    /// This replica's version vector (actor → highest contiguous
    /// seq integrated). Exchange these for GC stability checks
    /// and for anti-entropy ("send me ops after my vector").
    pub fn version_vector(&self) -> BTreeMap<u32, u64> {
        self.vector.clone()
    }

    /// Has this replica integrated `id` (or a later contiguous
    /// seq from the same actor)?
    pub fn has_seen(&self, id: Id) -> bool {
        self.seen.contains(&id) || self.vector.get(&id.actor).is_some_and(|&f| id.seq <= f)
    }

    /// Drop tombstones that are causally stable: every vector in
    /// `replica_vectors` (which should include this replica's
    /// own and every peer's latest) has passed both the insert
    /// and the delete, and no element is anchored on the
    /// tombstone. Returns how many were collected. Dropping a
    /// tombstone that still has children would orphan them, so
    /// those stay until their subtrees are collected first —
    /// repeated calls peel chains leaf-up.
    pub fn collect_garbage(&mut self, replica_vectors: &[BTreeMap<u32, u64>]) -> usize {
        if replica_vectors.is_empty() {
            return 0;
        }
        // Refuse unless this replica has integrated everything
        // the supplied vectors cover: a peer vector may cover
        // an in-flight insert anchored on a tombstone we have
        // not seen yet, and dropping it would orphan that
        // insert permanently (divergence).
        let dominated = replica_vectors.iter().all(|v| {
            v.iter()
                .all(|(actor, seq)| self.vector.get(actor).is_some_and(|f| f >= seq))
        });
        if !dominated {
            return 0;
        }
        // Collapse the supplied vectors to the per-actor
        // minimum frontier once (proof22): checking every
        // vector per tombstone was tombstones x vectors.
        // An actor missing from any vector is not stable.
        let mut collapsed: BTreeMap<u32, u64> = replica_vectors[0].clone();
        for vector in &replica_vectors[1..] {
            collapsed.retain(|actor, frontier| match vector.get(actor) {
                Some(&other) => {
                    *frontier = (*frontier).min(other);
                    true
                }
                None => false,
            });
            if collapsed.is_empty() {
                break;
            }
        }
        let stable = |id: Id| collapsed.get(&id.actor).is_some_and(|&f| f >= id.seq);
        let mut doomed: Vec<Id> = Vec::new();
        for el in self.elements.values() {
            let Some(deleter) = el.deleted_by else {
                continue;
            };
            let has_children = self
                .children
                .get(&Some(el.id))
                .is_some_and(|c| !c.is_empty())
                || self.waiting.get(&el.id).is_some_and(|w| !w.is_empty());
            if !has_children && stable(el.id) && stable(deleter) {
                doomed.push(el.id);
            }
        }
        let mut removed = 0;
        for id in doomed {
            if let Some(el) = self.elements.remove(&id) {
                if let Some(deleter) = el.deleted_by {
                    self.delete_targets.remove(&deleter);
                }
                if let Some(siblings) = self.children.get_mut(&el.after) {
                    siblings.remove(&Reverse((el.ts, id.actor, id.seq)));
                }
                self.children.remove(&Some(id));
                removed += 1;
            }
        }
        removed
    }

    /// Merge another replica's full state (state-based sync for
    /// a late joiner): integrates every element/delete it knows
    /// that we don't, in causal order. Returns ops applied.
    /// Elements whose anchor we still lack after the pass stay
    /// buffered via the pending path.
    pub fn merge_state(&mut self, other: &Crdt) -> usize {
        let mut ops: Vec<Op> = Vec::new();
        for el in other.elements.values() {
            ops.push(Op::Insert {
                id: el.id,
                after: el.after,
                ch: el.ch,
                ts: el.ts,
            });
            if let Some(deleter) = el.deleted_by {
                ops.push(Op::Delete {
                    id: deleter,
                    target: el.id,
                });
            }
        }
        // Inserts before deletes, lower seq first: dependencies
        // (anchors have smaller causal history) mostly resolve
        // in one pass; the pending buffer catches the rest.
        // Buffered ops the source knows about travel too, or a
        // late joiner silently misses them.
        ops.extend(other.pending.values().copied());
        ops.sort_by_key(|op| (matches!(op, Op::Delete { .. }), op.id().seq, op.id().actor));
        let mut applied = 0;
        let mut refused_actors: std::collections::BTreeSet<u32> = Default::default();
        for op in ops {
            match self.integrate(op) {
                Integrated::Applied => applied += 1,
                // Conflict blocks adoption too: adopting the
                // frontier over a conflicting insert marked the
                // legitimate later ops seen, losing them as
                // duplicates forever.
                Integrated::Refused | Integrated::Conflict => {
                    refused_actors.insert(op.id().actor);
                }
                _ => {}
            }
        }
        // Adopt the source's version frontier and ahead/seen
        // set. Transferring only surviving elements lost the
        // record of GC'd inserts/deletes: a late joiner
        // merging from a GC'd replica re-applied the original
        // insert as fresh and resurrected deleted text.
        // Actors with cap-refused ops keep their old frontier
        // (adopting it would mark live data seen and lose it
        // permanently), and adoption never covers an op still
        // pending here (drain would drop it as a duplicate).
        // Adopt the source clock only on a clean merge
        // (proof22): a conflicting/refused bound-ts insert
        // in the source pinned the local clock through
        // state sync even though the op itself was
        // rejected, disabling insert_local forever.
        // Applied inserts already raised the clock via
        // `apply`; this covers GC'd history on clean
        // merges.
        if refused_actors.is_empty() {
            // Same adopted-clock cap as `apply` (proof24):
            // a clean merge from a replica whose clock sits
            // at MAX_TS must not pin local inserts either.
            self.clock = self.clock.max(other.clock.min(MAX_ADOPTED_CLOCK));
        }
        for (&actor, &frontier) in &other.vector {
            if refused_actors.contains(&actor) {
                continue;
            }
            // Reserve the self slot like `apply_cap_refused`
            // (proof24): adopting foreign actors up to the
            // cap left no room for this replica's own id,
            // breaching MAX_ACTORS on the next local insert.
            if actor != self.actor
                && !self.vector.contains_key(&actor)
                && self.vector.len() + usize::from(!self.vector.contains_key(&self.actor))
                    >= MAX_ACTORS
            {
                continue;
            }
            let mut adopt = frontier;
            for pending in self.pending.values() {
                if pending.id().actor == actor && pending.id().seq <= adopt {
                    adopt = adopt.min(pending.id().seq.saturating_sub(1));
                }
            }
            let entry = self.vector.entry(actor).or_insert(0);
            if adopt > *entry {
                *entry = adopt;
            }
            if actor == self.actor && *entry >= self.next_seq {
                self.next_seq = entry.saturating_add(1);
            }
        }
        for &id in &other.seen {
            if refused_actors.contains(&id.actor)
                || self.pending.contains_key(&id)
                || self.is_seen(id)
                || self.seen.len() >= MAX_SEEN
            {
                continue;
            }
            // Self-slot reserve, as in the vector loop above.
            if id.actor != self.actor
                && !self.vector.contains_key(&id.actor)
                && self.vector.len() + usize::from(!self.vector.contains_key(&self.actor))
                    >= MAX_ACTORS
            {
                continue;
            }
            self.vector.entry(id.actor).or_insert(0);
            self.seen.insert(id);
            self.ahead.entry(id.actor).or_default().insert(id.seq);
        }
        // Prune seen/ahead now covered by adopted frontiers,
        // and drop pending inserts anchored on elements the
        // adopted frontier proves were GC'd.
        let covered: Vec<Id> = self
            .seen
            .iter()
            .copied()
            .filter(|id| self.vector.get(&id.actor).is_some_and(|&f| id.seq <= f))
            .collect();
        for id in covered {
            self.seen.remove(&id);
            if let Some(set) = self.ahead.get_mut(&id.actor) {
                set.remove(&id.seq);
            }
        }
        let orphaned: Vec<Id> = self
            .pending
            .values()
            .filter(|op| {
                op.dependency()
                    .is_some_and(|dep| !self.elements.contains_key(&dep) && self.is_seen(dep))
            })
            .map(|op| op.id())
            .collect();
        for id in orphaned {
            if let Some(op) = self.take_pending(id) {
                if matches!(op, Op::Insert { .. }) || self.apply_cap_refused(&op) {
                    self.stats.refused_ops = self.stats.refused_ops.saturating_add(1);
                } else {
                    // Delete of a seen-but-absent target is
                    // already effected; applying advances the
                    // frontier instead of pending forever.
                    self.apply(op);
                }
            }
        }
        applied
    }

    pub fn stats(&self) -> CrdtStats {
        let tombstones = self
            .elements
            .values()
            .filter(|e| e.deleted_by.is_some())
            .count();
        CrdtStats {
            elements: self.elements.len(),
            live: self.elements.len() - tombstones,
            tombstones,
            pending: self.pending.len(),
            actors: self.vector.len(),
            ..self.stats
        }
    }

    /// Encode an op as one compact line for a wire/log format:
    /// `i <actor> <seq> <after_actor|-1> <after_seq> <char_code> <ts>`
    /// or `d <actor> <seq> <target_actor> <target_seq>`.
    pub fn encode_op(op: &Op) -> String {
        match *op {
            Op::Insert { id, after, ch, ts } => {
                let (aa, aseq) = after.map_or((-1i64, 0u64), |a| (a.actor as i64, a.seq));
                format!(
                    "i {} {} {} {} {} {}",
                    id.actor, id.seq, aa, aseq, ch as u32, ts
                )
            }
            Op::Delete { id, target } => {
                format!("d {} {} {} {}", id.actor, id.seq, target.actor, target.seq)
            }
        }
    }

    /// Decode one [`Crdt::encode_op`] line. `None` on any
    /// malformation or non-canonical spelling (bad numbers,
    /// invalid char, seq 0/MAX, sign/leading-zero aliases).
    pub fn decode_op(line: &str) -> Option<Op> {
        // Canonical spelling only, exactly what encode_op
        // emits: single-space fields, decimal without sign or
        // leading zeros. Aliases (`+1`, `01`, any negative
        // anchor with an ignored seq, trim-repaired
        // whitespace) let one op travel under many spellings.
        fn canonical_u64(s: &str) -> Option<u64> {
            // Length before scanning (proof23 batch 2): a
            // canonical u64 is at most 20 digits.
            if s.is_empty()
                || s.len() > 20
                || !s.bytes().all(|b| b.is_ascii_digit())
                || (s.len() > 1 && s.starts_with('0'))
            {
                return None;
            }
            s.parse().ok()
        }
        // A canonical op line is well under 200 bytes; cap
        // before collecting fields (proof23 batch 2: a
        // space flood allocated a field vec per space).
        if line.len() > 256 {
            return None;
        }
        let fields: Vec<&str> = line.split(' ').collect();
        if fields.iter().any(|f| f.is_empty()) {
            return None;
        }
        let num = |i: usize| canonical_u64(fields.get(i)?);
        let actor = u32::try_from(num(1)?).ok()?;
        let seq = num(2)?;
        if seq == 0 || seq == u64::MAX {
            return None;
        }
        let id = Id { actor, seq };
        match fields[0] {
            "i" => {
                if fields.len() != 7 {
                    return None;
                }
                let after = if fields[3] == "-1" {
                    if num(4)? != 0 {
                        return None;
                    }
                    None
                } else {
                    let after_actor = u32::try_from(canonical_u64(fields[3])?).ok()?;
                    let after_seq = num(4)?;
                    if after_seq == 0 || after_seq == u64::MAX {
                        return None;
                    }
                    Some(Id {
                        actor: after_actor,
                        seq: after_seq,
                    })
                };
                if after == Some(id) {
                    return None;
                }
                let code = u32::try_from(num(5)?).ok()?;
                let ch = char::from_u32(code)?;
                let ts = num(6)?;
                // Same admission bound as `integrate`
                // (proof22, lowered proof24): decode admitted
                // clock-pinning timestamps integrate refuses.
                if ts > MAX_TS {
                    return None;
                }
                Some(Op::Insert { id, after, ch, ts })
            }
            "d" => {
                if fields.len() != 5 {
                    return None;
                }
                let t_actor = u32::try_from(num(3)?).ok()?;
                let t_seq = num(4)?;
                if t_seq == 0 || t_seq == u64::MAX {
                    return None;
                }
                let target = Id {
                    actor: t_actor,
                    seq: t_seq,
                };
                if target == id {
                    return None;
                }
                Some(Op::Delete { id, target })
            }
            _ => None,
        }
    }
}

/// Build a replica pre-loaded with `text` as if `actor` typed it
/// (bootstrap / import). Refuses over-cap text whole.
pub fn from_text(actor: u32, text: &str) -> Option<Crdt> {
    if text.chars().count() > MAX_ELEMENTS {
        return None;
    }
    let mut c = Crdt::new(actor);
    // Insert in batches so the batch cap doesn't refuse imports.
    let mut at = 0usize;
    let mut rest = text;
    while !rest.is_empty() {
        let take: usize = rest
            .char_indices()
            .nth(MAX_BATCH)
            .map_or(rest.len(), |(i, _)| i);
        let (chunk, tail) = rest.split_at(take);
        c.insert_local(at, chunk)?;
        at += chunk.chars().count();
        rest = tail;
    }
    Some(c)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sync(a: &mut Crdt, b: &mut Crdt, ops: &[Op]) {
        for op in ops {
            b.integrate(*op);
        }
        let _ = a;
    }

    #[test]
    fn local_edit_round_trip() {
        let mut c = Crdt::new(1);
        c.insert_local(0, "hello").unwrap();
        assert_eq!(c.text(), "hello");
        c.insert_local(5, " world").unwrap();
        c.delete_local(0).unwrap();
        assert_eq!(c.text(), "ello world");
        c.delete_range_local(0, 4).unwrap();
        assert_eq!(c.text(), " world");
        assert!(c.insert_local(99, "x").is_none());
        assert!(c.delete_local(99).is_none());
        assert!(c.delete_range_local(3, 2).is_none());
    }

    #[test]
    fn concurrent_inserts_converge_any_order() {
        let mut a = Crdt::new(1);
        let mut b = Crdt::new(2);
        let base = a.insert_local(0, "ac").unwrap();
        sync(&mut a, &mut b, &base);
        // Both insert between a and c concurrently.
        let oa = a.insert_local(1, "X").unwrap();
        let ob = b.insert_local(1, "Y").unwrap();
        sync(&mut a, &mut b, &oa);
        sync(&mut b, &mut a, &ob);
        assert_eq!(a.text(), b.text());
        assert_eq!(a.text().len(), 4);
        // Deterministic: both stamped ts=3 (Lamport, after
        // observing a,c); higher actor wins the tie -> Y first.
        assert_eq!(a.text(), "aYXc");
    }

    #[test]
    fn out_of_order_and_duplicates_buffer() {
        let mut a = Crdt::new(1);
        let ops = a.insert_local(0, "abc").unwrap();
        let del = a.delete_local(1).unwrap();
        let mut b = Crdt::new(2);
        // Reverse delivery: delete first, then c, b, a.
        assert_eq!(b.integrate(del), Integrated::Buffered);
        assert_eq!(b.integrate(ops[2]), Integrated::Buffered);
        assert_eq!(b.integrate(ops[2]), Integrated::Duplicate);
        assert_eq!(b.integrate(ops[1]), Integrated::Buffered);
        assert_eq!(b.integrate(ops[0]), Integrated::Applied);
        assert_eq!(b.text(), "ac");
        assert_eq!(b.stats().pending, 0);
        assert_eq!(b.integrate(ops[0]), Integrated::Duplicate);
    }

    #[test]
    fn version_vector_tracks_contiguity() {
        let mut b = Crdt::new(9);
        let mk = |seq| Op::Insert {
            id: Id { actor: 1, seq },
            after: if seq == 1 {
                None
            } else {
                Some(Id {
                    actor: 1,
                    seq: seq - 1,
                })
            },
            ch: 'x',
            ts: seq,
        };
        b.integrate(mk(1));
        b.integrate(mk(3)); // buffered (needs 2), vector stays 1
        assert_eq!(b.version_vector().get(&1), Some(&1));
        b.integrate(mk(2)); // fills gap, drains 3
        assert_eq!(b.version_vector().get(&1), Some(&3));
        assert!(b.has_seen(Id { actor: 1, seq: 2 }));
    }

    #[test]
    fn gc_only_when_stable_and_childless() {
        let mut a = Crdt::new(1);
        a.insert_local(0, "ab").unwrap();
        a.delete_local(1).unwrap(); // tombstone b (childless)
        let mine = a.version_vector();
        // A lagging peer vector blocks GC.
        let lagging: BTreeMap<u32, u64> = [(1, 1)].into_iter().collect();
        assert_eq!(a.collect_garbage(&[mine.clone(), lagging]), 0);
        assert_eq!(a.collect_garbage(&[]), 0);
        assert_eq!(a.collect_garbage(&[mine]), 1);
        assert_eq!(a.text(), "a");
        assert_eq!(a.stats().tombstones, 0);
    }

    #[test]
    fn merge_state_late_joiner() {
        let mut a = from_text(1, "shared doc").unwrap();
        a.delete_range_local(0, 7).unwrap();
        let mut late = Crdt::new(2);
        late.merge_state(&a);
        assert_eq!(late.text(), "doc");
        assert_eq!(late.stats().tombstones, a.stats().tombstones);
    }

    #[test]
    fn encode_decode_round_trip_and_hostile() {
        let ops = [
            Op::Insert {
                id: Id { actor: 3, seq: 7 },
                after: None,
                ch: 'é',
                ts: 7,
            },
            Op::Insert {
                id: Id { actor: 3, seq: 8 },
                after: Some(Id { actor: 3, seq: 7 }),
                ch: '\n',
                ts: 8,
            },
            Op::Delete {
                id: Id { actor: 4, seq: 1 },
                target: Id { actor: 3, seq: 7 },
            },
        ];
        for op in ops {
            assert_eq!(Crdt::decode_op(&Crdt::encode_op(&op)), Some(op));
        }
        for bad in [
            "",
            "x 1 2",
            "i 1 0 -1 0 65 1",
            "i 1 18446744073709551615 -1 0 65 1",
            "i 1 2 -1 0 1114112 1",
            "i 1 2 -1 0 55296 1", // surrogate
            "d 1 2 3 0",
            "d 1 2 3 4 extra",
            "i -1 2 -1 0 65 1",
        ] {
            assert_eq!(Crdt::decode_op(bad), None, "{bad}");
        }
    }

    #[test]
    fn hostile_ops_refused_not_panicking() {
        let mut c = Crdt::new(1);
        assert_eq!(
            c.integrate(Op::Insert {
                id: Id {
                    actor: 2,
                    seq: u64::MAX
                },
                after: None,
                ch: 'x',
                ts: 1
            }),
            Integrated::Refused
        );
        // Self-anchored insert can never integrate; it is
        // refused rather than buffered forever (proof22).
        assert_eq!(
            c.integrate(Op::Insert {
                id: Id { actor: 2, seq: 5 },
                after: Some(Id { actor: 2, seq: 5 }),
                ch: 'x',
                ts: 5
            }),
            Integrated::Refused
        );
        assert_eq!(c.text(), "");
        // Delete of unknown target buffers; double delete is fine.
        c.insert_local(0, "a").unwrap();
        let d1 = c.delete_local(0).unwrap();
        let mut other = Crdt::new(3);
        other.merge_state(&c);
        assert_eq!(other.integrate(d1), Integrated::Duplicate);
    }

    #[test]
    fn pending_actor_flood_cannot_bypass_actor_cap() {
        // Regression: buffered inserts from 2,000 distinct
        // actors used to drain past MAX_ACTORS (actors=2001)
        // because pending actors weren't counted and drain
        // didn't recheck. Pending actors now reserve slots.
        let mut c = Crdt::new(1);
        let anchor = Id { actor: 100, seq: 1 };
        let mut refused = 0;
        for actor in 100..2100u32 {
            let op = Op::Insert {
                id: Id {
                    actor,
                    seq: if actor == 100 { 2 } else { 1 },
                },
                after: Some(anchor),
                ch: 'x',
                ts: 1,
            };
            if c.integrate(op) == Integrated::Refused {
                refused += 1;
            }
        }
        assert!(refused > 0, "actor flood was not refused");
        assert!(c.stats().pending <= MAX_ACTORS);
        // The anchor (an already-reserved pending actor) lands
        // and drains the buffer without breaching the cap.
        assert_eq!(
            c.integrate(Op::Insert {
                id: anchor,
                after: None,
                ch: 'a',
                ts: 1,
            }),
            Integrated::Applied
        );
        assert_eq!(c.stats().pending, 0);
        assert!(
            c.stats().actors <= MAX_ACTORS,
            "actors={}",
            c.stats().actors
        );
    }

    #[test]
    fn drain_pending_rechecks_caps() {
        // Even if ops reach the buffer without admission checks
        // (defense in depth), drain must not overshoot caps.
        let mut c = Crdt::new(1);
        c.insert_local(0, "a").unwrap();
        let anchor = Id { actor: 1, seq: 1 };
        for actor in 1000..3000u32 {
            c.buffer_op(Op::Insert {
                id: Id { actor, seq: 1 },
                after: Some(anchor),
                ch: 'x',
                ts: 1,
            });
        }
        c.drain_pending(None);
        assert_eq!(c.stats().pending, 0);
        assert_eq!(c.stats().actors, MAX_ACTORS);
        assert!(c.stats().refused_ops > 0);

        // Element cap on drain.
        let mut c = Crdt::new(1);
        c.insert_local(0, "a").unwrap();
        for seq in 1..=(MAX_ELEMENTS - 3) as u64 {
            let id = Id { actor: 50, seq };
            c.elements.insert(
                id,
                Element {
                    id,
                    after: None,
                    ch: 'y',
                    ts: 1,
                    deleted_by: None,
                },
            );
        }
        for seq in 1..=10u64 {
            c.buffer_op(Op::Insert {
                id: Id { actor: 60, seq },
                after: Some(anchor),
                ch: 'x',
                ts: 1,
            });
        }
        c.drain_pending(None);
        assert_eq!(c.stats().elements, MAX_ELEMENTS);
        assert_eq!(c.stats().pending, 0);
        assert!(c.stats().refused_ops > 0);
    }

    #[test]
    fn pending_inserts_reserve_element_cap() {
        let mut c = Crdt::new(1);
        for seq in 1..=(MAX_ELEMENTS - 10) as u64 {
            let id = Id { actor: 50, seq };
            c.elements.insert(
                id,
                Element {
                    id,
                    after: None,
                    ch: 'y',
                    ts: 1,
                    deleted_by: None,
                },
            );
        }
        let anchor = Id { actor: 61, seq: 1 };
        let mut buffered = 0;
        for seq in 1..=20u64 {
            if c.integrate(Op::Insert {
                id: Id { actor: 60, seq },
                after: Some(anchor),
                ch: 'x',
                ts: 1,
            }) == Integrated::Buffered
            {
                buffered += 1;
            }
        }
        // Admission reserves element slots for buffered inserts.
        assert!(buffered < 20, "buffered={buffered}");
        assert!(c.stats().elements + c.stats().pending <= MAX_ELEMENTS);
    }

    #[test]
    fn delete_flood_seen_set_is_bounded() {
        // Regression: applied deletes grew `seen` without any
        // cap. Contiguous deletes are now covered by the
        // version-vector frontier (seen stays empty, duplicates
        // still detected); gapped deletes occupy `seen` only up
        // to MAX_SEEN and are then refused.
        let mut c = Crdt::new(1);
        c.insert_local(0, "a").unwrap();
        let target = Id { actor: 1, seq: 1 };
        for seq in 1..=1000u64 {
            assert_eq!(
                c.integrate(Op::Delete {
                    id: Id { actor: 2, seq },
                    target,
                }),
                Integrated::Applied
            );
        }
        assert_eq!(c.seen.len(), 0);
        assert_eq!(c.version_vector().get(&2), Some(&1000));
        assert_eq!(
            c.integrate(Op::Delete {
                id: Id { actor: 2, seq: 500 },
                target,
            }),
            Integrated::Duplicate
        );

        let mut c = Crdt::new(1);
        c.insert_local(0, "a").unwrap();
        let mut refused = 0;
        for i in 0..(MAX_SEEN as u64 + 5) {
            // Even seqs only: frontier stuck at 0, all gapped.
            if c.integrate(Op::Delete {
                id: Id {
                    actor: 2,
                    seq: 2 * (i + 1),
                },
                target,
            }) == Integrated::Refused
            {
                refused += 1;
            }
        }
        assert_eq!(c.seen.len(), MAX_SEEN);
        assert!(refused > 0, "gapped delete flood was not refused");
    }

    #[test]
    fn interleaved_typing_converges() {
        // Two replicas type whole words at the same anchor
        // concurrently; RGA interleaves deterministically and
        // both sides agree byte-for-byte.
        let mut a = Crdt::new(1);
        let mut b = Crdt::new(2);
        let oa = a.insert_local(0, "cat").unwrap();
        let ob = b.insert_local(0, "dog").unwrap();
        for op in &ob {
            a.integrate(*op);
        }
        for op in &oa {
            b.integrate(*op);
        }
        assert_eq!(a.text(), b.text());
        assert_eq!(a.text().chars().count(), 6);
    }
    #[test]
    fn proof4_gc_orphan_clock_pin_and_pending_merge() {
        // GC must not drop a tombstone when a supplied vector
        // covers ops this replica has not integrated (an
        // in-flight insert may be anchored on it).
        let mut a = Crdt::new(1);
        let base = a.insert_local(0, "ab").unwrap();
        let mut b = Crdt::new(2);
        let mut c = Crdt::new(3);
        for op in &base {
            b.integrate(*op);
            c.integrate(*op);
        }
        let x = c.insert_local(2, "X").unwrap();
        let del = b.delete_local(1).unwrap();
        a.integrate(del);
        c.integrate(del);
        let vectors = vec![a.version_vector(), b.version_vector(), c.version_vector()];
        assert_eq!(
            a.collect_garbage(&vectors),
            0,
            "GC orphaned in-flight insert"
        );
        for op in &x {
            a.integrate(*op);
        }
        assert_eq!(a.text(), "aX");
        // Hostile Lamport ts at u64::MAX is refused, not pinning.
        let mut d = Crdt::new(1);
        let hostile = Op::Insert {
            id: Id { actor: 2, seq: 1 },
            after: None,
            ch: 'X',
            ts: u64::MAX,
        };
        assert_eq!(d.integrate(hostile), Integrated::Refused);
        d.insert_local(0, "Y").unwrap();
        assert_eq!(d.text(), "Y");
        // merge_state carries buffered ops too.
        let mut src = Crdt::new(9);
        let orphan = Op::Insert {
            id: Id { actor: 5, seq: 1 },
            after: Some(Id { actor: 6, seq: 1 }),
            ch: 'z',
            ts: 1,
        };
        assert_eq!(src.integrate(orphan), Integrated::Buffered);
        let mut late = Crdt::new(10);
        late.merge_state(&src);
        assert_eq!(late.stats().pending, 1);
    }
    #[test]
    fn proof7_pending_chain_gc_and_duplicate_floods() {
        // Reverse-order causal chain: drain_pending rescanned
        // the whole buffer per applied op (quadratic), the
        // duplicate check scanned pending per integrate, and
        // collect_garbage scanned pending per tombstone.
        let n = 9_000u64;
        let mut c = Crdt::new(1);
        for seq in (2..=n).rev() {
            let op = Op::Insert {
                id: Id { actor: 2, seq },
                after: Some(Id {
                    actor: 2,
                    seq: seq - 1,
                }),
                ch: 'x',
                ts: seq,
            };
            assert_eq!(c.integrate(op), Integrated::Buffered);
        }
        // Duplicate flood against a full pending buffer.
        let dup = Op::Insert {
            id: Id { actor: 2, seq: n },
            after: Some(Id {
                actor: 2,
                seq: n - 1,
            }),
            ch: 'x',
            ts: n,
        };
        for _ in 0..9_000 {
            assert_eq!(c.integrate(dup), Integrated::Duplicate);
        }
        let first = Op::Insert {
            id: Id { actor: 2, seq: 1 },
            after: None,
            ch: 'x',
            ts: 1,
        };
        assert_eq!(c.integrate(first), Integrated::Applied);
        assert_eq!(c.stats().pending, 0);
        assert_eq!(c.live_len(), n as usize);
        // Tombstones x pending scan in collect_garbage.
        let mut c2 = Crdt::new(1);
        let ops = c2.insert_local(0, &"y".repeat(9_000)).unwrap();
        for op in &ops {
            let _ = op;
        }
        c2.delete_range_local(0, 9_000).unwrap();
        for seq in 1..=9_000u64 {
            let op = Op::Insert {
                id: Id { actor: 3, seq },
                after: Some(Id { actor: 9, seq }),
                ch: 'z',
                ts: seq,
            };
            let _ = c2.integrate(op);
        }
        let vector = c2.version_vector();
        let _ = c2.collect_garbage(&[vector]);
    }
    #[test]
    fn proof8_merge_after_gc_does_not_resurrect() {
        // merge_state transferred elements but not the version
        // vector: a late joiner merging from a GC'd replica
        // re-applied the original insert as fresh.
        let mut a = Crdt::new(1);
        let ops = a.insert_local(0, "x").unwrap();
        let del = a.delete_range_local(0, 1).unwrap();
        assert_eq!(a.collect_garbage(&[a.version_vector()]), 1);
        let mut c = Crdt::new(3);
        c.merge_state(&a);
        assert_eq!(c.integrate(ops[0]), Integrated::Duplicate);
        assert_eq!(c.integrate(del[0]), Integrated::Duplicate);
        assert_eq!(c.text(), "");
        // An insert anchored on a GC'd tombstone buffered
        // forever; it can never drain and must be refused.
        let forged = Op::Insert {
            id: Id { actor: 9, seq: 1 },
            after: Some(ops[0].id()),
            ch: 'y',
            ts: 99,
        };
        assert_eq!(a.integrate(forged), Integrated::Refused);
        assert_eq!(a.stats().pending, 0);
    }
    #[test]
    fn proof9_duplicate_id_different_payload_is_conflict() {
        let mut c = Crdt::new(1);
        let insert = Op::Insert {
            id: Id { actor: 2, seq: 1 },
            after: None,
            ch: 'a',
            ts: 1,
        };
        assert_eq!(c.integrate(insert), Integrated::Applied);
        assert_eq!(c.integrate(insert), Integrated::Duplicate);
        // Same id, different payload: silent first-wins would
        // diverge replicas that saw the payloads in opposite
        // orders; it must surface as a conflict, not a duplicate.
        let forged = Op::Insert {
            id: Id { actor: 2, seq: 1 },
            after: None,
            ch: 'b',
            ts: 1,
        };
        assert_eq!(c.integrate(forged), Integrated::Conflict);
        let forged_delete = Op::Delete {
            id: Id { actor: 2, seq: 1 },
            target: Id { actor: 2, seq: 1 },
        };
        assert_eq!(c.integrate(forged_delete), Integrated::Conflict);
        assert_eq!(c.text(), "a");
        // Pending-id poisoning: a buffered forged op must not
        // make the legitimate op a silent duplicate either.
        let mut d = Crdt::new(1);
        let pending = Op::Insert {
            id: Id { actor: 3, seq: 5 },
            after: Some(Id { actor: 9, seq: 9 }),
            ch: 'x',
            ts: 1,
        };
        assert_eq!(d.integrate(pending), Integrated::Buffered);
        let legit = Op::Insert {
            id: Id { actor: 3, seq: 5 },
            after: None,
            ch: 'y',
            ts: 1,
        };
        assert_eq!(d.integrate(legit), Integrated::Conflict);
        assert_eq!(c.stats().conflict_ops, 2);
    }

    #[test]
    fn proof9_pending_insert_anchored_on_delete_drains() {
        // Insert anchored on a delete op's id, arriving before
        // the delete: once the delete applies the anchor is
        // known-absent, so the insert must resolve (refuse)
        // instead of pending forever.
        let mut a = Crdt::new(1);
        let ops = a.insert_local(0, "ab").unwrap();
        let del = a.delete_local(0).unwrap();
        let anchored = Op::Insert {
            id: Id { actor: 2, seq: 1 },
            after: Some(del.id()),
            ch: 'z',
            ts: 9,
        };
        let mut b = Crdt::new(3);
        assert_eq!(b.integrate(anchored), Integrated::Buffered);
        for op in &ops {
            b.integrate(*op);
        }
        assert_eq!(b.integrate(del), Integrated::Applied);
        assert_eq!(b.stats().pending, 0);
        assert_eq!(b.text(), "b");
    }

    #[test]
    fn proof10_delete_of_gcd_target_respects_actor_cap() {
        // The seen-but-absent (GC'd) delete path applied before
        // the admission caps were checked, so deletes of one
        // GC'd element from unbounded distinct actors each
        // created vector/seen/delete_targets entries.
        let mut c = Crdt::new(1);
        c.insert_local(0, "x").unwrap();
        c.delete_local(0).unwrap();
        let v = c.version_vector();
        assert_eq!(c.collect_garbage(&[v]), 1);
        let mut refused = 0;
        for actor in 2..2100u32 {
            let op = Op::Delete {
                id: Id { actor, seq: 100 },
                target: Id { actor: 1, seq: 1 },
            };
            if c.integrate(op) == Integrated::Refused {
                refused += 1;
            }
        }
        assert!(c.stats().actors <= MAX_ACTORS, "{}", c.stats().actors);
        assert!(refused > 0);
    }

    #[test]
    fn proof10_redundant_deletes_do_not_grow_delete_targets() {
        // Every applied delete was recorded in delete_targets,
        // pruned only when its tombstone GC'd: one actor sending
        // contiguous redundant deletes of the same element grew
        // the map without bound (frontier advances, so the
        // seen cap never trips).
        let mut c = Crdt::new(1);
        let ins = Op::Insert {
            id: Id { actor: 2, seq: 1 },
            after: None,
            ch: 'x',
            ts: 1,
        };
        assert_eq!(c.integrate(ins), Integrated::Applied);
        for seq in 1..=5000u64 {
            let del = Op::Delete {
                id: Id { actor: 3, seq },
                target: Id { actor: 2, seq: 1 },
            };
            assert_eq!(c.integrate(del), Integrated::Applied);
        }
        assert!(
            c.delete_targets.len() <= 1,
            "delete_targets grew to {}",
            c.delete_targets.len()
        );
        assert_eq!(c.text(), "");
    }

    #[test]
    fn proof10_merge_state_conflict_does_not_adopt_frontier() {
        // merge_state excluded only cap-refused actors from
        // frontier adoption. A conflicting insert still let the
        // source frontier be adopted, marking the legitimate
        // later ops seen so they were lost as duplicates.
        let mut a = Crdt::new(9);
        a.integrate(Op::Insert {
            id: Id { actor: 1, seq: 1 },
            after: None,
            ch: 'x',
            ts: 1,
        });
        let mut b = Crdt::new(8);
        b.integrate(Op::Insert {
            id: Id { actor: 1, seq: 1 },
            after: None,
            ch: 'y',
            ts: 1,
        });
        b.integrate(Op::Insert {
            id: Id { actor: 1, seq: 2 },
            after: Some(Id { actor: 1, seq: 1 }),
            ch: 'z',
            ts: 2,
        });
        b.integrate(Op::Delete {
            id: Id { actor: 1, seq: 3 },
            target: Id { actor: 1, seq: 2 },
        });
        let v = b.version_vector();
        assert_eq!(b.collect_garbage(&[v]), 1);
        a.merge_state(&b);
        assert!(
            !a.has_seen(Id { actor: 1, seq: 2 }),
            "conflicting merge adopted the frontier"
        );
        let legit = Op::Insert {
            id: Id { actor: 1, seq: 2 },
            after: Some(Id { actor: 1, seq: 1 }),
            ch: 'z',
            ts: 2,
        };
        assert_eq!(a.integrate(legit), Integrated::Applied);
    }

    #[test]
    fn proof10_decode_op_canonical_only() {
        // Non-canonical spellings aliased the same op: any
        // negative anchor meant root (its seq ignored), `+1` /
        // `01` parsed as 1, and arbitrary whitespace was
        // trim-repaired. encode_op emits exactly one spelling.
        for bad in [
            "i 1 1 -2 0 97 0",
            "i 1 1 -1 999 97 0",
            "i +1 1 -1 0 97 0",
            "i 01 1 -1 0 97 0",
            " i 1 1 -1 0 97 0",
            "i 1 1 -1 0 97 0 ",
            "i  1 1 -1 0 97 0",
            "i\t1 1 -1 0 97 0",
            "d 1 1 1 01",
            "d 1 1 +1 1",
        ] {
            assert_eq!(Crdt::decode_op(bad), None, "{bad:?}");
        }
        assert!(Crdt::decode_op("i 1 1 -1 0 97 0").is_some());
        assert!(Crdt::decode_op("d 1 2 1 1").is_some());
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    #[test]
    fn proof14_local_insert_never_generates_unreplicable_op() {
        // Updated proof24: the admission bound dropped to
        // MAX_TS and remote clock adoption is capped below
        // it, so a bound-ts op no longer bricks local
        // inserts — and the ops they generate stay within
        // the bound peers enforce (the proof14 invariant).
        let mut a = Crdt::new(1);
        assert_eq!(
            a.integrate(Op::Insert {
                id: Id { actor: 2, seq: 1 },
                after: None,
                ch: 'a',
                ts: u64::MAX - 1_000_000,
            }),
            Integrated::Refused
        );
        assert_eq!(
            a.integrate(Op::Insert {
                id: Id { actor: 2, seq: 1 },
                after: None,
                ch: 'a',
                ts: MAX_TS,
            }),
            Integrated::Applied
        );
        let ops = a
            .insert_local(1, "x")
            .expect("bound-ts op bricked local insert");
        assert_eq!(a.text(), "ax");
        let mut peer = Crdt::new(3);
        peer.integrate(Op::Insert {
            id: Id { actor: 2, seq: 1 },
            after: None,
            ch: 'a',
            ts: MAX_TS,
        });
        assert_eq!(peer.integrate(ops[0]), Integrated::Applied);
        assert_eq!(peer.text(), "ax");
    }
}
