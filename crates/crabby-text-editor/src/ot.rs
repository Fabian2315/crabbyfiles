//! Operational transformation (OT) for collaborative plain text.
//!
//! An [`Operation`] is a normalized sequence of retain / insert /
//! delete components over *character* positions (never bytes, so an
//! operation can never split a UTF-8 sequence). The three classic
//! operations are provided:
//!
//! - [`Operation::apply`] — apply to a document it was authored on.
//! - [`Operation::compose`] — fold two sequential operations into one.
//! - [`transform`] — rebase two concurrent operations against each
//!   other so both replicas converge (property TP1:
//!   `apply(apply(s, a), b') == apply(apply(s, b), a')`).
//! - [`Operation::invert`] — the undo operation, given the prior text.
//!
//! Tie-breaking for simultaneous inserts at the same position is by
//! an explicit priority flag (in a real system: site id order), which
//! is what makes convergence deterministic on every replica.
//!
//! Hostile-input caps bound component count, insert size and document
//! length; all length arithmetic is checked and malformed operations
//! are errors, never panics.

pub const MAX_COMPONENTS: usize = 10_000;
/// Cap on author length in chars. `build` refuses past
/// it instead of silently truncating (proof22: distinct
/// authors sharing a 128-char prefix collided), and
/// `validate` refuses a forged over-cap author.
pub const MAX_AUTHOR_CHARS: usize = 128;
pub const MAX_INSERT_CHARS: usize = 1_000_000;
pub const MAX_DOC_CHARS: usize = 2_000_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Component {
    Retain(usize),
    Insert(String),
    Delete(usize),
}

impl Component {
    fn char_len(&self) -> usize {
        match self {
            Component::Retain(n) | Component::Delete(n) => *n,
            Component::Insert(s) => s.chars().count(),
        }
    }
    fn is_empty(&self) -> bool {
        self.char_len() == 0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Operation {
    components: Vec<Component>,
    base_len: usize,
    target_len: usize,
    pub author: String,
    pub seq: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OpStats {
    pub components: usize,
    pub retained: usize,
    pub inserted_chars: usize,
    pub deleted_chars: usize,
    pub base_len: usize,
    pub target_len: usize,
}

impl OpStats {
    pub fn summary(&self) -> String {
        format!(
            "{} component(s): +{} -{} char(s), {} -> {}",
            self.components,
            self.inserted_chars,
            self.deleted_chars,
            self.base_len,
            self.target_len
        )
    }
}

/// Incremental builder that normalizes as it goes (merging adjacent
/// same-kind components, dropping empties, keeping inserts before
/// deletes at the same position — the canonical form transform and
/// compose rely on).
#[derive(Debug, Default)]
pub struct OpBuilder {
    components: Vec<Component>,
    base_len: usize,
    target_len: usize,
    error: Option<String>,
}

impl OpBuilder {
    pub fn new() -> OpBuilder {
        OpBuilder::default()
    }
    fn fail(&mut self, msg: &str) {
        if self.error.is_none() {
            self.error = Some(msg.to_string());
        }
    }
    fn push(&mut self, c: Component) {
        if c.is_empty() || self.error.is_some() {
            return;
        }
        // Refuse at the cap, not past it: `> MAX` here let
        // the builder emit MAX+1 components, an operation
        // `build` returned Ok but `validate`/`apply` then
        // rejected (false-ready). Merging into the last
        // component needs no new slot, so allow that.
        let merges = matches!(
            (self.components.last(), &c),
            (Some(Component::Retain(_)), Component::Retain(_))
                | (Some(Component::Delete(_)), Component::Delete(_))
                | (Some(Component::Insert(_)), Component::Insert(_))
        ) || (matches!(c, Component::Insert(_))
            && matches!(self.components.last(), Some(Component::Delete(_)))
            && matches!(
                self.components.get(self.components.len().wrapping_sub(2)),
                Some(Component::Insert(_))
            ));
        if self.components.len() >= MAX_COMPONENTS && !merges {
            self.fail("too many components");
            return;
        }
        match (self.components.last_mut(), &c) {
            (Some(Component::Retain(a)), Component::Retain(b)) => {
                *a = a.saturating_add(*b);
            }
            (Some(Component::Delete(a)), Component::Delete(b)) => {
                *a = a.saturating_add(*b);
            }
            (Some(Component::Insert(a)), Component::Insert(b)) => {
                a.push_str(b);
            }
            // Canonical order: insert before delete at same position.
            (Some(Component::Delete(_)), Component::Insert(_)) => {
                // Insert/delete/insert (proof22): merge into
                // the insert before the delete instead of
                // emitting a second insert component, so a
                // canonical two-component op does not hit
                // the component cap.
                if let Component::Insert(text) = &c {
                    let n = self.components.len();
                    if n >= 2 {
                        if let Component::Insert(prev) = &mut self.components[n - 2] {
                            prev.push_str(text);
                            return;
                        }
                    }
                }
                let del = self.components.pop();
                self.components.push(c);
                if let Some(d) = del {
                    self.components.push(d);
                }
            }
            _ => self.components.push(c),
        }
    }
    pub fn retain(&mut self, n: usize) -> &mut Self {
        match (self.base_len.checked_add(n), self.target_len.checked_add(n)) {
            // Target cap too: checking only base let insert(1M)
            // + retain(2M) build a 3M-char target past the cap.
            (Some(b), Some(t)) if b <= MAX_DOC_CHARS && t <= MAX_DOC_CHARS => {
                self.base_len = b;
                self.target_len = t;
                self.push(Component::Retain(n));
            }
            _ => self.fail("retain overflow / document too large"),
        }
        self
    }
    pub fn insert(&mut self, text: &str) -> &mut Self {
        if text.chars().count() > MAX_INSERT_CHARS {
            self.fail("insert too large");
            return self;
        }
        self.insert_internal(text)
    }

    /// Insert without the per-insert cap, for transform /
    /// compose / invert re-emitting an already-validated
    /// component: adjacent inserts merge past
    /// [`MAX_INSERT_CHARS`], and refusing the merged whole
    /// made valid operations non-closed under those ops.
    /// The aggregate target cap still applies.
    fn insert_internal(&mut self, text: &str) -> &mut Self {
        let n = text.chars().count();
        match self.target_len.checked_add(n) {
            Some(t) if t <= MAX_DOC_CHARS => {
                self.target_len = t;
                self.push(Component::Insert(text.to_string()));
            }
            _ => self.fail("insert overflow / document too large"),
        }
        self
    }
    pub fn delete(&mut self, n: usize) -> &mut Self {
        match self.base_len.checked_add(n) {
            Some(b) if b <= MAX_DOC_CHARS => {
                self.base_len = b;
                self.push(Component::Delete(n));
            }
            _ => self.fail("delete overflow / document too large"),
        }
        self
    }
    pub fn build(self, author: &str, seq: u64) -> Result<Operation, String> {
        if let Some(e) = self.error {
            return Err(e);
        }
        if author.chars().count() > MAX_AUTHOR_CHARS {
            return Err("author too long".to_string());
        }
        Ok(Operation {
            components: self.components,
            base_len: self.base_len,
            target_len: self.target_len,
            author: author.to_string(),
            seq,
        })
    }
}

impl Operation {
    pub fn identity(len: usize, author: &str, seq: u64) -> Result<Operation, String> {
        let mut b = OpBuilder::new();
        b.retain(len);
        b.build(author, seq)
    }

    /// Single replacement: delete `delete` chars at `pos`, insert
    /// `text` there, over a document of `doc_chars` characters.
    pub fn replacement(
        doc_chars: usize,
        pos: usize,
        delete: usize,
        text: &str,
        author: &str,
        seq: u64,
    ) -> Result<Operation, String> {
        let tail = doc_chars
            .checked_sub(pos)
            .and_then(|n| n.checked_sub(delete))
            .ok_or("replacement range outside document")?;
        let mut b = OpBuilder::new();
        b.retain(pos);
        b.insert(text);
        b.delete(delete);
        b.retain(tail);
        b.build(author, seq)
    }

    pub fn components(&self) -> &[Component] {
        &self.components
    }
    pub fn base_len(&self) -> usize {
        self.base_len
    }
    pub fn target_len(&self) -> usize {
        self.target_len
    }
    pub fn is_identity(&self) -> bool {
        self.components
            .iter()
            .all(|c| matches!(c, Component::Retain(_)))
    }
    pub fn stats(&self) -> OpStats {
        let mut s = OpStats {
            components: self.components.len(),
            base_len: self.base_len,
            target_len: self.target_len,
            ..Default::default()
        };
        for c in &self.components {
            match c {
                Component::Retain(n) => s.retained += n,
                Component::Insert(t) => s.inserted_chars += t.chars().count(),
                Component::Delete(n) => s.deleted_chars += n,
            }
        }
        s
    }
    pub fn summary(&self) -> String {
        self.stats().summary()
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.author.chars().count() > MAX_AUTHOR_CHARS {
            return Err("author too long".to_string());
        }
        if self.components.len() > MAX_COMPONENTS {
            return Err("too many components".to_string());
        }
        let (mut base, mut target) = (0usize, 0usize);
        let mut prev_delete = false;
        for c in &self.components {
            if c.is_empty() {
                return Err("empty component".to_string());
            }
            match c {
                Component::Retain(n) => {
                    base = base.checked_add(*n).ok_or("overflow")?;
                    target = target.checked_add(*n).ok_or("overflow")?;
                    prev_delete = false;
                }
                Component::Insert(t) => {
                    if prev_delete {
                        return Err("insert after delete is not canonical".to_string());
                    }
                    target = target.checked_add(t.chars().count()).ok_or("overflow")?;
                }
                Component::Delete(n) => {
                    base = base.checked_add(*n).ok_or("overflow")?;
                    prev_delete = true;
                }
            }
        }
        if base > MAX_DOC_CHARS || target > MAX_DOC_CHARS {
            return Err("operation exceeds document cap".to_string());
        }
        if base != self.base_len || target != self.target_len {
            return Err(format!(
                "declared {}/{} but components imply {base}/{target}",
                self.base_len, self.target_len
            ));
        }
        Ok(())
    }

    /// Validate `doc` against `base_len` *before* allocating a
    /// `Vec<char>`: byte length alone refutes most mismatches
    /// (chars are 1–4 bytes), then a counting pass (no allocation),
    /// and only a length-exact document is collected.
    fn doc_chars(&self, doc: &str, what: &str) -> Result<Vec<char>, String> {
        let byte_len = doc.len();
        if byte_len > MAX_DOC_CHARS.saturating_mul(4)
            || self.base_len > byte_len
            || byte_len > self.base_len.saturating_mul(4)
        {
            return Err(format!(
                "{what}: operation base is {} char(s), document byte length {byte_len} cannot match",
                self.base_len
            ));
        }
        let count = doc.chars().count();
        if count != self.base_len {
            return Err(format!(
                "{what}: operation base is {} char(s), document has {count}",
                self.base_len
            ));
        }
        Ok(doc.chars().collect())
    }

    pub fn apply(&self, doc: &str) -> Result<String, String> {
        self.validate()?;
        let chars = self.doc_chars(doc, "apply")?;
        let mut out = String::with_capacity(doc.len());
        let mut pos = 0usize;
        for c in &self.components {
            match c {
                Component::Retain(n) => {
                    // Slice, never skip(pos): skip re-walks
                    // from 0 per component, quadratic in
                    // components x document length.
                    out.extend(chars[pos..pos + n].iter());
                    pos += n;
                }
                Component::Insert(t) => out.push_str(t),
                Component::Delete(n) => pos += n,
            }
        }
        Ok(out)
    }

    /// Undo operation: applying it to `apply(doc)` restores `doc`.
    pub fn invert(&self, doc_before: &str) -> Result<Operation, String> {
        self.validate()?;
        let chars = self.doc_chars(doc_before, "invert")?;
        let mut b = OpBuilder::new();
        let mut pos = 0usize;
        for c in &self.components {
            match c {
                Component::Retain(n) => {
                    b.retain(*n);
                    pos += n;
                }
                Component::Insert(t) => {
                    b.delete(t.chars().count());
                }
                Component::Delete(n) => {
                    let restored: String = chars[pos..pos + n].iter().collect();
                    b.insert_internal(&restored);
                    pos += n;
                }
            }
        }
        b.build(&self.author, self.seq.saturating_add(1))
    }

    /// `self` followed by `next` as a single operation.
    pub fn compose(&self, next: &Operation) -> Result<Operation, String> {
        self.validate()?;
        next.validate()?;
        if self.target_len != next.base_len {
            return Err(format!(
                "compose: first yields {} char(s), second expects {}",
                self.target_len, next.base_len
            ));
        }
        let mut a = Cursor::new(&self.components);
        let mut b = Cursor::new(&next.components);
        let mut out = OpBuilder::new();
        loop {
            // Deletes in `self` pass straight through; inserts in
            // `next` pass straight through.
            match (a.peek(), b.peek()) {
                (None, None) => break,
                (Some(Component::Delete(_)), _) => {
                    let n = a.take_len();
                    out.delete(n);
                    a.advance(n);
                }
                (_, Some(Component::Insert(t))) => {
                    let t = t.clone();
                    out.insert_internal(&t);
                    b.advance(t.chars().count());
                }
                (None, _) | (_, None) => {
                    return Err("compose: component streams desynchronised".to_string())
                }
                (Some(x), Some(y)) => {
                    let n = a.take_len().min(b.take_len());
                    match (x, y) {
                        (Component::Retain(_), Component::Retain(_)) => {
                            out.retain(n);
                        }
                        (Component::Retain(_), Component::Delete(_)) => {
                            out.delete(n);
                        }
                        (Component::Insert(_), Component::Retain(_)) => {
                            let part = a.peek_text(n);
                            out.insert_internal(&part);
                        }
                        (Component::Insert(_), Component::Delete(_)) => {
                            // Inserted then deleted: cancels out.
                        }
                        _ => return Err("compose: unexpected component pair".to_string()),
                    }
                    a.advance(n);
                    b.advance(n);
                }
            }
        }
        out.build(&next.author, next.seq)
    }
}

/// Cursor over components with an intra-component char offset.
///
/// The current component's char length is cached on entry
/// and the insert byte offset advances monotonically:
/// recounting an insert's chars (`char_len`) and
/// `chars().skip(offset)` on every step made
/// compose/transform quadratic when one large insert met
/// many small components on the other side. (Caching every
/// component's length up front allocated a Vec per cursor
/// per transform — proof24 rebase measured that heavily.)
struct Cursor<'a> {
    comps: &'a [Component],
    /// Char length of `comps[idx]` (0 past the end).
    cur_len: usize,
    idx: usize,
    offset: usize,
    /// Byte offset of `offset` inside an Insert component.
    byte_offset: usize,
}

impl<'a> Cursor<'a> {
    fn new(comps: &'a [Component]) -> Cursor<'a> {
        Cursor {
            cur_len: comps.first().map(|c| c.char_len()).unwrap_or(0),
            comps,
            idx: 0,
            offset: 0,
            byte_offset: 0,
        }
    }
    fn peek(&self) -> Option<&'a Component> {
        self.comps.get(self.idx)
    }
    /// Remaining chars in the current component.
    fn take_len(&self) -> usize {
        self.cur_len.saturating_sub(self.offset)
    }
    fn advance(&mut self, mut n: usize) {
        while n > 0 {
            let remaining = self.take_len();
            if remaining == 0 {
                break;
            }
            let step = n.min(remaining);
            if let Some(Component::Insert(t)) = self.peek() {
                // Walk only the chars being consumed; each
                // insert char is visited once per cursor.
                for ch in t[self.byte_offset..].chars().take(step) {
                    self.byte_offset += ch.len_utf8();
                }
            }
            self.offset += step;
            n -= step;
            if self.offset >= self.cur_len {
                self.idx += 1;
                self.offset = 0;
                self.byte_offset = 0;
                self.cur_len = self.comps.get(self.idx).map(|c| c.char_len()).unwrap_or(0);
            }
        }
    }
    fn remaining_text(&self) -> String {
        match self.peek() {
            Some(Component::Insert(t)) => t[self.byte_offset..].to_string(),
            _ => String::new(),
        }
    }
    /// The next `n` chars of the current Insert component
    /// without consuming them.
    fn peek_text(&self, n: usize) -> String {
        match self.peek() {
            Some(Component::Insert(t)) => {
                let rest = &t[self.byte_offset..];
                match rest.char_indices().nth(n) {
                    Some((end, _)) => rest[..end].to_string(),
                    None => rest.to_string(),
                }
            }
            _ => String::new(),
        }
    }
}

/// Transform two concurrent operations authored on the same base.
/// Returns `(a', b')` where `a'` applies after `b` and `b'` after
/// `a`. When both insert at the same position, `a_priority` decides
/// whose text lands first — every replica must use the same rule
/// (e.g. lower site id has priority) for convergence.
pub fn transform(
    a: &Operation,
    b: &Operation,
    a_priority: bool,
) -> Result<(Operation, Operation), String> {
    a.validate()?;
    b.validate()?;
    transform_validated(a, b, a_priority)
}

/// [`transform`] for already-validated ops. `rebase` uses
/// it so the evolving `current` op (valid by construction)
/// is not revalidated — a full component walk — per step.
fn transform_validated(
    a: &Operation,
    b: &Operation,
    a_priority: bool,
) -> Result<(Operation, Operation), String> {
    // Identity fast path: transforming against an identity
    // otherwise clones/recounts the whole insert text, so
    // rebasing over many identity ops was ops x insert-size.
    if b.is_identity() && a.base_len == b.base_len {
        return Ok((
            a.clone(),
            Operation::identity(a.target_len, &b.author, b.seq)?,
        ));
    }
    if a.is_identity() && a.base_len == b.base_len {
        return Ok((
            Operation::identity(b.target_len, &a.author, a.seq)?,
            b.clone(),
        ));
    }
    if a.base_len != b.base_len {
        return Err(format!(
            "transform: base lengths differ ({} vs {})",
            a.base_len, b.base_len
        ));
    }
    let mut ca = Cursor::new(&a.components);
    let mut cb = Cursor::new(&b.components);
    let mut a_out = OpBuilder::new();
    let mut b_out = OpBuilder::new();
    loop {
        match (ca.peek(), cb.peek()) {
            (None, None) => break,
            // A's insert: retained over by b', kept in a'. Wins the
            // tie at equal position only with priority.
            (Some(Component::Insert(_)), _)
                if a_priority || !matches!(cb.peek(), Some(Component::Insert(_))) =>
            {
                let text = ca.remaining_text();
                let n = text.chars().count();
                a_out.insert_internal(&text);
                b_out.retain(n);
                ca.advance(n);
            }
            (_, Some(Component::Insert(_))) => {
                let text = cb.remaining_text();
                let n = text.chars().count();
                b_out.insert_internal(&text);
                a_out.retain(n);
                cb.advance(n);
            }
            (None, _) | (_, None) => {
                return Err("transform: component streams desynchronised".to_string())
            }
            (Some(x), Some(y)) => {
                let n = ca.take_len().min(cb.take_len());
                match (x, y) {
                    (Component::Retain(_), Component::Retain(_)) => {
                        a_out.retain(n);
                        b_out.retain(n);
                    }
                    (Component::Delete(_), Component::Retain(_)) => {
                        a_out.delete(n);
                        // b' must not retain chars a deleted: nothing.
                    }
                    (Component::Retain(_), Component::Delete(_)) => {
                        b_out.delete(n);
                    }
                    (Component::Delete(_), Component::Delete(_)) => {
                        // Both deleted the same chars: already gone.
                    }
                    _ => return Err("transform: unexpected component pair".to_string()),
                }
                ca.advance(n);
                cb.advance(n);
            }
        }
    }
    Ok((
        a_out.build(&a.author, a.seq)?,
        b_out.build(&b.author, b.seq)?,
    ))
}

/// Rebase `op` over a sequence of already-applied concurrent
/// operations (the server-side / catch-up path). `op_priority`
/// applies uniformly; per-author ordering is the caller's policy.
pub fn rebase(op: &Operation, over: &[Operation], op_priority: bool) -> Result<Operation, String> {
    if over.len() > MAX_COMPONENTS {
        return Err("too many operations to rebase over".to_string());
    }
    // Aggregate work budget: each transform copies the insert
    // text, so op count alone did not bound rebase cost.
    const MAX_REBASE_WORK_CHARS: usize = 64_000_000;
    let insert_chars = |op: &Operation| -> usize {
        op.components
            .iter()
            .map(|c| match c {
                Component::Insert(t) => t.chars().count(),
                _ => 0,
            })
            .sum()
    };
    op.validate()?;
    let mut work = 0usize;
    let mut current = op.clone();
    // `current`'s insert chars are invariant under transform
    // (a' keeps exactly a's inserts), so count once instead
    // of rescanning its components per step.
    let current_insert_chars = insert_chars(&current);
    for other in over {
        // Identity ops are O(1) here (proof15): routing them
        // through transform cloned/recounted the whole
        // insert text per op, so 10k identities over a
        // 1M-char insert copied ~10 GB. Validate the
        // identity (retain-only, cheap) and its base length
        // — a mismatched identity still errors — then skip.
        if other.is_identity() {
            other.validate()?;
            if other.base_len != current.base_len {
                return Err(format!(
                    "transform: base lengths differ ({} vs {})",
                    current.base_len, other.base_len
                ));
            }
            continue;
        }
        // Charge even when `current` is identity: transform
        // still clones `other`'s insert text. Component work
        // too (proof24): validate/cursor/transform-loop/
        // builder each walk both component lists per step,
        // so a 10k-component op rebased over thousands of
        // ops did ~10^8 component visits while charging
        // only its handful of insert chars. Weight is in
        // char-equivalents: a component visit (enum match,
        // cursor advance, builder push/merge, allocation
        // amortised) costs far more than copying one char
        // — measured ~2.5ms CPU per 10k-component step
        // unoptimised, so weight 4 still let ~1600 steps
        // (~4s CPU) through the 64M budget.
        const COMPONENT_WORK_WEIGHT: usize = 32;
        work = work.saturating_add(
            current_insert_chars
                + insert_chars(other)
                + (current.components.len() + other.components.len()) * COMPONENT_WORK_WEIGHT,
        );
        if work > MAX_REBASE_WORK_CHARS {
            return Err("rebase work budget exceeded".to_string());
        }
        other.validate()?;
        let (rebased, _) = transform_validated(&current, other, op_priority)?;
        current = rebased;
    }
    Ok(current)
}

/// Map a caret position (char offset in the base document) through
/// an operation, for keeping remote carets/selections anchored.
/// `assoc_after` decides which side of an insert at exactly the
/// caret the caret sticks to.
pub fn map_position(op: &Operation, pos: usize, assoc_after: bool) -> usize {
    let mut old = 0usize;
    let mut new = 0usize;
    for c in &op.components {
        match c {
            Component::Retain(n) => {
                if pos < old.saturating_add(*n) {
                    return new.saturating_add(pos.saturating_sub(old));
                }
                old += n;
                new += n;
            }
            Component::Insert(t) => {
                let n = t.chars().count();
                if pos == old && !assoc_after {
                    return new;
                }
                new += n;
            }
            Component::Delete(n) => {
                if pos <= old.saturating_add(*n) {
                    // Inside (or at the end of) a deletion: clamp to
                    // the deletion point.
                    return new;
                }
                old += n;
            }
        }
    }
    new
}

#[cfg(test)]
mod tests {
    use super::*;

    fn op(doc: &str, pos: usize, del: usize, ins: &str, who: &str) -> Operation {
        Operation::replacement(doc.chars().count(), pos, del, ins, who, 1).unwrap()
    }

    fn converge(doc: &str, a: &Operation, b: &Operation) -> String {
        let (a2, b2) = transform(a, b, true).unwrap();
        let left = b2.apply(&a.apply(doc).unwrap()).unwrap();
        let right = a2.apply(&b.apply(doc).unwrap()).unwrap();
        assert_eq!(left, right, "TP1 convergence");
        left
    }

    #[test]
    fn apply_replacement() {
        let o = op("hello world", 6, 5, "there", "a");
        assert_eq!(o.apply("hello world").unwrap(), "hello there");
        assert_eq!(o.base_len(), 11);
        assert_eq!(o.target_len(), 11);
    }

    #[test]
    fn apply_length_mismatch_errors() {
        let o = op("abc", 0, 0, "x", "a");
        assert!(o.apply("abcd").is_err());
    }

    #[test]
    fn mismatch_rejected_before_allocating() {
        // Regression: apply/invert collected Vec<char> for the whole
        // document before checking base_len. A huge mismatched doc
        // must be refused by the byte-length pre-check, and a
        // multi-byte doc whose char count matches must still apply.
        let o = op("abc", 0, 0, "x", "a");
        let huge = "a".repeat(MAX_DOC_CHARS * 4 + 1);
        assert!(o.apply(&huge).is_err());
        assert!(o.invert(&huge).is_err());
        // Byte length within 4x but char count wrong.
        assert!(o.apply("éé").is_err());
        assert!(o.invert("éééé").is_err());
        let o2 = op("é🎉x", 3, 0, "y", "a");
        assert_eq!(o2.apply("é🎉x").unwrap(), "é🎉xy");
        assert!(o2.invert("é🎉x").is_ok());
    }

    #[test]
    fn builder_normalizes() {
        let mut b = OpBuilder::new();
        b.retain(2)
            .retain(3)
            .insert("x")
            .insert("y")
            .delete(1)
            .delete(2);
        let o = b.build("a", 1).unwrap();
        assert_eq!(o.components().len(), 3);
        o.validate().unwrap();
    }

    #[test]
    fn insert_before_delete_canonical() {
        let mut b = OpBuilder::new();
        b.delete(2).insert("x");
        let o = b.build("a", 1).unwrap();
        assert!(matches!(o.components()[0], Component::Insert(_)));
        o.validate().unwrap();
    }

    #[test]
    fn concurrent_inserts_same_position_converge() {
        let doc = "ab";
        let a = op(doc, 1, 0, "X", "a");
        let b = op(doc, 1, 0, "Y", "b");
        // a has priority: X lands before Y on both replicas.
        assert_eq!(converge(doc, &a, &b), "aXYb");
        let (a2, b2) = transform(&a, &b, false).unwrap();
        assert_eq!(b2.apply(&a.apply(doc).unwrap()).unwrap(), "aYXb");
        assert_eq!(a2.apply(&b.apply(doc).unwrap()).unwrap(), "aYXb");
    }

    #[test]
    fn concurrent_inserts_apart() {
        let doc = "abcd";
        let a = op(doc, 0, 0, "X", "a");
        let b = op(doc, 4, 0, "Y", "b");
        assert_eq!(converge(doc, &a, &b), "XabcdY");
    }

    #[test]
    fn insert_vs_delete_overlapping() {
        let doc = "abcdef";
        let a = op(doc, 2, 0, "X", "a");
        let b = op(doc, 1, 3, "", "b"); // deletes bcd
        assert_eq!(converge(doc, &a, &b), "aXef");
    }

    #[test]
    fn delete_vs_delete_overlap() {
        let doc = "abcdef";
        let a = op(doc, 1, 3, "", "a"); // bcd
        let b = op(doc, 2, 3, "", "b"); // cde
        assert_eq!(converge(doc, &a, &b), "af");
    }

    #[test]
    fn replace_vs_replace_same_range() {
        let doc = "hello world";
        let a = op(doc, 6, 5, "there", "a");
        let b = op(doc, 6, 5, "mars", "b");
        let out = converge(doc, &a, &b);
        assert!(out.starts_with("hello "));
        assert!(out.contains("there") && out.contains("mars"));
    }

    #[test]
    fn compose_sequential() {
        let doc = "abc";
        let a = op(doc, 3, 0, "d", "a");
        let mid = a.apply(doc).unwrap();
        let b = op(&mid, 0, 1, "z", "a");
        let composed = a.compose(&b).unwrap();
        assert_eq!(composed.apply(doc).unwrap(), b.apply(&mid).unwrap());
    }

    #[test]
    fn compose_insert_then_delete_cancels() {
        let doc = "abc";
        let a = op(doc, 1, 0, "XYZ", "a");
        let mid = a.apply(doc).unwrap();
        let b = op(&mid, 1, 3, "", "a");
        let composed = a.compose(&b).unwrap();
        assert!(composed.is_identity());
        assert_eq!(composed.apply(doc).unwrap(), doc);
    }

    #[test]
    fn compose_mismatch_errors() {
        let a = op("abc", 0, 0, "x", "a");
        let b = op("abc", 0, 0, "y", "b");
        assert!(a.compose(&b).is_err());
    }

    #[test]
    fn invert_restores() {
        let doc = "hello world";
        let o = op(doc, 5, 6, "!", "a");
        let changed = o.apply(doc).unwrap();
        let undo = o.invert(doc).unwrap();
        assert_eq!(undo.apply(&changed).unwrap(), doc);
    }

    #[test]
    fn unicode_char_positions() {
        let doc = "a☕b🎉c";
        let o = op(doc, 2, 1, "X", "a");
        assert_eq!(o.apply(doc).unwrap(), "a☕X🎉c");
        let a = op(doc, 1, 0, "é", "a");
        let b = op(doc, 4, 0, "ü", "b");
        assert_eq!(converge(doc, &a, &b), "aé☕b🎉üc");
    }

    #[test]
    fn rebase_over_sequence() {
        let doc = "abcd";
        let remote1 = op(doc, 0, 0, "X", "r");
        let after1 = remote1.apply(doc).unwrap();
        let remote2 = op(&after1, 5, 0, "Y", "r");
        // Local op authored on the original doc; remote2 was authored
        // after remote1, so rebase over [remote1] then transform
        // against remote2 in its rebased coordinates is the caller's
        // job — here verify single-step rebase convergence.
        let local = op(doc, 4, 0, "L", "me");
        let rebased = rebase(&local, std::slice::from_ref(&remote1), false).unwrap();
        assert_eq!(rebased.apply(&after1).unwrap(), "XabcdL");
        let _ = remote2;
    }

    #[test]
    fn map_position_through_insert_and_delete() {
        let doc = "abcdef";
        let ins = op(doc, 2, 0, "XYZ", "a");
        assert_eq!(map_position(&ins, 0, true), 0);
        assert_eq!(map_position(&ins, 2, false), 2);
        assert_eq!(map_position(&ins, 2, true), 5);
        assert_eq!(map_position(&ins, 6, true), 9);
        let del = op(doc, 1, 3, "", "a");
        assert_eq!(map_position(&del, 1, true), 1);
        assert_eq!(map_position(&del, 3, true), 1);
        assert_eq!(map_position(&del, 6, true), 3);
    }

    #[test]
    fn identity_op() {
        let o = Operation::identity(5, "a", 1).unwrap();
        assert!(o.is_identity());
        assert_eq!(o.apply("hello").unwrap(), "hello");
    }

    #[test]
    fn replacement_out_of_range() {
        assert!(Operation::replacement(3, 2, 5, "x", "a", 1).is_err());
        assert!(Operation::replacement(3, 9, 0, "x", "a", 1).is_err());
    }

    #[test]
    fn transform_base_mismatch() {
        let a = op("abc", 0, 0, "x", "a");
        let b = op("abcd", 0, 0, "y", "b");
        assert!(transform(&a, &b, true).is_err());
    }

    #[test]
    fn empty_document() {
        let a = op("", 0, 0, "hi", "a");
        let b = op("", 0, 0, "yo", "b");
        assert_eq!(converge("", &a, &b), "hiyo");
    }

    #[test]
    fn stats_and_summary() {
        let o = op("hello", 1, 2, "xyz", "a");
        let s = o.stats();
        assert_eq!(s.inserted_chars, 3);
        assert_eq!(s.deleted_chars, 2);
        assert!(o.summary().contains("+3 -2"));
    }

    #[test]
    fn many_concurrent_edits_converge() {
        // Deterministic pseudo-random concurrent replacements.
        let doc: String = (0..60).map(|i| (b'a' + (i % 26) as u8) as char).collect();
        let mut seed = 0x1234_5678u64;
        let mut rnd = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for _ in 0..200 {
            let pa = (rnd() % 55) as usize;
            let da = (rnd() % 5) as usize;
            let pb = (rnd() % 55) as usize;
            let db = (rnd() % 5) as usize;
            let a = op(&doc, pa, da, "AA", "a");
            let b = op(&doc, pb, db, "BBB", "b");
            converge(&doc, &a, &b);
        }
    }
    #[test]
    fn proof7_ot_large_merged_insert_roundtrips() {
        // Adjacent inserts merge past the per-insert cap, but
        // transform/compose/invert re-inserted the merged
        // component through the capped path and refused a
        // valid operation.
        let mut b = OpBuilder::new();
        b.insert(&"a".repeat(600_000));
        b.insert(&"b".repeat(600_000));
        let op = b.build("x", 1).unwrap();
        let identity = Operation::identity(0, "y", 1).unwrap();
        let (a2, _) = transform(&op, &identity, true).unwrap();
        assert_eq!(a2.target_len, 1_200_000);
        let composed = identity.compose(&op).unwrap();
        assert_eq!(composed.target_len, 1_200_000);
        // Invert of a >cap delete.
        let mut b = OpBuilder::new();
        b.delete(1_500_000);
        let del = b.build("x", 1).unwrap();
        let doc = "z".repeat(1_500_000);
        let inv = del.invert(&doc).unwrap();
        assert_eq!(inv.target_len, 1_500_000);
    }

    #[test]
    fn proof10_retain_target_cap_and_rebase_identity_fast_path() {
        // retain checked only base_len against MAX_DOC_CHARS:
        // insert 1M then retain 2M built Ok with target 3M,
        // validate() passed, apply emitted a 3M-char document.
        let mut b = OpBuilder::new();
        b.insert(&"x".repeat(MAX_INSERT_CHARS));
        b.retain(MAX_DOC_CHARS);
        assert!(b.build("a", 1).is_err());
        // Rebase over identity ops cloned/recounted the whole
        // insert per op: 10k identities x 1M chars for a no-op.
        let mut b = OpBuilder::new();
        b.insert(&"y".repeat(MAX_INSERT_CHARS));
        let op = b.build("a", 1).unwrap();
        let over: Vec<Operation> = (0..10_000)
            .map(|i| Operation::identity(0, "b", i).unwrap())
            .collect();
        let start = std::time::Instant::now();
        let rebased = rebase(&op, &over, true).unwrap();
        assert_eq!(rebased.target_len(), MAX_INSERT_CHARS);
        assert!(
            start.elapsed() < std::time::Duration::from_secs(60),
            "took {:?}",
            start.elapsed()
        );
    }
}
