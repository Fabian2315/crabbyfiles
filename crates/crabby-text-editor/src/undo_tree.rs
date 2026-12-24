//! Branching undo history (undo *tree*, not undo stack).
//!
//! A linear undo stack destroys the redo future the moment you edit
//! after undoing. This module keeps every state as a node in a tree:
//! editing from an older node forks a branch, both futures survive,
//! and [`UndoTree::goto`] walks between any two states via their
//! lowest common ancestor, applying inverse edits up and forward
//! edits down. Each node stores one edit delta (byte range replaced)
//! rather than a full snapshot, so history cost is proportional to
//! edit size; `text_at` reconstructs any state from the root.
//!
//! Also provided: branch/leaf enumeration for a history visualiser,
//! label search, linear-chain squashing (compaction), pruning of old
//! side branches under a node budget, and a line-based serialisation
//! with escaping for session persistence.
//!
//! Hostile-input caps bound node count, text size, label length and
//! serialised size; edit ranges are validated against the actual
//! current text (the removed text must match), and all arithmetic is
//! checked. Nothing panics on malformed history data.

pub const MAX_NODES: usize = 100_000;
pub const MAX_TEXT_BYTES: usize = 4_000_000;
pub const MAX_LABEL_CHARS: usize = 200;
pub const MAX_SERIALIZED_BYTES: usize = 16_000_000;
/// Aggregate cap on text materialised by [`UndoTree::squash`]:
/// without it, squashing could hold up to `MAX_NODES` full texts
/// (each up to `MAX_TEXT_BYTES`) in memory at once.
pub const MAX_SQUASH_TEXT_BYTES: usize = 32_000_000;
/// Aggregate cap on replay work (bytes memmoved/compared/
/// copied) along any root -> node path in a tree accepted
/// by [`UndoTree::deserialize`]: per-node and serialised
/// caps alone allowed
/// 20k one-byte inserts at offset 0 into a 200k text —
/// ~4 GB of memmove from a ~1 MB file (proof15).
/// Deserialise refuses past the budget instead of grinding.
pub const MAX_DESERIALIZE_REPLAY_BYTES: usize = 64_000_000;
/// Aggregate cap on replay work for interactive
/// [`UndoTree::goto`] / [`UndoTree::text_at`] (proof16:
/// only deserialize was budgeted, so jumping across 20k
/// one-byte inserts at offset 0 of a 200k text memmoved
/// ~4 GiB). Single undo/redo steps charge one text
/// length and stay available; long jumps refuse instead
/// of grinding, and the tree does not move.
pub const MAX_REPLAY_BYTES: usize = 64_000_000;

pub type NodeId = usize;
pub const ROOT: NodeId = 0;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryNode {
    pub id: NodeId,
    pub parent: Option<NodeId>,
    pub children: Vec<NodeId>,
    /// Child most recently visited from here (the redo target).
    pub preferred_child: Option<NodeId>,
    pub label: String,
    pub timestamp: i64,
    /// Edit that produced this node from its parent: at byte `pos`,
    /// `removed` was replaced by `inserted`. Root: all empty.
    pub pos: usize,
    pub removed: String,
    pub inserted: String,
    pub depth: usize,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HistoryStats {
    pub nodes: usize,
    pub branches: usize,
    pub leaves: usize,
    pub max_depth: usize,
    pub current_depth: usize,
    pub stored_bytes: usize,
    pub text_bytes: usize,
}

impl HistoryStats {
    pub fn summary(&self) -> String {
        format!(
            "{} history node(s), {} branch point(s), {} leaf/leaves, depth {}/{}",
            self.nodes, self.branches, self.leaves, self.current_depth, self.max_depth
        )
    }
}

#[derive(Debug, Clone)]
pub struct UndoTree {
    nodes: Vec<HistoryNode>,
    current: NodeId,
    root_text: String,
    current_text: String,
    /// Escaped stored-delta accounting, capped at
    /// MAX_SERIALIZED_BYTES so a legitimately built tree
    /// always round-trips through serialize/deserialize and
    /// aggregate memory stays bounded (per-node caps alone
    /// allowed ~800 GB of retained deltas).
    stored_bytes: usize,
}

fn escaped_len(s: &str) -> usize {
    s.bytes()
        .map(|b| {
            if matches!(b, b'\\' | b'\t' | b'\n' | b'\r') {
                2
            } else {
                1
            }
        })
        .sum()
}

fn node_cost(label: &str, removed: &str, inserted: &str) -> usize {
    // 64 covers the serialised line's fixed fields/numbers.
    64 + escaped_len(label) + escaped_len(removed) + escaped_len(inserted)
}

impl UndoTree {
    pub fn new(initial_text: &str, now: i64) -> Result<UndoTree, String> {
        if initial_text.len() > MAX_TEXT_BYTES {
            return Err("initial text exceeds cap".to_string());
        }
        Ok(UndoTree {
            nodes: vec![HistoryNode {
                id: ROOT,
                parent: None,
                children: Vec::new(),
                preferred_child: None,
                label: "initial".to_string(),
                timestamp: now,
                pos: 0,
                removed: String::new(),
                inserted: String::new(),
                depth: 0,
            }],
            current: ROOT,
            stored_bytes: 64 + escaped_len(initial_text) + node_cost("initial", "", ""),
            root_text: initial_text.to_string(),
            current_text: initial_text.to_string(),
        })
    }

    fn recompute_stored(&mut self) {
        self.stored_bytes = 64
            + escaped_len(&self.root_text)
            + self
                .nodes
                .iter()
                .map(|n| node_cost(&n.label, &n.removed, &n.inserted))
                .sum::<usize>();
    }

    pub fn current(&self) -> NodeId {
        self.current
    }
    pub fn text(&self) -> &str {
        &self.current_text
    }
    pub fn node(&self, id: NodeId) -> Option<&HistoryNode> {
        self.nodes.get(id)
    }
    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }
    pub fn can_undo(&self) -> bool {
        self.nodes[self.current].parent.is_some()
    }
    pub fn can_redo(&self) -> bool {
        self.nodes[self.current].preferred_child.is_some()
    }

    /// Record an edit at the current node, forking if the current
    /// node already has a child. `removed` must match the current
    /// text at `pos` — a mismatch means caller/tree desync and is
    /// refused rather than corrupting history.
    pub fn commit(
        &mut self,
        pos: usize,
        removed: &str,
        inserted: &str,
        label: &str,
        now: i64,
    ) -> Result<NodeId, String> {
        if self.nodes.len() >= MAX_NODES {
            return Err("history node cap reached; prune or squash first".to_string());
        }
        let end = pos.checked_add(removed.len()).ok_or("edit overflow")?;
        if end > self.current_text.len()
            || !self.current_text.is_char_boundary(pos)
            || !self.current_text.is_char_boundary(end)
        {
            return Err("edit range outside current text".to_string());
        }
        if &self.current_text[pos..end] != removed {
            return Err("removed text does not match current text at pos".to_string());
        }
        if removed.is_empty() && inserted.is_empty() {
            return Ok(self.current);
        }
        let new_len = self
            .current_text
            .len()
            .checked_sub(removed.len())
            .and_then(|n| n.checked_add(inserted.len()))
            .ok_or("edit overflow")?;
        if new_len > MAX_TEXT_BYTES {
            return Err("resulting text exceeds cap".to_string());
        }
        let label: String = label.chars().take(MAX_LABEL_CHARS).collect();
        let cost = node_cost(&label, removed, inserted);
        if self.stored_bytes.saturating_add(cost) > MAX_SERIALIZED_BYTES {
            return Err("history stored-delta cap reached; prune or squash first".to_string());
        }
        let id = self.nodes.len();
        let depth = self.nodes[self.current].depth.saturating_add(1);
        self.nodes.push(HistoryNode {
            id,
            parent: Some(self.current),
            children: Vec::new(),
            preferred_child: None,
            label,
            timestamp: now,
            pos,
            removed: removed.to_string(),
            inserted: inserted.to_string(),
            depth,
        });
        self.stored_bytes += cost;
        let parent = self.current;
        self.nodes[parent].children.push(id);
        self.nodes[parent].preferred_child = Some(id);
        self.current_text.replace_range(pos..end, inserted);
        self.current = id;
        Ok(id)
    }

    /// Convenience commit computing `removed` from a range.
    pub fn commit_range(
        &mut self,
        start: usize,
        end: usize,
        inserted: &str,
        label: &str,
        now: i64,
    ) -> Result<NodeId, String> {
        if start > end
            || end > self.current_text.len()
            || !self.current_text.is_char_boundary(start)
            || !self.current_text.is_char_boundary(end)
        {
            return Err("range outside current text".to_string());
        }
        let removed = self.current_text[start..end].to_string();
        self.commit(start, &removed, inserted, label, now)
    }

    /// Apply one node's delta with full validation *before* slicing:
    /// a forged/deserialised node may carry a `pos` inside a
    /// multi-byte char or a delta that blows the text cap, and
    /// neither may panic or allocate unboundedly during `goto`.
    fn apply_delta(
        text: &mut String,
        node: &HistoryNode,
        from: &str,
        to: &str,
        direction: &str,
    ) -> Result<(), String> {
        let end = node.pos.checked_add(from.len()).ok_or("corrupt node")?;
        if end > text.len()
            || !text.is_char_boundary(node.pos)
            || !text.is_char_boundary(end)
            || &text[node.pos..end] != from
        {
            return Err(format!(
                "history node {} does not apply {direction}",
                node.id
            ));
        }
        let new_len = text
            .len()
            .checked_sub(from.len())
            .and_then(|n| n.checked_add(to.len()))
            .ok_or("corrupt node")?;
        if new_len > MAX_TEXT_BYTES {
            return Err(format!(
                "history node {} exceeds text cap {direction}",
                node.id
            ));
        }
        text.replace_range(node.pos..end, to);
        Ok(())
    }
    fn apply_forward(&self, text: &mut String, node: &HistoryNode) -> Result<(), String> {
        Self::apply_delta(text, node, &node.removed, &node.inserted, "forward")
    }
    fn apply_inverse(&self, text: &mut String, node: &HistoryNode) -> Result<(), String> {
        Self::apply_delta(text, node, &node.inserted, &node.removed, "inverse")
    }

    /// Path from root to `id`, root first.
    pub fn path_to(&self, id: NodeId) -> Option<Vec<NodeId>> {
        self.nodes.get(id)?;
        let mut path = Vec::new();
        let mut cursor = Some(id);
        while let Some(n) = cursor {
            path.push(n);
            cursor = self.nodes[n].parent;
            if path.len() > self.nodes.len() {
                return None; // cycle guard
            }
        }
        path.reverse();
        Some(path)
    }

    /// Charge replay work for a sequence of
    /// `(pos, from_len, to_len)` delta applications starting
    /// from a text of `start_len`. The initial clone costs
    /// `start_len` once; each application memmoves only the
    /// tail after the edit (proof23: charging the whole
    /// text per delta made a legitimately built tree —
    /// 1 MiB root, 100 EOF appends — fail its own
    /// serialize/deserialize round-trip, although each
    /// append moves ~no tail; deserialize already charged
    /// tail-aware). Edits at offset 0 still charge ~the
    /// whole text each, as they should.
    fn charge_replay(
        start_len: usize,
        deltas: impl Iterator<Item = (usize, usize, usize)>,
    ) -> Result<(), String> {
        let mut len = start_len;
        let mut work = start_len;
        for (pos, from, to) in deltas {
            let tail = len.saturating_sub(pos.saturating_add(from));
            work = work
                .saturating_add(tail)
                .saturating_add(from)
                .saturating_add(to);
            if work > MAX_REPLAY_BYTES {
                return Err("history replay work budget exceeded; undo/redo in steps".to_string());
            }
            len = len
                .checked_sub(from)
                .and_then(|n| n.checked_add(to))
                .ok_or("corrupt node")?;
        }
        Ok(())
    }

    /// Reconstruct the text at any node without moving current.
    pub fn text_at(&self, id: NodeId) -> Result<String, String> {
        let path = self.path_to(id).ok_or("unknown node")?;
        Self::charge_replay(
            self.root_text.len(),
            path.iter().skip(1).map(|&node_id| {
                let node = &self.nodes[node_id];
                (node.pos, node.removed.len(), node.inserted.len())
            }),
        )?;
        let mut text = self.root_text.clone();
        for node_id in path.into_iter().skip(1) {
            let node = &self.nodes[node_id];
            self.apply_forward(&mut text, node)?;
        }
        Ok(text)
    }

    pub fn lowest_common_ancestor(&self, a: NodeId, b: NodeId) -> Option<NodeId> {
        let pa = self.path_to(a)?;
        let pb = self.path_to(b)?;
        // Paths must share the root; otherwise there is no LCA
        // (silently returning ROOT would make `goto` apply the
        // wrong deltas on a multi-root forged graph).
        if pa.first() != pb.first() {
            return None;
        }
        let mut lca = *pa.first()?;
        for (x, y) in pa.iter().zip(pb.iter()) {
            if x == y {
                lca = *x;
            } else {
                break;
            }
        }
        Some(lca)
    }

    /// Move current to `target`, applying inverse edits up to the
    /// LCA and forward edits down. Returns steps taken.
    pub fn goto(&mut self, target: NodeId) -> Result<usize, String> {
        if target >= self.nodes.len() {
            return Err("unknown node".to_string());
        }
        if target == self.current {
            return Ok(0);
        }
        let lca = self
            .lowest_common_ancestor(self.current, target)
            .ok_or("no common ancestor")?;
        if self.current_text.len() > MAX_TEXT_BYTES {
            return Err("current text exceeds cap".to_string());
        }
        // Plan the walk and charge replay work before
        // cloning/applying anything (proof16), so a refused
        // goto mutates nothing.
        let mut up: Vec<NodeId> = Vec::new();
        let mut cursor = self.current;
        while cursor != lca {
            if up.len() > self.nodes.len() {
                return Err("corrupt parent chain".to_string());
            }
            up.push(cursor);
            cursor = self.nodes[cursor].parent.ok_or("corrupt parent chain")?;
        }
        let down_path = self.path_to(target).ok_or("unknown node")?;
        let lca_at = down_path
            .iter()
            .position(|&id| id == lca)
            .ok_or("no common ancestor")?;
        let down: Vec<NodeId> = down_path[lca_at + 1..].to_vec();
        Self::charge_replay(
            self.current_text.len(),
            up.iter()
                .map(|&id| {
                    let node = &self.nodes[id];
                    (node.pos, node.inserted.len(), node.removed.len())
                })
                .chain(down.iter().map(|&id| {
                    let node = &self.nodes[id];
                    (node.pos, node.removed.len(), node.inserted.len())
                })),
        )?;
        let mut text = self.current_text.clone();
        let mut steps = 0usize;
        for &node_id in &up {
            let node = self.nodes[node_id].clone();
            self.apply_inverse(&mut text, &node)?;
            steps += 1;
        }
        for &node_id in &down {
            let node = self.nodes[node_id].clone();
            self.apply_forward(&mut text, &node)?;
            steps += 1;
        }
        let mut prev = lca;
        for &node_id in &down {
            self.nodes[prev].preferred_child = Some(node_id);
            prev = node_id;
        }
        self.current_text = text;
        self.current = target;
        Ok(steps)
    }

    pub fn undo(&mut self) -> Result<bool, String> {
        match self.nodes[self.current].parent {
            Some(parent) => {
                self.goto(parent)?;
                Ok(true)
            }
            None => Ok(false),
        }
    }

    pub fn redo(&mut self) -> Result<bool, String> {
        match self.nodes[self.current].preferred_child {
            Some(child) => {
                self.goto(child)?;
                Ok(true)
            }
            None => Ok(false),
        }
    }

    /// Redo into a specific child (choosing a branch explicitly).
    pub fn redo_to(&mut self, child: NodeId) -> Result<bool, String> {
        if self.nodes[self.current].children.contains(&child) {
            self.goto(child)?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Leaf nodes (branch tips), oldest first.
    pub fn leaves(&self) -> Vec<NodeId> {
        self.nodes
            .iter()
            .filter(|n| n.children.is_empty())
            .map(|n| n.id)
            .collect()
    }

    /// Branch points: nodes with more than one child.
    pub fn branch_points(&self) -> Vec<NodeId> {
        self.nodes
            .iter()
            .filter(|n| n.children.len() > 1)
            .map(|n| n.id)
            .collect()
    }

    pub fn stats(&self) -> HistoryStats {
        HistoryStats {
            nodes: self.nodes.len(),
            branches: self.branch_points().len(),
            leaves: self.leaves().len(),
            max_depth: self.nodes.iter().map(|n| n.depth).max().unwrap_or(0),
            current_depth: self.nodes[self.current].depth,
            stored_bytes: self
                .nodes
                .iter()
                .map(|n| n.removed.len() + n.inserted.len() + n.label.len())
                .sum(),
            text_bytes: self.current_text.len(),
        }
    }

    /// Find nodes whose label contains `needle` (case-insensitive),
    /// most recent first, capped.
    pub fn search_labels(&self, needle: &str, cap: usize) -> Vec<NodeId> {
        let needle = needle.to_lowercase();
        let mut out: Vec<NodeId> = self
            .nodes
            .iter()
            .filter(|n| n.label.to_lowercase().contains(&needle))
            .map(|n| n.id)
            .collect();
        out.reverse();
        out.truncate(cap.min(MAX_NODES));
        out
    }

    /// Nodes on the current branch, root first — the linear history
    /// a simple UI would show.
    pub fn current_branch(&self) -> Vec<NodeId> {
        self.path_to(self.current).unwrap_or_default()
    }

    /// Squash a linear run ending at `tip` into fewer, larger edits
    /// by merging consecutive single-child nodes whose edits are
    /// adjacent/overlapping into one node. Only squashes nodes that
    /// are not branch points and not the current node, and preserves
    /// every leaf's reconstructed text. Returns nodes removed.
    ///
    /// Implementation: rebuild the tree keeping root, branch points,
    /// leaves and current; a kept node's delta is recomputed as the
    /// textual difference between its parent's state and its own
    /// (common prefix/suffix trim), which is exact by construction.
    pub fn squash(&mut self) -> Result<usize, String> {
        let keep: Vec<bool> = self
            .nodes
            .iter()
            .map(|n| {
                n.id == ROOT
                    || n.id == self.current
                    || n.children.len() != 1
                    || n.parent
                        .map(|p| self.nodes[p].children.len() > 1)
                        .unwrap_or(false)
            })
            .collect();
        let kept: Vec<NodeId> = (0..self.nodes.len()).filter(|i| keep[*i]).collect();
        if kept.len() == self.nodes.len() {
            return Ok(0);
        }
        // Text at every kept node, from the old tree. Aggregate cap:
        // kept could be ~MAX_NODES nodes each holding a near-cap
        // text, so refuse (leaving the tree untouched) rather than
        // materialising unbounded memory.
        let mut texts: Vec<String> = Vec::with_capacity(kept.len());
        let mut materialised = 0usize;
        for &id in &kept {
            let text = self.text_at(id)?;
            materialised = materialised
                .checked_add(text.len())
                .ok_or("squash text overflow")?;
            if materialised > MAX_SQUASH_TEXT_BYTES {
                return Err("squash would materialise too much text; prune first".to_string());
            }
            texts.push(text);
        }
        let mut remap = vec![usize::MAX; self.nodes.len()];
        for (new_id, &old_id) in kept.iter().enumerate() {
            remap[old_id] = new_id;
        }
        // Nearest kept ancestor for each kept node.
        let nearest_kept_ancestor = |tree: &UndoTree, mut id: NodeId| -> Option<NodeId> {
            loop {
                id = tree.nodes[id].parent?;
                if keep[id] {
                    return Some(id);
                }
            }
        };
        let mut new_nodes: Vec<HistoryNode> = Vec::with_capacity(kept.len());
        for (new_id, &old_id) in kept.iter().enumerate() {
            let old = &self.nodes[old_id];
            if old_id == ROOT {
                new_nodes.push(HistoryNode {
                    id: 0,
                    parent: None,
                    children: Vec::new(),
                    preferred_child: None,
                    label: old.label.clone(),
                    timestamp: old.timestamp,
                    pos: 0,
                    removed: String::new(),
                    inserted: String::new(),
                    depth: 0,
                });
                continue;
            }
            let ancestor = nearest_kept_ancestor(self, old_id).ok_or("orphaned node")?;
            let parent_text = &texts[remap[ancestor]];
            let own_text = &texts[new_id];
            let (pos, removed, inserted) = diff_delta(parent_text, own_text);
            new_nodes.push(HistoryNode {
                id: new_id,
                parent: Some(remap[ancestor]),
                children: Vec::new(),
                preferred_child: None,
                label: old.label.clone(),
                timestamp: old.timestamp,
                pos,
                removed,
                inserted,
                depth: 0, // fixed below
            });
        }
        for i in 0..new_nodes.len() {
            if let Some(p) = new_nodes[i].parent {
                new_nodes[p].children.push(i);
                if new_nodes[p].preferred_child.is_none() {
                    new_nodes[p].preferred_child = Some(i);
                }
            }
        }
        // Depths via BFS from root (parents always precede children
        // because kept ids are in original creation order).
        for i in 1..new_nodes.len() {
            let p = new_nodes[i].parent.unwrap_or(0);
            new_nodes[i].depth = new_nodes[p].depth + 1;
        }
        // Refuse before committing if the squashed tree
        // would no longer round-trip (proof24): recomputed
        // single-range deltas can each approach whole-text
        // size, so squash returned Ok with a serialised
        // form past MAX_SERIALIZED_BYTES that deserialize
        // then rejected. Accounting matches
        // `recompute_stored` (64 + escaped root + per-node
        // node_cost), which upper-bounds the actual
        // serialised length: header/root/current lines fit
        // in the top-level 64, and a node line's fixed
        // fields (ids, timestamp, pos, tabs) fit in
        // node_cost's 64. So stored <= cap guarantees
        // serialize() <= cap and deserialize accepts it.
        let new_stored = new_nodes.iter().fold(
            64usize.saturating_add(escaped_len(&self.root_text)),
            |acc, n| acc.saturating_add(node_cost(&n.label, &n.removed, &n.inserted)),
        );
        if new_stored > MAX_SERIALIZED_BYTES {
            return Err("squash would exceed the serialised-size cap; prune first".to_string());
        }
        let removed_count = self.nodes.len() - new_nodes.len();
        self.current = remap[self.current];
        self.nodes = new_nodes;
        self.recompute_stored();
        // Preferred child along the current branch.
        let branch = self.current_branch();
        for w in branch.windows(2) {
            self.nodes[w[0]].preferred_child = Some(w[1]);
        }
        Ok(removed_count)
    }

    /// Prune whole side branches (subtrees not containing current)
    /// oldest-leaf-first until at most `budget` nodes remain or only
    /// the current branch is left. Returns nodes removed. Node ids
    /// are remapped; current text is unchanged.
    pub fn prune(&mut self, budget: usize) -> Result<usize, String> {
        if self.nodes.len() <= budget {
            return Ok(0);
        }
        let on_current: Vec<bool> = {
            let mut v = vec![false; self.nodes.len()];
            for id in self.current_branch() {
                v[id] = true;
            }
            v
        };
        // Remove oldest side-branch leaves one at a time
        // (proof17: removing whole candidate subtrees
        // overshot the budget, destroying a whole branch
        // to save one node). A leaf is a non-current node
        // whose children are all already removed.
        let mut removed = vec![false; self.nodes.len()];
        let mut remaining = self.nodes.len();
        while remaining > budget {
            let leaf = self
                .nodes
                .iter()
                .filter(|n| {
                    !on_current[n.id] && !removed[n.id] && n.children.iter().all(|c| removed[*c])
                })
                .min_by_key(|n| (n.timestamp, n.id))
                .map(|n| n.id);
            let Some(leaf) = leaf else { break };
            removed[leaf] = true;
            remaining -= 1;
        }
        if remaining == self.nodes.len() {
            return Ok(0);
        }
        let kept: Vec<NodeId> = (0..self.nodes.len()).filter(|i| !removed[*i]).collect();
        let mut remap = vec![usize::MAX; self.nodes.len()];
        for (new_id, &old_id) in kept.iter().enumerate() {
            remap[old_id] = new_id;
        }
        let mut new_nodes: Vec<HistoryNode> = Vec::with_capacity(kept.len());
        for (new_id, &old_id) in kept.iter().enumerate() {
            let old = &self.nodes[old_id];
            new_nodes.push(HistoryNode {
                id: new_id,
                parent: old.parent.map(|p| remap[p]),
                children: old
                    .children
                    .iter()
                    .filter(|c| !removed[**c])
                    .map(|c| remap[*c])
                    .collect(),
                preferred_child: old
                    .preferred_child
                    .filter(|c| !removed[*c])
                    .map(|c| remap[c]),
                label: old.label.clone(),
                timestamp: old.timestamp,
                pos: old.pos,
                removed: old.removed.clone(),
                inserted: old.inserted.clone(),
                depth: old.depth,
            });
        }
        // Depths may be stale only if ancestors were pruned — they
        // cannot be: pruned subtrees hang off the current branch.
        let count = self.nodes.len() - new_nodes.len();
        self.current = remap[self.current];
        self.nodes = new_nodes;
        self.recompute_stored();
        Ok(count)
    }

    /// Serialise: header line with escaped root text, one line per
    /// node, current id last. Fields are tab-separated with `\t`,
    /// `\n`, `\\` escaping inside text fields. The ninth node
    /// field is the preferred child (-1 for none): dropping it
    /// made redo after a round-trip take the last-created
    /// branch instead of the preferred one. The reader still
    /// accepts legacy eight-field node lines.
    pub fn serialize(&self) -> String {
        let mut out = String::from("crabby-undo-tree/1\n");
        out.push_str(&format!("root\t{}\n", escape(&self.root_text)));
        for n in &self.nodes {
            out.push_str(&format!(
                "node\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
                n.id,
                n.parent.map(|p| p as i64).unwrap_or(-1),
                n.timestamp,
                n.pos,
                escape(&n.label),
                escape(&n.removed),
                escape(&n.inserted),
                n.preferred_child.map(|p| p as i64).unwrap_or(-1),
            ));
        }
        out.push_str(&format!("current\t{}\n", self.current));
        out
    }

    pub fn deserialize(data: &str) -> Result<UndoTree, String> {
        if data.len() > MAX_SERIALIZED_BYTES {
            return Err("serialised history exceeds cap".to_string());
        }
        let mut lines = data.lines();
        if lines.next() != Some("crabby-undo-tree/1") {
            return Err("bad history header".to_string());
        }
        let mut root_text: Option<String> = None;
        let mut raw_nodes: Vec<HistoryNode> = Vec::new();
        // Explicit preferred child per node from the ninth
        // field; outer None = legacy line without the field.
        let mut explicit_preferred: Vec<Option<Option<NodeId>>> = Vec::new();
        let mut current: Option<NodeId> = None;
        for line in lines {
            let fields: Vec<&str> = line.split('\t').collect();
            match fields.first().copied() {
                Some("root") if fields.len() == 2 => {
                    if root_text.is_some() {
                        return Err("duplicate root line in history".to_string());
                    }
                    let text = unescape(fields[1])?;
                    if text.len() > MAX_TEXT_BYTES {
                        return Err("history root text exceeds cap".to_string());
                    }
                    root_text = Some(text);
                }
                Some("node") if fields.len() == 8 || fields.len() == 9 => {
                    if raw_nodes.len() >= MAX_NODES {
                        return Err("too many nodes".to_string());
                    }
                    let parse_usize = |s: &str| {
                        s.parse::<usize>()
                            .map_err(|_| "bad number in history".to_string())
                    };
                    let id = parse_usize(fields[1])?;
                    if id != raw_nodes.len() {
                        return Err("node ids out of order".to_string());
                    }
                    let parent_raw: i64 = fields[2]
                        .parse()
                        .map_err(|_| "bad parent in history".to_string())?;
                    let parent = if parent_raw == -1 {
                        None
                    } else if parent_raw < 0 {
                        return Err("bad parent in history".to_string());
                    } else {
                        let p = parent_raw as usize;
                        if p >= id {
                            return Err("parent must precede child".to_string());
                        }
                        Some(p)
                    };
                    let pos = parse_usize(fields[4])?;
                    let label = unescape(fields[5])?;
                    let removed = unescape(fields[6])?;
                    let inserted = unescape(fields[7])?;
                    // Per-node caps: a forged node must not carry a
                    // delta/position beyond anything `commit` could
                    // have produced.
                    if pos > MAX_TEXT_BYTES
                        || removed.len() > MAX_TEXT_BYTES
                        || inserted.len() > MAX_TEXT_BYTES
                        || label.chars().count() > MAX_LABEL_CHARS
                    {
                        return Err("history node exceeds caps".to_string());
                    }
                    let preferred = if fields.len() == 9 {
                        let raw: i64 = fields[8]
                            .parse()
                            .map_err(|_| "bad preferred child".to_string())?;
                        if raw == -1 {
                            Some(None)
                        } else if raw < 0 {
                            return Err("bad preferred child".to_string());
                        } else {
                            Some(Some(raw as usize))
                        }
                    } else {
                        None
                    };
                    explicit_preferred.push(preferred);
                    raw_nodes.push(HistoryNode {
                        id,
                        parent,
                        children: Vec::new(),
                        preferred_child: None,
                        timestamp: fields[3].parse().map_err(|_| "bad timestamp".to_string())?,
                        pos,
                        label,
                        removed,
                        inserted,
                        depth: 0,
                    });
                }
                Some("current") if fields.len() == 2 => {
                    if current.is_some() {
                        return Err("duplicate current line in history".to_string());
                    }
                    current = Some(
                        fields[1]
                            .parse()
                            .map_err(|_| "bad current id".to_string())?,
                    );
                }
                _ => return Err("malformed history line".to_string()),
            }
        }
        let root_text = root_text.ok_or("missing root text")?;
        if root_text.len() > MAX_TEXT_BYTES || raw_nodes.is_empty() {
            return Err("history root missing or too large".to_string());
        }
        if raw_nodes[0].parent.is_some() {
            return Err("first node must be the root".to_string());
        }
        // Exactly one root, and it carries no delta. Every other
        // node has a parent that precedes it (checked above), so
        // chains are acyclic and all terminate at the root — a
        // second root would make LCA/goto silently wrong.
        if raw_nodes[1..].iter().any(|n| n.parent.is_none()) {
            return Err("history must have exactly one root".to_string());
        }
        let root = &raw_nodes[0];
        if root.pos != 0 || !root.removed.is_empty() || !root.inserted.is_empty() {
            return Err("history root must not carry a delta".to_string());
        }
        let stored: usize = raw_nodes
            .iter()
            .map(|n| n.removed.len() + n.inserted.len() + n.label.len())
            .sum();
        if stored > MAX_SERIALIZED_BYTES {
            return Err("history stored deltas exceed cap".to_string());
        }
        for i in 0..raw_nodes.len() {
            if let Some(p) = raw_nodes[i].parent {
                raw_nodes[p].children.push(i);
                raw_nodes[p].preferred_child = Some(i);
                raw_nodes[i].depth = raw_nodes[p].depth + 1;
            }
        }
        // Explicit preferred children override the legacy
        // last-created default, and must name a real child.
        for (i, preferred) in explicit_preferred.iter().enumerate() {
            if let Some(preferred) = preferred {
                if let Some(child) = preferred {
                    if raw_nodes[*child.min(&raw_nodes.len().saturating_sub(1))].parent != Some(i)
                        || *child >= raw_nodes.len()
                    {
                        return Err("preferred child is not a child of its node".to_string());
                    }
                }
                raw_nodes[i].preferred_child = *preferred;
            }
        }
        // Validate every branch's delta against its parent's
        // text length (parents precede children, so lengths
        // derive in one pass). Only the path to `current`
        // was validated before, so a forged side branch with
        // an inapplicable delta was accepted and exploded
        // later on goto/redo_to. Removed-content matching on
        // side branches is not checked (that needs replaying
        // every branch); length/position honesty is.
        let mut text_lens: Vec<usize> = vec![0; raw_nodes.len()];
        text_lens[ROOT] = root_text.len();
        // Replay-work budget (proof15): reconstructing any
        // node's text applies each delta on the root -> node
        // path with `replace_range`, memmoving the tail
        // after the edit. Charge tail + removed + inserted
        // per node, cumulative root -> node in this same
        // parent-first pass, and refuse if *any* path
        // exceeds the cap: budgeting only root -> current
        // let a forged side chain (current at the root)
        // deserialize and land quadratic replay on a later
        // goto/text_at/redo. Inverse replay charges the
        // same tail, so a goto between two budgeted nodes
        // is bounded by twice the cap.
        let mut replay_work: Vec<usize> = vec![0; raw_nodes.len()];
        for i in 1..raw_nodes.len() {
            let parent = raw_nodes[i].parent.unwrap_or(ROOT);
            let parent_len = text_lens[parent];
            let node = &raw_nodes[i];
            if node.pos > parent_len || node.pos.saturating_add(node.removed.len()) > parent_len {
                return Err("history node delta does not fit its parent text".to_string());
            }
            let len = parent_len - node.removed.len() + node.inserted.len();
            if len > MAX_TEXT_BYTES {
                return Err("history node text exceeds cap".to_string());
            }
            text_lens[i] = len;
            let tail = parent_len - node.pos - node.removed.len();
            replay_work[i] = replay_work[parent]
                .saturating_add(tail)
                .saturating_add(node.removed.len())
                .saturating_add(node.inserted.len());
            if replay_work[i] > MAX_DESERIALIZE_REPLAY_BYTES {
                return Err("history replay work exceeds cap".to_string());
            }
        }
        let current = current.ok_or("missing current id")?;
        if current >= raw_nodes.len() {
            return Err("current id out of range".to_string());
        }
        let mut tree = UndoTree {
            nodes: raw_nodes,
            current: ROOT,
            root_text,
            current_text: String::new(),
            stored_bytes: 0,
        };
        tree.recompute_stored();
        tree.current_text = tree.text_at(ROOT)?;
        tree.goto(current)?;
        Ok(tree)
    }
}

/// Minimal single-range delta between two texts via common
/// prefix/suffix trim (char-boundary safe).
pub fn diff_delta(before: &str, after: &str) -> (usize, String, String) {
    let mut prefix = 0usize;
    for (a, b) in before.chars().zip(after.chars()) {
        if a != b {
            break;
        }
        prefix += a.len_utf8();
    }
    let mut suffix = 0usize;
    for (a, b) in before[prefix..]
        .chars()
        .rev()
        .zip(after[prefix..].chars().rev())
    {
        if a != b {
            break;
        }
        suffix += a.len_utf8();
    }
    let removed = before[prefix..before.len() - suffix].to_string();
    let inserted = after[prefix..after.len() - suffix].to_string();
    (prefix, removed, inserted)
}

fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c => out.push(c),
        }
    }
    out
}

fn unescape(s: &str) -> Result<String, String> {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('\\') => out.push('\\'),
                Some('t') => out.push('\t'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                _ => return Err("bad escape in history".to_string()),
            }
        } else {
            out.push(c);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree() -> UndoTree {
        UndoTree::new("hello", 100).unwrap()
    }

    #[test]
    fn commit_undo_redo_linear() {
        let mut t = tree();
        t.commit(5, "", " world", "append", 101).unwrap();
        t.commit(0, "hello", "bye", "greet", 102).unwrap();
        assert_eq!(t.text(), "bye world");
        assert!(t.undo().unwrap());
        assert_eq!(t.text(), "hello world");
        assert!(t.undo().unwrap());
        assert_eq!(t.text(), "hello");
        assert!(!t.undo().unwrap());
        assert!(t.redo().unwrap());
        assert!(t.redo().unwrap());
        assert_eq!(t.text(), "bye world");
        assert!(!t.redo().unwrap());
    }

    #[test]
    fn edit_after_undo_forks_and_both_survive() {
        let mut t = tree();
        let a = t.commit(5, "", " A", "branch a", 101).unwrap();
        t.undo().unwrap();
        let b = t.commit(5, "", " B", "branch b", 102).unwrap();
        assert_eq!(t.text(), "hello B");
        assert_eq!(t.branch_points(), vec![ROOT]);
        assert_eq!(t.leaves().len(), 2);
        // The A future is still reachable — the whole point.
        t.goto(a).unwrap();
        assert_eq!(t.text(), "hello A");
        t.goto(b).unwrap();
        assert_eq!(t.text(), "hello B");
    }

    #[test]
    fn goto_across_branches_via_lca() {
        let mut t = tree();
        t.commit(5, "", " one", "1", 1).unwrap();
        let a = t.commit(9, "", " A", "a", 2).unwrap();
        t.undo().unwrap();
        let b = t.commit(9, "", " B", "b", 3).unwrap();
        assert_eq!(t.lowest_common_ancestor(a, b), Some(1));
        let steps = t.goto(a).unwrap();
        assert_eq!(steps, 2);
        assert_eq!(t.text(), "hello one A");
    }

    #[test]
    fn text_at_without_moving() {
        let mut t = tree();
        let a = t.commit(5, "", " A", "a", 1).unwrap();
        t.commit(7, "", "!", "bang", 2).unwrap();
        assert_eq!(t.text_at(ROOT).unwrap(), "hello");
        assert_eq!(t.text_at(a).unwrap(), "hello A");
        assert_eq!(t.text(), "hello A!");
    }

    #[test]
    fn commit_validates_removed_text() {
        let mut t = tree();
        assert!(t.commit(0, "xyz", "q", "bad", 1).is_err());
        assert!(t.commit(99, "", "q", "bad", 1).is_err());
        assert_eq!(t.text(), "hello");
        assert_eq!(t.node_count(), 1);
    }

    #[test]
    fn noop_commit_creates_no_node() {
        let mut t = tree();
        let id = t.commit(2, "", "", "noop", 1).unwrap();
        assert_eq!(id, ROOT);
        assert_eq!(t.node_count(), 1);
    }

    #[test]
    fn redo_follows_last_visited_branch() {
        let mut t = tree();
        let a = t.commit(5, "", " A", "a", 1).unwrap();
        t.undo().unwrap();
        t.commit(5, "", " B", "b", 2).unwrap();
        t.undo().unwrap();
        assert!(t.redo().unwrap());
        assert_eq!(t.text(), "hello B");
        t.undo().unwrap();
        assert!(t.redo_to(a).unwrap());
        assert_eq!(t.text(), "hello A");
        t.undo().unwrap();
        assert!(t.redo().unwrap());
        assert_eq!(t.text(), "hello A");
    }

    #[test]
    fn stats_and_search() {
        let mut t = tree();
        t.commit(5, "", " A", "add alpha", 1).unwrap();
        t.undo().unwrap();
        t.commit(5, "", " B", "add beta", 2).unwrap();
        let s = t.stats();
        assert_eq!(s.nodes, 3);
        assert_eq!(s.branches, 1);
        assert_eq!(s.leaves, 2);
        assert!(s.summary().contains("3 history"));
        assert_eq!(t.search_labels("ALPHA", 10).len(), 1);
        assert_eq!(t.search_labels("add", 10).len(), 2);
        assert!(t.search_labels("nope", 10).is_empty());
    }

    #[test]
    fn squash_linear_chain_preserves_texts() {
        let mut t = UndoTree::new("", 0).unwrap();
        for (i, word) in ["a", "b", "c", "d", "e"].iter().enumerate() {
            t.commit(i, "", word, "type", i as i64).unwrap();
        }
        assert_eq!(t.text(), "abcde");
        let removed = t.squash().unwrap();
        assert!(removed >= 3, "removed {removed}");
        assert_eq!(t.text(), "abcde");
        assert!(t.undo().unwrap());
        assert_eq!(t.text(), "");
        assert!(t.redo().unwrap());
        assert_eq!(t.text(), "abcde");
    }

    #[test]
    fn squash_keeps_branches() {
        let mut t = tree();
        t.commit(5, "", " x", "x", 1).unwrap();
        t.commit(7, "", " y", "y", 2).unwrap();
        let a = t.commit(9, "", " A", "a", 3).unwrap();
        t.goto(2).unwrap();
        let b = t.commit(9, "", " B", "b", 4).unwrap();
        let before_a = t.text_at(a).unwrap();
        let before_b = t.text_at(b).unwrap();
        t.squash().unwrap();
        let texts: Vec<String> = t
            .leaves()
            .iter()
            .map(|id| t.text_at(*id).unwrap())
            .collect();
        assert!(texts.contains(&before_a), "{texts:?}");
        assert!(texts.contains(&before_b), "{texts:?}");
        assert_eq!(t.text(), before_b);
    }

    #[test]
    fn prune_removes_old_side_branches() {
        let mut t = tree();
        for i in 0..5 {
            t.commit(5, "", &format!(" {i}"), "side", i).unwrap();
            t.undo().unwrap();
        }
        t.commit(5, "", " main", "main", 10).unwrap();
        assert_eq!(t.node_count(), 7);
        let removed = t.prune(3).unwrap();
        assert!(removed >= 4);
        assert_eq!(t.text(), "hello main");
        assert!(t.undo().unwrap());
        assert_eq!(t.text(), "hello");
    }

    #[test]
    fn serialize_roundtrip_with_escapes() {
        let mut t = UndoTree::new("line1\nline2\t\\", 5).unwrap();
        let a = t.commit(5, "", " A\n", "label\twith\ttabs", 6).unwrap();
        t.undo().unwrap();
        t.commit(5, "", " B", "other", 7).unwrap();
        let data = t.serialize();
        let restored = UndoTree::deserialize(&data).unwrap();
        assert_eq!(restored.text(), t.text());
        assert_eq!(restored.node_count(), t.node_count());
        assert_eq!(restored.text_at(a).unwrap(), t.text_at(a).unwrap());
        assert_eq!(restored.stats().branches, 1);
    }

    #[test]
    fn deserialize_rejects_garbage() {
        assert!(UndoTree::deserialize("nope").is_err());
        assert!(UndoTree::deserialize("crabby-undo-tree/1\n").is_err());
        assert!(UndoTree::deserialize(
            "crabby-undo-tree/1\nroot\tx\nnode\t0\t-1\t0\t0\ta\t\t\ncurrent\t9\n"
        )
        .is_err());
        assert!(UndoTree::deserialize(
            "crabby-undo-tree/1\nroot\tx\nnode\t0\t-1\t0\t0\ta\\q\t\t\ncurrent\t0\n"
        )
        .is_err());
    }

    #[test]
    fn diff_delta_minimal() {
        assert_eq!(
            diff_delta("hello world", "hello brave world"),
            (6, String::new(), "brave ".to_string())
        );
        assert_eq!(
            diff_delta("abc", "axc"),
            (1, "b".to_string(), "x".to_string())
        );
        assert_eq!(
            diff_delta("same", "same"),
            (4, String::new(), String::new())
        );
        // Unicode boundaries respected.
        let (pos, removed, inserted) = diff_delta("café", "cafés");
        assert_eq!(pos, 5);
        assert!(removed.is_empty());
        assert_eq!(inserted, "s");
    }

    #[test]
    fn commit_range_and_unicode() {
        let mut t = UndoTree::new("a☕b", 0).unwrap();
        t.commit_range(1, 4, "🎉", "swap", 1).unwrap();
        assert_eq!(t.text(), "a🎉b");
        assert!(t.undo().unwrap());
        assert_eq!(t.text(), "a☕b");
        // Non-boundary range refused.
        assert!(t.commit(2, "", "x", "bad", 2).is_err());
    }

    #[test]
    fn current_branch_path() {
        let mut t = tree();
        t.commit(5, "", " a", "a", 1).unwrap();
        t.commit(7, "", " b", "b", 2).unwrap();
        assert_eq!(t.current_branch(), vec![0, 1, 2]);
        t.undo().unwrap();
        assert_eq!(t.current_branch(), vec![0, 1]);
    }

    #[test]
    fn goto_unknown_and_self() {
        let mut t = tree();
        assert!(t.goto(99).is_err());
        assert_eq!(t.goto(ROOT).unwrap(), 0);
    }

    #[test]
    fn commit_range_non_boundary_errors_not_panics() {
        // Regression: range was sliced before any boundary check.
        let mut t = UndoTree::new("é", 0).unwrap();
        assert!(t.commit_range(1, 2, "x", "bad", 1).is_err());
        assert!(t.commit_range(0, 1, "x", "bad", 1).is_err());
        assert_eq!(t.text(), "é");
        t.commit_range(0, 2, "x", "ok", 1).unwrap();
        assert_eq!(t.text(), "x");
    }

    #[test]
    fn deserialize_rejects_multiple_roots_and_bad_graph() {
        // Second root: LCA/goto would silently apply wrong deltas.
        assert!(UndoTree::deserialize(
            "crabby-undo-tree/1\nroot\tx\nnode\t0\t-1\t0\t0\tinitial\t\t\nnode\t1\t-1\t0\t0\tother\t\t\ncurrent\t1\n"
        )
        .is_err());
        // Root carrying a delta.
        assert!(UndoTree::deserialize(
            "crabby-undo-tree/1\nroot\tx\nnode\t0\t-1\t0\t0\tinitial\t\ty\ncurrent\t0\n"
        )
        .is_err());
        // Duplicate root/current lines.
        assert!(UndoTree::deserialize(
            "crabby-undo-tree/1\nroot\tx\nroot\ty\nnode\t0\t-1\t0\t0\tinitial\t\t\ncurrent\t0\n"
        )
        .is_err());
        assert!(UndoTree::deserialize(
            "crabby-undo-tree/1\nroot\tx\nnode\t0\t-1\t0\t0\tinitial\t\t\ncurrent\t0\ncurrent\t0\n"
        )
        .is_err());
        // Per-node caps: pos beyond text cap, oversized label.
        assert!(UndoTree::deserialize(&format!(
            "crabby-undo-tree/1\nroot\tx\nnode\t0\t-1\t0\t0\tinitial\t\t\nnode\t1\t0\t0\t{}\ta\t\tb\ncurrent\t1\n",
            MAX_TEXT_BYTES + 1
        ))
        .is_err());
        assert!(UndoTree::deserialize(&format!(
            "crabby-undo-tree/1\nroot\tx\nnode\t0\t-1\t0\t0\t{}\t\t\ncurrent\t0\n",
            "a".repeat(MAX_LABEL_CHARS + 1)
        ))
        .is_err());
    }

    #[test]
    fn deserialize_non_boundary_delta_errors_not_panics() {
        // Node 1 inserts at byte 1, inside 'é' (2 bytes).
        assert!(UndoTree::deserialize(
            "crabby-undo-tree/1\nroot\té\nnode\t0\t-1\t0\t0\tinitial\t\t\nnode\t1\t0\t0\t1\ta\t\tx\ncurrent\t1\n"
        )
        .is_err());
        // Same forged node on a non-current branch: deserialize
        // succeeds, but goto to it errors and mutates nothing.
        let mut t = UndoTree::deserialize(
            "crabby-undo-tree/1\nroot\té\nnode\t0\t-1\t0\t0\tinitial\t\t\nnode\t1\t0\t0\t1\ta\t\tx\nnode\t2\t0\t0\t0\tb\t\ty\ncurrent\t2\n",
        )
        .unwrap();
        assert_eq!(t.text(), "yé");
        assert!(t.goto(1).is_err());
        assert_eq!(t.text(), "yé");
        assert_eq!(t.current(), 2);
        assert!(t.text_at(1).is_err());
    }

    #[test]
    fn squash_aggregate_text_cap() {
        // 8 branches over a near-cap text: kept nodes' texts would
        // aggregate far past MAX_SQUASH_TEXT_BYTES.
        let big = "a".repeat(MAX_TEXT_BYTES - 1);
        let mut t = UndoTree::new(&big, 0).unwrap();
        for _ in 0..8 {
            t.goto(ROOT).unwrap();
            t.commit(big.len(), "", "b", "branch", 1).unwrap();
            t.commit(big.len(), "b", "c", "mid1", 2).unwrap();
            t.commit(big.len(), "c", "d", "mid2", 3).unwrap();
            t.commit(big.len(), "d", "e", "leaf", 4).unwrap();
        }
        let before = t.node_count();
        assert!(t.squash().is_err());
        assert_eq!(t.node_count(), before, "failed squash mutates nothing");
    }

    #[test]
    fn many_edits_stay_consistent() {
        let mut t = UndoTree::new("", 0).unwrap();
        let mut expected = String::new();
        for i in 0..200 {
            let ch = ((i % 26) as u8 + b'a') as char;
            t.commit(expected.len(), "", &ch.to_string(), "type", i)
                .unwrap();
            expected.push(ch);
        }
        assert_eq!(t.text(), expected);
        for _ in 0..200 {
            assert!(t.undo().unwrap());
        }
        assert_eq!(t.text(), "");
        for _ in 0..200 {
            assert!(t.redo().unwrap());
        }
        assert_eq!(t.text(), expected);
    }
    #[test]
    fn proof4_aggregate_delta_cap_round_trips() {
        // Alternating full-text commits must hit an aggregate
        // stored-delta cap (refused whole), and whatever tree
        // was built must serialise within the deserialize cap.
        let big_a = "a".repeat(MAX_TEXT_BYTES);
        let big_b = "b".repeat(MAX_TEXT_BYTES);
        let mut t = UndoTree::new(&big_a, 0).unwrap();
        let mut refused = false;
        for i in 0..10 {
            let (from, to) = if i % 2 == 0 {
                (&big_a, &big_b)
            } else {
                (&big_b, &big_a)
            };
            if t.commit(0, from, to, "swap", i).is_err() {
                refused = true;
                break;
            }
        }
        assert!(refused, "aggregate delta cap never refused");
        let data = t.serialize();
        assert!(data.len() <= MAX_SERIALIZED_BYTES, "{}", data.len());
        assert!(UndoTree::deserialize(&data).is_ok());
    }
    #[test]
    fn proof8_preferred_child_survives_round_trip() {
        // Serialize dropped preferred_child; deserialize made
        // the last-created child preferred, so redo after a
        // round-trip took the wrong branch.
        let mut t = UndoTree::new("hello", 0).unwrap();
        let a = t.commit(5, "", " A", "a", 1).unwrap();
        t.undo().unwrap();
        t.commit(5, "", " B", "b", 2).unwrap();
        t.undo().unwrap();
        t.redo_to(a).unwrap();
        t.undo().unwrap();
        let mut r = UndoTree::deserialize(&t.serialize()).unwrap();
        r.redo().unwrap();
        assert_eq!(r.text(), "hello A");
        // A forged side branch whose delta cannot apply to its
        // parent text (pos past parent end) was accepted; only
        // the path to current was validated.
        let forged = "crabby-undo-tree/1\nroot\thello\n\
            node\t0\t-1\t0\t0\t\t\t\n\
            node\t1\t0\t1\t5\tok\t\t A\n\
            node\t2\t0\t2\t999\tbad\t\t B\n\
            current\t1\n";
        assert!(UndoTree::deserialize(forged).is_err());
    }

    // A deliberately simple model: a complete immutable text snapshot for
    // each history node. It never applies or inverts UndoTree's deltas.
    #[derive(Debug)]
    struct SnapshotModel {
        states: Vec<String>,
        parents: Vec<Option<usize>>,
        children: Vec<Vec<usize>>,
        preferred: Vec<Option<usize>>,
        current: usize,
    }

    impl SnapshotModel {
        fn new(text: &str) -> Self {
            Self {
                states: vec![text.to_owned()],
                parents: vec![None],
                children: vec![Vec::new()],
                preferred: vec![None],
                current: 0,
            }
        }

        fn edit(&mut self, start: usize, end: usize, replacement: &str) -> usize {
            if start == end && replacement.is_empty() {
                return self.current;
            }
            let mut text = self.states[self.current].clone();
            text.replace_range(start..end, replacement);
            let id = self.states.len();
            self.states.push(text);
            self.parents.push(Some(self.current));
            self.children.push(Vec::new());
            self.preferred.push(None);
            self.children[self.current].push(id);
            self.preferred[self.current] = Some(id);
            self.current = id;
            id
        }

        fn visit(&mut self, target: usize) {
            // Walking from a target directly to the model root defines
            // the preferred child of every ancestor on the selected branch.
            let mut child = target;
            while let Some(parent) = self.parents[child] {
                self.preferred[parent] = Some(child);
                child = parent;
            }
            self.current = target;
        }

        fn undo(&mut self) -> bool {
            if let Some(parent) = self.parents[self.current] {
                self.visit(parent);
                true
            } else {
                false
            }
        }

        fn redo(&mut self) -> bool {
            if let Some(child) = self.preferred[self.current] {
                self.visit(child);
                true
            } else {
                false
            }
        }
    }

    // Xorshift64: reproducible, no wall clock or new dependency.
    fn next_index(state: &mut u64, len: usize) -> usize {
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        (*state % len as u64) as usize
    }

    #[test]
    fn branching_undo_matches_snapshot_model() {
        let inserts = ["a", "é", "☕", "\n", "🎉", "xy", "\t"];
        for seed in [0xA162_2521_u64, 0x6011_0B2B, 0xDEAD_BEEF] {
            let mut rng = seed;
            let mut tree = UndoTree::new("café ☕", 0).unwrap();
            let mut model = SnapshotModel::new("café ☕");
            let mut counts = [0_usize; 5];

            for step in 0..1500 {
                let operation = next_index(&mut rng, counts.len());
                counts[operation] += 1;
                let context = format!("seed={seed:#x} step={step} op={operation}");
                match operation {
                    0 | 1 => {
                        let text = &model.states[model.current];
                        let boundaries: Vec<_> = text
                            .char_indices()
                            .map(|(i, _)| i)
                            .chain(std::iter::once(text.len()))
                            .collect();
                        let from = next_index(&mut rng, boundaries.len());
                        let (start, end, replacement) = if operation == 0 {
                            let pos = boundaries[from];
                            (pos, pos, inserts[next_index(&mut rng, inserts.len())])
                        } else {
                            let to = next_index(&mut rng, boundaries.len());
                            (boundaries[from.min(to)], boundaries[from.max(to)], "")
                        };
                        let expected = model.edit(start, end, replacement);
                        let actual = tree
                            .commit_range(start, end, replacement, "seeded", step)
                            .unwrap_or_else(|err| panic!("{context}: {err}"));
                        assert_eq!(actual, expected, "{context}");
                    }
                    2 => assert_eq!(tree.undo().unwrap(), model.undo(), "{context}"),
                    3 => assert_eq!(tree.redo().unwrap(), model.redo(), "{context}"),
                    4 => {
                        let target = next_index(&mut rng, model.states.len());
                        model.visit(target);
                        tree.goto(target)
                            .unwrap_or_else(|err| panic!("{context}: {err}"));
                    }
                    _ => unreachable!(),
                }

                assert_eq!(tree.current(), model.current, "{context}");
                assert_eq!(tree.text(), model.states[model.current], "{context}");
                assert_eq!(tree.node_count(), model.states.len(), "{context}");
                assert_eq!(
                    tree.can_undo(),
                    model.parents[model.current].is_some(),
                    "{context}"
                );
                assert_eq!(
                    tree.can_redo(),
                    model.preferred[model.current].is_some(),
                    "{context}"
                );
                let sample = next_index(&mut rng, model.states.len());
                assert_eq!(
                    tree.text_at(sample).unwrap(),
                    model.states[sample],
                    "{context}"
                );
            }
            assert!(counts.iter().all(|&count| count > 0), "seed={seed:#x}");
            assert!(model.children.iter().any(|c| c.len() > 1), "seed={seed:#x}");
        }
    }

    #[test]
    fn branching_undo_root_and_leaf_are_noops() {
        let mut tree = UndoTree::new("root", 0).unwrap();
        let root = tree.current();
        assert!(!tree.undo().unwrap());
        assert_eq!(tree.current(), root);
        assert_eq!(tree.text(), "root");

        let a = tree.commit(4, "", " A", "first", 1).unwrap();
        assert!(tree.undo().unwrap());
        let b = tree.commit(4, "", " B", "second", 2).unwrap();
        assert!(!tree.redo().unwrap());
        assert_eq!(tree.current(), b);
        assert_eq!(tree.text(), "root B");

        assert!(tree.undo().unwrap());
        assert!(tree.redo_to(a).unwrap());
        assert_eq!(tree.text(), "root A");
        assert!(!tree.redo().unwrap());
        assert_eq!(tree.current(), a);
        assert!(tree.undo().unwrap());
        assert!(!tree.undo().unwrap());
        assert_eq!(tree.text(), "root");
        assert!(tree.redo().unwrap());
        assert_eq!(tree.current(), a);
        assert_eq!(tree.text(), "root A");
    }
}
