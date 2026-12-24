//! Provenance lineage graph (Clipboard Leap-10).
//!
//! Entries are constantly derived from other entries —
//! a transform pipeline output, a merge of two snippets, a
//! template expansion, a redacted copy shared with a
//! colleague — but history records none of it, so "where
//! did this come from, and what else came from the same
//! source?" is unanswerable, and pruning a source entry
//! can silently orphan its derivatives. This module is
//! the missing graph: nodes are entry ids with an
//! optional human label, edges record how a child was
//! derived from a parent, and queries answer ancestry,
//! descendants, roots, depth, shortest derivation path,
//! topological order, orphans against live history, and
//! a prune plan that keeps ancestors of surviving entries.
//!
//! Integrity: self-edges, duplicate edges and cycles are
//! refused at insertion, so every query can assume a DAG
//! and still bounds its traversal. Merging two graphs
//! (e.g. from two devices) reports label conflicts instead
//! of silently picking one.
//!
//! Privacy: a sensitive node (effective sensitivity when
//! registered from an entry) never carries a label —
//! labels are exactly the kind of free text that ends up
//! quoting the secret — and the only derivation allowed
//! *from* a sensitive parent is `RedactedCopy`, the one
//! kind that by construction carries no original content.
//! Summaries and plans carry ids and counts only.

use crate::model::{looks_sensitive, Entry, History};
use std::collections::{HashMap, HashSet, VecDeque};

/// Nodes in one lineage graph.
pub const MAX_LINEAGE_NODES: usize = 5_000;
/// Edges in one lineage graph.
pub const MAX_LINEAGE_EDGES: usize = 10_000;
/// Label chars retained per node.
pub const MAX_LABEL_CHARS: usize = 80;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DerivationKind {
    Transform,
    Merge,
    Split,
    TemplateExpansion,
    RedactedCopy,
    Import,
    ManualCopy,
}

impl DerivationKind {
    pub const ALL: [DerivationKind; 7] = [
        DerivationKind::Transform,
        DerivationKind::Merge,
        DerivationKind::Split,
        DerivationKind::TemplateExpansion,
        DerivationKind::RedactedCopy,
        DerivationKind::Import,
        DerivationKind::ManualCopy,
    ];

    pub fn token(self) -> &'static str {
        match self {
            DerivationKind::Transform => "transform",
            DerivationKind::Merge => "merge",
            DerivationKind::Split => "split",
            DerivationKind::TemplateExpansion => "template-expansion",
            DerivationKind::RedactedCopy => "redacted-copy",
            DerivationKind::Import => "import",
            DerivationKind::ManualCopy => "manual-copy",
        }
    }

    pub fn from_token(token: &str) -> Option<DerivationKind> {
        DerivationKind::ALL
            .into_iter()
            .find(|k| k.token() == token.to_ascii_lowercase())
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct LineageNode {
    pub id: u64,
    /// Human label; always `None` for sensitive nodes.
    pub label: Option<String>,
    pub sensitive: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct LineageEdge {
    pub parent: u64,
    pub child: u64,
    pub kind: DerivationKind,
    pub at_unix: i64,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct LineageSummary {
    pub nodes: usize,
    pub edges: usize,
    pub roots: usize,
    pub leaves: usize,
    pub sensitive_nodes: usize,
    pub max_depth: usize,
    pub edges_by_kind: Vec<(&'static str, usize)>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct MergeReport {
    pub nodes_added: usize,
    pub edges_added: usize,
    pub edges_refused: usize,
    /// Ids whose labels disagreed; the existing label won.
    pub label_conflicts: Vec<u64>,
}

#[derive(Clone, Debug, Default)]
pub struct Lineage {
    nodes: Vec<LineageNode>,
    edges: Vec<LineageEdge>,
}

fn sanitize_label(label: &str) -> Option<String> {
    // A label that itself looks sensitive is dropped
    // whole, whatever the node's flag says: labels are
    // free text that ends up in summaries and logs, so
    // `add_node(id, Some("password: …"), false)` must not
    // become a secret-storage path. Checked on the
    // retained prefix (labels are capped at
    // MAX_LABEL_CHARS, so scan only what could be kept,
    // plus a margin for a credential straddling the cap).
    let scan: String = label.chars().take(MAX_LABEL_CHARS * 4).collect();
    if looks_sensitive(&scan) {
        return None;
    }
    let cleaned: String = label
        .chars()
        .map(|c| {
            if c.is_control()
                || matches!(c, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{61c}' | '\u{feff}')
            {
                ' '
            } else {
                c
            }
        })
        .take(MAX_LABEL_CHARS)
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

impl Lineage {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn nodes(&self) -> &[LineageNode] {
        &self.nodes
    }

    pub fn edges(&self) -> &[LineageEdge] {
        &self.edges
    }

    pub fn node(&self, id: u64) -> Option<&LineageNode> {
        self.nodes.iter().find(|n| n.id == id)
    }

    /// Register a node. Re-registering upgrades sensitivity
    /// (once sensitive, always sensitive) and fills a
    /// missing label, but never overwrites an existing
    /// label and never labels a sensitive node.
    pub fn add_node(
        &mut self,
        id: u64,
        label: Option<&str>,
        sensitive: bool,
    ) -> Result<(), String> {
        if let Some(existing) = self.nodes.iter_mut().find(|n| n.id == id) {
            let was_sensitive = existing.sensitive;
            existing.sensitive = existing.sensitive || sensitive;
            if existing.sensitive {
                existing.label = None;
            } else if existing.label.is_none() {
                existing.label = label.and_then(sanitize_label);
            }
            if existing.sensitive && !was_sensitive {
                // Sensitivity upgrade: pre-existing
                // non-redacted derivations from this node
                // would bypass the redacted-copy-only rule
                // by operation ordering. Drop them.
                self.edges
                    .retain(|e| e.parent != id || e.kind == DerivationKind::RedactedCopy);
            }
            return Ok(());
        }
        if self.nodes.len() >= MAX_LINEAGE_NODES {
            return Err(format!("lineage already holds {MAX_LINEAGE_NODES} nodes"));
        }
        self.nodes.push(LineageNode {
            id,
            label: if sensitive {
                None
            } else {
                label.and_then(sanitize_label)
            },
            sensitive,
        });
        Ok(())
    }

    /// Register a node from a history entry, taking
    /// sensitivity from effective detection. The label is
    /// caller-supplied; entry text is never used as one.
    pub fn add_entry(&mut self, entry: &Entry, label: Option<&str>) -> Result<(), String> {
        self.add_node(entry.id, label, entry.is_sensitive())
    }

    fn children_map(&self) -> std::collections::HashMap<u64, Vec<u64>> {
        let mut map: std::collections::HashMap<u64, Vec<u64>> = std::collections::HashMap::new();
        for edge in &self.edges {
            map.entry(edge.parent).or_default().push(edge.child);
        }
        map
    }

    fn parents_map(&self) -> std::collections::HashMap<u64, Vec<u64>> {
        let mut map: std::collections::HashMap<u64, Vec<u64>> = std::collections::HashMap::new();
        for edge in &self.edges {
            map.entry(edge.child).or_default().push(edge.parent);
        }
        map
    }

    fn reaches(&self, from: u64, target: u64) -> bool {
        // Bounded BFS over an adjacency map built once
        // (scanning every edge per node is quadratic).
        let children = self.children_map();
        let mut seen: HashSet<u64> = HashSet::new();
        let mut queue: VecDeque<u64> = VecDeque::from([from]);
        while let Some(current) = queue.pop_front() {
            if current == target {
                return true;
            }
            if !seen.insert(current) || seen.len() > MAX_LINEAGE_NODES {
                continue;
            }
            if let Some(next) = children.get(&current) {
                queue.extend(next.iter().copied());
            }
        }
        false
    }

    /// Record that `child` was derived from `parent`.
    /// Both nodes must exist; self-edges, duplicates and
    /// cycles are refused, as is any derivation from a
    /// sensitive parent other than a redacted copy.
    pub fn add_edge(
        &mut self,
        parent: u64,
        child: u64,
        kind: DerivationKind,
        at_unix: i64,
    ) -> Result<(), String> {
        if parent == child {
            return Err("an entry cannot be derived from itself".into());
        }
        let Some(parent_node) = self.node(parent) else {
            return Err(format!("no lineage node for entry {parent}"));
        };
        if self.node(child).is_none() {
            return Err(format!("no lineage node for entry {child}"));
        }
        if parent_node.sensitive && kind != DerivationKind::RedactedCopy {
            return Err(format!(
                "entry {parent} is sensitive; only a redacted copy may be derived from it"
            ));
        }
        if self
            .edges
            .iter()
            .any(|e| e.parent == parent && e.child == child && e.kind == kind)
        {
            return Err("that derivation is already recorded".into());
        }
        if self.edges.len() >= MAX_LINEAGE_EDGES {
            return Err(format!("lineage already holds {MAX_LINEAGE_EDGES} edges"));
        }
        if self.reaches(child, parent) {
            return Err("that derivation would create a cycle".into());
        }
        self.edges.push(LineageEdge {
            parent,
            child,
            kind,
            at_unix,
        });
        Ok(())
    }

    fn neighbours(&self, id: u64, parents: bool) -> Vec<u64> {
        let mut out: Vec<u64> = self
            .edges
            .iter()
            .filter_map(|e| {
                if parents && e.child == id {
                    Some(e.parent)
                } else if !parents && e.parent == id {
                    Some(e.child)
                } else {
                    None
                }
            })
            .collect();
        out.sort_unstable();
        out.dedup();
        out
    }

    fn walk(&self, id: u64, parents: bool) -> Vec<u64> {
        let adjacency = if parents {
            self.parents_map()
        } else {
            self.children_map()
        };
        let mut seen: HashSet<u64> = HashSet::new();
        let mut queue: VecDeque<u64> = VecDeque::from([id]);
        while let Some(current) = queue.pop_front() {
            if let Some(nexts) = adjacency.get(&current) {
                for &next in nexts {
                    if seen.insert(next) && seen.len() <= MAX_LINEAGE_NODES {
                        queue.push_back(next);
                    }
                }
            }
        }
        let mut out: Vec<u64> = seen.into_iter().collect();
        out.sort_unstable();
        out
    }

    /// All ancestors of `id` (transitive parents), sorted.
    pub fn ancestors(&self, id: u64) -> Vec<u64> {
        self.walk(id, true)
    }

    /// All descendants of `id` (transitive children), sorted.
    pub fn descendants(&self, id: u64) -> Vec<u64> {
        self.walk(id, false)
    }

    pub fn parents_of(&self, id: u64) -> Vec<u64> {
        self.neighbours(id, true)
    }

    pub fn children_of(&self, id: u64) -> Vec<u64> {
        self.neighbours(id, false)
    }

    /// Nodes with no parents / no children, sorted.
    pub fn roots(&self) -> Vec<u64> {
        let has_parent: HashSet<u64> = self.edges.iter().map(|e| e.child).collect();
        let mut out: Vec<u64> = self
            .nodes
            .iter()
            .map(|n| n.id)
            .filter(|id| !has_parent.contains(id))
            .collect();
        out.sort_unstable();
        out
    }

    pub fn leaves(&self) -> Vec<u64> {
        let has_child: HashSet<u64> = self.edges.iter().map(|e| e.parent).collect();
        let mut out: Vec<u64> = self
            .nodes
            .iter()
            .map(|n| n.id)
            .filter(|id| !has_child.contains(id))
            .collect();
        out.sort_unstable();
        out
    }

    /// Longest derivation chain ending at `id` (0 for a
    /// root or unknown id).
    pub fn depth(&self, id: u64) -> usize {
        self.depths().get(&id).copied().unwrap_or(0)
    }

    /// Depth of every node in one topological pass over
    /// an adjacency map: per-node recursion with edge
    /// scans made `summary()` cubic at the node cap and
    /// recursed once per chain link.
    fn depths(&self) -> HashMap<u64, usize> {
        let parents = self.parents_map();
        let mut memo: HashMap<u64, usize> = HashMap::new();
        for node in &self.nodes {
            // Iterative post-order from this node.
            let mut stack: Vec<(u64, bool)> = vec![(node.id, false)];
            let mut guard = 0usize;
            while let Some((current, expanded)) = stack.pop() {
                guard += 1;
                if guard > MAX_LINEAGE_NODES * 4 {
                    break;
                }
                if memo.contains_key(&current) {
                    continue;
                }
                if expanded {
                    let depth = parents
                        .get(&current)
                        .map(|ps| {
                            ps.iter()
                                .map(|p| memo.get(p).copied().unwrap_or(0) + 1)
                                .max()
                                .unwrap_or(0)
                        })
                        .unwrap_or(0);
                    memo.insert(current, depth);
                } else {
                    stack.push((current, true));
                    if let Some(ps) = parents.get(&current) {
                        for &parent in ps {
                            if !memo.contains_key(&parent) {
                                stack.push((parent, false));
                            }
                        }
                    }
                }
            }
        }
        memo
    }

    /// Shortest derivation path from `from` to `to`
    /// (inclusive), or `None` if `to` is not derived
    /// from `from`.
    pub fn path_between(&self, from: u64, to: u64) -> Option<Vec<u64>> {
        if self.node(from).is_none() || self.node(to).is_none() {
            return None;
        }
        let mut prev: HashMap<u64, u64> = HashMap::new();
        let mut queue: VecDeque<u64> = VecDeque::from([from]);
        let mut seen: HashSet<u64> = HashSet::from([from]);
        while let Some(current) = queue.pop_front() {
            if current == to {
                let mut path = vec![to];
                let mut at = to;
                while at != from {
                    at = *prev.get(&at)?;
                    path.push(at);
                }
                path.reverse();
                return Some(path);
            }
            for next in self.children_of(current) {
                if seen.insert(next) {
                    prev.insert(next, current);
                    queue.push_back(next);
                }
            }
        }
        None
    }

    /// Deterministic topological order (parents before
    /// children; smallest ready id first).
    pub fn topological_order(&self) -> Vec<u64> {
        let mut indegree: HashMap<u64, usize> = self.nodes.iter().map(|n| (n.id, 0)).collect();
        // Distinct parent->child pairs: parallel edges of
        // different kinds decrement once via children_of,
        // so counting raw edges stranded the child.
        let pairs: HashSet<(u64, u64)> = self.edges.iter().map(|e| (e.parent, e.child)).collect();
        for (_, child) in &pairs {
            if let Some(count) = indegree.get_mut(child) {
                *count += 1;
            }
        }
        let mut ready: Vec<u64> = indegree
            .iter()
            .filter(|(_, count)| **count == 0)
            .map(|(id, _)| *id)
            .collect();
        ready.sort_unstable();
        let mut out = Vec::with_capacity(self.nodes.len());
        while let Some(id) = ready.first().copied() {
            ready.remove(0);
            out.push(id);
            for child in self.children_of(id) {
                if let Some(count) = indegree.get_mut(&child) {
                    *count = count.saturating_sub(1);
                    if *count == 0 {
                        ready.push(child);
                    }
                }
            }
            ready.sort_unstable();
        }
        out
    }

    /// Nodes whose entry is no longer in history.
    pub fn orphans(&self, history: &History) -> Vec<u64> {
        let present: HashSet<u64> = history.entries.iter().map(|e| e.id).collect();
        let mut out: Vec<u64> = self
            .nodes
            .iter()
            .map(|n| n.id)
            .filter(|id| !present.contains(id))
            .collect();
        out.sort_unstable();
        out
    }

    /// Nodes safe to prune: absent from history and not an
    /// ancestor of anything still present. Ancestors of
    /// surviving entries are kept so their provenance
    /// remains explainable after the source is gone.
    pub fn prune_plan(&self, history: &History) -> Vec<u64> {
        let present: HashSet<u64> = history.entries.iter().map(|e| e.id).collect();
        let mut keep: HashSet<u64> = present.clone();
        for id in &present {
            keep.extend(self.ancestors(*id));
        }
        let mut out: Vec<u64> = self
            .nodes
            .iter()
            .map(|n| n.id)
            .filter(|id| !keep.contains(id))
            .collect();
        out.sort_unstable();
        out
    }

    /// Remove nodes (and their edges) by id; returns how
    /// many nodes went. Intended for `prune_plan` output.
    pub fn prune(&mut self, ids: &[u64]) -> usize {
        let remove: HashSet<u64> = ids.iter().copied().collect();
        let before = self.nodes.len();
        self.nodes.retain(|n| !remove.contains(&n.id));
        self.edges
            .retain(|e| !remove.contains(&e.parent) && !remove.contains(&e.child));
        before - self.nodes.len()
    }

    /// Merge another graph into this one. Sensitivity is
    /// OR-ed (and strips labels), label disagreements are
    /// reported with the existing label kept, and edges
    /// that would now cycle or violate the sensitive rule
    /// are refused and counted.
    pub fn merge(&mut self, other: &Lineage) -> MergeReport {
        let mut report = MergeReport::default();
        // A sensitivity upgrade during the node merge
        // drops pre-existing non-redacted edges; count
        // them as refused so the report never reads
        // clean for a graph that lost provenance.
        let edges_before = self.edges.len();
        for node in &other.nodes {
            match self.node(node.id) {
                None => {
                    if self
                        .add_node(node.id, node.label.as_deref(), node.sensitive)
                        .is_ok()
                    {
                        report.nodes_added += 1;
                    }
                }
                Some(existing) => {
                    if let (Some(mine), Some(theirs)) = (&existing.label, &node.label) {
                        if mine != theirs && !existing.sensitive && !node.sensitive {
                            report.label_conflicts.push(node.id);
                        }
                    }
                    let _ = self.add_node(node.id, node.label.as_deref(), node.sensitive);
                }
            }
        }
        report.edges_refused += edges_before.saturating_sub(self.edges.len());
        for edge in &other.edges {
            match self.add_edge(edge.parent, edge.child, edge.kind, edge.at_unix) {
                Ok(()) => report.edges_added += 1,
                Err(_) => report.edges_refused += 1,
            }
        }
        report.label_conflicts.sort_unstable();
        report.label_conflicts.dedup();
        report
    }

    pub fn summary(&self) -> LineageSummary {
        let edges_by_kind = DerivationKind::ALL
            .into_iter()
            .map(|kind| {
                (
                    kind.token(),
                    self.edges.iter().filter(|e| e.kind == kind).count(),
                )
            })
            .filter(|(_, count)| *count > 0)
            .collect();
        LineageSummary {
            nodes: self.nodes.len(),
            edges: self.edges.len(),
            roots: self.roots().len(),
            leaves: self.leaves().len(),
            sensitive_nodes: self.nodes.iter().filter(|n| n.sensitive).count(),
            max_depth: self.depths().values().copied().max().unwrap_or(0),
            edges_by_kind,
        }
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

    fn graph() -> Lineage {
        let mut lineage = Lineage::new();
        for id in 1..=5 {
            lineage.add_node(id, None, false).unwrap();
        }
        // 1 -> 2 -> 4, 3 -> 4 (merge), 4 -> 5
        lineage
            .add_edge(1, 2, DerivationKind::Transform, 10)
            .unwrap();
        lineage.add_edge(2, 4, DerivationKind::Merge, 11).unwrap();
        lineage.add_edge(3, 4, DerivationKind::Merge, 11).unwrap();
        lineage
            .add_edge(4, 5, DerivationKind::TemplateExpansion, 12)
            .unwrap();
        lineage
    }

    #[test]
    fn ancestry_descendants_depth_and_path() {
        let lineage = graph();
        assert_eq!(lineage.ancestors(5), vec![1, 2, 3, 4]);
        assert_eq!(lineage.descendants(1), vec![2, 4, 5]);
        assert_eq!(lineage.roots(), vec![1, 3]);
        assert_eq!(lineage.leaves(), vec![5]);
        assert_eq!(lineage.depth(5), 3);
        assert_eq!(lineage.path_between(1, 5), Some(vec![1, 2, 4, 5]));
        assert_eq!(lineage.path_between(5, 1), None);
        let order = lineage.topological_order();
        assert_eq!(order.len(), 5);
        assert!(order.iter().position(|i| *i == 1) < order.iter().position(|i| *i == 2));
        assert!(order.iter().position(|i| *i == 4) < order.iter().position(|i| *i == 5));
    }

    #[test]
    fn cycles_self_and_duplicates_are_refused() {
        let mut lineage = graph();
        assert!(lineage
            .add_edge(5, 1, DerivationKind::Transform, 13)
            .is_err());
        assert!(lineage
            .add_edge(1, 1, DerivationKind::Transform, 13)
            .is_err());
        assert!(lineage
            .add_edge(1, 2, DerivationKind::Transform, 13)
            .is_err());
        assert!(lineage
            .add_edge(1, 99, DerivationKind::Transform, 13)
            .is_err());
    }

    #[test]
    fn sensitive_nodes_have_no_label_and_only_redacted_children() {
        let mut lineage = Lineage::new();
        lineage
            .add_entry(&entry(1, "password: hunter2hunter2"), Some("the secret"))
            .unwrap();
        lineage.add_node(2, Some("shared copy"), false).unwrap();
        lineage.add_node(3, None, false).unwrap();
        assert_eq!(lineage.node(1).unwrap().label, None);
        assert!(lineage.node(1).unwrap().sensitive);
        assert!(lineage
            .add_edge(1, 3, DerivationKind::Transform, 1)
            .is_err());
        lineage
            .add_edge(1, 2, DerivationKind::RedactedCopy, 1)
            .unwrap();
        // Upgrading sensitivity strips an existing label.
        lineage.add_node(2, None, true).unwrap();
        assert_eq!(lineage.node(2).unwrap().label, None);
    }

    #[test]
    fn prune_keeps_ancestors_of_survivors() {
        let mut lineage = graph();
        let mut history = History::new(200);
        history.entries = vec![entry(5, "survivor")];
        assert_eq!(lineage.orphans(&history), vec![1, 2, 3, 4]);
        // Everything is an ancestor of 5: nothing prunable.
        assert!(lineage.prune_plan(&history).is_empty());
        history.entries = vec![entry(2, "survivor")];
        assert_eq!(lineage.prune_plan(&history), vec![3, 4, 5]);
        assert_eq!(lineage.prune(&[3, 4, 5]), 3);
        assert_eq!(lineage.summary().nodes, 2);
    }

    #[test]
    fn merge_reports_conflicts_and_refuses_cycles() {
        let mut mine = graph();
        mine.add_node(6, Some("mine"), false).unwrap();
        let mut theirs = Lineage::new();
        theirs.add_node(6, Some("theirs"), false).unwrap();
        theirs.add_node(7, None, false).unwrap();
        theirs
            .add_edge(6, 7, DerivationKind::ManualCopy, 20)
            .unwrap();
        theirs.add_node(5, None, false).unwrap();
        theirs.add_node(1, None, false).unwrap();
        theirs
            .add_edge(5, 1, DerivationKind::Transform, 21)
            .unwrap();
        let report = mine.merge(&theirs);
        assert_eq!(report.label_conflicts, vec![6]);
        assert_eq!(mine.node(6).unwrap().label.as_deref(), Some("mine"));
        assert_eq!(report.nodes_added, 1);
        assert_eq!(report.edges_added, 1);
        assert_eq!(report.edges_refused, 1);
    }

    #[test]
    fn summary_counts_kinds_and_depth() {
        let summary = graph().summary();
        assert_eq!(summary.nodes, 5);
        assert_eq!(summary.edges, 4);
        assert_eq!(summary.max_depth, 3);
        assert!(summary.edges_by_kind.contains(&("merge", 2)));
    }
}
