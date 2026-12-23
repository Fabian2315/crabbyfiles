//! Mail Leap-29: conversation (threaded) message-list view
//! model over the Leap-12 JWZ planner ([`crate::threading`]).
//!
//! The planner already builds reply trees with missing-parent
//! placeholders, cycle breaking and subject fallback; what the
//! list needed was flattening with collapse state, per-thread
//! rollups (unread / flagged / attachments), latest-activity
//! ordering, and a persisted view preference. This module is
//! that layer: pure, deterministic, and honest about
//! placeholders (a missing parent row is labelled, never
//! presented as a real message).

use crate::threading::{plan_threads_from_messages, PlannedThread, ThreadPlan, ThreadingConfig};
use crate::Message;
use std::collections::{BTreeSet, HashMap};

/// One visible row of the threaded list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ThreadRow {
    /// Local message id; empty for a placeholder row.
    pub message_id: String,
    /// Root id of the owning thread (collapse key).
    pub thread_root: String,
    pub depth: usize,
    pub placeholder: bool,
    /// Real messages in this thread.
    pub thread_count: usize,
    pub unread: usize,
    pub flagged: usize,
    pub attachments: usize,
    pub has_children: bool,
    pub collapsed: bool,
    /// True for the first row of a thread (summary header).
    pub is_thread_header: bool,
    pub subject: String,
    pub latest_unix: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ThreadView {
    pub rows: Vec<ThreadRow>,
    pub thread_count: usize,
    pub message_count: usize,
    pub placeholder_count: usize,
    pub summary: String,
}

/// Persisted conversation-view preference: enabled flag plus
/// collapsed thread roots. Serialized as one line so it can
/// ride the existing store-meta string slots.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ConversationViewState {
    pub enabled: bool,
    pub collapsed: BTreeSet<String>,
}

impl ConversationViewState {
    pub fn toggle_thread(&mut self, root: &str) {
        if !self.collapsed.remove(root) {
            self.collapsed.insert(root.to_string());
        }
    }

    pub fn serialize(&self) -> String {
        let mut out = if self.enabled { "1" } else { "0" }.to_string();
        for root in &self.collapsed {
            // Roots are message ids; escape the separator.
            out.push('\t');
            out.push_str(&root.replace(['\t', '\n'], " "));
        }
        out
    }

    pub fn deserialize(text: &str) -> ConversationViewState {
        let mut parts = text.split('\t');
        let enabled = parts.next() == Some("1");
        let collapsed = parts
            .filter(|s| !s.is_empty())
            .take(4096)
            .map(str::to_string)
            .collect();
        ConversationViewState { enabled, collapsed }
    }
}

fn rollups(thread: &PlannedThread, by_id: &HashMap<&str, &Message>) -> (usize, usize, usize) {
    let mut attachments = 0usize;
    for node in &thread.nodes {
        if let Some(m) = by_id.get(node.id.as_str()) {
            if m.has_attachment() {
                attachments += 1;
            }
        }
    }
    (thread.unread_count, thread.flagged_count, attachments)
}

/// Build threaded rows for `messages` (already filtered to the
/// visible folder/search set). Threads order by latest
/// activity; nodes keep planner pre-order with depth. A
/// collapsed thread contributes only its header row.
pub fn build_thread_view(messages: &[&Message], state: &ConversationViewState) -> ThreadView {
    let plan: ThreadPlan = plan_threads_from_messages(messages, &ThreadingConfig::default());
    build_thread_view_from_plan(&plan, messages, state)
}

pub fn build_thread_view_from_plan(
    plan: &ThreadPlan,
    messages: &[&Message],
    state: &ConversationViewState,
) -> ThreadView {
    let by_id: HashMap<&str, &Message> = messages.iter().map(|m| (m.id.as_str(), *m)).collect();
    let mut threads: Vec<&PlannedThread> = plan.threads.iter().collect();
    threads.sort_by(|a, b| {
        b.latest_unix
            .cmp(&a.latest_unix)
            .then_with(|| a.subject.cmp(&b.subject))
    });
    let mut view = ThreadView {
        thread_count: threads.len(),
        message_count: messages.len(),
        placeholder_count: plan.report.placeholder_nodes,
        summary: plan.summary(),
        ..ThreadView::default()
    };
    for thread in threads {
        let (unread, flagged, attachments) = rollups(thread, &by_id);
        let collapsed = state.collapsed.contains(&thread.root_id);
        // Child presence per node id (for chevrons).
        let parents: BTreeSet<&str> = thread
            .nodes
            .iter()
            .filter_map(|n| n.parent_id.as_deref())
            .collect();
        for (i, node) in thread.nodes.iter().enumerate() {
            if collapsed && i > 0 {
                break;
            }
            view.rows.push(ThreadRow {
                message_id: if node.placeholder {
                    String::new()
                } else {
                    node.id.clone()
                },
                thread_root: thread.root_id.clone(),
                depth: node.depth.min(6),
                placeholder: node.placeholder,
                thread_count: thread.message_count,
                unread,
                flagged,
                attachments,
                has_children: parents.contains(node.id.as_str()),
                collapsed,
                is_thread_header: i == 0,
                subject: thread.subject.clone(),
                latest_unix: thread.latest_unix,
            });
        }
    }
    view
}

#[cfg(test)]
mod tests {
    use super::*;

    fn demo_messages() -> Vec<Message> {
        crate::demo_mailbox(1_700_000_000).messages
    }

    #[test]
    fn threaded_rows_group_demo_thread_with_rollups() {
        let messages = demo_messages();
        let refs: Vec<&Message> = messages.iter().collect();
        let state = ConversationViewState {
            enabled: true,
            collapsed: BTreeSet::new(),
        };
        let view = build_thread_view(&refs, &state);
        assert!(view.thread_count >= 1);
        // The 3-message design-review thread appears as rows
        // sharing one root with a count badge of 3.
        let threaded: Vec<&ThreadRow> = view.rows.iter().filter(|r| r.thread_count == 3).collect();
        assert_eq!(threaded.len(), 3, "rows: {:?}", view.rows);
        assert!(threaded.iter().any(|r| r.is_thread_header));
        assert!(threaded.iter().map(|r| r.depth).max().unwrap() >= 1);
    }

    #[test]
    fn collapse_hides_children_and_state_round_trips() {
        let messages = demo_messages();
        let refs: Vec<&Message> = messages.iter().collect();
        let open = build_thread_view(
            &refs,
            &ConversationViewState {
                enabled: true,
                collapsed: BTreeSet::new(),
            },
        );
        let root = open
            .rows
            .iter()
            .find(|r| r.thread_count == 3)
            .unwrap()
            .thread_root
            .clone();
        let mut state = ConversationViewState {
            enabled: true,
            collapsed: BTreeSet::new(),
        };
        state.toggle_thread(&root);
        let closed = build_thread_view(&refs, &state);
        assert_eq!(
            closed.rows.iter().filter(|r| r.thread_count == 3).count(),
            1
        );
        let restored = ConversationViewState::deserialize(&state.serialize());
        assert_eq!(restored, state);
    }

    #[test]
    fn missing_parent_placeholder_row_is_labelled() {
        let mut messages = demo_messages();
        // Orphan reply referencing a parent not in the set.
        let mut orphan = messages[0].clone();
        orphan.id = "orphan-1".into();
        orphan.message_id_header = Some("orphan@x".into());
        orphan.in_reply_to = Some("missing@x".into());
        orphan.references = vec!["missing@x".into()];
        orphan.subject = "Re: Orphan topic".into();
        messages.retain(|m| m.id != orphan.id);
        let refs: Vec<&Message> = std::iter::once(&orphan).collect();
        let view = build_thread_view(
            &refs,
            &ConversationViewState {
                enabled: true,
                collapsed: BTreeSet::new(),
            },
        );
        assert!(
            view.rows.iter().any(|r| r.placeholder),
            "rows: {:?}",
            view.rows
        );
    }
}
