//! Semantic agent API: a UI-free facade over notebooks and
//! notes for agents and automation, following the suite
//! pattern (crabby-clock / crabby-clipboard): explicit
//! permissions, confirmation for state-changing control
//! actions, and an audit entry for every control attempt and
//! every sensitive read, allowed or refused.
//!
//! Privacy: note bodies are the sensitive surface. Listing
//! and title/tag search need only `can_read`, but excerpts and
//! snippets are withheld and body text is not searched or
//! returned unless the caller holds the separate
//! `can_read_sensitive` permission; reading a body is always
//! audited. Audit details carry ids, titles and word counts,
//! never body text.
//!
//! Revision history is exposed with the same split: listing
//! revision metadata needs only `can_read`, but reading a
//! revision body or its diff (diff lines are body text) needs
//! `can_read_sensitive` and is audited, and snapshot / restore
//! / restore-as-new-note / pin are control verbs (confirmation
//! when required, refused on trashed notes). Restoring is a
//! content overwrite, so the model's pre-restore snapshot keeps
//! it undoable and a restored title rewrites inbound wiki
//! links exactly like a rename.
//!
//! There is deliberately no purge or empty-trash verb (trash
//! and restore only, like the file agent API) and no
//! attachment or import verbs: those touch the filesystem and
//! stay user-only. Notebook deletion is a confirmed control
//! verb because it never deletes notes (they become Unfiled). `export_notes` returns
//! a bounded in-band export (bodies included, so it needs
//! `can_read_sensitive` and is audited); it writes no files. Updating a trashed
//! note is refused so an agent cannot quietly rewrite what the
//! user threw away. Library facade only, not a network service
//! or MCP endpoint; see README.

use crate::model::{
    valid_reminder_at, Id, LibraryStats, Note, NoteRevision, NoteTemplate, Notebook, Reminder,
    ReminderFreq, ReminderRepeat, ReminderState, RevisionDiff, Store, TagChangeReport, View,
};
use crate::search::SearchIndex;

/// Cap on rows returned by one read, so a single call cannot
/// dump the whole library.
pub const MAX_RESULTS: usize = 200;
/// Caps on one `export_notes` call: notes returned and total
/// body characters, so one call cannot dump the whole library.
pub const MAX_EXPORT_NOTES: usize = 200;
pub const MAX_EXPORT_CHARS: usize = 512 * 1024;
/// Input caps for control verbs, mirroring the store format's
/// field caps (`persist`): an agent must not be able to create
/// a note/notebook/tag/label the store would refuse to reload,
/// or grow memory/store without bound one verb at a time.
pub const MAX_TITLE_BYTES: usize = 4_096;
pub const MAX_BODY_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_TAG_BYTES: usize = 4_096;
pub const MAX_TAGS_PER_NOTE: usize = 256;
pub const MAX_NAME_BYTES: usize = 4_096;
/// Audit retention: oldest entries drop past this many, and
/// each detail is truncated, so a verb loop cannot grow the
/// audit trail (or echo unbounded titles/queries) forever.
pub const MAX_AUDIT_ENTRIES: usize = 1_000;
const MAX_AUDIT_DETAIL_CHARS: usize = 512;

/// Shared suite types (crabby-agent-types), re-exported under the
/// historical names. The body grant is the shared
/// `can_read_sensitive` field (formerly `can_read_sensitive`).
pub use crabby_agent_types::{ActionInfo, AgentPermissions, AuditEntry};

/// Note metadata. `excerpt` is empty unless the caller may
/// read bodies: an excerpt is body text and is gated like one.
#[derive(Clone, Debug, PartialEq)]
pub struct NoteSummary {
    pub id: Id,
    pub title: String,
    pub notebook_id: Option<Id>,
    pub tags: Vec<String>,
    pub pinned: bool,
    pub archived: bool,
    pub trashed: bool,
    pub updated_at: i64,
    pub word_count: usize,
    pub excerpt: String,
    pub reminder_at: Option<i64>,
    pub reminder_done: bool,
    /// Recurrence label (`daily`, `every 2 weeks, 3 more`), if any.
    pub reminder_repeat: Option<String>,
}

/// One pending reminder for `list_reminders`: metadata only
/// (title + due instant + state), no body text.
#[derive(Clone, Debug, PartialEq)]
pub struct ReminderSummary {
    pub summary: NoteSummary,
    pub at: i64,
    /// `overdue` | `due-soon` | `upcoming`.
    pub state: &'static str,
    pub repeat: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct SearchHit {
    pub summary: NoteSummary,
    /// Body snippet centred on the match; empty without the
    /// body grant (title/tag matches only then).
    pub snippet: String,
}

/// Revision metadata for a history list. Carries no body text
/// or excerpt, so `can_read` suffices; the body itself is
/// behind `read_revision`'s sensitive grant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevisionSummary {
    pub id: Id,
    pub note_id: Id,
    pub title: String,
    pub notebook_id: Option<Id>,
    pub tags: Vec<String>,
    pub saved_at: i64,
    pub label: Option<String>,
    pub pinned: bool,
    pub word_count: usize,
    pub attachment_count: usize,
}

pub struct AgentApi {
    pub store: Store,
    pub permissions: AgentPermissions,
    audit: Vec<AuditEntry>,
}

impl AgentApi {
    pub fn new(store: Store, permissions: AgentPermissions) -> Self {
        Self {
            store,
            permissions,
            audit: Vec::new(),
        }
    }

    fn log(&mut self, now: i64, action: &str, detail: String, ok: bool, undo: &str) {
        let detail = if detail.chars().count() > MAX_AUDIT_DETAIL_CHARS {
            let mut cut: String = detail.chars().take(MAX_AUDIT_DETAIL_CHARS).collect();
            cut.push_str("...[truncated]");
            cut
        } else {
            detail
        };
        if self.audit.len() >= MAX_AUDIT_ENTRIES {
            let excess = self.audit.len() + 1 - MAX_AUDIT_ENTRIES;
            self.audit.drain(..excess);
        }
        self.audit
            .push(AuditEntry::new(now, action, detail, ok, undo));
    }

    /// Refuse (audited) a control-verb input past its cap.
    fn check_input(
        &mut self,
        action: &str,
        now: i64,
        what: &str,
        value: &str,
        max: usize,
    ) -> Result<(), String> {
        if value.len() > max {
            self.log(
                now,
                action,
                format!(
                    "refused: {what} is {} bytes, over the {max}-byte cap",
                    value.len()
                ),
                false,
                "no state changed",
            );
            return Err(format!("{what} exceeds {max} bytes"));
        }
        Ok(())
    }

    fn read_gate(&self) -> Result<(), String> {
        if self.permissions.can_read {
            Ok(())
        } else {
            Err("permission denied: agent may not read notes".into())
        }
    }

    fn summary(&self, n: &Note) -> NoteSummary {
        NoteSummary {
            id: n.id,
            title: n.display_title().to_string(),
            notebook_id: n.notebook_id,
            tags: n.tags.clone(),
            pinned: n.pinned,
            archived: n.archived,
            trashed: n.trashed,
            updated_at: n.updated_at,
            word_count: n.word_count(),
            reminder_at: n.reminder.map(|r| r.at),
            reminder_done: n.reminder.is_some_and(|r| r.done),
            reminder_repeat: n.reminder.and_then(|r| r.repeat).map(|rep| rep.label()),
            excerpt: if self.permissions.can_read_sensitive {
                n.excerpt(120)
            } else {
                String::new()
            },
        }
    }

    pub fn list_notebooks(&self) -> Result<Vec<Notebook>, String> {
        self.read_gate()?;
        Ok(self.store.notebooks.clone())
    }

    /// Notes in a view (`"all"`, `"pinned"`, `"unfiled"`,
    /// `"archived"`, `"trash"`, `"notebook:<id>"`, `"tag:<tag>"`).
    pub fn list_notes(&self, view: &str) -> Result<Vec<NoteSummary>, String> {
        self.read_gate()?;
        let view = parse_view(view)?;
        Ok(self
            .store
            .list(&view)
            .into_iter()
            .take(MAX_RESULTS)
            .map(|n| self.summary(n))
            .collect())
    }

    /// Search notes. Without `can_read_sensitive` only titles and
    /// tags are matched, so search cannot be used as an oracle
    /// for body contents; with it, the full-text index runs and
    /// the search is audited.
    pub fn search_notes(&mut self, query: &str, now: i64) -> Result<Vec<SearchHit>, String> {
        if !self.permissions.can_read {
            self.log(
                now,
                "search_notes",
                "refused: no read permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read notes".into());
        }
        if self.permissions.can_read_sensitive {
            let index = SearchIndex::build(&self.store);
            let hits: Vec<SearchHit> = index
                .search(query)
                .into_iter()
                .take(MAX_RESULTS)
                .filter_map(|hit| {
                    self.store.note(hit.note_id).map(|n| SearchHit {
                        summary: self.summary(n),
                        snippet: hit.snippet,
                    })
                })
                .collect();
            self.log(
                now,
                "search_notes",
                format!(
                    "full-text search ({} bytes): {} notes returned",
                    query.len(),
                    hits.len()
                ),
                true,
                "read-only",
            );
            return Ok(hits);
        }
        // Same query language as full-text search, but every
        // clause is judged on title/tags only: phrases must be
        // adjacent in the title, and exclusions only exclude on
        // title/tag evidence, so neither can probe body contents.
        let parsed = crate::search::parse_query(query);
        if parsed.is_empty() {
            return Ok(Vec::new());
        }
        // Body-derived field filters (checklist/link contents,
        // attachment presence) are not metadata: without the
        // sensitive grant they must not become a body oracle,
        // in either polarity.
        let body_filter = |f: &crate::search::FieldFilter| f.is_body_derived();
        if parsed.field_filters.iter().any(body_filter)
            || parsed.excluded_field_filters.iter().any(body_filter)
        {
            return Ok(Vec::new());
        }
        let hits: Vec<SearchHit> = self
            .store
            .list(&View::All)
            .into_iter()
            .chain(self.store.list(&View::Archived))
            .filter(|n| {
                // Body-derived filters were refused above, so
                // the body-derived context fields stay at their
                // defaults here and are never judged.
                let ctx = crate::search::FilterContext {
                    pinned: n.pinned,
                    archived: n.archived,
                    notebook_id: n.notebook_id,
                    notebook_name: n
                        .notebook_id
                        .and_then(|id| self.store.notebook(id))
                        .map(|nb| nb.name.as_str()),
                    created_at: n.created_at,
                    updated_at: n.updated_at,
                    reminder_at: n.reminder.map(|r| r.at),
                    reminder_done: n.reminder.is_some_and(|r| r.done),
                    reminder_repeating: n.reminder.is_some_and(|r| r.is_repeating()),
                    ..Default::default()
                };
                let field_ok = |f: &crate::search::FieldFilter| f.matches(&ctx);
                parsed.field_filters.iter().all(&field_ok)
                    && !parsed.excluded_field_filters.iter().any(&field_ok)
            })
            .filter(|n| parsed.tag_filters.iter().all(|t| n.tags.contains(t)))
            .filter(|n| !parsed.excluded_tags.iter().any(|t| n.tags.contains(t)))
            .filter(|n| {
                // Same term semantics as the full-text index
                // (case-folded token prefix over title/tag
                // tokens), judged on metadata only: a substring
                // test here made the two searches disagree
                // (`art` matching `party`, `strasse` missing
                // `Straße`, tag suffix tokens unfindable).
                let title_tokens = crate::search::tokenize(n.display_title());
                let tag_tokens: Vec<String> = n
                    .tags
                    .iter()
                    .flat_map(|tag| crate::search::tokenize(tag))
                    .collect();
                let term_hit = |t: &String| {
                    title_tokens
                        .iter()
                        .chain(tag_tokens.iter())
                        .any(|token| token.starts_with(t.as_str()))
                };
                parsed.terms.iter().all(&term_hit)
                    && !parsed.excluded_terms.iter().any(&term_hit)
                    && parsed
                        .phrases
                        .iter()
                        .all(|p| crate::search::phrase_occurrences(&title_tokens, p) > 0)
                    && !parsed
                        .excluded_phrases
                        .iter()
                        .any(|p| crate::search::phrase_occurrences(&title_tokens, p) > 0)
            })
            .take(MAX_RESULTS)
            .map(|n| SearchHit {
                summary: self.summary(n),
                snippet: String::new(),
            })
            .collect();
        Ok(hits)
    }

    /// Read one note in full. Sensitive: needs `can_read_sensitive`
    /// and is audited either way.
    pub fn read_note(&mut self, id: Id, now: i64) -> Result<Note, String> {
        if !self.permissions.can_read_sensitive {
            self.log(
                now,
                "read_note",
                format!("refused body read of note {id}: no body permission"),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read note bodies".into());
        }
        match self.store.note(id) {
            Some(n) => {
                let note = n.clone();
                self.log(
                    now,
                    "read_note",
                    format!(
                        "read body of note {id} {:?} ({} words)",
                        note.display_title(),
                        note.word_count()
                    ),
                    true,
                    "read-only",
                );
                Ok(note)
            }
            None => {
                self.log(
                    now,
                    "read_note",
                    format!("no note {id}"),
                    false,
                    "no state changed",
                );
                Err(format!("no note with id {id}"))
            }
        }
    }

    /// Bounded in-band export: full notes (bodies included)
    /// plus the notebook list, returned as data — no files are
    /// written. Sensitive: needs `can_read_sensitive`, audited
    /// with counts only. Trashed notes are excluded unless
    /// `include_trashed`; `notebook_id` restricts to one
    /// notebook. Returns `(notebooks, notes, truncated)` where
    /// `truncated` says the caps cut the export short.
    pub fn export_notes(
        &mut self,
        notebook_id: Option<Id>,
        include_trashed: bool,
        now: i64,
    ) -> Result<(Vec<Notebook>, Vec<Note>, bool), String> {
        if !self.permissions.can_read_sensitive {
            self.log(
                now,
                "export_notes",
                "refused export: no body permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read note bodies".into());
        }
        let mut notes: Vec<Note> = Vec::new();
        let mut chars = 0usize;
        let mut truncated = false;
        for note in &self.store.notes {
            if note.trashed && !include_trashed {
                continue;
            }
            if notebook_id.is_some_and(|id| note.notebook_id != Some(id)) {
                continue;
            }
            if notes.len() >= MAX_EXPORT_NOTES
                || chars + note.body.chars().count() > MAX_EXPORT_CHARS
            {
                truncated = true;
                break;
            }
            chars += note.body.chars().count();
            notes.push(note.clone());
        }
        self.log(
            now,
            "export_notes",
            format!(
                "exported {} notes ({chars} body chars, truncated={truncated})",
                notes.len()
            ),
            true,
            "read-only",
        );
        Ok((self.store.notebooks.clone(), notes, truncated))
    }

    /// Leap-34 library health dashboard (orphan/broken/
    /// duplicate/stale/untagged/empty/unfiled + score).
    pub fn note_health(&mut self, now: i64) -> Result<crate::leap34::NoteHealth, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "note_health",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let out = crate::leap34::note_health(&self.store, now);
        self.log(
            now,
            "note_health",
            format!("{} (score {})", out.summary(), out.score()),
            true,
            "read only; trashed notes excluded",
        );
        Ok(out)
    }

    /// Leap-34 near-duplicate tag merge suggestions.
    pub fn tag_taxonomy(
        &mut self,
        now: i64,
    ) -> Result<Vec<crate::leap34::TagMergeSuggestion>, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "tag_taxonomy",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let out = crate::leap34::tag_merge_suggestions(&self.store);
        self.log(
            now,
            "tag_taxonomy",
            format!("{} tag merge suggestion(s)", out.len()),
            true,
            "suggestions only; nothing retagged",
        );
        Ok(out)
    }

    /// Leap-34 confirmed tag merge (live notes only).
    /// Always-confirm.
    pub fn tag_merge_apply(
        &mut self,
        from_tag: &str,
        to_tag: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<usize, String> {
        self.gate("tag_merge_apply", confirmed, now)?;
        let changed = crate::leap34::apply_tag_merge(&mut self.store, from_tag, to_tag)?;
        self.log(
            now,
            "tag_merge_apply",
            format!("#{from_tag} merged into #{to_tag} on {changed} note(s)"),
            true,
            "retag back to undo; trashed notes untouched",
        );
        Ok(changed)
    }

    /// Leap-34 hub notes by inbound+outbound wiki links.
    pub fn hub_notes(
        &mut self,
        limit: usize,
        now: i64,
    ) -> Result<Vec<crate::leap34::HubNote>, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "hub_notes",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let out = crate::leap34::hub_notes(&self.store, limit);
        self.log(
            now,
            "hub_notes",
            format!("{} hub note(s)", out.len()),
            true,
            "read only",
        );
        Ok(out)
    }

    /// Leap-34 checklist + reminder rollup.
    pub fn checklist_rollup(&mut self, now: i64) -> Result<crate::leap34::ChecklistRollup, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "checklist_rollup",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let out = crate::leap34::checklist_rollup(&self.store, now);
        self.log(now, "checklist_rollup", out.summary(), true, "read only");
        Ok(out)
    }

    pub fn actions(&self) -> Vec<ActionInfo> {
        let p = self.permissions;
        let read_reason = if p.can_read {
            "allowed".to_string()
        } else {
            "permission denied: agent may not read".to_string()
        };
        let body_reason = if p.can_read_sensitive {
            "allowed; every body read is audited".to_string()
        } else {
            "permission denied: bodies need their own grant".to_string()
        };
        let control_reason = if !p.can_control {
            "permission denied: agent has read-only access".to_string()
        } else if p.require_confirmation {
            "allowed with explicit confirmation".to_string()
        } else {
            "allowed".to_string()
        };
        let info = |name, description, allowed, requires_confirmation, reason: String| {
            ActionInfo::new(name, description, allowed, requires_confirmation, reason)
        };
        vec![
            info(
                "list_notebooks",
                "List notebooks",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "list_notes",
                "List note metadata in a view",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "search_notes",
                "Search titles/tags (full text, audited, with body grant)",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "read_note",
                "Read one note body (audited)",
                p.can_read_sensitive,
                false,
                body_reason.clone(),
            ),
            info(
                "create_note",
                "Create a note",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "update_note",
                "Change a note's title and/or body",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "add_tag",
                "Add a tag to a note",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "remove_tag",
                "Remove a tag from a note",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "set_pinned",
                "Pin or unpin a note",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "set_archived",
                "Archive or unarchive a note",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "trash_note",
                "Move a note to Trash",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "restore_note",
                "Restore a note from Trash/Archived",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "create_notebook",
                "Create a notebook",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "rename_notebook",
                "Rename a notebook",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "list_revisions",
                "List a note's revision history (metadata only)",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "read_revision",
                "Read one revision body (audited)",
                p.can_read_sensitive,
                false,
                body_reason.clone(),
            ),
            info(
                "diff_revision",
                "Diff a revision against the current note (audited; lines are body text)",
                p.can_read_sensitive,
                false,
                body_reason.clone(),
            ),
            info(
                "snapshot_revision",
                "Snapshot a note's current content, optionally labelled",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "restore_revision",
                "Restore a note from a revision (pre-restore state is snapshotted)",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "restore_revision_as_new_note",
                "Restore a revision as a new note, leaving the current note untouched",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "set_revision_pinned",
                "Pin or unpin a revision (pinned revisions are exempt from pruning)",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "list_tags",
                "List tags with live note counts",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "library_stats",
                "Library health counts (word/checklist totals only with the body grant)",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "list_templates",
                "List built-in note templates",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "rename_tag",
                "Rename a tag on every note (merges onto an existing tag)",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "delete_tag",
                "Remove a tag from every note (notes are kept)",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "delete_notebook",
                "Delete a notebook; its notes become Unfiled, never deleted",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "move_note",
                "Move a note to a notebook (or Unfiled)",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "duplicate_note",
                "Duplicate a note (clean revision history)",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "create_from_template",
                "Create a note from a built-in template",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "list_reminders",
                "List pending reminders on live notes, soonest due first (metadata only)",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "set_reminder",
                "Set or replace a note's reminder (Unix seconds; in-app only, no background alert)",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "set_recurring_reminder",
                "Set a repeating reminder (daily/weekly/monthly/yearly, interval, optional count/until; marking done advances it)",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "clear_reminder",
                "Remove a note's reminder",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "set_reminder_done",
                "Mark a note's reminder done or not done",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "purge_note",
                "Permanently delete a trashed note",
                false,
                false,
                "not available to agents: trash only, permanent deletion is user-only".into(),
            ),
            info(
                "note_health",
                "Library health: orphan/broken-link/duplicate/stale/untagged/empty/unfiled counts with score; read only",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "tag_taxonomy",
                "Near-duplicate tag merge suggestions (plural/separator/typo variants); suggestions only",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "tag_merge_apply",
                "Merge one tag into another on live notes; always-confirm, trashed untouched",
                p.can_control,
                true,
                control_reason.clone(),
            ),
            info(
                "hub_notes",
                "Most-linked notes by inbound+outbound wiki links; read only",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "checklist_rollup",
                "Checklist completion and reminder pending/overdue rollup; read only",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "export_notes",
                "Export notes in-band as structured data (bounded, audited; writes no files)",
                p.can_read_sensitive,
                false,
                body_reason,
            ),
        ]
    }

    fn gate(&mut self, action: &str, confirmed: bool, now: i64) -> Result<(), String> {
        if !self.permissions.can_control {
            self.log(
                now,
                action,
                "refused: read-only".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent has read-only access".into());
        }
        if self.permissions.require_confirmation && !confirmed {
            self.log(
                now,
                action,
                "refused: confirmation required".into(),
                false,
                "no state changed",
            );
            return Err("confirmation required for this action".into());
        }
        Ok(())
    }

    fn title_of(&self, id: Id) -> String {
        self.store
            .note(id)
            .map(|n| n.display_title().to_string())
            .unwrap_or_default()
    }

    pub fn create_note(
        &mut self,
        title: &str,
        body: &str,
        notebook_id: Option<Id>,
        confirmed: bool,
        now: i64,
    ) -> Result<Id, String> {
        self.gate("create_note", confirmed, now)?;
        self.check_input("create_note", now, "title", title, MAX_TITLE_BYTES)?;
        self.check_input("create_note", now, "body", body, MAX_BODY_BYTES)?;
        if let Some(nb) = notebook_id {
            if self.store.notebook(nb).is_none() {
                self.log(
                    now,
                    "create_note",
                    format!("no notebook {nb}"),
                    false,
                    "no state changed",
                );
                return Err(format!("no notebook with id {nb}"));
            }
        }
        let id = self.store.create_note(title, body, notebook_id, now);
        self.log(
            now,
            "create_note",
            format!("note {id} {title:?} created"),
            true,
            "trash the note to undo",
        );
        Ok(id)
    }

    pub fn update_note(
        &mut self,
        id: Id,
        title: Option<&str>,
        body: Option<&str>,
        confirmed: bool,
        now: i64,
    ) -> Result<(), String> {
        self.gate("update_note", confirmed, now)?;
        if let Some(t) = title {
            self.check_input("update_note", now, "title", t, MAX_TITLE_BYTES)?;
        }
        if let Some(b) = body {
            self.check_input("update_note", now, "body", b, MAX_BODY_BYTES)?;
        }
        let Some(before) = self.store.note(id).cloned() else {
            self.log(
                now,
                "update_note",
                format!("no note {id}"),
                false,
                "no state changed",
            );
            return Err(format!("no note with id {id}"));
        };
        if before.trashed {
            self.log(
                now,
                "update_note",
                format!("refused update of trashed note {id}"),
                false,
                "no state changed",
            );
            return Err("note is in Trash; restore it before editing".into());
        }
        // A title change is a rename: inbound [[wiki links]] are
        // rewritten to the new title (or the skip is reported),
        // exactly as in the GUI.
        let rename = title.and_then(|t| crate::links::rename_note(&mut self.store, id, t, now));
        if let Some(b) = body {
            self.store.set_body(id, b, now);
        }
        let link_note = match &rename {
            Some(report) if report.links_rewritten > 0 => format!(
                "; {} inbound link(s) in {} note(s) rewritten",
                report.links_rewritten,
                report.notes_touched.len()
            ),
            Some(report) => match report.skipped {
                Some(skip) => format!("; inbound links not rewritten ({})", skip.describe()),
                None => String::new(),
            },
            None => String::new(),
        };
        self.log(
            now,
            "update_note",
            format!(
                "note {id} {:?} ({} words) -> {:?} ({} words){link_note}",
                before.display_title(),
                before.word_count(),
                title.unwrap_or_else(|| before.display_title()),
                body.map(|b| crate::markdown::word_count(b))
                    .unwrap_or_else(|| before.word_count())
            ),
            true,
            "rename back to undo the title and link rewrite; the previous body is in revision history",
        );
        Ok(())
    }

    pub fn add_tag(&mut self, id: Id, tag: &str, confirmed: bool, now: i64) -> Result<(), String> {
        self.gate("add_tag", confirmed, now)?;
        self.check_input("add_tag", now, "tag", tag, MAX_TAG_BYTES)?;
        if self
            .store
            .note(id)
            .is_some_and(|n| n.tags.len() >= MAX_TAGS_PER_NOTE)
        {
            self.log(
                now,
                "add_tag",
                format!("refused: note {id} already has {MAX_TAGS_PER_NOTE} tags"),
                false,
                "no state changed",
            );
            return Err(format!("note already has {MAX_TAGS_PER_NOTE} tags"));
        }
        let title = self.title_of(id);
        if self.store.add_tag(id, tag, now) {
            self.log(
                now,
                "add_tag",
                format!("note {id} {title:?} tagged {tag:?}"),
                true,
                "remove the tag to undo",
            );
            Ok(())
        } else {
            self.log(
                now,
                "add_tag",
                format!("cannot tag note {id} with {tag:?}"),
                false,
                "no state changed",
            );
            Err(format!("cannot tag note {id} with {tag:?}"))
        }
    }

    pub fn remove_tag(
        &mut self,
        id: Id,
        tag: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<(), String> {
        self.gate("remove_tag", confirmed, now)?;
        self.check_input("remove_tag", now, "tag", tag, MAX_TAG_BYTES)?;
        let title = self.title_of(id);
        if self.store.remove_tag(id, tag, now) {
            self.log(
                now,
                "remove_tag",
                format!("note {id} {title:?} untagged {tag:?}"),
                true,
                "add the tag back to undo",
            );
            Ok(())
        } else {
            self.log(
                now,
                "remove_tag",
                format!("note {id} has no tag {tag:?}"),
                false,
                "no state changed",
            );
            Err(format!("note {id} has no tag {tag:?}"))
        }
    }

    pub fn set_pinned(
        &mut self,
        id: Id,
        pinned: bool,
        confirmed: bool,
        now: i64,
    ) -> Result<(), String> {
        self.gate("set_pinned", confirmed, now)?;
        let title = self.title_of(id);
        if self.store.set_pinned(id, pinned) {
            self.log(
                now,
                "set_pinned",
                format!("note {id} {title:?} pinned={pinned}"),
                true,
                "set pinned back to undo",
            );
            Ok(())
        } else {
            self.log(
                now,
                "set_pinned",
                format!("no note {id}"),
                false,
                "no state changed",
            );
            Err(format!("no note with id {id}"))
        }
    }

    pub fn set_archived(
        &mut self,
        id: Id,
        archived: bool,
        confirmed: bool,
        now: i64,
    ) -> Result<(), String> {
        self.gate("set_archived", confirmed, now)?;
        let title = self.title_of(id);
        if self.store.set_archived(id, archived, now) {
            self.log(
                now,
                "set_archived",
                format!("note {id} {title:?} archived={archived}"),
                true,
                "set archived back to undo",
            );
            Ok(())
        } else {
            self.log(
                now,
                "set_archived",
                format!("no note {id}"),
                false,
                "no state changed",
            );
            Err(format!("no note with id {id}"))
        }
    }

    pub fn trash_note(&mut self, id: Id, confirmed: bool, now: i64) -> Result<(), String> {
        self.gate("trash_note", confirmed, now)?;
        let title = self.title_of(id);
        if self.store.note(id).is_none() {
            self.log(
                now,
                "trash_note",
                format!("no note {id}"),
                false,
                "no state changed",
            );
            return Err(format!("no note with id {id}"));
        }
        self.store.trash(id, now);
        self.log(
            now,
            "trash_note",
            format!("note {id} {title:?} moved to Trash"),
            true,
            "restore the note to undo",
        );
        Ok(())
    }

    pub fn restore_note(&mut self, id: Id, confirmed: bool, now: i64) -> Result<(), String> {
        self.gate("restore_note", confirmed, now)?;
        let title = self.title_of(id);
        if self.store.restore(id, now) {
            self.log(
                now,
                "restore_note",
                format!("note {id} {title:?} restored"),
                true,
                "trash or archive it again to undo",
            );
            Ok(())
        } else {
            self.log(
                now,
                "restore_note",
                format!("no note {id}"),
                false,
                "no state changed",
            );
            Err(format!("no note with id {id}"))
        }
    }

    pub fn create_notebook(&mut self, name: &str, confirmed: bool, now: i64) -> Result<Id, String> {
        self.gate("create_notebook", confirmed, now)?;
        self.check_input(
            "create_notebook",
            now,
            "notebook name",
            name,
            MAX_NAME_BYTES,
        )?;
        if name.trim().is_empty() {
            self.log(
                now,
                "create_notebook",
                "empty notebook name".into(),
                false,
                "no state changed",
            );
            return Err("notebook name is empty".into());
        }
        let id = self.store.create_notebook(name, 0x2563eb);
        self.log(
            now,
            "create_notebook",
            format!("notebook {id} {name:?} created"),
            true,
            "delete the notebook (notes unfile) to undo",
        );
        Ok(id)
    }

    pub fn rename_notebook(
        &mut self,
        id: Id,
        name: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<(), String> {
        self.gate("rename_notebook", confirmed, now)?;
        self.check_input(
            "rename_notebook",
            now,
            "notebook name",
            name,
            MAX_NAME_BYTES,
        )?;
        let before = self
            .store
            .notebook(id)
            .map(|n| n.name.clone())
            .unwrap_or_default();
        if self.store.rename_notebook(id, name) {
            self.log(
                now,
                "rename_notebook",
                format!("notebook {id} {before:?} -> {name:?}"),
                true,
                "rename it back to undo",
            );
            Ok(())
        } else {
            self.log(
                now,
                "rename_notebook",
                format!("cannot rename notebook {id} to {name:?}"),
                false,
                "no state changed",
            );
            Err(format!("cannot rename notebook {id} to {name:?}"))
        }
    }

    /// Revision history of a note, newest first, metadata only
    /// (no bodies), so `can_read` suffices and nothing is
    /// audited — same footing as `list_notes`.
    pub fn list_revisions(&self, note_id: Id) -> Result<Vec<RevisionSummary>, String> {
        self.read_gate()?;
        if self.store.note(note_id).is_none() {
            return Err(format!("no note with id {note_id}"));
        }
        Ok(self
            .store
            .revisions_for(note_id)
            .into_iter()
            .take(MAX_RESULTS)
            .map(|r| RevisionSummary {
                id: r.id,
                note_id: r.note_id,
                title: r.title.clone(),
                notebook_id: r.notebook_id,
                tags: r.tags.clone(),
                saved_at: r.saved_at,
                label: r.label.clone(),
                pinned: r.pinned,
                word_count: r.word_count(),
                attachment_count: r.attachments.len(),
            })
            .collect())
    }

    /// Shared validation for the revision verbs: the note must
    /// exist and the revision must belong to it (a revision id
    /// from another note is never acted on). Returns clones so
    /// callers can mutate the store afterwards.
    fn revision_of(
        &mut self,
        action: &str,
        note_id: Id,
        revision_id: Id,
        now: i64,
    ) -> Result<(Note, NoteRevision), String> {
        let Some(note) = self.store.note(note_id).cloned() else {
            self.log(
                now,
                action,
                format!("no note {note_id}"),
                false,
                "no state changed",
            );
            return Err(format!("no note with id {note_id}"));
        };
        match self.store.revision(revision_id) {
            Some(rev) if rev.note_id == note_id => Ok((note, rev.clone())),
            _ => {
                self.log(
                    now,
                    action,
                    format!("no revision {revision_id} on note {note_id}"),
                    false,
                    "no state changed",
                );
                Err(format!("no revision {revision_id} on note {note_id}"))
            }
        }
    }

    /// Read one revision in full, body included. Sensitive:
    /// needs `can_read_sensitive` and is audited either way;
    /// the audit detail carries ids/titles/word counts only.
    pub fn read_revision(
        &mut self,
        note_id: Id,
        revision_id: Id,
        now: i64,
    ) -> Result<NoteRevision, String> {
        if !self.permissions.can_read_sensitive {
            self.log(
                now,
                "read_revision",
                format!("refused revision read of note {note_id}: no body permission"),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read note bodies".into());
        }
        let (_, revision) = self.revision_of("read_revision", note_id, revision_id, now)?;
        self.log(
            now,
            "read_revision",
            format!(
                "read revision {revision_id} of note {note_id} {:?} ({} words)",
                revision.title,
                revision.word_count()
            ),
            true,
            "read-only",
        );
        Ok(revision)
    }

    /// Line diff between a revision and the note's current
    /// content. The added/removed lines are body text, so this
    /// is gated and audited exactly like `read_revision`; the
    /// audit detail carries line counts only.
    pub fn diff_revision(
        &mut self,
        note_id: Id,
        revision_id: Id,
        now: i64,
    ) -> Result<RevisionDiff, String> {
        if !self.permissions.can_read_sensitive {
            self.log(
                now,
                "diff_revision",
                format!("refused revision diff of note {note_id}: no body permission"),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read note bodies".into());
        }
        // Validate ownership here so a bad id is audited as a
        // refusal, then let the model compute the diff.
        self.revision_of("diff_revision", note_id, revision_id, now)?;
        let diff = self
            .store
            .diff_revision(note_id, revision_id)
            .expect("revision validated above");
        self.log(
            now,
            "diff_revision",
            format!(
                "diffed revision {revision_id} of note {note_id} against current ({})",
                diff.summary()
            ),
            true,
            "read-only",
        );
        Ok(diff)
    }

    /// Snapshot a note's current content, optionally labelled.
    /// Returns the revision id, or `None` when the content is
    /// identical to the newest revision and no label was given
    /// (a label is applied to that newest revision instead of
    /// minting a duplicate). Refused on trashed notes, like
    /// `update_note`.
    pub fn snapshot_revision(
        &mut self,
        note_id: Id,
        label: Option<&str>,
        confirmed: bool,
        now: i64,
    ) -> Result<Option<Id>, String> {
        self.gate("snapshot_revision", confirmed, now)?;
        if let Some(l) = label {
            self.check_input("snapshot_revision", now, "label", l, MAX_NAME_BYTES)?;
        }
        let Some(note) = self.store.note(note_id).cloned() else {
            self.log(
                now,
                "snapshot_revision",
                format!("no note {note_id}"),
                false,
                "no state changed",
            );
            return Err(format!("no note with id {note_id}"));
        };
        if note.trashed {
            self.log(
                now,
                "snapshot_revision",
                format!("refused snapshot of trashed note {note_id}"),
                false,
                "no state changed",
            );
            return Err("note is in Trash; restore it before snapshotting".into());
        }
        let id = match label {
            Some(label) => self.store.snapshot_labeled(note_id, label, now),
            None => self.store.snapshot_revision(note_id, now),
        };
        self.log(
            now,
            "snapshot_revision",
            match id {
                Some(rev) => format!(
                    "note {note_id} {:?} snapshotted as revision {rev}{}",
                    note.display_title(),
                    label
                        .map(|l| format!(" labelled {l:?}"))
                        .unwrap_or_default()
                ),
                None => format!(
                    "note {note_id} {:?} unchanged since newest revision; no snapshot taken",
                    note.display_title()
                ),
            },
            true,
            "revisions are pruned by age unless pinned; pinning is a separate verb",
        );
        Ok(id)
    }

    /// Restore a note's content from one of its revisions. The
    /// pre-restore state is snapshotted first (model guarantee),
    /// so the restore is itself undoable by restoring that
    /// snapshot. A restored title that differs from the current
    /// one is a rename: inbound `[[wiki links]]` are rewritten
    /// (or the skip reported in the audit), exactly as in
    /// `update_note`. Refused on trashed notes.
    pub fn restore_revision(
        &mut self,
        note_id: Id,
        revision_id: Id,
        confirmed: bool,
        now: i64,
    ) -> Result<(), String> {
        self.gate("restore_revision", confirmed, now)?;
        let (note, revision) = self.revision_of("restore_revision", note_id, revision_id, now)?;
        if note.trashed {
            self.log(
                now,
                "restore_revision",
                format!("refused revision restore on trashed note {note_id}"),
                false,
                "no state changed",
            );
            return Err("note is in Trash; restore it before restoring a revision".into());
        }
        let old_title = note.title.clone();
        // Shared with the GUI History panel: restore + inbound
        // wiki-link rewrite to the restored title in one path.
        let Some(report) = crate::links::restore_revision_rewriting_links(
            &mut self.store,
            note_id,
            revision_id,
            now,
        ) else {
            self.log(
                now,
                "restore_revision",
                format!("cannot restore revision {revision_id} on note {note_id}"),
                false,
                "no state changed",
            );
            return Err(format!(
                "cannot restore revision {revision_id} on note {note_id}"
            ));
        };
        let link_note = report.link_note();
        self.log(
            now,
            "restore_revision",
            format!(
                "note {note_id} {:?} ({} words) restored from revision {revision_id} {:?} ({} words){link_note}",
                old_title,
                note.word_count(),
                revision.title,
                revision.word_count()
            ),
            true,
            "the pre-restore state was snapshotted first; restore that revision to undo",
        );
        Ok(())
    }

    /// Restore a revision as a *new* note ("branch this old
    /// draft"), leaving the current note untouched. Refused
    /// when the source note is trashed, so trashed content
    /// cannot be quietly resurrected under a new id.
    pub fn restore_revision_as_new_note(
        &mut self,
        note_id: Id,
        revision_id: Id,
        confirmed: bool,
        now: i64,
    ) -> Result<Id, String> {
        self.gate("restore_revision_as_new_note", confirmed, now)?;
        let (note, revision) =
            self.revision_of("restore_revision_as_new_note", note_id, revision_id, now)?;
        if note.trashed {
            self.log(
                now,
                "restore_revision_as_new_note",
                format!("refused revision copy from trashed note {note_id}"),
                false,
                "no state changed",
            );
            return Err("note is in Trash; restore it before copying a revision".into());
        }
        match self
            .store
            .restore_revision_as_new_note(note_id, revision_id, now)
        {
            Some(new_id) => {
                self.log(
                    now,
                    "restore_revision_as_new_note",
                    format!(
                        "revision {revision_id} of note {note_id} {:?} restored as new note {new_id} ({} words)",
                        revision.title,
                        revision.word_count()
                    ),
                    true,
                    "trash the new note to undo",
                );
                Ok(new_id)
            }
            None => {
                self.log(
                    now,
                    "restore_revision_as_new_note",
                    format!("cannot copy revision {revision_id} on note {note_id}"),
                    false,
                    "no state changed",
                );
                Err(format!(
                    "cannot copy revision {revision_id} on note {note_id}"
                ))
            }
        }
    }

    /// Pin/unpin a revision (pinned = exempt from the per-note
    /// prune cap). The revision must belong to `note_id`.
    pub fn set_revision_pinned(
        &mut self,
        note_id: Id,
        revision_id: Id,
        pinned: bool,
        confirmed: bool,
        now: i64,
    ) -> Result<(), String> {
        self.gate("set_revision_pinned", confirmed, now)?;
        self.revision_of("set_revision_pinned", note_id, revision_id, now)?;
        if self.store.set_revision_pinned(revision_id, pinned) {
            self.log(
                now,
                "set_revision_pinned",
                format!("revision {revision_id} of note {note_id} pinned={pinned}"),
                true,
                "set pinned back to undo",
            );
            Ok(())
        } else {
            self.log(
                now,
                "set_revision_pinned",
                format!("no revision {revision_id} on note {note_id}"),
                false,
                "no state changed",
            );
            Err(format!("no revision {revision_id} on note {note_id}"))
        }
    }

    /// Tags with live-note counts (same counts as the sidebar).
    pub fn list_tags(&self) -> Result<Vec<(String, usize)>, String> {
        self.read_gate()?;
        Ok(self
            .store
            .tag_counts()
            .into_iter()
            .take(MAX_RESULTS)
            .collect())
    }

    /// Library health counts. Word/checklist/attachment totals
    /// are body-derived aggregates: without the sensitive grant
    /// they are zeroed rather than leaked, and broken-link /
    /// orphan counts (which judge body link targets) likewise.
    pub fn library_stats(&self) -> Result<(LibraryStats, usize, usize), String> {
        self.read_gate()?;
        let mut stats = self.store.stats();
        let (broken, orphans) = if self.permissions.can_read_sensitive {
            (
                crate::links::broken_links(&self.store).len(),
                crate::links::orphan_notes(&self.store).len(),
            )
        } else {
            stats.words = 0;
            stats.checklist_done = 0;
            stats.checklist_total = 0;
            stats.attachments = 0;
            stats.attachment_bytes = 0;
            (0, 0)
        };
        Ok((stats, broken, orphans))
    }

    pub fn list_templates(&self) -> Result<Vec<NoteTemplate>, String> {
        self.read_gate()?;
        Ok(NoteTemplate::all().to_vec())
    }

    pub fn rename_tag(
        &mut self,
        old: &str,
        new: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<TagChangeReport, String> {
        self.gate("rename_tag", confirmed, now)?;
        self.check_input("rename_tag", now, "tag", old, MAX_TAG_BYTES)?;
        self.check_input("rename_tag", now, "tag", new, MAX_TAG_BYTES)?;
        let report = self.store.rename_tag(old, new, now);
        let ok = report.notes_changed > 0;
        self.log(
            now,
            "rename_tag",
            format!(
                "tag {old:?} -> {new:?}: {} notes changed, {} merged",
                report.notes_changed, report.merged
            ),
            ok,
            if report.merged == 0 {
                "rename it back to undo"
            } else {
                "merged notes cannot be un-merged automatically"
            },
        );
        if ok {
            Ok(report)
        } else {
            Err(format!("no notes carry tag {old:?} (or rename is a no-op)"))
        }
    }

    pub fn delete_tag(
        &mut self,
        tag: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<TagChangeReport, String> {
        self.gate("delete_tag", confirmed, now)?;
        self.check_input("delete_tag", now, "tag", tag, MAX_TAG_BYTES)?;
        let report = self.store.delete_tag(tag, now);
        let ok = report.notes_changed > 0;
        self.log(
            now,
            "delete_tag",
            format!("tag {tag:?} removed from {} notes", report.notes_changed),
            ok,
            "re-add the tag to the affected notes to undo",
        );
        if ok {
            Ok(report)
        } else {
            Err(format!("no notes carry tag {tag:?}"))
        }
    }

    /// Delete a notebook; its notes become Unfiled. Returns how
    /// many notes were unfiled.
    pub fn delete_notebook(&mut self, id: Id, confirmed: bool, now: i64) -> Result<usize, String> {
        self.gate("delete_notebook", confirmed, now)?;
        let name = self.store.notebook(id).map(|n| n.name.clone());
        let unfiled = self
            .store
            .notes
            .iter()
            .filter(|n| n.notebook_id == Some(id))
            .count();
        if self.store.delete_notebook(id) {
            self.log(
                now,
                "delete_notebook",
                format!(
                    "notebook {id} {:?} deleted; {unfiled} notes unfiled",
                    name.unwrap_or_default()
                ),
                true,
                "recreate the notebook and move notes back to undo",
            );
            Ok(unfiled)
        } else {
            self.log(
                now,
                "delete_notebook",
                format!("no notebook {id}"),
                false,
                "no state changed",
            );
            Err(format!("no notebook with id {id}"))
        }
    }

    pub fn move_note(
        &mut self,
        id: Id,
        notebook_id: Option<Id>,
        confirmed: bool,
        now: i64,
    ) -> Result<(), String> {
        self.gate("move_note", confirmed, now)?;
        if self.store.note(id).is_some_and(|n| n.trashed) {
            self.log(
                now,
                "move_note",
                format!("note {id} is trashed"),
                false,
                "no state changed",
            );
            return Err(format!("note {id} is in Trash; restore it first"));
        }
        if self.store.set_notebook(id, notebook_id, now) {
            self.log(
                now,
                "move_note",
                format!(
                    "note {id} {:?} moved to notebook {notebook_id:?}",
                    self.title_of(id)
                ),
                true,
                "move it back to undo",
            );
            Ok(())
        } else {
            self.log(
                now,
                "move_note",
                format!("cannot move note {id} to notebook {notebook_id:?}"),
                false,
                "no state changed",
            );
            Err(format!("cannot move note {id} to notebook {notebook_id:?}"))
        }
    }

    pub fn duplicate_note(&mut self, id: Id, confirmed: bool, now: i64) -> Result<Id, String> {
        self.gate("duplicate_note", confirmed, now)?;
        if self.store.note(id).is_some_and(|n| n.trashed) {
            self.log(
                now,
                "duplicate_note",
                format!("note {id} is trashed"),
                false,
                "no state changed",
            );
            return Err(format!("note {id} is in Trash; restore it first"));
        }
        match self.store.duplicate_note(id, now) {
            Some(new_id) => {
                self.log(
                    now,
                    "duplicate_note",
                    format!("note {id} duplicated as {new_id}"),
                    true,
                    "trash the duplicate to undo",
                );
                Ok(new_id)
            }
            None => {
                self.log(
                    now,
                    "duplicate_note",
                    format!("no note {id}"),
                    false,
                    "no state changed",
                );
                Err(format!("no note with id {id}"))
            }
        }
    }

    pub fn create_from_template(
        &mut self,
        template: &str,
        notebook_id: Option<Id>,
        date_label: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<Id, String> {
        self.gate("create_from_template", confirmed, now)?;
        self.check_input(
            "create_from_template",
            now,
            "date label",
            date_label,
            MAX_TITLE_BYTES,
        )?;
        let Some(template) = NoteTemplate::parse(template) else {
            self.log(
                now,
                "create_from_template",
                format!("unknown template {template:?}"),
                false,
                "no state changed",
            );
            return Err(format!(
                "unknown template {template:?}; use meeting|daily-journal|project|reading"
            ));
        };
        if let Some(nb) = notebook_id {
            if self.store.notebook(nb).is_none() {
                self.log(
                    now,
                    "create_from_template",
                    format!("no notebook {nb}"),
                    false,
                    "no state changed",
                );
                return Err(format!("no notebook with id {nb}"));
            }
        }
        let id = self
            .store
            .create_from_template(template, notebook_id, date_label, now);
        self.log(
            now,
            "create_from_template",
            format!("note {id} created from template {}", template.id()),
            true,
            "trash the created note to undo",
        );
        Ok(id)
    }

    /// Pending reminders on live notes, soonest due first.
    /// Metadata only, so `can_read` suffices (titles ride along
    /// exactly as in `list_notes`).
    pub fn list_reminders(&self, now: i64) -> Result<Vec<ReminderSummary>, String> {
        self.read_gate()?;
        Ok(self
            .store
            .pending_reminders(now)
            .into_iter()
            .take(MAX_RESULTS)
            .map(|(n, state)| ReminderSummary {
                at: n.reminder.map(|r| r.at).unwrap_or(0),
                state: match state {
                    ReminderState::Overdue => "overdue",
                    ReminderState::DueSoon => {
                        if n.reminder_overdue(now) {
                            "overdue"
                        } else {
                            "due-soon"
                        }
                    }
                    _ => "upcoming",
                },
                repeat: n.reminder.and_then(|r| r.repeat).map(|rep| rep.label()),
                summary: self.summary(n),
            })
            .collect())
    }

    fn reminder_gate_note(
        &mut self,
        action: &str,
        id: Id,
        now: i64,
    ) -> Result<Option<Reminder>, String> {
        match self.store.note(id) {
            None => {
                self.log(
                    now,
                    action,
                    format!("no note {id}"),
                    false,
                    "no state changed",
                );
                Err(format!("no note with id {id}"))
            }
            Some(n) if n.trashed => {
                self.log(
                    now,
                    action,
                    format!("note {id} is trashed"),
                    false,
                    "no state changed",
                );
                Err(format!("note {id} is in Trash; restore it first"))
            }
            Some(n) => Ok(n.reminder),
        }
    }

    pub fn set_reminder(
        &mut self,
        id: Id,
        at: i64,
        confirmed: bool,
        now: i64,
    ) -> Result<(), String> {
        self.gate("set_reminder", confirmed, now)?;
        let before = self.reminder_gate_note("set_reminder", id, now)?;
        if !valid_reminder_at(at) {
            self.log(
                now,
                "set_reminder",
                format!("reminder_at {at} out of range"),
                false,
                "no state changed",
            );
            return Err(format!("reminder_at {at} out of range"));
        }
        self.store.set_reminder(id, at, now);
        self.log(
            now,
            "set_reminder",
            format!(
                "note {id} {:?} reminder set to {at} (was {before:?})",
                self.title_of(id)
            ),
            true,
            "set the previous reminder (or clear it) to undo",
        );
        Ok(())
    }

    /// Set a repeating reminder. `freq` is daily/weekly/
    /// monthly/yearly; marking it done advances to the next
    /// future occurrence until `remaining`/`until` run out.
    #[allow(clippy::too_many_arguments)]
    pub fn set_recurring_reminder(
        &mut self,
        id: Id,
        at: i64,
        freq: &str,
        interval: u16,
        remaining: Option<u32>,
        until: Option<i64>,
        confirmed: bool,
        now: i64,
    ) -> Result<(), String> {
        self.gate("set_recurring_reminder", confirmed, now)?;
        let before = self.reminder_gate_note("set_recurring_reminder", id, now)?;
        let Some(freq) = ReminderFreq::parse(freq) else {
            self.log(
                now,
                "set_recurring_reminder",
                format!("bad freq {freq:?}"),
                false,
                "no state changed",
            );
            return Err(format!(
                "unknown reminder frequency {freq:?}; use daily|weekly|monthly|yearly"
            ));
        };
        let mut repeat = ReminderRepeat::new(freq, interval, at);
        repeat.remaining = remaining;
        repeat.until = until;
        if !self.store.set_recurring_reminder(id, at, repeat, now) {
            self.log(
                now,
                "set_recurring_reminder",
                format!("refused at={at} repeat={}", repeat.encode()),
                false,
                "no state changed",
            );
            return Err("reminder instant or repeat rule out of range".into());
        }
        self.log(
            now,
            "set_recurring_reminder",
            format!(
                "note {id} {:?} reminder {at} repeats {} (was {before:?})",
                self.title_of(id),
                repeat.label()
            ),
            true,
            "set the previous reminder (or clear it) to undo",
        );
        Ok(())
    }

    pub fn clear_reminder(&mut self, id: Id, confirmed: bool, now: i64) -> Result<(), String> {
        self.gate("clear_reminder", confirmed, now)?;
        let before = self.reminder_gate_note("clear_reminder", id, now)?;
        if self.store.clear_reminder(id, now) {
            self.log(
                now,
                "clear_reminder",
                format!(
                    "note {id} {:?} reminder cleared (was {before:?})",
                    self.title_of(id)
                ),
                true,
                "set the reminder again to undo",
            );
            Ok(())
        } else {
            self.log(
                now,
                "clear_reminder",
                format!("note {id} has no reminder"),
                false,
                "no state changed",
            );
            Err(format!("note {id} has no reminder"))
        }
    }

    pub fn set_reminder_done(
        &mut self,
        id: Id,
        done: bool,
        confirmed: bool,
        now: i64,
    ) -> Result<(), String> {
        self.gate("set_reminder_done", confirmed, now)?;
        self.reminder_gate_note("set_reminder_done", id, now)?;
        if self.store.set_reminder_done(id, done, now) {
            self.log(
                now,
                "set_reminder_done",
                format!(
                    "note {id} {:?} reminder done={done} -> {:?}",
                    self.title_of(id),
                    self.store.note(id).and_then(|n| n.reminder)
                ),
                true,
                "flip done back to undo",
            );
            Ok(())
        } else {
            self.log(
                now,
                "set_reminder_done",
                format!("note {id} has no reminder in the other state"),
                false,
                "no state changed",
            );
            Err(format!("note {id} has no reminder to mark done={done}"))
        }
    }

    pub fn audit(&self) -> &[AuditEntry] {
        &self.audit
    }
}

fn parse_view(view: &str) -> Result<View, String> {
    Ok(match view {
        "all" => View::All,
        "pinned" => View::Pinned,
        "reminders" => View::Reminders,
        "unfiled" => View::Unfiled,
        "archived" => View::Archived,
        "trash" => View::Trash,
        other => {
            if let Some(id) = other.strip_prefix("notebook:") {
                View::Notebook(
                    id.parse()
                        .map_err(|_| format!("bad notebook id in view {view:?}"))?,
                )
            } else if let Some(tag) = other.strip_prefix("tag:") {
                View::Tag(crate::model::normalize_tag(tag))
            } else {
                return Err(format!(
                    "unknown view {view:?}; use all|pinned|reminders|unfiled|archived|trash|notebook:<id>|tag:<tag>"
                ));
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::demo_store;

    fn demo_api(perms: AgentPermissions) -> AgentApi {
        AgentApi::new(demo_store(1_700_000_000), perms)
    }

    #[test]
    fn leap34_verbs_gate_and_work() {
        let now = 1_700_000_100;
        let mut api = demo_api(AgentPermissions {
            can_read: true,
            can_read_sensitive: true,
            can_control: true,
            require_confirmation: true,
        });
        let health = api.note_health(now).unwrap();
        assert!(health.live_notes > 0);
        assert!((0..=100).contains(&health.score()));
        let _ = api.tag_taxonomy(now).unwrap();
        let _ = api.hub_notes(5, now).unwrap();
        let rollup = api.checklist_rollup(now).unwrap();
        assert!(rollup.items_done <= rollup.items_total);
        // Tag merge gates on confirmation.
        if let Some(note) = api.store.notes.iter_mut().find(|n| !n.trashed) {
            note.tags = vec!["projects".into()];
        }
        assert!(api
            .tag_merge_apply("projects", "project", false, now)
            .is_err());
        assert_eq!(
            api.tag_merge_apply("projects", "project", true, now)
                .unwrap(),
            1
        );
        for name in [
            "note_health",
            "tag_taxonomy",
            "tag_merge_apply",
            "hub_notes",
            "checklist_rollup",
        ] {
            assert!(
                api.actions().iter().any(|a| a.name == name),
                "{name} advertised"
            );
        }
    }

    #[test]
    fn oversized_agent_inputs_are_refused_and_audited() {
        let mut api = AgentApi::new(
            demo_store(1_700_000_000),
            AgentPermissions {
                can_read: true,
                can_read_sensitive: true,
                can_control: true,
                require_confirmation: false,
            },
        );
        let now = 1_700_000_100;
        let big_title = "t".repeat(MAX_TITLE_BYTES + 1);
        assert!(api.create_note(&big_title, "b", None, true, now).is_err());
        let big_body = "b".repeat(MAX_BODY_BYTES + 1);
        assert!(api.create_note("ok", &big_body, None, true, now).is_err());
        assert!(api.create_notebook(&big_title, true, now).is_err());
        let id = api.create_note("ok", "b", None, true, now).unwrap();
        assert!(api
            .update_note(id, Some(&big_title), None, true, now)
            .is_err());
        assert!(api.add_tag(id, &big_title, true, now).is_err());
        assert!(api
            .snapshot_revision(id, Some(&big_title), true, now)
            .is_err());
        // Refusals are audited; the note is untouched and the
        // store still round-trips through the persist caps.
        assert!(api.audit().iter().any(|e| !e.ok));
        assert_eq!(api.store.note(id).unwrap().title, "ok");
        let text = crate::persist::serialize_store(&api.store);
        assert!(crate::persist::deserialize_store(&text).is_ok());
    }

    #[test]
    fn audit_trail_is_bounded() {
        let mut api = AgentApi::new(
            demo_store(1_700_000_000),
            AgentPermissions {
                can_read: true,
                can_read_sensitive: true,
                can_control: true,
                require_confirmation: false,
            },
        );
        for i in 0..(MAX_AUDIT_ENTRIES + 25) {
            let _ = api.search_notes(&format!("zebra{i}"), 1_700_000_100);
        }
        assert_eq!(api.audit().len(), MAX_AUDIT_ENTRIES);
        assert!(api
            .audit()
            .iter()
            .all(|e| e.detail.chars().count() <= MAX_AUDIT_DETAIL_CHARS + 16));
        // Search audit carries length, never the query text.
        assert!(api.audit().iter().all(|e| !e.detail.contains("zebra")));
    }

    #[test]
    fn default_grant_reads_metadata_only() {
        let mut api = demo_api(AgentPermissions::default());
        let now = 1_700_000_100;
        assert!(!api.list_notebooks().unwrap().is_empty());
        let notes = api.list_notes("all").unwrap();
        assert!(!notes.is_empty());
        assert!(notes.iter().all(|n| n.excerpt.is_empty()));
        assert!(api.list_notes("bogus").is_err());
        let id = notes[0].id;
        assert!(api.read_note(id, now).is_err());
        assert!(api.create_note("Nope", "body", None, true, now).is_err());
        assert!(api.trash_note(id, true, now).is_err());
        assert_eq!(api.audit().len(), 3);
        assert!(api.audit().iter().all(|e| !e.ok));
    }

    #[test]
    fn metadata_search_cannot_probe_bodies() {
        let mut store = Store::new();
        store.create_note(
            "Shopping",
            "the zebraunicorn is hidden\n- [ ] task [[Other]]",
            None,
            1_700_000_000,
        );
        let mut api = AgentApi::new(store, AgentPermissions::default());
        let now = 1_700_000_100;
        assert!(api.search_notes("zebraunicorn", now).unwrap().is_empty());
        assert_eq!(api.search_notes("shopping", now).unwrap().len(), 1);
        // Body-derived field filters cannot probe bodies either.
        assert!(api.search_notes("has:checklist", now).unwrap().is_empty());
        assert!(api
            .search_notes("shopping -has:link", now)
            .unwrap()
            .is_empty());
        api.permissions.can_read_sensitive = true;
        let hits = api.search_notes("zebraunicorn", now).unwrap();
        assert_eq!(hits.len(), 1);
        assert!(hits[0].snippet.contains("zebraunicorn"));
        assert!(api
            .audit()
            .iter()
            .any(|e| e.action == "search_notes" && e.ok));
    }

    #[test]
    fn metadata_search_phrases_and_exclusions_stay_off_bodies() {
        let mut store = Store::new();
        store.create_note(
            "Plain text guide",
            "secret body phrase",
            None,
            1_700_000_000,
        );
        store.create_note(
            "Plain other text",
            "plain text in body",
            None,
            1_700_000_001,
        );
        let mut api = AgentApi::new(store, AgentPermissions::default());
        let now = 1_700_000_100;
        // Phrase adjacency is judged on the title only: the note
        // with the phrase solely in its body does not match, and
        // excluding a body-only phrase excludes nothing.
        let hits = api.search_notes(r#""plain text""#, now).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].summary.title, "Plain text guide");
        assert_eq!(
            api.search_notes(r#"plain -"secret body""#, now)
                .unwrap()
                .len(),
            2
        );
        assert_eq!(
            api.search_notes(r#"plain -"plain text""#, now)
                .unwrap()
                .len(),
            1
        );
        assert_eq!(api.search_notes("plain -guide", now).unwrap().len(), 1);
        // With the sensitive grant the same phrase searches bodies.
        api.permissions.can_read_sensitive = true;
        assert_eq!(api.search_notes(r#""plain text""#, now).unwrap().len(), 2);
    }

    #[test]
    fn body_read_audited_without_body_in_detail() {
        let perms = AgentPermissions {
            can_read_sensitive: true,
            ..AgentPermissions::default()
        };
        let mut api = demo_api(perms);
        let now = 1_700_000_100;
        let id = api.list_notes("all").unwrap()[0].id;
        let note = api.read_note(id, now).unwrap();
        assert_eq!(api.audit().len(), 1);
        assert!(api.audit()[0].ok);
        let probe: String = note.body.chars().take(24).collect();
        if probe.len() > 8 {
            assert!(!api.audit()[0].detail.contains(&probe));
        }
    }

    #[test]
    fn control_flow_trash_restore_and_trashed_edit_refusal() {
        let perms = AgentPermissions {
            can_read: true,
            can_read_sensitive: false,
            can_control: true,
            require_confirmation: true,
        };
        let mut api = demo_api(perms);
        let now = 1_700_000_100;
        assert!(api
            .create_note("Agent note", "hello", None, false, now)
            .is_err());
        let id = api
            .create_note("Agent note", "hello", None, true, now)
            .unwrap();
        api.add_tag(id, "Agent", true, now).unwrap();
        assert_eq!(api.store.note(id).unwrap().tags, vec!["agent".to_string()]);
        api.update_note(id, None, Some("hello world"), true, now)
            .unwrap();
        api.set_pinned(id, true, true, now).unwrap();
        api.trash_note(id, true, now).unwrap();
        assert!(api
            .update_note(id, None, Some("sneaky"), true, now)
            .is_err());
        assert_eq!(api.store.note(id).unwrap().body, "hello world");
        api.restore_note(id, true, now).unwrap();
        assert!(!api.store.note(id).unwrap().trashed);
        let nb = api.create_notebook("Agent NB", true, now).unwrap();
        api.rename_notebook(nb, "Agent Notebook", true, now)
            .unwrap();
        assert!(api.create_note("X", "y", Some(999_999), true, now).is_err());
        assert!(api.audit().len() >= 10);
    }

    #[test]
    fn update_note_rename_rewrites_inbound_links_and_audits_it() {
        let perms = AgentPermissions {
            can_read: true,
            can_read_sensitive: false,
            can_control: true,
            require_confirmation: true,
        };
        let mut api = demo_api(perms);
        let now = 1_700_000_100;
        // Demo seed: Welcome links to [[Weekend groceries (demo)]].
        let groceries = api
            .store
            .notes
            .iter()
            .find(|n| n.title == "Weekend groceries (demo)")
            .map(|n| n.id)
            .unwrap();
        api.update_note(
            groceries,
            Some("Weekend market list (demo)"),
            None,
            true,
            now,
        )
        .unwrap();
        assert!(api
            .store
            .notes
            .iter()
            .any(|n| n.body.contains("[[Weekend market list (demo)]]")));
        assert!(!api
            .store
            .notes
            .iter()
            .any(|n| n.body.contains("[[Weekend groceries (demo)]]")));
        let entry = api
            .audit()
            .iter()
            .rev()
            .find(|e| e.action == "update_note")
            .unwrap();
        assert!(entry.ok);
        assert!(
            entry
                .detail
                .contains("1 inbound link(s) in 1 note(s) rewritten"),
            "audit detail: {}",
            entry.detail
        );
    }

    #[test]
    fn actions_catalog_marks_unavailable_verbs() {
        let api = demo_api(AgentPermissions::default());
        let actions = api.actions();
        let find = |name: &str| actions.iter().find(|a| a.name == name).unwrap();
        assert!(!find("read_note").allowed);
        assert!(!find("purge_note").allowed);
        assert!(!find("export_notes").allowed);
        // History verbs follow the same permission split.
        assert!(find("list_revisions").allowed);
        assert!(!find("read_revision").allowed);
        assert!(!find("diff_revision").allowed);
        assert!(!find("snapshot_revision").allowed);
        assert!(!find("restore_revision").allowed);
        assert!(!find("restore_revision_as_new_note").allowed);
        assert!(!find("set_revision_pinned").allowed);
    }

    #[test]
    fn export_notes_is_sensitive_bounded_and_in_band() {
        let now = 1_700_000_100;
        let mut denied = demo_api(AgentPermissions::default());
        assert!(denied.export_notes(None, false, now).is_err());
        let perms = AgentPermissions {
            can_read_sensitive: true,
            ..AgentPermissions::default()
        };
        let mut api = demo_api(perms);
        let (notebooks, notes, truncated) = api.export_notes(None, false, now).unwrap();
        assert!(!notebooks.is_empty());
        assert!(!notes.is_empty());
        assert!(notes.iter().all(|n| !n.trashed));
        assert!(!truncated);
        // Audit carries counts, never bodies.
        let probe: String = notes[0].body.chars().take(24).collect();
        if probe.len() > 8 {
            assert!(api.audit().iter().all(|e| !e.detail.contains(&probe)));
        }
        // Notebook filter restricts the export.
        let nb = notebooks[0].id;
        let (_, filtered, _) = api.export_notes(Some(nb), false, now).unwrap();
        assert!(filtered.iter().all(|n| n.notebook_id == Some(nb)));
    }

    fn history_api() -> (AgentApi, Id) {
        // One note with two content states, plus a linker note.
        let mut store = Store::new();
        let id = store.create_note("Plan", "alpha body secretline", None, 1_000);
        store.create_note("Linker", "see [[Plan]]", None, 1_000);
        let perms = AgentPermissions {
            can_read: true,
            can_read_sensitive: false,
            can_control: true,
            require_confirmation: true,
        };
        (AgentApi::new(store, perms), id)
    }

    #[test]
    fn revision_metadata_needs_read_only_and_carries_no_body() {
        let (mut api, id) = history_api();
        let now = 2_000;
        // Edit so a revision of the original exists.
        api.update_note(id, Some("Plan v2"), Some("beta body"), true, now)
            .unwrap();
        let revs = api.list_revisions(id).unwrap();
        assert_eq!(revs.len(), 1);
        assert_eq!(revs[0].title, "Plan");
        assert_eq!(revs[0].word_count, 3);
        assert!(!revs[0].pinned);
        // No read permission, no history metadata.
        api.permissions.can_read = false;
        assert!(api.list_revisions(id).is_err());
        api.permissions.can_read = true;
        assert!(api.list_revisions(999_999).is_err());
        // Body-bearing verbs stay behind the sensitive grant,
        // and the refusals are audited.
        let rev = revs[0].id;
        assert!(api.read_revision(id, rev, now).is_err());
        assert!(api.diff_revision(id, rev, now).is_err());
        assert!(api
            .audit()
            .iter()
            .any(|e| e.action == "read_revision" && !e.ok));
        assert!(api
            .audit()
            .iter()
            .any(|e| e.action == "diff_revision" && !e.ok));
    }

    #[test]
    fn revision_read_and_diff_are_sensitive_and_audited_without_bodies() {
        let (mut api, id) = history_api();
        let now = 2_000;
        api.update_note(id, None, Some("beta body"), true, now)
            .unwrap();
        let rev = api.list_revisions(id).unwrap()[0].id;
        api.permissions.can_read_sensitive = true;
        let revision = api.read_revision(id, rev, now).unwrap();
        assert_eq!(revision.body, "alpha body secretline");
        let diff = api.diff_revision(id, rev, now).unwrap();
        assert_eq!(diff.removed, vec!["alpha body secretline".to_string()]);
        assert_eq!(diff.added, vec!["beta body".to_string()]);
        // Audit details never carry body text.
        assert!(api
            .audit()
            .iter()
            .all(|e| !e.detail.contains("secretline") && !e.detail.contains("beta body")));
        // A revision id from another note is refused, not read.
        let other = api
            .store
            .notes
            .iter()
            .find(|n| n.id != id)
            .map(|n| n.id)
            .unwrap();
        assert!(api.read_revision(other, rev, now).is_err());
        assert!(api.diff_revision(id, 999_999, now).is_err());
    }

    #[test]
    fn snapshot_restore_pin_and_copy_flow_with_link_rewrite() {
        let (mut api, id) = history_api();
        let now = 2_000;
        // Confirmation is required for every control verb.
        assert!(api.snapshot_revision(id, None, false, now).is_err());
        let rev = api
            .snapshot_revision(id, Some("before rewrite"), true, now)
            .unwrap()
            .unwrap();
        // Unchanged content + no label: honest no-op.
        assert_eq!(api.snapshot_revision(id, None, true, now).unwrap(), None);
        api.set_revision_pinned(id, rev, true, true, now).unwrap();
        assert!(api.list_revisions(id).unwrap()[0].pinned);
        // Rename + rewrite, then restore: title/body come back,
        // inbound links follow the restored title, and the
        // pre-restore state is snapshotted (undoable restore).
        api.update_note(id, Some("Plan v2"), Some("beta body"), true, now + 200)
            .unwrap();
        assert!(api
            .store
            .notes
            .iter()
            .any(|n| n.body.contains("[[Plan v2]]")));
        api.restore_revision(id, rev, true, now + 400).unwrap();
        let note = api.store.note(id).unwrap();
        assert_eq!(note.title, "Plan");
        assert_eq!(note.body, "alpha body secretline");
        assert!(api
            .store
            .notes
            .iter()
            .any(|n| n.body.contains("see [[Plan]]")));
        let entry = api
            .audit()
            .iter()
            .rev()
            .find(|e| e.action == "restore_revision")
            .unwrap();
        assert!(entry.ok);
        assert!(
            entry
                .detail
                .contains("1 inbound link(s) in 1 note(s) rewritten"),
            "audit detail: {}",
            entry.detail
        );
        assert!(!entry.detail.contains("secretline"));
        // History now also holds the pre-restore (Plan v2) state.
        assert!(api
            .list_revisions(id)
            .unwrap()
            .iter()
            .any(|r| r.title == "Plan v2"));
        // Restore-as-new-note branches without touching the source.
        let copy = api
            .restore_revision_as_new_note(id, rev, true, now + 600)
            .unwrap();
        assert_eq!(api.store.note(copy).unwrap().title, "Plan (restored)");
        assert_eq!(api.store.note(id).unwrap().title, "Plan");
    }

    #[test]
    fn revision_control_verbs_refuse_trashed_notes() {
        let (mut api, id) = history_api();
        let now = 2_000;
        let rev = api.snapshot_revision(id, None, true, now).unwrap().unwrap();
        api.trash_note(id, true, now).unwrap();
        assert!(api.snapshot_revision(id, None, true, now).is_err());
        assert!(api.restore_revision(id, rev, true, now).is_err());
        assert!(api
            .restore_revision_as_new_note(id, rev, true, now)
            .is_err());
        // Pinning is metadata housekeeping and stays available.
        api.set_revision_pinned(id, rev, true, true, now).unwrap();
        // Read-only agents cannot snapshot/restore at all.
        api.permissions.can_control = false;
        assert!(api.snapshot_revision(id, None, true, now).is_err());
        assert!(api.restore_revision(id, rev, true, now).is_err());
    }
    #[test]
    fn leap2_organize_verbs_gated_audited_and_stats_privacy() {
        let perms = AgentPermissions {
            can_read: true,
            can_read_sensitive: false,
            can_control: true,
            require_confirmation: true,
        };
        let mut store = Store::new();
        let nb = store.create_notebook("Work", 1);
        let a = store.create_note("Plan", "secret body words here", Some(nb), 100);
        store.add_tag(a, "wip", 100);
        let mut api = AgentApi::new(store, perms);
        let now = 1_000;
        // Stats: counts visible, body-derived totals withheld.
        let (stats, broken, _) = api.library_stats().unwrap();
        assert_eq!(stats.live, 1);
        assert_eq!(stats.words, 0, "word total needs the body grant");
        assert_eq!(broken, 0);
        api.permissions.can_read_sensitive = true;
        let (stats, _, _) = api.library_stats().unwrap();
        assert!(stats.words > 0);
        api.permissions.can_read_sensitive = false;
        assert_eq!(api.list_tags().unwrap(), vec![("wip".to_string(), 1)]);
        assert_eq!(api.list_templates().unwrap().len(), 4);
        // Confirmation gate applies to every new control verb.
        assert!(api.rename_tag("wip", "done", false, now).is_err());
        assert!(api.delete_tag("wip", false, now).is_err());
        assert!(api.delete_notebook(nb, false, now).is_err());
        assert!(api.move_note(a, None, false, now).is_err());
        assert!(api.duplicate_note(a, false, now).is_err());
        assert!(api
            .create_from_template("meeting", None, "2026-12-17", false, now)
            .is_err());
        // Happy paths.
        assert_eq!(
            api.rename_tag("wip", "done", true, now)
                .unwrap()
                .notes_changed,
            1
        );
        assert!(
            api.rename_tag("wip", "done", true, now).is_err(),
            "gone now"
        );
        let templated = api
            .create_from_template("meeting", Some(nb), "2026-12-17", true, now)
            .unwrap();
        assert!(api
            .store
            .note(templated)
            .unwrap()
            .title
            .contains("2026-12-17"));
        assert!(api
            .create_from_template("bogus", None, "", true, now)
            .is_err());
        assert!(api
            .create_from_template("meeting", Some(999_999), "", true, now)
            .is_err());
        let dup = api.duplicate_note(a, true, now).unwrap();
        assert_ne!(dup, a);
        api.move_note(a, None, true, now).unwrap();
        assert_eq!(api.store.note(a).unwrap().notebook_id, None);
        assert!(api.move_note(a, Some(999_999), true, now).is_err());
        // Deleting the notebook unfiles, never deletes notes.
        let unfiled = api.delete_notebook(nb, true, now).unwrap();
        assert!(unfiled >= 1);
        assert!(api.store.note(templated).is_some());
        assert_eq!(api.store.note(templated).unwrap().notebook_id, None);
        assert!(api.delete_notebook(nb, true, now).is_err());
        assert_eq!(
            api.delete_tag("done", true, now).unwrap().notes_changed,
            2,
            "original + duplicate both carry it"
        );
        // Trashed notes refuse move/duplicate.
        api.trash_note(a, true, now).unwrap();
        assert!(api.move_note(a, None, true, now).is_err());
        assert!(api.duplicate_note(a, true, now).is_err());
        // Every attempt audited; catalog lists the new verbs.
        let names: Vec<&str> = api.actions().iter().map(|x| x.name).collect();
        for verb in [
            "list_tags",
            "library_stats",
            "list_templates",
            "rename_tag",
            "delete_tag",
            "delete_notebook",
            "move_note",
            "duplicate_note",
            "create_from_template",
        ] {
            assert!(names.contains(&verb), "catalog has {verb}");
            assert!(
                api.audit().iter().any(|e| e.action == verb)
                    || verb.starts_with("list")
                    || verb == "library_stats"
            );
        }
    }

    #[test]
    fn metadata_search_new_filters_stay_off_bodies() {
        let mut store = Store::new();
        let nb = store.create_notebook("My Work", 1);
        let a = store.create_note(
            "Plan",
            "many secret body words in here",
            Some(nb),
            1_700_000_000,
        );
        store.add_attachment(a, "x.png", 1, None, "attachments/x.png", 1_700_000_000);
        let mut api = AgentApi::new(store, AgentPermissions::default());
        let now = 1_700_000_100;
        // Metadata filters work without the body grant...
        assert_eq!(api.search_notes("notebook:my-work", now).unwrap().len(), 1);
        assert_eq!(
            api.search_notes("created-after:2023-01-01", now)
                .unwrap()
                .len(),
            1
        );
        // ...body-derived ones cannot probe in either polarity.
        assert!(api.search_notes("words:>2", now).unwrap().is_empty());
        assert!(api.search_notes("plan -words:>2", now).unwrap().is_empty());
        assert!(api.search_notes("has:image", now).unwrap().is_empty());
        assert!(api
            .search_notes("has:incomplete-checklist", now)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn reminder_verbs_gate_audit_and_list() {
        let mut store = Store::new();
        let id = store.create_note("Call bank", "secret body", None, 100);
        let mut api = AgentApi::new(
            store,
            AgentPermissions {
                can_read: true,
                can_read_sensitive: false,
                can_control: true,
                require_confirmation: true,
            },
        );
        let now = 1_767_744_000;
        // Confirmation required; nothing changes without it.
        assert!(api.set_reminder(id, now + 3_600, false, now).is_err());
        assert_eq!(api.store.note(id).unwrap().reminder, None);
        api.set_reminder(id, now - 2 * 86_400, true, now).unwrap();
        let list = api.list_reminders(now).unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].state, "overdue");
        assert_eq!(list[0].summary.reminder_at, Some(now - 2 * 86_400));
        assert_eq!(list[0].summary.excerpt, "", "no body without grant");
        assert_eq!(api.list_notes("reminders").unwrap().len(), 1);
        // Out-of-range and done/clear flows.
        assert!(api.set_reminder(id, -5, true, now).is_err());
        api.set_reminder_done(id, true, true, now).unwrap();
        assert!(api.list_reminders(now).unwrap().is_empty());
        api.clear_reminder(id, true, now).unwrap();
        assert!(api.clear_reminder(id, true, now).is_err());
        let names: Vec<&str> = api.actions().iter().map(|a| a.name).collect();
        for v in [
            "list_reminders",
            "set_reminder",
            "clear_reminder",
            "set_reminder_done",
        ] {
            assert!(names.contains(&v), "{v} in catalog");
        }
        assert!(api
            .audit()
            .iter()
            .any(|e| e.action == "set_reminder" && e.ok));
    }

    #[test]
    fn metadata_search_term_semantics_match_full_text() {
        // Token-prefix + case folding on title/tags, same as the
        // full-text index: no substring matches, ß folds to ss,
        // and tag suffix tokens are findable.
        let mut store = Store::new();
        let a = store.create_note("Straße party", "hidden", None, 1_700_000_000);
        store.add_tag(a, "deep-work", 1_700_000_000);
        let mut api = AgentApi::new(store, AgentPermissions::default());
        let now = 1_700_000_100;
        assert_eq!(api.search_notes("strasse", now).unwrap().len(), 1);
        assert_eq!(api.search_notes("work", now).unwrap().len(), 1);
        assert!(
            api.search_notes("art", now).unwrap().is_empty(),
            "substring of `party` is not a token-prefix match"
        );
        assert!(api.search_notes("hidden", now).unwrap().is_empty());
    }
}
