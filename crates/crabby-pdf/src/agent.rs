//! Semantic agent API: a UI-free facade over an open document
//! for agents and automation, following the suite pattern
//! (crabby-paint / crabby-clipboard): explicit permissions,
//! confirmation for destructive/file-writing control actions,
//! and an audit entry for every control attempt and text read.
//!
//! Privacy/safety shape:
//! - Default is read-only metadata (title/pages/outline).
//!   Extracted page text and search snippets are document
//!   content, so they need the separate `can_read_text` grant
//!   and every such read is audited (query length only, never
//!   the query or the text itself).
//! - The PDF file itself is never written. The only file write
//!   is the annotation sidecar, only to the path the host
//!   configured at construction (the agent cannot choose an
//!   arbitrary output path), behind control + confirmation.
//! - Annotation note text never appears in audit details.
//!
//! Library facade only, not a network service / MCP endpoint;
//! see README. A future MCP transport must authenticate the
//! caller and map tools onto these methods, not bypass them.

use std::path::PathBuf;

use crate::annotations::{
    backup_corrupt_sidecar, sidecar_path, AnnotationStore, HighlightColor, PageRect,
};
use crate::document::Document;
use crate::pages::{organize_pages, PageEntry, PagePlan, PlanSummary, MAX_PLAN_PAGES};

/// Audit entries retained. Every control/text attempt logs,
/// so an agent spamming refused calls must not grow memory
/// without bound; oldest entries drop and the drop count is
/// reported via [`AgentApi::audit_dropped`] so the loss is
/// visible, never silent.
pub const MAX_AUDIT_ENTRIES: usize = 4096;
use crate::scan::{DocumentProperties, LinkTarget};
use crate::search::{find_all_capped, SearchHit, SearchOptions};
use crate::view::ViewState;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct AgentPermissions {
    pub can_read: bool,
    /// Read extracted page text / search snippets. Separate
    /// from can_read; every such read is audited.
    pub can_read_text: bool,
    pub can_control: bool,
    pub require_confirmation: bool,
}

impl Default for AgentPermissions {
    fn default() -> Self {
        Self {
            can_read: true,
            can_read_text: false,
            can_control: false,
            require_confirmation: true,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct AuditEntry {
    pub at_unix: i64,
    pub action: String,
    pub detail: String,
    pub ok: bool,
    pub undo_note: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ActionInfo {
    pub name: &'static str,
    pub description: &'static str,
    pub allowed: bool,
    pub requires_confirmation: bool,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct DocumentInfo {
    pub title: String,
    pub author: Option<String>,
    pub page_count: usize,
    pub current_page: usize,
    pub summary: String,
    pub searchable_pages: usize,
    pub annotation_count: usize,
    /// Display label of the current page (`/PageLabels`).
    pub current_page_label: String,
    pub link_count: usize,
}

#[derive(Clone, Debug, PartialEq)]
pub struct AttachmentInfo {
    pub name: String,
    pub description: Option<String>,
    pub mime: Option<String>,
    pub size: usize,
    pub error: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct LinkInfo {
    pub index: usize,
    pub page: usize,
    pub page_label: String,
    pub label: String,
    pub target: LinkTarget,
    /// True only for internal page destinations the agent
    /// may follow; external/action targets are report-only.
    pub followable: bool,
}

/// One page's metadata for `list_pages` (no content).
#[derive(Clone, Debug, PartialEq)]
pub struct PageInfo {
    pub page: usize,
    pub label: String,
    pub width: f32,
    pub height: f32,
}

pub struct AgentApi {
    pub document: Document,
    pub view: ViewState,
    pub annotations: AnnotationStore,
    /// Host-configured sidecar path; `None` = annotations stay
    /// in memory and `save_annotations` is refused.
    sidecar: Option<PathBuf>,
    /// Host reports the sidecar failed to load: saving must
    /// back the unreadable file up first, never clobber it
    /// (same protection as the GUI Ctrl+S path).
    sidecar_load_failed: bool,
    /// Host-configured page-organizer source bytes + output
    /// path; both `None` = `organize_pages` is refused. The
    /// agent never chooses either: source is the document the
    /// host opened, output is the one copy path the host
    /// named (same shape as the annotation sidecar).
    organized_source: Option<Vec<u8>>,
    organized_path: Option<PathBuf>,
    pub permissions: AgentPermissions,
    audit: Vec<AuditEntry>,
    audit_dropped: usize,
}

impl AgentApi {
    pub fn new(
        document: Document,
        annotations: AnnotationStore,
        sidecar: Option<PathBuf>,
        permissions: AgentPermissions,
    ) -> Self {
        let view = ViewState::new(document.page_count());
        Self {
            document,
            view,
            annotations,
            sidecar,
            sidecar_load_failed: false,
            organized_source: None,
            organized_path: None,
            permissions,
            audit: Vec::new(),
            audit_dropped: 0,
        }
    }

    /// Host: the annotation store came from a sidecar that
    /// failed to load (store started empty), or the host is
    /// acknowledging an unreadable sidecar that
    /// `save_annotations` refused to overwrite. The next
    /// `save_annotations` preserves the unreadable file as
    /// `.corrupt-<unix>` before writing, or refuses. Hosts
    /// that never call this are still protected: the save
    /// probes the existing sidecar itself and refuses an
    /// unreadable one untouched.
    pub fn set_sidecar_load_failed(&mut self, failed: bool) {
        self.sidecar_load_failed = failed;
    }

    /// Host: enable `organize_pages` with the opened
    /// document's source bytes and the single output path the
    /// organized copy may be written to.
    pub fn set_organized_output(&mut self, source: Vec<u8>, path: PathBuf) {
        self.organized_source = Some(source);
        self.organized_path = Some(path);
    }

    /// Audit entries dropped past [`MAX_AUDIT_ENTRIES`].
    pub fn audit_dropped(&self) -> usize {
        self.audit_dropped
    }

    fn log(&mut self, now: i64, action: &str, detail: String, ok: bool, undo: &str) {
        // Sanitize detail like the media agent: details can
        // carry host paths and document-controlled error
        // strings, so control chars must not inject audit
        // lines and length is capped.
        let detail: String = detail
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .take(200)
            .collect();
        if self.audit.len() >= MAX_AUDIT_ENTRIES {
            self.audit.remove(0);
            self.audit_dropped += 1;
        }
        self.audit.push(AuditEntry {
            at_unix: now,
            action: action.to_string(),
            detail,
            ok,
            undo_note: undo.to_string(),
        });
    }

    pub fn info(&self) -> Result<DocumentInfo, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the document".into());
        }
        Ok(DocumentInfo {
            title: self.document.title.clone(),
            author: self.document.author.clone(),
            page_count: self.document.page_count(),
            current_page: self.view.page,
            summary: self.document.summary(),
            searchable_pages: self.document.searchable_pages(),
            annotation_count: self.annotations.items.len(),
            current_page_label: self.document.page_label(self.view.page),
            link_count: self.document.links().len(),
        })
    }

    /// Search extracted text. Needs `can_read_text`; audited
    /// with hit count and query length, never the query text.
    pub fn search(&mut self, query: &str, now: i64) -> Result<Vec<SearchHit>, String> {
        Ok(self.search_capped(query, now)?.0)
    }

    /// [`Self::search`] plus whether hits were truncated
    /// (by the search cap or the 200-hit return cap), so a
    /// caller need not present a prefix as every match.
    pub fn search_capped(
        &mut self,
        query: &str,
        now: i64,
    ) -> Result<(Vec<SearchHit>, bool), String> {
        if !self.permissions.can_read_text {
            self.log(
                now,
                "search",
                "refused: can_read_text not granted".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: document text needs can_read_text".into());
        }
        if query.is_empty() || query.chars().count() > 200 {
            self.log(
                now,
                "search",
                "refused: bad query length".into(),
                false,
                "no state changed",
            );
            return Err("query must be 1..=200 chars".into());
        }
        let (mut hits, truncated) =
            find_all_capped(self.document.page_texts(), query, SearchOptions::default());
        let total = hits.len();
        let truncated = truncated || total > 200;
        hits.truncate(200);
        self.log(
            now,
            "search",
            format!(
                "query {} chars, {total}{} hits ({} returned)",
                query.chars().count(),
                if truncated { "+" } else { "" },
                hits.len()
            ),
            true,
            "document text was disclosed to the agent",
        );
        Ok((hits, truncated))
    }

    /// One page of extracted text, capped. Needs
    /// `can_read_text`; audited.
    pub fn page_text(&mut self, page: usize, now: i64) -> Result<String, String> {
        Ok(self.page_text_capped(page, now)?.0)
    }

    /// [`Self::page_text`] plus whether the 20,000-char cap
    /// cut the page, so a prefix is not presented as the
    /// whole page.
    pub fn page_text_capped(&mut self, page: usize, now: i64) -> Result<(String, bool), String> {
        if !self.permissions.can_read_text {
            self.log(
                now,
                "page_text",
                "refused: can_read_text not granted".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: document text needs can_read_text".into());
        }
        if page >= self.document.page_count() {
            self.log(
                now,
                "page_text",
                format!("page {page} out of range"),
                false,
                "no state changed",
            );
            return Err(format!("page {page} out of range"));
        }
        let full = self.document.page_text(page);
        let truncated = full.chars().count() > 20_000;
        let text: String = full.chars().take(20_000).collect();
        self.log(
            now,
            "page_text",
            format!("page {page}, {} chars", text.chars().count()),
            true,
            "document text was disclosed to the agent",
        );
        Ok((text, truncated))
    }

    /// Validate a split range spec (`"1-3, 5"`) against this
    /// document and return the page groups (zero-based) a
    /// split would produce. Plan only; writing split files
    /// stays with the host/CLI, like organize output paths.
    pub fn split_plan(&mut self, ranges: &str, now: i64) -> Result<Vec<Vec<usize>>, String> {
        if !self.permissions.can_read {
            self.log(
                now,
                "split_plan",
                "refused: can_read not granted".into(),
                false,
                "read-only plan; nothing written",
            );
            return Err("permission denied: agent may not read".into());
        }
        let groups = match crate::merge::parse_page_groups(ranges, self.document.page_count()) {
            Ok(groups) => groups,
            Err(e) => {
                self.log(
                    now,
                    "split_plan",
                    format!("refused: {e}"),
                    false,
                    "read-only plan; nothing written",
                );
                return Err(e.to_string());
            }
        };
        self.log(
            now,
            "split_plan",
            format!("{} output group(s)", groups.len()),
            true,
            "read-only plan; nothing written",
        );
        Ok(groups)
    }

    pub fn actions(&self) -> Vec<ActionInfo> {
        let read_reason = if self.permissions.can_read {
            "allowed".to_string()
        } else {
            "permission denied: agent may not read".to_string()
        };
        let control_reason = if !self.permissions.can_control {
            "permission denied: agent has read-only access".to_string()
        } else if self.permissions.require_confirmation {
            "allowed with explicit confirmation".to_string()
        } else {
            "allowed".to_string()
        };
        let mk = |name, description, allowed, confirmation, reason: String| ActionInfo {
            name,
            description,
            allowed,
            requires_confirmation: confirmation,
            reason,
        };
        vec![
            mk(
                "info",
                "Title/pages/annotation count",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "search",
                "Search extracted text (audited)",
                self.permissions.can_read_text,
                false,
                if self.permissions.can_read_text {
                    "allowed, audited".into()
                } else {
                    "permission denied: needs can_read_text".into()
                },
            ),
            mk(
                "page_text",
                "Read one page of extracted text (audited)",
                self.permissions.can_read_text,
                false,
                if self.permissions.can_read_text {
                    "allowed, audited".into()
                } else {
                    "permission denied: needs can_read_text".into()
                },
            ),
            mk(
                "goto_page",
                "Navigate the view",
                self.permissions.can_control,
                false,
                control_reason.clone(),
            ),
            mk(
                "add_note",
                "Add a sticky note annotation",
                self.permissions.can_control,
                false,
                control_reason.clone(),
            ),
            mk(
                "add_highlight",
                "Add a highlight annotation",
                self.permissions.can_control,
                false,
                control_reason.clone(),
            ),
            mk(
                "properties",
                "Document properties (Info/XMP metadata)",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "list_links",
                "Link annotations and targets (metadata)",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "follow_link",
                "Follow an internal link (external never opened)",
                self.permissions.can_control,
                false,
                control_reason.clone(),
            ),
            mk(
                "goto_label",
                "Navigate by printed page label",
                self.permissions.can_control,
                false,
                control_reason.clone(),
            ),
            mk(
                "remove_annotation",
                "Delete an annotation",
                self.permissions.can_control,
                self.permissions.require_confirmation,
                control_reason.clone(),
            ),
            mk(
                "clear_annotations",
                "Delete all annotations",
                self.permissions.can_control,
                self.permissions.require_confirmation,
                control_reason.clone(),
            ),
            mk(
                "list_attachments",
                "Embedded-file names/sizes (metadata)",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "extract_attachment",
                "Read one embedded file's bytes (audited)",
                self.permissions.can_read_text,
                false,
                if self.permissions.can_read_text {
                    "allowed, audited".into()
                } else {
                    "permission denied: needs can_read_text".into()
                },
            ),
            mk(
                "list_pages",
                "Page labels and sizes (metadata)",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "split_plan",
                "Validate split ranges, return page groups (plan only)",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "organize_pages",
                "Write a reorganized copy (reorder/delete/duplicate/rotate/blank) to the host-configured path",
                self.permissions.can_control && self.organized_path.is_some(),
                self.permissions.require_confirmation,
                if self.organized_path.is_none() {
                    "no organized-copy output configured by host".into()
                } else {
                    control_reason.clone()
                },
            ),
            mk(
                "save_annotations",
                "Write the annotation sidecar file",
                self.permissions.can_control && self.sidecar.is_some(),
                self.permissions.require_confirmation,
                if self.sidecar.is_none() {
                    "no sidecar configured by host".into()
                } else {
                    control_reason
                },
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

    fn gate_control(&mut self, action: &str, now: i64) -> Result<(), String> {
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
        Ok(())
    }

    pub fn goto_page(&mut self, page: usize, now: i64) -> Result<(), String> {
        self.gate_control("goto_page", now)?;
        if page < self.document.page_count() {
            self.view.goto(page);
            self.log(
                now,
                "goto_page",
                format!("page {page}"),
                true,
                "navigate back to undo",
            );
            Ok(())
        } else {
            self.log(
                now,
                "goto_page",
                format!("page {page} out of range"),
                false,
                "no state changed",
            );
            Err(format!("page {page} out of range"))
        }
    }

    /// Add a note. Audit records page + length, never the text.
    pub fn add_note(&mut self, page: usize, text: &str, now: i64) -> Result<u64, String> {
        self.gate_control("add_note", now)?;
        if page >= self.document.page_count() {
            self.log(
                now,
                "add_note",
                format!("page {page} out of range"),
                false,
                "no state changed",
            );
            return Err(format!("page {page} out of range"));
        }
        if text.is_empty() || text.chars().count() > 4_000 {
            self.log(
                now,
                "add_note",
                "refused: bad note length".into(),
                false,
                "no state changed",
            );
            return Err("note must be 1..=4000 chars".into());
        }
        if self.annotations.is_full() {
            self.log(
                now,
                "add_note",
                "refused: annotation store full".into(),
                false,
                "no state changed",
            );
            return Err("annotation store is full".into());
        }
        let id = self
            .annotations
            .add_note(page, (36.0, 36.0), text.to_string(), now.max(0) as u64);
        if id == 0 {
            // Store refused (id space exhausted by a planted
            // sidecar): id 0 is not an annotation.
            self.log(
                now,
                "add_note",
                "refused: annotation store full".into(),
                false,
                "no state changed",
            );
            return Err("annotation store is full".into());
        }
        self.log(
            now,
            "add_note",
            format!(
                "annotation {id} on page {page}, {} chars",
                text.chars().count()
            ),
            true,
            "remove_annotation to undo",
        );
        Ok(id)
    }

    pub fn add_highlight(&mut self, page: usize, rect: PageRect, now: i64) -> Result<u64, String> {
        self.gate_control("add_highlight", now)?;
        if page >= self.document.page_count() {
            self.log(
                now,
                "add_highlight",
                format!("page {page} out of range"),
                false,
                "no state changed",
            );
            return Err(format!("page {page} out of range"));
        }
        // Positive area and intersecting the page: a
        // zero-area or wholly off-page highlight is an
        // annotation nothing can ever show.
        let intersects_page = match self.document.page_size(page) {
            Some((pw, ph)) if pw.is_finite() && ph.is_finite() && pw > 0.0 && ph > 0.0 => {
                rect.x < pw && rect.y < ph && rect.x + rect.w > 0.0 && rect.y + rect.h > 0.0
            }
            _ => false,
        };
        if ![rect.x, rect.y, rect.w, rect.h]
            .iter()
            .all(|v| v.is_finite() && v.abs() <= 100_000.0)
            || rect.w <= 0.0
            || rect.h <= 0.0
            || !intersects_page
        {
            self.log(
                now,
                "add_highlight",
                "refused: bad rect".into(),
                false,
                "no state changed",
            );
            return Err("highlight rect must be finite, non-negative and in page space".into());
        }
        if self.annotations.is_full() {
            self.log(
                now,
                "add_highlight",
                "refused: annotation store full".into(),
                false,
                "no state changed",
            );
            return Err("annotation store is full".into());
        }
        let id = self.annotations.add_highlight(
            page,
            vec![rect],
            HighlightColor::Yellow,
            None,
            now.max(0) as u64,
        );
        if id == 0 {
            self.log(
                now,
                "add_highlight",
                "refused: annotation store full".into(),
                false,
                "no state changed",
            );
            return Err("annotation store is full".into());
        }
        self.log(
            now,
            "add_highlight",
            format!("annotation {id} on page {page}"),
            true,
            "remove_annotation to undo",
        );
        Ok(id)
    }

    pub fn remove_annotation(&mut self, id: u64, confirmed: bool, now: i64) -> Result<(), String> {
        self.gate("remove_annotation", confirmed, now)?;
        if self.annotations.remove(id) {
            self.log(
                now,
                "remove_annotation",
                format!("annotation {id}"),
                true,
                "annotation cannot be restored unless the sidecar was saved earlier",
            );
            Ok(())
        } else {
            self.log(
                now,
                "remove_annotation",
                format!("no annotation {id}"),
                false,
                "no state changed",
            );
            Err(format!("no annotation with id {id}"))
        }
    }

    pub fn clear_annotations(&mut self, confirmed: bool, now: i64) -> Result<usize, String> {
        self.gate("clear_annotations", confirmed, now)?;
        let n = self.annotations.items.len();
        self.annotations.items.clear();
        self.log(
            now,
            "clear_annotations",
            format!("removed {n}"),
            true,
            "annotations cannot be restored unless the sidecar was saved earlier",
        );
        Ok(n)
    }

    /// Write the sidecar to the host-configured path only.
    /// The PDF itself is never modified.
    ///
    /// Corrupt-sidecar no-clobber does not rely on the host
    /// remembering [`set_sidecar_load_failed`](Self::set_sidecar_load_failed):
    /// unless the host already acknowledged a load failure
    /// (in which case the unreadable file is backed up first,
    /// as in the GUI), the existing sidecar is probed here.
    /// An unreadable existing sidecar is preserved untouched
    /// and the save is refused with the reason; a missing
    /// sidecar is created without clobbering anything that
    /// appeared in the meantime; a valid sidecar is replaced.
    pub fn save_annotations(&mut self, confirmed: bool, now: i64) -> Result<PathBuf, String> {
        self.gate("save_annotations", confirmed, now)?;
        let Some(sidecar) = self.sidecar.clone() else {
            self.log(
                now,
                "save_annotations",
                "refused: no sidecar configured".into(),
                false,
                "no file written",
            );
            return Err("no annotation sidecar configured by host".into());
        };
        let mut backup_note = String::new();
        let mut create_only = false;
        if self.sidecar_load_failed {
            match backup_corrupt_sidecar(&sidecar, now.max(0) as u64) {
                Ok(Some(backup)) => {
                    backup_note = format!("; unreadable sidecar preserved as {}", backup.display());
                }
                Ok(None) => {
                    backup_note = "; unreadable sidecar had already been removed".into();
                }
                Err(e) => {
                    self.log(
                        now,
                        "save_annotations",
                        format!("refused: corrupt-sidecar backup failed: {e}"),
                        false,
                        "no file written; unreadable sidecar untouched",
                    );
                    return Err(format!(
                        "cannot preserve unreadable sidecar {}: {e}; nothing saved",
                        sidecar.display()
                    ));
                }
            }
        } else {
            match AnnotationStore::load_if_present(&sidecar) {
                Ok(Some(_)) => {}
                Ok(None) => create_only = true,
                Err(e) => {
                    self.log(
                        now,
                        "save_annotations",
                        format!("refused: existing sidecar unreadable: {e}"),
                        false,
                        "no file written; unreadable sidecar untouched",
                    );
                    return Err(format!(
                        "existing annotation sidecar {} is unreadable ({e}); \
                         refusing to overwrite it — move or repair it, or have \
                         the host acknowledge it via set_sidecar_load_failed(true) \
                         so it is preserved as .corrupt-<time> before saving; \
                         nothing saved",
                        sidecar.display()
                    ));
                }
            }
        }
        let save_result = if create_only {
            self.annotations.save_new(&sidecar, &self.document.title)
        } else {
            self.annotations.save(&sidecar, &self.document.title)
        };
        match save_result {
            Ok(()) => {
                self.sidecar_load_failed = false;
                self.log(
                    now,
                    "save_annotations",
                    format!("wrote {}{backup_note}", sidecar.display()),
                    true,
                    "delete the sidecar to undo; PDF was not modified",
                );
                Ok(sidecar)
            }
            Err(e) => {
                self.log(
                    now,
                    "save_annotations",
                    format!("{}: {e}", sidecar.display()),
                    false,
                    "no file written",
                );
                Err(format!("cannot write {}: {e}", sidecar.display()))
            }
        }
    }

    /// Embedded-file metadata (names, sizes, types).
    /// Metadata only: no bytes leave through this call.
    pub fn list_attachments(&self) -> Result<Vec<AttachmentInfo>, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the document".into());
        }
        Ok(self
            .document
            .embedded_files()
            .iter()
            .map(|f| AttachmentInfo {
                name: f.name.clone(),
                description: f.description.clone(),
                mime: f.mime.clone(),
                size: f.data.len(),
                error: f.error.clone(),
            })
            .collect())
    }

    /// One embedded file's decoded bytes. Content
    /// disclosure, so it needs `can_read_text` and is
    /// audited (index + byte count, never the name or
    /// contents). No file is written; the caller decides
    /// what to do with the bytes.
    pub fn extract_attachment(&mut self, index: usize, now: i64) -> Result<Vec<u8>, String> {
        if !self.permissions.can_read_text {
            self.log(
                now,
                "extract_attachment",
                "refused: needs can_read_text".into(),
                false,
                "no bytes disclosed",
            );
            return Err("permission denied: needs can_read_text".into());
        }
        let Some(file) = self.document.embedded_files().get(index) else {
            self.log(
                now,
                "extract_attachment",
                format!("index {index} out of range"),
                false,
                "no bytes disclosed",
            );
            return Err(format!("attachment {index} out of range"));
        };
        if let Some(error) = &file.error {
            let error = error.clone();
            self.log(
                now,
                "extract_attachment",
                format!("index {index}: {error}"),
                false,
                "no bytes disclosed",
            );
            return Err(error);
        }
        let data = file.data.clone();
        self.log(
            now,
            "extract_attachment",
            format!("index {index}, {} bytes", data.len()),
            true,
            "bytes disclosed to caller; nothing written",
        );
        Ok(data)
    }

    /// Document properties (metadata, not content).
    pub fn properties(&self) -> Result<DocumentProperties, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the document".into());
        }
        Ok(self.document.properties().clone())
    }

    /// Link annotations with targets. Metadata only; URI
    /// targets are reported, never opened.
    pub fn list_links(&self) -> Result<Vec<LinkInfo>, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the document".into());
        }
        let labels = self.document.page_labels();
        Ok(self
            .document
            .links()
            .iter()
            .enumerate()
            .map(|(index, link)| LinkInfo {
                index,
                page: link.page,
                page_label: labels.get(link.page).cloned().unwrap_or_default(),
                label: link.label(&labels),
                followable: matches!(&link.target, LinkTarget::Page(p) if *p < self.document.page_count()),
                target: link.target.clone(),
            })
            .collect())
    }

    /// Follow a link by index. Internal destinations move
    /// the view; URI/remote/action/unresolved targets are
    /// refused and audited — the agent facade never opens
    /// external targets or executes document actions.
    pub fn follow_link(&mut self, index: usize, now: i64) -> Result<usize, String> {
        self.gate_control("follow_link", now)?;
        let Some(link) = self.document.links().get(index) else {
            self.log(
                now,
                "follow_link",
                format!("index {index} out of range"),
                false,
                "no state changed",
            );
            return Err(format!("link {index} out of range"));
        };
        match &link.target {
            LinkTarget::Page(page) => {
                let page = *page;
                // The target comes from the document: verify
                // it is in range and that the view actually
                // landed there (goto clamps), instead of
                // reporting a navigation that did not happen.
                if page >= self.document.page_count() {
                    self.log(
                        now,
                        "follow_link",
                        format!("refused: link {index} target page {page} out of range"),
                        false,
                        "no state changed",
                    );
                    return Err(format!("link {index} target page {page} out of range"));
                }
                self.view.goto(page);
                if self.view.page != page {
                    self.log(
                        now,
                        "follow_link",
                        format!("refused: link {index} to page {page} did not land"),
                        false,
                        "no state changed",
                    );
                    return Err(format!("link {index} to page {page} did not land"));
                }
                self.log(
                    now,
                    "follow_link",
                    format!("link {index} to page {page}"),
                    true,
                    "navigate back to undo",
                );
                Ok(page)
            }
            other => {
                let kind = match other {
                    LinkTarget::Uri(_) => "URI",
                    LinkTarget::Remote { .. } => "remote-document",
                    LinkTarget::Action(_) => "document-action",
                    LinkTarget::NamedUnresolved(_) => "unresolved named",
                    LinkTarget::Unresolved(_) => "unresolved",
                    LinkTarget::Page(_) => unreachable!(),
                };
                self.log(
                    now,
                    "follow_link",
                    format!("refused: link {index} is a {kind} target"),
                    false,
                    "no state changed; external targets are never opened by the agent",
                );
                Err(format!("link {index} is a {kind} target; not followed"))
            }
        }
    }

    /// Navigate by printed page label ("iii", "A-3").
    pub fn goto_label(&mut self, label: &str, now: i64) -> Result<usize, String> {
        self.gate_control("goto_label", now)?;
        if label.chars().count() > 128 {
            self.log(
                now,
                "goto_label",
                "refused: label too long".into(),
                false,
                "no state changed",
            );
            return Err("page label too long".into());
        }
        match self.document.page_for_label(label) {
            Some(page) => {
                self.view.goto(page);
                if self.view.page != page {
                    self.log(
                        now,
                        "goto_label",
                        format!("refused: page {page} did not land"),
                        false,
                        "no state changed",
                    );
                    return Err(format!("page {page} did not land"));
                }
                self.log(
                    now,
                    "goto_label",
                    format!("page {page}"),
                    true,
                    "navigate back to undo",
                );
                Ok(page)
            }
            None => {
                self.log(
                    now,
                    "goto_label",
                    "unknown label".into(),
                    false,
                    "no state changed",
                );
                Err(format!("no page labelled {label:?}"))
            }
        }
    }

    /// Page labels + sizes. Metadata only, no content.
    pub fn list_pages(&self) -> Result<Vec<PageInfo>, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the document".into());
        }
        Ok((0..self.document.page_count())
            .map(|page| {
                let (width, height) = self.document.page_size(page).unwrap_or((0.0, 0.0));
                PageInfo {
                    page,
                    label: self.document.page_label(page),
                    width,
                    height,
                }
            })
            .collect())
    }

    /// Write a reorganized copy to the host-configured output
    /// path. `order` is the output sequence of zero-based
    /// source pages (repeats duplicate, omissions delete,
    /// `-1` inserts a blank page sized like the current page);
    /// `rotations` optionally parallels `order` with clockwise
    /// degree deltas. Confirmation-gated and audited by counts
    /// only. The original document is never modified; when
    /// annotations exist their remapped sidecar is written
    /// next to the copy. Returns (path, summary, warnings).
    pub fn organize_pages(
        &mut self,
        order: &[i64],
        rotations: &[i32],
        confirmed: bool,
        now: i64,
    ) -> Result<(PathBuf, PlanSummary, Vec<String>), String> {
        self.gate("organize_pages", confirmed, now)?;
        let (Some(source), Some(path)) = (&self.organized_source, &self.organized_path) else {
            self.log(
                now,
                "organize_pages",
                "refused: no organized-copy output configured".into(),
                false,
                "no file written",
            );
            return Err("no organized-copy output configured by host".into());
        };
        let (source, path) = (source.clone(), path.clone());
        if !rotations.is_empty() && rotations.len() != order.len() {
            self.log(
                now,
                "organize_pages",
                "refused: rotations must parallel order".into(),
                false,
                "no file written",
            );
            return Err("rotations must be empty or parallel to order".into());
        }
        if order.len() > MAX_PLAN_PAGES {
            self.log(
                now,
                "organize_pages",
                "refused: plan too large".into(),
                false,
                "no file written",
            );
            return Err(format!("page plan exceeds {MAX_PLAN_PAGES} entries"));
        }
        let (blank_w, blank_h) = self
            .document
            .page_size(self.view.page)
            .unwrap_or((612.0, 792.0));
        let mut entries = Vec::with_capacity(order.len());
        for (i, item) in order.iter().enumerate() {
            let rotate = rotations.get(i).copied().unwrap_or(0);
            if *item == -1 {
                entries.push(PageEntry::Blank {
                    width: blank_w,
                    height: blank_h,
                    rotate,
                });
            } else if *item >= 0 {
                entries.push(PageEntry::Source {
                    page: *item as usize,
                    rotate_delta: rotate,
                });
            } else {
                self.log(
                    now,
                    "organize_pages",
                    format!("refused: bad order entry {item}"),
                    false,
                    "no file written",
                );
                return Err(format!(
                    "order entry {item} is invalid (page index or -1 for blank)"
                ));
            }
        }
        let plan = PagePlan { entries };
        if plan.is_identity(self.document.page_count()) {
            self.log(
                now,
                "organize_pages",
                "refused: plan is unchanged".into(),
                false,
                "no file written",
            );
            return Err("page plan is unchanged; nothing to write".into());
        }
        let outcome = organize_pages(&source, &plan).map_err(|e| {
            self.log(
                now,
                "organize_pages",
                format!("refused: {e}"),
                false,
                "no file written",
            );
            e.to_string()
        })?;
        crate::atomic_write(&path, &outcome.bytes).map_err(|e| {
            self.log(
                now,
                "organize_pages",
                format!("write failed: {e}"),
                false,
                "no file written",
            );
            format!("cannot write {}: {e}", path.display())
        })?;
        let mut warnings = outcome.warnings;
        if !self.annotations.items.is_empty() {
            let (remapped, dropped) = plan.remap_annotations(&self.annotations);
            let sidecar = sidecar_path(&path);
            // Same no-clobber rule as save_annotations: an
            // unreadable sidecar already sitting at the copy's
            // path is preserved and reported, never silently
            // replaced by the remapped store.
            let save_result = match AnnotationStore::load_if_present(&sidecar) {
                Ok(Some(_)) => remapped.save(&sidecar, &self.document.title),
                Ok(None) => remapped.save_new(&sidecar, &self.document.title),
                Err(e) => Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!(
                        "existing sidecar {} is unreadable ({e}) and was preserved untouched",
                        sidecar.display()
                    ),
                )),
            };
            match save_result {
                Ok(()) => warnings.push(format!(
                    "annotation sidecar remapped to {} ({dropped} on removed pages dropped)",
                    sidecar.display()
                )),
                Err(e) => warnings.push(format!(
                    "organized copy written but annotation sidecar failed: {e}"
                )),
            }
        }
        let s = outcome.summary;
        self.log(
            now,
            "organize_pages",
            format!(
                "wrote {} ({} pages: {} kept, {} removed, {} duplicates, {} blanks, {} rotated)",
                path.display(),
                s.output_pages,
                s.kept,
                s.removed,
                s.duplicates,
                s.blanks,
                s.rotated
            ),
            true,
            "delete the organized copy to undo; original was not modified",
        );
        Ok((path, s, warnings))
    }

    pub fn audit(&self) -> &[AuditEntry] {
        &self.audit
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_needs_separate_grant_and_is_audited() {
        let mut api = AgentApi::new(
            Document::sample(),
            AnnotationStore::new(),
            None,
            AgentPermissions::default(),
        );
        assert_eq!(api.info().unwrap().page_count, 3);
        assert!(api.search("crabby", 100).is_err());
        assert!(api.page_text(0, 101).is_err());
        assert!(api.add_note(0, "hi", 102).is_err());
        assert_eq!(api.audit().len(), 3);
        assert!(api.audit().iter().all(|e| !e.ok));
    }

    #[test]
    fn control_flow_and_sidecar_save() {
        let dir =
            std::env::temp_dir().join(format!("crabby-pdf-agent-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let sidecar = dir.join("doc.pdf.crabby.json");
        let perms = AgentPermissions {
            can_read: true,
            can_read_text: true,
            can_control: true,
            require_confirmation: true,
        };
        let mut api = AgentApi::new(
            Document::sample(),
            AnnotationStore::new(),
            Some(sidecar.clone()),
            perms,
        );
        let _ = api.search("the", 200).unwrap();
        assert!(api.audit().last().unwrap().detail.contains("hits"));
        let id = api.add_note(0, "secret note text", 201).unwrap();
        // Note text never lands in the audit trail.
        assert!(!api.audit().last().unwrap().detail.contains("secret"));
        assert!(api.save_annotations(false, 202).is_err());
        api.save_annotations(true, 203).unwrap();
        assert!(sidecar.exists());
        assert!(api.remove_annotation(id, false, 204).is_err());
        api.remove_annotation(id, true, 205).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn attachments_metadata_free_bytes_gated() {
        let doc = Document::open_bytes(&crate::sample::attachments_sample_pdf()).unwrap();
        let mut api = AgentApi::new(
            doc,
            AnnotationStore::new(),
            None,
            AgentPermissions::default(),
        );
        let listed = api.list_attachments().unwrap();
        assert_eq!(listed.len(), 3);
        assert!(listed.iter().all(|a| a.error.is_none() && a.size > 0));
        // Bytes are content: refused without can_read_text.
        assert!(api.extract_attachment(0, 100).is_err());
        api.permissions.can_read_text = true;
        let bytes = api.extract_attachment(0, 101).unwrap();
        assert!(!bytes.is_empty());
        assert!(api.extract_attachment(99, 102).is_err());
        assert_eq!(api.audit().len(), 3);
        // Audit never carries names or contents.
        assert!(api
            .audit()
            .iter()
            .all(|e| !e.detail.contains("notes") && !e.detail.contains("crabs")));
    }
    #[test]
    fn links_properties_and_label_navigation() {
        let doc = Document::open_bytes(&crate::sample::links_sample_pdf()).unwrap();
        let mut api = AgentApi::new(
            doc,
            AnnotationStore::new(),
            None,
            AgentPermissions {
                can_read: true,
                can_read_text: false,
                can_control: true,
                require_confirmation: true,
            },
        );
        let names: Vec<&str> = api.actions().iter().map(|a| a.name).collect();
        for verb in [
            "add_highlight",
            "properties",
            "list_links",
            "follow_link",
            "goto_label",
        ] {
            assert!(names.contains(&verb), "missing {verb} in {names:?}");
        }
        assert_eq!(api.info().unwrap().current_page_label, "i");
        assert_eq!(api.info().unwrap().link_count, 5);
        assert_eq!(
            api.properties().unwrap().subject.as_deref(),
            Some("Page labels, links and properties")
        );
        let links = api.list_links().unwrap();
        assert!(links[0].followable && !links[1].followable);
        assert_eq!(api.follow_link(0, 100).unwrap(), 2);
        assert_eq!(api.view.page, 2);
        // URI / script / unresolved are refused, audited.
        assert!(api.follow_link(1, 101).is_err());
        assert!(api.follow_link(3, 102).is_err());
        assert!(api.follow_link(99, 103).is_err());
        assert_eq!(api.goto_label("ii", 104).unwrap(), 1);
        assert!(api.goto_label("zzz", 105).is_err());
    }

    #[test]
    fn organize_pages_gated_host_configured_and_audited() {
        let dir =
            std::env::temp_dir().join(format!("crabby-pdf-agent-organize-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let out = dir.join("sample.organized.pdf");
        let perms = AgentPermissions {
            can_read: true,
            can_read_text: false,
            can_control: true,
            require_confirmation: true,
        };
        let mut api = AgentApi::new(Document::sample(), AnnotationStore::new(), None, perms);
        let names: Vec<&str> = api.actions().iter().map(|a| a.name).collect();
        assert!(names.contains(&"list_pages") && names.contains(&"organize_pages"));
        let pages = api.list_pages().unwrap();
        assert_eq!(pages.len(), 3);
        assert_eq!(pages[0].label, "1");
        // Not host-configured yet: refused even confirmed.
        assert!(api.organize_pages(&[2, 0], &[], true, 600).is_err());
        api.set_organized_output(crate::sample::sample_pdf(), out.clone());
        // Confirmation still required.
        assert!(api.organize_pages(&[2, 0], &[], false, 601).is_err());
        // Identity and bad entries refused, nothing written.
        assert!(api.organize_pages(&[0, 1, 2], &[], true, 602).is_err());
        assert!(api.organize_pages(&[-2], &[], true, 603).is_err());
        assert!(!out.exists());
        api.add_note(0, "keep me", 604).unwrap();
        let (path, summary, warnings) = api
            .organize_pages(&[2, -1, 0], &[0, 0, 90], true, 605)
            .unwrap();
        assert_eq!(path, out);
        assert_eq!(summary.output_pages, 3);
        assert_eq!(summary.blanks, 1);
        assert_eq!(summary.rotated, 1);
        let doc = Document::open_path(&out).unwrap();
        assert_eq!(doc.page_count(), 3);
        // Remapped sidecar: note followed page 1 to position 3.
        assert!(warnings.iter().any(|w| w.contains("sidecar remapped")));
        let store = AnnotationStore::load(&sidecar_path(&out)).unwrap();
        assert_eq!(store.items.len(), 1);
        assert_eq!(store.items[0].page, 2);
        assert!(api.audit().last().unwrap().ok);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn save_annotations_preserves_corrupt_sidecar() {
        let dir =
            std::env::temp_dir().join(format!("crabby-pdf-agent-corrupt-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sidecar = dir.join("doc.pdf.crabby.json");
        let corrupt: &[u8] = b"{corrupt sidecar, do not lose me";
        std::fs::write(&sidecar, corrupt).unwrap();
        let mut api = AgentApi::new(
            Document::sample(),
            AnnotationStore::new(),
            Some(sidecar.clone()),
            AgentPermissions {
                can_read: true,
                can_read_text: false,
                can_control: true,
                require_confirmation: false,
            },
        );
        api.set_sidecar_load_failed(true);
        api.add_note(0, "fresh note", 500).unwrap();
        api.save_annotations(true, 501).unwrap();
        let backup = dir.join("doc.pdf.crabby.json.corrupt-501");
        assert_eq!(
            std::fs::read(&backup).unwrap(),
            corrupt,
            "corrupt sidecar preserved byte-identical"
        );
        assert_ne!(std::fs::read(&sidecar).unwrap(), corrupt);
        assert!(api.audit().last().unwrap().detail.contains("preserved"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn agent_with_sidecar(sidecar: PathBuf) -> AgentApi {
        AgentApi::new(
            Document::sample(),
            AnnotationStore::new(),
            Some(sidecar),
            AgentPermissions {
                can_read: true,
                can_read_text: false,
                can_control: true,
                require_confirmation: false,
            },
        )
    }

    #[test]
    fn save_annotations_without_host_flag_refuses_corrupt_sidecar() {
        // The owed gap: the host supplied a store + sidecar
        // path but never reported a load failure. The save
        // itself must probe and refuse, not clobber.
        let dir = std::env::temp_dir().join(format!(
            "crabby-pdf-agent-corrupt-unflagged-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        for (name, corrupt) in [
            ("broken.json", &b"{corrupt sidecar, do not lose me"[..]),
            // Valid JSON that is not a sidecar is just as
            // clobberable if read as an empty store.
            ("foreign.json", &b"{\"annotations\":\"nope\"}"[..]),
            (
                "future.json",
                &b"{\"app\":\"crabby-pdf\",\"version\":2,\"annotations\":[]}"[..],
            ),
            // Missing body and non-UTF-8 bytes are corrupt,
            // not an empty store waiting to be replaced.
            ("empty.json", &b""[..]),
            ("binary.json", &b"\xff\xfe\x00not utf-8"[..]),
            // Entry-level damage inside an otherwise valid
            // sidecar envelope: a lenient load would skip
            // the entry and the save would destroy it.
            (
                "bad-entry.json",
                &b"{\"app\":\"crabby-pdf\",\"version\":1,\"annotations\":[\
                   {\"id\":1,\"page\":0,\"kind\":\"future-kind\"}]}"[..],
            ),
        ] {
            let sidecar = dir.join(name);
            std::fs::write(&sidecar, corrupt).unwrap();
            let mut api = agent_with_sidecar(sidecar.clone());
            api.add_note(0, "fresh note", 700).unwrap();
            let err = api.save_annotations(true, 701).unwrap_err();
            assert!(err.contains("unreadable"), "{name}: {err}");
            assert!(err.contains("refusing to overwrite"), "{name}: {err}");
            assert_eq!(
                std::fs::read(&sidecar).unwrap(),
                corrupt,
                "{name}: corrupt sidecar preserved byte-identical"
            );
            assert!(!api.audit().last().unwrap().ok, "{name}: refusal audited");
            // No backup was made behind the host's back either.
            assert!(
                !dir.join(format!("{name}.corrupt-701")).exists(),
                "{name}: no silent backup"
            );
        }
        // Recovery path: the host acknowledges the unreadable
        // file, and the retry backs it up before saving.
        let sidecar = dir.join("broken.json");
        let mut api = agent_with_sidecar(sidecar.clone());
        api.add_note(0, "fresh note", 702).unwrap();
        assert!(api.save_annotations(true, 703).is_err());
        api.set_sidecar_load_failed(true);
        api.save_annotations(true, 704).unwrap();
        assert_eq!(
            std::fs::read(dir.join("broken.json.corrupt-704")).unwrap(),
            b"{corrupt sidecar, do not lose me"
        );
        assert_eq!(AnnotationStore::load(&sidecar).unwrap().items.len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn save_annotations_valid_sidecar_saves_and_missing_creates() {
        let dir = std::env::temp_dir().join(format!(
            "crabby-pdf-agent-sidecar-ok-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // Missing sidecar: created.
        let sidecar = dir.join("doc.pdf.crabby.json");
        let mut api = agent_with_sidecar(sidecar.clone());
        api.add_note(0, "first", 800).unwrap();
        api.save_annotations(true, 801).unwrap();
        assert_eq!(AnnotationStore::load(&sidecar).unwrap().items.len(), 1);
        // Valid existing sidecar: replaced by the host store,
        // no corrupt backup, no refusal.
        let mut api = agent_with_sidecar(sidecar.clone());
        api.add_note(1, "second", 802).unwrap();
        api.add_note(1, "third", 803).unwrap();
        api.save_annotations(true, 804).unwrap();
        let loaded = AnnotationStore::load(&sidecar).unwrap();
        assert_eq!(loaded.items.len(), 2);
        let backups: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".corrupt-"))
            .collect();
        assert!(backups.is_empty(), "valid sidecar needs no backup");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn save_annotations_refuses_dangling_symlink_sidecar() {
        let dir =
            std::env::temp_dir().join(format!("crabby-pdf-agent-dangling-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sidecar = dir.join("doc.pdf.crabby.json");
        let target = dir.join("gone.json");
        std::os::unix::fs::symlink(&target, &sidecar).unwrap();
        let mut api = agent_with_sidecar(sidecar.clone());
        api.add_note(0, "fresh note", 850).unwrap();
        // Unflagged: the probe reports the dangling link as
        // unreadable (not absent), so no create is attempted.
        let err = api.save_annotations(true, 851).unwrap_err();
        assert!(err.contains("dangling symlink"), "{err}");
        assert!(err.contains("refusing to overwrite"), "{err}");
        assert_eq!(std::fs::read_link(&sidecar).unwrap(), target);
        // Even after the host acknowledges the load failure,
        // there are no bytes to back up: the save still
        // refuses instead of renaming over the link.
        api.set_sidecar_load_failed(true);
        let err = api.save_annotations(true, 852).unwrap_err();
        assert!(err.contains("dangling symlink"), "{err}");
        assert_eq!(std::fs::read_link(&sidecar).unwrap(), target);
        assert!(!target.exists());
        assert!(!api.audit().last().unwrap().ok, "refusal audited");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn organize_pages_preserves_corrupt_destination_sidecar() {
        let dir = std::env::temp_dir().join(format!(
            "crabby-pdf-agent-organize-corrupt-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let out = dir.join("sample.organized.pdf");
        let sidecar = sidecar_path(&out);
        let corrupt: &[u8] = b"{someone else's unreadable notes";
        std::fs::write(&sidecar, corrupt).unwrap();
        let mut api = AgentApi::new(
            Document::sample(),
            AnnotationStore::new(),
            None,
            AgentPermissions {
                can_read: true,
                can_read_text: false,
                can_control: true,
                require_confirmation: false,
            },
        );
        api.set_organized_output(crate::sample::sample_pdf(), out.clone());
        api.add_note(0, "keep me", 900).unwrap();
        let (_, _, warnings) = api.organize_pages(&[2, 0], &[], true, 901).unwrap();
        assert!(out.exists(), "organized copy still written");
        assert_eq!(
            std::fs::read(&sidecar).unwrap(),
            corrupt,
            "corrupt destination sidecar preserved byte-identical"
        );
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("unreadable") && w.contains("preserved untouched")),
            "{warnings:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn audit_log_is_bounded_with_visible_drops() {
        let mut api = AgentApi::new(
            Document::sample(),
            AnnotationStore::new(),
            None,
            AgentPermissions::default(),
        );
        for i in 0..(MAX_AUDIT_ENTRIES + 50) {
            let _ = api.goto_page(0, i as i64);
        }
        assert_eq!(api.audit().len(), MAX_AUDIT_ENTRIES);
        assert_eq!(api.audit_dropped(), 50);
        // Bad highlight rect refused and audited.
        let mut api = AgentApi::new(
            Document::sample(),
            AnnotationStore::new(),
            None,
            AgentPermissions {
                can_control: true,
                ..AgentPermissions::default()
            },
        );
        assert!(api
            .add_highlight(0, PageRect::new(f32::NAN, 0.0, 10.0, 10.0), 0)
            .is_err());
        assert!(api
            .add_highlight(0, PageRect::new(0.0, 0.0, 10.0, 10.0), 0)
            .is_ok());
    }
}

#[cfg(test)]
mod proof19_tests {
    use super::*;

    fn control_api() -> AgentApi {
        AgentApi::new(
            Document::open_bytes(&crate::sample::links_sample_pdf()).unwrap(),
            AnnotationStore::new(),
            None,
            AgentPermissions {
                can_read: true,
                can_read_text: true,
                can_control: true,
                require_confirmation: true,
            },
        )
    }

    #[test]
    fn proof19_follow_link_verifies_landing_page() {
        let mut api = control_api();
        // Hostile/forged view state: the link target (page 2)
        // is outside the view's page count, so goto clamps.
        // Claiming Ok(2) would be a false-ready navigation.
        api.view.set_page_count(1);
        assert!(
            api.follow_link(0, 1).is_err(),
            "clamped navigation claimed success"
        );
        assert!(!api.audit().last().unwrap().ok);
    }

    #[test]
    fn proof19_split_plan_failures_are_audited() {
        let mut api = control_api();
        assert!(api.split_plan("not-a-range", 1).is_err());
        assert_eq!(api.audit().len(), 1, "split_plan parse failure not audited");
        assert!(!api.audit()[0].ok);
        api.permissions.can_read = false;
        assert!(api.split_plan("1", 2).is_err());
        assert_eq!(
            api.audit().len(),
            2,
            "split_plan permission refusal not audited"
        );
        assert!(!api.audit()[1].ok);
    }

    #[test]
    fn proof19_highlight_zero_and_offpage_rect_refused() {
        let mut api = control_api();
        assert!(
            api.add_highlight(0, PageRect::new(10.0, 10.0, 0.0, 10.0), 1)
                .is_err(),
            "zero-width highlight accepted"
        );
        assert!(
            api.add_highlight(0, PageRect::new(100_000.0, 100_000.0, 10.0, 10.0), 2)
                .is_err(),
            "off-page highlight accepted"
        );
        assert!(api.annotations.items.is_empty());
        assert!(api.audit().iter().all(|e| !e.ok));
    }

    #[test]
    fn proof19_audit_detail_sanitized_and_capped() {
        let dir =
            std::env::temp_dir().join(format!("crabby-pdf-agent-proof19-{}", std::process::id()));
        let sub = dir.join("a".repeat(100));
        let _ = std::fs::create_dir_all(&sub);
        // A newline in a filename is Unix-only (Windows refuses
        // the name outright); there the long path alone proves
        // the cap, and no control char can reach the detail.
        #[cfg(unix)]
        let sidecar = sub.join(format!("evil\nname-{}.crabby.json", "x".repeat(100)));
        #[cfg(not(unix))]
        let sidecar = sub.join(format!("evil-name-{}.crabby.json", "x".repeat(100)));
        let mut api = AgentApi::new(
            Document::sample(),
            AnnotationStore::new(),
            Some(sidecar),
            AgentPermissions {
                can_read: true,
                can_read_text: false,
                can_control: true,
                require_confirmation: true,
            },
        );
        api.save_annotations(true, 1).unwrap();
        let detail = &api.audit().last().unwrap().detail;
        assert!(
            !detail.contains('\n'),
            "audit detail carries control chars: {detail:?}"
        );
        assert!(
            detail.chars().count() <= 200,
            "audit detail uncapped: {}",
            detail.len()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod proof19_capped_tests {
    use super::*;

    #[test]
    fn proof19_capped_reads_report_truncation_flag() {
        let mut api = AgentApi::new(
            Document::sample(),
            AnnotationStore::new(),
            None,
            AgentPermissions {
                can_read: true,
                can_read_text: true,
                can_control: false,
                require_confirmation: true,
            },
        );
        let (hits, truncated) = api.search_capped("crabby", 1).unwrap();
        assert!(!hits.is_empty() && !truncated);
        let (text, truncated) = api.page_text_capped(0, 2).unwrap();
        assert!(!text.is_empty() && !truncated);
    }
}
