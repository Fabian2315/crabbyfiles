//! Semantic agent API: a UI-free facade over editor tabs and
//! documents for agents and automation, following the suite
//! pattern (crabby-clock / crabby-clipboard / crabby-notes):
//! explicit permissions, confirmation for state-changing
//! control actions, and an audit entry for every control
//! attempt and every sensitive read, allowed or refused.
//!
//! Privacy: document bodies are the sensitive surface. Tab
//! metadata (title, language, dirty state, line/word counts,
//! caret position) needs only `can_read`; reading text, reading
//! lines and searching inside documents need the separate
//! default-off `can_read_body` grant, so search cannot be used
//! as an oracle for contents. Every body read/search is
//! audited with counts only — audit details never carry
//! document text, search queries or replacement text, which may
//! themselves be secrets.
//!
//! Editing (`can_control`) changes the in-memory document and
//! is undoable through the editor's own undo; it does not
//! touch the filesystem. `replace_all` additionally needs
//! `can_read_body`: its match count would otherwise be a
//! content oracle that bypasses the search gate. Agent edits
//! drop any multi-cursor set (extra cursors would otherwise
//! keep stale offsets into the changed text). Writing to
//! disk needs the separate default-off `can_save` grant plus
//! explicit confirmation on
//! every call, and save-as refuses to overwrite an existing
//! file other than the document's own path. Opening a file
//! reads the filesystem, so it needs `can_control` +
//! `can_read_body` and always confirms. Closing a dirty tab
//! always confirms and needs an explicit discard flag.
//! `format_document` is a conservative whitespace formatter
//! (trailing-whitespace trim, blank-line collapse, final
//! newline) applied as one undoable in-memory edit;
//! `rename_file` renames a file-backed tab's file within its
//! own directory only (basename, never overwrites, needs
//! `can_save` + confirmation). There is no delete/run verb.
//!
//! Library facade only, not a network service or MCP endpoint.

use crate::a11y::{a11y_summary, audit_accessibility, A11yReport};
use crate::annotations::{
    annotation_summary, scan_annotations, AnnotationOptions, AnnotationReport,
};
use crate::bidi::{bidi_report, BidiReport};
use crate::brackets::{diagnose as diagnose_brackets, BracketDiagnosis, DiagnoseOptions};
use crate::breadcrumbs::{breadcrumb_trail, Crumb};
use crate::colors::{color_summary, scan_colors, ColorScan, ColorScanOptions};
use crate::column::ColumnSelection;
use crate::completion::{completion_report, CompletionReport};
use crate::conflicts::{conflict_report, ConflictReport};
use crate::diff::{diff_texts, DiffStats};
use crate::emmet::{expand as expand_emmet, Expansion};
use crate::encoding_audit::{audit_text, TextEncodingAudit};
use crate::folding::{compute_folds, fold_report, FoldReport};
use crate::fuzzy::fuzzy_rank;
use crate::grammar::{check_grammar, GrammarOptions, GrammarReport};
use crate::guides::{indent_guides, whitespace_marks, LineGuides, WhitespaceMark, WhitespaceMode};
use crate::heading_ops::{generate_toc, heading_report, HeadingReport, TocOptions};
use crate::keymap::{plan_keymap, KeymapPlan};
use crate::largefile::{index_stats, IndexStats, LargeFilePolicy};
use crate::leap15::{
    multi_search, normalization_report, width_report, word_segment_report, AcOptions, AcReport,
    NormalizationReport, WidthReport, WordSegReport,
};
use crate::leap16::{
    code_metrics, find_clones, parse_gitignore, CloneOptions, CloneReport, CodeMetrics, IgnoreAudit,
};
use crate::links::{audit_links, link_summary, LinkReport};
use crate::macros::{expand_macro, MacroLibrary, PlaybackPlan};
use crate::merge3::{merge3, MergeOptions, MergeOutcome};
use crate::multi_plan::{plan_template, EditPlan, TemplateOptions};
use crate::patch::{apply_patch, parse_patch, ApplyOptions};
use crate::phonetic::{rank_suggestions, Suggestion};
use crate::prose::{lint_style, StyleOptions, StyleReport};
use crate::quickfix::{parse_output as parse_quickfix_output, ParseReport as QuickfixParseReport};
use crate::references::{find_references, rename_preview, ReferenceReport, RenamePreview};
use crate::regex_nfa::{search_report as regex_search_report, RegexReport};
use crate::rope::{Rope, RopeStats};
use crate::save::write_atomic;
use crate::semantic_tokens::{report as semantic_token_report, TokenReport as SemanticTokenReport};
use crate::sorting::SortMode;
use crate::spell::{check_text, Dictionary, SpellReport};
use crate::structured::{check_structured, sniff_structured, StructuredKind, StructuredReport};
use crate::syntax_tree::{parse as parse_syntax_tree, TreeStats as SyntaxTreeStats};
use crate::table::{detect_delimiter, parse_table, TableReport};
use crate::table_ops::{infer_schema, ColumnSchema};
use crate::textobjects::{expand_selection, text_object, Scope, TextObjectKind};
use crate::tsquery::{query_report as ts_query_report, QueryReport};
use crate::unicode_audit::{audit_unicode, UnicodeAudit};
use crate::{Document, Editor, Language};
use std::path::{Path, PathBuf};

/// Cap on matches returned by one search.
pub const MAX_MATCHES: usize = 200;
/// Cap on lines returned by one body read.
pub const MAX_LINES: usize = 500;
/// Cap on bytes inserted by one edit.
pub const MAX_INSERT_BYTES: usize = 100 * 1024;
/// Cap on file size `open_path` will load.
pub const MAX_OPEN_BYTES: u64 = 10 * 1024 * 1024;
/// Cap on retained audit entries; oldest are dropped and
/// counted by `audit_dropped` so refusal spam cannot grow
/// memory without bound or silently erase the trail's head.
pub const MAX_AUDIT_ENTRIES: usize = 1024;
/// Cap on tabs the agent may create/open. A host-built editor
/// may already hold more; the agent just cannot add to it.
pub const MAX_TABS: usize = 128;
/// Cap on search/replace query size.
pub const MAX_QUERY_BYTES: usize = 4096;
/// Cap on document size for agent reads and edit growth.
/// Host-opened documents may exceed it; agent body reads and
/// growing edits then refuse instead of cloning/expanding
/// without bound (shrinking edits still work).
pub const MAX_DOCUMENT_BYTES: usize = 16 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct AgentPermissions {
    /// Tab metadata: titles, language, dirty, counts, caret.
    pub can_read: bool,
    /// Document text, lines and in-document search. Separate
    /// from `can_read` on purpose; every body read is audited.
    pub can_read_body: bool,
    /// Edit in memory, tab management, undo/redo.
    pub can_control: bool,
    /// Write documents to disk. Separate from `can_control`;
    /// always requires explicit confirmation.
    pub can_save: bool,
    pub require_confirmation: bool,
}

impl Default for AgentPermissions {
    fn default() -> Self {
        Self {
            can_read: true,
            can_read_body: false,
            can_control: false,
            can_save: false,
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

/// Tab metadata. No body text, no excerpt.
#[derive(Clone, Debug, PartialEq)]
pub struct TabSummary {
    pub index: usize,
    pub active: bool,
    pub title: String,
    /// Full path for file-backed tabs, `None` for untitled.
    pub path: Option<String>,
    pub language: &'static str,
    pub dirty: bool,
    pub line_count: usize,
    pub word_count: usize,
    pub char_count: usize,
    /// 0-based caret line/column (chars).
    pub caret_line: usize,
    pub caret_col: usize,
    pub has_selection: bool,
}

/// Counts/flags-only health snapshot for the readonly
/// `health` verb: no titles, paths, language or content, so
/// it is safe for readonly callers (unlike `list_tabs`,
/// whose titles/paths/counts are metadata-grant only).
#[derive(Clone, Debug, PartialEq)]
pub struct Health {
    pub tabs_total: usize,
    pub tabs_dirty: usize,
    pub tabs_file_backed: usize,
    pub tabs_untitled: usize,
    pub can_read: bool,
    pub can_read_body: bool,
    pub can_control: bool,
    pub can_save: bool,
    pub require_confirmation: bool,
    pub audit_entries: usize,
    pub audit_dropped: usize,
}

#[derive(Clone, Debug, PartialEq)]
pub struct SearchMatch {
    pub tab: usize,
    /// 0-based line/column (chars) of the match start.
    pub line: usize,
    pub col: usize,
    /// The matched line, truncated; body text, only returned
    /// under `can_read_body`.
    pub line_text: String,
}

pub struct AgentApi {
    pub editor: Editor,
    pub permissions: AgentPermissions,
    audit: Vec<AuditEntry>,
    audit_dropped: usize,
}

impl AgentApi {
    pub fn new(editor: Editor, permissions: AgentPermissions) -> Self {
        Self {
            editor,
            permissions,
            audit: Vec::new(),
            audit_dropped: 0,
        }
    }

    pub fn audit(&self) -> &[AuditEntry] {
        &self.audit
    }

    /// Entries dropped from the head of the audit trail to
    /// keep it within `MAX_AUDIT_ENTRIES`.
    pub fn audit_dropped(&self) -> usize {
        self.audit_dropped
    }

    fn log(&mut self, now: i64, action: &str, detail: String, ok: bool, undo: &str) {
        if self.audit.len() >= MAX_AUDIT_ENTRIES {
            self.audit.remove(0);
            self.audit_dropped = self.audit_dropped.saturating_add(1);
        }
        self.audit.push(AuditEntry {
            at_unix: now,
            action: action.to_string(),
            // Backstop bound: details are counts/titles only,
            // but a hostile file name must not bloat an entry.
            detail: detail.chars().take(256).collect(),
            ok,
            undo_note: undo.to_string(),
        });
    }

    fn read_gate(&self) -> Result<(), String> {
        if self.permissions.can_read {
            Ok(())
        } else {
            Err("permission denied: agent may not read editor state".into())
        }
    }

    /// read_gate for &mut verbs: a permission denial is
    /// audited like every other refusal (proof23 batch 2:
    /// these verbs logged successes and content refusals
    /// but left no trail on denial). The &self readers
    /// (health/list_tabs) cannot log and keep read_gate.
    fn read_gate_audited(&mut self, action: &str, now: i64) -> Result<(), String> {
        if self.permissions.can_read {
            Ok(())
        } else {
            self.log(
                now,
                action,
                "refused: permission denied (can_read)".into(),
                false,
                "no state changed",
            );
            Err("permission denied: agent may not read editor state".into())
        }
    }

    fn summary(&self, index: usize, doc: &Document) -> TabSummary {
        let (caret_line, caret_col) = doc.line_col(doc.cursor);
        TabSummary {
            index,
            active: index == self.editor.active,
            title: doc.title(),
            path: doc.path.as_ref().map(|p| p.display().to_string()),
            language: doc.language().name(),
            dirty: doc.dirty,
            line_count: doc.line_count(),
            word_count: doc.word_count(),
            char_count: doc.text.chars().count(),
            caret_line,
            caret_col,
            has_selection: doc.has_selection(),
        }
    }

    /// Readonly health: tab/grant/audit counts and flags
    /// only — never titles, paths or document content.
    pub fn health(&self) -> Result<Health, String> {
        self.read_gate()?;
        let tabs = &self.editor.tabs;
        Ok(Health {
            tabs_total: tabs.len(),
            tabs_dirty: tabs.iter().filter(|d| d.dirty).count(),
            tabs_file_backed: tabs.iter().filter(|d| d.path.is_some()).count(),
            tabs_untitled: tabs.iter().filter(|d| d.path.is_none()).count(),
            can_read: self.permissions.can_read,
            can_read_body: self.permissions.can_read_body,
            can_control: self.permissions.can_control,
            can_save: self.permissions.can_save,
            require_confirmation: self.permissions.require_confirmation,
            audit_entries: self.audit.len(),
            audit_dropped: self.audit_dropped,
        })
    }

    pub fn list_tabs(&self) -> Result<Vec<TabSummary>, String> {
        self.read_gate()?;
        Ok(self
            .editor
            .tabs
            .iter()
            .enumerate()
            .map(|(i, d)| self.summary(i, d))
            .collect())
    }

    fn body_gate(&mut self, action: &str, tab: usize, now: i64) -> Result<(), String> {
        if self.permissions.can_read_body {
            Ok(())
        } else {
            self.log(
                now,
                action,
                format!("refused body access on tab {tab}: no body permission"),
                false,
                "no state changed",
            );
            Err("permission denied: agent may not read document bodies".into())
        }
    }

    fn doc_or_err(&mut self, action: &str, tab: usize, now: i64) -> Result<(), String> {
        if tab < self.editor.tabs.len() {
            Ok(())
        } else {
            self.log(
                now,
                action,
                format!("no tab {tab}"),
                false,
                "no state changed",
            );
            Err(format!("no tab with index {tab}"))
        }
    }

    /// Read a whole document body. Sensitive: audited, counts
    /// only in the audit detail.
    pub fn read_document(&mut self, tab: usize, now: i64) -> Result<String, String> {
        self.body_gate("read_document", tab, now)?;
        self.doc_or_err("read_document", tab, now)?;
        if self.editor.tabs[tab].text.len() > MAX_DOCUMENT_BYTES {
            self.log(
                now,
                "read_document",
                format!("refused body read of tab {tab}: document too large"),
                false,
                "no state changed",
            );
            return Err(format!(
                "document too large for agent read (max {MAX_DOCUMENT_BYTES} bytes); use read_lines"
            ));
        }
        let doc = &self.editor.tabs[tab];
        let (title, words, chars) = (
            audit_title(&doc.title()),
            doc.word_count(),
            doc.text.chars().count(),
        );
        let text = doc.text.clone();
        self.log(
            now,
            "read_document",
            format!("read body of tab {tab} {title:?} ({words} words, {chars} chars)"),
            true,
            "read-only",
        );
        Ok(text)
    }

    /// Read up to `count` lines starting at 0-based `start`.
    pub fn read_lines(
        &mut self,
        tab: usize,
        start: usize,
        count: usize,
        now: i64,
    ) -> Result<Vec<String>, String> {
        self.body_gate("read_lines", tab, now)?;
        if count == 0 {
            self.log(
                now,
                "read_lines",
                format!("refused line read on tab {tab}: count is zero"),
                false,
                "no state changed",
            );
            return Err("count must be at least 1".into());
        }
        self.doc_or_err("read_lines", tab, now)?;
        let doc = &self.editor.tabs[tab];
        let title = audit_title(&doc.title());
        // Bound the clone: 500 lines of a hostile document can
        // still be one enormous line each. One forward pass:
        // line_count/line_range/line_text each rescanned from
        // byte 0 per line, quadratic near the end of a big doc.
        let wanted: Vec<&str> = doc
            .text
            .split('\n')
            .skip(start)
            .take(count.min(MAX_LINES))
            .collect();
        let total_bytes: usize = wanted.iter().map(|l| l.len()).sum();
        if total_bytes > MAX_DOCUMENT_BYTES {
            self.log(
                now,
                "read_lines",
                format!("refused line read on tab {tab}: lines too large"),
                false,
                "no state changed",
            );
            return Err(format!(
                "requested lines too large for agent read (max {MAX_DOCUMENT_BYTES} bytes)"
            ));
        }
        let lines: Vec<String> = wanted.iter().map(|l| l.to_string()).collect();
        self.log(
            now,
            "read_lines",
            format!(
                "read {} lines from tab {tab} {title:?} at line {start}",
                lines.len()
            ),
            true,
            "read-only",
        );
        Ok(lines)
    }

    /// Search one tab (`Some`) or all tabs (`None`). Needs the
    /// body grant; the query is never written to the audit.
    /// Scanning stops as soon as `MAX_MATCHES` matches are
    /// collected, so a one-character query over a huge document
    /// does not materialise every match first.
    pub fn search(
        &mut self,
        tab: Option<usize>,
        query: &str,
        case_sensitive: bool,
        whole_word: bool,
        now: i64,
    ) -> Result<Vec<SearchMatch>, String> {
        self.body_gate("search", tab.unwrap_or(usize::MAX), now)?;
        if query.is_empty() || query.len() > MAX_QUERY_BYTES {
            self.log(
                now,
                "search",
                "refused empty or oversized search query".into(),
                false,
                "no state changed",
            );
            return Err(if query.is_empty() {
                "search query is empty".into()
            } else {
                format!("search query too large (max {MAX_QUERY_BYTES} bytes)")
            });
        }
        if let Some(t) = tab {
            self.doc_or_err("search", t, now)?;
        }
        let tabs: Vec<usize> = match tab {
            Some(t) => vec![t],
            None => (0..self.editor.tabs.len()).collect(),
        };
        let mut out: Vec<SearchMatch> = Vec::new();
        let mut capped = false;
        for t in tabs {
            if capped {
                break;
            }
            let doc = &self.editor.tabs[t];
            // Collect one past the cap so the audit can say the
            // result was truncated rather than exact.
            let mut starts: Vec<usize> = Vec::new();
            for_each_match(
                &doc.text,
                query,
                case_sensitive,
                whole_word,
                &mut |start, _| {
                    starts.push(start);
                    starts.len() <= MAX_MATCHES - out.len()
                },
            );
            // Starts ascend: resolve line/col/line-text in one
            // forward walk instead of line_col + line_text
            // rescanning from byte 0 per match.
            let (mut cursor, mut line, mut line_start, mut col) = (0usize, 0usize, 0usize, 0usize);
            for start in starts {
                if out.len() >= MAX_MATCHES {
                    capped = true;
                    break;
                }
                let segment = &doc.text[cursor..start];
                if let Some(rel) = segment.rfind('\n') {
                    line += segment.bytes().filter(|&b| b == b'\n').count();
                    line_start = cursor + rel + 1;
                    col = segment[rel + 1..].chars().count();
                } else {
                    col += segment.chars().count();
                }
                cursor = start;
                let line_text: String = doc.text[line_start..]
                    .chars()
                    .take_while(|&c| c != '\n')
                    .take(200)
                    .collect();
                out.push(SearchMatch {
                    tab: t,
                    line,
                    col,
                    line_text,
                });
            }
        }
        self.log(
            now,
            "search",
            format!(
                "searched ({} chars): {} matches returned{}",
                query.chars().count(),
                out.len(),
                if capped { " (capped)" } else { "" }
            ),
            true,
            "read-only",
        );
        Ok(out)
    }

    pub fn actions(&self) -> Vec<ActionInfo> {
        let p = self.permissions;
        let read_reason = if p.can_read {
            "allowed".to_string()
        } else {
            "permission denied: agent may not read".to_string()
        };
        let body_reason = if p.can_read_body {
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
        let save_reason = if p.can_save {
            "allowed with explicit confirmation on every call".to_string()
        } else {
            "permission denied: saving needs its own grant".to_string()
        };
        let open_allowed = p.can_control && p.can_read_body;
        // Confirmation is only reported for actions that are
        // actually allowed; a denied action needs a grant, not
        // a confirmation.
        let control_confirm = p.can_control && p.require_confirmation;
        let info = |name, description, allowed, requires_confirmation, reason: String| ActionInfo {
            name,
            description,
            allowed,
            requires_confirmation,
            reason,
        };
        vec![
            info(
                "health",
                "Editor health: tab/grant/audit counts and flags only (no titles, paths or content)",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "list_tabs",
                "List tab metadata (no body text)",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "read_document",
                "Read one document body (audited)",
                p.can_read_body,
                false,
                body_reason.clone(),
            ),
            info(
                "read_lines",
                "Read a line range (audited)",
                p.can_read_body,
                false,
                body_reason.clone(),
            ),
            info(
                "search",
                "Search document bodies (audited)",
                p.can_read_body,
                false,
                body_reason.clone(),
            ),
            info(
                "new_tab",
                "Open a new untitled tab",
                p.can_control,
                control_confirm,
                control_reason.clone(),
            ),
            info(
                "activate_tab",
                "Make a tab active",
                p.can_control,
                control_confirm,
                control_reason.clone(),
            ),
            info(
                "insert_text",
                "Insert text at an offset (in memory, undoable)",
                p.can_control,
                control_confirm,
                control_reason.clone(),
            ),
            info(
                "replace_all",
                "Replace all matches in a tab (in memory, undoable; match count needs the body grant)",
                open_allowed,
                control_confirm,
                if open_allowed {
                    control_reason.clone()
                } else if !p.can_control {
                    control_reason.clone()
                } else {
                    "permission denied: replace-all needs the body grant (match count is content)".into()
                },
            ),
            info(
                "undo",
                "Undo the last edit in a tab",
                p.can_control,
                control_confirm,
                control_reason.clone(),
            ),
            info(
                "redo",
                "Redo an undone edit in a tab",
                p.can_control,
                control_confirm,
                control_reason.clone(),
            ),
            info(
                "close_tab",
                "Close a tab (dirty tabs need discard + confirmation)",
                p.can_control,
                control_confirm,
                if p.can_control {
                    "allowed; dirty tabs always confirm".into()
                } else {
                    control_reason.clone()
                },
            ),
            info(
                "open_path",
                "Open a file into a tab (reads the filesystem)",
                open_allowed,
                open_allowed,
                if open_allowed {
                    "allowed with explicit confirmation on every call".into()
                } else {
                    "permission denied: opening files needs control + body grants".into()
                },
            ),
            info(
                "save",
                "Save a tab to its own path",
                p.can_save,
                p.can_save,
                save_reason.clone(),
            ),
            info(
                "save_as",
                "Save a tab to a new path (never overwrites another file)",
                p.can_save,
                p.can_save,
                save_reason.clone(),
            ),
            info(
                "delete_file",
                "Delete a document's file",
                false,
                false,
                "not available to agents: file deletion is user-only".into(),
            ),
            info(
                "rename_file",
                "Rename a document's file within its own directory (never overwrites)",
                p.can_save,
                p.can_save,
                save_reason.clone(),
            ),
            info(
                "run_document",
                "Run/build the open document",
                false,
                false,
                "not available to agents: execution belongs to the terminal facade".into(),
            ),
            info(
                "format_document",
                "Format whitespace in a tab (trim trailing space, collapse blank runs, final newline; in memory, undoable)",
                p.can_control,
                control_confirm,
                control_reason.clone(),
            ),
            info(
                "replace_all_regex",
                "Replace all regex matches in a tab (in memory, undoable; $1 captures; match count needs the body grant)",
                open_allowed,
                control_confirm,
                if open_allowed {
                    control_reason.clone()
                } else if !p.can_control {
                    control_reason.clone()
                } else {
                    "permission denied: regex replace-all needs the body grant (match count is content)".into()
                },
            ),
            info(
                "sort_lines",
                "Sort lines in a tab (whole document; in memory, undoable)",
                p.can_control,
                control_confirm,
                control_reason.clone(),
            ),
            info(
                "trim_trailing_whitespace",
                "Trim trailing whitespace in a tab (in memory, undoable)",
                p.can_control,
                control_confirm,
                control_reason.clone(),
            ),
            info(
                "reverse_lines",
                "Reverse lines in a tab (whole document; in memory, undoable)",
                p.can_control,
                control_confirm,
                control_reason.clone(),
            ),
            info(
                "remove_duplicate_lines",
                "Remove duplicate lines in a tab, first occurrence kept (whole document; in memory, undoable)",
                p.can_control,
                control_confirm,
                control_reason.clone(),
            ),
            info(
                "convert_indentation",
                "Convert leading indentation in a tab to tabs or spaces at a width 1-16 (whole document; in memory, undoable)",
                p.can_control,
                control_confirm,
                control_reason.clone(),
            ),
            info(
                "adjust_number",
                "Increment/decrement the number at the caret by a delta (in memory, undoable)",
                p.can_control,
                control_confirm,
                control_reason.clone(),
            ),
            info(
                "transpose_chars",
                "Transpose the grapheme clusters around the caret (in memory, undoable)",
                p.can_control,
                control_confirm,
                control_reason.clone(),
            ),
            info(
                "document_stats",
                "Line/word counts and detected indentation (audited, counts only)",
                p.can_read_body,
                false,
                body_reason.clone(),
            ),
            info(
                "diff_tabs",
                "Unified diff of two tabs (body grant; audited counts only, output capped)",
                p.can_read_body,
                false,
                body_reason.clone(),
            ),
            info(
                "spell_check_tab",
                "Spell-check a tab against the built-in dictionary plus caller words (body grant; audited counts only)",
                p.can_read_body,
                false,
                body_reason.clone(),
            ),
            info(
                "fuzzy_rank_tabs",
                "Fuzzy-rank tab titles against a query (metadata only)",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "sort_lines_mode",
                "Sort lines in a tab by mode: natural, numeric, length, case_sensitive, case_insensitive (whole document; in memory, undoable)",
                p.can_control,
                control_confirm,
                control_reason.clone(),
            ),
            info(
                "unicode_audit_tab",
                "Audit a tab for bidi/zero-width/confusable Unicode hazards (body grant; audited counts only)",
                p.can_read_body,
                false,
                body_reason.clone(),
            ),
            info(
                "conflict_report_tab",
                "Report merge-conflict blocks in a tab (body grant; audited counts only)",
                p.can_read_body,
                false,
                body_reason.clone(),
            ),
            info(
                "patch_check_tab",
                "Dry-run a unified patch against a tab without applying it (body grant; audited counts only)",
                p.can_read_body,
                false,
                body_reason.clone(),
            ),
            info(
                "column_extract_tab",
                "Extract a column/block rectangle from a tab (body grant; audited counts only)",
                p.can_read_body,
                false,
                body_reason.clone(),
            ),
            info(
                "breadcrumbs_tab",
                "Symbol breadcrumb trail for a line in a tab (body grant; audited counts only)",
                p.can_read_body,
                false,
                body_reason.clone(),
            ),
            info(
                "guides_tab",
                "Whitespace marks and indent guides for a line range (body grant; audited counts only)",
                p.can_read_body,
                false,
                body_reason.clone(),
            ),
            info(
                "large_file_report_tab",
                "Large-file stats and feature-degradation policy for a tab (body grant; audited counts only)",
                p.can_read_body,
                false,
                body_reason.clone(),
            ),
            info(
                "emmet_expand",
                "Expand an Emmet abbreviation to HTML (caller-supplied text; audited sizes only)",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "quickfix_parse",
                "Parse compiler/linter output into quickfix items (caller-supplied text; audited counts only)",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "references_tab",
                "Lexical references to an identifier in a tab, classified code/string/comment (body grant; audited counts only)",
                p.can_read_body,
                false,
                body_reason.clone(),
            ),
            info(
                "rename_preview_tab",
                "Preview renaming an identifier in a tab without applying it (body grant; audited counts only)",
                p.can_read_body,
                false,
                body_reason.clone(),
            ),
            info(
                "text_object_tab",
                "Byte range of a text object (word/sentence/quote/bracket/tag) at an offset in a tab (body grant; audited counts only)",
                p.can_read_body,
                false,
                body_reason.clone(),
            ),
            info(
                "expand_selection_tab",
                "Next larger selection range around a range in a tab (body grant; audited counts only)",
                p.can_read_body,
                false,
                body_reason.clone(),
            ),
            info(
                "structured_check_tab",
                "Validate a tab as JSON/XML/YAML-subset with positioned diagnostics (body grant; audited counts only)",
                p.can_read_body,
                false,
                body_reason.clone(),
            ),
            info(
                "table_report_tab",
                "CSV/TSV shape report for a tab: rows/cols/ragged/numeric columns (body grant; audited counts only)",
                p.can_read_body,
                false,
                body_reason.clone(),
            ),
            info(
                "style_lint_tab",
                "Prose style lint for a tab with positioned findings (body grant; audited counts only)",
                p.can_read_body,
                false,
                body_reason.clone(),
            ),
            info(
                "fold_report_tab",
                "Fold counts, collapsed state and hidden/visible lines for a tab (body grant; audited counts only)",
                p.can_read_body,
                false,
                body_reason.clone(),
            ),
            info(
                "encoding_audit_tab",
                "Line-ending census and decode-damage audit for a tab (body grant; audited counts only)",
                p.can_read_body,
                false,
                body_reason.clone(),
            ),
            info(
                "keymap_plan",
                "Translate a Vim/Emacs/default key sequence into a neutral action plan (caller-supplied; audited counts only)",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "macro_plan",
                "Expand a caller-supplied macro library entry into a flat playback plan (audited counts only)",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "grammar_check_tab",
                "Grammar-heuristic check of a tab with positioned findings (body grant; audited counts only)",
                p.can_read_body,
                false,
                body_reason.clone(),
            ),
            info(
                "merge3_tabs",
                "Three-way merge of base/ours/theirs tabs with conflict markers (body grant; audited counts only)",
                p.can_read_body,
                false,
                body_reason.clone(),
            ),
            info(
                "table_schema_tab",
                "Inferred CSV/TSV column schema for a tab: types, mixed flags, distinct counts (body grant; audited counts only)",
                p.can_read_body,
                false,
                body_reason.clone(),
            ),
            info(
                "heading_report_tab",
                "Markdown heading counts, diagnostics and generated table of contents for a tab (body grant; audited counts only)",
                p.can_read_body,
                false,
                body_reason.clone(),
            ),
            info(
                "multi_plan_tab",
                "Preview a multi-cursor template edit plan over caller selections in a tab without applying it (body grant; audited counts only)",
                p.can_read_body,
                false,
                body_reason.clone(),
            ),
            info(
                "link_audit_tab",
                "Link/reference audit for a tab: undefined or unused references, unsafe schemes, missing alt text (body grant; audited counts only)",
                p.can_read_body,
                false,
                body_reason.clone(),
            ),
            info(
                "annotation_report_tab",
                "TODO/FIXME/HACK/BUG/NOTE/XXX annotation index for a tab with owners, priorities and due dates (body grant; audited counts only)",
                p.can_read_body,
                false,
                body_reason.clone(),
            ),
            info(
                "color_scan_tab",
                "Colour-literal scan for a tab: hex/rgb/hsl literals with positions (body grant; audited counts only)",
                p.can_read_body,
                false,
                body_reason.clone(),
            ),
            info(
                "a11y_audit_tab",
                "Accessibility audit for a tab: alt text, vague link text, empty headings, reading-order blocks (body grant; audited counts only)",
                p.can_read_body,
                false,
                body_reason.clone(),
            ),
            info(
                "rope_stats_tab",
                "Rope-core statistics for a tab: chunks, lines, fragmentation (body grant; audited counts only)",
                p.can_read_body,
                false,
                body_reason.clone(),
            ),
            info(
                "bracket_diagnosis_tab",
                "Bracket diagnosis for a tab: unmatched/mismatched/unclosed issues with positions (body grant; audited counts only)",
                p.can_read_body,
                false,
                body_reason.clone(),
            ),
            info(
                "phonetic_suggestions_tab",
                "Phonetic/keyboard-aware correction suggestions for a word against a tab's vocabulary (body grant; audited counts only)",
                p.can_read_body,
                false,
                body_reason.clone(),
            ),
            info(
                "syntax_tree_tab",
                "Incremental syntax-tree statistics for a tab: nodes, depth, errors, blocks (body grant; audited counts only)",
                p.can_read_body,
                false,
                body_reason.clone(),
            ),
            info(
                "regex_search_tab",
                "Linear-time NFA regex search in a tab: match count and first span (body grant; audited counts only)",
                p.can_read_body,
                false,
                body_reason.clone(),
            ),
            info(
                "semantic_tokens_tab",
                "LSP semantic-token classification report for a tab (body grant; audited counts only)",
                p.can_read_body,
                false,
                body_reason.clone(),
            ),
            info(
                "bidi_report_tab",
                "Bidirectional layout report for a tab: rtl chars, levels, runs (body grant; audited counts only)",
                p.can_read_body,
                false,
                body_reason.clone(),
            ),
            info(
                "completion_report_tab",
                "Local completion report at a tab caret: harvested/returned counts (body grant; audited counts only)",
                p.can_read_body,
                false,
                body_reason.clone(),
            ),
            info(
                "ts_query_tab",
                "Tree-sitter-style structural query match counts for a tab (body grant; audited counts only)",
                p.can_read_body,
                false,
                body_reason.clone(),
            ),
            info(
                "normalization_report_tab",
                "Unicode normalization audit of a tab: combining/precomposed/Hangul counts, NFC/NFD state (body grant; audited counts only)",
                p.can_read_body,
                false,
                body_reason.clone(),
            ),
            info(
                "word_segment_report_tab",
                "UAX #29 word segmentation counts for a tab (body grant; audited counts only)",
                p.can_read_body,
                false,
                body_reason.clone(),
            ),
            info(
                "width_report_tab",
                "Display-width audit of a tab: lines, max width, wide/zero-width chars (body grant; audited counts only)",
                p.can_read_body,
                false,
                body_reason.clone(),
            ),
            info(
                "multi_search_tab",
                "Aho-Corasick multi-pattern search in a tab: total and per-pattern counts (body grant; audited counts only)",
                p.can_read_body,
                false,
                body_reason.clone(),
            ),
            info(
                "code_metrics_tab",
                "Code metrics for a tab: functions, cyclomatic complexity, nesting, maintainability (body grant; audited counts only)",
                p.can_read_body,
                false,
                body_reason.clone(),
            ),
            info(
                "clone_report_tab",
                "Duplicated-block (clone) report for a tab: groups, occurrences, duplication percent (body grant; audited counts only)",
                p.can_read_body,
                false,
                body_reason.clone(),
            ),
            info(
                "gitignore_audit_tab",
                "Audit paths against a tab parsed as .gitignore: ignored/allowed counts with deciding rules (body grant; audited counts only, never the paths)",
                p.can_read_body,
                false,
                body_reason.clone(),
            ),
            info(
                "change_settings",
                "Change editor settings/keybindings",
                false,
                false,
                "not available to agents: settings are user-only".into(),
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

    fn save_gate(&mut self, action: &str, confirmed: bool, now: i64) -> Result<(), String> {
        if !self.permissions.can_save {
            self.log(
                now,
                action,
                "refused: no save permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not save to disk".into());
        }
        if !confirmed {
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

    pub fn new_tab(&mut self, confirmed: bool, now: i64) -> Result<usize, String> {
        self.gate("new_tab", confirmed, now)?;
        if self.editor.tabs.len() >= MAX_TABS {
            self.log(
                now,
                "new_tab",
                "refused new tab: tab cap reached".into(),
                false,
                "no state changed",
            );
            return Err(format!("tab cap reached (max {MAX_TABS} tabs)"));
        }
        let index = self.editor.new_tab();
        self.log(
            now,
            "new_tab",
            format!("opened untitled tab {index}"),
            true,
            "close the tab to undo",
        );
        Ok(index)
    }

    pub fn activate_tab(&mut self, tab: usize, confirmed: bool, now: i64) -> Result<(), String> {
        self.gate("activate_tab", confirmed, now)?;
        self.doc_or_err("activate_tab", tab, now)?;
        self.editor.active = tab;
        self.log(
            now,
            "activate_tab",
            format!("tab {tab} active"),
            true,
            "activate another tab to undo",
        );
        Ok(())
    }

    /// Insert `text` at byte `offset` (`None` = caret, replacing
    /// any selection). In memory only; undoable. The inserted
    /// text is never written to the audit. An explicit offset
    /// must be in range and on a char boundary — silently
    /// clamping it would land the edit somewhere the caller did
    /// not ask for.
    pub fn insert_text(
        &mut self,
        tab: usize,
        offset: Option<usize>,
        text: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<(), String> {
        self.gate("insert_text", confirmed, now)?;
        if text.is_empty() || text.len() > MAX_INSERT_BYTES {
            self.log(
                now,
                "insert_text",
                format!("refused insert into tab {tab}: empty or too large"),
                false,
                "no state changed",
            );
            return Err(if text.is_empty() {
                "insert text is empty".into()
            } else {
                format!("insert too large (max {MAX_INSERT_BYTES} bytes)")
            });
        }
        self.doc_or_err("insert_text", tab, now)?;
        let title = audit_title(&self.editor.tabs[tab].title());
        {
            let doc = &self.editor.tabs[tab];
            if let Some(off) = offset {
                if off > doc.text.len() || !doc.text.is_char_boundary(off) {
                    self.log(
                        now,
                        "insert_text",
                        format!("refused insert into tab {tab}: offset out of range"),
                        false,
                        "no state changed",
                    );
                    return Err("insert offset is out of range or not a char boundary".into());
                }
            }
            let (sel_a, sel_b) = if offset.is_some() {
                (0, 0)
            } else {
                doc.selection()
            };
            let projected = doc.text.len() - (sel_b - sel_a) + text.len();
            if projected > MAX_DOCUMENT_BYTES {
                self.log(
                    now,
                    "insert_text",
                    format!("refused insert into tab {tab}: document size cap"),
                    false,
                    "no state changed",
                );
                return Err(format!(
                    "document would exceed agent size cap (max {MAX_DOCUMENT_BYTES} bytes)"
                ));
            }
        }
        let doc = &mut self.editor.tabs[tab];
        if let Some(off) = offset {
            doc.move_to(off, false);
        }
        doc.insert(text);
        // Extra cursors would keep stale offsets into the new
        // text; drop them rather than let the next UI edit land
        // in the wrong place.
        doc.reseed_multi();
        self.log(
            now,
            "insert_text",
            format!(
                "inserted {} chars into tab {tab} {title:?}",
                text.chars().count()
            ),
            true,
            "undo in the editor to revert",
        );
        Ok(())
    }

    /// Replace every match in a tab as one undo step. Query and
    /// replacement are never written to the audit. Needs the
    /// body grant on top of control: the returned match count
    /// is content information, so a control-only caller must
    /// not be able to use this as a search oracle (undoing the
    /// edit afterwards would hide the probe). The new text is
    /// built in one pass and refused before any mutation if it
    /// would exceed the document size cap. Returns
    /// `(matches, changed)`: an identical replacement reports
    /// its count with `changed == false` and makes no undo
    /// step, so callers must not issue an undo token for it.
    pub fn replace_all(
        &mut self,
        tab: usize,
        query: &str,
        replacement: &str,
        case_sensitive: bool,
        whole_word: bool,
        confirmed: bool,
        now: i64,
    ) -> Result<(usize, bool), String> {
        self.gate("replace_all", confirmed, now)?;
        self.body_gate("replace_all", tab, now)?;
        if query.is_empty() || query.len() > MAX_QUERY_BYTES || replacement.len() > MAX_INSERT_BYTES
        {
            self.log(
                now,
                "replace_all",
                format!("refused replace on tab {tab}: empty or oversized query/replacement"),
                false,
                "no state changed",
            );
            return Err(if query.is_empty() {
                "search query is empty".into()
            } else {
                format!(
                    "query or replacement too large (max {MAX_QUERY_BYTES} / {MAX_INSERT_BYTES} bytes)"
                )
            });
        }
        self.doc_or_err("replace_all", tab, now)?;
        let title = audit_title(&self.editor.tabs[tab].title());
        let (new_text, count, caret) = {
            let doc = &self.editor.tabs[tab];
            let mut out = String::with_capacity(doc.text.len());
            let mut last = 0usize;
            let mut count = 0usize;
            let mut too_big = false;
            for_each_match(
                &doc.text,
                query,
                case_sensitive,
                whole_word,
                &mut |start, end| {
                    count += 1;
                    // Projected final size, checked as we go so a
                    // one-char query with a huge replacement over a
                    // huge document aborts early instead of building
                    // the whole expansion first.
                    let projected =
                        out.len() + (start - last) + replacement.len() + (doc.text.len() - end);
                    // A shrinking replacement may start over the
                    // cap and end under it; only abort early when
                    // the projection cannot come back down.
                    if projected > MAX_DOCUMENT_BYTES && replacement.len() >= query.len() {
                        too_big = true;
                        return false;
                    }
                    out.push_str(&doc.text[last..start]);
                    out.push_str(replacement);
                    last = end;
                    true
                },
            );
            if too_big {
                self.log(
                    now,
                    "replace_all",
                    format!("refused replace on tab {tab}: document size cap"),
                    false,
                    "no state changed",
                );
                return Err(format!(
                    "document would exceed agent size cap (max {MAX_DOCUMENT_BYTES} bytes)"
                ));
            }
            out.push_str(&doc.text[last..]);
            // Shrinking path that still ends over the cap.
            let out = (out.len() <= MAX_DOCUMENT_BYTES).then_some(out);
            (out, count, doc.cursor)
        };
        let Some(new_text) = new_text else {
            self.log(
                now,
                "replace_all",
                format!("refused replace on tab {tab}: document size cap"),
                false,
                "no state changed",
            );
            return Err(format!(
                "document would exceed agent size cap (max {MAX_DOCUMENT_BYTES} bytes)"
            ));
        };
        if count == 0 || new_text == self.editor.tabs[tab].text {
            // No match, or replacement identical to the matched
            // text: no mutation, no dirty flag, no undo step.
            self.log(
                now,
                "replace_all",
                format!("replaced {count} matches in tab {tab} {title:?} (no text change)"),
                true,
                "no state changed",
            );
            return Ok((count, false));
        }
        let doc = &mut self.editor.tabs[tab];
        doc.apply_formatted_text(new_text, caret, caret);
        doc.reseed_multi();
        self.log(
            now,
            "replace_all",
            format!("replaced {count} matches in tab {tab} {title:?}"),
            true,
            "undo in the editor to revert",
        );
        Ok((count, true))
    }

    pub fn undo(&mut self, tab: usize, confirmed: bool, now: i64) -> Result<bool, String> {
        self.gate("undo", confirmed, now)?;
        self.doc_or_err("undo", tab, now)?;
        let done = self.editor.tabs[tab].undo();
        self.editor.tabs[tab].reseed_multi();
        self.log(
            now,
            "undo",
            format!("undo on tab {tab}: {done}"),
            true,
            "redo to reapply",
        );
        Ok(done)
    }

    pub fn redo(&mut self, tab: usize, confirmed: bool, now: i64) -> Result<bool, String> {
        self.gate("redo", confirmed, now)?;
        self.doc_or_err("redo", tab, now)?;
        let done = self.editor.tabs[tab].redo();
        self.editor.tabs[tab].reseed_multi();
        self.log(
            now,
            "redo",
            format!("redo on tab {tab}: {done}"),
            true,
            "undo to revert",
        );
        Ok(done)
    }

    /// Close a tab. A dirty tab needs `discard_dirty` and
    /// explicit confirmation regardless of host settings.
    pub fn close_tab(
        &mut self,
        tab: usize,
        discard_dirty: bool,
        confirmed: bool,
        now: i64,
    ) -> Result<(), String> {
        if !self.permissions.can_control {
            self.log(
                now,
                "close_tab",
                "refused: read-only".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent has read-only access".into());
        }
        if self.permissions.require_confirmation && !confirmed {
            // Before the tab lookup, so an unconfirmed caller
            // cannot probe which tabs exist or are dirty.
            self.log(
                now,
                "close_tab",
                "refused: confirmation required".into(),
                false,
                "no state changed",
            );
            return Err("confirmation required for this action".into());
        }
        self.doc_or_err("close_tab", tab, now)?;
        let (title, dirty) = {
            let d = &self.editor.tabs[tab];
            (audit_title(&d.title()), d.dirty)
        };
        if dirty && (!discard_dirty || !confirmed) {
            self.log(
                now,
                "close_tab",
                format!("refused close of dirty tab {tab} {title:?} without discard+confirmation"),
                false,
                "no state changed",
            );
            return Err("tab has unsaved changes; discard and confirmation required".into());
        }
        self.editor.close_tab(tab);
        self.log(
            now,
            "close_tab",
            format!("closed tab {tab} {title:?} (dirty={dirty})"),
            true,
            if dirty {
                "discarded changes cannot be recovered"
            } else {
                "reopen the file to undo"
            },
        );
        Ok(())
    }

    /// Open a file into a tab. Reads the filesystem: needs
    /// `can_control` + `can_read_body` and always confirms.
    /// A file that is already open is focused without touching
    /// the filesystem again (so it still works if the file was
    /// since deleted or grew past the size cap). New files are
    /// read through a capped reader: the size check and the
    /// read cannot race a growing file into unbounded memory.
    pub fn open_path(&mut self, path: &Path, confirmed: bool, now: i64) -> Result<usize, String> {
        if !(self.permissions.can_control && self.permissions.can_read_body) {
            self.log(
                now,
                "open_path",
                "refused: opening files needs control + body grants".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: opening files needs control and body grants".into());
        }
        if !confirmed {
            self.log(
                now,
                "open_path",
                "refused: confirmation required".into(),
                false,
                "no state changed",
            );
            return Err("confirmation required for this action".into());
        }
        let name = audit_title(
            &path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default(),
        );
        // Already open? Focus it, mirroring Editor::open_path.
        let canon = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        for (i, doc) in self.editor.tabs.iter().enumerate() {
            if let Some(existing_path) = &doc.path {
                let existing =
                    std::fs::canonicalize(existing_path).unwrap_or_else(|_| existing_path.clone());
                if existing == canon {
                    self.editor.active = i;
                    self.log(
                        now,
                        "open_path",
                        format!("focused already-open tab {i} {name:?}"),
                        true,
                        "activate another tab to undo",
                    );
                    return Ok(i);
                }
            }
        }
        let pristine_reuse = self.editor.tabs.len() == 1
            && self.editor.tabs[0].path.is_none()
            && self.editor.tabs[0].text.is_empty()
            && !self.editor.tabs[0].dirty;
        if self.editor.tabs.len() >= MAX_TABS && !pristine_reuse {
            self.log(
                now,
                "open_path",
                "refused open: tab cap reached".into(),
                false,
                "no state changed",
            );
            return Err(format!("tab cap reached (max {MAX_TABS} tabs)"));
        }
        let refuse = |api: &mut Self, detail: String, err: String| {
            api.log(now, "open_path", detail, false, "no state changed");
            err
        };
        match std::fs::metadata(path) {
            Ok(m) if m.is_file() && m.len() <= MAX_OPEN_BYTES => {}
            Ok(m) if m.is_file() => {
                return Err(refuse(
                    self,
                    format!("refused open of {name:?}: too large"),
                    format!("file too large to open (max {MAX_OPEN_BYTES} bytes)"),
                ));
            }
            _ => {
                return Err(refuse(
                    self,
                    format!("refused open of {name:?}: not a readable file"),
                    format!("cannot open {}", path.display()),
                ));
            }
        }
        let bytes = {
            use std::io::Read;
            let mut buf = Vec::new();
            let read = std::fs::File::open(path)
                .and_then(|f| f.take(MAX_OPEN_BYTES + 1).read_to_end(&mut buf).map(|_| ()));
            match read {
                Ok(()) if (buf.len() as u64) <= MAX_OPEN_BYTES => buf,
                Ok(()) => {
                    return Err(refuse(
                        self,
                        format!("refused open of {name:?}: too large"),
                        format!("file too large to open (max {MAX_OPEN_BYTES} bytes)"),
                    ));
                }
                Err(_) => {
                    return Err(refuse(
                        self,
                        format!("refused open of {name:?}: not a readable file"),
                        format!("cannot open {}", path.display()),
                    ));
                }
            }
        };
        match Document::from_bytes(path.to_path_buf(), &bytes) {
            Ok(doc) => {
                let repaired = doc.decode_had_errors;
                let index = if pristine_reuse {
                    self.editor.tabs[0] = doc;
                    self.editor.active = 0;
                    0
                } else {
                    self.editor.tabs.push(doc);
                    self.editor.active = self.editor.tabs.len() - 1;
                    self.editor.active
                };
                self.log(
                    now,
                    "open_path",
                    format!(
                        "opened {name:?} as tab {index}{}",
                        if repaired {
                            " (decode repaired some bytes)"
                        } else {
                            ""
                        }
                    ),
                    true,
                    "close the tab to undo",
                );
                Ok(index)
            }
            Err(e) => Err(refuse(self, format!("open of {name:?} failed"), e)),
        }
    }

    /// Save a tab to its own path. Needs `can_save` and
    /// confirmation on every call.
    pub fn save(&mut self, tab: usize, confirmed: bool, now: i64) -> Result<PathBuf, String> {
        self.save_gate("save", confirmed, now)?;
        self.doc_or_err("save", tab, now)?;
        let Some(path) = self.editor.tabs[tab].path.clone() else {
            self.log(
                now,
                "save",
                format!("refused save of untitled tab {tab}: use save_as"),
                false,
                "no state changed",
            );
            return Err("tab has no path yet; use save_as".into());
        };
        self.write_tab(tab, path, "save", now)
    }

    /// Save a tab to `path`. Needs `can_save` and confirmation;
    /// refuses to overwrite an existing file that is not the
    /// tab's own path, refuses a path another tab owns (even
    /// when the file was deleted since it was opened —
    /// proof24: two tabs must not end up owning one path),
    /// and the parent directory must exist.
    pub fn save_as(
        &mut self,
        tab: usize,
        path: &Path,
        confirmed: bool,
        now: i64,
    ) -> Result<PathBuf, String> {
        self.save_gate("save_as", confirmed, now)?;
        self.doc_or_err("save_as", tab, now)?;
        let own = self.editor.tabs[tab].path.clone();
        let same = own.as_deref().is_some_and(|p| {
            std::fs::canonicalize(p).ok() == std::fs::canonicalize(path).ok()
                && std::fs::canonicalize(path).is_ok()
        });
        if path_owned_by_other_tab(&self.editor, tab, path) {
            self.log(
                now,
                "save_as",
                format!("refused save_as from tab {tab}: target owned by another tab"),
                false,
                "no state changed",
            );
            return Err(
                "target path is owned by another tab; save_as never takes over another tab's path"
                    .into(),
            );
        }
        // symlink_metadata, not exists(): a dangling symlink
        // must not be followed into creating a file at its
        // target, outside the directory the caller named.
        if std::fs::symlink_metadata(path).is_ok() && !same {
            self.log(
                now,
                "save_as",
                format!("refused save_as from tab {tab}: target exists"),
                false,
                "no state changed",
            );
            return Err("target file already exists; save_as never overwrites another file".into());
        }
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() && !parent.is_dir() {
                self.log(
                    now,
                    "save_as",
                    format!("refused save_as from tab {tab}: parent missing"),
                    false,
                    "no state changed",
                );
                return Err("parent directory does not exist".into());
            }
        }
        self.write_tab(tab, path.to_path_buf(), "save_as", now)
    }

    /// Conservative whitespace formatting as one undoable
    /// in-memory edit: trim trailing whitespace per line,
    /// collapse runs of 3+ blank lines to one blank line, and
    /// end a non-empty document with exactly one newline.
    /// Indentation and content are never rewritten:
    /// language-aware (proof24) so Python triple-quoted
    /// literal content and Markdown hard breaks / fenced
    /// code survive byte-identical. Returns whether text
    /// changed; a no-op does not dirty the tab or push undo
    /// history.
    pub fn format_document(
        &mut self,
        tab: usize,
        confirmed: bool,
        now: i64,
    ) -> Result<bool, String> {
        self.gate("format_document", confirmed, now)?;
        self.doc_or_err("format_document", tab, now)?;
        let title = audit_title(&self.editor.tabs[tab].title());
        let formatted = format_whitespace(
            &self.editor.tabs[tab].text,
            self.editor.tabs[tab].language(),
        );
        if formatted == self.editor.tabs[tab].text {
            self.log(
                now,
                "format_document",
                format!("tab {tab} {title:?} already formatted"),
                true,
                "no state changed",
            );
            return Ok(false);
        }
        let doc = &mut self.editor.tabs[tab];
        let caret = doc.cursor.min(formatted.len());
        doc.select_all();
        if formatted.is_empty() {
            doc.backspace();
        } else {
            doc.insert(&formatted);
        }
        doc.move_to(caret, false);
        doc.reseed_multi();
        self.log(
            now,
            "format_document",
            format!(
                "formatted tab {tab} {title:?} ({} chars)",
                formatted.chars().count()
            ),
            true,
            "undo in the editor to revert",
        );
        Ok(true)
    }

    /// Regex replace-all: same grants as `replace_all`
    /// (control + body, since the count is content), same
    /// caps, one undo step, audit carries counts only — never
    /// the pattern or replacement. Returns `(matches,
    /// changed)` like `replace_all`.
    pub fn replace_all_regex(
        &mut self,
        tab: usize,
        pattern: &str,
        replacement: &str,
        case_sensitive: bool,
        confirmed: bool,
        now: i64,
    ) -> Result<(usize, bool), String> {
        self.gate("replace_all_regex", confirmed, now)?;
        self.body_gate("replace_all_regex", tab, now)?;
        if pattern.is_empty()
            || pattern.len() > MAX_QUERY_BYTES
            || replacement.len() > MAX_INSERT_BYTES
        {
            self.log(
                now,
                "replace_all_regex",
                format!(
                    "refused regex replace on tab {tab}: empty or oversized pattern/replacement"
                ),
                false,
                "no state changed",
            );
            return Err(if pattern.is_empty() {
                "search pattern is empty".into()
            } else {
                format!(
                    "pattern or replacement too large (max {MAX_QUERY_BYTES} / {MAX_INSERT_BYTES} bytes)"
                )
            });
        }
        self.doc_or_err("replace_all_regex", tab, now)?;
        let title = audit_title(&self.editor.tabs[tab].title());
        // Work on a clone so a size-cap refusal changes nothing.
        let mut trial = crate::Document::untitled(0);
        trial.text = self.editor.tabs[tab].text.clone();
        let count = match trial.replace_all_regex(pattern, replacement, case_sensitive) {
            Ok(count) => count,
            Err(_e) => {
                // Regex errors can echo pattern fragments
                // (group names, chars); neither the audit
                // detail nor the caller-visible error may
                // carry the caller's pattern.
                self.log(
                    now,
                    "replace_all_regex",
                    format!("refused regex replace on tab {tab}: invalid pattern"),
                    false,
                    "no state changed",
                );
                return Err("invalid regex pattern".into());
            }
        };
        if trial.text.len() > MAX_DOCUMENT_BYTES {
            self.log(
                now,
                "replace_all_regex",
                format!("refused regex replace on tab {tab}: document size cap"),
                false,
                "no state changed",
            );
            return Err(format!(
                "document would exceed agent size cap (max {MAX_DOCUMENT_BYTES} bytes)"
            ));
        }
        if count == 0 || trial.text == self.editor.tabs[tab].text {
            self.log(
                now,
                "replace_all_regex",
                format!("replaced {count} matches in tab {tab} {title:?} (no text change)"),
                true,
                "no state changed",
            );
            return Ok((count, false));
        }
        let doc = &mut self.editor.tabs[tab];
        let caret = doc.cursor.min(trial.text.len());
        doc.apply_formatted_text(trial.text, caret, caret);
        doc.reseed_multi();
        self.log(
            now,
            "replace_all_regex",
            format!("replaced {count} matches in tab {tab} {title:?}"),
            true,
            "undo in the editor to revert",
        );
        Ok((count, true))
    }

    /// Sort the whole document's lines (in memory, undoable).
    /// Selection-scoped sorting is a GUI concept; the agent
    /// verb is document-scoped and says so in the catalog.
    pub fn sort_lines(
        &mut self,
        tab: usize,
        descending: bool,
        confirmed: bool,
        now: i64,
    ) -> Result<bool, String> {
        self.gate("sort_lines", confirmed, now)?;
        self.doc_or_err("sort_lines", tab, now)?;
        let title = audit_title(&self.editor.tabs[tab].title());
        let doc = &mut self.editor.tabs[tab];
        // Document-scoped: collapse the selection so the
        // verb cannot act on it alone, but restore it on
        // a no-op (proof23 batch 2: selection loss is not
        // undoable, and a no-op changed no state).
        let saved_selection = (doc.anchor, doc.cursor);
        doc.anchor = doc.cursor;
        let done = doc.sort_lines(descending);
        if !done {
            (doc.anchor, doc.cursor) = saved_selection;
        }
        doc.reseed_multi();
        self.log(
            now,
            "sort_lines",
            format!(
                "sorted tab {tab} {title:?} {}: {done}",
                if descending {
                    "descending"
                } else {
                    "ascending"
                }
            ),
            true,
            "undo in the editor to revert",
        );
        Ok(done)
    }

    /// Trim trailing whitespace on every line; returns lines
    /// changed (in memory, undoable).
    pub fn trim_trailing_whitespace(
        &mut self,
        tab: usize,
        confirmed: bool,
        now: i64,
    ) -> Result<usize, String> {
        self.gate("trim_trailing_whitespace", confirmed, now)?;
        self.doc_or_err("trim_trailing_whitespace", tab, now)?;
        let title = audit_title(&self.editor.tabs[tab].title());
        let doc = &mut self.editor.tabs[tab];
        // Document-scoped: collapse the selection so the
        // verb cannot act on it alone, but restore it on
        // a no-op (proof23 batch 2: selection loss is not
        // undoable, and a no-op changed no state).
        let saved_selection = (doc.anchor, doc.cursor);
        doc.anchor = doc.cursor;
        let changed = doc.trim_trailing_whitespace();
        if changed == 0 {
            (doc.anchor, doc.cursor) = saved_selection;
        }
        doc.reseed_multi();
        self.log(
            now,
            "trim_trailing_whitespace",
            format!("trimmed {changed} lines in tab {tab} {title:?}"),
            true,
            "undo in the editor to revert",
        );
        Ok(changed)
    }

    /// Reverse the whole document's lines (in memory,
    /// undoable). Document-scoped like `sort_lines`: the
    /// selection-scoped form is a GUI concept.
    pub fn reverse_lines(&mut self, tab: usize, confirmed: bool, now: i64) -> Result<bool, String> {
        self.gate("reverse_lines", confirmed, now)?;
        self.doc_or_err("reverse_lines", tab, now)?;
        let title = audit_title(&self.editor.tabs[tab].title());
        let doc = &mut self.editor.tabs[tab];
        // Document-scoped: collapse the selection so the
        // verb cannot act on it alone, but restore it on
        // a no-op (proof23 batch 2: selection loss is not
        // undoable, and a no-op changed no state).
        let saved_selection = (doc.anchor, doc.cursor);
        doc.anchor = doc.cursor;
        let done = doc.reverse_lines();
        if !done {
            (doc.anchor, doc.cursor) = saved_selection;
        }
        doc.reseed_multi();
        self.log(
            now,
            "reverse_lines",
            format!("reversed lines in tab {tab} {title:?}: {done}"),
            true,
            "undo in the editor to revert",
        );
        Ok(done)
    }

    /// Remove duplicate lines document-wide, first occurrence
    /// kept; returns lines removed (in memory, undoable).
    pub fn remove_duplicate_lines(
        &mut self,
        tab: usize,
        confirmed: bool,
        now: i64,
    ) -> Result<usize, String> {
        self.gate("remove_duplicate_lines", confirmed, now)?;
        self.doc_or_err("remove_duplicate_lines", tab, now)?;
        let title = audit_title(&self.editor.tabs[tab].title());
        let doc = &mut self.editor.tabs[tab];
        // Document-scoped: collapse the selection so the
        // verb cannot act on it alone, but restore it on
        // a no-op (proof23 batch 2: selection loss is not
        // undoable, and a no-op changed no state).
        let saved_selection = (doc.anchor, doc.cursor);
        doc.anchor = doc.cursor;
        let removed = doc.remove_duplicate_lines();
        if removed == 0 {
            (doc.anchor, doc.cursor) = saved_selection;
        }
        doc.reseed_multi();
        self.log(
            now,
            "remove_duplicate_lines",
            format!("removed {removed} duplicate lines in tab {tab} {title:?}"),
            true,
            "undo in the editor to revert",
        );
        Ok(removed)
    }

    /// Convert leading indentation document-wide to tabs or
    /// spaces at `width` columns per level (1..=16); returns
    /// lines changed (in memory, undoable). Interior
    /// whitespace is untouched.
    pub fn convert_indentation(
        &mut self,
        tab: usize,
        to_tabs: bool,
        width: usize,
        confirmed: bool,
        now: i64,
    ) -> Result<usize, String> {
        self.gate("convert_indentation", confirmed, now)?;
        self.doc_or_err("convert_indentation", tab, now)?;
        if !(1..=16).contains(&width) {
            self.log(
                now,
                "convert_indentation",
                format!("refused: indent width {width} out of range"),
                false,
                "no state changed",
            );
            return Err("indent width must be between 1 and 16".into());
        }
        // Project the converted size first (proof22):
        // tab expansion grew the document past the agent
        // size cap that other growing edits enforce, and
        // the document-level expansion budget alone
        // allowed it. Refuse growth past the cap with no
        // state changed; a conversion that shrinks an
        // already over-cap document still proceeds.
        {
            let text = &self.editor.tabs[tab].text;
            let current = text.len();
            let limit = MAX_DOCUMENT_BYTES.max(current);
            let mut projected = text.bytes().filter(|b| *b == b'\n').count();
            for line in text.split('\n') {
                let indent_len = line.len() - line.trim_start_matches([' ', '\t']).len();
                let (indent, rest) = line.split_at(indent_len);
                let new_len = if rest.is_empty() || indent.is_empty() {
                    line.len()
                } else {
                    let mut col = 0usize;
                    for c in indent.chars() {
                        col = if c == '\t' {
                            (col / width + 1).saturating_mul(width)
                        } else {
                            col.saturating_add(1)
                        };
                    }
                    let new_indent_len = if to_tabs {
                        col / width + col % width
                    } else {
                        col
                    };
                    rest.len().saturating_add(new_indent_len)
                };
                projected = projected.saturating_add(new_len);
                if projected > limit {
                    break;
                }
            }
            if projected > MAX_DOCUMENT_BYTES && projected > current {
                self.log(
                    now,
                    "convert_indentation",
                    format!("refused indentation conversion on tab {tab}: document size cap"),
                    false,
                    "no state changed",
                );
                return Err(format!(
                    "document would exceed agent size cap (max {MAX_DOCUMENT_BYTES} bytes)"
                ));
            }
        }
        let title = audit_title(&self.editor.tabs[tab].title());
        let doc = &mut self.editor.tabs[tab];
        // Document-scoped: collapse the selection so the
        // verb cannot act on it alone, but restore it on
        // a no-op (proof23 batch 2: selection loss is not
        // undoable, and a no-op changed no state).
        let saved_selection = (doc.anchor, doc.cursor);
        doc.anchor = doc.cursor;
        let changed = doc.convert_indentation(to_tabs, width);
        if changed == 0 {
            (doc.anchor, doc.cursor) = saved_selection;
        }
        doc.reseed_multi();
        self.log(
            now,
            "convert_indentation",
            format!(
                "converted indentation to {} (width {width}) on {changed} lines in tab {tab} {title:?}",
                if to_tabs { "tabs" } else { "spaces" }
            ),
            true,
            "undo in the editor to revert",
        );
        Ok(changed)
    }

    /// Increment/decrement the number at the caret by
    /// `delta` (non-zero, |delta| <= 1000; decimal, fraction
    /// and 0x/0b/0o literals, padding/case preserved,
    /// identifier-embedded digits never touched). Returns
    /// numbers adjusted (0 = none at the caret). In memory,
    /// undoable. The caret is wherever the tab's caret is —
    /// position it with the editing verbs first.
    pub fn adjust_number(
        &mut self,
        tab: usize,
        delta: i64,
        confirmed: bool,
        now: i64,
    ) -> Result<usize, String> {
        self.gate("adjust_number", confirmed, now)?;
        self.doc_or_err("adjust_number", tab, now)?;
        if delta == 0 || delta.unsigned_abs() > 1000 {
            self.log(
                now,
                "adjust_number",
                format!("refused: delta {delta} out of range"),
                false,
                "no state changed",
            );
            return Err("delta must be non-zero with |delta| <= 1000".into());
        }
        let title = audit_title(&self.editor.tabs[tab].title());
        let doc = &mut self.editor.tabs[tab];
        // Document-scoped: collapse the selection so the
        // verb cannot act on it alone, but restore it on
        // a no-op (proof23 batch 2: selection loss is not
        // undoable, and a no-op changed no state).
        let saved_selection = (doc.anchor, doc.cursor);
        doc.anchor = doc.cursor;
        let adjusted = doc.adjust_number(delta);
        if adjusted == 0 {
            (doc.anchor, doc.cursor) = saved_selection;
        }
        doc.reseed_multi();
        self.log(
            now,
            "adjust_number",
            format!("adjusted {adjusted} numbers by {delta} in tab {tab} {title:?}"),
            true,
            "undo in the editor to revert",
        );
        Ok(adjusted)
    }

    /// Transpose the grapheme clusters around the caret (in
    /// memory, undoable). False when there is nothing to
    /// transpose (document edge / empty).
    pub fn transpose_chars(
        &mut self,
        tab: usize,
        confirmed: bool,
        now: i64,
    ) -> Result<bool, String> {
        self.gate("transpose_chars", confirmed, now)?;
        self.doc_or_err("transpose_chars", tab, now)?;
        let title = audit_title(&self.editor.tabs[tab].title());
        let doc = &mut self.editor.tabs[tab];
        // Document-scoped: collapse the selection so the
        // verb cannot act on it alone, but restore it on
        // a no-op (proof23 batch 2: selection loss is not
        // undoable, and a no-op changed no state).
        let saved_selection = (doc.anchor, doc.cursor);
        doc.anchor = doc.cursor;
        let done = doc.transpose_chars();
        if !done {
            (doc.anchor, doc.cursor) = saved_selection;
        }
        doc.reseed_multi();
        self.log(
            now,
            "transpose_chars",
            format!("transposed characters in tab {tab} {title:?}: {done}"),
            true,
            "undo in the editor to revert",
        );
        Ok(done)
    }

    /// Counts-only document statistics: (lines, words,
    /// detected indentation label). Needs the body grant —
    /// word count is content-derived — and audits counts only.
    pub fn document_stats(
        &mut self,
        tab: usize,
        now: i64,
    ) -> Result<(usize, usize, String), String> {
        self.body_gate("document_stats", tab, now)?;
        self.doc_or_err("document_stats", tab, now)?;
        let doc = &self.editor.tabs[tab];
        let stats = (
            doc.line_count(),
            doc.word_count(),
            doc.detect_indent().label(),
        );
        self.log(
            now,
            "document_stats",
            format!("stats for tab {tab}: {} lines, {} words", stats.0, stats.1),
            true,
            "no state changed",
        );
        Ok(stats)
    }

    /// Unified diff between two tabs' bodies. Needs the
    /// body grant (the output *is* body text); the audit
    /// entry carries counts only. Output is capped; the
    /// third return value says whether it was truncated.
    pub fn diff_tabs(
        &mut self,
        old_tab: usize,
        new_tab: usize,
        now: i64,
    ) -> Result<(DiffStats, String, bool), String> {
        self.body_gate("diff_tabs", old_tab, now)?;
        self.doc_or_err("diff_tabs", old_tab, now)?;
        self.doc_or_err("diff_tabs", new_tab, now)?;
        let old_title = self.editor.tabs[old_tab].title();
        let new_title = self.editor.tabs[new_tab].title();
        let diff = diff_texts(
            &self.editor.tabs[old_tab].text.clone(),
            &self.editor.tabs[new_tab].text.clone(),
        );
        let stats = diff.stats();
        let mut rendered = diff.render_unified(&old_title, &new_title, 3);
        const MAX_DIFF_BYTES: usize = 64 * 1024;
        let truncated = rendered.len() > MAX_DIFF_BYTES;
        if truncated {
            let mut end = MAX_DIFF_BYTES;
            while end > 0 && !rendered.is_char_boundary(end) {
                end -= 1;
            }
            rendered.truncate(end);
            rendered.push_str("\n[diff truncated]\n");
        }
        self.log(
            now,
            "diff_tabs",
            format!(
                "diffed tabs {old_tab} and {new_tab}: {} deleted, {} inserted{}",
                stats.deleted,
                stats.inserted,
                if truncated { " (output truncated)" } else { "" }
            ),
            true,
            "no state changed",
        );
        Ok((stats, rendered, truncated))
    }

    /// Spell-check a tab against the built-in core
    /// dictionary plus up to 1,000 caller-supplied words.
    /// Needs the body grant (misspellings are body excerpts);
    /// audit carries counts only, never the words.
    pub fn spell_check_tab(
        &mut self,
        tab: usize,
        extra_words: &[String],
        now: i64,
    ) -> Result<SpellReport, String> {
        self.body_gate("spell_check_tab", tab, now)?;
        self.doc_or_err("spell_check_tab", tab, now)?;
        let mut dict = Dictionary::builtin();
        for w in extra_words.iter().take(1_000) {
            dict.add_word(w);
        }
        let report = check_text(&self.editor.tabs[tab].text.clone(), &dict);
        self.log(
            now,
            "spell_check_tab",
            format!(
                "spell-checked tab {tab}: {} words, {} flagged{}",
                report.words_checked,
                report.misspellings.len(),
                if report.truncated { " (truncated)" } else { "" }
            ),
            true,
            "no state changed",
        );
        Ok(report)
    }

    /// Fuzzy-rank tab titles (metadata only, `can_read`).
    /// The query itself is never audited.
    pub fn fuzzy_rank_tabs(
        &mut self,
        query: &str,
        now: i64,
    ) -> Result<Vec<(usize, String, i32)>, String> {
        self.read_gate_audited("fuzzy_rank_tabs", now)?;
        let titles: Vec<String> = self.editor.tabs.iter().map(|d| d.title()).collect();
        let ranked = fuzzy_rank(query, &titles, 50);
        let out: Vec<(usize, String, i32)> = ranked
            .into_iter()
            .map(|(i, m)| (i, titles[i].clone(), m.score))
            .collect();
        self.log(
            now,
            "fuzzy_rank_tabs",
            format!(
                "fuzzy-ranked {} tabs ({} query chars): {} matches",
                titles.len(),
                query.chars().count(),
                out.len()
            ),
            true,
            "no state changed",
        );
        Ok(out)
    }

    /// Sort a tab's lines under a named mode (see
    /// `SortMode`), optionally dropping exact duplicates.
    /// Document-scoped like `sort_lines`; in memory, undoable.
    pub fn sort_lines_mode(
        &mut self,
        tab: usize,
        mode: &str,
        descending: bool,
        unique: bool,
        confirmed: bool,
        now: i64,
    ) -> Result<bool, String> {
        self.gate("sort_lines_mode", confirmed, now)?;
        let Some(mode) = SortMode::from_name(mode) else {
            self.log(
                now,
                "sort_lines_mode",
                "refused: unknown sort mode".into(),
                false,
                "no state changed",
            );
            return Err(
                "unknown sort mode (natural, numeric, length, case_sensitive, case_insensitive)"
                    .into(),
            );
        };
        self.doc_or_err("sort_lines_mode", tab, now)?;
        let title = audit_title(&self.editor.tabs[tab].title());
        let doc = &mut self.editor.tabs[tab];
        // Document-scoped: collapse the selection so the
        // verb cannot act on it alone, but restore it on
        // a no-op (proof23 batch 2: selection loss is not
        // undoable, and a no-op changed no state).
        let saved_selection = (doc.anchor, doc.cursor);
        doc.anchor = doc.cursor;
        let done = doc.sort_lines_mode(mode, descending, unique);
        if !done {
            (doc.anchor, doc.cursor) = saved_selection;
        }
        doc.reseed_multi();
        self.log(
            now,
            "sort_lines_mode",
            format!(
                "sorted tab {tab} {title:?} by {} {} unique={unique}: {done}",
                mode.name(),
                if descending {
                    "descending"
                } else {
                    "ascending"
                }
            ),
            true,
            "undo in the editor to revert",
        );
        Ok(done)
    }

    /// Unicode-safety audit of a tab (bidi controls,
    /// zero-width/tag characters, homoglyph words). Needs
    /// the body grant; the audit entry carries counts only.
    pub fn unicode_audit_tab(&mut self, tab: usize, now: i64) -> Result<UnicodeAudit, String> {
        self.body_gate("unicode_audit_tab", tab, now)?;
        self.doc_or_err("unicode_audit_tab", tab, now)?;
        let report = audit_unicode(&self.editor.tabs[tab].text);
        self.log(
            now,
            "unicode_audit_tab",
            format!(
                "unicode-audited tab {tab}: {} findings ({} high, {} medium)",
                report.total_findings, report.high, report.medium
            ),
            true,
            "no state changed",
        );
        Ok(report)
    }

    /// Merge-conflict report for a tab. Needs the body grant
    /// (labels and sides are body text); audit counts only.
    pub fn conflict_report_tab(&mut self, tab: usize, now: i64) -> Result<ConflictReport, String> {
        self.body_gate("conflict_report_tab", tab, now)?;
        self.doc_or_err("conflict_report_tab", tab, now)?;
        let report = conflict_report(&self.editor.tabs[tab].text);
        self.log(
            now,
            "conflict_report_tab",
            format!(
                "conflict-checked tab {tab}: {} conflicts, {} malformed",
                report.total_conflicts,
                report.malformed.len()
            ),
            true,
            "no state changed",
        );
        Ok(report)
    }

    /// Dry-run one file of a unified patch against a tab:
    /// parses `patch_text`, applies file `file_index` in
    /// memory only, and returns `(hunks, offsets, additions,
    /// deletions)`. Needs the body grant (whether a patch
    /// applies is a content oracle); the patch text itself is
    /// never audited, and nothing is mutated.
    pub fn patch_check_tab(
        &mut self,
        tab: usize,
        patch_text: &str,
        file_index: usize,
        now: i64,
    ) -> Result<(usize, Vec<isize>, usize, usize), String> {
        self.body_gate("patch_check_tab", tab, now)?;
        self.doc_or_err("patch_check_tab", tab, now)?;
        let refuse = |api: &mut Self, detail: &str, err: String| {
            api.log(
                now,
                "patch_check_tab",
                detail.into(),
                false,
                "no state changed",
            );
            err
        };
        let patch =
            parse_patch(patch_text).map_err(|e| refuse(self, "refused: unparseable patch", e))?;
        let Some(file) = patch.files.get(file_index) else {
            return Err(refuse(
                self,
                "refused: no such file in patch",
                format!(
                    "patch has {} file(s), no index {file_index}",
                    patch.files.len()
                ),
            ));
        };
        let outcome = apply_patch(&self.editor.tabs[tab].text, file, ApplyOptions::default())
            .map_err(|e| refuse(self, "patch does not apply", e))?;
        self.log(
            now,
            "patch_check_tab",
            format!(
                "patch-checked tab {tab}: {} hunks apply (+{} -{})",
                outcome.hunks_applied, outcome.additions, outcome.deletions
            ),
            true,
            "no state changed",
        );
        Ok((
            outcome.hunks_applied,
            outcome.offsets,
            outcome.additions,
            outcome.deletions,
        ))
    }

    /// Extract a column/block rectangle from a tab (visual
    /// columns, tab width 4). Needs the body grant (the result
    /// is body text); audit carries dimensions only.
    pub fn column_extract_tab(
        &mut self,
        tab: usize,
        start_line: usize,
        start_col: usize,
        end_line: usize,
        end_col: usize,
        now: i64,
    ) -> Result<String, String> {
        self.body_gate("column_extract_tab", tab, now)?;
        self.doc_or_err("column_extract_tab", tab, now)?;
        let sel = ColumnSelection::new(start_line, start_col, end_line, end_col, 4);
        let rect = sel.normalized();
        let out = sel.extract(&self.editor.tabs[tab].text).map_err(|e| {
            self.log(
                now,
                "column_extract_tab",
                "refused: block too large".into(),
                false,
                "no state changed",
            );
            e
        })?;
        self.log(
            now,
            "column_extract_tab",
            format!(
                "column-extracted tab {tab}: {} lines x {} cols, {} bytes",
                rect.height(),
                rect.width(),
                out.len()
            ),
            true,
            "no state changed",
        );
        Ok(out)
    }

    /// Breadcrumb symbol trail governing `line` in a tab.
    /// Needs the body grant (symbol names are body-derived);
    /// audit carries the trail length only.
    pub fn breadcrumbs_tab(
        &mut self,
        tab: usize,
        line: usize,
        now: i64,
    ) -> Result<Vec<Crumb>, String> {
        self.body_gate("breadcrumbs_tab", tab, now)?;
        self.doc_or_err("breadcrumbs_tab", tab, now)?;
        let items = self.editor.tabs[tab].outline();
        let trail = breadcrumb_trail(&items, line);
        self.log(
            now,
            "breadcrumbs_tab",
            format!(
                "breadcrumbs for tab {tab} line {line}: {} crumbs",
                trail.len()
            ),
            true,
            "no state changed",
        );
        Ok(trail)
    }

    /// Whitespace marks + indent guides for a line range of a
    /// tab, under a named whitespace mode. Needs the body
    /// grant (mark positions reveal layout); audit counts only.
    pub fn guides_tab(
        &mut self,
        tab: usize,
        start_line: usize,
        count: usize,
        mode: &str,
        now: i64,
    ) -> Result<(Vec<WhitespaceMark>, Vec<LineGuides>, bool), String> {
        self.body_gate("guides_tab", tab, now)?;
        let Some(mode) = WhitespaceMode::from_name(mode) else {
            self.log(
                now,
                "guides_tab",
                "refused: unknown whitespace mode".into(),
                false,
                "no state changed",
            );
            return Err(
                "unknown whitespace mode (none, selection, boundary, trailing, all)".into(),
            );
        };
        self.doc_or_err("guides_tab", tab, now)?;
        let count = count.min(MAX_LINES);
        let doc = &self.editor.tabs[tab];
        let selection = if doc.has_selection() {
            Some(doc.selection())
        } else {
            None
        };
        let (marks, truncated) = whitespace_marks(&doc.text, start_line, count, mode, selection, 4);
        let guides = indent_guides(&doc.text, start_line, count, 4, 4, None);
        self.log(
            now,
            "guides_tab",
            format!(
                "guides for tab {tab} at line {start_line}: {} marks, {} guide rows{}",
                marks.len(),
                guides.len(),
                if truncated { " (truncated)" } else { "" }
            ),
            true,
            "no state changed",
        );
        Ok((marks, guides, truncated))
    }

    /// Large-file facts + degradation policy for a tab. Needs
    /// the body grant (line lengths are content-derived);
    /// audit carries the headline counts only.
    pub fn large_file_report_tab(
        &mut self,
        tab: usize,
        now: i64,
    ) -> Result<(IndexStats, LargeFilePolicy), String> {
        self.body_gate("large_file_report_tab", tab, now)?;
        self.doc_or_err("large_file_report_tab", tab, now)?;
        let stats = index_stats(self.editor.tabs[tab].text.as_bytes());
        let policy = LargeFilePolicy::for_stats(&stats);
        self.log(
            now,
            "large_file_report_tab",
            format!(
                "large-file report for tab {tab}: {} bytes, {} lines, large={}",
                stats.bytes, stats.lines, policy.is_large
            ),
            true,
            "no state changed",
        );
        Ok((stats, policy))
    }

    /// Expand an Emmet abbreviation (Leap-7). The input is
    /// caller-supplied, so this needs only `can_read`; the
    /// abbreviation itself is never audited, only sizes.
    pub fn emmet_expand(&mut self, abbr: &str, now: i64) -> Result<Expansion, String> {
        self.read_gate_audited("emmet_expand", now)?;
        match expand_emmet(abbr) {
            Ok(expansion) => {
                self.log(
                    now,
                    "emmet_expand",
                    format!(
                        "expanded {}-byte abbreviation to {} bytes",
                        abbr.len(),
                        expansion.text.len()
                    ),
                    true,
                    "no state changed",
                );
                Ok(expansion)
            }
            Err(e) => {
                self.log(
                    now,
                    "emmet_expand",
                    format!("refused {}-byte abbreviation: invalid", abbr.len()),
                    false,
                    "no state changed",
                );
                Err(e.to_string())
            }
        }
    }

    /// Parse compiler/linter output into quickfix items
    /// (Leap-7). Caller-supplied text, `can_read` only;
    /// audit carries counts, never paths or messages.
    pub fn quickfix_parse(
        &mut self,
        output: &str,
        now: i64,
    ) -> Result<QuickfixParseReport, String> {
        self.read_gate_audited("quickfix_parse", now)?;
        const MAX_OUTPUT_BYTES: usize = 1024 * 1024;
        if output.len() > MAX_OUTPUT_BYTES {
            self.log(
                now,
                "quickfix_parse",
                format!("refused {}-byte output: too large", output.len()),
                false,
                "no state changed",
            );
            return Err(format!(
                "output too large to parse (max {MAX_OUTPUT_BYTES} bytes)"
            ));
        }
        let report = parse_quickfix_output(output);
        self.log(
            now,
            "quickfix_parse",
            format!(
                "parsed {} bytes: {} items, {} unparsed lines{}",
                output.len(),
                report.items.len(),
                report.unparsed_lines,
                if report.truncated { " (truncated)" } else { "" }
            ),
            true,
            "no state changed",
        );
        Ok(report)
    }

    /// Lexical references to `name` in a tab, classified
    /// code/string/comment (Leap-7). Needs the body grant
    /// (positions are content-derived); the name itself is
    /// never audited.
    pub fn references_tab(
        &mut self,
        tab: usize,
        name: &str,
        now: i64,
    ) -> Result<ReferenceReport, String> {
        self.body_gate("references_tab", tab, now)?;
        self.doc_or_err("references_tab", tab, now)?;
        let doc = &self.editor.tabs[tab];
        let report = find_references(&doc.text, name, doc.language());
        self.log(
            now,
            "references_tab",
            format!(
                "references in tab {tab}: {} code, {} string, {} comment{}",
                report.code_count(),
                report.string_count(),
                report.comment_count(),
                if report.truncated { " (truncated)" } else { "" }
            ),
            true,
            "no state changed",
        );
        Ok(report)
    }

    /// Preview renaming `old` to `new` in a tab without
    /// applying it (Leap-7). Needs the body grant (the
    /// preview contains the new body); names never audited.
    pub fn rename_preview_tab(
        &mut self,
        tab: usize,
        old: &str,
        new: &str,
        now: i64,
    ) -> Result<RenamePreview, String> {
        self.body_gate("rename_preview_tab", tab, now)?;
        self.doc_or_err("rename_preview_tab", tab, now)?;
        let doc = &self.editor.tabs[tab];
        match rename_preview(&doc.text, old, new, doc.language()) {
            Ok(preview) => {
                self.log(
                    now,
                    "rename_preview_tab",
                    format!(
                        "rename preview in tab {tab}: {} edits, {} skipped in strings, {} in comments",
                        preview.edits.len(),
                        preview.skipped_in_strings,
                        preview.skipped_in_comments
                    ),
                    true,
                    "no state changed",
                );
                Ok(preview)
            }
            Err(e) => {
                self.log(
                    now,
                    "rename_preview_tab",
                    format!("refused rename preview in tab {tab}: {e}"),
                    false,
                    "no state changed",
                );
                Err(e.to_string())
            }
        }
    }

    /// Byte range of the named text object at `offset` in a
    /// tab (Leap-7): kind is a `TextObjectKind` name
    /// (`word`, `sentence`, `double_quote`, `paren`, `tag`,
    /// …), scope is `inner` or `around`. Body grant; audit
    /// carries the range size only.
    pub fn text_object_tab(
        &mut self,
        tab: usize,
        offset: usize,
        kind: &str,
        scope: &str,
        now: i64,
    ) -> Result<Option<(usize, usize)>, String> {
        self.body_gate("text_object_tab", tab, now)?;
        let (Some(kind), Some(scope)) = (
            TextObjectKind::from_name(kind),
            match scope {
                "inner" => Some(Scope::Inner),
                "around" => Some(Scope::Around),
                _ => None,
            },
        ) else {
            self.log(
                now,
                "text_object_tab",
                "refused: unknown text object kind or scope".into(),
                false,
                "no state changed",
            );
            return Err("unknown text object kind or scope (inner/around)".into());
        };
        self.doc_or_err("text_object_tab", tab, now)?;
        let range = text_object(&self.editor.tabs[tab].text, offset, kind, scope);
        self.log(
            now,
            "text_object_tab",
            format!(
                "text object {} in tab {tab}: {}",
                kind.name(),
                range.map_or("none".to_string(), |(s, e)| format!("{} bytes", e - s))
            ),
            true,
            "no state changed",
        );
        Ok(range)
    }

    /// Next larger selection range around `(start, end)` in
    /// a tab (Leap-7 expand-selection ladder). Body grant;
    /// audit carries sizes only.
    pub fn expand_selection_tab(
        &mut self,
        tab: usize,
        start: usize,
        end: usize,
        now: i64,
    ) -> Result<Option<(usize, usize)>, String> {
        self.body_gate("expand_selection_tab", tab, now)?;
        self.doc_or_err("expand_selection_tab", tab, now)?;
        let range = expand_selection(&self.editor.tabs[tab].text, (start, end));
        self.log(
            now,
            "expand_selection_tab",
            format!(
                "expand selection in tab {tab}: {}",
                range.map_or("none".to_string(), |(s, e)| format!("{} bytes", e - s))
            ),
            true,
            "no state changed",
        );
        Ok(range)
    }

    /// Structured-data check of a tab (Leap-8): JSON/XML
    /// validation or YAML-subset audit. `kind` is
    /// "json"/"xml"/"yaml", or "auto" to sniff from
    /// content. Needs the body grant (diagnostics carry
    /// positions in the body); audit carries counts only.
    pub fn structured_check_tab(
        &mut self,
        tab: usize,
        kind: &str,
        now: i64,
    ) -> Result<StructuredReport, String> {
        self.body_gate("structured_check_tab", tab, now)?;
        self.doc_or_err("structured_check_tab", tab, now)?;
        let text = &self.editor.tabs[tab].text;
        let kind = if kind.eq_ignore_ascii_case("auto") {
            match sniff_structured(text) {
                Some(k) => k,
                None => {
                    self.log(
                        now,
                        "structured_check_tab",
                        format!("structured check on tab {tab}: kind not recognised"),
                        false,
                        "no state changed",
                    );
                    return Err("could not detect structured kind; pass json, xml or yaml".into());
                }
            }
        } else {
            match StructuredKind::from_name(kind) {
                Some(k) => k,
                None => {
                    self.log(
                        now,
                        "structured_check_tab",
                        format!("structured check on tab {tab}: unknown kind refused"),
                        false,
                        "no state changed",
                    );
                    return Err("unknown structured kind (json, xml, yaml or auto)".into());
                }
            }
        };
        let report = check_structured(text, kind);
        self.log(
            now,
            "structured_check_tab",
            format!(
                "structured-checked tab {tab} as {}: valid={}, {} errors, {} warnings",
                kind.name(),
                report.valid,
                report.error_count(),
                report.warning_count()
            ),
            true,
            "no state changed",
        );
        Ok(report)
    }

    /// CSV/TSV shape report for a tab (Leap-8). The
    /// delimiter is auto-detected; the report carries
    /// counts only, never cell text. Body grant required:
    /// shape is derived from the body.
    pub fn table_report_tab(
        &mut self,
        tab: usize,
        has_header: bool,
        now: i64,
    ) -> Result<TableReport, String> {
        self.body_gate("table_report_tab", tab, now)?;
        self.doc_or_err("table_report_tab", tab, now)?;
        let text = &self.editor.tabs[tab].text;
        let delimiter = detect_delimiter(text);
        let report = parse_table(text, delimiter).report(has_header);
        self.log(
            now,
            "table_report_tab",
            format!(
                "table report on tab {tab}: {} rows, {} cols, {} ragged",
                report.rows, report.cols, report.ragged_rows
            ),
            true,
            "no state changed",
        );
        Ok(report)
    }

    /// Prose style lint for a tab (Leap-8). Findings carry
    /// positions and rule names, never body excerpts.
    pub fn style_lint_tab(
        &mut self,
        tab: usize,
        max_line_chars: usize,
        now: i64,
    ) -> Result<StyleReport, String> {
        self.body_gate("style_lint_tab", tab, now)?;
        self.doc_or_err("style_lint_tab", tab, now)?;
        let options = StyleOptions {
            max_line_chars: max_line_chars.clamp(20, 1000),
            ..StyleOptions::default()
        };
        let report = lint_style(&self.editor.tabs[tab].text, &options);
        self.log(
            now,
            "style_lint_tab",
            format!(
                "style-linted tab {tab}: {} findings over {} lines",
                report.findings.len(),
                report.lines_checked
            ),
            true,
            "no state changed",
        );
        Ok(report)
    }

    /// Fold report for a tab (Leap-8): fold counts by kind,
    /// collapsed state, hidden/visible line counts.
    pub fn fold_report_tab(&mut self, tab: usize, now: i64) -> Result<FoldReport, String> {
        self.body_gate("fold_report_tab", tab, now)?;
        self.doc_or_err("fold_report_tab", tab, now)?;
        let doc = &self.editor.tabs[tab];
        let folds = compute_folds(doc);
        let report = fold_report(&folds, &doc.folds, doc.line_count());
        self.log(
            now,
            "fold_report_tab",
            format!(
                "fold report on tab {tab}: {} folds, {} collapsed, {} hidden lines",
                report.total_folds, report.collapsed, report.hidden_lines
            ),
            true,
            "no state changed",
        );
        Ok(report)
    }

    /// Encoding/line-ending audit of a tab's decoded text
    /// (Leap-8): census, replacement-char damage, stray BOM.
    pub fn encoding_audit_tab(
        &mut self,
        tab: usize,
        now: i64,
    ) -> Result<TextEncodingAudit, String> {
        self.body_gate("encoding_audit_tab", tab, now)?;
        self.doc_or_err("encoding_audit_tab", tab, now)?;
        let report = audit_text(&self.editor.tabs[tab].text);
        self.log(
            now,
            "encoding_audit_tab",
            format!(
                "encoding-audited tab {tab}: {} chars, {} replacement chars, mixed endings={}",
                report.chars, report.replacement_chars, report.line_endings.mixed
            ),
            true,
            "no state changed",
        );
        Ok(report)
    }

    /// Translate a Vim/Emacs/default key sequence into a
    /// neutral action plan (Leap-9). Caller-supplied input,
    /// so `can_read` only; the sequence itself is never
    /// audited, only sizes and action counts.
    pub fn keymap_plan(
        &mut self,
        profile: &str,
        sequence: &str,
        now: i64,
    ) -> Result<KeymapPlan, String> {
        self.read_gate_audited("keymap_plan", now)?;
        match plan_keymap(profile, sequence) {
            Ok(plan) => {
                self.log(
                    now,
                    "keymap_plan",
                    format!(
                        "planned {}-byte {} sequence: {} actions, complete={}, {} unsupported",
                        sequence.len(),
                        plan.profile.name(),
                        plan.actions.len(),
                        plan.complete,
                        plan.unsupported_count()
                    ),
                    true,
                    "no state changed",
                );
                Ok(plan)
            }
            Err(e) => {
                self.log(
                    now,
                    "keymap_plan",
                    format!("refused {}-byte key sequence: invalid", sequence.len()),
                    false,
                    "no state changed",
                );
                Err(e)
            }
        }
    }

    /// Expand a caller-supplied macro library (`crabby-macro
    /// 1` text) entry into a flat playback plan (Leap-9).
    /// `can_read` only; the definition and entry name are
    /// never audited, only sizes and step counts. Planning
    /// only — nothing is played back into a tab.
    pub fn macro_plan(
        &mut self,
        definition: &str,
        entry: &str,
        repeat: usize,
        now: i64,
    ) -> Result<PlaybackPlan, String> {
        self.read_gate_audited("macro_plan", now)?;
        let result = MacroLibrary::from_text(definition)
            .and_then(|library| expand_macro(&library, entry, repeat));
        match result {
            Ok(plan) => {
                self.log(
                    now,
                    "macro_plan",
                    format!(
                        "expanded {}-byte macro library: {} steps, repeat {}",
                        definition.len(),
                        plan.steps.len(),
                        plan.repeat
                    ),
                    true,
                    "no state changed",
                );
                Ok(plan)
            }
            Err(e) => {
                self.log(
                    now,
                    "macro_plan",
                    format!(
                        "refused {}-byte macro library: invalid or unexpandable",
                        definition.len()
                    ),
                    false,
                    "no state changed",
                );
                Err(e)
            }
        }
    }

    /// Grammar-heuristic check of a tab (Leap-9). Needs the
    /// body grant (findings carry positions and messages
    /// quoting the offending words); audit carries counts
    /// only, never the text.
    pub fn grammar_check_tab(&mut self, tab: usize, now: i64) -> Result<GrammarReport, String> {
        self.body_gate("grammar_check_tab", tab, now)?;
        self.doc_or_err("grammar_check_tab", tab, now)?;
        let report = check_grammar(&self.editor.tabs[tab].text, &GrammarOptions::default());
        self.log(
            now,
            "grammar_check_tab",
            format!(
                "grammar-checked tab {tab}: {} findings ({} errors) over {} words{}",
                report.findings.len(),
                report.errors(),
                report.words_checked,
                if report.truncated { " (truncated)" } else { "" }
            ),
            true,
            "no state changed",
        );
        Ok(report)
    }

    /// Three-way merge of three tabs (Leap-10): `base_tab`
    /// is the common ancestor, `ours_tab`/`theirs_tab` the
    /// two derivations. Planning only — the merged text is
    /// returned with conflict markers where the sides
    /// disagree; no tab is modified. Body grant required
    /// (the result is document text); audit counts only.
    pub fn merge3_tabs(
        &mut self,
        base_tab: usize,
        ours_tab: usize,
        theirs_tab: usize,
        now: i64,
    ) -> Result<MergeOutcome, String> {
        self.body_gate("merge3_tabs", base_tab, now)?;
        self.doc_or_err("merge3_tabs", base_tab, now)?;
        self.doc_or_err("merge3_tabs", ours_tab, now)?;
        self.doc_or_err("merge3_tabs", theirs_tab, now)?;
        let base = self.editor.tabs[base_tab].text.clone();
        let ours = self.editor.tabs[ours_tab].text.clone();
        let theirs = self.editor.tabs[theirs_tab].text.clone();
        match merge3(&base, &ours, &theirs, &MergeOptions::default()) {
            Ok(outcome) => {
                self.log(
                    now,
                    "merge3_tabs",
                    format!(
                        "merged tabs {base_tab}/{ours_tab}/{theirs_tab}: {} clean regions, {} conflicts, {} output lines",
                        outcome.report().clean_regions,
                        outcome.stats.conflicts,
                        outcome.stats.output_lines
                    ),
                    true,
                    "no state changed",
                );
                Ok(outcome)
            }
            Err(e) => {
                self.log(
                    now,
                    "merge3_tabs",
                    format!("refused merge of tabs {base_tab}/{ours_tab}/{theirs_tab}: over caps"),
                    false,
                    "no state changed",
                );
                Err(e)
            }
        }
    }

    /// Inferred column schema for a CSV/TSV tab (Leap-10).
    /// Column names come from the header row, so this needs
    /// the body grant; audit carries counts only.
    pub fn table_schema_tab(
        &mut self,
        tab: usize,
        has_header: bool,
        now: i64,
    ) -> Result<Vec<ColumnSchema>, String> {
        self.body_gate("table_schema_tab", tab, now)?;
        self.doc_or_err("table_schema_tab", tab, now)?;
        let text = &self.editor.tabs[tab].text;
        let delimiter = detect_delimiter(text);
        let schema = infer_schema(&parse_table(text, delimiter), has_header);
        self.log(
            now,
            "table_schema_tab",
            format!(
                "inferred schema on tab {tab}: {} columns, {} mixed",
                schema.len(),
                schema.iter().filter(|c| c.mixed).count()
            ),
            true,
            "no state changed",
        );
        Ok(schema)
    }

    /// Markdown heading report plus generated table of
    /// contents for a tab (Leap-10). Body grant required
    /// (the TOC carries heading titles); audit counts only.
    pub fn heading_report_tab(
        &mut self,
        tab: usize,
        now: i64,
    ) -> Result<(HeadingReport, String), String> {
        self.body_gate("heading_report_tab", tab, now)?;
        self.doc_or_err("heading_report_tab", tab, now)?;
        let text = &self.editor.tabs[tab].text;
        let report = heading_report(text);
        let toc = generate_toc(text, &TocOptions::default());
        self.log(
            now,
            "heading_report_tab",
            format!(
                "heading report on tab {tab}: {} headings, {} diagnostics",
                report.headings, report.diagnostics
            ),
            true,
            "no state changed",
        );
        Ok((report, toc))
    }

    /// Preview a multi-cursor template edit plan (Leap-10)
    /// over caller-supplied byte selections in a tab.
    /// Nothing is applied; the plan's replacements derive
    /// from selected text, so the body grant is required
    /// and the audit carries counts only (never the
    /// template or selections' text).
    pub fn multi_plan_tab(
        &mut self,
        tab: usize,
        selections: &[(usize, usize)],
        template: &str,
        now: i64,
    ) -> Result<EditPlan, String> {
        self.body_gate("multi_plan_tab", tab, now)?;
        self.doc_or_err("multi_plan_tab", tab, now)?;
        let plan = plan_template(
            &self.editor.tabs[tab].text,
            selections,
            template,
            &TemplateOptions::default(),
        );
        self.log(
            now,
            "multi_plan_tab",
            format!(
                "planned {}-selection template on tab {tab}: {} edits, {} errors",
                selections.len(),
                plan.edits.len(),
                plan.errors.len()
            ),
            plan.is_valid(),
            "no state changed",
        );
        Ok(plan)
    }

    /// Link/reference audit of a tab (Leap-11). Body grant
    /// required (the report carries link text and targets);
    /// audit carries counts only.
    pub fn link_audit_tab(&mut self, tab: usize, now: i64) -> Result<LinkReport, String> {
        self.body_gate("link_audit_tab", tab, now)?;
        self.doc_or_err("link_audit_tab", tab, now)?;
        let report = audit_links(&self.editor.tabs[tab].text);
        self.log(
            now,
            "link_audit_tab",
            format!("link-audited tab {tab}: {}", link_summary(&report)),
            true,
            "no state changed",
        );
        Ok(report)
    }

    /// Annotation (TODO/FIXME/…) index of a tab (Leap-11).
    /// Body grant required (messages quote the document);
    /// audit carries counts only.
    pub fn annotation_report_tab(
        &mut self,
        tab: usize,
        now: i64,
    ) -> Result<AnnotationReport, String> {
        self.body_gate("annotation_report_tab", tab, now)?;
        self.doc_or_err("annotation_report_tab", tab, now)?;
        let report = scan_annotations(&self.editor.tabs[tab].text, &AnnotationOptions::default());
        self.log(
            now,
            "annotation_report_tab",
            format!(
                "scanned annotations on tab {tab}: {}",
                annotation_summary(&report)
            ),
            true,
            "no state changed",
        );
        Ok(report)
    }

    /// Colour-literal scan of a tab (Leap-11). Body grant
    /// required (literals are document text); audit counts
    /// only.
    pub fn color_scan_tab(&mut self, tab: usize, now: i64) -> Result<ColorScan, String> {
        self.body_gate("color_scan_tab", tab, now)?;
        self.doc_or_err("color_scan_tab", tab, now)?;
        let scan = scan_colors(&self.editor.tabs[tab].text, &ColorScanOptions::default());
        self.log(
            now,
            "color_scan_tab",
            format!("scanned colours on tab {tab}: {}", color_summary(&scan)),
            true,
            "no state changed",
        );
        Ok(scan)
    }

    /// Accessibility audit of a tab (Leap-11). Body grant
    /// required (issue messages quote link text); audit
    /// carries counts only.
    pub fn a11y_audit_tab(&mut self, tab: usize, now: i64) -> Result<A11yReport, String> {
        self.body_gate("a11y_audit_tab", tab, now)?;
        self.doc_or_err("a11y_audit_tab", tab, now)?;
        let report = audit_accessibility(&self.editor.tabs[tab].text);
        self.log(
            now,
            "a11y_audit_tab",
            format!("accessibility-audited tab {tab}: {}", a11y_summary(&report)),
            true,
            "no state changed",
        );
        Ok(report)
    }

    /// Rope-core statistics of a tab (Leap-12). Body grant
    /// required (chunking derives from the text); audit counts
    /// only.
    pub fn rope_stats_tab(&mut self, tab: usize, now: i64) -> Result<RopeStats, String> {
        self.body_gate("rope_stats_tab", tab, now)?;
        self.doc_or_err("rope_stats_tab", tab, now)?;
        // Surface refusal (e.g. text over the rope byte cap)
        // instead of reporting zeroed stats as success.
        let stats = match Rope::from_str(&self.editor.tabs[tab].text) {
            Ok(r) => r.stats(),
            Err(e) => {
                self.log(
                    now,
                    "rope_stats_tab",
                    format!("rope stats refused for tab {tab}: {e}"),
                    false,
                    "no state changed",
                );
                return Err(e);
            }
        };
        self.log(
            now,
            "rope_stats_tab",
            format!("rope-statsed tab {tab}: {}", stats.summary()),
            true,
            "no state changed",
        );
        Ok(stats)
    }

    /// Bracket diagnosis of a tab (Leap-12). Body grant
    /// required (issue messages quote positions in the text);
    /// audit counts only.
    pub fn bracket_diagnosis_tab(
        &mut self,
        tab: usize,
        now: i64,
    ) -> Result<BracketDiagnosis, String> {
        self.body_gate("bracket_diagnosis_tab", tab, now)?;
        self.doc_or_err("bracket_diagnosis_tab", tab, now)?;
        let diag = diagnose_brackets(&self.editor.tabs[tab].text, &DiagnoseOptions::default());
        self.log(
            now,
            "bracket_diagnosis_tab",
            format!("bracket-diagnosed tab {tab}: {}", diag.summary()),
            true,
            "no state changed",
        );
        Ok(diag)
    }

    /// Phonetic/keyboard-aware suggestions for `word` drawn
    /// from a tab's own vocabulary (Leap-12). Body grant
    /// required (suggestions are document words); the audit
    /// carries counts only, never the query or suggestions.
    pub fn phonetic_suggestions_tab(
        &mut self,
        tab: usize,
        word: &str,
        now: i64,
    ) -> Result<Vec<Suggestion>, String> {
        self.body_gate("phonetic_suggestions_tab", tab, now)?;
        self.doc_or_err("phonetic_suggestions_tab", tab, now)?;
        let text = &self.editor.tabs[tab].text;
        let mut vocab: Vec<&str> = Vec::new();
        let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
        for w in text.split(|c: char| !c.is_ascii_alphabetic()) {
            if w.len() >= 2 && vocab.len() < 20_000 && seen.insert(w) {
                vocab.push(w);
            }
        }
        let suggestions = rank_suggestions(word, vocab.iter().copied(), 10);
        self.log(
            now,
            "phonetic_suggestions_tab",
            format!(
                "phonetic suggestions on tab {tab}: {} suggestion(s)",
                suggestions.len()
            ),
            true,
            "no state changed",
        );
        Ok(suggestions)
    }

    /// Syntax-tree statistics of a tab (Leap-13). Body grant
    /// required (structure derives from the text); audit counts only.
    pub fn syntax_tree_tab(&mut self, tab: usize, now: i64) -> Result<SyntaxTreeStats, String> {
        self.body_gate("syntax_tree_tab", tab, now)?;
        self.doc_or_err("syntax_tree_tab", tab, now)?;
        // Propagate parse refusal (proof22): over-cap
        // text reported zeroed stats as success (audit
        // ok), indistinguishable from an empty document.
        let stats = match parse_syntax_tree(&self.editor.tabs[tab].text) {
            Ok(tree) => tree.stats(),
            Err(e) => {
                self.log(
                    now,
                    "syntax_tree_tab",
                    format!("refused syntax-tree tab {tab}: {e}"),
                    false,
                    "no state changed",
                );
                return Err(e);
            }
        };
        self.log(
            now,
            "syntax_tree_tab",
            format!("syntax-tree tab {tab}: {}", stats.summary()),
            true,
            "no state changed",
        );
        Ok(stats)
    }

    /// Linear-time regex search in a tab (Leap-13). Body grant
    /// required (match spans are a content oracle); the audit
    /// carries counts only, never the pattern or matched text.
    pub fn regex_search_tab(
        &mut self,
        tab: usize,
        pattern: &str,
        now: i64,
    ) -> Result<RegexReport, String> {
        self.body_gate("regex_search_tab", tab, now)?;
        self.doc_or_err("regex_search_tab", tab, now)?;
        let report =
            regex_search_report(pattern, &self.editor.tabs[tab].text, 1_000).map_err(|e| {
                self.log(
                    now,
                    "regex_search_tab",
                    format!("regex search on tab {tab}: invalid pattern"),
                    false,
                    "no state changed",
                );
                e
            })?;
        self.log(
            now,
            "regex_search_tab",
            format!("regex search on tab {tab}: {}", report.summary()),
            true,
            "no state changed",
        );
        Ok(report)
    }

    /// Semantic-token classification report for a tab (Leap-13).
    /// Body grant required; audit counts only.
    pub fn semantic_tokens_tab(
        &mut self,
        tab: usize,
        now: i64,
    ) -> Result<SemanticTokenReport, String> {
        self.body_gate("semantic_tokens_tab", tab, now)?;
        self.doc_or_err("semantic_tokens_tab", tab, now)?;
        let report = semantic_token_report(&self.editor.tabs[tab].text);
        self.log(
            now,
            "semantic_tokens_tab",
            format!("semantic tokens on tab {tab}: {}", report.summary()),
            true,
            "no state changed",
        );
        Ok(report)
    }

    /// Bidi layout report for a tab (Leap-14). Body grant;
    /// audit counts only.
    pub fn bidi_report_tab(&mut self, tab: usize, now: i64) -> Result<BidiReport, String> {
        self.body_gate("bidi_report_tab", tab, now)?;
        self.doc_or_err("bidi_report_tab", tab, now)?;
        let report = bidi_report(&self.editor.tabs[tab].text);
        self.log(
            now,
            "bidi_report_tab",
            format!("bidi tab {tab}: {}", report.summary()),
            true,
            "no state changed",
        );
        Ok(report)
    }

    /// Local completion report at the tab caret (Leap-14).
    /// Body grant; audit counts only, never labels/prefix.
    pub fn completion_report_tab(
        &mut self,
        tab: usize,
        now: i64,
    ) -> Result<CompletionReport, String> {
        self.body_gate("completion_report_tab", tab, now)?;
        self.doc_or_err("completion_report_tab", tab, now)?;
        let doc = &self.editor.tabs[tab];
        let report = completion_report(&doc.text, doc.cursor);
        self.log(
            now,
            "completion_report_tab",
            format!("completion tab {tab}: {}", report.summary()),
            true,
            "no state changed",
        );
        Ok(report)
    }

    /// Tree-sitter-style structural query over a tab (Leap-14).
    /// Body grant; audit counts only, never the query text.
    pub fn ts_query_tab(
        &mut self,
        tab: usize,
        query: &str,
        now: i64,
    ) -> Result<QueryReport, String> {
        self.body_gate("ts_query_tab", tab, now)?;
        self.doc_or_err("ts_query_tab", tab, now)?;
        let text = &self.editor.tabs[tab].text;
        // Parse refusal is audited like the invalid-query
        // refusal below (proof23: it propagated with no
        // audit entry, invisible in the log).
        let tree = match parse_syntax_tree(text) {
            Ok(tree) => tree,
            Err(e) => {
                self.log(
                    now,
                    "ts_query_tab",
                    format!("ts query on tab {tab}: parse refused"),
                    false,
                    "no state changed",
                );
                return Err(e);
            }
        };
        let report = ts_query_report(query, &tree, text).map_err(|e| {
            self.log(
                now,
                "ts_query_tab",
                format!("ts query on tab {tab}: invalid query"),
                false,
                "no state changed",
            );
            e
        })?;
        self.log(
            now,
            "ts_query_tab",
            format!("ts query tab {tab}: {}", report.summary()),
            true,
            "no state changed",
        );
        Ok(report)
    }

    /// Unicode normalization audit of a tab (Leap-15). Body
    /// grant; audit counts only, never the text.
    pub fn normalization_report_tab(
        &mut self,
        tab: usize,
        now: i64,
    ) -> Result<NormalizationReport, String> {
        self.body_gate("normalization_report_tab", tab, now)?;
        self.doc_or_err("normalization_report_tab", tab, now)?;
        let report = normalization_report(&self.editor.tabs[tab].text);
        self.log(
            now,
            "normalization_report_tab",
            format!("normalization tab {tab}: {}", report.summary()),
            true,
            "no state changed",
        );
        Ok(report)
    }

    /// UAX #29 word segmentation counts for a tab (Leap-15).
    /// Body grant; audit counts only.
    pub fn word_segment_report_tab(
        &mut self,
        tab: usize,
        now: i64,
    ) -> Result<WordSegReport, String> {
        self.body_gate("word_segment_report_tab", tab, now)?;
        self.doc_or_err("word_segment_report_tab", tab, now)?;
        let report = word_segment_report(&self.editor.tabs[tab].text);
        self.log(
            now,
            "word_segment_report_tab",
            format!("word segments tab {tab}: {}", report.summary()),
            true,
            "no state changed",
        );
        Ok(report)
    }

    /// Display-width audit of a tab (Leap-15). Body grant;
    /// audit counts only.
    pub fn width_report_tab(&mut self, tab: usize, now: i64) -> Result<WidthReport, String> {
        self.body_gate("width_report_tab", tab, now)?;
        self.doc_or_err("width_report_tab", tab, now)?;
        let report = width_report(&self.editor.tabs[tab].text, 4);
        self.log(
            now,
            "width_report_tab",
            format!("width tab {tab}: {}", report.summary()),
            true,
            "no state changed",
        );
        Ok(report)
    }

    /// Aho-Corasick multi-pattern search in a tab (Leap-15).
    /// Body grant; audit counts only, never the patterns or
    /// matched text.
    pub fn multi_search_tab(
        &mut self,
        tab: usize,
        patterns: &[&str],
        now: i64,
    ) -> Result<AcReport, String> {
        self.body_gate("multi_search_tab", tab, now)?;
        self.doc_or_err("multi_search_tab", tab, now)?;
        let report = multi_search(&self.editor.tabs[tab].text, patterns, AcOptions::default())
            .map_err(|e| {
                self.log(
                    now,
                    "multi_search_tab",
                    format!("multi search on tab {tab}: invalid patterns"),
                    false,
                    "no state changed",
                );
                e
            })?;
        self.log(
            now,
            "multi_search_tab",
            format!("multi search tab {tab}: {}", report.summary()),
            true,
            "no state changed",
        );
        Ok(report)
    }

    /// Code metrics for a tab (Leap-16). Body grant; audit
    /// counts only, never the text or function names.
    pub fn code_metrics_tab(&mut self, tab: usize, now: i64) -> Result<CodeMetrics, String> {
        self.body_gate("code_metrics_tab", tab, now)?;
        self.doc_or_err("code_metrics_tab", tab, now)?;
        let report = code_metrics(&self.editor.tabs[tab].text);
        self.log(
            now,
            "code_metrics_tab",
            format!("code metrics tab {tab}: {}", report.summary()),
            true,
            "no state changed",
        );
        Ok(report)
    }

    /// Duplicated-block report for a tab (Leap-16). Body
    /// grant; audit counts only, never block previews.
    pub fn clone_report_tab(&mut self, tab: usize, now: i64) -> Result<CloneReport, String> {
        self.body_gate("clone_report_tab", tab, now)?;
        self.doc_or_err("clone_report_tab", tab, now)?;
        let report = find_clones(&self.editor.tabs[tab].text, CloneOptions::default());
        self.log(
            now,
            "clone_report_tab",
            format!("clones tab {tab}: {}", report.summary()),
            true,
            "no state changed",
        );
        Ok(report)
    }

    /// Audit `paths` against a tab parsed as `.gitignore`
    /// (Leap-16). A trailing `/` on a path marks it a
    /// directory. Body grant; audit counts only, never the
    /// paths or patterns.
    pub fn gitignore_audit_tab(
        &mut self,
        tab: usize,
        paths: &[&str],
        now: i64,
    ) -> Result<IgnoreAudit, String> {
        self.body_gate("gitignore_audit_tab", tab, now)?;
        self.doc_or_err("gitignore_audit_tab", tab, now)?;
        if paths.is_empty() || paths.len() > crate::leap16::MAX_IGNORE_AUDIT_PATHS {
            self.log(
                now,
                "gitignore_audit_tab",
                format!("gitignore audit on tab {tab}: invalid path list"),
                false,
                "no state changed",
            );
            return Err(format!(
                "path list must hold 1..={} paths",
                crate::leap16::MAX_IGNORE_AUDIT_PATHS
            ));
        }
        let set = parse_gitignore(&self.editor.tabs[tab].text);
        let pairs: Vec<(&str, bool)> = paths
            .iter()
            .map(|p| match p.strip_suffix('/') {
                Some(dir) if !dir.is_empty() => (dir, true),
                _ => (*p, false),
            })
            .collect();
        let report = set.audit(&pairs);
        self.log(
            now,
            "gitignore_audit_tab",
            format!("gitignore tab {tab}: {}", report.summary()),
            true,
            "no state changed",
        );
        Ok(report)
    }

    /// Rename a file-backed tab's file within its own
    /// directory. `new_name` must be a plain basename (no path
    /// separators, no `.`/`..`, no Windows-illegal characters),
    /// the target must not exist, and the tab must be clean so
    /// the rename cannot strand unsaved edits under a new name
    /// the user did not choose. Needs `can_save` plus explicit
    /// confirmation on every call. Returns `(old, new)` paths
    /// so the host can issue an undo that renames back.
    pub fn rename_file(
        &mut self,
        tab: usize,
        new_name: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<(PathBuf, PathBuf), String> {
        self.save_gate("rename_file", confirmed, now)?;
        let refuse = |api: &mut Self, detail: String, err: String| {
            api.log(now, "rename_file", detail, false, "no state changed");
            err
        };
        // Name validation is tab-independent: do it before the
        // lookup so it cannot probe tab existence.
        if !valid_basename(new_name) {
            return Err(refuse(
                self,
                format!("refused rename of tab {tab}: not a plain file name"),
                "invalid new_name: must be a plain file name (no separators or illegal characters)"
                    .into(),
            ));
        }
        self.doc_or_err("rename_file", tab, now)?;
        let doc = &self.editor.tabs[tab];
        let Some(old) = doc.path.clone() else {
            return Err(refuse(
                self,
                format!("refused rename of untitled tab {tab}"),
                "tab has no file yet; use save_as".into(),
            ));
        };
        if doc.dirty {
            return Err(refuse(
                self,
                format!("refused rename of dirty tab {tab}"),
                "tab has unsaved changes; save before renaming".into(),
            ));
        }
        match std::fs::metadata(&old) {
            Ok(m) if m.is_file() => {}
            _ => {
                return Err(refuse(
                    self,
                    format!("refused rename of tab {tab}: file missing or not a file"),
                    "the tab's file is missing or is not a regular file".into(),
                ));
            }
        }
        let new = old.with_file_name(new_name);
        if new == old {
            return Err(refuse(
                self,
                format!("refused rename of tab {tab}: same name"),
                "new_name is the current file name".into(),
            ));
        }
        if path_owned_by_other_tab(&self.editor, tab, &new) {
            return Err(refuse(
                self,
                format!("refused rename of tab {tab}: target owned by another tab"),
                "target path is owned by another tab; rename never takes over another tab's path"
                    .into(),
            ));
        }
        if std::fs::symlink_metadata(&new).is_ok() {
            return Err(refuse(
                self,
                format!("refused rename of tab {tab}: target exists"),
                "target file already exists; rename never overwrites".into(),
            ));
        }
        if let Err(e) = std::fs::rename(&old, &new) {
            return Err(refuse(
                self,
                format!("rename of tab {tab} failed"),
                format!("rename failed: {e}"),
            ));
        }
        self.editor.tabs[tab].path = Some(new.clone());
        self.log(
            now,
            "rename_file",
            format!(
                "renamed tab {tab} {:?} to {:?}",
                audit_title(
                    &old.file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default(),
                ),
                audit_title(new_name)
            ),
            true,
            "rename back to undo",
        );
        Ok((old, new))
    }

    fn write_tab(
        &mut self,
        tab: usize,
        path: PathBuf,
        action: &str,
        now: i64,
    ) -> Result<PathBuf, String> {
        // Preserve the document's detected encoding + line
        // ending, exactly like the UI save path. Characters the
        // encoding cannot represent would be written as '?':
        // the UI warns after saving, but an agent caller gets
        // no such warning channel, so refuse instead of
        // silently destroying them (the tab stays dirty).
        let (title, (bytes_out, lossy)) = {
            let d = &self.editor.tabs[tab];
            (audit_title(&d.title()), d.to_bytes())
        };
        if lossy > 0 {
            self.log(
                now,
                action,
                format!(
                    "refused save of tab {tab} {title:?}: {lossy} characters not representable in its encoding"
                ),
                false,
                "no state changed",
            );
            return Err(format!(
                "{lossy} characters are not representable in the document encoding;                  refusing to write them as '?'"
            ));
        }
        match write_atomic(&path, &bytes_out) {
            Ok(()) => {
                let bytes = bytes_out.len();
                self.editor.tabs[tab].mark_saved(path.clone());
                self.log(
                    now,
                    action,
                    format!("saved tab {tab} {title:?} ({bytes} bytes)"),
                    true,
                    "the previous file contents are not kept by this facade",
                );
                Ok(path)
            }
            Err(e) => {
                self.log(
                    now,
                    action,
                    format!("save of tab {tab} {title:?} failed"),
                    false,
                    "no state changed",
                );
                Err(format!("save failed: {e}"))
            }
        }
    }
}

/// Title/name safe for an audit detail: control characters
/// (a Unix file name may contain a newline) become spaces and
/// the result is truncated, so an entry stays one bounded line.
fn audit_title(title: &str) -> String {
    title
        .chars()
        .take(80)
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

fn is_word_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// Visit non-overlapping matches of `query` in `text` with the
/// same semantics as `Document::find_all` (advance by the
/// needle on a match, by one char otherwise; whole-word checks
/// the neighbouring chars), stopping early when the visitor
/// returns false. `find_all` materialises every match first,
/// which a one-character query over a huge document turns
/// into an unbounded allocation despite the caller's cap.
fn for_each_match(
    text: &str,
    query: &str,
    case_sensitive: bool,
    whole_word: bool,
    visit: &mut dyn FnMut(usize, usize) -> bool,
) {
    if query.is_empty() {
        return;
    }
    let word_ok = |start: usize, end: usize| {
        !whole_word
            || (text[..start]
                .chars()
                .next_back()
                .map_or(true, |c| !is_word_char(c))
                && text[end..]
                    .chars()
                    .next()
                    .map_or(true, |c| !is_word_char(c)))
    };
    if case_sensitive {
        // KMP candidate stream: restarting find() after each
        // whole-word rejection re-preprocessed a long needle
        // per candidate (quadratic on near-match floods).
        // Accepted matches still skip to their end; rejected
        // candidates still allow the next overlapping match.
        let mut allowed_from = 0usize;
        let mut stopped = false;
        crate::for_each_kmp_match(text, query, &mut |start| {
            if stopped || start < allowed_from {
                return !stopped;
            }
            let end = start + query.len();
            if word_ok(start, end) {
                allowed_from = end;
                if !visit(start, end) {
                    stopped = true;
                    return false;
                }
            } else {
                allowed_from = start + text[start..].chars().next().map_or(1, |c| c.len_utf8());
            }
            true
        });
        return;
    }
    // Case-insensitive: KMP over chars (equivalence classes
    // are lowercase forms, as in Document::find_all). The
    // old rolling window compared the whole needle at every
    // position: needle x document quadratic at the query and
    // document caps, with no matches to trip the early stop.
    let needle: Vec<char> = query.chars().collect();
    let eq = |a: char, b: char| a.to_lowercase().eq(b.to_lowercase());
    let mut pi = vec![0usize; needle.len()];
    let mut j = 0usize;
    for i in 1..needle.len() {
        while j > 0 && !eq(needle[i], needle[j]) {
            j = pi[j - 1];
        }
        if eq(needle[i], needle[j]) {
            j += 1;
        }
        pi[i] = j;
    }
    // Ring of the last needle.len()+1 (byte, char) pairs, to
    // recover the match start and the char before it.
    let mut ring: std::collections::VecDeque<(usize, char)> = std::collections::VecDeque::new();
    let mut j = 0usize;
    let mut iter = text.char_indices().peekable();
    while let Some((byte, ch)) = iter.next() {
        ring.push_back((byte, ch));
        if ring.len() > needle.len() + 1 {
            ring.pop_front();
        }
        while j > 0 && !eq(ch, needle[j]) {
            j = pi[j - 1];
        }
        if eq(ch, needle[j]) {
            j += 1;
        }
        if j == needle.len() {
            let start = ring[ring.len() - needle.len()].0;
            let before = if ring.len() > needle.len() {
                Some(ring[ring.len() - needle.len() - 1].1)
            } else {
                None
            };
            let next_ch = iter.peek().map(|&(_, c)| c);
            let ok = !whole_word
                || (before.map_or(true, |c| !is_word_char(c))
                    && next_ch.map_or(true, |c| !is_word_char(c)));
            if ok {
                if !visit(start, byte + ch.len_utf8()) {
                    return;
                }
                j = 0;
            } else {
                j = pi[j - 1];
            }
        }
    }
}

/// Plain-basename check shared by rename verbs: non-empty, no
/// separators or Windows-illegal characters, not `.`/`..`, no
/// trailing dot/space (Windows would strip them silently).
pub(crate) fn valid_basename(name: &str) -> bool {
    // Windows device names are reserved with any extension
    // (CON, con.txt, COM1, ...); renaming to one would fail or
    // address a device there.
    let stem = name.split('.').next().unwrap_or(name).to_ascii_uppercase();
    let reserved = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || (stem.len() == 4
            && (stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem.as_bytes()[3].is_ascii_digit()
            && stem.as_bytes()[3] != b'0');
    !reserved
        && !name.is_empty()
        && name.len() <= 255
        && name != "."
        && name != ".."
        && !name.ends_with(['.', ' '])
        && !name.chars().any(|c| {
            // Format chars spoof the displayed name/extension
            // (report<RTLO>cod.exe); controls alone missed them.
            crate::unicode_audit::is_display_hostile(c)
                || matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|')
        })
}

/// True when a tab other than `tab` owns `target`'s path
/// (proof24: the filesystem check alone missed a target
/// whose file was deleted since the other tab opened it,
/// leaving two tabs owning one path).
fn path_owned_by_other_tab(editor: &Editor, tab: usize, target: &Path) -> bool {
    let target = normalize_path_for_compare(target);
    editor.tabs.iter().enumerate().any(|(idx, doc)| {
        idx != tab
            && doc
                .path
                .as_deref()
                .is_some_and(|p| normalize_path_for_compare(p) == target)
    })
}

/// Canonical form where possible (the path itself, else
/// its parent directory plus file name — the file may not
/// exist yet/anymore), lexical absolute normalization
/// (`.`/`..` folded) otherwise.
fn normalize_path_for_compare(path: &Path) -> PathBuf {
    if let Ok(canonical) = std::fs::canonicalize(path) {
        return canonical;
    }
    if let (Some(parent), Some(name)) = (path.parent(), path.file_name()) {
        if !parent.as_os_str().is_empty() {
            if let Ok(canonical_parent) = std::fs::canonicalize(parent) {
                return canonical_parent.join(name);
            }
        }
    }
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().unwrap_or_default().join(path)
    };
    let mut out = PathBuf::new();
    for component in absolute.components() {
        match component {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Byte spans of Python triple-quoted string *contents*,
/// plus whether the text ends inside one. Comments and
/// single-line strings are skipped so a `"""` inside them
/// does not open a phantom literal.
fn python_triple_spans(text: &str) -> (Vec<(usize, usize)>, bool) {
    let bytes = text.as_bytes();
    let mut spans = Vec::new();
    let mut i = 0usize;
    while i < text.len() {
        let c = text[i..].chars().next().unwrap();
        match c {
            '#' => {
                i = text[i..].find('\n').map_or(text.len(), |e| i + e);
            }
            '"' | '\'' => {
                let triple =
                    bytes.get(i + 1) == Some(&(c as u8)) && bytes.get(i + 2) == Some(&(c as u8));
                if triple {
                    let content_start = i + 3;
                    let mut j = content_start;
                    let mut closed = false;
                    while j < text.len() {
                        if bytes[j] == b'\\' {
                            j = (j + 2).min(text.len());
                            continue;
                        }
                        if bytes[j] == c as u8
                            && bytes.get(j + 1) == Some(&(c as u8))
                            && bytes.get(j + 2) == Some(&(c as u8))
                        {
                            spans.push((content_start, j));
                            i = j + 3;
                            closed = true;
                            break;
                        }
                        j += text[j..].chars().next().unwrap().len_utf8();
                    }
                    if !closed {
                        spans.push((content_start, text.len()));
                        return (spans, true);
                    }
                } else {
                    // Single-line string: skip to its close
                    // (or EOL when unterminated).
                    let mut j = i + 1;
                    while j < text.len() {
                        match bytes[j] {
                            b'\\' => j = (j + 2).min(text.len()),
                            b'\n' => break,
                            b if b == c as u8 => {
                                j += 1;
                                break;
                            }
                            _ => j += text[j..].chars().next().unwrap().len_utf8(),
                        }
                    }
                    i = j;
                }
            }
            _ => i += c.len_utf8(),
        }
    }
    (spans, false)
}

/// Byte spans of Markdown fenced code blocks (fence lines
/// included), plus whether the text ends inside one.
fn markdown_fence_spans(text: &str) -> (Vec<(usize, usize)>, bool) {
    fn fence(line: &str) -> Option<(u8, usize, &str)> {
        let indent = line.bytes().take_while(|b| *b == b' ').count();
        if indent > 3 {
            return None;
        }
        let rest = &line[indent..];
        let marker = *rest.as_bytes().first()?;
        if marker != b'`' && marker != b'~' {
            return None;
        }
        let count = rest.bytes().take_while(|b| *b == marker).count();
        if count < 3 {
            return None;
        }
        Some((marker, count, &rest[count..]))
    }
    let mut spans = Vec::new();
    let mut open: Option<(u8, usize, usize)> = None; // marker, count, block start
    let mut offset = 0usize;
    for line in text.split('\n') {
        let line_start = offset;
        let line_end = offset + line.len();
        offset = line_end + 1;
        match open {
            None => {
                if let Some((marker, count, info)) = fence(line) {
                    // A backtick fence's info string cannot
                    // contain backticks (that is inline code).
                    if marker != b'`' || !info.contains('`') {
                        open = Some((marker, count, line_start));
                    }
                }
            }
            Some((marker, count, block_start)) => {
                if let Some((close_marker, close_count, info)) = fence(line) {
                    if close_marker == marker && close_count >= count && info.trim().is_empty() {
                        spans.push((block_start, line_end));
                        open = None;
                    }
                }
            }
        }
    }
    match open {
        Some((_, _, block_start)) => {
            spans.push((block_start, text.len()));
            (spans, true)
        }
        None => (spans, false),
    }
}

/// The whitespace rules behind `format_document`, pure so the
/// adapter/tests can reason about them without a tab.
/// Language-aware (proof24): lines touching Python
/// triple-quoted literal content or a Markdown fenced code
/// block are preserved byte-identical (blank runs and
/// trailing spaces inside are content), and Markdown hard
/// breaks (2+ trailing spaces) survive the trailing trim.
/// Other languages keep the plain rules.
pub(crate) fn format_whitespace(text: &str, lang: Language) -> String {
    let (protected_spans, ends_in_literal) = match lang {
        Language::Python => python_triple_spans(text),
        Language::Markdown => markdown_fence_spans(text),
        _ => (Vec::new(), false),
    };
    let mut out: Vec<(String, bool)> = Vec::new();
    let mut blank_run = 0usize;
    let mut offset = 0usize;
    for line in text.split('\n') {
        let line_start = offset;
        let line_end = offset + line.len();
        offset = line_end + 1;
        let protected = protected_spans
            .iter()
            .any(|&(start, end)| line_start < end && start <= line_end);
        if protected {
            out.push((line.to_string(), true));
            blank_run = 0;
            continue;
        }
        let trimmed = line.trim_end();
        if trimmed.is_empty() {
            blank_run += 1;
            if blank_run <= 1 && !out.is_empty() {
                out.push((String::new(), false));
            }
        } else {
            blank_run = 0;
            let mut processed = trimmed.to_string();
            if lang == Language::Markdown {
                let without_cr = line.strip_suffix('\r').unwrap_or(line);
                let trailing_spaces = without_cr.len() - without_cr.trim_end_matches(' ').len();
                if trailing_spaces >= 2 {
                    processed.push_str(&" ".repeat(trailing_spaces));
                }
            }
            out.push((processed, false));
        }
    }
    while out
        .last()
        .is_some_and(|(line, protected)| line.is_empty() && !protected)
    {
        out.pop();
    }
    if out.is_empty() {
        return String::new();
    }
    let mut joined = out
        .iter()
        .map(|(line, _)| line.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    // Appending the final newline inside an unterminated
    // literal would rewrite its content.
    if !(ends_in_literal && !text.ends_with('\n')) {
        joined.push('\n');
    }
    joined
}

#[cfg(test)]
mod tests {
    use super::*;

    fn editor_with(text: &str) -> Editor {
        let mut e = Editor::new();
        e.tabs[0] = Document::from_path(PathBuf::from("/tmp/notes.txt"), text.to_string());
        e
    }

    #[test]
    fn default_grant_reads_metadata_only() {
        let mut api = AgentApi::new(
            editor_with("the zebraunicorn hides\nsecond line\n"),
            AgentPermissions::default(),
        );
        let now = 1_700_000_100;
        let tabs = api.list_tabs().unwrap();
        assert_eq!(tabs.len(), 1);
        assert_eq!(tabs[0].title, "notes.txt");
        assert_eq!(tabs[0].line_count, 3);
        assert!(api.read_document(0, now).is_err());
        assert!(api.read_lines(0, 0, 2, now).is_err());
        assert!(api.search(None, "zebraunicorn", false, false, now).is_err());
        assert!(api.insert_text(0, None, "x", true, now).is_err());
        assert!(api.save(0, true, now).is_err());
        assert!(api.audit().iter().all(|e| !e.ok));
        assert!(api
            .audit()
            .iter()
            .all(|e| !e.detail.contains("zebraunicorn")));
    }

    #[test]
    fn body_grant_reads_and_searches_audited_without_text() {
        let perms = AgentPermissions {
            can_read_body: true,
            ..Default::default()
        };
        let mut api = AgentApi::new(editor_with("alpha zebraunicorn\nbeta\n"), perms);
        let now = 1_700_000_100;
        assert!(api.read_document(0, now).unwrap().contains("zebraunicorn"));
        assert_eq!(
            api.read_lines(0, 1, 1, now).unwrap(),
            vec!["beta".to_string()]
        );
        let hits = api.search(None, "zebraunicorn", false, false, now).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!((hits[0].line, hits[0].col), (0, 6));
        assert!(api.audit().iter().all(|e| e.ok));
        assert!(api
            .audit()
            .iter()
            .all(|e| !e.detail.contains("zebraunicorn")));
    }

    #[test]
    fn edit_flow_is_undoable_and_dirty_close_is_gated() {
        let perms = AgentPermissions {
            can_control: true,
            can_read_body: true,
            ..Default::default()
        };
        let mut api = AgentApi::new(editor_with("hello world\n"), perms);
        let now = 1_700_000_100;
        assert!(api.insert_text(0, Some(5), " brave", false, now).is_err());
        api.insert_text(0, Some(5), " brave", true, now).unwrap();
        assert_eq!(api.editor.tabs[0].text, "hello brave world\n");
        assert_eq!(
            api.replace_all(0, "world", "crab", false, false, true, now)
                .unwrap(),
            (1, true)
        );
        assert!(api.undo(0, true, now).unwrap());
        assert_eq!(api.editor.tabs[0].text, "hello brave world\n");
        // Dirty tab: no discard / no confirmation both refuse.
        assert!(api.close_tab(0, false, true, now).is_err());
        assert!(api.close_tab(0, true, false, now).is_err());
        api.close_tab(0, true, true, now).unwrap();
        assert_eq!(api.list_tabs().unwrap().len(), 1); // fresh untitled
        assert!(api.audit().iter().all(|e| !e.detail.contains("brave")));
    }

    #[test]
    fn save_needs_its_grant_confirmation_and_never_overwrites_other() {
        let dir = std::env::temp_dir().join(format!("crabby-editor-agent-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("out.txt");
        let other = dir.join("other.txt");
        std::fs::write(&other, "keep me").unwrap();
        let perms = AgentPermissions {
            can_save: true,
            require_confirmation: false,
            ..Default::default()
        };
        let mut api = AgentApi::new(editor_with("saved body\n"), perms);
        let now = 1_700_000_100;
        // Confirmation still required even though host disabled it.
        assert!(api.save_as(0, &target, false, now).is_err());
        // Never overwrite another existing file.
        assert!(api.save_as(0, &other, true, now).is_err());
        assert_eq!(std::fs::read_to_string(&other).unwrap(), "keep me");
        api.save_as(0, &target, true, now).unwrap();
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "saved body\n");
        assert!(!api.editor.tabs[0].dirty);
        api.save(0, true, now).unwrap();
        assert!(api.audit().iter().all(|e| !e.detail.contains("saved body")));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn actions_catalog_marks_unavailable_verbs() {
        let api = AgentApi::new(editor_with("x"), AgentPermissions::default());
        let actions = api.actions();
        let find = |name: &str| actions.iter().find(|a| a.name == name).unwrap();
        assert!(find("list_tabs").allowed);
        assert!(!find("read_document").allowed);
        // Denied actions report no confirmation requirement:
        // they need a grant, not a confirmation.
        assert!(!find("save").allowed && !find("save").requires_confirmation);
        assert!(!find("new_tab").allowed && !find("new_tab").requires_confirmation);
        assert!(!find("replace_all").allowed);
        assert!(!find("delete_file").allowed);
        assert!(!find("run_document").allowed);
    }

    #[test]
    fn format_document_is_conservative_and_undoable() {
        let perms = AgentPermissions {
            can_control: true,
            ..Default::default()
        };
        let mut api = AgentApi::new(editor_with("alpha  \n\n\n\n\n  beta\t\n\n\n"), perms);
        let now = 1_700_000_100;
        assert!(api.format_document(0, false, now).is_err());
        assert!(api.format_document(0, true, now).unwrap());
        assert_eq!(api.editor.tabs[0].text, "alpha\n\n  beta\n");
        // Second run is a no-op and pushes no undo step.
        assert!(!api.format_document(0, true, now).unwrap());
        assert!(api.undo(0, true, now).unwrap());
        assert_eq!(api.editor.tabs[0].text, "alpha  \n\n\n\n\n  beta\t\n\n\n");
        // Whitespace-only document formats to empty, undoably.
        let mut api = AgentApi::new(editor_with("  \n\n"), perms);
        assert!(api.format_document(0, true, now).unwrap());
        assert_eq!(api.editor.tabs[0].text, "");
        assert!(api.undo(0, true, now).unwrap());
        assert_eq!(api.editor.tabs[0].text, "  \n\n");
    }

    #[test]
    fn rename_file_basename_only_never_overwrites() {
        let dir = std::env::temp_dir().join(format!("crabby-editor-rename-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let old = dir.join("old.txt");
        std::fs::write(&old, "body\n").unwrap();
        std::fs::write(dir.join("taken.txt"), "keep").unwrap();
        let mut editor = Editor::new();
        editor.tabs[0] = Document::from_path(old.clone(), "body\n".to_string());
        let perms = AgentPermissions {
            can_save: true,
            require_confirmation: false,
            ..Default::default()
        };
        let mut api = AgentApi::new(editor, perms);
        let now = 1_700_000_100;
        assert!(api.rename_file(0, "new.txt", false, now).is_err());
        for bad in [
            "../evil.txt",
            "sub/new.txt",
            "taken.txt",
            "old.txt",
            "",
            "..",
        ] {
            assert!(api.rename_file(0, bad, true, now).is_err(), "{bad}");
        }
        assert!(old.exists());
        let (from, to) = api.rename_file(0, "new.txt", true, now).unwrap();
        assert_eq!(from, old);
        assert_eq!(to, dir.join("new.txt"));
        assert!(!old.exists() && to.exists());
        assert_eq!(api.editor.tabs[0].path.as_deref(), Some(to.as_path()));
        // Dirty tab refuses.
        api.editor.tabs[0].dirty = true;
        assert!(api.rename_file(0, "again.txt", true, now).is_err());
        std::fs::remove_dir_all(&dir).ok();
    }
    #[test]
    fn replace_all_is_not_a_search_oracle_without_body_grant() {
        // Control alone: insert works blind, but replace_all
        // would report a match count, so it needs the body
        // grant like search does.
        let perms = AgentPermissions {
            can_control: true,
            ..Default::default()
        };
        let mut api = AgentApi::new(editor_with("the zebraunicorn hides\n"), perms);
        let now = 1_700_000_100;
        assert!(api
            .replace_all(0, "zebraunicorn", "x", false, false, true, now)
            .is_err());
        assert_eq!(api.editor.tabs[0].text, "the zebraunicorn hides\n");
        assert!(!api.editor.tabs[0].dirty);
        let actions = api.actions();
        let replace = actions.iter().find(|a| a.name == "replace_all").unwrap();
        assert!(!replace.allowed);
        assert!(api
            .audit()
            .iter()
            .all(|e| !e.detail.contains("zebraunicorn")));
    }

    #[test]
    fn audit_trail_is_bounded_with_dropped_count() {
        let mut api = AgentApi::new(editor_with("x"), AgentPermissions::default());
        let now = 1_700_000_100;
        for _ in 0..(MAX_AUDIT_ENTRIES + 25) {
            let _ = api.read_document(0, now);
        }
        assert_eq!(api.audit().len(), MAX_AUDIT_ENTRIES);
        assert_eq!(api.audit_dropped(), 25);
    }

    #[test]
    fn insert_validates_offset_empty_and_drops_multi_cursors() {
        let perms = AgentPermissions {
            can_control: true,
            ..Default::default()
        };
        let mut api = AgentApi::new(editor_with("a\u{1f980}b\n"), perms);
        let now = 1_700_000_100;
        assert!(api.insert_text(0, None, "", true, now).is_err());
        assert!(api.insert_text(0, Some(999), "x", true, now).is_err());
        // Inside the crab's UTF-8 bytes: not a char boundary.
        assert!(api.insert_text(0, Some(2), "x", true, now).is_err());
        assert_eq!(api.editor.tabs[0].text, "a\u{1f980}b\n");
        // Extra cursors keep stale offsets after an agent edit,
        // so the edit drops them.
        api.editor.tabs[0].move_to(6, false);
        api.editor.tabs[0].add_caret_at(0);
        assert!(api.editor.tabs[0].multi.is_multi());
        api.insert_text(0, Some(0), "z", true, now).unwrap();
        assert!(!api.editor.tabs[0].multi.is_multi());
    }

    #[test]
    fn search_and_replace_match_find_all_semantics_with_caps() {
        // Whole-word overlapping candidate: the first "a-a" is
        // preceded by a word char, the overlapping second is a
        // real whole-word match.
        let perms = AgentPermissions {
            can_read_body: true,
            can_control: true,
            ..Default::default()
        };
        let mut api = AgentApi::new(editor_with("xa-a-a\n"), perms);
        let now = 1_700_000_100;
        let hits = api.search(Some(0), "a-a", true, true, now).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].col, 3);
        // Case-insensitive whole word + non-overlap.
        let mut api = AgentApi::new(editor_with("Cat cat CAT scatter\n"), perms);
        let hits = api.search(Some(0), "cat", false, true, now).unwrap();
        assert_eq!(hits.len(), 3);
        // Cap: more matches than MAX_MATCHES returns exactly the cap.
        let many = "a ".repeat(MAX_MATCHES + 50);
        let mut api = AgentApi::new(editor_with(&many), perms);
        let hits = api.search(Some(0), "a", true, false, now).unwrap();
        assert_eq!(hits.len(), MAX_MATCHES);
        assert!(api.audit().last().unwrap().detail.contains("capped"));
        // Identical replacement: count reported, no dirty/undo.
        let mut api = AgentApi::new(editor_with("foo foo\n"), perms);
        assert_eq!(
            api.replace_all(0, "foo", "foo", true, false, true, now)
                .unwrap(),
            (2, false)
        );
        assert!(!api.editor.tabs[0].dirty);
        assert!(!api.undo(0, true, now).unwrap());
        // Oversized query/replacement refused before lookup.
        assert!(api
            .search(Some(99), &"q".repeat(MAX_QUERY_BYTES + 1), true, false, now)
            .is_err());
        assert!(api
            .replace_all(
                99,
                "foo",
                &"r".repeat(MAX_INSERT_BYTES + 1),
                true,
                false,
                true,
                now
            )
            .is_err());
    }

    #[test]
    fn tab_cap_and_read_lines_count_validation() {
        let perms = AgentPermissions {
            can_control: true,
            can_read_body: true,
            ..Default::default()
        };
        let mut api = AgentApi::new(editor_with("one\ntwo\n"), perms);
        let now = 1_700_000_100;
        assert!(api.read_lines(0, 0, 0, now).is_err());
        for _ in 1..MAX_TABS {
            api.new_tab(true, now).unwrap();
        }
        assert_eq!(api.editor.tabs.len(), MAX_TABS);
        assert!(api.new_tab(true, now).is_err());
    }

    #[test]
    fn save_as_refuses_dangling_symlink_and_lossy_encoding() {
        let dir = std::env::temp_dir().join(format!("crabby-editor-agent2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let perms = AgentPermissions {
            can_save: true,
            ..Default::default()
        };
        let mut api = AgentApi::new(editor_with("body\n"), perms);
        let now = 1_700_000_100;
        #[cfg(unix)]
        {
            // Dangling symlink: exists() is false, but writing
            // through it would create the target elsewhere.
            let link = dir.join("link.txt");
            let target = dir.join("elsewhere.txt");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            assert!(api.save_as(0, &link, true, now).is_err());
            assert!(!target.exists());
            // Rename onto a dangling symlink is refused too.
            std::fs::write(dir.join("real.txt"), "x").unwrap();
            api.editor.tabs[0].path = Some(dir.join("real.txt"));
            assert!(api.rename_file(0, "link.txt", true, now).is_err());
            assert!(api.rename_file(0, "CON.txt", true, now).is_err());
            assert!(api.rename_file(0, "com1", true, now).is_err());
        }
        // Windows-1252 document with an unrepresentable char:
        // save refuses rather than writing '?'.
        api.editor.tabs[0].encoding = crate::Encoding::Windows1252;
        api.editor.tabs[0].text = "snowman \u{2603}\n".to_string();
        let out = dir.join("out.txt");
        assert!(api.save_as(0, &out, true, now).is_err());
        assert!(!out.exists());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn open_path_focuses_already_open_and_caps_reads() {
        let dir = std::env::temp_dir().join(format!("crabby-editor-open-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("a.txt");
        std::fs::write(&file, "hello\n").unwrap();
        let perms = AgentPermissions {
            can_control: true,
            can_read_body: true,
            ..Default::default()
        };
        let mut api = AgentApi::new(Editor::new(), perms);
        let now = 1_700_000_100;
        let idx = api.open_path(&file, true, now).unwrap();
        // Delete the file: reopening focuses the existing tab
        // instead of failing on the missing file.
        std::fs::remove_file(&file).unwrap();
        assert_eq!(api.open_path(&file, true, now).unwrap(), idx);
        assert_eq!(api.editor.tabs.len(), 1);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn regex_sort_trim_stats_verbs_and_grants() {
        let now = 1_700_000_100;
        // Read-only: every new verb refuses; stats needs body.
        let mut api = AgentApi::new(editor_with("b  \na\n"), AgentPermissions::default());
        assert!(api.replace_all_regex(0, "a", "x", true, true, now).is_err());
        assert!(api.sort_lines(0, false, true, now).is_err());
        assert!(api.trim_trailing_whitespace(0, true, now).is_err());
        assert!(api.document_stats(0, now).is_err());
        // Control + body: verbs work, audit carries no pattern.
        let perms = AgentPermissions {
            can_control: true,
            can_read_body: true,
            ..Default::default()
        };
        let mut api = AgentApi::new(editor_with("zebra9  \napple1\n"), perms);
        assert_eq!(
            api.replace_all_regex(0, r"([a-z]+)(\d)", "$2$1", true, true, now)
                .unwrap(),
            (2, true)
        );
        assert_eq!(api.editor.tabs[0].text, "9zebra  \n1apple\n");
        assert_eq!(api.trim_trailing_whitespace(0, true, now).unwrap(), 1);
        assert!(api.sort_lines(0, false, true, now).unwrap());
        assert_eq!(api.editor.tabs[0].text, "1apple\n9zebra\n");
        let (lines, words, indent) = api.document_stats(0, now).unwrap();
        assert_eq!((lines, words), (3, 2));
        assert_eq!(indent, "no indent");
        assert!(api
            .audit()
            .iter()
            .all(|e| !e.detail.contains("zebra") && !e.detail.contains("[a-z]")));
        // Catalog lists the new verbs with honest grants.
        let names: Vec<&str> = api.actions().iter().map(|a| a.name).collect();
        for name in [
            "replace_all_regex",
            "sort_lines",
            "trim_trailing_whitespace",
            "document_stats",
        ] {
            assert!(names.contains(&name), "{name}");
        }
    }

    #[test]
    fn transform_verbs_grants_validation_and_undo() {
        let now = 1_700_000_100;
        // Read-only: transform verbs refuse like sort/trim.
        let mut api = AgentApi::new(editor_with("a\nb\n"), AgentPermissions::default());
        assert!(api.reverse_lines(0, true, now).is_err());
        assert!(api.remove_duplicate_lines(0, true, now).is_err());
        assert!(api.convert_indentation(0, true, 4, true, now).is_err());
        assert!(api.adjust_number(0, 1, true, now).is_err());
        assert!(api.transpose_chars(0, true, now).is_err());
        let perms = AgentPermissions {
            can_control: true,
            ..Default::default()
        };
        let mut api = AgentApi::new(editor_with("    x = 41\n    x = 41\ny\n"), perms);
        assert_eq!(api.remove_duplicate_lines(0, true, now).unwrap(), 1);
        assert_eq!(api.convert_indentation(0, true, 4, true, now).unwrap(), 1);
        assert_eq!(api.editor.tabs[0].text, "\tx = 41\ny\n");
        // Width validation refuses without touching the text.
        assert!(api.convert_indentation(0, false, 0, true, now).is_err());
        assert!(api.convert_indentation(0, false, 99, true, now).is_err());
        assert_eq!(api.editor.tabs[0].text, "\tx = 41\ny\n");
        // Number at the caret.
        api.editor.tabs[0].cursor = 7; // inside "41"
        api.editor.tabs[0].anchor = 7;
        assert_eq!(api.adjust_number(0, 1, true, now).unwrap(), 1);
        assert_eq!(api.editor.tabs[0].text, "\tx = 42\ny\n");
        assert!(api.adjust_number(0, 0, true, now).is_err());
        assert!(api.adjust_number(0, 100_000, true, now).is_err());
        // i64::MIN must refuse, not panic/wrap past the bound.
        assert!(api.adjust_number(0, i64::MIN, true, now).is_err());
        assert!(api.adjust_number(0, i64::MAX, true, now).is_err());
        assert_eq!(api.editor.tabs[0].text, "\tx = 42\ny\n");
        // Reverse + transpose, each one undo step.
        assert!(api.reverse_lines(0, true, now).unwrap());
        assert_eq!(api.editor.tabs[0].text, "y\n\tx = 42\n");
        api.editor.tabs[0].cursor = 1;
        api.editor.tabs[0].anchor = 1;
        assert!(
            !api.transpose_chars(0, true, now).unwrap(),
            "single-char line"
        );
        api.editor.tabs[0].cursor = 4;
        api.editor.tabs[0].anchor = 4;
        assert!(api.transpose_chars(0, true, now).unwrap());
        assert!(api.editor.tabs[0].undo());
        // Catalog lists them as control verbs.
        let names: Vec<&str> = api.actions().iter().map(|a| a.name).collect();
        for name in [
            "reverse_lines",
            "remove_duplicate_lines",
            "convert_indentation",
            "adjust_number",
            "transpose_chars",
        ] {
            assert!(names.contains(&name), "{name}");
        }
        // Audit details carry counts, never document text.
        assert!(api.audit().iter().all(|e| !e.detail.contains("x = 4")));
    }

    #[test]
    fn health_counts_only_and_regex_error_redacted() {
        let now = 1_700_000_200;
        // Default (read-metadata) grant: health works and
        // carries counts/flags only.
        let api = AgentApi::new(editor_with("secret body\n"), AgentPermissions::default());
        let h = api.health().unwrap();
        assert_eq!(h.tabs_total, 1);
        assert_eq!(h.tabs_file_backed, 1);
        assert_eq!(h.tabs_untitled, 0);
        assert!(h.can_read && !h.can_read_body && !h.can_control && !h.can_save);
        let health = api
            .actions()
            .into_iter()
            .find(|a| a.name == "health")
            .expect("health in catalog");
        assert!(health.allowed && !health.requires_confirmation);
        // No read grant: health refuses like list_tabs.
        let api = AgentApi::new(
            editor_with("x"),
            AgentPermissions {
                can_read: false,
                ..Default::default()
            },
        );
        assert!(api.health().is_err());
        // Invalid regex: error and audit carry no pattern
        // fragments (group name must not leak).
        let perms = AgentPermissions {
            can_control: true,
            can_read_body: true,
            ..Default::default()
        };
        let mut api = AgentApi::new(editor_with("abc\n"), perms);
        let err = api
            .replace_all_regex(0, "(?<secretname>[a-z]+", "x", true, true, now)
            .unwrap_err();
        assert_eq!(err, "invalid regex pattern");
        assert!(api.audit().iter().all(|e| !e.detail.contains("secretname")));
    }

    #[test]
    fn leap4_verbs_gated_and_audited_without_text() {
        let now = 1_700_000_300;
        // Default grant: body verbs refuse, fuzzy (metadata) works.
        let mut api = AgentApi::new(
            editor_with("teh zebraunicorn\n"),
            AgentPermissions::default(),
        );
        assert!(api.diff_tabs(0, 0, now).is_err());
        assert!(api.spell_check_tab(0, &[], now).is_err());
        assert!(api
            .sort_lines_mode(0, "natural", false, false, true, now)
            .is_err());
        assert_eq!(api.fuzzy_rank_tabs("notes", now).unwrap().len(), 1);
        // Body + control: verbs work; audit leaks no body text.
        let perms = AgentPermissions {
            can_control: true,
            can_read_body: true,
            ..Default::default()
        };
        let mut api = AgentApi::new(editor_with("file10\nfile2\nteh zebraunicorn\n"), perms);
        let report = api
            .spell_check_tab(0, &["zebraunicorn".to_string()], now)
            .unwrap();
        let flagged: Vec<&str> = report
            .misspellings
            .iter()
            .map(|m| m.word.as_str())
            .collect();
        assert_eq!(flagged, vec!["teh"]);
        let (stats, rendered, truncated) = api.diff_tabs(0, 0, now).unwrap();
        assert!(stats.is_identical() && !truncated);
        assert!(rendered.starts_with("--- notes.txt"));
        assert!(api
            .sort_lines_mode(0, "natural", false, false, true, now)
            .unwrap());
        assert!(api.editor.tabs[0].text.starts_with("file2\nfile10\n"));
        assert!(api
            .sort_lines_mode(0, "bogus-mode", false, false, true, now)
            .is_err());
        assert!(api
            .audit()
            .iter()
            .all(|e| !e.detail.contains("zebraunicorn") && !e.detail.contains("teh")));
        let names: Vec<&str> = api.actions().iter().map(|a| a.name).collect();
        for name in [
            "diff_tabs",
            "spell_check_tab",
            "fuzzy_rank_tabs",
            "sort_lines_mode",
        ] {
            assert!(names.contains(&name), "{name}");
        }
    }

    #[test]
    fn leap5_verbs_gated_and_audited_without_text() {
        let now = 1_700_000_400;
        let body = "<<<<<<< HEAD\nzebraunicorn\u{202e}\n=======\nother\n>>>>>>> branch\n";
        // Default grant: all three body verbs refuse.
        let mut api = AgentApi::new(editor_with(body), AgentPermissions::default());
        assert!(api.unicode_audit_tab(0, now).is_err());
        assert!(api.conflict_report_tab(0, now).is_err());
        assert!(api
            .patch_check_tab(0, "--- a/f\n+++ b/f\n@@ -1 +1 @@\n-x\n+y\n", 0, now)
            .is_err());
        // Body grant: verbs work, audit leaks no body/patch text.
        let perms = AgentPermissions {
            can_read_body: true,
            ..Default::default()
        };
        let mut api = AgentApi::new(editor_with(body), perms);
        assert_eq!(api.unicode_audit_tab(0, now).unwrap().high, 1);
        assert_eq!(api.conflict_report_tab(0, now).unwrap().total_conflicts, 1);
        let patch =
            "--- a/f\n+++ b/f\n@@ -1,2 +1,2 @@\n <<<<<<< HEAD\n-zebraunicorn\u{202e}\n+clean\n";
        let (hunks, offsets, additions, deletions) = api.patch_check_tab(0, patch, 0, now).unwrap();
        assert_eq!((hunks, additions, deletions), (1, 1, 1));
        assert_eq!(offsets, vec![0]);
        // Dry run mutated nothing; bad patch/index refuse.
        assert_eq!(api.editor.tabs[0].text, body);
        assert!(api.patch_check_tab(0, "not a patch", 0, now).is_err());
        assert!(api.patch_check_tab(0, patch, 9, now).is_err());
        assert!(api
            .audit()
            .iter()
            .all(|e| !e.detail.contains("zebraunicorn")));
        let names: Vec<&str> = api.actions().iter().map(|a| a.name).collect();
        for name in [
            "unicode_audit_tab",
            "conflict_report_tab",
            "patch_check_tab",
        ] {
            assert!(names.contains(&name), "{name}");
        }
    }

    #[test]
    fn leap6_read_verbs_are_body_gated_and_audited_counts_only() {
        let now = 1_700_000_100;
        let body = "name  age\nzebra 30 \nbob   7  \n";
        // Default grant: all four refuse.
        let mut api = AgentApi::new(editor_with(body), AgentPermissions::default());
        assert!(api.column_extract_tab(0, 0, 6, 2, 9, now).is_err());
        assert!(api.breadcrumbs_tab(0, 1, now).is_err());
        assert!(api.guides_tab(0, 0, 3, "all", now).is_err());
        assert!(api.large_file_report_tab(0, now).is_err());

        let perms = AgentPermissions {
            can_read_body: true,
            ..Default::default()
        };
        let mut api = AgentApi::new(editor_with(body), perms);
        assert_eq!(
            api.column_extract_tab(0, 0, 6, 2, 9, now).unwrap(),
            "age\n30 \n7  "
        );
        assert!(api.breadcrumbs_tab(0, 1, now).unwrap().is_empty());
        let (marks, guides, truncated) = api.guides_tab(0, 0, 3, "trailing", now).unwrap();
        assert!(!truncated);
        assert_eq!(guides.len(), 3);
        assert!(marks.iter().all(|m| m.trailing));
        assert!(api.guides_tab(0, 0, 3, "bogus", now).is_err());
        let (stats, policy) = api.large_file_report_tab(0, now).unwrap();
        assert_eq!(stats.lines, 4);
        assert!(!policy.is_large);
        assert!(api.audit().iter().all(|e| !e.detail.contains("zebra")));
        let names: Vec<&str> = api.actions().iter().map(|a| a.name).collect();
        for name in [
            "column_extract_tab",
            "breadcrumbs_tab",
            "guides_tab",
            "large_file_report_tab",
        ] {
            assert!(names.contains(&name), "{name}");
        }
    }

    #[test]
    fn leap7_verbs_gates_and_audit() {
        let now = 1_700_000_100;
        // Default grants: caller-supplied-text verbs work,
        // body verbs refuse.
        let mut api = AgentApi::new(
            editor_with("let zebra_count = 0; // zebra_count\n"),
            AgentPermissions::default(),
        );
        assert_eq!(
            api.emmet_expand("ul>li*2", now)
                .unwrap()
                .text
                .matches("<li>")
                .count(),
            2
        );
        assert!(api.emmet_expand("div>", now).is_err());
        let report = api
            .quickfix_parse("src/a.rs:1:1: error: zebra boom\n", now)
            .unwrap();
        assert_eq!(report.items.len(), 1);
        assert!(api.references_tab(0, "zebra_count", now).is_err());
        assert!(api
            .rename_preview_tab(0, "zebra_count", "total", now)
            .is_err());
        assert!(api.text_object_tab(0, 5, "word", "inner", now).is_err());
        assert!(api.expand_selection_tab(0, 5, 5, now).is_err());
        assert!(api.audit().iter().all(|e| !e.detail.contains("zebra")));

        // Body grant: references/rename/text-object work and
        // the audit still carries counts only.
        let perms = AgentPermissions {
            can_read_body: true,
            ..Default::default()
        };
        let mut editor = Editor::new();
        editor.tabs[0] = Document::from_path(
            PathBuf::from("/tmp/zebra.rs"),
            "let zebra_count = 0; // zebra_count\nzebra_count += 1;\n".to_string(),
        );
        let mut api = AgentApi::new(editor, perms);
        let refs = api.references_tab(0, "zebra_count", now).unwrap();
        assert_eq!(refs.code_count(), 2);
        assert_eq!(refs.comment_count(), 1);
        let preview = api
            .rename_preview_tab(0, "zebra_count", "total", now)
            .unwrap();
        assert_eq!(preview.edits.len(), 2);
        assert!(preview.new_text.contains("// zebra_count"));
        assert!(api.rename_preview_tab(0, "zebra_count", "fn", now).is_err());
        assert_eq!(
            api.text_object_tab(0, 5, "word", "inner", now).unwrap(),
            Some((4, 15))
        );
        assert!(api.text_object_tab(0, 5, "bogus", "inner", now).is_err());
        assert!(api.expand_selection_tab(0, 5, 5, now).unwrap().is_some());
        assert!(api.audit().iter().all(|e| !e.detail.contains("zebra")));
        let names: Vec<&str> = api.actions().iter().map(|a| a.name).collect();
        for name in [
            "emmet_expand",
            "quickfix_parse",
            "references_tab",
            "rename_preview_tab",
            "text_object_tab",
            "expand_selection_tab",
        ] {
            assert!(names.contains(&name), "{name}");
        }
    }
}

#[cfg(test)]
mod leap8_agent_tests {
    use super::*;

    fn editor_with(text: &str) -> Editor {
        let mut e = Editor::new();
        e.tabs[0] = Document::from_path(PathBuf::from("/tmp/notes.txt"), text.to_string());
        e
    }

    #[test]
    fn leap8_verbs_gated_and_audited_without_text() {
        let now = 1_700_000_800;
        // Default grant: all five body verbs refuse.
        let mut api = AgentApi::new(
            editor_with("{\"secretkey\": 1}\n"),
            AgentPermissions::default(),
        );
        assert!(api.structured_check_tab(0, "auto", now).is_err());
        assert!(api.table_report_tab(0, true, now).is_err());
        assert!(api.style_lint_tab(0, 100, now).is_err());
        assert!(api.fold_report_tab(0, now).is_err());
        assert!(api.encoding_audit_tab(0, now).is_err());

        let perms = AgentPermissions {
            can_read_body: true,
            ..Default::default()
        };
        let mut api = AgentApi::new(
            editor_with("{\"secretkey\": [1, 2], \"secretkey\": 3}\n"),
            perms,
        );
        let report = api.structured_check_tab(0, "auto", now).unwrap();
        assert!(report.valid);
        assert_eq!(report.warning_count(), 1); // duplicate key
        assert!(api.structured_check_tab(0, "toml", now).is_err());
        let audit = api.encoding_audit_tab(0, now).unwrap();
        assert_eq!(audit.line_endings.lf, 1);
        assert!(api.audit().iter().all(|e| !e.detail.contains("secretkey")));
        let names: Vec<&str> = api.actions().iter().map(|a| a.name).collect();
        for name in [
            "structured_check_tab",
            "table_report_tab",
            "style_lint_tab",
            "fold_report_tab",
            "encoding_audit_tab",
        ] {
            assert!(names.contains(&name), "{name}");
        }
    }

    #[test]
    fn leap8_table_style_fold_verbs() {
        let now = 1_700_000_801;
        let perms = AgentPermissions {
            can_read_body: true,
            ..Default::default()
        };
        let mut api = AgentApi::new(editor_with("name,score\nann,10\nbo,2\n"), perms);
        let report = api.table_report_tab(0, true, now).unwrap();
        assert_eq!((report.rows, report.cols), (3, 2));
        assert_eq!(report.numeric_columns, 1);

        let mut api = AgentApi::new(editor_with("Hello  world. this , ok\n"), perms);
        let lint = api.style_lint_tab(0, 100, now).unwrap();
        assert!(lint.findings.len() >= 3);

        let mut api = AgentApi::new(editor_with("fn main() {\n    work();\n}\n"), perms);
        let folds = api.fold_report_tab(0, now).unwrap();
        assert!(folds.total_folds >= 1);
        assert_eq!(folds.collapsed, 0);
        assert!(api.fold_report_tab(99, now).is_err());
    }
}

#[cfg(test)]
mod leap9_agent_tests {
    use super::*;

    fn editor_with(text: &str) -> Editor {
        let mut e = Editor::new();
        e.tabs[0] = Document::from_path(PathBuf::from("/tmp/notes.txt"), text.to_string());
        e
    }

    #[test]
    fn leap9_verbs_gated_and_audited_without_text() {
        let now = 1_700_000_900;
        // Default grant: caller-supplied verbs work, the
        // body verb refuses.
        let mut api = AgentApi::new(
            editor_with("they was hiding a secretword\n"),
            AgentPermissions::default(),
        );
        let plan = api.keymap_plan("vim", "3dw", now).unwrap();
        assert_eq!(plan.actions.len(), 1);
        assert!(plan.complete);
        let plan = api.keymap_plan("emacs", "C-x C-s", now).unwrap();
        assert_eq!(plan.actions.len(), 1);
        assert!(api.keymap_plan("bogus", "x", now).is_err());
        let definition = "crabby-macro 1\nmacro a\ninsert secretword\nend\n";
        let plan = api.macro_plan(definition, "a", 2, now).unwrap();
        assert_eq!(plan.steps.len(), 2);
        assert!(api.macro_plan(definition, "missing", 1, now).is_err());
        assert!(api.grammar_check_tab(0, now).is_err());

        // No-read grant refuses even caller-supplied verbs.
        let mut api = AgentApi::new(
            editor_with("text\n"),
            AgentPermissions {
                can_read: false,
                ..Default::default()
            },
        );
        assert!(api.keymap_plan("vim", "w", now).is_err());
        assert!(api.macro_plan(definition, "a", 1, now).is_err());

        // Body grant: grammar findings, audit counts only.
        let perms = AgentPermissions {
            can_read_body: true,
            ..Default::default()
        };
        let mut api = AgentApi::new(editor_with("they was hiding a secretword\n"), perms);
        let report = api.grammar_check_tab(0, now).unwrap();
        assert_eq!(report.errors(), 1);
        assert!(api.grammar_check_tab(99, now).is_err());
        assert!(api.audit().iter().all(|e| !e.detail.contains("secretword")));

        let names: Vec<&str> = api.actions().iter().map(|a| a.name).collect();
        for name in ["keymap_plan", "macro_plan", "grammar_check_tab"] {
            assert!(names.contains(&name), "{name}");
        }
        // 46 catalog entries before Leap-9, +3 = 49, +4 in
        // Leap-10 = 53, +4 in Leap-11 = 57.
        assert_eq!(names.len(), 78);
    }

    #[test]
    fn rope_stats_oversized_tab_errors_not_zero_stats() {
        let now = 1_700_003_100;
        let text = "x".repeat(crate::rope::MAX_ROPE_BYTES + 1);
        let perms = AgentPermissions {
            can_read_body: true,
            ..Default::default()
        };
        let mut editor = Editor::new();
        editor.tabs[0] = Document::from_path(PathBuf::from("/tmp/notes.txt"), text.clone());
        let mut api = AgentApi::new(editor, perms);
        assert!(api.rope_stats_tab(0, now).is_err());
        assert!(api.audit().iter().any(|e| !e.ok));
    }
}

#[cfg(test)]
mod leap10_agent_tests {
    use super::*;

    fn editor_with(text: &str) -> Editor {
        let mut e = Editor::new();
        e.tabs[0] = Document::from_path(PathBuf::from("/tmp/notes.md"), text.to_string());
        e
    }

    #[test]
    fn leap10_verbs_gated_and_audited_without_text() {
        let now = 1_700_001_000;
        let text = "# SecretTitle\n\nname,amt\nana,10\nbob,20\n";
        // Default grant: every Leap-10 verb refuses (all read
        // document bodies).
        let mut api = AgentApi::new(editor_with(text), AgentPermissions::default());
        assert!(api.merge3_tabs(0, 0, 0, now).is_err());
        assert!(api.table_schema_tab(0, true, now).is_err());
        assert!(api.heading_report_tab(0, now).is_err());
        assert!(api.multi_plan_tab(0, &[(0, 1)], "$n", now).is_err());

        // Body grant: verbs work, audit stays counts-only.
        let perms = AgentPermissions {
            can_read_body: true,
            ..Default::default()
        };
        let mut api = AgentApi::new(editor_with(text), perms);
        api.editor.tabs.push(Document::from_path(
            PathBuf::from("/tmp/ours.md"),
            "# SecretTitle\n\nname,amt\nana,11\nbob,20\n".to_string(),
        ));
        api.editor.tabs.push(Document::from_path(
            PathBuf::from("/tmp/theirs.md"),
            "# SecretTitle\n\nname,amt\nana,10\nbob,22\n".to_string(),
        ));
        let merged = api.merge3_tabs(0, 1, 2, now).unwrap();
        assert!(merged.is_clean());
        assert!(merged.text.contains("ana,11") && merged.text.contains("bob,22"));
        assert!(api.merge3_tabs(0, 1, 99, now).is_err());
        let schema = api.table_schema_tab(0, true, now).unwrap();
        assert_eq!(schema.len(), 2);
        let (report, toc) = api.heading_report_tab(0, now).unwrap();
        assert_eq!(report.headings, 1);
        assert!(toc.contains("SecretTitle"));
        let plan = api
            .multi_plan_tab(0, &[(0, 1)], "$n. ${selected}", now)
            .unwrap();
        assert!(plan.is_valid());
        assert_eq!(plan.edits[0].replacement, "1. #");
        assert!(api
            .audit()
            .iter()
            .all(|e| !e.detail.contains("SecretTitle")));
        let names: Vec<&str> = api.actions().iter().map(|a| a.name).collect();
        for name in [
            "merge3_tabs",
            "table_schema_tab",
            "heading_report_tab",
            "multi_plan_tab",
        ] {
            assert!(names.contains(&name), "{name}");
        }
        assert_eq!(names.len(), 78);
    }
}

#[cfg(test)]
mod leap11_agent_tests {
    use super::*;

    fn editor_with(text: &str) -> Editor {
        let mut e = Editor::new();
        e.tabs[0] = Document::from_path(PathBuf::from("/tmp/notes.md"), text.to_string());
        e
    }

    #[test]
    fn leap11_verbs_gated_and_audited_without_text() {
        let now = 1_700_002_000;
        let text = "# SecretTitle\n\n[click here](/x) ![](i.png) secretword secretword\n\n// TODO(ana): secretword\n\na { color: #ff0000; }\n";
        // Default grant: every Leap-11 verb refuses (all read
        // document bodies).
        let mut api = AgentApi::new(editor_with(text), AgentPermissions::default());
        assert!(api.link_audit_tab(0, now).is_err());
        assert!(api.annotation_report_tab(0, now).is_err());
        assert!(api.color_scan_tab(0, now).is_err());
        assert!(api.a11y_audit_tab(0, now).is_err());

        // Body grant: verbs work, audit stays counts-only.
        let perms = AgentPermissions {
            can_read_body: true,
            ..Default::default()
        };
        let mut api = AgentApi::new(editor_with(text), perms);
        let links = api.link_audit_tab(0, now).unwrap();
        assert_eq!(links.stats.links, 2);
        let annotations = api.annotation_report_tab(0, now).unwrap();
        assert_eq!(annotations.stats.todo, 1);
        let colors = api.color_scan_tab(0, now).unwrap();
        assert_eq!(colors.literals.len(), 1);
        let a11y = api.a11y_audit_tab(0, now).unwrap();
        assert!(a11y.total_issues >= 2, "vague link + missing alt");
        assert!(api.link_audit_tab(99, now).is_err());
        assert!(api
            .audit()
            .iter()
            .all(|e| !e.detail.contains("secretword") && !e.detail.contains("SecretTitle")));
        let names: Vec<&str> = api.actions().iter().map(|a| a.name).collect();
        for name in [
            "link_audit_tab",
            "annotation_report_tab",
            "color_scan_tab",
            "a11y_audit_tab",
        ] {
            assert!(names.contains(&name), "{name}");
        }
        assert_eq!(names.len(), 78);
    }
}

#[cfg(test)]
mod leap12_agent_tests {
    use super::*;

    fn editor_with(text: &str) -> Editor {
        let mut e = Editor::new();
        e.tabs[0] = Document::from_path(PathBuf::from("/tmp/code.rs"), text.to_string());
        e
    }

    #[test]
    fn leap12_verbs_gated_and_audited_without_text() {
        let now = 1_700_003_000;
        let text = "fn secretword() { let phone = (1; }\n";
        let mut api = AgentApi::new(editor_with(text), AgentPermissions::default());
        assert!(api.rope_stats_tab(0, now).is_err());
        assert!(api.bracket_diagnosis_tab(0, now).is_err());
        assert!(api.phonetic_suggestions_tab(0, "fone", now).is_err());

        let perms = AgentPermissions {
            can_read_body: true,
            ..Default::default()
        };
        let mut api = AgentApi::new(editor_with(text), perms);
        let stats = api.rope_stats_tab(0, now).unwrap();
        assert_eq!(stats.bytes, text.len());
        let diag = api.bracket_diagnosis_tab(0, now).unwrap();
        assert!(!diag.is_balanced());
        let suggestions = api.phonetic_suggestions_tab(0, "fone", now).unwrap();
        assert!(suggestions.iter().any(|s| s.word == "phone"));
        assert!(api.rope_stats_tab(99, now).is_err());
        assert!(api
            .audit()
            .iter()
            .all(|e| !e.detail.contains("secretword") && !e.detail.contains("fone")));
        let names: Vec<&str> = api.actions().iter().map(|a| a.name).collect();
        for name in [
            "rope_stats_tab",
            "bracket_diagnosis_tab",
            "phonetic_suggestions_tab",
        ] {
            assert!(names.contains(&name), "{name}");
        }
        assert_eq!(names.len(), 78);
    }
}

#[cfg(test)]
mod leap13_agent_tests {
    use super::*;

    fn editor_with(text: &str) -> Editor {
        let mut e = Editor::new();
        e.tabs[0] = Document::from_path(PathBuf::from("/tmp/code.rs"), text.to_string());
        e
    }

    #[test]
    fn leap13_verbs_gated_and_audited_without_text() {
        let now = 1_700_004_000;
        let text = "pub fn secretword() { let n = 42; }\n";
        let mut api = AgentApi::new(editor_with(text), AgentPermissions::default());
        assert!(api.syntax_tree_tab(0, now).is_err());
        assert!(api.regex_search_tab(0, "secretword", now).is_err());
        assert!(api.semantic_tokens_tab(0, now).is_err());

        let perms = AgentPermissions {
            can_read_body: true,
            ..Default::default()
        };
        let mut api = AgentApi::new(editor_with(text), perms);
        let stats = api.syntax_tree_tab(0, now).unwrap();
        assert!(stats.nodes > 0);
        assert_eq!(stats.errors, 0);
        let report = api.regex_search_tab(0, r"\d+", now).unwrap();
        assert_eq!(report.matches, 1);
        assert!(api.regex_search_tab(0, "(", now).is_err());
        let tokens = api.semantic_tokens_tab(0, now).unwrap();
        assert!(tokens.tokens > 0);
        assert!(api.syntax_tree_tab(99, now).is_err());
        assert!(api.audit().iter().all(|e| !e.detail.contains("secretword")));
        let names: Vec<&str> = api.actions().iter().map(|a| a.name).collect();
        for name in ["syntax_tree_tab", "regex_search_tab", "semantic_tokens_tab"] {
            assert!(names.contains(&name), "{name}");
        }
        assert_eq!(names.len(), 78);
    }
}

#[cfg(test)]
mod leap14_agent_tests {
    use super::*;

    #[test]
    fn leap14_verbs_gated_and_audited_without_text() {
        let now = 1_700_005_000;
        let text = "let secretword = compute(secretword);\n";
        let mut e = Editor::new();
        e.tabs[0] = Document::from_path(PathBuf::from("/tmp/code.rs"), text.to_string());
        let mut api = AgentApi::new(e, AgentPermissions::default());
        assert!(api.bidi_report_tab(0, now).is_err());
        assert!(api.completion_report_tab(0, now).is_err());
        assert!(api.ts_query_tab(0, "(identifier) @x", now).is_err());

        let mut e = Editor::new();
        e.tabs[0] = Document::from_path(PathBuf::from("/tmp/code.rs"), text.to_string());
        let perms = AgentPermissions {
            can_read_body: true,
            ..Default::default()
        };
        let mut api = AgentApi::new(e, perms);
        assert!(api.bidi_report_tab(0, now).unwrap().chars > 0);
        assert!(api.completion_report_tab(0, now).unwrap().harvested > 0);
        let q = api.ts_query_tab(0, "(identifier) @x", now).unwrap();
        assert!(q.matches >= 2);
        assert!(api.ts_query_tab(0, "(identifier", now).is_err());
        assert!(api.audit().iter().all(|e| !e.detail.contains("secretword")));
        let names: Vec<&str> = api.actions().iter().map(|a| a.name).collect();
        for name in ["bidi_report_tab", "completion_report_tab", "ts_query_tab"] {
            assert!(names.contains(&name), "{name}");
        }
    }
}

#[cfg(test)]
mod leap15_agent_tests {
    use super::*;

    #[test]
    fn leap15_verbs_gated_and_audited_without_text() {
        let now = 1_700_006_000;
        let text = "let secretword = caf\u{00E9}; // secretword\n";
        let mut e = Editor::new();
        e.tabs[0] = Document::from_path(PathBuf::from("/tmp/code.rs"), text.to_string());
        let mut api = AgentApi::new(e, AgentPermissions::default());
        assert!(api.normalization_report_tab(0, now).is_err());
        assert!(api.word_segment_report_tab(0, now).is_err());
        assert!(api.width_report_tab(0, now).is_err());
        assert!(api.multi_search_tab(0, &["secretword"], now).is_err());

        let mut e = Editor::new();
        e.tabs[0] = Document::from_path(PathBuf::from("/tmp/code.rs"), text.to_string());
        let perms = AgentPermissions {
            can_read_body: true,
            ..Default::default()
        };
        let mut api = AgentApi::new(e, perms);
        assert!(api.normalization_report_tab(0, now).unwrap().chars > 0);
        assert!(api.word_segment_report_tab(0, now).unwrap().words >= 3);
        assert!(api.width_report_tab(0, now).unwrap().max_width > 0);
        let r = api
            .multi_search_tab(0, &["secretword", "caf"], now)
            .unwrap();
        assert_eq!(r.total, 3);
        assert!(api.multi_search_tab(0, &[""], now).is_err());
        assert!(api.audit().iter().all(|e| !e.detail.contains("secretword")));
        let names: Vec<&str> = api.actions().iter().map(|a| a.name).collect();
        for name in [
            "normalization_report_tab",
            "word_segment_report_tab",
            "width_report_tab",
            "multi_search_tab",
        ] {
            assert!(names.contains(&name), "{name}");
        }
    }
}

#[cfg(test)]
mod leap16_agent_tests {
    use super::*;

    #[test]
    fn leap16_verbs_gated_and_audited_without_text() {
        let now = 1_700_007_000;
        let block = "let a1 = f1();\nlet a2 = f2();\nlet a3 = f3();\nlet a4 = f4();\nlet a5 = f5();\nlet a6 = f6();\n";
        let text = format!("fn secretword() {{\n{block}}}\nfn other() {{\n{block}}}\n*.log\n");
        let mut e = Editor::new();
        e.tabs[0] = Document::from_path(PathBuf::from("/tmp/code.rs"), text.clone());
        let mut api = AgentApi::new(e, AgentPermissions::default());
        assert!(api.code_metrics_tab(0, now).is_err());
        assert!(api.clone_report_tab(0, now).is_err());
        assert!(api.gitignore_audit_tab(0, &["a.log"], now).is_err());

        let mut e = Editor::new();
        e.tabs[0] = Document::from_path(PathBuf::from("/tmp/code.rs"), text);
        let perms = AgentPermissions {
            can_read_body: true,
            ..Default::default()
        };
        let mut api = AgentApi::new(e, perms);
        let metrics = api.code_metrics_tab(0, now).unwrap();
        assert_eq!(metrics.functions.len(), 2);
        let clones = api.clone_report_tab(0, now).unwrap();
        assert_eq!(clones.groups.len(), 1);
        let audit = api
            .gitignore_audit_tab(0, &["secretword.log", "main.rs", "build/"], now)
            .unwrap();
        assert_eq!(audit.total, 3);
        assert_eq!(audit.ignored, 1);
        assert!(api.gitignore_audit_tab(0, &[], now).is_err());
        assert!(api.audit().iter().all(|e| !e.detail.contains("secretword")));
        let names: Vec<&str> = api.actions().iter().map(|a| a.name).collect();
        for name in [
            "code_metrics_tab",
            "clone_report_tab",
            "gitignore_audit_tab",
        ] {
            assert!(names.contains(&name), "{name}");
        }
        assert_eq!(names.len(), 78);
    }

    #[test]
    fn proof6_case_insensitive_search_is_linear() {
        // Rolling-window compare was needle x document: this
        // shape (2k needle, 2M doc, no match) was ~4B char
        // comparisons.
        let text = "a".repeat(2_000_000);
        let query = format!("{}b", "a".repeat(2_047));
        let mut count = 0usize;
        for_each_match(&text, &query, false, false, &mut |_, _| {
            count += 1;
            true
        });
        assert_eq!(count, 0);
        // Semantics preserved incl. whole-word fallback.
        let mut spans = Vec::new();
        for_each_match("Aa aA aa", "aa", false, true, &mut |s, e| {
            spans.push((s, e));
            true
        });
        assert_eq!(spans, vec![(0, 2), (3, 5), (6, 8)]);
    }
    #[test]
    fn proof7b_read_search_tail_and_whole_word_flood() {
        let perms = AgentPermissions {
            can_read_body: true,
            ..Default::default()
        };
        // 20k lines; read/search at the tail must be one pass.
        let mut text = String::new();
        for i in 0..20_000 {
            text.push_str(&format!("line {i} filler\n"));
        }
        text.push_str("needle here\n");
        let mut editor = Editor::new();
        editor.tabs[0] = Document::from_path(PathBuf::from("/tmp/notes.txt"), text.clone());
        let mut api = AgentApi::new(editor, perms);
        let now = 1_700_000_100;
        let lines = api.read_lines(0, 19_999, 2, now).unwrap();
        assert_eq!(
            lines,
            vec!["line 19999 filler".to_string(), "needle here".to_string()]
        );
        let hits = api.search(Some(0), "needle", true, true, now).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].line, 20_000);
        assert_eq!(hits[0].col, 0);
        // Whole-word near-match flood: long needle, every
        // candidate rejected by the following word char.
        let flood = format!("{}b", "a".repeat(200_000));
        let mut editor2 = Editor::new();
        editor2.tabs[0] = Document::from_path(PathBuf::from("/tmp/notes.txt"), flood);
        let mut api2 = AgentApi::new(editor2, perms);
        let query = "a".repeat(2_000);
        let hits = api2.search(Some(0), &query, true, true, now).unwrap();
        assert!(hits.is_empty());
    }
    #[test]
    fn proof9_basename_rejects_format_spoofing() {
        for name in [
            "report\u{202e}cod.exe",
            "a\u{e0041}.txt",
            "a\u{13430}.txt",
            "a\u{2060}.txt",
            "a\u{fdd0}.txt",
            "a\u{fff9}.txt",
            "a\u{00ad}.txt",
        ] {
            assert!(!valid_basename(name), "{name:?} accepted");
        }
        assert!(valid_basename("résumé.txt"));
    }
}
