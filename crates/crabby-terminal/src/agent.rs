//! Semantic agent API: a UI-free facade over terminal tabs for
//! agents and automation, following the suite pattern
//! (crabby-clock / crabby-clipboard / crabby-notes): explicit
//! permissions, confirmation for state-changing control actions,
//! and an audit entry for every control attempt and every
//! sensitive read, allowed or refused.
//!
//! This is the highest-risk facade in the suite, so execution is
//! shaped narrowly:
//!
//! - Default grant is read-only tab metadata. Tab titles, working
//!   directories and screen text are withheld: a title or screen
//!   can contain paths, commands and secrets.
//! - Screen text needs the separate default-off
//!   `can_read_output` grant on top of `can_read` (it widens
//!   the read grant, never replaces it); every such read is
//!   audited with line/character counts only, never the text
//!   itself. Returned titles/cwd/screen text have control
//!   characters stripped: a title is untrusted shell output
//!   and must not inject escapes into the host.
//! - Starting a shell tab or running a program needs the
//!   separate default-off `can_execute` grant **and** explicit
//!   confirmation on every call, even when the host disabled
//!   confirmation for ordinary control.
//! - There is no shell-string verb and no keystroke/input verb:
//!   an agent cannot type into a shell. `run_argv` spawns one
//!   program directly on a fresh PTY tab with an argv array
//!   (execvp / CreateProcess, no shell interpretation), and
//!   known shells, interpreters, exec-wrappers and direct
//!   destructive tools (`rm`/`cp`/`mv`/`dd`/…) are refused
//!   as the program so `bash -c ...` cannot sneak a shell
//!   string back in. That denylist is defence in depth, not a
//!   sandbox: the real gate is `can_execute` plus the user
//!   confirming the exact argv the host shows them.
//! - Audit details carry tab indexes, profile labels, program
//!   basenames and argument counts. Argument values, typed
//!   input and terminal output are never written to the audit.
//!   The trail is bounded (`MAX_AUDIT_ENTRIES`, oldest drop
//!   counted by `audit_dropped`), and spawning verbs refuse
//!   past `MAX_TABS` tabs so confirmed calls cannot fork-bomb
//!   the host.
//!
//! Library facade only, not a network service or MCP endpoint.

use crate::drop_quote::{plan_drop, ShellDialect};
use crate::env_model::parse_dotenv;
use crate::graphics::{parse_kitty, parse_sixel};
use crate::profiles::{resolve_current, Os, ProfileKind, ResolvedProfile};
use crate::search::{find_matches_checked, SearchOptions};
use crate::session::TabSession;
use crate::tabs::TabSet;
use std::path::{Path, PathBuf};

/// Cap on screen lines returned by one output read.
pub const MAX_OUTPUT_LINES: usize = 200;
/// Cap on characters returned by one output read.
pub const MAX_OUTPUT_CHARS: usize = 64 * 1024;
/// Caps on one `run_argv` request.
pub const MAX_ARGS: usize = 64;
pub const MAX_ARG_BYTES: usize = 4096;
pub const MAX_TOTAL_ARG_BYTES: usize = 128 * 1024;
/// Cap on tabs the facade will hold open for spawning verbs:
/// repeated confirmed `open_tab`/`run_argv` calls must not be
/// a process fork bomb.
pub const MAX_TABS: usize = 64;
/// Audit trail bound; refusal spam must not grow memory
/// without limit. Oldest entries drop, counted by
/// [`AgentApi::audit_dropped`].
pub const MAX_AUDIT_ENTRIES: usize = 1024;
/// Default geometry for agent-opened tabs; the host window
/// resizes via `TabSession::poll` when it adopts the tab set.
pub const DEFAULT_COLS: usize = 80;
pub const DEFAULT_ROWS: usize = 24;
/// Caps on one `search_tab` call: matches returned, and query
/// length in characters. A search is an output read with a
/// filter, so it inherits the output-read discipline.
pub const MAX_SEARCH_MATCHES: usize = 200;
pub const MAX_SEARCH_QUERY_CHARS: usize = 512;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct AgentPermissions {
    /// Tab count, profile kind, exited state, geometry.
    pub can_read: bool,
    /// Screen text, tab titles, working directories. Separate
    /// from `can_read` on purpose; every output read is audited.
    pub can_read_output: bool,
    /// Activate / scroll tabs. Closing a tab always confirms.
    pub can_control: bool,
    /// Open shell tabs and `run_argv`. Separate from
    /// `can_control`; always requires explicit confirmation.
    pub can_execute: bool,
    pub require_confirmation: bool,
}

impl Default for AgentPermissions {
    fn default() -> Self {
        Self {
            can_read: true,
            can_read_output: false,
            can_control: false,
            can_execute: false,
            require_confirmation: true,
        }
    }
}

#[derive(Clone, PartialEq)]
pub struct AuditEntry {
    pub at_unix: i64,
    pub action: String,
    pub detail: String,
    pub ok: bool,
    pub undo_note: String,
}

#[derive(Clone, PartialEq)]
pub struct ActionInfo {
    pub name: &'static str,
    pub description: &'static str,
    pub allowed: bool,
    pub requires_confirmation: bool,
    pub reason: String,
}

/// One shell profile and whether it resolves on this machine.
#[derive(Clone, PartialEq)]
pub struct ProfileInfo {
    pub kind: ProfileKind,
    pub label: &'static str,
    pub installed: bool,
    /// Resolved program path; empty unless `can_read_output`
    /// (paths are host detail, not needed to pick a profile).
    pub program: String,
}

/// Tab metadata. `title` and `cwd` are empty without the
/// output grant: both can leak paths and command names.
#[derive(Clone, PartialEq)]
pub struct TabSummary {
    pub index: usize,
    pub active: bool,
    pub kind: ProfileKind,
    pub label: &'static str,
    pub exited: bool,
    pub cols: usize,
    pub rows: usize,
    pub scrollback_lines: usize,
    pub title: String,
    pub cwd: String,
}

/// Counts-only health summary for `terminal.health`: no
/// titles, paths, program names or output text, so a
/// read-only caller learns posture, not content.
#[derive(Clone, Debug, PartialEq)]
pub struct HealthInfo {
    pub tabs: usize,
    pub active_tab: Option<usize>,
    pub exited_tabs: usize,
    pub scrollback_lines: usize,
    pub tab_cap: usize,
    pub profiles_installed: usize,
    pub can_read_output: bool,
    pub can_control: bool,
    pub can_execute: bool,
    pub audit_entries: usize,
    pub audit_dropped: usize,
}

/// One `search_tab` hit: absolute line (0 = oldest retained
/// scrollback line, as in `search.rs`), cell column/length,
/// and the sanitized line text so the caller need not page
/// scrollback to see context. Output-grant only, like every
/// other text this facade returns.
#[derive(Clone, PartialEq, Eq)]
pub struct SearchHit {
    pub line: usize,
    pub col: usize,
    pub len: usize,
    pub text: String,
}

// Debug carries counts/lengths only: audit detail, tab
// titles/cwds, profile paths and search text are user
// content (proof 18).
impl std::fmt::Debug for AuditEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditEntry")
            .field("at_unix", &self.at_unix)
            .field("action_len", &self.action.len())
            .field("detail_len", &self.detail.len())
            .field("ok", &self.ok)
            .field("undo_note_len", &self.undo_note.len())
            .finish()
    }
}

impl std::fmt::Debug for ActionInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ActionInfo")
            .field("name", &self.name)
            .field("allowed", &self.allowed)
            .field("requires_confirmation", &self.requires_confirmation)
            .field("reason_len", &self.reason.len())
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for ProfileInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProfileInfo")
            .field("kind", &self.kind)
            .field("label", &self.label)
            .field("installed", &self.installed)
            .field("program_len", &self.program.len())
            .finish()
    }
}

impl std::fmt::Debug for TabSummary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TabSummary")
            .field("index", &self.index)
            .field("active", &self.active)
            .field("kind", &self.kind)
            .field("label", &self.label)
            .field("exited", &self.exited)
            .field("cols", &self.cols)
            .field("rows", &self.rows)
            .field("scrollback_lines", &self.scrollback_lines)
            .field("title_len", &self.title.len())
            .field("cwd_len", &self.cwd.len())
            .finish()
    }
}

impl std::fmt::Debug for SearchHit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SearchHit")
            .field("line", &self.line)
            .field("col", &self.col)
            .field("len", &self.len)
            .field("text_len", &self.text.len())
            .finish()
    }
}

pub struct AgentApi {
    pub tabs: TabSet<TabSession>,
    pub permissions: AgentPermissions,
    audit: Vec<AuditEntry>,
    audit_dropped: usize,
}

impl AgentApi {
    pub fn new(tabs: TabSet<TabSession>, permissions: AgentPermissions) -> Self {
        Self {
            tabs,
            permissions,
            audit: Vec::new(),
            audit_dropped: 0,
        }
    }

    pub fn empty(permissions: AgentPermissions) -> Self {
        Self::new(TabSet::new(), permissions)
    }

    pub fn audit(&self) -> &[AuditEntry] {
        &self.audit
    }

    /// Entries dropped from the head of the bounded audit
    /// trail; nonzero means the trail is incomplete.
    pub fn audit_dropped(&self) -> usize {
        self.audit_dropped
    }

    fn log(&mut self, now: i64, action: &str, detail: String, ok: bool, undo: &str) {
        self.audit.push(AuditEntry {
            at_unix: now,
            action: action.to_string(),
            detail,
            ok,
            undo_note: undo.to_string(),
        });
        if self.audit.len() > MAX_AUDIT_ENTRIES {
            let excess = self.audit.len() - MAX_AUDIT_ENTRIES;
            self.audit.drain(..excess);
            self.audit_dropped += excess;
        }
    }

    /// Output reads need both grants: `can_read_output` widens
    /// `can_read`, it does not replace it. Screen text is more
    /// sensitive than the metadata `can_read` alone withholds.
    fn output_gate(&mut self, action: &str, index: usize, now: i64) -> Result<(), String> {
        if !self.permissions.can_read {
            self.log(
                now,
                action,
                format!("refused output read of tab {index}: no read permission"),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read terminal state".into());
        }
        if !self.permissions.can_read_output {
            self.log(
                now,
                action,
                format!("refused output read of tab {index}: no output permission"),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read terminal output".into());
        }
        Ok(())
    }

    fn tab_cap_gate(&mut self, action: &str, now: i64) -> Result<(), String> {
        if self.tabs.len() >= MAX_TABS {
            self.log(
                now,
                action,
                format!("refused: tab cap ({MAX_TABS}) reached"),
                false,
                "no state changed",
            );
            return Err(format!("tab cap reached ({MAX_TABS}); close a tab first"));
        }
        Ok(())
    }

    /// Invalid-input refusal from a planner verb: audited
    /// like a permission refusal (successes were audited,
    /// these were not — the trail had holes exactly where
    /// a caller was probing), with a counts-free detail
    /// that never carries the refused input. The error
    /// returned to the caller is sanitised and capped:
    /// several underlying parsers echo the hostile input
    /// (ESC/bidi) in their messages.
    fn planner_refuse<T>(&mut self, action: &str, now: i64, err: String) -> Result<T, String> {
        self.log(
            now,
            action,
            "refused: invalid input".into(),
            false,
            "no state changed",
        );
        Err(sanitize_text(&err, 256))
    }

    fn planner_try<T>(
        &mut self,
        action: &str,
        now: i64,
        result: Result<T, String>,
    ) -> Result<T, String> {
        match result {
            Ok(value) => Ok(value),
            Err(err) => self.planner_refuse(action, now, err),
        }
    }

    fn read_gate(&self) -> Result<(), String> {
        if self.permissions.can_read {
            Ok(())
        } else {
            Err("permission denied: agent may not read terminal state".into())
        }
    }

    /// Read-gated health summary (counts/posture only).
    pub fn health(&self) -> Result<HealthInfo, String> {
        self.read_gate()?;
        Ok(HealthInfo {
            tabs: self.tabs.len(),
            active_tab: if self.tabs.is_empty() {
                None
            } else {
                Some(self.tabs.active_index())
            },
            exited_tabs: self.tabs.iter().filter(|t| t.exited).count(),
            scrollback_lines: self.tabs.iter().map(|t| t.scrollback_len()).sum(),
            tab_cap: MAX_TABS,
            profiles_installed: ProfileKind::all()
                .into_iter()
                .filter(|k| resolve_current(*k).is_some())
                .count(),
            can_read_output: self.permissions.can_read_output,
            can_control: self.permissions.can_control,
            can_execute: self.permissions.can_execute,
            audit_entries: self.audit.len(),
            audit_dropped: self.audit_dropped,
        })
    }

    pub fn list_profiles(&self) -> Result<Vec<ProfileInfo>, String> {
        self.read_gate()?;
        Ok(ProfileKind::all()
            .into_iter()
            .map(|kind| {
                let resolved = resolve_current(kind);
                ProfileInfo {
                    kind,
                    label: kind.label(),
                    installed: resolved.is_some(),
                    program: if self.permissions.can_read && self.permissions.can_read_output {
                        sanitize_text(&resolved.map(|r| r.program).unwrap_or_default(), 4096)
                    } else {
                        String::new()
                    },
                }
            })
            .collect())
    }

    pub fn list_tabs(&self) -> Result<Vec<TabSummary>, String> {
        self.read_gate()?;
        let active = self.tabs.active_index();
        Ok(self
            .tabs
            .iter()
            .enumerate()
            .map(|(index, tab)| TabSummary {
                index,
                active: index == active,
                kind: tab.kind,
                label: tab.kind.label(),
                exited: tab.exited,
                cols: tab.cols(),
                rows: tab.rows(),
                scrollback_lines: tab.scrollback_len(),
                // Titles are untrusted shell output (OSC): strip
                // control characters so an escape sequence in a
                // title cannot inject into the host's rendering
                // or logs, and cap the length.
                title: if self.permissions.can_read_output {
                    sanitize_text(&tab.title(), 256)
                } else {
                    String::new()
                },
                cwd: if self.permissions.can_read_output {
                    sanitize_text(&tab.cwd.display().to_string(), 4096)
                } else {
                    String::new()
                },
            })
            .collect())
    }

    /// Read the visible screen text of one tab (trailing blank
    /// cells trimmed per line). Sensitive: needs
    /// `can_read_output`, is audited either way, and the audit
    /// detail carries counts only, never the text.
    pub fn read_output(
        &mut self,
        index: usize,
        max_lines: usize,
        now: i64,
    ) -> Result<Vec<String>, String> {
        self.output_gate("read_output", index, now)?;
        let Some(tab) = self.tabs.iter().nth(index) else {
            self.log(
                now,
                "read_output",
                format!("no tab {index}"),
                false,
                "no state changed",
            );
            return Err(format!("no tab with index {index}"));
        };
        let want = max_lines.min(MAX_OUTPUT_LINES).min(tab.rows());
        let mut lines: Vec<String> = Vec::new();
        let mut chars = 0usize;
        for row in 0..want {
            let Some(cells) = tab.visible_line(tab.scroll_offset, row) else {
                continue;
            };
            let text: String = cells.iter().map(|c| c.ch).collect();
            let text = sanitize_text(text.trim_end(), usize::MAX);
            // Truncate the line that crosses the char cap at a
            // char boundary instead of dropping it (or, as
            // scrollback once did, returning past the cap).
            let remaining = MAX_OUTPUT_CHARS.saturating_sub(chars);
            let truncated = text.chars().count() > remaining;
            let text: String = text.chars().take(remaining).collect();
            chars += text.chars().count();
            lines.push(text);
            if truncated {
                break;
            }
        }
        while lines.last().is_some_and(|l| l.is_empty()) {
            lines.pop();
        }
        let total_chars: usize = lines.iter().map(|l| l.chars().count()).sum();
        self.log(
            now,
            "read_output",
            format!(
                "read output of tab {index} ({} lines, {total_chars} chars)",
                lines.len()
            ),
            true,
            "read-only",
        );
        Ok(lines)
    }

    /// Read one bounded page of a tab's scrollback (oldest line
    /// first; the live screen follows the scrollback). Same
    /// sensitive gate and audit discipline as
    /// [`Self::read_output`]: needs `can_read_output`, returns
    /// at most [`MAX_OUTPUT_LINES`] lines / [`MAX_OUTPUT_CHARS`]
    /// chars per call, and the audit carries counts only.
    /// Returns `(lines, total_lines)` so callers can page with
    /// `offset` instead of dumping the whole history at once.
    pub fn read_scrollback(
        &mut self,
        index: usize,
        offset: usize,
        max_lines: usize,
        now: i64,
    ) -> Result<(Vec<String>, usize), String> {
        self.output_gate("read_scrollback", index, now)?;
        let Some(tab) = self.tabs.iter().nth(index) else {
            self.log(
                now,
                "read_scrollback",
                format!("no tab {index}"),
                false,
                "no state changed",
            );
            return Err(format!("no tab with index {index}"));
        };
        let all = tab.search_lines();
        let total = all.len();
        let want = max_lines.min(MAX_OUTPUT_LINES);
        let mut lines: Vec<String> = Vec::new();
        let mut chars = 0usize;
        for line in all.into_iter().skip(offset).take(want) {
            let line = sanitize_text(&line, usize::MAX);
            let remaining = MAX_OUTPUT_CHARS.saturating_sub(chars);
            let truncated = line.chars().count() > remaining;
            let line: String = line.chars().take(remaining).collect();
            chars += line.chars().count();
            lines.push(line);
            if truncated {
                break;
            }
        }
        let total_chars: usize = lines.iter().map(|l| l.chars().count()).sum();
        self.log(
            now,
            "read_scrollback",
            format!(
                "read scrollback of tab {index} at offset {offset} ({} of {total} lines, {total_chars} chars)",
                lines.len()
            ),
            true,
            "read-only",
        );
        Ok((lines, total))
    }

    /// Search one tab's scrollback + live screen (the find
    /// bar's engine, `search.rs`, including regex). Same gate
    /// and audit discipline as [`Self::read_scrollback`]: the
    /// query and the matched text never enter the audit, only
    /// counts. Returns at most [`MAX_SEARCH_MATCHES`] hits
    /// plus the total match count, so a caller can tell
    /// "200 of 5,000" from "200". An over-long query and a
    /// regex that cannot compile are errors, audited as
    /// refusals — never a silent empty result.
    pub fn search_tab(
        &mut self,
        index: usize,
        query: &str,
        options: SearchOptions,
        now: i64,
    ) -> Result<(Vec<SearchHit>, usize), String> {
        self.output_gate("search_tab", index, now)?;
        if query.chars().count() > MAX_SEARCH_QUERY_CHARS {
            self.log(
                now,
                "search_tab",
                format!("refused search of tab {index}: query too long"),
                false,
                "no state changed",
            );
            return Err(format!(
                "query longer than {MAX_SEARCH_QUERY_CHARS} characters"
            ));
        }
        let Some(tab) = self.tabs.iter().nth(index) else {
            self.log(
                now,
                "search_tab",
                format!("no tab {index}"),
                false,
                "no state changed",
            );
            return Err(format!("no tab with index {index}"));
        };
        let lines = tab.search_lines();
        let matches = match find_matches_checked(&lines, query, options) {
            Ok(m) => m,
            Err(e) => {
                self.log(
                    now,
                    "search_tab",
                    format!("refused search of tab {index}: bad pattern"),
                    false,
                    "no state changed",
                );
                return Err(sanitize_text(&format!("invalid search pattern: {e}"), 256));
            }
        };
        let total = matches.len();
        let mut hits: Vec<SearchHit> = Vec::new();
        let mut chars = 0usize;
        for m in matches.into_iter().take(MAX_SEARCH_MATCHES) {
            let text = sanitize_text(lines[m.line].trim_end(), usize::MAX);
            // Same char cap as the other output reads: stop
            // before the hit that would cross it (the total
            // still reports every match).
            if chars + text.chars().count() > MAX_OUTPUT_CHARS && !hits.is_empty() {
                break;
            }
            chars += text.chars().count();
            hits.push(SearchHit {
                line: m.line,
                col: m.col,
                len: m.len,
                text,
            });
        }
        self.log(
            now,
            "search_tab",
            format!(
                "searched tab {index} ({} of {total} matches returned)",
                hits.len()
            ),
            true,
            "read-only",
        );
        Ok((hits, total))
    }

    /// Leap-7 planner (read-gated, audited, no execution):
    /// quote dropped/pasted items for a shell dialect. The
    /// items are caller-supplied; the audit records counts
    /// only, never the items themselves (paths are private).
    pub fn plan_drop_quote(
        &mut self,
        dialect_name: &str,
        items: &[&str],
        now: i64,
    ) -> Result<crate::drop_quote::DropPlan, String> {
        if self.read_gate().is_err() {
            self.log(
                now,
                "plan_drop_quote",
                "refused: no read permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read terminal state".into());
        }
        let dialect = self.planner_try(
            "plan_drop_quote",
            now,
            ShellDialect::from_name(dialect_name)
                .ok_or_else(|| "unknown shell dialect".to_string()),
        )?;
        let plan = plan_drop(items, dialect, true);
        self.log(
            now,
            "plan_drop_quote",
            format!(
                "planned {} item(s) for {}, {} refused",
                plan.items.len(),
                dialect.name(),
                plan.refused.len() + plan.refused_dropped
            ),
            true,
            "read-only",
        );
        Ok(plan)
    }

    /// Leap-7 planner (read-gated, audited): validate dotenv
    /// text and return the *redacted* pairs plus per-line
    /// errors. Secret values never reach the caller or audit.
    pub fn check_env(
        &mut self,
        dotenv_text: &str,
        now: i64,
    ) -> Result<(Vec<(String, String)>, Vec<(usize, String)>), String> {
        if self.read_gate().is_err() {
            self.log(
                now,
                "check_env",
                "refused: no read permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read terminal state".into());
        }
        let report = parse_dotenv(dotenv_text);
        self.log(
            now,
            "check_env",
            format!(
                "checked env text: {} var(s), {} secret(s) redacted, {} error(s)",
                report.set.len(),
                report.set.secret_count(),
                report.errors.len()
            ),
            true,
            "read-only",
        );
        Ok((report.set.redacted(), report.errors))
    }

    /// Leap-7 planner (read-gated, audited): describe a sixel
    /// or kitty-graphics payload (dimensions, caps verdict)
    /// without rendering or echoing the payload back.
    pub fn describe_graphics(&mut self, payload: &[u8], now: i64) -> Result<String, String> {
        if self.read_gate().is_err() {
            self.log(
                now,
                "describe_graphics",
                "refused: no read permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read terminal state".into());
        }
        let summary = if payload.first() == Some(&b'G') {
            parse_kitty(payload).map(|cmd| {
                format!(
                    "kitty {:?} {:?} {}x{} id={:?} payload={} decoded byte(s), more_chunks={}",
                    cmd.action,
                    cmd.format,
                    cmd.width.unwrap_or(0),
                    cmd.height.unwrap_or(0),
                    cmd.image_id,
                    cmd.payload_decoded_len,
                    cmd.more_chunks
                )
            })
        } else {
            parse_sixel(payload).map(|img| {
                format!(
                    "sixel {}x{} px, {} band(s), {} colour(s), {} RGBA byte(s)",
                    img.width,
                    img.height,
                    img.bands,
                    img.colors.len(),
                    img.rgba_bytes()
                )
            })
        }
        .map_err(|e| e.to_string());
        let summary = self.planner_try("describe_graphics", now, summary)?;
        self.log(
            now,
            "describe_graphics",
            format!("described {}-byte graphics payload", payload.len()),
            true,
            "read-only",
        );
        Ok(summary)
    }

    /// Leap-8 planner (read-gated, audited): answer a DECRQM
    /// mode query (`CSI ? Pm $ p`) against power-on mode
    /// state, returning mode names/statuses. No mode is
    /// changed and no reply is written to any PTY.
    pub fn plan_mode_query(&mut self, query: &str, now: i64) -> Result<String, String> {
        if self.read_gate().is_err() {
            self.log(
                now,
                "plan_mode_query",
                "refused: no read permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read terminal state".into());
        }
        let ids = self.planner_try(
            "plan_mode_query",
            now,
            crate::mode_report::parse_query(query.as_bytes())
                .ok_or_else(|| "not a DECRQM mode query (expected CSI ? Pm $ p)".to_string()),
        )?;
        let state = crate::mode_report::ModeState::new();
        let summary = crate::mode_report::describe_query(&state, &ids);
        self.log(
            now,
            "plan_mode_query",
            format!("answered mode query for {} mode(s)", ids.len()),
            true,
            "read-only",
        );
        Ok(summary)
    }

    /// Leap-8 planner (read-gated, audited): classify one
    /// XTWINOPS request (`CSI Ps ; Ps ; Ps t`) and give the
    /// default-policy verdict. Window manipulation and title
    /// reports are denied by that policy; nothing is moved,
    /// resized or echoed.
    pub fn describe_window_op(&mut self, sequence: &str, now: i64) -> Result<String, String> {
        if self.read_gate().is_err() {
            self.log(
                now,
                "describe_window_op",
                "refused: no read permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read terminal state".into());
        }
        let op = self.planner_try(
            "describe_window_op",
            now,
            crate::window_ops::parse(sequence.as_bytes()).ok_or_else(|| {
                "not an XTWINOPS sequence (expected CSI Ps ; Ps ; Ps t)".to_string()
            }),
        )?;
        let plan = crate::window_ops::plan(
            op,
            &crate::window_ops::WindowGeometry::default(),
            &crate::window_ops::WindowPolicy::default(),
        );
        self.log(
            now,
            "describe_window_op",
            format!("described window op: {}", op.label()),
            true,
            "read-only",
        );
        Ok(format!("{}: {}", op.label(), plan.summary()))
    }

    /// Leap-8 planner (read-gated, audited): validate one
    /// macro definition and return its content-free summary
    /// plus warnings. Secret-bearing text is refused by the
    /// parser and never reaches the caller or the audit;
    /// nothing is typed.
    pub fn check_macro(&mut self, definition: &str, now: i64) -> Result<String, String> {
        if self.read_gate().is_err() {
            self.log(
                now,
                "check_macro",
                "refused: no read permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read terminal state".into());
        }
        let plan = self.planner_try(
            "check_macro",
            now,
            crate::macro_plan::parse_definition(definition).map_err(|e| e.0),
        )?;
        self.log(
            now,
            "check_macro",
            format!(
                "validated macro: {} step(s), submits={}",
                plan.steps.len(),
                plan.submits_command
            ),
            true,
            "read-only",
        );
        let mut summary = plan.summary();
        for warning in &plan.warnings {
            summary.push_str("; warning: ");
            summary.push_str(warning);
        }
        Ok(summary)
    }

    /// Leap-9 planner (read-gated, audited): resolve one
    /// alias against caller-supplied ssh_config text and
    /// return the content-light plan summary plus risk
    /// codes. Nothing connects; `ProxyCommand` is reported
    /// as blocked, never planned; identity paths and command
    /// text never reach the caller or the audit.
    pub fn plan_ssh_host(
        &mut self,
        config_text: &str,
        alias: &str,
        now: i64,
    ) -> Result<String, String> {
        if self.read_gate().is_err() {
            self.log(
                now,
                "plan_ssh_host",
                "refused: no read permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read terminal state".into());
        }
        let report = crate::ssh_config::parse(config_text);
        let ctx = crate::ssh_config::ResolveContext::default();
        let plan = self.planner_try(
            "plan_ssh_host",
            now,
            crate::ssh_config::plan_connection(&report.config, alias, &ctx),
        )?;
        self.log(
            now,
            "plan_ssh_host",
            format!(
                "planned ssh host: {} hop(s), {} risk(s), {} parse error(s), blocked={}",
                plan.hops.len(),
                plan.risks.len(),
                report.errors.len(),
                plan.blocked.is_some()
            ),
            true,
            "read-only",
        );
        let mut summary = crate::ssh_config::summary(&plan);
        if !report.errors.is_empty() {
            summary.push_str(&format!("; {} parse error(s)", report.errors.len()));
        }
        Ok(summary)
    }

    /// Leap-9 planner (read-gated, audited): describe a tmux
    /// layout string (checksum verified) or solve a named
    /// preset (`even-horizontal`, `tiled`, …) for `panes`
    /// panes in a `cols`x`rows` area. Geometry only; no pane
    /// is created.
    pub fn describe_mux_layout(
        &mut self,
        spec: &str,
        panes: usize,
        cols: u16,
        rows: u16,
        now: i64,
    ) -> Result<String, String> {
        if self.read_gate().is_err() {
            self.log(
                now,
                "describe_mux_layout",
                "refused: no read permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read terminal state".into());
        }
        let node = match crate::mux_layout::Preset::from_name(spec) {
            Some(preset) => {
                if panes == 0 || panes > crate::mux_layout::MAX_PANES {
                    return self.planner_refuse(
                        "describe_mux_layout",
                        now,
                        format!("pane count must be 1..={}", crate::mux_layout::MAX_PANES),
                    );
                }
                let ids: Vec<u32> = (0..panes as u32).collect();
                crate::mux_layout::preset_layout(
                    preset,
                    &ids,
                    crate::mux_layout::Rect::new(cols, rows, 0, 0),
                    0,
                )
            }
            None => crate::mux_layout::parse_layout(spec),
        };
        let node = self.planner_try("describe_mux_layout", now, node)?;
        self.log(
            now,
            "describe_mux_layout",
            format!("described mux layout: {} pane(s)", node.leaf_count()),
            true,
            "read-only",
        );
        Ok(format!(
            "{}; tmux layout {}",
            crate::mux_layout::describe(&node),
            crate::mux_layout::serialize_layout(&node)
        ))
    }

    /// Leap-9 planner (read-gated, audited): validate a
    /// prompt-theme format string and preview it against a
    /// fixed fictional context (never the user's real
    /// user/host/paths). Returns the preview, its cell
    /// width, and any validation issues.
    pub fn check_prompt_theme(&mut self, format: &str, now: i64) -> Result<String, String> {
        if self.read_gate().is_err() {
            self.log(
                now,
                "check_prompt_theme",
                "refused: no read permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read terminal state".into());
        }
        let issues = crate::prompt_theme::validate_format(format);
        let ctx = crate::prompt_theme::PromptContext {
            user: "user".into(),
            host: "host.example.com".into(),
            cwd: "/home/user/projects/demo".into(),
            home: "/home/user".into(),
            shell: "bash".into(),
            exit_status: Some(0),
            ..Default::default()
        };
        let rendered = self.planner_try(
            "check_prompt_theme",
            now,
            crate::prompt_theme::render(
                format,
                &ctx,
                &crate::prompt_theme::RenderOptions::default(),
            ),
        )?;
        self.log(
            now,
            "check_prompt_theme",
            format!(
                "checked prompt theme: {} cell(s), {} issue(s)",
                rendered.width,
                issues.len() + rendered.warnings.len()
            ),
            true,
            "read-only",
        );
        let mut out = format!("preview {:?} ({} cell(s))", rendered.plain, rendered.width);
        for issue in issues.iter().chain(rendered.warnings.iter()) {
            out.push_str(&format!("; issue: {issue}"));
        }
        Ok(out)
    }

    /// Leap-10 planner (read-gated, audited): parse caller-
    /// supplied terminfo source and report provable features
    /// plus the TERM fallback chain. Capability strings (escape
    /// sequences) never reach the caller or the audit.
    pub fn plan_terminfo(&mut self, source: &str, term: &str, now: i64) -> Result<String, String> {
        if self.read_gate().is_err() {
            self.log(
                now,
                "plan_terminfo",
                "refused: no read permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read terminal state".into());
        }
        let report =
            self.planner_try("plan_terminfo", now, crate::terminfo::parse_entry(source))?;
        self.log(
            now,
            "plan_terminfo",
            format!(
                "planned terminfo: {} cap(s), {} issue(s)",
                report.entry.caps.len(),
                report.issues.len()
            ),
            true,
            "read-only",
        );
        Ok(crate::terminfo::summary(&report, term))
    }

    /// Leap-10 planner (read-gated, audited): size an image of
    /// `width_px`x`height_px` into a `cols`x`rows` viewport and
    /// choose among kitty/iTerm2/sixel by the support flags.
    /// Geometry only; no image bytes are accepted or rendered.
    pub fn plan_image(
        &mut self,
        width_px: u32,
        height_px: u32,
        cols: u32,
        rows: u32,
        support: crate::image_plan::ProtocolSupport,
        now: i64,
    ) -> Result<String, String> {
        if self.read_gate().is_err() {
            self.log(
                now,
                "plan_image",
                "refused: no read permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read terminal state".into());
        }
        let request = crate::image_plan::ImageRequest {
            intrinsic_w_px: width_px,
            intrinsic_h_px: height_px,
            viewport_cols: cols,
            viewport_rows: rows,
            support,
            ..Default::default()
        };
        let plan = self.planner_try("plan_image", now, crate::image_plan::plan_image(&request))?;
        self.log(
            now,
            "plan_image",
            format!(
                "planned image: {} {}x{} cells",
                plan.protocol.name(),
                plan.cols,
                plan.rows
            ),
            true,
            "read-only",
        );
        Ok(crate::image_plan::summary(&plan))
    }

    /// Leap-10 planner (read-gated, audited): plan a roaming
    /// remote session (mosh/eternal-terminal/ssh+mux) for a
    /// `[user@]host[:port]` target under default link facts.
    /// Nothing connects; the summary carries no argv values.
    pub fn plan_remote_session(&mut self, target: &str, now: i64) -> Result<String, String> {
        if self.read_gate().is_err() {
            self.log(
                now,
                "plan_remote_session",
                "refused: no read permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read terminal state".into());
        }
        let target = self.planner_try(
            "plan_remote_session",
            now,
            crate::remote_session::parse_target(target),
        )?;
        let plan = self.planner_try(
            "plan_remote_session",
            now,
            crate::remote_session::plan_session(
                &target,
                &crate::remote_session::LinkFacts::default(),
            ),
        )?;
        self.log(
            now,
            "plan_remote_session",
            format!("planned remote session: {}", plan.transport.name()),
            true,
            "read-only",
        );
        Ok(crate::remote_session::summary(&plan))
    }

    /// Leap-10 planner (read-gated, audited): parse caller-
    /// supplied session-file text and plan its restore (spawn
    /// now vs deferred vs skipped). Counts only — saved cwds
    /// and titles never reach the caller or the audit, and no
    /// shell is spawned. Existence facts are empty, so every
    /// tab plans against the fallback directory; the verdict
    /// shape is what an agent review needs.
    pub fn plan_workspace_restore(
        &mut self,
        session_text: &str,
        now: i64,
    ) -> Result<String, String> {
        if self.read_gate().is_err() {
            self.log(
                now,
                "plan_workspace_restore",
                "refused: no read permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read terminal state".into());
        }
        let state = self.planner_try(
            "plan_workspace_restore",
            now,
            crate::persistence::SessionState::parse(session_text),
        )?;
        let facts = crate::workspace_restore::RestoreFacts::new(std::path::PathBuf::from("/"));
        let plan = self.planner_try(
            "plan_workspace_restore",
            now,
            crate::workspace_restore::plan_restore(&state, &facts),
        )?;
        self.log(
            now,
            "plan_workspace_restore",
            format!(
                "planned restore: {} now, {} deferred, {} skipped",
                plan.spawn_now, plan.deferred, plan.skipped
            ),
            true,
            "read-only",
        );
        Ok(crate::workspace_restore::summary(&plan))
    }

    /// Leap-11 planner (read-gated, audited): plan opening a
    /// hyperlink/OSC 8 target given its visible text. Verdict
    /// and risk codes only — the URI (which may carry tokens)
    /// never reaches the caller summary or the audit, and
    /// nothing is opened.
    pub fn plan_link_open(&mut self, uri: &str, visible: &str, now: i64) -> Result<String, String> {
        if self.read_gate().is_err() {
            self.log(
                now,
                "plan_link_open",
                "refused: no read permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read terminal state".into());
        }
        let plan = crate::link_policy::plan_link_open(uri, visible);
        self.log(
            now,
            "plan_link_open",
            format!(
                "planned link open: {}, {} risk(s)",
                plan.verdict.name(),
                plan.risks.len()
            ),
            true,
            "read-only",
        );
        Ok(crate::link_policy::summary(&plan))
    }

    /// Leap-11 planner (read-gated, audited): quantize an RGB
    /// colour to a named depth (mono/ansi16/xterm256/truecolor).
    pub fn quantize_color(
        &mut self,
        r: u8,
        g: u8,
        b: u8,
        depth: &str,
        now: i64,
    ) -> Result<String, String> {
        if self.read_gate().is_err() {
            self.log(
                now,
                "quantize_color",
                "refused: no read permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read terminal state".into());
        }
        let depth = self.planner_try(
            "quantize_color",
            now,
            crate::color_quantize::ColorDepth::parse(depth)
                .ok_or_else(|| "unknown colour depth".to_string()),
        )?;
        let q = crate::color_quantize::quantize(crate::color_scheme::Rgb::new(r, g, b), depth);
        self.log(
            now,
            "quantize_color",
            format!(
                "quantized colour: depth={}, distance={}",
                depth.name(),
                q.distance
            ),
            true,
            "read-only",
        );
        Ok(crate::color_quantize::summary(&q))
    }

    /// Leap-11 planner (read-gated, audited): validate an IME
    /// preedit snapshot (text + cursor). Counts only — preedit
    /// is user input and never reaches the summary or audit.
    pub fn check_ime_preedit(
        &mut self,
        text: &str,
        cursor: usize,
        now: i64,
    ) -> Result<String, String> {
        if self.read_gate().is_err() {
            self.log(
                now,
                "check_ime_preedit",
                "refused: no read permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read terminal state".into());
        }
        let mut session = crate::ime_plan::ImeSession::new();
        self.planner_try(
            "check_ime_preedit",
            now,
            session
                .update_preedit(text, cursor, Vec::new())
                .map_err(|e| e.to_string()),
        )?;
        self.log(
            now,
            "check_ime_preedit",
            format!("checked ime preedit: {} char(s)", text.chars().count()),
            true,
            "read-only",
        );
        Ok(crate::ime_plan::summary(&session))
    }

    /// Leap-11 planner (read-gated, audited): estimate the
    /// scrollback trigram-index cost for `lines` lines
    /// averaging `avg_chars` characters. Estimate only; no
    /// scrollback is read or indexed.
    pub fn estimate_scrollback_index(
        &mut self,
        lines: usize,
        avg_chars: usize,
        now: i64,
    ) -> Result<String, String> {
        if self.read_gate().is_err() {
            self.log(
                now,
                "estimate_scrollback_index",
                "refused: no read permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read terminal state".into());
        }
        let bytes = crate::scrollback_index::estimate_index_bytes(lines, avg_chars);
        self.log(
            now,
            "estimate_scrollback_index",
            format!("estimated scrollback index: {bytes} byte(s)"),
            true,
            "read-only",
        );
        Ok(format!(
            "scrollback index estimate: {bytes} byte(s) for {} line(s) averaging {} char(s)",
            lines.min(crate::scrollback_index::MAX_INDEXED_LINES),
            avg_chars.min(crate::scrollback_index::MAX_INDEXED_LINE_CHARS)
        ))
    }

    /// Leap-12 planner gate: read permission, audited refusal.
    fn planner_gate(&mut self, action: &str, now: i64) -> Result<(), String> {
        if self.read_gate().is_err() {
            self.log(
                now,
                action,
                "refused: no read permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read terminal state".into());
        }
        Ok(())
    }

    /// Leap-12 planner (read-gated, audited): run bytes through
    /// the incremental VT reassembler in small chunks (proving
    /// split-sequence handling). Counts only; no text/payload.
    pub fn check_vt_stream(&mut self, payload: &[u8], now: i64) -> Result<String, String> {
        self.planner_gate("check_vt_stream", now)?;
        let mut stream = crate::vt_stream::VtStream::new();
        for chunk in payload.chunks(7) {
            stream.feed(chunk);
        }
        stream.finish();
        let text = crate::vt_stream::summary(&stream.stats());
        self.log(now, "check_vt_stream", text.clone(), true, "read-only");
        Ok(text)
    }

    /// Leap-12 planner (read-gated, audited): scan text for
    /// secrets. Counts only — neither the secrets nor the
    /// redacted text reach the summary or audit.
    pub fn scan_redaction(&mut self, text: &str, now: i64) -> Result<String, String> {
        self.planner_gate("scan_redaction", now)?;
        let report = crate::redact::redact(text);
        let text = crate::redact::summary(&report);
        self.log(now, "scan_redaction", text.clone(), true, "read-only");
        Ok(text)
    }

    /// Leap-12 planner (read-gated, audited): parse shell
    /// history file content (`format` may be "auto"). Counts
    /// only; command text never reaches summary or audit.
    pub fn check_history_file(
        &mut self,
        content: &str,
        format: &str,
        now: i64,
    ) -> Result<String, String> {
        self.planner_gate("check_history_file", now)?;
        let format = if format == "auto" {
            None
        } else {
            Some(
                self.planner_try(
                    "check_history_file",
                    now,
                    crate::history_file::HistoryFormat::parse(format)
                        .ok_or_else(|| "unknown history format".to_string()),
                )?,
            )
        };
        let report = crate::history_file::parse(content.as_bytes(), format);
        let text = crate::history_file::summary(&report);
        self.log(now, "check_history_file", text.clone(), true, "read-only");
        Ok(text)
    }

    /// Leap-12 planner (read-gated, audited): feed tmux
    /// control-mode lines to the state tracker. Counts only;
    /// pane output and names never reach summary or audit.
    pub fn check_tmux_control(&mut self, lines: &str, now: i64) -> Result<String, String> {
        self.planner_gate("check_tmux_control", now)?;
        let mut state = crate::tmux_control::ControlState::new();
        let mut malformed = 0usize;
        for line in lines.lines().take(10_000) {
            if state.feed_line(line).is_err() {
                malformed += 1;
            }
        }
        let text = format!(
            "{}; {} malformed line(s)",
            crate::tmux_control::summary(&state),
            malformed
        );
        self.log(now, "check_tmux_control", text.clone(), true, "read-only");
        Ok(text)
    }

    /// Leap-12 planner (read-gated, audited): estimate the
    /// render-damage frame plan for scattered dirty cells.
    pub fn estimate_damage(
        &mut self,
        cols: usize,
        rows: usize,
        dirty_cells: usize,
        now: i64,
    ) -> Result<String, String> {
        self.planner_gate("estimate_damage", now)?;
        let (plan, cells, rects) = crate::damage::estimate_plan(cols, rows, dirty_cells);
        let text = format!(
            "damage estimate: {plan} plan, {cells} repaint cell(s), {rects} rect(s)              for {}x{} grid with {} dirty cell(s)",
            cols.min(crate::damage::MAX_GRID_CELLS),
            rows.min(crate::damage::MAX_GRID_CELLS),
            dirty_cells,
        );
        self.log(now, "estimate_damage", text.clone(), true, "read-only");
        Ok(text)
    }

    /// Leap-13 planner (read-gated, audited): analyse text for
    /// bidi-override / confusable hazards. Counts and verdict
    /// only; the text never reaches the summary or audit.
    pub fn check_bidi_text(&mut self, text: &str, now: i64) -> Result<String, String> {
        self.planner_gate("check_bidi_text", now)?;
        let report = crate::bidi_guard::analyze(text);
        let text = crate::bidi_guard::summary(&report);
        self.log(now, "check_bidi_text", text.clone(), true, "read-only");
        Ok(text)
    }

    /// Leap-13 planner (read-gated, audited): plan the shortest
    /// SGR transition between two parameter strings at a colour
    /// depth. Strategy and byte counts only.
    pub fn plan_sgr_transition(
        &mut self,
        from_params: &str,
        to_params: &str,
        depth: &str,
        now: i64,
    ) -> Result<String, String> {
        self.planner_gate("plan_sgr_transition", now)?;
        let depth = self.planner_try(
            "plan_sgr_transition",
            now,
            crate::color_quantize::ColorDepth::parse(depth)
                .ok_or_else(|| "unknown colour depth".to_string()),
        )?;
        let mut from = crate::sgr_state::Attrs::default();
        self.planner_try(
            "plan_sgr_transition",
            now,
            from.apply_params(from_params)
                .map_err(|e| format!("bad from_params: {e}")),
        )?;
        let mut to = crate::sgr_state::Attrs::default();
        self.planner_try(
            "plan_sgr_transition",
            now,
            to.apply_params(to_params)
                .map_err(|e| format!("bad to_params: {e}")),
        )?;
        let transition = crate::sgr_state::transition(from, to, depth);
        let text = format!(
            "sgr transition: {:?}, {} param byte(s), saved {} vs reset-rebuild at {}",
            transition.kind,
            transition.params.len(),
            transition.saved_vs_reset,
            depth.name()
        );
        self.log(now, "plan_sgr_transition", text.clone(), true, "read-only");
        Ok(text)
    }

    /// Leap-13 planner (read-gated, audited): estimate the
    /// compressed scrollback archive size for a line count.
    /// No scrollback is read or compressed.
    pub fn estimate_scrollback_archive(
        &mut self,
        lines: usize,
        avg_bytes: usize,
        now: i64,
    ) -> Result<String, String> {
        self.planner_gate("estimate_scrollback_archive", now)?;
        let stats = crate::scrollback_codec::estimate(lines, avg_bytes);
        let text = crate::scrollback_codec::summary(&stats);
        self.log(
            now,
            "estimate_scrollback_archive",
            text.clone(),
            true,
            "read-only",
        );
        Ok(text)
    }

    /// Leap-14 planner (read-gated, audited): run bytes through
    /// the VT geometry state machine (margins/origin/DECSCL).
    /// Geometry and counts only; no payload text.
    pub fn check_vt_geometry(
        &mut self,
        payload: &[u8],
        cols: usize,
        rows: usize,
        now: i64,
    ) -> Result<String, String> {
        self.planner_gate("check_vt_geometry", now)?;
        let mut geom = crate::vt_geometry::VtGeometry::new(cols, rows);
        geom.feed(payload);
        let text = crate::vt_geometry::summary(&geom);
        self.log(now, "check_vt_geometry", text.clone(), true, "read-only");
        Ok(text)
    }

    /// Leap-14 planner (read-gated, audited): segment text into
    /// font-fallback runs against the default chain. Counts
    /// only; the text never reaches summary or audit.
    pub fn check_font_runs(&mut self, text: &str, now: i64) -> Result<String, String> {
        self.planner_gate("check_font_runs", now)?;
        let chain = crate::font_fallback::default_chain();
        let report =
            crate::font_fallback::segment_runs(text, &chain, crate::width::Ambiguous::Narrow);
        let text = crate::font_fallback::summary(&report);
        self.log(now, "check_font_runs", text.clone(), true, "read-only");
        Ok(text)
    }

    /// Leap-14 planner (read-gated, audited): parse an asciicast
    /// v2 text and plan playback (seek index, frames, safety
    /// audit). Counts only; event data and input never surface.
    pub fn plan_cast_playback(
        &mut self,
        cast_text: &str,
        speed_x100: u32,
        now: i64,
    ) -> Result<String, String> {
        self.planner_gate("plan_cast_playback", now)?;
        let parsed = self.planner_try(
            "plan_cast_playback",
            now,
            crate::recording::parse_asciicast(cast_text)
                .map_err(|e| format!("bad cast: {}", e.chars().take(80).collect::<String>())),
        )?;
        let policy = crate::cast_playback::PlaybackPolicy {
            speed_x100,
            ..Default::default()
        };
        let plan = crate::cast_playback::PlaybackPlan::build(&parsed.events, policy);
        let text = format!(
            "{}; {} frame(s) at {} fps, {} skipped event(s)",
            crate::cast_playback::summary(&plan),
            plan.frames().len(),
            plan.policy().fps,
            parsed.skipped_events
        );
        self.log(now, "plan_cast_playback", text.clone(), true, "read-only");
        Ok(text)
    }

    /// Leap-15 planner (read-gated, audited): drive keyboard
    /// copy mode over supplied lines with a key string.
    /// Counts only; line/yank/search text never surfaces.
    /// Yanks are redacted inside the planner.
    pub fn check_copy_mode(
        &mut self,
        lines: &[String],
        keys: &str,
        now: i64,
    ) -> Result<String, String> {
        self.planner_gate("check_copy_mode", now)?;
        let mut mode = crate::leap15::copy_mode::CopyMode::new(lines.iter(), 24);
        mode.set_redact_yanks(true);
        let outcome = mode.feed_keys(keys);
        let text = format!(
            "{}; outcome {:?}",
            crate::leap15::copy_mode::summary(&mode),
            outcome
        );
        self.log(now, "check_copy_mode", text.clone(), true, "read-only");
        Ok(text)
    }

    /// Leap-15 planner (read-gated, audited): label a number
    /// of quick-select targets with prefix-free hints.
    /// Counts only.
    pub fn plan_hint_labels(
        &mut self,
        targets: usize,
        alphabet: &str,
        now: i64,
    ) -> Result<String, String> {
        self.planner_gate("plan_hint_labels", now)?;
        let capped = targets.min(crate::leap15::hints::MAX_TARGETS + 1);
        let targets: Vec<crate::leap15::hints::HintTarget> = (0..capped)
            .map(|i| crate::leap15::hints::HintTarget {
                row: i,
                col: 0,
                len: 1,
                kind: crate::leap15::hints::HintKind::Custom,
            })
            .collect();
        let plan = crate::leap15::hints::plan_hints(&targets, alphabet);
        let text = crate::leap15::hints::summary(&plan);
        self.log(now, "plan_hint_labels", text.clone(), true, "read-only");
        Ok(text)
    }

    /// Leap-15 planner (read-gated, audited): run the seeded
    /// VT parser fuzz-hardening audit. Counts only.
    pub fn audit_vt_fuzz(&mut self, seed: u64, cases: usize, now: i64) -> Result<String, String> {
        self.planner_gate("audit_vt_fuzz", now)?;
        let report = crate::leap15::fuzz_audit::audit(seed, cases.min(10_000));
        let text = crate::leap15::fuzz_audit::summary(&report);
        self.log(now, "audit_vt_fuzz", text.clone(), true, "read-only");
        Ok(text)
    }

    /// Leap-15 planner (read-gated, audited): run bytes
    /// through DECSCUSR/DECRQSS/status-line state. Counts
    /// only; status text never surfaces.
    pub fn check_cursor_status(&mut self, payload: &[u8], now: i64) -> Result<String, String> {
        self.planner_gate("check_cursor_status", now)?;
        let mut state = crate::leap15::cursor_status::CursorStatus::new();
        let outcomes = state.feed(payload);
        let text = format!(
            "{}; {} outcome(s)",
            crate::leap15::cursor_status::summary(&state),
            outcomes.len()
        );
        self.log(now, "check_cursor_status", text.clone(), true, "read-only");
        Ok(text)
    }

    /// Leap-16 planner (read-gated, audited): track Win32
    /// Input Mode (DECSET 9001) toggles and key-event
    /// records in supplied bytes. Counts only; typed units
    /// never surface.
    pub fn check_win32_input(&mut self, payload: &[u8], now: i64) -> Result<String, String> {
        self.planner_gate("check_win32_input", now)?;
        let mut mode = crate::leap16::win32_input::Win32Mode::new();
        let events = mode.feed(payload);
        let text = format!(
            "{}; {} event(s) decoded",
            crate::leap16::win32_input::summary(&mode),
            events.len()
        );
        self.log(now, "check_win32_input", text.clone(), true, "read-only");
        Ok(text)
    }

    /// Leap-16 planner (read-gated, audited): parse an
    /// OSC 66 text-sizing payload and plan its cell span.
    /// Counts/shape only; the sized text never surfaces.
    pub fn plan_text_sizing(&mut self, payload: &str, now: i64) -> Result<String, String> {
        self.planner_gate("plan_text_sizing", now)?;
        let mut tally = crate::leap16::text_sizing::SizingTally::new();
        let sized = self.planner_try(
            "plan_text_sizing",
            now,
            tally
                .feed(payload)
                .ok_or_else(|| "refused: invalid OSC 66 payload".to_string()),
        )?;
        let base = sized.text.chars().count().min(4096) as u32;
        let span = self.planner_try(
            "plan_text_sizing",
            now,
            crate::leap16::text_sizing::plan_span(&sized.sizing, base)
                .ok_or_else(|| "refused: span out of range".to_string()),
        )?;
        let text = format!(
            "{}; span {}x{} capped={}",
            crate::leap16::text_sizing::summary(&tally),
            span.cols,
            span.rows,
            span.capped
        );
        self.log(now, "plan_text_sizing", text.clone(), true, "read-only");
        Ok(text)
    }

    /// Leap-16 planner (read-gated, audited): run bytes
    /// through in-band-resize / colour-scheme mode tracking
    /// and decode any resize report they carry. Counts only.
    pub fn check_resize_notify(&mut self, payload: &[u8], now: i64) -> Result<String, String> {
        self.planner_gate("check_resize_notify", now)?;
        let mut modes = crate::leap16::resize_notify::NotifyModes::new();
        let _ = modes.feed(payload);
        let coalescer = crate::leap16::resize_notify::ResizeCoalescer::new(
            crate::leap16::resize_notify::DEFAULT_MIN_INTERVAL_MS,
        );
        let report = crate::leap16::resize_notify::decode_resize(payload);
        let text = format!(
            "{}; resize-report={}",
            crate::leap16::resize_notify::summary(&modes, &coalescer),
            report.is_some()
        );
        self.log(now, "check_resize_notify", text.clone(), true, "read-only");
        Ok(text)
    }

    pub fn actions(&self) -> Vec<ActionInfo> {
        let p = self.permissions;
        let read_reason = if p.can_read {
            "allowed".to_string()
        } else {
            "permission denied: agent may not read".to_string()
        };
        let output_allowed = p.can_read && p.can_read_output;
        let output_reason = if output_allowed {
            "allowed; every output read is audited".to_string()
        } else if !p.can_read {
            "permission denied: output widens read, which is not granted".to_string()
        } else {
            "permission denied: output needs its own grant".to_string()
        };
        let control_reason = if !p.can_control {
            "permission denied: agent has read-only access".to_string()
        } else if p.require_confirmation {
            "allowed with explicit confirmation".to_string()
        } else {
            "allowed".to_string()
        };
        let execute_reason = if p.can_execute {
            "allowed with explicit confirmation on every call".to_string()
        } else {
            "permission denied: execution needs its own grant".to_string()
        };
        let info = |name, description, allowed, requires_confirmation, reason: String| ActionInfo {
            name,
            description,
            allowed,
            requires_confirmation,
            reason,
        };
        vec![
            info("health", "Counts-only health summary (no titles, paths or output)", p.can_read, false, read_reason.clone()),
            info("list_profiles", "List shell profiles and install state", p.can_read, false, read_reason.clone()),
            info("list_tabs", "List tab metadata (titles/cwd need output grant)", p.can_read, false, read_reason.clone()),
            info("read_output", "Read visible screen text of a tab (audited)", output_allowed, false, output_reason.clone()),
            info("read_scrollback", "Read a bounded page of scrollback history (audited)", output_allowed, false, output_reason.clone()),
            info("search_tab", "Search a tab's scrollback and screen (audited, bounded hits)", output_allowed, false, output_reason),
            info("plan_drop_quote", "Quote dropped/pasted items for a shell dialect (planner, no insertion)", p.can_read, false, read_reason.clone()),
            info("check_env", "Validate dotenv text, redacted pairs only (planner)", p.can_read, false, read_reason.clone()),
            info("describe_graphics", "Describe a sixel/kitty payload and caps verdict (planner, no rendering)", p.can_read, false, read_reason.clone()),
            info("plan_mode_query", "Answer a DECRQM mode query against power-on state (planner)", p.can_read, false, read_reason.clone()),
            info("describe_window_op", "Classify an XTWINOPS request and default-policy verdict (planner)", p.can_read, false, read_reason.clone()),
            info("check_macro", "Validate a macro definition, content-free summary only (planner, no typing)", p.can_read, false, read_reason.clone()),
            info("plan_ssh_host", "Resolve an ssh_config alias and audit risks (planner, no connection)", p.can_read, false, read_reason.clone()),
            info("describe_mux_layout", "Verify a tmux layout string or solve a preset layout (planner)", p.can_read, false, read_reason.clone()),
            info("check_prompt_theme", "Validate a prompt theme format and preview it on a fictional context (planner)", p.can_read, false, read_reason.clone()),
            info("plan_terminfo", "Parse terminfo source and report provable features plus TERM fallback (planner)", p.can_read, false, read_reason.clone()),
            info("plan_image", "Size an image into a viewport and choose kitty/iTerm2/sixel (planner, no rendering)", p.can_read, false, read_reason.clone()),
            info("plan_remote_session", "Plan a mosh/eternal-terminal/ssh+mux session for a target (planner, no connection)", p.can_read, false, read_reason.clone()),
            info("plan_workspace_restore", "Plan a saved-session restore: spawn/defer/skip counts only (planner, no spawning)", p.can_read, false, read_reason.clone()),
            info("plan_link_open", "Plan opening a hyperlink/OSC 8 target: verdict and risk codes only (planner, nothing opens)", p.can_read, false, read_reason.clone()),
            info("quantize_color", "Quantize an RGB colour to mono/ansi16/xterm256/truecolor (planner)", p.can_read, false, read_reason.clone()),
            info("check_ime_preedit", "Validate an IME preedit snapshot, counts only (planner, no input sent)", p.can_read, false, read_reason.clone()),
            info("estimate_scrollback_index", "Estimate scrollback trigram-index cost for a line count (planner, no scrollback read)", p.can_read, false, read_reason.clone()),
            info("check_vt_stream", "Reassemble/classify a VT byte stream in chunks, counts only (planner)", p.can_read, false, read_reason.clone()),
            info("scan_redaction", "Scan text for secrets, counts only (planner)", p.can_read, false, read_reason.clone()),
            info("check_history_file", "Parse shell history file content, counts only (planner)", p.can_read, false, read_reason.clone()),
            info("check_tmux_control", "Track tmux control-mode lines, counts only (planner)", p.can_read, false, read_reason.clone()),
            info("estimate_damage", "Estimate render-damage frame plan for dirty cells (planner)", p.can_read, false, read_reason.clone()),
            info("check_bidi_text", "Analyse text for bidi-override/confusable hazards, counts only (planner)", p.can_read, false, read_reason.clone()),
            info("plan_sgr_transition", "Plan shortest SGR transition between two states, counts only (planner)", p.can_read, false, read_reason.clone()),
            info("estimate_scrollback_archive", "Estimate compressed scrollback archive size for a line count (planner, no scrollback read)", p.can_read, false, read_reason.clone()),
            info("check_vt_geometry", "Run bytes through VT margin/origin/DECSCL geometry state, counts only (planner)", p.can_read, false, read_reason.clone()),
            info("check_font_runs", "Segment text into font-fallback runs, counts only (planner)", p.can_read, false, read_reason.clone()),
            info("plan_cast_playback", "Parse asciicast v2 and plan playback/seek/frames, counts only (planner, nothing replayed)", p.can_read, false, read_reason.clone()),
            info("check_copy_mode", "Drive keyboard copy mode over supplied lines, counts only (planner)", p.can_read, false, read_reason.clone()),
            info("plan_hint_labels", "Label quick-select targets with prefix-free hints, counts only (planner)", p.can_read, false, read_reason.clone()),
            info("audit_vt_fuzz", "Run seeded VT parser fuzz-hardening audit, counts only (planner)", p.can_read, false, read_reason.clone()),
            info("check_cursor_status", "Run DECSCUSR/DECRQSS/status-line state over bytes, counts only (planner)", p.can_read, false, read_reason.clone()),
            info("check_win32_input", "Track Win32 Input Mode (9001) records over bytes, counts only (planner)", p.can_read, false, read_reason.clone()),
            info("plan_text_sizing", "Parse OSC 66 text-sizing payload and plan span, counts only (planner)", p.can_read, false, read_reason.clone()),
            info("check_resize_notify", "Track in-band resize / colour-scheme modes over bytes, counts only (planner)", p.can_read, false, read_reason),
            // requires_confirmation is only meaningful on an
            // allowed verb; a denied verb reports false.
            info("activate_tab", "Make a tab active", p.can_control, p.can_control && p.require_confirmation, control_reason.clone()),
            info("scroll_tab", "Scroll a tab's scrollback view", p.can_control, p.can_control && p.require_confirmation, control_reason.clone()),
            info("close_tab", "Close a tab (ends its shell/session)", p.can_control, p.can_control, if p.can_control { "allowed with explicit confirmation on every call".into() } else { control_reason }),
            info("open_tab", "Open a new shell tab (starts a process)", p.can_execute, p.can_execute, execute_reason.clone()),
            info("run_argv", "Run one program with an argv array on a new tab, no shell", p.can_execute, p.can_execute, execute_reason),
            info("execute_shell_string", "Run a shell command string", false, false,
                "not available to agents: shell-string execution is never offered; use run_argv with an argv array".into()),
            info("send_input", "Type text or keys into a tab", false, false,
                "not available to agents: keystroke injection into a shell is user-only".into()),
            info("change_settings", "Change terminal settings or profiles", false, false,
                "not available to agents: settings are user-only".into()),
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

    /// Gate for execution and other always-confirm verbs:
    /// confirmation is required even if the host disabled it
    /// for ordinary control.
    fn execute_gate(&mut self, action: &str, confirmed: bool, now: i64) -> Result<(), String> {
        if !self.permissions.can_execute {
            self.log(
                now,
                action,
                "refused: no execute permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not execute programs".into());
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

    fn always_confirm_gate(
        &mut self,
        action: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<(), String> {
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

    pub fn activate_tab(&mut self, index: usize, confirmed: bool, now: i64) -> Result<(), String> {
        self.gate("activate_tab", confirmed, now)?;
        if self.tabs.activate(index) {
            self.log(
                now,
                "activate_tab",
                format!("tab {index} active"),
                true,
                "activate another tab to undo",
            );
            Ok(())
        } else {
            self.log(
                now,
                "activate_tab",
                format!("no tab {index}"),
                false,
                "no state changed",
            );
            Err(format!("no tab with index {index}"))
        }
    }

    pub fn scroll_tab(
        &mut self,
        index: usize,
        lines: isize,
        confirmed: bool,
        now: i64,
    ) -> Result<(), String> {
        self.gate("scroll_tab", confirmed, now)?;
        // Clamp before the session's offset arithmetic: an
        // isize::MAX request would overflow it. Scrollback is
        // capped far below this bound.
        let lines = lines.clamp(-100_000, 100_000);
        let found = match self.tabs.iter_mut().nth(index) {
            Some(tab) => {
                tab.scroll_by(lines);
                true
            }
            None => false,
        };
        if found {
            self.log(
                now,
                "scroll_tab",
                format!("tab {index} scrolled {lines} lines"),
                true,
                "scroll back to undo",
            );
            Ok(())
        } else {
            self.log(
                now,
                "scroll_tab",
                format!("no tab {index}"),
                false,
                "no state changed",
            );
            Err(format!("no tab with index {index}"))
        }
    }

    /// Close a tab, ending its shell/session. Always confirms.
    pub fn close_tab(&mut self, index: usize, confirmed: bool, now: i64) -> Result<(), String> {
        self.always_confirm_gate("close_tab", confirmed, now)?;
        match self.tabs.close(index) {
            Some(tab) => {
                let label = tab.kind.label();
                drop(tab);
                self.log(
                    now,
                    "close_tab",
                    format!("closed {label} tab {index}"),
                    true,
                    "the session has ended; open a new tab to replace it",
                );
                Ok(())
            }
            None => {
                self.log(
                    now,
                    "close_tab",
                    format!("no tab {index}"),
                    false,
                    "no state changed",
                );
                Err(format!("no tab with index {index}"))
            }
        }
    }

    /// Open a new interactive shell tab. Starting a process is
    /// execution: needs `can_execute` and confirmation. A
    /// profile that is not installed still opens a tab that
    /// explains that (never a silent shell substitution); the
    /// returned flag says whether the shell actually started.
    pub fn open_tab(
        &mut self,
        kind: ProfileKind,
        cwd: Option<&Path>,
        confirmed: bool,
        now: i64,
    ) -> Result<(usize, bool), String> {
        self.execute_gate("open_tab", confirmed, now)?;
        self.tab_cap_gate("open_tab", now)?;
        let cwd = match cwd {
            Some(dir) if dir.is_dir() => dir.to_path_buf(),
            Some(dir) => {
                self.log(
                    now,
                    "open_tab",
                    "refused: working directory is not a directory".into(),
                    false,
                    "no state changed",
                );
                return Err(format!(
                    "not a directory: {}",
                    sanitize_text(&dir.display().to_string(), 512)
                ));
            }
            None => std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
        };
        let resolved = resolve_current(kind);
        let tab = TabSession::spawn(kind, resolved, &cwd, DEFAULT_COLS, DEFAULT_ROWS);
        // Started means a live PTY, not merely a resolved
        // profile: an exec failure in the child used to be
        // reported as an installed, running shell.
        let started = !tab.exited;
        let index = self.tabs.push(tab);
        self.log(
            now,
            "open_tab",
            format!("opened {} tab {index} (started={started})", kind.label()),
            true,
            "close the tab to undo",
        );
        Ok((index, started))
    }

    /// Run one program directly (argv array, no shell) on a new
    /// PTY tab. Needs `can_execute` and explicit confirmation
    /// of the exact argv on every call. Shells, interpreters
    /// and exec-wrappers are refused as `program`; argument
    /// values are never written to the audit.
    pub fn run_argv(
        &mut self,
        program: &str,
        args: &[String],
        cwd: Option<&Path>,
        confirmed: bool,
        now: i64,
    ) -> Result<usize, String> {
        self.execute_gate("run_argv", confirmed, now)?;
        self.tab_cap_gate("run_argv", now)?;
        if let Err(e) = validate_argv(program, args) {
            self.log(
                now,
                "run_argv",
                format!("refused argv for {}: {e}", program_basename(program)),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let cwd = match cwd {
            Some(dir) if dir.is_dir() => dir.to_path_buf(),
            Some(dir) => {
                self.log(
                    now,
                    "run_argv",
                    "refused: working directory is not a directory".into(),
                    false,
                    "no state changed",
                );
                return Err(format!(
                    "not a directory: {}",
                    sanitize_text(&dir.display().to_string(), 512)
                ));
            }
            None => std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
        };
        let Some(spawn_program) = resolve_program(program) else {
            self.log(
                now,
                "run_argv",
                format!(
                    "program not found or not executable: {}",
                    program_basename(program)
                ),
                false,
                "no state changed",
            );
            return Err(format!(
                "program not found or not executable: {}",
                program_basename(program)
            ));
        };
        // Re-validate the resolved path: a symlink named
        // `helper` pointing at a shell passes the name check
        // above and canonicalises to the shell here. The
        // denylist must judge what will actually spawn.
        if let Err(e) = validate_argv(&spawn_program, args) {
            self.log(
                now,
                "run_argv",
                format!(
                    "refused resolved program {}: {e}",
                    program_basename(&spawn_program)
                ),
                false,
                "no state changed",
            );
            return Err(e);
        }
        // An extensionless shebang script is a shell/
        // interpreter string in a file whatever its name:
        // the kernel runs the interpreter in the #! line
        // (proof25). Judge the resolved file's magic, not
        // only its name.
        if has_shebang(&spawn_program) {
            let e = format!(
                "refusing to run {}: script files are not agent-runnable",
                program_basename(&spawn_program)
            );
            self.log(
                now,
                "run_argv",
                format!(
                    "refused resolved program {}: {e}",
                    program_basename(&spawn_program)
                ),
                false,
                "no state changed",
            );
            return Err(e);
        }
        // The session kind is only the tab's profile label; the
        // spawned program is exactly the resolved `program`
        // plus `args`. On Unix a bare name is pinned to the
        // PATH entry checked here, so a later PATH change (or
        // a same-named file appearing in a PATH directory)
        // cannot substitute a different program at spawn.
        let kind = ProfileKind::default_for(Os::current());
        let profile = ResolvedProfile {
            kind,
            program: spawn_program,
            args: args.to_vec(),
        };
        let tab = TabSession::spawn(kind, Some(profile), &cwd, DEFAULT_COLS, DEFAULT_ROWS);
        if tab.exited {
            // Exec failed in the child (invalid image, vanished
            // cwd): reporting a run and leaving a dead tab
            // behind is false-ready. No tab, honest error.
            self.log(
                now,
                "run_argv",
                format!("program failed to start: {}", program_basename(program)),
                false,
                "no state changed",
            );
            return Err(format!(
                "program failed to start: {}",
                program_basename(program)
            ));
        }
        let index = self.tabs.push(tab);
        self.log(
            now,
            "run_argv",
            format!(
                "ran {} with {} args on tab {index}",
                program_basename(program),
                args.len()
            ),
            true,
            "close the tab to stop it; effects of the program itself are not undoable here",
        );
        Ok(index)
    }

    /// Honest stub: shell-string execution is never offered.
    /// Audited like every other attempt.
    pub fn execute_shell_string(&mut self, _command: &str, now: i64) -> Result<(), String> {
        self.log(
            now,
            "execute_shell_string",
            "refused: shell-string execution is not available to agents".into(),
            false,
            "no state changed",
        );
        Err("not available to agents: use run_argv with an argv array".into())
    }

    /// Honest stub: keystroke injection is user-only.
    pub fn send_input(&mut self, index: usize, _text: &str, now: i64) -> Result<(), String> {
        self.log(
            now,
            "send_input",
            format!("refused input to tab {index}: keystroke injection is user-only"),
            false,
            "no state changed",
        );
        Err("not available to agents: typing into a shell is user-only".into())
    }
}

fn program_basename(program: &str) -> String {
    let base = program.rsplit(['/', '\\']).next().unwrap_or(program);
    if base.is_empty() {
        "(empty)".into()
    } else {
        // Audit-bound: a hostile basename must not inject
        // control characters (log/escape spoofing) or bloat
        // the entry.
        sanitize_text(base, 128)
    }
}

/// Strip control characters (tab kept) to spaces and cap at
/// `max_chars` characters. Applied to every string the facade
/// returns that a shell or program could have influenced:
/// titles, cwd, profile paths and screen/scrollback text.
fn sanitize_text(text: &str, max_chars: usize) -> String {
    // Shell output is untrusted: controls become spaces and
    // bidi/zero-width format characters are dropped, so a
    // title or screen line cannot spoof the host's rendering
    // or logs (same set as tabs::sanitize_tab_title).
    text.chars()
        .filter(|c| !crate::proof3::is_spoof_format(*c))
        .take(max_chars)
        .map(|c| if c.is_control() && c != '\t' { ' ' } else { c })
        .collect()
}

/// Resolve `program` to the path that will actually spawn.
/// Unix: a bare name is pinned to the first executable PATH
/// entry; a path must be an executable file. Other platforms
/// keep the existence check and spawn the name as given (the
/// OS search order there is a documented limit).
fn resolve_program(program: &str) -> Option<String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let executable = |path: &Path| {
            std::fs::metadata(path)
                .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
                .unwrap_or(false)
        };
        if program.contains('/') {
            // Canonicalise the checked path and spawn exactly
            // that: a relative `./helper` checked in the
            // process cwd would otherwise execute the tab
            // cwd's `./helper`, a different program than the
            // one validated (proof round 9).
            let path = Path::new(program);
            if !executable(path) {
                return None;
            }
            return std::fs::canonicalize(path)
                .ok()
                .map(|p| p.display().to_string());
        }
        let paths = std::env::var_os("PATH")?;
        std::env::split_paths(&paths)
            // Relative/empty PATH entries resolve against a
            // cwd that differs between check and spawn; the
            // profile resolver already skips them.
            .filter(|dir| dir.is_absolute())
            .map(|dir| dir.join(program))
            .find(|candidate| executable(candidate))
            .and_then(|candidate| std::fs::canonicalize(candidate).ok())
            .map(|candidate| candidate.display().to_string())
    }
    #[cfg(not(unix))]
    {
        crate::profiles::program_exists(program).then(|| program.to_string())
    }
}

/// Programs that would turn an argv array back into a shell or
/// code string, or wrap another program. Defence in depth
/// only; see module docs.
const REFUSED_PROGRAMS: &[&str] = &[
    // shells
    "sh",
    "ash",
    "bash",
    "zsh",
    "fish",
    "dash",
    "ksh",
    "csh",
    "tcsh",
    "pwsh",
    "powershell",
    "cmd",
    "command",
    "wsl",
    "busybox",
    "toybox",
    "nu",
    "elvish",
    "xonsh",
    "osh",
    "yash",
    "ion",
    "murex",
    "screen",
    "tmux",
    "script",
    "ssh",
    "mosh",
    // interpreters with code-string flags
    "python",
    "python3",
    "perl",
    "ruby",
    "node",
    "deno",
    "php",
    "lua",
    "osascript",
    "cscript",
    "wscript",
    "mshta",
    "rundll32",
    "regsvr32",
    "awk",
    "gawk",
    "mawk",
    "pythonw",
    "py",
    "tclsh",
    "wish",
    "expect",
    "guile",
    "racket",
    "sbcl",
    "clisp",
    "julia",
    "rscript",
    "octave",
    "escript",
    "elixir",
    "raku",
    "rakudo",
    "groovy",
    "scala",
    "dotnet",
    "mono",
    "wine",
    // exec wrappers
    "env",
    "sudo",
    "doas",
    "runuser",
    "su",
    "xargs",
    "timeout",
    "nohup",
    "setsid",
    "nice",
    "ionice",
    "stdbuf",
    "chroot",
    "nsenter",
    "unshare",
    "find",
    "parallel",
    "watch",
    "flock",
    "taskset",
    "chrt",
    "prlimit",
    "systemd-run",
    // Exec-capable wrappers missing from the list
    // (proof24): each runs the next argv as a command.
    "pkexec",
    "time",
    "setpriv",
    "capsh",
    "direnv",
    "rustup",
    "ssh-agent",
    "dbus-launch",
    "gjs",
    "batch",
    "dbus-run-session",
    "flatpak",
    "snap",
    "docker",
    "podman",
    "at",
    "socat",
    "ncat",
    "nc",
    // shell-equivalents: text tools with exec/system escapes,
    // editors/pagers with shell escapes, VCS (hooks, pager,
    // external diff), fetchers, package runners and database
    // shells — each turns an argv array back into arbitrary
    // commands or code (proof round 7)
    "sed",
    "nawk",
    "vi",
    "vim",
    "nvim",
    "emacs",
    "nano",
    "ed",
    "ex",
    "less",
    "more",
    "man",
    "git",
    "hg",
    "svn",
    "curl",
    "wget",
    "npx",
    "bunx",
    "pipx",
    "uvx",
    "sqlite3",
    "psql",
    "mysql",
    "mariadb",
    "redis-cli",
    "mongosh",
    "gdb",
    "lldb",
    "make",
    "tar",
    // More shell-equivalents (proof round 9): interpreters
    // and launchers under other names, exec-capable tools,
    // and openers that dispatch to arbitrary handlers.
    "pypy",
    "pypy3",
    "r",
    "go",
    "npm",
    "yarn",
    "pnpm",
    "bun",
    "rg",
    "scp",
    "sftp",
    "xdg-open",
    "open",
    "start",
    "openssl",
    "aria2c",
    "nmap",
    "ansible",
    "terraform",
    "kubectl",
    "helm",
    // More exec wrappers / code runners (proof 13):
    // build tools run build scripts, java runs jars,
    // sandbox/tracer wrappers exec their argument, rsync
    // has --rsync-path/-e, ghostscript is an interpreter,
    // sshpass/telnet hand a session to a remote shell.
    "cargo",
    "java",
    "bwrap",
    "firejail",
    "proot",
    "strace",
    "ltrace",
    "valgrind",
    "rsync",
    "gs",
    "ghostscript",
    "sshpass",
    "telnet",
    "ftp",
    // Terminal emulators (exec via -e), the dynamic loader,
    // compilers (wrapper/specs exec), emulators, schedulers
    // and service managers, archive tools with overwrite /
    // command hooks, and D-Bus callers (proof 14).
    "xterm",
    "alacritty",
    "kitty",
    "wezterm",
    "gnome-terminal",
    "konsole",
    "foot",
    "st",
    "ld.so",
    "ld-linux",
    "gcc",
    "g++",
    "cc",
    "clang",
    "clang++",
    "rustc",
    "qemu-x86_64",
    "qemu-aarch64",
    "crontab",
    "systemctl",
    "service",
    "launchctl",
    "msiexec",
    "certutil",
    "bitsadmin",
    "schtasks",
    "reg",
    "dbus-send",
    "gdbus",
    "qdbus",
    "zip",
    "unzip",
    "7z",
    "7za",
    "gdbserver",
    "javac",
    "kotlin",
    "swift",
    // Direct destructive primitives (proof 16): the list
    // already refused archive tools for overwrite, yet
    // `dd of=/dev/sda` and `rm -rf …` were agent-runnable.
    // Name-level refusal is blunt (a confirmed `cp` to a
    // new file is legitimate) but consistent with the
    // rest of this denylist; arg-aware filtering
    // (`dd of=`, `mv -t`) is bypassable. The audit trail
    // records only basename + arg count, so a destructive
    // target would also be unrecoverable after the fact.
    "rm",
    "rmdir",
    "cp",
    "mv",
    "dd",
    "chmod",
    "chown",
    "chgrp",
    "kill",
    "killall",
    "pkill",
    "shred",
    "truncate",
    "ln",
    "install",
    "tee",
    "mkfs",
    "mke2fs",
    "fdisk",
    "sfdisk",
    "parted",
    "wipefs",
    "blkdiscard",
    "mount",
    "umount",
    "reboot",
    "shutdown",
    "poweroff",
    "halt",
    "passwd",
    "useradd",
    "usermod",
    "userdel",
    "setcap",
    "chattr",
    // Windows destructive builtins/tools.
    "del",
    "erase",
    "copy",
    "move",
    "ren",
    "rd",
    "format",
    "diskpart",
    "takeown",
    "icacls",
    "attrib",
    "robocopy",
    "xcopy",
    "taskkill",
    "bcdedit",
    "vssadmin",
    // Multicall binary: `coreutils rm …` is every tool
    // above under one name.
    "coreutils",
    // Build/package tools run build scripts and install
    // hooks; editors/openers dispatch to arbitrary
    // handlers; fd/entr exec per file/event (proof16
    // supplement, cf. refused make/cargo/find/vim).
    "cmake",
    "ninja",
    "meson",
    "bazel",
    "gradle",
    "mvn",
    "ant",
    "sbt",
    "just",
    "entr",
    "fd",
    "apt",
    "apt-get",
    "dpkg",
    "pip",
    "pip3",
    "gem",
    "brew",
    "emacsclient",
    "vimdiff",
    "code",
    "codium",
    "gio",
    "explorer",
    "kde-open",
    "wmic",
    "forfiles",
    "javaw",
    "kotlinc",
    "gosh",
    "chezscheme",
    // Remaining write/delete primitives, runners,
    // interpreters, editors, archivers and exec-hook tools
    // (proof 17): `unlink` is `rm` by another name,
    // `sort -o`/`sponge` overwrite in place, `patch` writes
    // arbitrary files, compressors delete their inputs,
    // input-injection tools type/click, `uv run`/`bundle
    // exec`/`pacman -S`/`tcc -run` execute, and
    // `yt-dlp --exec`/`pandoc --filter`/ImageMagick
    // delegates run commands from flags.
    "unlink",
    "mkdir",
    "touch",
    "mknod",
    "mkfifo",
    "patch",
    "sponge",
    "split",
    "csplit",
    "rename",
    "fallocate",
    "strip",
    "patchelf",
    "setfacl",
    "setfattr",
    "mkswap",
    "losetup",
    "cryptsetup",
    "sort",
    "uniq",
    "diskutil",
    "hdiutil",
    "installer",
    "defaults",
    "plutil",
    "shortcuts",
    "automator",
    "wt",
    "mintty",
    "msbuild",
    "psexec",
    "xdotool",
    "ydotool",
    "wtype",
    "cliclick",
    "uv",
    "poetry",
    "pdm",
    "hatch",
    "conda",
    "mamba",
    "bundle",
    "composer",
    "rake",
    "invoke",
    "doit",
    "task",
    "mage",
    "scons",
    "waf",
    "autoconf",
    "dnf",
    "yum",
    "pacman",
    "zypper",
    "apk",
    "nix",
    "nix-shell",
    "winget",
    "choco",
    "scoop",
    "rpm",
    "luajit",
    "tcc",
    "zig",
    "runghc",
    "ghci",
    "ocaml",
    "erl",
    "crystal",
    "nim",
    "ipython",
    "jupyter",
    "ts-node",
    "tsx",
    "duckdb",
    "micropython",
    "wasmtime",
    "wasmer",
    "js",
    "qjs",
    "clj",
    "bb",
    "dart",
    "flutter",
    "mix",
    "iex",
    "gleam",
    "dune",
    "cabal",
    "stack",
    "buck2",
    "pico",
    "micro",
    "hx",
    "kak",
    "jed",
    "most",
    "bat",
    "bsdtar",
    "cpio",
    "unrar",
    "rar",
    "gzip",
    "gunzip",
    "xz",
    "zstd",
    "bzip2",
    "lz4",
    "yt-dlp",
    "ffmpeg",
    "magick",
    "convert",
    "pandoc",
    "exiftool",
    "gpg",
    "autossh",
    "plink",
    "rsh",
    "lftp",
    "wget2",
    "fossil",
    "cvs",
    "jj",
    "sl",
    "libreoffice",
    "soffice",
    "inkscape",
    // g-prefixed GNU coreutils spellings of refused tools,
    // clipboard readers/writers, credential-store CLIs and
    // m4 (syscmd exec) (proof 18).
    "grm",
    "gcp",
    "gmv",
    "gchmod",
    "gchown",
    "gdd",
    "ginstall",
    "gln",
    "gmkdir",
    "grmdir",
    "gshred",
    "gtee",
    "gtruncate",
    "gsed",
    "gawk",
    "pbpaste",
    "pbcopy",
    "xclip",
    "xsel",
    "wl-paste",
    "wl-copy",
    "clip",
    "security",
    "secret-tool",
    "gh",
    "pass",
    "gopass",
    "op",
    "bw",
    "vault",
    "m4",
];

/// Extensions that are scripts, not programs: running one is
/// running a shell/interpreter string from a file.
const REFUSED_EXTENSIONS: &[&str] = &[
    "bat", "cmd", "ps1", "psm1", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta", "sh", "bash",
    "zsh", "fish", "py", "pyw", "pl", "rb", "php", "lua", "tcl", "awk", "command", "mjs", "cjs",
    "jar", "desktop", "appimage", "workflow", "scpt", "pyz", "lnk", "url", "reg", "msi", "deb",
    "rpm", "pkg", "dmg", "iso", "wasm",
];

/// True when the resolved file starts with a `#!` line:
/// executing it runs the named interpreter on the file's
/// text, which is the script execution the denylist
/// refuses by extension (proof25).
fn has_shebang(path: &str) -> bool {
    use std::io::Read;
    let mut magic = [0u8; 2];
    std::fs::File::open(path)
        .and_then(|mut f| f.read_exact(&mut magic))
        .is_ok_and(|()| &magic == b"#!")
}

fn validate_argv(program: &str, args: &[String]) -> Result<(), String> {
    // Caps first: content scans below must be bounded work,
    // not proportional to a hostile argv (proof 14).
    if args.len() > MAX_ARGS {
        return Err(format!("too many args (max {MAX_ARGS})"));
    }
    if program.len() > MAX_ARG_BYTES || args.iter().any(|a| a.len() > MAX_ARG_BYTES) {
        return Err(format!("program/arg too long (max {MAX_ARG_BYTES} bytes)"));
    }
    if program.trim().is_empty() {
        return Err("program is empty".into());
    }
    if program.trim() != program {
        return Err("program must not have leading/trailing whitespace".into());
    }
    if program
        .chars()
        .any(|c| c.is_control() || crate::proof3::is_spoof_format(c))
    {
        return Err("program must not contain control characters".into());
    }
    if args.iter().any(|a| a.contains('\0')) {
        return Err("args must not contain NUL".into());
    }
    // Args are shown in the confirmation the user approves:
    // control/spoof-format characters there can make the
    // displayed argv differ from the executed one, exactly
    // as in the program name (proof round 9). Tab is the one
    // control with an honest rendering.
    if args.iter().any(|a| {
        a.chars()
            .any(|c| (c.is_control() && c != '\t') || crate::proof3::is_spoof_format(c))
    }) {
        return Err("args must not contain control or spoof-format characters".into());
    }
    // The Windows ConPTY spawn builds a quoted command line;
    // refuse quotes rather than risk argument splitting there.
    #[cfg(windows)]
    if program.contains('"') || args.iter().any(|a| a.contains('"')) {
        return Err("program and args must not contain double quotes on Windows".into());
    }
    if args.iter().map(|a| a.len()).sum::<usize>() > MAX_TOTAL_ARG_BYTES {
        return Err(format!(
            "args too long in total (max {MAX_TOTAL_ARG_BYTES} bytes)"
        ));
    }
    // Windows strips trailing dots/spaces from a program name,
    // and `.com`/`.scr`/`.pif` are executables like `.exe`:
    // normalise all of that away before the denylist check so
    // `cmd.com`, `bash.` and `bash ` cannot slip past it.
    // The check runs on the *full* basename, not the
    // audit-truncated one: a 200-char `….sh` name used to
    // lose its extension to the 128-char audit cap and slip
    // past the script refusal (proof round 7). Messages keep
    // the sanitised, capped form.
    let shown = program_basename(program);
    let base = program
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(program)
        .trim_end_matches(['.', ' '])
        .to_ascii_lowercase();
    // A colon in the basename is a Windows alternate-data-
    // stream spelling (`bash:evil`); no legitimate program
    // name carries one.
    if base.contains(':') {
        return Err(format!(
            "refusing to run {shown}: alternate-data-stream program names are not agent-runnable"
        ));
    }
    // Strip executable suffixes repeatedly, checking the
    // script-extension refusal at every layer: `evil.sh.exe`
    // is a script wearing an executable suffix, and
    // `tool.pyw` is a script outright.
    let mut stem = base.as_str();
    loop {
        if let Some((_, ext)) = stem.rsplit_once('.') {
            if REFUSED_EXTENSIONS.contains(&ext) {
                return Err(format!(
                    "refusing to run {shown}: script files are not agent-runnable"
                ));
            }
        }
        let stripped = stem
            .strip_suffix(".exe")
            .or_else(|| stem.strip_suffix(".com"))
            .or_else(|| stem.strip_suffix(".scr"))
            .or_else(|| stem.strip_suffix(".pif"))
            .unwrap_or(stem)
            .trim_end_matches(['.', ' ']);
        // Versioned interpreters count as the stem:
        // python3.12, python-3.12, ruby-3.2, node-18.
        let unversioned = stripped
            .trim_end_matches(|c: char| c.is_ascii_digit() || c == '.')
            .trim_end_matches('-')
            .trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
        if unversioned == stem {
            break;
        }
        stem = unversioned;
    }
    if REFUSED_PROGRAMS.contains(&stem)
        || REFUSED_PROGRAMS.contains(&base.as_str())
        || base.starts_with("ld-linux")
        || base.starts_with("ld.so")
        // musl/other dynamic loaders execute their argv
        // program just like ld-linux (proof23).
        || (base.starts_with("ld-") && base.contains(".so"))
        || (base.starts_with("ld") && base.contains(".so."))
        || base.starts_with("qemu-")
        // `mkfs.ext4` does not reduce to `mkfs` under the
        // stem loop; `git-lfs`/`docker-compose` are the
        // refused tool under a subcommand name; triplet-
        // prefixed compilers (`x86_64-linux-gnu-gcc`) are
        // the refused compiler (proof 16).
        || base.starts_with("mkfs")
        || base.starts_with("git-")
        || base.starts_with("docker-")
        || ["-gcc", "-g++", "-cc", "-clang", "-clang++"]
            .iter()
            .any(|suffix| base.ends_with(suffix) || stem.ends_with(suffix))
        // Windows 8.3 short names (`POWERS~1.EXE`) resolve
        // to the long program; no legitimate program name
        // needs a `~<digit>` stem (proof16 supplement).
        || base
            .as_bytes()
            .windows(2)
            .any(|w| w[0] == b'~' && w[1].is_ascii_digit())
    {
        return Err(format!(
            "refusing to run {shown}: shells, interpreters, exec-wrappers and destructive tools are not agent-runnable"
        ));
    }
    // Escape-interpreting argv forms reintroduce the
    // control sequences the arg check kept out: `echo -e`
    // and `printf` formats turn a backslash escape in an
    // otherwise clean arg into an OSC 52 clipboard write
    // in the tab (proof 18).
    // \U (8-digit unicode) and \E are ESC spellings too,
    // GNU-prefixed gecho/gprintf are the same programs, and
    // stat --printf interprets backslash escapes in its
    // format argument (proof 20; verified against GNU
    // coreutils). Strengthening only: no benign-escape or
    // gh/pass exceptions are introduced.
    let has_escape = |arg: &str| {
        let bytes = arg.as_bytes();
        bytes.windows(2).any(|w| {
            w[0] == b'\\' && (matches!(w[1], b'e' | b'E' | b'a' | b'x' | b'u' | b'U' | b'0'..=b'7'))
        })
    };
    let echo_like = matches!(stem, "echo" | "gecho");
    let printf_like = matches!(stem, "printf" | "gprintf");
    let stat_like = matches!(stem, "stat" | "gstat");
    let escape_argv = if echo_like {
        args.iter().any(|a| {
            a.starts_with('-')
                && !a.starts_with("--")
                && a[1..].chars().all(|c| c.is_ascii_alphabetic())
                && a[1..].contains('e')
        }) && args.iter().any(|a| has_escape(a))
    } else if printf_like {
        args.iter().any(|a| has_escape(a))
    } else if stat_like {
        args.iter().enumerate().any(|(i, a)| {
            a.strip_prefix("--printf=")
                .is_some_and(|fmt| has_escape(fmt))
                || (a == "--printf" && args.get(i + 1).is_some_and(|fmt| has_escape(fmt)))
        })
    } else {
        false
    };
    if escape_argv {
        return Err(format!(
            "refusing to run {shown}: escape-interpreting arguments can emit terminal control sequences"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn missing_profile_tab() -> TabSet<TabSession> {
        // `None` resolved profile: a tab that explains the shell
        // is not installed. No process is spawned in tests.
        let mut tabs = TabSet::new();
        tabs.push(TabSession::spawn(
            ProfileKind::Bash,
            None,
            Path::new("."),
            DEFAULT_COLS,
            DEFAULT_ROWS,
        ));
        tabs
    }

    #[test]
    fn default_grant_is_read_only_metadata() {
        let mut api = AgentApi::new(missing_profile_tab(), AgentPermissions::default());
        let now = 1_700_000_100;
        let tabs = api.list_tabs().unwrap();
        assert_eq!(tabs.len(), 1);
        assert!(tabs[0].title.is_empty() && tabs[0].cwd.is_empty());
        assert_eq!(api.list_profiles().unwrap().len(), 2);
        assert!(api.read_output(0, 10, now).is_err());
        assert!(api.activate_tab(0, true, now).is_err());
        assert!(api.close_tab(0, true, now).is_err());
        assert!(api.open_tab(ProfileKind::Bash, None, true, now).is_err());
        assert!(api
            .run_argv("echo", &["hi".into()], None, true, now)
            .is_err());
        assert_eq!(api.audit().len(), 5);
        assert!(api.audit().iter().all(|e| !e.ok));
    }

    #[test]
    fn output_read_audited_without_text_in_detail() {
        let perms = AgentPermissions {
            can_read_output: true,
            ..Default::default()
        };
        let mut api = AgentApi::new(missing_profile_tab(), perms);
        let now = 1_700_000_100;
        let lines = api.read_output(0, 10, now).unwrap();
        assert!(lines.iter().any(|l| l.contains("not installed")));
        assert_eq!(api.audit().len(), 1);
        assert!(api.audit()[0].ok);
        assert!(!api.audit()[0].detail.contains("not installed"));
        assert!(api.read_output(9, 10, now).is_err());
    }

    #[test]
    fn execute_needs_grant_and_confirmation_every_time() {
        // Even with confirmation disabled for ordinary control,
        // execution and tab close still demand it.
        let perms = AgentPermissions {
            can_control: true,
            can_execute: true,
            require_confirmation: false,
            ..Default::default()
        };
        let mut api = AgentApi::new(missing_profile_tab(), perms);
        let now = 1_700_000_100;
        assert!(api.run_argv("echo", &[], None, false, now).is_err());
        assert!(api.open_tab(ProfileKind::Bash, None, false, now).is_err());
        assert!(api.close_tab(0, false, now).is_err());
        api.activate_tab(0, false, now).unwrap();
        api.close_tab(0, true, now).unwrap();
        assert!(api.list_tabs().unwrap().is_empty());
    }

    #[test]
    fn shell_strings_and_wrappers_refused() {
        let perms = AgentPermissions {
            can_execute: true,
            ..Default::default()
        };
        let mut api = AgentApi::empty(perms);
        let now = 1_700_000_100;
        for (prog, args) in [
            ("bash", vec!["-c".to_string(), "id".to_string()]),
            ("/bin/sh", vec!["-c".to_string(), "id".to_string()]),
            (
                "powershell.exe",
                vec!["-Command".to_string(), "id".to_string()],
            ),
            ("python3.12", vec!["-c".to_string(), "print(1)".to_string()]),
            ("env", vec!["bash".to_string()]),
            ("sudo", vec!["id".to_string()]),
            ("", vec![]),
            ("echo", vec!["a\0b".to_string()]),
        ] {
            assert!(
                api.run_argv(prog, &args, None, true, now).is_err(),
                "{prog}"
            );
        }
        assert!(api.execute_shell_string("rm -rf /", now).is_err());
        assert!(api.send_input(0, "id\n", now).is_err());
        // Audit never carries the refused command text.
        assert!(api.audit().iter().all(|e| !e.detail.contains("rm -rf")));
        assert!(api.list_tabs().unwrap().is_empty());
    }

    #[test]
    fn run_argv_spawns_directly_and_audits_counts_only() {
        let perms = AgentPermissions {
            can_execute: true,
            ..Default::default()
        };
        let mut api = AgentApi::empty(perms);
        let now = 1_700_000_100;
        // The test binary itself with --list: a real argv spawn
        // that exits on its own, on every platform.
        let exe = std::env::current_exe().unwrap();
        let secret = "secret-token-xyz";
        let index = api
            .run_argv(
                exe.to_str().unwrap(),
                &["--list".into(), secret.into()],
                None,
                true,
                now,
            )
            .unwrap();
        assert_eq!(index, 0);
        assert_eq!(api.list_tabs().unwrap().len(), 1);
        let entry = api.audit().last().unwrap();
        assert!(entry.ok && entry.detail.contains("2 args"));
        assert!(!entry.detail.contains(secret));
        // Unknown program is refused before spawning a tab.
        assert!(api
            .run_argv("crabby-no-such-program-xyz", &[], None, true, now)
            .is_err());
        assert_eq!(api.list_tabs().unwrap().len(), 1);
    }

    #[test]
    fn actions_catalog_marks_unavailable_verbs() {
        let api = AgentApi::empty(AgentPermissions::default());
        let actions = api.actions();
        let find = |name: &str| actions.iter().find(|a| a.name == name).unwrap();
        assert!(find("list_tabs").allowed);
        assert!(!find("read_output").allowed);
        // Denied verbs report requires_confirmation=false; the
        // confirmation requirement is meaningful only when
        // the verb is allowed.
        assert!(!find("run_argv").allowed && !find("run_argv").requires_confirmation);
        assert!(!find("activate_tab").requires_confirmation);
        assert!(!find("execute_shell_string").allowed);
        assert!(!find("send_input").allowed);
    }

    #[test]
    fn leap7_planners_are_read_gated_and_redacted() {
        let now = 1_700_000_100;
        let mut api = AgentApi::empty(AgentPermissions::default());
        let plan = api
            .plan_drop_quote("bash", &["/tmp/a b.txt", "bad\nname"], now)
            .unwrap();
        assert_eq!(plan.items.len(), 1);
        assert_eq!(plan.refused.len(), 1);
        assert!(api.plan_drop_quote("tcsh", &["x"], now).is_err());

        let (pairs, errors) = api
            .check_env("EDITOR=vim\nAPI_KEY=supersecretvalue\nBAD LINE\n", now)
            .unwrap();
        assert_eq!(errors.len(), 1);
        assert!(pairs.iter().any(|(k, v)| k == "EDITOR" && v == "vim"));
        assert!(pairs.iter().all(|(_, v)| !v.contains("supersecretvalue")));

        let desc = api
            .describe_graphics(b"Ga=T,s=1,v=1,i=7;AAAAAA==", now)
            .unwrap();
        assert!(desc.contains("kitty"), "{desc}");
        assert!(api.describe_graphics(b"q\"1;1;60000;60000~", now).is_err());
        // Audit carries counts, never caller content.
        assert!(api
            .audit()
            .iter()
            .all(|e| !e.detail.contains("supersecret") && !e.detail.contains("/tmp")));

        let mut denied = AgentApi::empty(AgentPermissions {
            can_read: false,
            ..Default::default()
        });
        assert!(denied.plan_drop_quote("bash", &["x"], now).is_err());
        assert!(denied.check_env("A=1", now).is_err());
        assert!(denied.describe_graphics(b"q~~", now).is_err());
        let actions = api.actions();
        for name in ["plan_drop_quote", "check_env", "describe_graphics"] {
            assert!(actions.iter().find(|a| a.name == name).unwrap().allowed);
        }
    }

    #[test]
    fn leap8_planners_are_read_gated_and_redacted() {
        let now = 1_700_000_200;
        let mut api = AgentApi::empty(AgentPermissions::default());
        let modes = api.plan_mode_query("\u{1b}[?2026;2004$p", now).unwrap();
        assert!(modes.contains("synchronized output: reset"), "{modes}");
        assert!(modes.contains("bracketed paste: reset"), "{modes}");
        assert!(api.plan_mode_query("not a query", now).is_err());

        let resize = api.describe_window_op("\u{1b}[8;40;120t", now).unwrap();
        assert!(resize.contains("denied"), "{resize}");
        let report = api.describe_window_op("\u{1b}[18t", now).unwrap();
        assert!(report.contains("reply"), "{report}");
        let title = api.describe_window_op("\u{1b}[21t", now).unwrap();
        assert!(title.contains("denied"), "{title}");

        let macro_summary = api
            .check_macro(
                "rebuild on Ctrl+Alt+B: text \"cargo build\"; key Enter",
                now,
            )
            .unwrap();
        assert!(macro_summary.contains("rebuild"), "{macro_summary}");
        assert!(macro_summary.contains("submits"), "{macro_summary}");
        assert!(!macro_summary.contains("cargo"), "{macro_summary}");
        // Secret-bearing macro text is refused and never echoed.
        let refused = api.check_macro("leak: text \"export API_KEY=hunter2\"", now);
        assert!(refused.is_err());
        assert!(!format!("{refused:?}").contains("hunter2"));
        assert!(api
            .audit()
            .iter()
            .all(|e| !e.detail.contains("hunter2") && !e.detail.contains("cargo")));

        let mut denied = AgentApi::empty(AgentPermissions {
            can_read: false,
            ..Default::default()
        });
        assert!(denied.plan_mode_query("\u{1b}[?7$p", now).is_err());
        assert!(denied.describe_window_op("\u{1b}[18t", now).is_err());
        assert!(denied.check_macro("m: text \"x\"", now).is_err());
        let actions = api.actions();
        for name in ["plan_mode_query", "describe_window_op", "check_macro"] {
            assert!(
                actions.iter().find(|a| a.name == name).unwrap().allowed,
                "{name}"
            );
        }
    }

    #[test]
    fn leap9_planners_are_read_gated_and_redacted() {
        let now = 1_700_000_200;
        let mut api = AgentApi::empty(AgentPermissions::default());
        let config = "Host bastion\n HostName bastion.example.com\n User ops\n IdentityFile ~/.ssh/id_secret_name\nHost *\n StrictHostKeyChecking no\n";
        let summary = api.plan_ssh_host(config, "bastion", now).unwrap();
        assert!(summary.contains("ops@bastion.example.com:22"), "{summary}");
        assert!(summary.contains("hostkey-checking-off"), "{summary}");
        assert!(!summary.contains("id_secret_name"), "{summary}");
        let layout = api.describe_mux_layout("tiled", 4, 80, 24, now).unwrap();
        assert!(layout.contains("4 pane(s)"), "{layout}");
        let parsed = api
            .describe_mux_layout("80x24,0,0{40x24,0,0,1,39x24,41,0,2}", 0, 0, 0, now)
            .unwrap();
        assert!(parsed.contains("2 pane(s)"), "{parsed}");
        let theme = api
            .check_prompt_theme("[$username@$hostname](bold fg:green) $character ", now)
            .unwrap();
        assert!(theme.contains("user@host"), "{theme}");
        // Audit carries counts only: no alias, host, or paths.
        for entry in api.audit() {
            assert!(!entry.detail.contains("bastion"), "{}", entry.detail);
            assert!(!entry.detail.contains("id_secret"), "{}", entry.detail);
        }
        let mut denied = AgentApi::empty(AgentPermissions {
            can_read: false,
            ..Default::default()
        });
        assert!(denied.plan_ssh_host(config, "bastion", now).is_err());
        assert!(denied.describe_mux_layout("tiled", 4, 80, 24, now).is_err());
        assert!(denied.check_prompt_theme("$character", now).is_err());
        let actions = api.actions();
        for name in ["plan_ssh_host", "describe_mux_layout", "check_prompt_theme"] {
            assert!(
                actions.iter().any(|a| a.name == name && a.allowed),
                "{name} missing from catalog"
            );
        }
    }

    #[test]
    fn leap10_planners_are_read_gated_and_redacted() {
        let now = 1_700_000_300;
        let mut api = AgentApi::empty(AgentPermissions::default());
        let terminfo = api
            .plan_terminfo(
                "xterm-256color|xterm with 256 colors,\n am, colors#256, sitm=\\E[3m,\n",
                "xterm-kitty",
                now,
            )
            .unwrap();
        assert!(terminfo.contains("xterm-256color"), "{terminfo}");
        assert!(!terminfo.contains('\u{1b}'), "{terminfo}");
        let image = api
            .plan_image(
                800,
                600,
                80,
                24,
                crate::image_plan::ProtocolSupport {
                    kitty: true,
                    sixel: false,
                    iterm2: false,
                },
                now,
            )
            .unwrap();
        assert!(image.contains("kitty"), "{image}");
        let remote = api
            .plan_remote_session("alice@host.example.com", now)
            .unwrap();
        assert!(remote.contains("mosh"), "{remote}");
        assert!(!remote.contains("alice"), "{remote}");
        let session = "crabby-terminal-session 1\nactive 0\nfont-size 13\ntheme dark\ntab\tbash\t/secret/path\tTitle\n";
        let restore = api.plan_workspace_restore(session, now).unwrap();
        assert!(restore.contains("spawn now"), "{restore}");
        assert!(!restore.contains("secret"), "{restore}");
        for entry in api.audit() {
            assert!(!entry.detail.contains("secret"), "{}", entry.detail);
            assert!(!entry.detail.contains("alice"), "{}", entry.detail);
        }
        let mut denied = AgentApi::empty(AgentPermissions {
            can_read: false,
            ..Default::default()
        });
        assert!(denied.plan_terminfo("x|x,\n am,\n", "x", now).is_err());
        assert!(denied
            .plan_image(
                10,
                10,
                80,
                24,
                crate::image_plan::ProtocolSupport::default(),
                now
            )
            .is_err());
        assert!(denied.plan_remote_session("host.example.com", now).is_err());
        assert!(denied.plan_workspace_restore(session, now).is_err());
        let actions = api.actions();
        for name in [
            "plan_terminfo",
            "plan_image",
            "plan_remote_session",
            "plan_workspace_restore",
        ] {
            assert!(
                actions.iter().any(|a| a.name == name && a.allowed),
                "{name} missing from catalog"
            );
        }
    }

    #[test]
    fn leap11_planners_are_read_gated_and_redacted() {
        let now = 1_700_000_400;
        let mut api = AgentApi::empty(AgentPermissions::default());
        let link = api
            .plan_link_open(
                "https://evil.example/reset?token=supersecret",
                "https://bank.example/reset",
                now,
            )
            .unwrap();
        assert!(link.contains("confirm-first"), "{link}");
        assert!(link.contains("visible-text-host-mismatch"), "{link}");
        assert!(!link.contains("supersecret"), "{link}");
        assert!(!link.contains("evil.example"), "{link}");
        let colour = api.quantize_color(255, 0, 0, "xterm256", now).unwrap();
        assert!(colour.contains("palette index 9"), "{colour}");
        assert!(api.quantize_color(0, 0, 0, "bogus", now).is_err());
        let ime = api.check_ime_preedit("かんじ", 3, now).unwrap();
        assert!(ime.contains("3 char(s)"), "{ime}");
        assert!(!ime.contains("かんじ"), "{ime}");
        assert!(api.check_ime_preedit("bad\u{1b}[31m", 0, now).is_err());
        let est = api.estimate_scrollback_index(100_000, 120, now).unwrap();
        assert!(est.contains("byte(s)"), "{est}");
        for entry in api.audit() {
            assert!(!entry.detail.contains("supersecret"), "{}", entry.detail);
            assert!(!entry.detail.contains("かんじ"), "{}", entry.detail);
        }
        let mut denied = AgentApi::empty(AgentPermissions {
            can_read: false,
            ..Default::default()
        });
        assert!(denied
            .plan_link_open("https://example.com/", "", now)
            .is_err());
        assert!(denied.quantize_color(1, 2, 3, "ansi16", now).is_err());
        assert!(denied.check_ime_preedit("x", 1, now).is_err());
        assert!(denied.estimate_scrollback_index(10, 10, now).is_err());
        let actions = api.actions();
        for name in [
            "plan_link_open",
            "quantize_color",
            "check_ime_preedit",
            "estimate_scrollback_index",
        ] {
            assert!(
                actions.iter().any(|a| a.name == name && a.allowed),
                "{name} missing from catalog"
            );
        }
    }

    #[test]
    fn leap12_planners_are_read_gated_and_redacted() {
        let now = 1_700_000_500;
        let mut api = AgentApi::empty(AgentPermissions::default());
        let stream = api
            .check_vt_stream(b"hi\x1b]52;c;c2VjcmV0\x07", now)
            .unwrap();
        assert!(stream.contains("1 sensitive"), "{stream}");
        assert!(!stream.contains("c2VjcmV0"), "{stream}");
        let scan = api.scan_redaction("API_KEY=supersecretvalue", now).unwrap();
        assert!(scan.contains("1 secret(s)"), "{scan}");
        assert!(!scan.contains("supersecretvalue"), "{scan}");
        let hist = api
            .check_history_file(
                "#1700000000\nls\nexport TOKEN=supersecretvalue\n",
                "auto",
                now,
            )
            .unwrap();
        assert!(hist.contains("2 entr(ies)"), "{hist}");
        assert!(!hist.contains("supersecretvalue"), "{hist}");
        assert!(api.check_history_file("ls", "bogus", now).is_err());
        let tmux = api
            .check_tmux_control(
                "%session-changed $0 main\n%window-add @1\n%output %1 hello\n",
                now,
            )
            .unwrap();
        assert!(tmux.contains("1 window(s)"), "{tmux}");
        assert!(!tmux.contains("hello"), "{tmux}");
        let damage = api.estimate_damage(80, 24, 10, now).unwrap();
        assert!(damage.contains("damage estimate:"), "{damage}");
        for entry in api.audit() {
            assert!(
                !entry.detail.contains("supersecretvalue"),
                "{}",
                entry.detail
            );
            assert!(!entry.detail.contains("c2VjcmV0"), "{}", entry.detail);
        }
        let mut denied = AgentApi::empty(AgentPermissions {
            can_read: false,
            ..Default::default()
        });
        assert!(denied.check_vt_stream(b"x", now).is_err());
        assert!(denied.scan_redaction("x", now).is_err());
        assert!(denied.check_history_file("ls", "auto", now).is_err());
        assert!(denied.check_tmux_control("%exit", now).is_err());
        assert!(denied.estimate_damage(80, 24, 1, now).is_err());
        let actions = api.actions();
        for name in [
            "check_vt_stream",
            "scan_redaction",
            "check_history_file",
            "check_tmux_control",
            "estimate_damage",
        ] {
            assert!(
                actions.iter().any(|a| a.name == name && a.allowed),
                "{name} missing from catalog"
            );
        }
    }

    #[test]
    fn leap13_planners_are_read_gated_and_redacted() {
        let now = 1_700_000_600;
        let mut api = AgentApi::empty(AgentPermissions::default());
        let bidi = api.check_bidi_text("report\u{202E}fdp.exe", now).unwrap();
        assert!(bidi.contains("1 override(s)"), "{bidi}");
        assert!(!bidi.contains("report"), "{bidi}");
        let sgr = api
            .plan_sgr_transition("1;2;31", "2;31", "truecolor", now)
            .unwrap();
        assert!(sgr.contains("Incremental"), "{sgr}");
        assert!(api
            .plan_sgr_transition("38;5", "1", "truecolor", now)
            .is_err());
        assert!(api.plan_sgr_transition("1", "2", "bogus", now).is_err());
        let archive = api.estimate_scrollback_archive(100_000, 80, now).unwrap();
        assert!(archive.contains("100000 line(s)"), "{archive}");
        let mut denied = AgentApi::empty(AgentPermissions {
            can_read: false,
            ..Default::default()
        });
        assert!(denied.check_bidi_text("x", now).is_err());
        assert!(denied.plan_sgr_transition("1", "2", "ansi16", now).is_err());
        assert!(denied.estimate_scrollback_archive(10, 10, now).is_err());
        let actions = api.actions();
        for name in [
            "check_bidi_text",
            "plan_sgr_transition",
            "estimate_scrollback_archive",
        ] {
            assert!(
                actions.iter().any(|a| a.name == name && a.allowed),
                "{name} missing from catalog"
            );
        }
    }

    #[test]
    fn leap14_planners_are_read_gated_and_redacted() {
        let now = 1_700_000_700;
        let mut api = AgentApi::empty(AgentPermissions::default());
        let geom = api
            .check_vt_geometry(b"\x1b[5;20r\x1b[?6hsecret-text", 80, 24, now)
            .unwrap();
        assert!(geom.contains("origin=true"), "{geom}");
        assert!(!geom.contains("secret"), "{geom}");
        let runs = api
            .check_font_runs("hello \u{4f60}\u{597d} secret", now)
            .unwrap();
        assert!(runs.contains("font runs:"), "{runs}");
        assert!(!runs.contains("secret"), "{runs}");
        let cast = "{\"version\":2,\"width\":80,\"height\":24}\n[0.0,\"o\",\"hi secret\"]\n[1.0,\"i\",\"hunter2\"]\n";
        let playback = api.plan_cast_playback(cast, 200, now).unwrap();
        assert!(playback.contains("cast playback:"), "{playback}");
        assert!(
            !playback.contains("secret") && !playback.contains("hunter2"),
            "{playback}"
        );
        assert!(api.plan_cast_playback("not a cast", 100, now).is_err());
        for entry in api.audit() {
            assert!(!entry.detail.contains("secret"), "{}", entry.detail);
            assert!(!entry.detail.contains("hunter2"), "{}", entry.detail);
        }
        let mut denied = AgentApi::empty(AgentPermissions {
            can_read: false,
            ..Default::default()
        });
        assert!(denied.check_vt_geometry(b"x", 80, 24, now).is_err());
        assert!(denied.check_font_runs("x", now).is_err());
        assert!(denied.plan_cast_playback(cast, 100, now).is_err());
        let actions = api.actions();
        for name in ["check_vt_geometry", "check_font_runs", "plan_cast_playback"] {
            assert!(
                actions.iter().any(|a| a.name == name && a.allowed),
                "{name} missing from catalog"
            );
        }
    }

    #[test]
    fn leap15_planners_are_read_gated_and_redacted() {
        let now = 1_700_000_800;
        let mut api = AgentApi::empty(AgentPermissions::default());
        let lines = vec![
            "export API_KEY=sk-live-0123456789abcdef0123456789".to_string(),
            "ordinary secret line".to_string(),
        ];
        let copy = api.check_copy_mode(&lines, "ggVy", now).unwrap();
        assert!(copy.contains("copy-mode:"), "{copy}");
        assert!(
            !copy.contains("secret") && !copy.contains("sk-live"),
            "{copy}"
        );
        let hints = api.plan_hint_labels(30, "", now).unwrap();
        assert!(hints.contains("30 labelled"), "{hints}");
        let fuzz = api.audit_vt_fuzz(42, 200, now).unwrap();
        assert!(fuzz.contains("0 violation(s)"), "{fuzz}");
        let cursor = api
            .check_cursor_status(b"\x1b[5 q\x1b[2$}\x1b[1$~secret-status", now)
            .unwrap();
        assert!(cursor.contains("bar blinking"), "{cursor}");
        assert!(!cursor.contains("secret"), "{cursor}");
        for entry in api.audit() {
            assert!(!entry.detail.contains("secret"), "{}", entry.detail);
            assert!(!entry.detail.contains("sk-live"), "{}", entry.detail);
        }
        let mut denied = AgentApi::empty(AgentPermissions {
            can_read: false,
            ..Default::default()
        });
        assert!(denied.check_copy_mode(&lines, "gg", now).is_err());
        assert!(denied.plan_hint_labels(3, "", now).is_err());
        assert!(denied.audit_vt_fuzz(1, 10, now).is_err());
        assert!(denied.check_cursor_status(b"x", now).is_err());
        let actions = api.actions();
        for name in [
            "check_copy_mode",
            "plan_hint_labels",
            "audit_vt_fuzz",
            "check_cursor_status",
        ] {
            assert!(
                actions.iter().any(|a| a.name == name && a.allowed),
                "{name} missing from catalog"
            );
        }
    }

    #[test]
    fn leap16_planners_are_read_gated_and_redacted() {
        let now = 1_700_000_900;
        let mut api = AgentApi::empty(AgentPermissions::default());
        let win32 = api
            .check_win32_input(b"\x1b[?9001h\x1b[65;30;115;1;0;1_", now)
            .unwrap();
        assert!(win32.contains("win32-input:"), "{win32}");
        assert!(win32.contains("enabled=true"), "{win32}");
        let sizing = api.plan_text_sizing("66;s=2;secret-title", now).unwrap();
        assert!(sizing.contains("text-sizing:"), "{sizing}");
        assert!(!sizing.contains("secret"), "{sizing}");
        assert!(api.plan_text_sizing("66;s=99;nope", now).is_err());
        let resize = api.check_resize_notify(b"\x1b[?2048;2031h", now).unwrap();
        assert!(resize.contains("inband=true"), "{resize}");
        for entry in api.audit() {
            assert!(!entry.detail.contains("secret"), "{}", entry.detail);
        }
        let mut denied = AgentApi::empty(AgentPermissions {
            can_read: false,
            ..Default::default()
        });
        assert!(denied.check_win32_input(b"x", now).is_err());
        assert!(denied.plan_text_sizing("66;;x", now).is_err());
        assert!(denied.check_resize_notify(b"x", now).is_err());
        let actions = api.actions();
        for name in [
            "check_win32_input",
            "plan_text_sizing",
            "check_resize_notify",
        ] {
            assert!(
                actions.iter().any(|a| a.name == name && a.allowed),
                "{name} missing from catalog"
            );
        }
    }

    #[test]
    fn scrollback_read_is_bounded_paged_and_gated() {
        let now = 1_700_000_100;
        let mut denied = AgentApi::new(missing_profile_tab(), AgentPermissions::default());
        assert!(denied.read_scrollback(0, 0, 10, now).is_err());
        let perms = AgentPermissions {
            can_read_output: true,
            ..Default::default()
        };
        let mut api = AgentApi::new(missing_profile_tab(), perms);
        let (page, total) = api.read_scrollback(0, 0, 2, now).unwrap();
        assert_eq!(page.len(), 2);
        assert!(total >= page.len());
        let (rest, total2) = api.read_scrollback(0, 2, usize::MAX, now).unwrap();
        assert_eq!(total, total2);
        assert!(rest.len() <= MAX_OUTPUT_LINES);
        assert!(api.read_scrollback(9, 0, 10, now).is_err());
        // Audit carries counts, never scrollback text.
        assert!(api
            .audit()
            .iter()
            .all(|e| !e.detail.contains("not installed")));
    }
    #[test]
    fn output_grant_widens_read_not_replaces_it() {
        let now = 1_700_000_100;
        let perms = AgentPermissions {
            can_read: false,
            can_read_output: true,
            ..Default::default()
        };
        let mut api = AgentApi::new(missing_profile_tab(), perms);
        assert!(api.read_output(0, 10, now).is_err());
        assert!(api.read_scrollback(0, 0, 10, now).is_err());
        assert!(api.list_tabs().is_err());
        let actions = api.actions();
        let find = |name: &str| actions.iter().find(|a| a.name == name).unwrap();
        assert!(!find("read_output").allowed);
        assert!(!find("read_scrollback").allowed);
        // Zero lines requested is zero lines returned.
        let perms = AgentPermissions {
            can_read_output: true,
            ..Default::default()
        };
        let mut api = AgentApi::new(missing_profile_tab(), perms);
        assert!(api.read_output(0, 0, now).unwrap().is_empty());
        assert!(api.read_scrollback(0, 0, 0, now).unwrap().0.is_empty());
    }

    #[test]
    fn audit_trail_is_bounded_with_dropped_count() {
        let mut api = AgentApi::empty(AgentPermissions::default());
        let now = 1_700_000_100;
        for _ in 0..(MAX_AUDIT_ENTRIES + 5) {
            assert!(api.execute_shell_string("id", now).is_err());
        }
        assert_eq!(api.audit().len(), MAX_AUDIT_ENTRIES);
        assert_eq!(api.audit_dropped(), 5);
    }

    #[test]
    fn argv_validation_closes_extension_and_version_bypasses() {
        for prog in [
            "cmd.com",
            "bash.",
            "bash ",
            "powershell.scr",
            "evil.bat",
            "evil.cmd",
            "script.ps1",
            "script.py",
            "run.sh",
            "pythonw",
            "pythonw.exe",
            "py",
            "python-3.12",
            "ruby-3.2",
            "nu",
            "tmux",
            "ssh",
            "docker",
            "/usr/bin/env",
            "toybox",
        ] {
            assert!(validate_argv(prog, &[]).is_err(), "{prog}");
        }
        // `git` moved to the refused list in proof round 7
        // (hooks/pager/`-c` aliases are shell-equivalent).
        for prog in ["echo", "/bin/ls", "cat", "my-tool2", "archive-extract"] {
            assert!(validate_argv(prog, &[]).is_ok(), "{prog}");
        }
        assert!(validate_argv(" echo", &[]).is_err());
        assert!(validate_argv("ec\u{1b}ho", &[]).is_err());
        let big: Vec<String> = (0..40).map(|_| "x".repeat(4096)).collect();
        assert!(validate_argv("echo", &big).is_err(), "total arg bytes");
        // Hostile basename cannot inject controls into audit.
        assert!(!program_basename("/tmp/evil\u{1b}[31m\nname").contains('\u{1b}'));
        assert_eq!(sanitize_text("a\u{1b}b\tc\u{7f}d", 100), "a b\tc d");
        assert_eq!(sanitize_text("abcdef", 3), "abc");
    }

    #[test]
    fn tab_cap_and_scroll_clamp() {
        let now = 1_700_000_100;
        let perms = AgentPermissions {
            can_control: true,
            can_execute: true,
            require_confirmation: false,
            ..Default::default()
        };
        let mut tabs = TabSet::new();
        for _ in 0..MAX_TABS {
            tabs.push(TabSession::spawn(
                ProfileKind::Bash,
                None,
                Path::new("."),
                DEFAULT_COLS,
                DEFAULT_ROWS,
            ));
        }
        let mut api = AgentApi::new(tabs, perms);
        assert!(api.open_tab(ProfileKind::Bash, None, true, now).is_err());
        assert!(api.run_argv("echo", &[], None, true, now).is_err());
        assert_eq!(api.list_tabs().unwrap().len(), MAX_TABS);
        // Extreme scroll requests clamp instead of overflowing
        // the session offset arithmetic.
        api.scroll_tab(0, isize::MAX, false, now).unwrap();
        api.scroll_tab(0, isize::MIN, false, now).unwrap();
        assert!(api
            .audit()
            .iter()
            .any(|e| e.detail.contains("scrolled 100000 lines")));
    }

    #[test]
    fn resolve_program_pins_and_requires_executable() {
        let exe = std::env::current_exe().unwrap();
        assert_eq!(
            resolve_program(exe.to_str().unwrap()).as_deref(),
            exe.to_str()
        );
        assert!(resolve_program("crabby-no-such-program-xyz").is_none());
        assert!(resolve_program("/no/such/dir/program").is_none());
        // A directory is not a program.
        assert!(resolve_program(".").is_none() || cfg!(not(unix)));
    }

    #[test]
    fn health_is_counts_only_and_read_gated() {
        let api = AgentApi::empty(AgentPermissions::default());
        let h = api.health().unwrap();
        assert_eq!(h.tabs, 0);
        assert_eq!(h.active_tab, None);
        assert_eq!(h.tab_cap, MAX_TABS);
        assert!(!h.can_read_output && !h.can_control && !h.can_execute);
        assert!(api
            .actions()
            .iter()
            .any(|a| a.name == "health" && a.allowed));
        let denied = AgentApi::empty(AgentPermissions {
            can_read: false,
            ..Default::default()
        });
        assert!(denied.health().is_err());
        assert!(denied
            .actions()
            .iter()
            .any(|a| a.name == "health" && !a.allowed));
    }

    #[test]
    fn sanitize_text_drops_bidi_and_zero_width() {
        // Hostile OSC title / screen line: bidi override and
        // zero-width characters must not reach the host.
        let hostile = "safe\u{202e}evil\u{200b}text\u{2066}x\u{feff}\u{1b}[31m";
        let clean = sanitize_text(hostile, 256);
        assert_eq!(clean, "safeeviltextx [31m");
        assert_eq!(sanitize_text("a\tb", 256), "a\tb");
        assert_eq!(sanitize_text("abcdef", 3), "abc");
    }

    #[test]
    fn search_tab_is_output_gated_bounded_and_audited() {
        let now = 1_700_000_100;
        // Default grant: refused, audited, catalog says so.
        let mut api = AgentApi::new(missing_profile_tab(), AgentPermissions::default());
        assert!(api
            .search_tab(0, "installed", SearchOptions::default(), now)
            .is_err());
        assert_eq!(api.audit().len(), 1);
        assert!(!api.audit()[0].ok);
        assert!(api
            .actions()
            .iter()
            .any(|a| a.name == "search_tab" && !a.allowed));

        let perms = AgentPermissions {
            can_read_output: true,
            ..Default::default()
        };
        let mut api = AgentApi::new(missing_profile_tab(), perms);
        assert!(api
            .actions()
            .iter()
            .any(|a| a.name == "search_tab" && a.allowed));
        let (hits, total) = api
            .search_tab(0, "not installed", SearchOptions::default(), now)
            .unwrap();
        assert_eq!(total, hits.len());
        assert!(!hits.is_empty());
        assert!(hits[0].text.contains("not installed"));
        // Audit carries counts, never the query or matched text.
        let detail = &api.audit().last().unwrap().detail;
        assert!(!detail.contains("installed"), "{detail}");
        // No match is an empty success; bad regex and over-long
        // queries are audited errors, not empty successes.
        let (hits, total) = api
            .search_tab(0, "zzz-no-such-text", SearchOptions::default(), now)
            .unwrap();
        assert!(hits.is_empty() && total == 0);
        let regex = SearchOptions {
            regex: true,
            ..Default::default()
        };
        assert!(api.search_tab(0, "(unclosed", regex, now).is_err());
        let long = "x".repeat(MAX_SEARCH_QUERY_CHARS + 1);
        assert!(api
            .search_tab(0, &long, SearchOptions::default(), now)
            .is_err());
        assert!(api
            .search_tab(9, "x", SearchOptions::default(), now)
            .is_err());
    }
}
