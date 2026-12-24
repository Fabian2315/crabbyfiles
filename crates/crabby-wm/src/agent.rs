//! Semantic agent API: a UI-free facade over the window model
//! for agents and automation, following the suite pattern with
//! one tightening — **deny by default**. Every permission
//! starts false; a caller must be explicitly granted read,
//! control, and (separately) close.
//!
//! Close is the only destructive action and it is triple-gated:
//! `can_close` permission, an explicit `confirmed = true` on
//! the call, and an audit entry either way. There is no kill /
//! force-close action at all, mirroring EWMH `_NET_CLOSE_WINDOW`
//! being a polite request to the window manager. Every control
//! attempt — allowed or denied — is audited. Library facade
//! only, not a network service.
//!
//! Read verbs include the accessibility/focus-order tree and
//! validation diagnostics from `crate::shell` (sanitised,
//! capped titles only — never window contents). The generic
//! string dispatch, [`AgentApi::attempt_action`], performs no
//! mutation at all: mutating verbs must go through the typed,
//! permission-gated methods, and kill/force-close/unknown
//! verbs are refused and audited. The audit trail is bounded
//! so refusal-spam cannot grow it without limit, and audit
//! entries never contain window titles.

use crate::model::{Geo, LayoutKind, SnapZone, WindowState, Wm};
use crate::shell::{
    self, sanitize_display_text, AccessNode, Diagnostic, MAX_APP_CHARS, MAX_MONITOR_NAME_CHARS,
    MAX_TITLE_CHARS, MAX_WORKSPACE_NAME_CHARS,
};

/// Bound so refusal-spam cannot grow the audit trail without
/// limit. Oldest entries drop first and the drop is counted.
pub const MAX_AUDIT_ENTRIES: usize = 512;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct AgentPermissions {
    pub can_read: bool,
    pub can_control: bool,
    /// Close windows. Separate from can_control on purpose, and
    /// still requires per-call confirmation.
    pub can_close: bool,
}

impl Default for AgentPermissions {
    fn default() -> Self {
        // Deny by default.
        Self {
            can_read: false,
            can_control: false,
            can_close: false,
        }
    }
}

impl AgentPermissions {
    pub fn read_only() -> Self {
        Self {
            can_read: true,
            ..Self::default()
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
pub struct WindowView {
    pub id: u64,
    pub title: String,
    pub app: String,
    pub workspace: u64,
    pub workspace_name: String,
    pub monitor: u64,
    pub state: String,
    pub placement: String,
    pub rect: Geo,
    pub focused: bool,
    pub visible: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct WorkspaceView {
    pub id: u64,
    pub name: String,
    pub layout: String,
    pub window_count: usize,
    pub shown_on_monitor: Option<u64>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct MonitorView {
    pub id: u64,
    pub name: String,
    pub rect: Geo,
    pub work_area: Geo,
    pub scale_milli: u32,
    pub primary: bool,
    pub workspace: u64,
}

pub struct AgentApi {
    pub wm: Wm,
    pub permissions: AgentPermissions,
    audit: Vec<AuditEntry>,
    audit_dropped: usize,
}

impl AgentApi {
    pub fn new(wm: Wm, permissions: AgentPermissions) -> Self {
        Self {
            wm,
            permissions,
            audit: Vec::new(),
            audit_dropped: 0,
        }
    }

    pub fn audit(&self) -> &[AuditEntry] {
        // Audit is a read like any other (proof23).
        if self.permissions.can_read {
            &self.audit
        } else {
            &[]
        }
    }

    /// Audit entries dropped because the trail hit its bound.
    pub fn audit_dropped(&self) -> usize {
        if self.permissions.can_read {
            self.audit_dropped
        } else {
            0
        }
    }

    fn log(&mut self, now: i64, action: &str, detail: String, ok: bool, undo: &str) {
        if self.audit.len() >= MAX_AUDIT_ENTRIES {
            self.audit.remove(0);
            self.audit_dropped = self.audit_dropped.saturating_add(1);
        }
        self.audit.push(AuditEntry {
            at_unix: now,
            // Action names are caller-controlled: cap them so a
            // refused attempt cannot bloat the audit entry.
            action: sanitize_display_text(action, 64),
            detail: sanitize_display_text(&detail, 160),
            ok,
            undo_note: undo.to_string(),
        });
    }

    fn require_read(&self) -> Result<(), String> {
        if self.permissions.can_read {
            Ok(())
        } else {
            Err("permission denied: agent may not read window state (deny by default)".into())
        }
    }

    fn require_control(&mut self, now: i64, action: &str, detail: &str) -> Result<(), String> {
        if self.permissions.can_control {
            Ok(())
        } else {
            self.log(
                now,
                action,
                format!("{detail}: no control permission"),
                false,
                "no state changed",
            );
            Err("permission denied: agent has no control permission (deny by default)".into())
        }
    }

    // ----- reads -----
    pub fn list_windows(&self) -> Result<Vec<WindowView>, String> {
        self.require_read()?;
        Ok(self
            .wm
            .windows
            .iter()
            .map(|w| WindowView {
                id: w.id,
                // Defence in depth: model fields are pub, so a
                // title mutated after entry is re-sanitised here
                // before it reaches an agent.
                title: sanitize_display_text(&w.title, MAX_TITLE_CHARS),
                app: sanitize_display_text(&w.app, MAX_APP_CHARS),
                workspace: w.workspace,
                workspace_name: self
                    .wm
                    .workspace(w.workspace)
                    .map(|s| sanitize_display_text(&s.name, MAX_WORKSPACE_NAME_CHARS))
                    .unwrap_or_default(),
                monitor: w.monitor,
                state: w.state.label().to_string(),
                placement: w.placement.label(),
                rect: w.rect,
                focused: self.wm.focused == Some(w.id),
                visible: self.wm.is_visible(w),
            })
            .collect())
    }

    pub fn list_workspaces(&self) -> Result<Vec<WorkspaceView>, String> {
        self.require_read()?;
        Ok(self
            .wm
            .workspaces
            .iter()
            .map(|ws| WorkspaceView {
                id: ws.id,
                name: sanitize_display_text(&ws.name, MAX_WORKSPACE_NAME_CHARS),
                layout: ws.layout.label().to_string(),
                window_count: self.wm.windows_on(ws.id).len(),
                shown_on_monitor: self
                    .wm
                    .monitors
                    .iter()
                    .find(|m| m.workspace == ws.id)
                    .map(|m| m.id),
            })
            .collect())
    }

    pub fn list_monitors(&self) -> Result<Vec<MonitorView>, String> {
        self.require_read()?;
        Ok(self
            .wm
            .monitors
            .iter()
            .map(|m| MonitorView {
                id: m.id,
                name: sanitize_display_text(&m.name, MAX_MONITOR_NAME_CHARS),
                rect: m.rect,
                work_area: m.work_area,
                scale_milli: m.scale_milli,
                primary: m.primary,
                workspace: m.workspace,
            })
            .collect())
    }

    pub fn actions(&self) -> Vec<ActionInfo> {
        let read = self.permissions.can_read;
        let control = self.permissions.can_control;
        let close = self.permissions.can_close;
        let mk = |name, description, allowed, requires_confirmation, reason: &str| ActionInfo {
            name,
            description,
            allowed,
            requires_confirmation,
            reason: reason.to_string(),
        };
        vec![
            mk(
                "list_windows",
                "List windows with workspace/monitor/state",
                read,
                false,
                if read {
                    "allowed"
                } else {
                    "denied by default: needs can_read"
                },
            ),
            mk(
                "list_workspaces",
                "List workspaces and layouts",
                read,
                false,
                if read {
                    "allowed"
                } else {
                    "denied by default: needs can_read"
                },
            ),
            mk(
                "list_monitors",
                "List monitors and work areas",
                read,
                false,
                if read {
                    "allowed"
                } else {
                    "denied by default: needs can_read"
                },
            ),
            mk(
                "accessibility_tree",
                "Read the workspace/window accessibility and focus-order tree",
                read,
                false,
                if read {
                    "allowed"
                } else {
                    "denied by default: needs can_read"
                },
            ),
            mk(
                "diagnostics",
                "Read WM validation diagnostics (stable codes, no titles)",
                read,
                false,
                if read {
                    "allowed"
                } else {
                    "denied by default: needs can_read"
                },
            ),
            mk(
                "focus",
                "Focus a window (restores if minimized)",
                control,
                false,
                if control {
                    "allowed"
                } else {
                    "denied by default: needs can_control"
                },
            ),
            mk(
                "switch_workspace",
                "Show a workspace on a monitor",
                control,
                false,
                if control {
                    "allowed"
                } else {
                    "denied by default: needs can_control"
                },
            ),
            mk(
                "move_to_workspace",
                "Move a window to a workspace",
                control,
                false,
                if control {
                    "allowed"
                } else {
                    "denied by default: needs can_control"
                },
            ),
            mk(
                "move_to_monitor",
                "Move a window to a monitor",
                control,
                false,
                if control {
                    "allowed"
                } else {
                    "denied by default: needs can_control"
                },
            ),
            mk(
                "tile",
                "Set a workspace layout (BSP/grid/master-stack/floating)",
                control,
                false,
                if control {
                    "allowed"
                } else {
                    "denied by default: needs can_control"
                },
            ),
            mk(
                "snap",
                "Snap a window to a zone",
                control,
                false,
                if control {
                    "allowed"
                } else {
                    "denied by default: needs can_control"
                },
            ),
            mk(
                "set_state",
                "Minimize/maximize/fullscreen/restore",
                control,
                false,
                if control {
                    "allowed"
                } else {
                    "denied by default: needs can_control"
                },
            ),
            mk(
                "close",
                "Close a window (polite request; no kill exists)",
                close,
                true,
                if close {
                    "allowed only with explicit per-call confirmation"
                } else {
                    "denied by default: needs can_close plus confirmation"
                },
            ),
            mk(
                "kill_window",
                "Kill a window's process",
                false,
                false,
                "never allowed: no kill action exists in this API",
            ),
            mk(
                "force_close",
                "Force-close a window without confirmation",
                false,
                false,
                "never allowed: close is a polite, confirmed request only",
            ),
        ]
    }

    // ----- control (audited) -----
    pub fn focus(&mut self, id: u64, now: i64) -> Result<(), String> {
        self.require_control(now, "focus", &format!("window {id}"))?;
        if self.wm.focus(id) {
            self.log(
                now,
                "focus",
                format!("focused window {id}"),
                true,
                "focus another window",
            );
            Ok(())
        } else {
            // Exists but on a hidden workspace is a different
            // refusal from no such window; say which.
            let reason = if self.wm.window(id).is_some() {
                format!("window {id} is on a hidden workspace; switch to it first")
            } else {
                format!("no window {id}")
            };
            self.log(now, "focus", reason.clone(), false, "no state changed");
            Err(reason)
        }
    }

    pub fn switch_workspace(
        &mut self,
        monitor: u64,
        workspace: u64,
        now: i64,
    ) -> Result<(), String> {
        self.require_control(
            now,
            "switch_workspace",
            &format!("monitor {monitor} -> workspace {workspace}"),
        )?;
        match self.wm.switch_workspace(monitor, workspace) {
            Ok(()) => {
                self.log(
                    now,
                    "switch_workspace",
                    format!("monitor {monitor} shows workspace {workspace}"),
                    true,
                    "switch back",
                );
                Ok(())
            }
            Err(e) => {
                self.log(
                    now,
                    "switch_workspace",
                    e.clone(),
                    false,
                    "no state changed",
                );
                Err(e)
            }
        }
    }

    pub fn move_to_workspace(&mut self, id: u64, workspace: u64, now: i64) -> Result<(), String> {
        self.require_control(
            now,
            "move_to_workspace",
            &format!("window {id} -> workspace {workspace}"),
        )?;
        match self.wm.move_window_to_workspace(id, workspace) {
            Ok(()) => {
                self.log(
                    now,
                    "move_to_workspace",
                    format!("window {id} moved to workspace {workspace}"),
                    true,
                    "move it back",
                );
                Ok(())
            }
            Err(e) => {
                self.log(
                    now,
                    "move_to_workspace",
                    e.clone(),
                    false,
                    "no state changed",
                );
                Err(e)
            }
        }
    }

    pub fn move_to_monitor(&mut self, id: u64, monitor: u64, now: i64) -> Result<(), String> {
        self.require_control(
            now,
            "move_to_monitor",
            &format!("window {id} -> monitor {monitor}"),
        )?;
        match self.wm.move_window_to_monitor(id, monitor) {
            Ok(()) => {
                self.log(
                    now,
                    "move_to_monitor",
                    format!("window {id} moved to monitor {monitor}"),
                    true,
                    "move it back",
                );
                Ok(())
            }
            Err(e) => {
                self.log(now, "move_to_monitor", e.clone(), false, "no state changed");
                Err(e)
            }
        }
    }

    pub fn tile(&mut self, workspace: u64, layout: LayoutKind, now: i64) -> Result<(), String> {
        self.require_control(
            now,
            "tile",
            &format!("workspace {workspace} layout {}", layout.label()),
        )?;
        match self.wm.set_layout(workspace, layout) {
            Ok(()) => {
                self.log(
                    now,
                    "tile",
                    format!("workspace {workspace} layout {}", layout.label()),
                    true,
                    "set the previous layout",
                );
                Ok(())
            }
            Err(e) => {
                self.log(now, "tile", e.clone(), false, "no state changed");
                Err(e)
            }
        }
    }

    pub fn snap(&mut self, id: u64, zone: SnapZone, now: i64) -> Result<(), String> {
        self.require_control(now, "snap", &format!("window {id} -> {}", zone.label()))?;
        match self.wm.snap(id, zone) {
            Ok(()) => {
                self.log(
                    now,
                    "snap",
                    format!("window {id} snapped {}", zone.label()),
                    true,
                    "restore the window",
                );
                Ok(())
            }
            Err(e) => {
                self.log(now, "snap", e.clone(), false, "no state changed");
                Err(e)
            }
        }
    }

    pub fn set_state(&mut self, id: u64, state: WindowState, now: i64) -> Result<(), String> {
        self.require_control(
            now,
            "set_state",
            &format!("window {id} -> {}", state.label()),
        )?;
        match self.wm.set_state(id, state) {
            Ok(()) => {
                self.log(
                    now,
                    "set_state",
                    format!("window {id} {}", state.label()),
                    true,
                    "restore the window",
                );
                Ok(())
            }
            Err(e) => {
                self.log(now, "set_state", e.clone(), false, "no state changed");
                Err(e)
            }
        }
    }

    /// Read-gated accessibility/focus-order tree over
    /// workspaces, monitors and windows (MRU order). Same
    /// privacy rules as the list views: sanitised, capped
    /// titles only, never window contents.
    pub fn accessibility_tree(&self) -> Result<Vec<AccessNode>, String> {
        self.require_read()?;
        Ok(shell::accessibility_tree(&self.wm))
    }

    /// Read-gated task-switcher tree for an Alt-Tab session.
    pub fn task_switcher_tree(
        &self,
        session: &crate::model::AltTabSession,
    ) -> Result<Vec<AccessNode>, String> {
        self.require_read()?;
        Ok(shell::task_switcher_tree(&self.wm, session))
    }

    /// Read-gated validation diagnostics (stable codes,
    /// counts only — no titles, names or raw ids).
    pub fn diagnostics(&self) -> Result<Vec<Diagnostic>, String> {
        self.require_read()?;
        Ok(shell::diagnose(&self.wm))
    }

    /// Deny-by-default generic dispatch: this entry point
    /// performs **no** mutation. Read verbs point at their
    /// dedicated methods; mutating verbs point at the typed,
    /// permission-gated methods (confirmation here can never
    /// substitute for those gates); kill/force-close and every
    /// unknown verb are refused outright. Every attempt is
    /// audited with the verb sanitised and capped.
    pub fn attempt_action(
        &mut self,
        action: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<(), String> {
        let clean = sanitize_display_text(action, 64);
        let detail = match action {
            "list_windows" | "list_workspaces" | "list_monitors" | "accessibility_tree"
            | "diagnostics" => {
                format!("refused: {clean} is a read verb; use its dedicated method")
            }
            "focus" | "switch_workspace" | "move_to_workspace" | "move_to_monitor" | "tile"
            | "snap" | "set_state" | "close" => format!(
                "refused: {clean} must go through its typed permission-gated method{}",
                if confirmed {
                    "; confirmation here does not authorise it"
                } else {
                    ""
                }
            ),
            "kill_window" | "kill" | "force_close" => {
                format!("refused: {clean} is never allowed; no kill/force-close exists")
            }
            _ => format!("refused: unknown verb {clean}"),
        };
        self.log(now, action, detail, false, "no state changed");
        Err(format!(
            "refused: the agent API cannot perform {clean} via generic dispatch"
        ))
    }

    /// Close a window. Triple-gated: `can_close`, explicit
    /// `confirmed`, audit either way. No kill/force variant
    /// exists in this API.
    pub fn close(&mut self, id: u64, confirmed: bool, now: i64) -> Result<(), String> {
        if !self.permissions.can_close {
            self.log(
                now,
                "close",
                format!("window {id}: no close permission"),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not close windows (deny by default)".into());
        }
        if !confirmed {
            self.log(
                now,
                "close",
                format!("window {id}: confirmation not given"),
                false,
                "no state changed",
            );
            return Err(
                "confirmation required: closing a window needs explicit confirmation".into(),
            );
        }
        match self.wm.close_window(id) {
            Ok(_gone) => {
                self.log(
                    now,
                    "close",
                    // No title in the audit trail: titles are
                    // user content and the id is enough to trace.
                    format!("closed window {id} with confirmation"),
                    true,
                    "reopen the app; unsaved state is the app's responsibility",
                );
                Ok(())
            }
            Err(e) => {
                self.log(now, "close", e.clone(), false, "no state changed");
                Err(e)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::demo_wm;

    #[test]
    fn deny_by_default_everything() {
        let mut api = AgentApi::new(demo_wm(), AgentPermissions::default());
        assert!(api.list_windows().is_err());
        assert!(api.list_workspaces().is_err());
        assert!(api.list_monitors().is_err());
        let id = api.wm.windows[0].id;
        assert!(api.focus(id, 1).is_err());
        assert!(api.close(id, true, 1).is_err());
        // Denied control attempts are audited (audit read
        // itself needs can_read, proof23).
        assert!(api.audit().is_empty());
        assert!(api.actions().iter().all(|a| !a.allowed));
        api.permissions.can_read = true;
        assert_eq!(api.audit().len(), 2);
        assert!(api.audit().iter().all(|a| !a.ok));
    }

    #[test]
    fn read_only_can_list_but_not_control() {
        let mut api = AgentApi::new(demo_wm(), AgentPermissions::read_only());
        let windows = api.list_windows().unwrap();
        assert!(windows.len() >= 10);
        assert_eq!(windows.iter().filter(|w| w.focused).count(), 1);
        assert_eq!(api.list_workspaces().unwrap().len(), 4);
        assert_eq!(api.list_monitors().unwrap().len(), 2);
        let id = windows[0].id;
        assert!(api.focus(id, 1).is_err());
        assert!(api.snap(id, SnapZone::LeftHalf, 1).is_err());
    }

    #[test]
    fn close_needs_permission_and_confirmation() {
        let perms = AgentPermissions {
            can_read: true,
            can_control: true,
            can_close: true,
        };
        let mut api = AgentApi::new(demo_wm(), perms);
        let id = api.wm.windows[0].id;
        let count = api.wm.windows.len();
        // Permission alone is not enough.
        assert!(api.close(id, false, 10).is_err());
        assert_eq!(api.wm.windows.len(), count);
        // Confirmed close works and is audited.
        api.close(id, true, 11).unwrap();
        assert_eq!(api.wm.windows.len(), count - 1);
        let last = api.audit().last().unwrap();
        assert!(last.ok && last.action == "close");
        // Control actions work and audit.
        let ws = api.wm.workspaces[0].id;
        api.tile(ws, LayoutKind::Grid, 12).unwrap();
        assert_eq!(api.wm.workspace(ws).unwrap().layout, LayoutKind::Grid);
        // Kill/force-close are catalogued only as never-allowed.
        assert!(api
            .actions()
            .iter()
            .filter(|a| a.name.contains("kill") || a.name.contains("force"))
            .all(|a| !a.allowed));
        let close_info = api
            .actions()
            .into_iter()
            .find(|a| a.name == "close")
            .unwrap();
        assert!(close_info.requires_confirmation);
    }
    #[test]
    fn shell_reads_are_read_gated_and_sanitised() {
        let mut wm = demo_wm();
        let id = wm.windows[0].id;
        wm.window_mut(id).unwrap().title = format!("secret\u{202E}title {}", "x".repeat(500));
        let denied = AgentApi::new(wm.clone(), AgentPermissions::default());
        assert!(denied.accessibility_tree().is_err());
        assert!(denied.diagnostics().is_err());
        let api = AgentApi::new(wm, AgentPermissions::read_only());
        let tree = api.accessibility_tree().unwrap();
        assert!(tree.iter().all(|n| !n.label.contains('\u{202E}')));
        assert!(tree
            .iter()
            .all(|n| n.label.chars().count() <= crate::shell::MAX_LABEL_CHARS));
        let diags = api.diagnostics().unwrap();
        assert!(diags.iter().any(|d| d.code == "unsanitised-label"));
        assert!(!format!("{diags:?}").contains("secret"));
        // List views re-sanitise a title mutated after entry.
        let view = api
            .list_windows()
            .unwrap()
            .into_iter()
            .find(|v| v.id == id)
            .unwrap();
        assert!(!view.title.contains('\u{202E}'));
        assert!(view.title.chars().count() <= MAX_TITLE_CHARS);
        // Catalogue advertises the new read verbs as allowed.
        for name in ["accessibility_tree", "diagnostics"] {
            let info = api.actions().into_iter().find(|a| a.name == name).unwrap();
            assert!(info.allowed, "{name}");
        }
    }

    #[test]
    fn attempt_action_refuses_everything_and_audits() {
        let perms = AgentPermissions {
            can_read: true,
            can_control: true,
            can_close: true,
        };
        let mut api = AgentApi::new(demo_wm(), perms);
        let windows_before = api.wm.windows.len();
        let focused_before = api.wm.focused;
        for verb in [
            "focus",
            "close",
            "kill_window",
            "force_close",
            "list_windows",
            "accessibility_tree",
            "rm_rf",
            "evil\u{202E}verb",
        ] {
            assert!(api.attempt_action(verb, true, 1).is_err(), "{verb}");
            assert!(api.attempt_action(verb, false, 1).is_err(), "{verb}");
        }
        // Even with every permission and confirmation, generic
        // dispatch changed nothing.
        assert_eq!(api.wm.windows.len(), windows_before);
        assert_eq!(api.wm.focused, focused_before);
        assert_eq!(api.audit().len(), 16);
        assert!(api.audit().iter().all(|a| !a.ok));
        assert!(api.audit().iter().all(|a| !a.action.contains('\u{202E}')));
    }

    #[test]
    fn audit_trail_is_bounded_and_title_free() {
        let perms = AgentPermissions {
            can_read: true,
            can_control: true,
            can_close: true,
        };
        let mut api = AgentApi::new(demo_wm(), perms);
        for i in 0..(MAX_AUDIT_ENTRIES + 10) {
            let _ = api.attempt_action("kill_window", true, i as i64);
        }
        assert_eq!(api.audit().len(), MAX_AUDIT_ENTRIES);
        assert_eq!(api.audit_dropped(), 10);
        // A confirmed close audits the id, never the title.
        let id = api.wm.windows[0].id;
        let title = api.wm.windows[0].title.clone();
        api.close(id, true, 99).unwrap();
        let last = api.audit().last().unwrap();
        assert!(last.ok);
        assert!(!last.detail.contains(&title));
    }
}

#[cfg(test)]
mod proof23_tests {
    use super::*;
    use crate::model::demo_wm;
    #[test]
    fn proof23_audit_reads_gated_by_can_read() {
        let mut api = AgentApi::new(demo_wm(), AgentPermissions::default());
        let id = api.wm.windows[0].id;
        let _ = api.focus(id, 1);
        assert!(api.audit().is_empty(), "audit readable without can_read");
        assert_eq!(api.audit_dropped(), 0);
    }
}
