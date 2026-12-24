//! Alt-Tab switcher + workspaces: shell adapter over the
//! single WM model in `crabby-wm`.
//!
//! There is exactly one window/workspace/MRU model in the
//! suite: [`crabby_wm::Wm`]. This module used to carry a
//! second, shell-local copy (its own MRU, sticky and urgency
//! rules); it now only translates between the shell's
//! index-based view (workspace chips 0..n, launched-this-
//! session window ids) and the WM model, so tiling/snap/
//! focus-policy semantics can never drift between shell and
//! window manager. Alt-Tab sessions are
//! [`crabby_wm::AltTabSession`] values, begun and committed
//! through the model.
//!
//! Real windows enter through [`WorkspaceManager::sync_ewmh`]
//! (read-only X11/EWMH listing, see `crabby_wm::ewmh`); until
//! a compositor channel feeds it, the shell tracks windows
//! it launched this session. Either way the model is the
//! same, and nothing here moves real windows: switching is
//! model state the shell renders, labelled as such in docs.
//!
//! Keys the shell wires to it: Alt+Tab / Alt+Shift+Tab (cycle,
//! release-to-commit is approximated by Enter/click because
//! the platform layer reports key presses, not modifier
//! release), Ctrl+Alt+Left/Right, Ctrl+Alt+1..9.

use crabby_wm::model::{Geo, WindowState};
use crabby_wm::Wm;

pub use crabby_wm::ewmh::{desktop_of, parse_client_list};
pub use crabby_wm::AltTabSession;

/// Shell-facing view of one model window. Owned snapshot;
/// the model remains the source of truth.
#[derive(Clone, Debug, PartialEq)]
pub struct WindowEntry {
    pub id: u64,
    pub title: String,
    pub app: String,
    /// Workspace index, or None when sticky *or* when the
    /// model's workspace id is unknown (orphaned by a forged
    /// or partially restored model). `sticky` distinguishes
    /// the two: an orphan is shown on no workspace, never
    /// masquerading as sticky-everywhere.
    pub workspace: Option<usize>,
    pub sticky: bool,
    pub minimized: bool,
    pub urgent: bool,
}

#[derive(Clone, Debug)]
pub struct WorkspaceManager {
    wm: Wm,
}

impl Default for WorkspaceManager {
    fn default() -> Self {
        Self::new(4)
    }
}

impl WorkspaceManager {
    pub fn new(count: usize) -> Self {
        let mut wm = Wm::new();
        let want = count.clamp(1, 9);
        while wm.workspaces.len() < want {
            let n = wm.workspaces.len() + 1;
            if wm.create_workspace(&n.to_string()).is_err() {
                break;
            }
        }
        Self { wm }
    }

    /// The underlying single-source model (tiling, snap,
    /// focus policies, agent API all read this).
    pub fn wm(&self) -> &Wm {
        &self.wm
    }
    pub fn wm_mut(&mut self) -> &mut Wm {
        &mut self.wm
    }

    /// Wrap a restored WM model (session persistence).
    pub fn from_wm(mut wm: Wm) -> Self {
        // Shell invariant: at least one workspace. A forged
        // or partially restored model with none would
        // otherwise underflow index math below.
        if wm.workspaces.is_empty() {
            let _ = wm.create_workspace("1");
        }
        Self { wm }
    }

    /// Persist workspaces/windows/MRU/focus so they survive a
    /// shell restart (crabby_wm::persist; model only, real
    /// windows re-match on the next EWMH/compositor sync).
    pub fn save_session(&self, path: &std::path::Path) -> std::io::Result<()> {
        crabby_wm::save_wm(&self.wm, path)
    }

    /// Load a persisted session; missing/garbled files yield
    /// the default 4-workspace manager. Returns the manager
    /// plus a human-readable restore summary.
    pub fn load_session(path: &std::path::Path) -> (Self, String) {
        if !path.exists() {
            return (Self::default(), "no saved shell session".into());
        }
        let (wm, report) = crabby_wm::load_wm(path);
        let mut mgr = Self::from_wm(wm);
        // Keep the shell's 4-workspace floor after restore.
        while mgr.wm.workspaces.len() < 4 {
            let n = mgr.wm.workspaces.len() + 1;
            if mgr.wm.create_workspace(&n.to_string()).is_err() {
                break;
            }
        }
        (mgr, report.summary())
    }

    pub fn count(&self) -> usize {
        self.wm.workspaces.len()
    }
    /// Index of the workspace shown on the primary monitor.
    pub fn current(&self) -> usize {
        let shown = self.wm.primary_monitor().map(|m| m.workspace);
        shown
            .and_then(|id| self.wm.workspaces.iter().position(|w| w.id == id))
            .unwrap_or(0)
    }
    fn workspace_id(&self, index: usize) -> Option<u64> {
        self.wm.workspaces.get(index).map(|w| w.id)
    }
    fn workspace_index(&self, id: u64) -> Option<usize> {
        self.wm.workspaces.iter().position(|w| w.id == id)
    }
    fn entry(&self, w: &crabby_wm::Window) -> WindowEntry {
        WindowEntry {
            id: w.id,
            title: w.title.clone(),
            app: w.app.clone(),
            workspace: if w.sticky {
                None
            } else {
                self.workspace_index(w.workspace)
            },
            sticky: w.sticky,
            minimized: w.state == WindowState::Minimized,
            urgent: w.urgent,
        }
    }

    pub fn windows(&self) -> Vec<WindowEntry> {
        self.wm.windows.iter().map(|w| self.entry(w)).collect()
    }
    pub fn focused(&self) -> Option<u64> {
        self.wm.focused
    }
    pub fn get(&self, id: u64) -> Option<WindowEntry> {
        self.wm.window(id).map(|w| self.entry(w))
    }

    /// Add (or retitle) a window on the current workspace
    /// unless `workspace` says otherwise (None = sticky).
    /// New windows take focus, matching the WM model.
    pub fn add_window(&mut self, id: u64, title: &str, app: &str, workspace: Option<usize>) {
        if let Some(existing) = self.wm.window(id) {
            // Retitle only the same app identity (proof14: an
            // id collision silently became a different app).
            if existing.app == app {
                if let Some(w) = self.wm.window_mut(id) {
                    // Same sanitisation as upsert (proof21): a
                    // retitle must not store raw control/bidi
                    // text or an uncapped title.
                    w.title = crabby_wm::sanitize_display_text(title, 256);
                }
            }
            return;
        }
        if self.count() == 0 {
            return;
        }
        // Out-of-range workspace refuses, never clamps
        // (proof14, matching move_window).
        if workspace.is_some_and(|ws| ws >= self.count()) {
            return;
        }
        let monitor = self.wm.primary_monitor().map(|m| m.id).unwrap_or(0);
        let ws_index = workspace.unwrap_or_else(|| self.current());
        let Some(ws_id) = self.workspace_id(ws_index) else {
            return;
        };
        // Shell-launched ids are small session ids; import
        // through the external-window path so the caller's id
        // is preserved exactly (same path EWMH windows take).
        self.wm.upsert_external_window(crabby_wm::ExternalWindow {
            id,
            title: title.into(),
            app: app.into(),
            workspace: ws_id,
            monitor,
            rect: None::<Geo>,
            sticky: workspace.is_none(),
            urgent: false,
            minimized: false,
            maximized: false,
            fullscreen: false,
            always_on_top: false,
        });
        self.wm.focus(id);
    }

    pub fn close_window(&mut self, id: u64) -> bool {
        self.wm.close_window(id).is_ok()
    }

    /// Focus a window: switch to its workspace, un-minimize,
    /// clear urgency, bump MRU (all model semantics).
    pub fn focus(&mut self, id: u64) -> bool {
        let Some(w) = self.wm.window(id).cloned() else {
            return false;
        };
        if !w.sticky {
            let _ = self.wm.switch_workspace(w.monitor, w.workspace);
        }
        self.wm.focus(id)
    }

    pub fn set_minimized(&mut self, id: u64, minimized: bool) {
        let _ = self.wm.set_state(
            id,
            if minimized {
                WindowState::Minimized
            } else {
                WindowState::Normal
            },
        );
    }
    pub fn set_urgent(&mut self, id: u64) {
        self.wm.set_urgent(id, true);
    }
    /// Window ids most-recently-focused first (all workspaces).
    pub fn mru(&self) -> Vec<u64> {
        self.wm.mru.clone()
    }
    pub fn windows_on(&self, workspace: usize) -> Vec<WindowEntry> {
        self.windows()
            .into_iter()
            .filter(|w| w.sticky || w.workspace == Some(workspace))
            .collect()
    }
    pub fn switch_workspace(&mut self, workspace: usize) -> bool {
        let Some(ws_id) = self.workspace_id(workspace) else {
            return false;
        };
        let monitor = self.wm.primary_monitor().map(|m| m.id).unwrap_or(0);
        self.wm.switch_workspace(monitor, ws_id).is_ok()
    }
    pub fn switch_relative(&mut self, delta: i32) {
        let count = self.count() as i64;
        if count == 0 {
            return;
        }
        let next = (self.current() as i64 + i64::from(delta)).rem_euclid(count) as usize;
        self.switch_workspace(next);
    }
    /// Move a window to a workspace (None = sticky). Moving
    /// the focused window does not follow it (GNOME/Windows
    /// behaviour: you stay where you are).
    pub fn move_window(&mut self, id: u64, workspace: Option<usize>) -> bool {
        match workspace {
            None => match self.wm.window_mut(id) {
                Some(w) => {
                    w.sticky = true;
                    true
                }
                None => false,
            },
            Some(index) => {
                // Out of range refuses (like switch_workspace)
                // instead of silently clamping to the last
                // workspace and reporting success.
                let Some(ws_id) = self.workspace_id(index) else {
                    return false;
                };
                if let Some(w) = self.wm.window_mut(id) {
                    w.sticky = false;
                }
                self.wm.move_window_to_workspace(id, ws_id).is_ok()
            }
        }
    }
    pub fn urgent_count(&self, workspace: usize) -> usize {
        self.windows_on(workspace)
            .iter()
            .filter(|w| w.urgent)
            .count()
    }

    /// Begin an Alt-Tab session over the model MRU. First
    /// Tab lands on the previously focused window; reverse
    /// (Shift) lands on the least recent.
    pub fn begin_alt_tab(&self, reverse: bool) -> Option<AltTabSession> {
        let mut session = self.wm.alt_tab_begin(false);
        if session.order.is_empty() {
            return None;
        }
        if reverse && session.order.len() > 1 {
            session.index = session.order.len() - 1;
        }
        Some(session)
    }
    /// Commit an Alt-Tab session through the model (switches
    /// workspace first when the target lives elsewhere).
    pub fn commit_alt_tab(&mut self, session: &AltTabSession) -> Option<u64> {
        self.wm.alt_tab_commit(session)
    }

    /// Replace the model contents with a real EWMH readout
    /// (read-only listing; see `crabby_wm::ewmh`). Returns
    /// the snapshot summary for the status bar. On hosts
    /// with no EWMH WM this errors and the model is left
    /// untouched, so launched-this-session tracking keeps
    /// working and nothing is faked.
    pub fn sync_ewmh(&mut self, display: Option<&str>) -> Result<String, String> {
        let snap = crabby_wm::ewmh_list_windows(display)?;
        if !snap.supported {
            return Err(snap.summary());
        }
        let summary = snap.summary();
        crabby_wm::ewmh_sync_into(&mut self.wm, &snap);
        Ok(summary)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manager() -> WorkspaceManager {
        let mut m = WorkspaceManager::new(4);
        m.add_window(101, "Files", "crabbyfiles", Some(0));
        m.add_window(102, "Terminal", "xterm", Some(0));
        m.add_window(103, "Browser", "firefox", Some(1));
        m.focus(101);
        m
    }

    #[test]
    fn alt_tab_cycles_mru_and_commits() {
        let mut m = manager();
        // MRU: 101 (focused), 102, 103 (on a hidden workspace,
        // so adding it did not focus it). First Tab -> 102.
        let mut s = m.begin_alt_tab(false).unwrap();
        assert_eq!(s.selected(), Some(102));
        s.cycle(true);
        assert_eq!(s.selected(), Some(103));
        s.cycle(true);
        assert_eq!(s.selected(), Some(101));
        s.cycle(false);
        assert_eq!(s.selected(), Some(103));
        s.cycle(false);
        assert_eq!(s.selected(), Some(102));
        assert_eq!(m.commit_alt_tab(&s), Some(102));
        assert_eq!(m.focused(), Some(102));
        assert_eq!(m.current(), 0);
        // Reverse begin lands on the least recent.
        let s = m.begin_alt_tab(true).unwrap();
        assert_eq!(s.selected(), Some(103));
        assert!(WorkspaceManager::new(2).begin_alt_tab(false).is_none());
    }

    #[test]
    fn workspaces_move_sticky_urgent() {
        let mut m = manager();
        assert!(m.switch_workspace(1));
        assert_eq!(m.focused(), Some(103));
        assert!(!m.switch_workspace(9));
        m.switch_relative(1);
        assert_eq!(m.current(), 2);
        m.switch_relative(-1);
        assert_eq!(m.current(), 1);
        // Move focused window away; focus stays (window leaves).
        assert!(m.move_window(103, Some(2)));
        assert_eq!(m.windows_on(1).len(), 0);
        assert_ne!(m.focused(), Some(103));
        // Sticky shows everywhere.
        assert!(m.move_window(103, None));
        assert_eq!(m.windows_on(0).len(), 3);
        assert_eq!(m.windows_on(3).len(), 1);
        m.set_urgent(102);
        assert_eq!(m.urgent_count(0), 1);
        m.focus(102);
        assert_eq!(m.urgent_count(0), 0);
        assert_eq!(m.current(), 0);
        // Close focused -> MRU fallback.
        m.close_window(102);
        assert!(m.focused().is_some());
        assert!(!m.close_window(99));
    }

    #[test]
    fn ewmh_helpers() {
        assert_eq!(parse_client_list(&[10, 0, 20]), vec![10, 20]);
        assert_eq!(desktop_of(0xFFFF_FFFF, 4), Some(None));
        assert_eq!(desktop_of(2, 4), Some(Some(2)));
        assert_eq!(desktop_of(7, 4), None);
    }

    #[test]
    fn adapter_and_wm_model_agree() {
        // Single source: shell view and WM model never drift.
        let mut m = manager();
        m.set_minimized(102, true);
        assert!(m.get(102).unwrap().minimized);
        assert_eq!(m.wm().window(102).unwrap().state, WindowState::Minimized);
        assert_eq!(m.mru(), m.wm().mru);
        assert_eq!(m.count(), m.wm().workspaces.len());
        // Focusing a minimized window restores it (model rule).
        assert!(m.focus(102));
        assert!(!m.get(102).unwrap().minimized);
    }
    #[test]
    fn proof6_empty_restored_model_never_panics_or_fakes_sticky() {
        // Forged/restored WM with no workspaces at all.
        let mut m = WorkspaceManager::from_wm(Wm::new());
        assert!(m.count() >= 1, "shell invariant: at least one workspace");
        m.add_window(101, "Files", "files", Some(0));
        m.switch_relative(1);
        m.switch_relative(-1);
        assert!(
            !m.move_window(101, Some(99)),
            "out of range refuses, not clamps"
        );
        assert_eq!(m.get(101).unwrap().workspace, Some(0));
        // Even if the pub model is emptied afterwards, ops
        // refuse/no-op instead of underflowing.
        m.wm_mut().workspaces.clear();
        m.add_window(102, "Ghost", "ghost", Some(0));
        m.switch_relative(1);
        assert!(!m.move_window(101, Some(0)));
        // A non-sticky window whose workspace id is unknown
        // must not masquerade as sticky (shown everywhere).
        let mut m = manager();
        m.wm_mut().window_mut(101).unwrap().workspace = 999_999;
        assert!(!m.windows_on(0).iter().any(|w| w.id == 101));
        assert!(!m.windows_on(1).iter().any(|w| w.id == 101));
        assert_eq!(m.urgent_count(0), 0);
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    #[test]
    fn proof14_add_window_refuses_clamp_and_identity_collision() {
        let mut m = WorkspaceManager::new(4);
        m.add_window(9, "Files", "files", Some(99));
        assert!(
            m.get(9).is_none(),
            "out-of-range workspace clamped: {:?}",
            m.get(9)
        );
        m.add_window(9, "Files", "files", Some(0));
        m.add_window(9, "Bank", "browser", Some(1));
        let w = m.get(9).unwrap();
        assert_eq!(
            (w.title.as_str(), w.app.as_str(), w.workspace),
            ("Files", "files", Some(0)),
            "identity collision retitled/reassigned"
        );
    }
}

#[cfg(test)]
mod proof21_tests {
    use super::*;
    #[test]
    fn proof21_retitle_sanitises_like_upsert() {
        let mut m = WorkspaceManager::new(4);
        m.add_window(42, "ok", "app", Some(0));
        let hostile = format!("evil\n\u{202e}spoof{}", "x".repeat(500));
        m.add_window(42, &hostile, "app", Some(0));
        let title = m.get(42).unwrap().title;
        assert!(
            !title.contains('\n') && !title.contains('\u{202e}'),
            "raw retitle stored: {title:?}"
        );
        assert!(
            title.chars().count() <= 256,
            "retitle uncapped: {} chars",
            title.chars().count()
        );
    }
}
