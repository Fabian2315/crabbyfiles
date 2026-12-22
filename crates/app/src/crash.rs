//! Crash handling and session restore.
//!
//! - A panic hook writes a crash log (version, OS/arch, panic
//!   message + location, thread, backtrace) to
//!   `<data>/crashes/crash-<unix>.log`. The log stays on this
//!   machine: CrabbyFiles has **no telemetry** and never uploads
//!   crash reports (see `docs/PRIVACY.md`). The default hook still
//!   runs afterwards, so stderr output is unchanged. Note the
//!   release profile uses `panic = "abort"`; the hook runs before
//!   the abort, but a stripped binary's backtrace may be shallow.
//! - The window session (tabs, dual pane, sort/view, selection) is
//!   snapshotted to `<data>/session.toml` while running, next to a
//!   `session.running` marker. Clean exit removes the marker. If
//!   the marker is still there at startup, the previous run ended
//!   uncleanly (crash, kill, power loss) and the user is offered
//!   their previous session back instead of silently losing it.
//!   After a clean exit the snapshot is restored silently on the
//!   next launch (reopen where you left off), unless the shell
//!   asked for specific folders or a debug hook is driving.

use crate::settings;
use crate::*;
use std::path::{Path, PathBuf};

/// Restore prompt shown after an unclean exit.
pub(crate) struct CrashPrompt {
    pub session: crabby_core::Session,
    /// Most recent crash log, when the unclean exit left one.
    pub crash_log: Option<PathBuf>,
}

pub(crate) fn running_marker(session_path: &Path) -> PathBuf {
    session_path.with_extension("running")
}

/// True when a previous run left its marker behind.
pub(crate) fn previous_exit_unclean(session_path: &Path) -> bool {
    // A planted symlink is not a previous run's marker.
    std::fs::symlink_metadata(running_marker(session_path)).is_ok_and(|m| m.is_file())
}

pub(crate) fn mark_running(session_path: &Path) {
    if let Some(parent) = session_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    // Never write through a planted symlink: remove whatever is
    // there (the link itself) and create the marker fresh.
    let marker = running_marker(session_path);
    let _ = std::fs::remove_file(&marker);
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&marker)
    {
        use std::io::Write;
        let _ = write!(file, "pid={}\n", std::process::id());
    }
}

pub(crate) fn mark_clean_exit(session_path: &Path) {
    let _ = std::fs::remove_file(running_marker(session_path));
}

/// Whether a normal (clean-exit) startup silently restores the
/// saved session. Explicit launch folders/`--select`/
/// `--new-window` win over the snapshot, and `CRABBY_*`
/// debug/screenshot hooks (or `EXPLORER_START_DIR`) get the
/// deterministic fresh start they expect. Unclean exits are
/// handled separately by the crash prompt and ignore this.
pub(crate) fn restore_on_startup(has_launch_paths: bool, env_hook: bool) -> bool {
    !has_launch_paths && !env_hook
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// The crash-log body. Split out so it is unit-testable without
/// actually panicking. Contains no file contents and is never sent
/// anywhere; command-line arguments are included because they are
/// usually just a start folder, and the log is local-only.
/// One report field on one line: escapes cannot forge the next
/// field, format/bidi chars are stripped, length is bounded.
fn report_field(s: &str, cap: usize) -> String {
    let mut out = String::new();
    for ch in s.chars() {
        if out.len() >= cap {
            out.push_str("...");
            break;
        }
        match ch {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control()
                || matches!(c,
                    '\u{00ad}' | '\u{061c}' | '\u{180e}'
                    | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}'
                    | '\u{2060}'..='\u{206f}' | '\u{feff}') => {}
            c => out.push(c),
        }
    }
    out
}

pub(crate) fn format_crash_report(
    version: &str,
    payload: &str,
    location: Option<&str>,
    thread: &str,
    backtrace: &str,
) -> String {
    let args: Vec<String> = std::env::args().collect();
    let version = report_field(version, 128);
    let payload = report_field(payload, 2000);
    let thread = report_field(thread, 256);
    let location = report_field(location.unwrap_or("unknown"), 512);
    let args = report_field(&args.join(" "), 2000);
    let backtrace: String = backtrace.chars().take(65_536).collect();
    format!(
        "CrabbyFiles crash report\n\
         version: {version}\n\
         os/arch: {}/{}\n\
         time (unix): {}\n\
         thread: {thread}\n\
         panic: {payload}\n\
         location: {}\n\
         args: {}\n\
         \n\
         This log is stored locally only. CrabbyFiles has no\n\
         telemetry and never uploads crash reports.\n\
         \n\
         backtrace:\n{backtrace}\n",
        std::env::consts::OS,
        std::env::consts::ARCH,
        unix_now(),
        location,
        args,
    )
}

/// Install the panic hook writing into `crash_dir`. Chains to the
/// previous hook so terminal output is preserved.
pub(crate) fn install_panic_hook(crash_dir: PathBuf) {
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        // The hook must never panic itself: everything is best-effort.
        let payload = if let Some(s) = info.payload().downcast_ref::<&str>() {
            s.to_string()
        } else if let Some(s) = info.payload().downcast_ref::<String>() {
            s.clone()
        } else {
            "non-string panic payload".to_string()
        };
        let location = info
            .location()
            .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()));
        let thread = std::thread::current()
            .name()
            .unwrap_or("<unnamed>")
            .to_string();
        let backtrace = std::backtrace::Backtrace::force_capture().to_string();
        let report = format_crash_report(
            env!("CARGO_PKG_VERSION"),
            &payload,
            location.as_deref(),
            &thread,
            &backtrace,
        );
        let _ = std::fs::create_dir_all(&crash_dir);
        // create_new: a same-second crash (or a planted symlink)
        // never overwrites/truncates an existing file; the pid
        // suffix is the fallback name latest_crash_log parses.
        let mut written = None;
        for name in [
            format!("crash-{}.log", unix_now()),
            format!("crash-{}-{}.log", unix_now(), std::process::id()),
        ] {
            let path = crash_dir.join(name);
            if let Ok(mut file) = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
            {
                use std::io::Write;
                if file.write_all(report.as_bytes()).is_ok() {
                    written = Some(path);
                }
                break;
            }
        }
        if let Some(path) = written {
            eprintln!("crabbyfiles: crash log written to {}", path.display());
        }
        previous(info);
    }));
}

/// Newest crash log in the directory, if any. Only exact
/// `crash-<unix>.log` / `crash-<unix>-<pid>.log` regular files
/// count, compared numerically (lexicographic order breaks at
/// digit-length boundaries and accepts planted names).
pub(crate) fn latest_crash_log(crash_dir: &Path) -> Option<PathBuf> {
    let mut best: Option<(u64, PathBuf)> = None;
    for entry in std::fs::read_dir(crash_dir).ok()?.filter_map(|e| e.ok()) {
        let path = entry.path();
        if !entry.metadata().is_ok_and(|m| m.is_file())
            || std::fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_symlink())
        {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let Some(stamp) = name
            .strip_prefix("crash-")
            .and_then(|s| s.strip_suffix(".log"))
        else {
            continue;
        };
        let (unix, pid) = match stamp.split_once('-') {
            Some((u, p)) => (u, Some(p)),
            None => (stamp, None),
        };
        let canonical = |s: &str| {
            !s.is_empty()
                && s.bytes().all(|b| b.is_ascii_digit())
                && (s.len() == 1 || !s.starts_with('0'))
        };
        if !canonical(unix) || pid.is_some_and(|p| !canonical(p)) {
            continue;
        }
        let Ok(unix) = unix.parse::<u64>() else {
            continue;
        };
        if best.as_ref().is_none_or(|(b, _)| unix >= *b) {
            best = Some((unix, path));
        }
    }
    best.map(|(_, p)| p)
}

impl App {
    /// Snapshot the restorable session (tabs, panes, sort/view).
    pub(crate) fn snapshot_session(&self, width: u32, height: u32) -> crabby_core::Session {
        let tabs = self
            .tabs
            .tabs()
            .iter()
            .filter_map(|tab| {
                self.states.get(&tab.id).map(|state| {
                    let mut saved = crabby_core::TabState::new(state.current.clone());
                    saved.pinned = tab.pinned;
                    saved.locked = tab.locked;
                    saved.title = Some(tab.title.clone());
                    saved.history = state.history.clone();
                    saved.hist_idx = state.hist_idx;
                    // Per-tab view state: scroll/selection are
                    // the tab's own; sort/group come from the
                    // live arrangement for the active folder or
                    // the folder's remembered view otherwise.
                    let remembered = if state.current == self.tab_ref().current {
                        None
                    } else {
                        self.folder_views.get(&state.current).cloned()
                    };
                    let (sort_spec, group_key, collapsed_groups) = match remembered {
                        Some(view) => (view.sort_spec, view.group_key, view.collapsed_groups),
                        None => (
                            self.sort_spec.clone(),
                            self.group_key,
                            self.collapsed_groups.clone(),
                        ),
                    };
                    let mut selected: Vec<PathBuf> = state.selected.iter().cloned().collect();
                    selected.sort();
                    saved.view_state = crabby_core::TabViewState {
                        sort_spec,
                        group_key,
                        collapsed_groups,
                        mode: match self.view {
                            ViewMode::List => crabby_core::ViewMode::List,
                            ViewMode::Grid => crabby_core::ViewMode::Grid,
                            ViewMode::Columns => crabby_core::ViewMode::Columns,
                            ViewMode::Gallery => crabby_core::ViewMode::Gallery,
                        },
                        show_hidden: self.show_hidden,
                        scroll_px: scroll_px_of(state.scroll),
                        selected,
                    };
                    saved.normalize();
                    saved
                })
            })
            .collect();
        let view = match self.view {
            ViewMode::List => crabby_core::ViewMode::List,
            ViewMode::Grid => crabby_core::ViewMode::Grid,
            ViewMode::Columns => crabby_core::ViewMode::Columns,
            ViewMode::Gallery => crabby_core::ViewMode::Gallery,
        };
        let pane = |state: &TabState| {
            // Full multi-key spec (secondary levels included),
            // group-by key, and collapsed groups persist per pane;
            // legacy primary fields stay synced for older builds.
            // A pane showing a different folder than the active one
            // carries that folder's remembered view when it has one.
            let remembered = if state.current == self.tab_ref().current {
                None
            } else {
                self.folder_views.get(&state.current).cloned()
            };
            let (sort_spec, group_key, collapsed_groups) = match remembered {
                Some(view) => (view.sort_spec, view.group_key, view.collapsed_groups),
                None => (
                    self.sort_spec.clone(),
                    self.group_key,
                    self.collapsed_groups.clone(),
                ),
            };
            let mut pane = crabby_core::PaneState {
                path: state.current.clone(),
                sort: self.primary_sort().0,
                ascending: self.primary_sort().1,
                sort_spec,
                group_key,
                collapsed_groups,
                view,
                show_hidden: self.show_hidden,
                selected: state.selected.iter().next().cloned(),
            };
            pane.sync_primary();
            pane
        };
        let main_state = self
            .tabs
            .active_id()
            .and_then(|id| self.states.get(&id))
            .unwrap_or_else(|| self.tab_ref());
        let mut panes = vec![pane(main_state)];
        if self.dual {
            if let Some(state) = &self.pane_b {
                panes.push(pane(state));
            }
        }
        crabby_core::Session {
            tabs,
            active_tab: self.tabs.active_index().unwrap_or(0),
            panes,
            active_pane: self.active_pane,
            theme: self.settings.theme_pref.id().to_string(),
            window_size: Some((width, height)),
            closed_tabs: self.closed_tabs.clone(),
            dual_split_permille: (self.dual_split * 1000.0).round() as u16,
        }
    }

    pub(crate) fn save_session_snapshot(&self, width: u32, height: u32) {
        let _ = self
            .snapshot_session(width, height)
            .save(&settings::session_path());
    }

    /// Restore tabs/panes from a previous session. Paths that no
    /// longer exist fall back to home so restore never strands the
    /// user in a dead folder.
    pub(crate) fn restore_session(&mut self, session: crabby_core::Session) {
        let fallback = crabby_core::home_dir().unwrap_or_else(|| PathBuf::from("/"));
        let usable = |p: &PathBuf| {
            if p.is_dir() {
                p.clone()
            } else {
                fallback.clone()
            }
        };
        if !session.tabs.is_empty() {
            self.tabs = TabBar::new();
            self.states.clear();
            let mut ids = Vec::new();
            for tab in &session.tabs {
                // Dead folders are pruned from history (cursor
                // remapped to the nearest survivor), not replaced
                // with home; only a tab with no surviving folder
                // lands on the fallback.
                let mut restored = tab.clone();
                restored.prune_missing(|p| p.is_dir(), &fallback);
                let path = restored.path.clone();
                let title = restored
                    .title
                    .clone()
                    .unwrap_or_else(|| path.display().to_string());
                let id = self.tabs.open(title);
                self.tabs.set_pinned(id, restored.pinned);
                self.tabs.set_locked(id, restored.locked);
                let mut state = TabState::new(path);
                state.history = restored.history.clone();
                state.hist_idx = restored.hist_idx;
                state.current = restored.path.clone();
                state.scroll = restored.view_state.scroll_px as f32;
                state.selected = restored.view_state.selected.iter().cloned().collect();
                self.states.insert(id, state);
                ids.push(id);
            }
            let active = session.active_tab.min(ids.len() - 1);
            self.tabs.activate(ids[active]);
        } else if let Some(pane) = session.panes.first() {
            // No tabs recorded: still reopen the saved folder in
            // the initial tab instead of stranding on Home.
            self.active_pane = 0;
            if let Some(id) = self.tabs.active_id() {
                self.states.insert(id, TabState::new(usable(&pane.path)));
            }
        }
        if session.panes.is_empty() {
            // No pane section (older/hand-written session): the
            // active tab's own persisted view state still
            // restores its sort/group/view arrangement.
            if let Some(tab) = session.tabs.get(session.active_tab) {
                let view = &tab.view_state;
                if *view != crabby_core::TabViewState::default() {
                    self.sort_spec = view.sort_spec.clone();
                    self.group_key = view.group_key;
                    self.collapsed_groups = view.collapsed_groups.clone();
                    self.show_hidden = view.show_hidden;
                    self.settings.show_hidden = view.show_hidden;
                    self.view = match view.mode {
                        crabby_core::ViewMode::Grid => ViewMode::Grid,
                        crabby_core::ViewMode::Columns => ViewMode::Columns,
                        crabby_core::ViewMode::Gallery => ViewMode::Gallery,
                        _ => ViewMode::List,
                    };
                }
            }
        }
        if let Some(pane) = session.panes.first() {
            // Full spec + group-by + collapsed groups restore with
            // the pane; the per-folder store is updated to match so
            // leaving and re-entering the folder keeps them.
            self.sort_spec = pane.sort_spec.clone();
            self.group_key = pane.group_key;
            self.collapsed_groups = pane.collapsed_groups.clone();
            self.folder_view_customized = pane.path == self.tab_ref().current;
            self.remember_current_folder_view();
            self.show_hidden = pane.show_hidden;
            self.settings.show_hidden = pane.show_hidden;
            self.view = match pane.view {
                crabby_core::ViewMode::Grid => ViewMode::Grid,
                crabby_core::ViewMode::Columns => ViewMode::Columns,
                crabby_core::ViewMode::Gallery => ViewMode::Gallery,
                _ => ViewMode::List,
            };
            if let Some(selected) = &pane.selected {
                // A selection that no longer exists is dropped,
                // not restored as a phantom highlight.
                if selected.exists() {
                    self.tab().selected = HashSet::from([selected.clone()]);
                }
            }
        }
        self.closed_tabs = session.closed_tabs.clone();
        self.dual_split = (session.dual_split_permille as f32 / 1000.0).clamp(0.25, 0.75);
        if session.panes.len() > 1 {
            if !self.dual {
                self.toggle_dual();
            }
            self.pane_b = Some(TabState::new(usable(&session.panes[1].path)));
            self.active_pane = session.active_pane.min(1);
        }
        self.search.set_text("");
        self.reload();
        self.sync_address();
        self.tab().status = crate::i18n::t("crash.restored");
    }

    fn crash_prompt_rect(w: f32, h: f32) -> Rect {
        let bw = 560.0f32.min(w - 32.0);
        let bh = 384.0;
        Rect::new((w - bw) / 2.0, (h - bh) / 2.0, bw, bh)
    }

    pub(crate) fn draw_crash_prompt(&self, p: &mut Painter, text: &TextRenderer, w: f32, h: f32) {
        let Some(prompt) = &self.crash_prompt else {
            return;
        };
        let t = &self.theme;
        p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::from_argb_u32(0x6600_0000));
        let r = Self::crash_prompt_rect(w, h);
        p.shadow(
            r,
            16.0,
            Point::new(0.0, 10.0),
            32.0,
            Color::from_argb_u32(0x5500_0000),
        );
        p.rounded_rect(r, 16.0, t.dialog_surface());
        p.border(r, 16.0, 1.0, t.border);
        text.draw(
            p,
            &crate::i18n::t("crash.title"),
            r.left() + 24.0,
            r.top() + 44.0,
            17.0,
            t.text,
        );
        // Crab accent rule under the title.
        p.rounded_rect(
            Rect::new(r.left() + 24.0, r.top() + 56.0, 44.0, 4.0),
            2.0,
            t.accent,
        );
        let tab_count = prompt.session.tabs.len();
        let mut lines = vec![
            crate::i18n::t("crash.unclean"),
            crate::i18n::tf(
                "crash.tabs",
                &[("count", &crate::i18n::fmt_int(tab_count as i64))],
            ),
        ];
        if !prompt.session.closed_tabs.is_empty() {
            lines.push(format!(
                "{} closed tab(s) can be reopened with Ctrl+Shift+T",
                prompt.session.closed_tabs.len()
            ));
        }
        if let Some(log) = &prompt.crash_log {
            lines.push(crate::i18n::tf(
                "crash.log",
                &[("path", &log.display().to_string())],
            ));
        }
        lines.push(crate::i18n::t("crash.no_data"));
        for (i, line) in lines.iter().enumerate() {
            text.draw(
                p,
                &text.fit(line, 13.0, r.width() - 48.0),
                r.left() + 24.0,
                r.top() + 84.0 + i as f32 * 23.0,
                13.0,
                t.text_muted,
            );
        }
        // The folders that will reopen, so Restore is never a leap
        // of faith (first four, then a count).
        let list_top = r.top() + 84.0 + lines.len() as f32 * 23.0 + 8.0;
        for (i, tab) in prompt.session.tabs.iter().take(4).enumerate() {
            let y = list_top + i as f32 * 30.0;
            if y > r.bottom() - 84.0 {
                break;
            }
            crate::icons::entry(
                p,
                Rect::new(r.left() + 24.0, y, 22.0, 22.0),
                crabby_core::Kind::Folder,
                true,
                t,
            );
            let name = tab
                .title
                .clone()
                .unwrap_or_else(|| tab.path.display().to_string());
            text.draw(
                p,
                &text.fit(&name, 13.0, 190.0),
                r.left() + 54.0,
                y + 16.0,
                13.0,
                t.text,
            );
            text.draw(
                p,
                &text.fit(&tab.path.display().to_string(), 12.0, r.width() - 316.0),
                r.left() + 252.0,
                y + 16.0,
                12.0,
                t.text_muted,
            );
            if tab.pinned {
                crate::icons::glyph(
                    p,
                    Rect::new(r.right() - 44.0, y + 3.0, 16.0, 16.0),
                    crate::icons::Glyph::Star,
                    t.accent,
                );
            }
        }
        if tab_count > 4 {
            text.draw(
                p,
                &format!("+ {} more tab(s)", tab_count - 4),
                r.left() + 54.0,
                list_top + 4.0 * 30.0 + 14.0,
                12.0,
                t.text_muted,
            );
        }
        let restore = Rect::new(r.right() - 188.0, r.bottom() - 60.0, 164.0, 40.0);
        let fresh = Rect::new(r.left() + 24.0, r.bottom() - 60.0, 140.0, 40.0);
        self.draw_segment(p, text, fresh, &crate::i18n::t("crash.start_fresh"), false);
        self.draw_segment(p, text, restore, &crate::i18n::t("crash.restore"), true);
    }

    pub(crate) fn crash_prompt_key(&mut self, key: Key) -> bool {
        if self.crash_prompt.is_none() {
            return false;
        }
        match key {
            Key::Enter => self.answer_crash_prompt(true),
            Key::Escape => self.answer_crash_prompt(false),
            _ => {}
        }
        true
    }

    pub(crate) fn crash_prompt_click(&mut self, x: f32, y: f32, w: f32, h: f32) -> bool {
        if self.crash_prompt.is_none() {
            return false;
        }
        let r = Self::crash_prompt_rect(w, h);
        let restore = Rect::new(r.right() - 188.0, r.bottom() - 60.0, 164.0, 40.0);
        let fresh = Rect::new(r.left() + 24.0, r.bottom() - 60.0, 140.0, 40.0);
        let pt = Point::new(x, y);
        if restore.contains(pt) {
            self.answer_crash_prompt(true);
        } else if fresh.contains(pt) {
            self.answer_crash_prompt(false);
        }
        true
    }

    fn answer_crash_prompt(&mut self, restore: bool) {
        if let Some(prompt) = self.crash_prompt.take() {
            if restore {
                self.restore_session(prompt.session);
            } else {
                self.tab().status = crate::i18n::t("crash.started_fresh");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crash_report_contents() {
        let report = format_crash_report(
            "0.1.0",
            "index out of bounds",
            Some("crates/app/src/main.rs:1:1"),
            "main",
            "  0: frame",
        );
        assert!(report.contains("version: 0.1.0"));
        assert!(report.contains("index out of bounds"));
        assert!(report.contains("no\ntelemetry") || report.contains("no telemetry"));
        assert!(report.contains("backtrace:"));
    }

    #[test]
    fn unclean_marker_round_trip() {
        let dir = std::env::temp_dir().join(format!("crabby-crash-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let session = dir.join("session.toml");
        assert!(!previous_exit_unclean(&session));
        mark_running(&session);
        assert!(previous_exit_unclean(&session));
        mark_clean_exit(&session);
        assert!(!previous_exit_unclean(&session));
        // Latest crash log picks the newest by name.
        std::fs::write(dir.join("crash-100.log"), "a").unwrap();
        std::fs::write(dir.join("crash-200.log"), "b").unwrap();
        std::fs::write(dir.join("other.log"), "c").unwrap();
        assert_eq!(
            latest_crash_log(&dir).unwrap().file_name().unwrap(),
            "crash-200.log"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn normal_startup_restores_unless_launch_or_hook() {
        // Plain relaunch: reopen the last session.
        assert!(restore_on_startup(false, false));
        // Shell asked for folders / a new window: those win.
        assert!(!restore_on_startup(true, false));
        // Debug/screenshot hook: deterministic fresh start.
        assert!(!restore_on_startup(false, true));
        assert!(!restore_on_startup(true, true));
    }

    #[test]
    fn proof67_crash_hostile() {
        let dir = std::env::temp_dir().join(format!("crabby-proof67-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // Numeric newest, exact crash-<digits>.log regular files only.
        for name in [
            "crash-999999999.log",
            "crash-1000000000.log",
            "crash-2000000000.log.bak",
            "crash-evil.log",
            "crash-3000000000.txt",
        ] {
            std::fs::write(dir.join(name), "x").unwrap();
        }
        std::fs::create_dir(dir.join("crash-4000000000.log")).unwrap();
        assert_eq!(
            latest_crash_log(&dir).unwrap().file_name().unwrap(),
            "crash-1000000000.log"
        );
        // Single-line report fields cannot forge report lines.
        let report = format_crash_report(
            "0.2.0\nversion: 9.9.9",
            "boom\nlocation: forged\u{202e}",
            Some("a.rs:1:1\nargs: x"),
            "main\rthread: root",
            "bt",
        );
        assert_eq!(report.matches("\nversion:").count(), 1);
        assert_eq!(report.matches("\nlocation:").count(), 1);
        assert_eq!(report.matches("\nthread:").count(), 1);
        assert!(!report.contains('\u{202e}'));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn proof67_marker_symlink_refused() {
        let dir = std::env::temp_dir().join(format!("crabby-proof67-link-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let victim = dir.join("victim.txt");
        std::fs::write(&victim, "keep").unwrap();
        let session = dir.join("session.toml");
        std::os::unix::fs::symlink(&victim, running_marker(&session)).unwrap();
        mark_running(&session);
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
