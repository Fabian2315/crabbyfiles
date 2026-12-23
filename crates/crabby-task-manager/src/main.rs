//! Crabby Task Manager — standalone app on the Crabby UI engine
//! (own platform/render/text/theme crates, no frameworks, no new
//! dependencies). Live CPU (total + per-core + history graph), memory
//! and swap, and a sortable/searchable process table with guarded
//! End task (SIGTERM) / Force kill (SIGKILL), Suspend/Resume
//! (SIGSTOP/SIGCONT on Unix, NtSuspendProcess/NtResumeProcess on
//! Windows) and Priority +/- (nice on Unix, priority class on
//! Windows). Every process-changing button is two-step:
//! first click arms, second click on the same button confirms.
//!
//!   crabby-task-manager [--theme light|dark|glass] [--tab processes|performance|resource|startup]
//!   crabby-task-manager --render out.png   (headless screenshot)
//!   crabby-task-manager --once             (text table, then exit)
//! Env equivalents: CRABBY_TM_THEME, CRABBY_TM_RENDER.
//! CRABBY_TM_RENDER_STATE=suspend-confirm|priority-confirm|end-confirm
//! renders the armed (first-click) confirmation state; it arms only
//! and never signals or renices the selected process.
//! CRABBY_TM_RENDER_STATE=search renders the process table filtered
//! by a query matching this app's own process row;
//! =search-no-matches renders the real filter's empty result.
//! CRABBY_TM_RENDER_STATE=io-unsupported|io-unreadable|io-sampling
//! renders the Resource Monitor's honest no-counters (macOS),
//! counters-unreadable-with-reason, and first-sample states
//! instead of this machine's live counters.
//! CRABBY_TM_RENDER_STATE=sort-memory|sort-name|force-kill-confirm|
//! no-selection renders the process table sorted by memory or by
//! ascending name, the armed
//! Force kill confirmation (arms only, never signals), and
//! the no-selection guard prompt.
//! CRABBY_TM_RENDER_STATE=tree renders the Processes tab in
//! parent/child tree mode (see below).
//! Tree mode and collapsed subtrees (by process name) persist
//! in ~/.config/crabby/task-manager.conf (CRABBY_TM_PREFS
//! overrides; empty disables); a collapsed name absent for
//! more than 30 consecutive launches is pruned as stale on
//! load and the pruning is reported in the status line.
//! Render/--once never read or write it, so screenshots stay
//! deterministic.
//! CRABBY_TM_RENDER_STATE=end-tree-confirm|force-tree-confirm
//! renders tree mode with the End tree / Force tree confirmation
//! armed (descendants listed; arms only, never signals).
//! CRABBY_TM_RENDER_STATE=history renders the History tab with
//! sample recorded usage, labelled as sample data.
//! CRABBY_TM_RENDER_STATE=insights|insights-alerts|paused renders
//! the Insights health tab (alerts = live snapshot at strict
//! sample thresholds) and the paused auto-refresh state.
//! CRABBY_TM_RENDER_STATE=a11y-focus renders keyboard focus on
//! End task for screenshot QA. =startup renders the Startup tab
//! with sample XDG entries and =startup-macos with sample
//! LaunchAgents and LaunchDaemons, labelled as sample data
//! (the live tab scans the real autostart directories);
//! =startup-empty renders a supported scan with no entries.
//!
//! The Startup tab lists login autostart apps: Linux XDG
//! `.desktop` files (user entries shadowing system ones,
//! Enable/Disable writing the user override — never editing a
//! system file), macOS LaunchAgents (only the user's own
//! plists toggle, via the `Disabled` key; system agents are
//! read-only) beside read-only LaunchDaemons, and Windows
//! Startup folders (user folder toggles via its `Disabled`
//! subfolder; common entries read-only).
//!
//! The Processes tab has a Tree toggle (Alt+T): rows group by
//! ppid with indentation, triangle expanders collapse/expand a
//! subtree, and Left/Right collapse/expand (or move to the
//! parent / first child). The sort key orders siblings; while
//! searching, collapse is ignored so a match is never hidden
//! and a match whose parent did not match shows as a root.
//! End tree (Shift+Delete, Alt+E) ends the selected process
//! and all its descendants children-first with SIGTERM after a
//! confirmation listing the descendant count and names; Force
//! tree (Ctrl+Shift+Delete, Alt+F) is the SIGKILL variant, armed
//! separately so arming one never confirms the other. PID 1,
//! this app and its ancestors are refused for both, and partial
//! failures are reported per pid instead of as a clean end.
//!
//! Keyboard / assistive tech (issue #9): Tab/Shift+Tab move
//! through theme, tabs, search, sort headers, visible process
//! rows and the process actions with a visible focus ring;
//! arrows move within roving groups (selection follows focus
//! in the process list), Enter/Space activates, and typing
//! searches while the search field is focused. Controls
//! register names/roles/states via `push_semantic`; the tree
//! is published to the AT-SPI bridge on Unix. Not yet verified
//! with a real screen reader.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use crabby_suite_ui::chrome as suite;
use crabby_suite_ui::{A11yKey, A11yKeyOutcome, HitMeta, SuiteA11y};
use crabby_task_manager::*;
use crabby_text::{AlphaBitmap, Font};
use foundation::{Color, Point, Rect};
use platform::{create_window, Event, Key, Modifiers, MouseButton, WindowConfig};
use render::{Framebuffer, Painter};
use ui::{Theme, ThemeKind};

const BRAND: Color = Color::rgb(0xf0, 0x64, 0x23);
/// Density-scaled (was const 30.0 at 100%).
fn row_h() -> f32 {
    30.0 / 40.0 * crabby_suite_ui::density_metrics().row_h
}
/// Density-scaled (was const 34.0 at 100%).
fn header_h() -> f32 {
    34.0 * crabby_suite_ui::current_density()
        .ui()
        .max(crabby_suite_ui::current_density().text())
}

// ---------- text (same glyph-cache approach as the explorer/shell) ----------
struct Text {
    font: Option<Font>,
    cache: RefCell<HashMap<(char, u32), (AlphaBitmap, f32)>>,
}
impl Text {
    fn load() -> Self {
        // Shared density/scale/text settings (Shell/Explorer
        // Settings) drive this app's text, buttons and rows.
        static DENSITY_ONCE: std::sync::Once = std::sync::Once::new();
        DENSITY_ONCE.call_once(|| {
            crabby_suite_ui::load_and_publish_density();
        });
        Self {
            font: crabby_text::load_ui_font(),
            cache: RefCell::new(HashMap::new()),
        }
    }
    fn width(&self, s: &str, size: f32) -> f32 {
        let size = size * crabby_suite_ui::current_density().text();
        self.font
            .as_ref()
            .map(|f| f.measure(s, size))
            .unwrap_or(s.len() as f32 * size * 0.55)
    }
    fn draw(&self, p: &mut Painter, s: &str, x: f32, baseline: f32, size: f32, color: Color) {
        let size = size * crabby_suite_ui::current_density().text();
        let Some(font) = &self.font else { return };
        let k = p.scale();
        let ds = size * k;
        let mut pen = x;
        for ch in s.chars() {
            let key = (ch, (ds * 16.0).round() as u32);
            let mut cache = self.cache.borrow_mut();
            if !cache.contains_key(&key) {
                let gid = font.glyph_id(ch);
                let adv = font.advance(gid) * size / font.units_per_em() as f32;
                cache.insert(key, (font.rasterize(gid, ds), adv));
            }
            let (bmp, adv) = &cache[&key];
            let adv = *adv;
            p.glyph_at(
                bmp,
                pen + bmp.left as f32 / k,
                baseline - bmp.top as f32 / k,
                color,
            );
            drop(cache);
            pen += adv;
        }
    }
    fn draw_right(
        &self,
        p: &mut Painter,
        s: &str,
        right: f32,
        baseline: f32,
        size: f32,
        color: Color,
    ) {
        self.draw(p, s, right - self.width(s, size), baseline, size, color);
    }
    fn draw_center(
        &self,
        p: &mut Painter,
        s: &str,
        cx: f32,
        baseline: f32,
        size: f32,
        color: Color,
    ) {
        self.draw(p, s, cx - self.width(s, size) / 2.0, baseline, size, color);
    }
    fn fit(&self, s: &str, size: f32, max: f32) -> String {
        if self.width(s, size) <= max {
            return s.into();
        }
        let mut out = String::new();
        for ch in s.chars() {
            if self.width(&out, size) + self.width("…", size) > max {
                break;
            }
            out.push(ch);
        }
        out.push('…');
        out
    }
}

// ---------- app state ----------

/// A process-changing action armed by a first click, executed
/// only by a second click on the same button for the same pid
/// (Escape or selecting another process disarms). Suspend and
/// priority changes are reversible, but suspending the wrong
/// process can stall everything waiting on it, so they share
/// End task's confirmation gate on every platform.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ConfirmAction {
    Kill(KillSignal),
    /// End the selected process and all descendants
    /// (children first) with this signal: Term = End tree,
    /// Kill = Force tree. Arming one never confirms the
    /// other. The plan is rebuilt at execute time from the
    /// then-current snapshot.
    EndTree(KillSignal),
    /// Suspend if `stopped` is false, resume if true; the state
    /// is captured at arm time so a process that changed state
    /// in between is re-armed, not toggled blindly.
    SuspendToggle {
        stopped: bool,
    },
    /// Priority step direction (true = raise priority).
    PriorityStep {
        raise: bool,
    },
    /// Efficiency mode toggle direction, captured at arm time.
    Efficiency {
        enable: bool,
    },
    /// Affinity preset index (see `affinity_presets`), captured
    /// at arm time so a second click applies what was named.
    Affinity {
        preset: u8,
    },
}

struct App {
    theme: Theme,
    snap: SystemSnapshot,
    tracker: Tracker,
    rows: Vec<ProcRow>, // sorted, unfiltered
    sort: SortKey,
    descending: bool,
    query: String,
    selected: Option<u32>,
    scroll: usize, // first visible row index (in filtered list)
    hover: Point,
    status: String,
    confirm: Option<(u32, ConfirmAction)>,
    /// Identity (pid+name+start) captured when the
    /// confirmation was armed. If the pid is reused before
    /// the second click, the identities differ and the
    /// action is refused and disarmed instead of signalling
    /// the new process that inherited the pid.
    confirm_identity: Option<ProcessIdentity>,
    last_refresh: Instant,
    tab: TabChoice,
    hits: suite::Hits,
    a11y: SuiteA11y,
    a11y_shared: ui::A11yShared,
    search_focus: bool,
    resources: ResourceTracker,
    res_snap: ResourceSnapshot,
    startup: StartupScan,
    startup_selected: Option<String>,
    startup_scroll: usize,
    /// Parent/child grouping of the process table (ppid tree).
    tree_mode: bool,
    /// Pids whose subtree is collapsed in tree mode.
    collapsed: HashSet<u32>,
    /// Collapsed subtrees keyed by process name: the
    /// persisted form (pids are reused across restarts).
    /// `collapsed` is this set resolved against current rows.
    collapsed_names: HashSet<String>,
    /// Consecutive launches each collapsed name was absent;
    /// names stale beyond the lib threshold are pruned on
    /// load so they cannot accumulate forever.
    collapsed_unseen: HashMap<String, u32>,
    /// Where tree preferences persist; `None` in tests and
    /// render mode, so neither touches the real config.
    prefs_path: Option<std::path::PathBuf>,
    /// Unknown prefs lines from load, written back on save.
    prefs_unknown_lines: Vec<String>,
    locale: Locale,
    details_open: bool,
    /// Cached deep inspection of the selected process, refreshed
    /// with the sampler while the Details panel is open.
    inspection: Option<ProcessInspection>,
    /// Alert thresholds for the Insights health report.
    thresholds: AlertThresholds,
    /// Latest health report, recomputed on every refresh.
    health: HealthReport,
    /// Auto-refresh interval seconds (1, 2 or 5).
    refresh_secs: u64,
    /// Auto-refresh paused (manual F5 still samples once).
    paused: bool,
    /// Recorded app usage history (Leap-3).
    history: UsageHistory,
    history_enabled: bool,
    /// Where history persists; `None` in tests/render and
    /// when the on-disk file was refused (never overwritten).
    history_path: Option<std::path::PathBuf>,
    history_selected: Option<String>,
    history_scroll: usize,
    history_clear_armed: bool,
    history_unsaved: u32,
}

impl App {
    fn new(theme: Theme, tab: TabChoice) -> Self {
        let a11y = SuiteA11y::load();
        let theme = a11y.theme(theme.kind);
        let mut app = Self {
            theme,
            snap: SystemSnapshot::default(),
            tracker: Tracker::new(),
            rows: Vec::new(),
            sort: SortKey::Cpu,
            descending: true,
            query: String::new(),
            selected: None,
            scroll: 0,
            hover: Point::new(-100.0, -100.0),
            status: String::new(),
            confirm: None,
            confirm_identity: None,
            last_refresh: Instant::now(),
            tab,
            hits: suite::Hits::default(),
            a11y,
            a11y_shared: ui::A11yShared::new(),
            search_focus: true,
            resources: ResourceTracker::new(),
            res_snap: ResourceSnapshot::default(),
            startup: scan_startup(),
            startup_selected: None,
            startup_scroll: 0,
            tree_mode: false,
            collapsed: HashSet::new(),
            collapsed_names: HashSet::new(),
            collapsed_unseen: HashMap::new(),
            prefs_path: None,
            prefs_unknown_lines: Vec::new(),
            locale: match std::env::var("CRABBY_TM_LOCALE") {
                Ok(v) if !v.trim().is_empty() => {
                    locale_from_env(|k| (k == "LC_ALL").then(|| v.clone()))
                }
                _ => locale_from_env(|k| std::env::var(k).ok()),
            },
            details_open: false,
            inspection: None,
            thresholds: AlertThresholds::default(),
            health: evaluate_health(
                &[],
                &SystemSnapshot::default(),
                0.0,
                AlertThresholds::default(),
            ),
            refresh_secs: 1,
            paused: false,
            history: UsageHistory::default(),
            history_enabled: true,
            history_path: None,
            history_selected: None,
            history_scroll: 0,
            history_clear_armed: false,
            history_unsaved: 0,
        };
        app.refresh();
        app
    }

    /// Re-sample everything. The rate interval is the real time
    /// since the previous refresh — a manual F5/click 200ms after
    /// the last sample must not divide by a pretend 1s (that
    /// understated every rate) nor by ~0.
    fn refresh(&mut self) {
        let dt_secs = self.last_refresh.elapsed().as_secs_f32();
        self.snap = sample_system();
        self.res_snap = sample_resources();
        self.resources.update(&self.res_snap, dt_secs);
        self.rows = self.tracker.update(&self.snap, dt_secs);
        sort_rows(&mut self.rows, self.sort, self.descending);
        self.health = evaluate_health(
            &self.rows,
            &self.snap,
            self.tracker.cpu_pct,
            self.thresholds,
        );
        if self.history_enabled {
            let at = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            if self.history.ingest(
                &self.rows,
                self.tracker.cpu_pct,
                self.snap.mem.used_pct(),
                self.snap.load.0,
                at,
                dt_secs as f64,
            ) {
                self.history_unsaved += 1;
                if self.history_unsaved >= 10 {
                    self.save_history_file();
                }
            }
        }
        if self.details_open {
            self.refresh_inspection();
        }
        self.apply_collapsed_names();
        self.last_refresh = Instant::now();
        // Keep selection if the process still exists.
        if let Some(pid) = self.selected {
            if !self.rows.iter().any(|r| r.proc.pid == pid) {
                self.selected = None;
                self.confirm = None;
            }
        }
        let n = filter_rows(&self.rows, &self.query).len();
        self.scroll = self.scroll.min(n.saturating_sub(1));
        if self.tab == TabChoice::Startup {
            self.rescan_startup();
        }
    }

    /// Re-read the autostart directories, keeping the selection
    /// when the entry still exists.
    fn rescan_startup(&mut self) {
        self.startup = scan_startup();
        if let Some(id) = &self.startup_selected {
            if !self.startup.entries.iter().any(|e| &e.id == id) {
                self.startup_selected = None;
            }
        }
        let n = self.visible_startup().len();
        self.startup_scroll = self.startup_scroll.min(n.saturating_sub(1));
    }

    fn visible_startup(&self) -> Vec<&StartupEntry> {
        filter_startup(&self.startup.entries, &self.query)
    }

    fn selected_startup(&self) -> Option<&StartupEntry> {
        let id = self.startup_selected.as_ref()?;
        self.startup.entries.iter().find(|e| &e.id == id)
    }

    fn visible_history(&self) -> Vec<AppUsage> {
        self.history.top(&self.query, usize::MAX)
    }

    fn move_history_selection(&mut self, delta: i32, page: usize) {
        let vis = self.visible_history();
        if vis.is_empty() {
            return;
        }
        let cur = self
            .history_selected
            .as_ref()
            .and_then(|n| vis.iter().position(|a| &a.name == n))
            .unwrap_or(0) as i32;
        let next = (cur + delta).clamp(0, vis.len() as i32 - 1) as usize;
        self.history_selected = Some(vis[next].name.clone());
        if next < self.history_scroll {
            self.history_scroll = next;
        } else if next >= self.history_scroll + page {
            self.history_scroll = next + 1 - page;
        }
    }

    /// Load persisted usage history (interactive only). A
    /// refused file is reported and never overwritten:
    /// recording continues in memory only.
    fn load_history_file(&mut self, path: std::path::PathBuf) {
        match load_history(&path) {
            Ok(h) => {
                // Keep samples recorded since launch (first
                // refresh) only when nothing was stored yet.
                if !h.is_empty() {
                    self.history = h;
                }
                self.history_path = Some(path);
            }
            Err(e) => {
                self.status = format!("{e} — recording in memory only this session");
            }
        }
    }

    /// Save history; returns the error (and sets the status
    /// line) on failure so callers like Clear do not report
    /// success over a stored file that still holds the data.
    fn save_history_file(&mut self) -> Option<String> {
        self.history_unsaved = 0;
        if let Some(path) = self.history_path.clone() {
            if let Err(e) = save_history(&path, &self.history) {
                self.status = format!("Usage history not saved: {e}");
                return Some(e);
            }
        }
        None
    }

    fn move_startup_selection(&mut self, delta: i32, page: usize) {
        let vis = self.visible_startup();
        if vis.is_empty() {
            return;
        }
        let cur = self
            .startup_selected
            .as_ref()
            .and_then(|id| vis.iter().position(|e| &e.id == id))
            .unwrap_or(0) as i32;
        let next = (cur + delta).clamp(0, vis.len() as i32 - 1) as usize;
        self.startup_selected = Some(vis[next].id.clone());
        if next < self.startup_scroll {
            self.startup_scroll = next;
        } else if next >= self.startup_scroll + page {
            self.startup_scroll = next + 1 - page;
        }
    }

    /// Enable/disable the selected startup app (XDG user
    /// override, or the `Disabled` key of a user LaunchAgent;
    /// see `startup::set_startup_enabled`).
    /// Reversible and scoped to the user's own config, so unlike
    /// End task it does not need the two-step confirm; the
    /// status line reports exactly which file was written.
    fn toggle_selected_startup(&mut self) {
        let Some(entry) = self.selected_startup().cloned() else {
            self.status = tr(self.locale, "select_startup_first").into();
            return;
        };
        let user_dir = self.startup.user_dir.clone();
        self.status = match set_startup_enabled(&entry, !entry.status.is_enabled(), &user_dir) {
            Ok(m) => m,
            Err(e) => e,
        };
        self.rescan_startup();
    }

    /// Rows in display order. Flat mode is the sorted, filtered
    /// list; tree mode flattens the ppid hierarchy (siblings in
    /// sort order, collapsed subtrees hidden). While searching,
    /// collapse is ignored so matches are never hidden, and a
    /// match whose parent did not match becomes a root.
    fn visible_entries(&self) -> Vec<TreeRow<'_>> {
        let filtered = filter_rows(&self.rows, &self.query);
        if !self.tree_mode {
            return filtered
                .into_iter()
                .map(|row| TreeRow {
                    row,
                    depth: 0,
                    child_count: 0,
                    expanded: true,
                })
                .collect();
        }
        let refs = filtered;
        let empty = HashSet::new();
        let collapsed = if self.query.trim().is_empty() {
            &self.collapsed
        } else {
            &empty
        };
        tree_rows_refs(&refs, collapsed)
    }

    fn visible(&self) -> Vec<&ProcRow> {
        self.visible_entries().into_iter().map(|e| e.row).collect()
    }

    fn toggle_tree_mode(&mut self) {
        self.tree_mode = !self.tree_mode;
        self.scroll = 0;
        self.status = if self.tree_mode {
            "Tree view: children under their parent · Left/Right collapse/expand".into()
        } else {
            tr(self.locale, "flat_view").into()
        };
        self.save_tree_prefs();
    }

    /// Collapse/expand one subtree; selection follows the
    /// collapsed ancestor if it was hidden inside.
    fn toggle_collapsed(&mut self, pid: u32) {
        // Collapsed state is per process name (the persisted
        // form): toggling one same-named parent toggles them
        // all, so runtime and persisted state cannot drift.
        let name = self
            .rows
            .iter()
            .find(|r| r.proc.pid == pid)
            .map(|r| r.proc.name.clone());
        if self.collapsed.remove(&pid) {
            if let Some(name) = &name {
                self.collapsed_names.remove(name);
                self.collapsed_unseen.remove(name);
                let same: Vec<u32> = self
                    .rows
                    .iter()
                    .filter(|r| &r.proc.name == name)
                    .map(|r| r.proc.pid)
                    .collect();
                for other in same {
                    self.collapsed.remove(&other);
                }
            }
        } else {
            self.collapsed.insert(pid);
            if let Some(name) = &name {
                self.collapsed_names.insert(name.clone());
                self.collapsed_unseen.remove(name);
                self.apply_collapsed_names();
            }
            if let Some(sel) = self.selected {
                if sel != pid && !self.visible().iter().any(|r| r.proc.pid == sel) {
                    self.select(pid);
                }
            }
        }
        let n = self.visible().len();
        self.scroll = self.scroll.min(n.saturating_sub(1));
        self.save_tree_prefs();
    }

    /// Resolve persisted collapsed names against current
    /// rows. Names with no running process stay in
    /// `collapsed_names` (retained for when it next starts,
    /// until stale-pruned on load). The pid set is rebuilt
    /// from scratch each refresh: a collapsed process that
    /// exited must not leave its pid collapsed for whatever
    /// unrelated process reuses that pid.
    fn apply_collapsed_names(&mut self) {
        self.collapsed.clear();
        if self.collapsed_names.is_empty() {
            return;
        }
        for row in &self.rows {
            if self.collapsed_names.contains(&row.proc.name) {
                self.collapsed.insert(row.proc.pid);
            }
        }
    }

    /// Load persisted tree preferences from `path` and apply
    /// them to the current snapshot. Called only from the
    /// interactive entry point: tests and render mode keep
    /// `prefs_path: None` and never touch the real config.
    fn load_tree_prefs(&mut self, path: std::path::PathBuf, apply_tab: bool) {
        let mut prefs = load_tree_prefs(&path);
        self.prefs_path = Some(path);
        self.prefs_unknown_lines = std::mem::take(&mut prefs.unknown_lines);
        // One aging step per launch, against the first
        // sample: present names reset, absent names age,
        // names absent too long are pruned as stale. The
        // aged state is written back so counts survive even
        // if the user never toggles anything this launch.
        let present: std::collections::BTreeSet<String> =
            self.rows.iter().map(|r| r.proc.name.clone()).collect();
        let pruned = age_collapsed_names(&mut prefs, &present);
        self.tree_mode = prefs.tree_mode;
        if let Some(sort) = prefs.sort {
            self.sort = sort;
        }
        if let Some(d) = prefs.descending {
            self.descending = d;
        }
        if apply_tab {
            if let Some(tab) = prefs.tab {
                self.tab = tab;
            }
        }
        if let Some(t) = prefs.thresholds {
            self.thresholds = t;
        }
        if let Some(secs) = prefs.refresh_secs {
            self.refresh_secs = secs;
        }
        if let Some(paused) = prefs.paused {
            self.paused = paused;
        }
        if let Some(enabled) = prefs.history_enabled {
            self.history_enabled = enabled;
        }
        self.health = evaluate_health(
            &self.rows,
            &self.snap,
            self.tracker.cpu_pct,
            self.thresholds,
        );
        sort_rows(&mut self.rows, self.sort, self.descending);
        self.collapsed_names = prefs.collapsed_names.into_iter().collect();
        self.collapsed_unseen = prefs.collapsed_unseen.into_iter().collect();
        self.collapsed.clear();
        self.apply_collapsed_names();
        if !pruned.is_empty() {
            // Cap the named list: up to MAX_COLLAPSED_NAMES
            // names could prune at once, and the status line
            // is one line.
            let shown = pruned.len().min(4);
            let mut list = pruned[..shown].join(", ");
            if pruned.len() > shown {
                list.push_str(&format!(", and {} more", pruned.len() - shown));
            }
            self.status = format!(
                "Pruned {} stale collapsed subtree{} not seen in {} launches: {}",
                pruned.len(),
                if pruned.len() == 1 { "" } else { "s" },
                MAX_COLLAPSED_UNSEEN_LAUNCHES,
                list
            );
        }
        // Write back only when aging had state to age: with
        // no collapsed names there is nothing to persist,
        // and an unreadable/corrupt prefs file (parsed as
        // defaults) must not be silently overwritten -- or
        // a fresh config created -- just for launching.
        if !self.collapsed_names.is_empty() || !pruned.is_empty() {
            self.save_tree_prefs();
        }
    }

    /// Best-effort save after a tree toggle. A failure is
    /// appended to the status line, never fatal: the toggle
    /// itself already took effect.
    fn save_tree_prefs(&mut self) {
        let Some(path) = self.prefs_path.clone() else {
            return;
        };
        let prefs = TreePrefs {
            tree_mode: self.tree_mode,
            collapsed_names: self.collapsed_names.iter().cloned().collect(),
            collapsed_unseen: self
                .collapsed_unseen
                .iter()
                .filter(|(name, count)| **count > 0 && self.collapsed_names.contains(*name))
                .map(|(name, count)| (name.clone(), *count))
                .collect(),
            sort: Some(self.sort),
            descending: Some(self.descending),
            tab: Some(self.tab),
            thresholds: Some(self.thresholds),
            refresh_secs: Some(self.refresh_secs),
            paused: Some(self.paused),
            history_enabled: Some(self.history_enabled),
            unknown_lines: self.prefs_unknown_lines.clone(),
        };
        if let Err(e) = save_tree_prefs(&path, &prefs) {
            self.status = format!("{} (tree preferences not saved: {e})", self.status);
        }
    }

    /// Left/Right in tree mode: Right expands a collapsed
    /// parent, else moves to its first child; Left collapses
    /// an expanded parent, else moves to the parent row.
    fn tree_arrow(&mut self, expand: bool) -> bool {
        let Some(pid) = self.selected else {
            return false;
        };
        let entries = self.visible_entries();
        let Some(pos) = entries.iter().position(|e| e.row.proc.pid == pid) else {
            return false;
        };
        let entry = entries[pos];
        if expand {
            if entry.child_count > 0 && !entry.expanded {
                self.toggle_collapsed(pid);
            } else if entry.child_count > 0 {
                if let Some(child) = entries.get(pos + 1) {
                    let cpid = child.row.proc.pid;
                    self.select(cpid);
                    self.a11y.focus(&format!("proc:{cpid}"));
                }
            }
        } else if entry.child_count > 0 && entry.expanded && self.query.trim().is_empty() {
            self.toggle_collapsed(pid);
        } else if entry.depth > 0 {
            // Nearest preceding row one level up is the parent.
            if let Some(parent) = entries[..pos]
                .iter()
                .rev()
                .find(|e| e.depth + 1 == entry.depth)
            {
                let ppid = parent.row.proc.pid;
                self.select(ppid);
                self.a11y.focus(&format!("proc:{ppid}"));
            }
        }
        true
    }

    fn selected_row(&self) -> Option<&ProcRow> {
        let pid = self.selected?;
        self.rows.iter().find(|r| r.proc.pid == pid)
    }

    /// Deep-inspect the selected process only if it is still
    /// the instance the selected row names. A pid reused since
    /// the snapshot yields no inspection (and an honest status)
    /// rather than the replacement process's exe/cwd/fd paths
    /// displayed under the previous process's name.
    fn refresh_inspection(&mut self) {
        let Some(identity) = self.selected_row().map(|r| ProcessIdentity::of(&r.proc)) else {
            self.inspection = None;
            return;
        };
        match inspect_process_verified(&identity) {
            Ok(insp) => self.inspection = Some(insp),
            Err(e) => {
                self.inspection = None;
                self.status = e;
            }
        }
    }

    fn select(&mut self, pid: u32) {
        if self.selected != Some(pid) {
            self.confirm = None;
            if self.details_open {
                self.inspection = self
                    .rows
                    .iter()
                    .find(|r| r.proc.pid == pid)
                    .map(|r| ProcessIdentity::of(&r.proc))
                    .and_then(|id| inspect_process_verified(&id).ok());
            }
        }
        self.selected = Some(pid);
    }

    fn move_selection(&mut self, delta: i32, page: usize) {
        let vis = self.visible();
        if vis.is_empty() {
            return;
        }
        let cur = self
            .selected
            .and_then(|pid| vis.iter().position(|r| r.proc.pid == pid))
            .unwrap_or(0) as i32;
        let next = (cur + delta).clamp(0, vis.len() as i32 - 1) as usize;
        let pid = vis[next].proc.pid;
        self.select(pid);
        if next < self.scroll {
            self.scroll = next;
        } else if next >= self.scroll + page {
            self.scroll = next + 1 - page;
        }
    }

    /// Capture the selected row's identity at arm time.
    fn arm_identity(&mut self) {
        self.confirm_identity = self.selected_row().map(|r| ProcessIdentity::of(&r.proc));
    }

    /// At execute time: the armed identity must still be the
    /// selected row's identity. On mismatch (pid reused, or
    /// the row vanished) disarm, explain, and refuse.
    fn confirm_identity_ok(&mut self) -> bool {
        let Some(armed) = self.confirm_identity.clone() else {
            return true; // armed before identity capture existed (tests)
        };
        let current = self.selected_row().map(|r| ProcessIdentity::of(&r.proc));
        if current.as_ref() == Some(&armed) {
            return true;
        }
        self.confirm = None;
        self.confirm_identity = None;
        self.status = format!(
            "Refusing: pid {} is no longer {} (the process changed since the              confirmation was armed; a reused pid is never signalled).",
            armed.pid, armed.name
        );
        false
    }

    /// Two-step kill: first call arms confirmation, second executes.
    fn request_kill(&mut self, signal: KillSignal) {
        let Some(pid) = self.selected else {
            self.status = tr(self.locale, "select_process_first").into();
            return;
        };
        // Row-aware guard: protected kernel/system and
        // Windows critical processes refuse here, before the
        // confirmation arms, not as a failed taskkill later.
        let guard = match self.selected_row() {
            Some(row) => kill_guard_row(row, std::process::id()),
            None => kill_guard(pid, std::process::id()),
        };
        if let Err(e) = guard {
            self.status = e;
            self.confirm = None;
            return;
        }
        if self.confirm == Some((pid, ConfirmAction::Kill(signal))) {
            if !self.confirm_identity_ok() {
                return;
            }
            self.confirm = None;
            let identity = self.confirm_identity.take();
            self.status = match &identity {
                Some(id) => kill_process_verified(id, signal),
                None => kill_process(pid, signal),
            }
            .map_or_else(|e| e, |m| m);
            // Give the process a moment, then show the result honestly.
            std::thread::sleep(Duration::from_millis(150));
            self.refresh();
        } else {
            self.confirm = Some((pid, ConfirmAction::Kill(signal)));
            self.arm_identity();
            let name = self
                .selected_row()
                .map(|r| r.proc.name.clone())
                .unwrap_or_default();
            self.status = format!(
                "End {name} (pid {pid}) with {}? Click again to confirm.",
                signal.platform_label()
            );
        }
    }

    /// Two-step end-tree: first call arms with a confirmation
    /// listing descendant count/names, second executes
    /// children-first through `kill` (the real guarded path
    /// in the app, a mock in tests). Returns true when it
    /// executed. Safety refusals (PID 1, self, ancestors of
    /// self) come from `end_tree_plan` and never arm.
    fn request_end_tree_with(
        &mut self,
        signal: KillSignal,
        kill: &mut dyn FnMut(&ProcessIdentity, KillSignal) -> Result<String, String>,
    ) -> bool {
        let Some(pid) = self.selected else {
            self.status = tr(self.locale, "select_process_first").into();
            return false;
        };
        let plan = match end_tree_plan(&self.rows, pid, std::process::id()) {
            Ok(plan) => plan,
            Err(e) => {
                self.status = e;
                self.confirm = None;
                return false;
            }
        };
        if self.confirm == Some((pid, ConfirmAction::EndTree(signal))) {
            if !self.confirm_identity_ok() {
                return false;
            }
            self.confirm = None;
            self.confirm_identity = None;
            self.status =
                match end_process_tree_with(&self.rows, pid, std::process::id(), signal, kill) {
                    Ok(report) => report.summary(),
                    Err(e) => e,
                };
            true
        } else {
            self.confirm = Some((pid, ConfirmAction::EndTree(signal)));
            self.arm_identity();
            let n = plan.descendant_count();
            let (verb, button, warning) = if signal == KillSignal::Kill {
                (
                    "Force-kill tree",
                    "Force tree",
                    " SIGKILL cannot be caught; unsaved work lost.",
                )
            } else {
                ("End tree", "End tree", "")
            };
            self.status = if n == 0 {
                format!(
                    "{verb}: {} (pid {pid}), no descendants, with {}?{warning} Click {button} again to confirm.",
                    plan.root_name,
                    signal.platform_label()
                )
            } else {
                format!(
                    "{verb}: {} (pid {pid}) + {n} descendant{} ({}) with {}, children first?{warning} Click {button} again to confirm.",
                    plan.root_name,
                    if n == 1 { "" } else { "s" },
                    plan.descendant_names(6),
                    signal.platform_label()
                )
            };
            false
        }
    }

    fn request_end_tree(&mut self, signal: KillSignal) {
        if self.request_end_tree_with(signal, &mut |identity, sig| {
            kill_process_verified(identity, sig)
        }) {
            // Give the tree a moment, then show the result honestly.
            std::thread::sleep(Duration::from_millis(150));
            let status = self.status.clone();
            self.refresh();
            self.status = status;
        }
    }

    /// Suspend or resume the selection, depending on its
    /// current state (SIGSTOP/SIGCONT on Unix,
    /// NtSuspendProcess/NtResumeProcess on Windows).
    /// Confirmation-gated like End task: first click arms,
    /// second click on the same button executes.
    fn request_suspend_toggle(&mut self) {
        let Some(row) = self.selected_row() else {
            self.status = tr(self.locale, "select_process_first").into();
            return;
        };
        let (pid, name, stopped) = (
            row.proc.pid,
            row.proc.name.clone(),
            matches!(row.proc.state, 'T' | 't'),
        );
        if let Err(e) = kill_guard(pid, std::process::id()) {
            self.status = e;
            self.confirm = None;
            return;
        }
        let action = ConfirmAction::SuspendToggle { stopped };
        if self.confirm == Some((pid, action)) {
            if !self.confirm_identity_ok() {
                return;
            }
            self.confirm = None;
            let identity = self.confirm_identity.take();
            let signal = if stopped {
                KillSignal::Cont
            } else {
                KillSignal::Stop
            };
            self.status = match match &identity {
                Some(id) => kill_process_verified(id, signal),
                None => kill_process(pid, signal),
            } {
                Ok(_) => format!(
                    "{} {name} (pid {pid}).",
                    if stopped { "Resumed" } else { "Suspended" }
                ),
                Err(e) => e,
            };
            self.refresh();
        } else {
            self.confirm = Some((pid, action));
            self.arm_identity();
            self.status = if stopped {
                format!("Resume {name} (pid {pid})? Click Resume again to confirm.")
            } else {
                format!("Suspend {name} (pid {pid})? Click Suspend again to confirm.")
            };
        }
    }

    /// Step the selection's priority up or down (nice -/+ 5 on
    /// Unix, one priority class on Windows; see
    /// `priority_step_preview`). Confirmation-gated like End
    /// task; the armed prompt names the exact target. The OS
    /// enforces privilege; failures are reported, never hidden.
    fn request_priority_step(&mut self, raise: bool) {
        let Some(row) = self.selected_row() else {
            self.status = tr(self.locale, "select_process_first").into();
            return;
        };
        let (pid, name) = (row.proc.pid, row.proc.name.clone());
        if let Err(e) = kill_guard(pid, std::process::id()) {
            self.status = e;
            self.confirm = None;
            return;
        }
        let action = ConfirmAction::PriorityStep { raise };
        if self.confirm == Some((pid, action)) {
            if !self.confirm_identity_ok() {
                return;
            }
            self.confirm = None;
            let identity = self.confirm_identity.take();
            self.status = match identity
                .as_ref()
                .map_or(Ok(()), verify_process_identity)
                .and_then(|()| step_process_priority(pid, raise))
            {
                Ok(m) => m,
                Err(e) => e,
            };
            self.refresh();
            return;
        }
        match priority_step_preview(pid, raise) {
            Ok((current, target)) => {
                self.confirm = Some((pid, action));
                self.arm_identity();
                self.status = format!(
                    "{name} priority {current} -> {target}? Click {} again to confirm.",
                    if raise {
                        tr(self.locale, "priority_up")
                    } else {
                        tr(self.locale, "priority_down")
                    }
                );
            }
            Err(e) => {
                self.confirm = None;
                self.status = e;
            }
        }
    }

    /// Toggle efficiency mode (nice 19 / Idle class) for the
    /// selection. Two-step confirmation like every other
    /// process-changing action; the armed prompt names the
    /// exact current -> target priority.
    fn request_efficiency_toggle(&mut self) {
        let Some(row) = self.selected_row() else {
            self.status = tr(self.locale, "select_process_first").into();
            return;
        };
        let (pid, name) = (row.proc.pid, row.proc.name.clone());
        if let Err(e) = kill_guard(pid, std::process::id()) {
            self.status = e;
            self.confirm = None;
            return;
        }
        let enable = efficiency_state(pid) != EfficiencyState::On;
        let action = ConfirmAction::Efficiency { enable };
        if self.confirm == Some((pid, action)) {
            if !self.confirm_identity_ok() {
                return;
            }
            self.confirm = None;
            let identity = self.confirm_identity.take();
            self.status = match identity
                .as_ref()
                .map_or(Ok(()), verify_process_identity)
                .and_then(|()| set_efficiency_mode(pid, enable))
            {
                Ok((_, m)) => m,
                Err(e) => e,
            };
            self.refresh();
            return;
        }
        match efficiency_preview(pid, enable) {
            Ok((current, target)) => {
                self.confirm = Some((pid, action));
                self.arm_identity();
                self.status = format!(
                    "{name} efficiency mode {} ({current} -> {target})? Click {} again to confirm.",
                    if enable { "on" } else { "off" },
                    tr(self.locale, "efficiency")
                );
            }
            Err(e) => {
                self.confirm = None;
                self.status = e;
            }
        }
    }

    /// Cycle CPU affinity through the presets (All CPUs ->
    /// First half -> CPU 0 only -> All). The preset is captured
    /// at arm time; the second click applies exactly what the
    /// prompt named. Linux-only backend for now; other
    /// platforms refuse honestly at arm time.
    fn request_affinity_cycle(&mut self) {
        let Some(row) = self.selected_row() else {
            self.status = tr(self.locale, "select_process_first").into();
            return;
        };
        let (pid, name) = (row.proc.pid, row.proc.name.clone());
        if let Err(e) = kill_guard(pid, std::process::id()) {
            self.status = e;
            self.confirm = None;
            return;
        }
        let online = (self.snap.cores.len() as u32).max(1);
        let presets = affinity_presets(online);
        // Next preset after the one matching the current mask;
        // an unmatched mask cycles to All CPUs first.
        let current = process_affinity(pid);
        let next = match &current {
            Some(mask) => presets
                .iter()
                .position(|(_, cpus)| cpus == mask)
                .map(|i| (i + 1) % presets.len())
                .unwrap_or(0),
            None => 0,
        };
        let action = ConfirmAction::Affinity { preset: next as u8 };
        if let Some((armed_pid, ConfirmAction::Affinity { preset })) = self.confirm {
            if armed_pid == pid {
                if !self.confirm_identity_ok() {
                    return;
                }
                self.confirm = None;
                let identity = self.confirm_identity.take();
                let (label, cpus) = &presets[(preset as usize).min(presets.len() - 1)];
                self.status = match identity
                    .as_ref()
                    .map_or(Ok(()), verify_process_identity)
                    .and_then(|()| set_affinity(pid, cpus))
                {
                    Ok(m) => format!("{m} ({label})"),
                    Err(e) => e,
                };
                self.refresh();
                return;
            }
        }
        if current.is_none() && !cfg!(target_os = "linux") {
            self.confirm = None;
            self.status = "CPU affinity is not available on this platform in this app yet".into();
            return;
        }
        self.confirm = Some((pid, action));
        self.arm_identity();
        let (label, cpus) = &presets[next];
        self.status = format!(
            "{name} affinity {} -> {label} (CPUs {})? Click {} again to confirm.",
            current
                .as_ref()
                .map(|m| format_cpu_list(m))
                .unwrap_or_else(|| "unknown".into()),
            format_cpu_list(cpus),
            tr(self.locale, "affinity")
        );
    }

    fn export_snapshot(&mut self) {
        let dir = std::env::var_os("CRABBY_TM_EXPORT_DIR")
            .map(std::path::PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(std::path::PathBuf::from))
            .unwrap_or_else(|| std::path::PathBuf::from("."));
        let write_unique =
            |stem: &str, ext: &str, body: &str| -> Result<std::path::PathBuf, String> {
                for n in 1..=999u32 {
                    let name = if n == 1 {
                        format!("{stem}.{ext}")
                    } else {
                        format!("{stem}-{n}.{ext}")
                    };
                    let path = dir.join(name);
                    match write_new_export(&path, body) {
                        Ok(()) => return Ok(path),
                        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                        Err(e) => return Err(e.to_string()),
                    }
                }
                Err("too many existing snapshots".into())
            };
        // Write sequentially and report partial success as
        // partial: files already written stay, and the status
        // names them instead of a bare "Export failed".
        // Selected process gets its diagnostic report too
        // (local export for the machine's own user, so paths
        // are included and the header says so; the agent verb
        // is redacted by default).
        let report_job = self.selected.and_then(|pid| {
            build_process_report(
                &self.rows,
                pid,
                self.inspection.as_ref(),
                &self.health.findings,
                ReportOptions {
                    include_paths: true,
                    ..ReportOptions::default()
                },
            )
            .map(|report| {
                (
                    format!("crabby-task-manager-process-{pid}"),
                    "txt".to_string(),
                    report.text,
                )
            })
        });
        let mut jobs: Vec<(String, String, String)> = vec![
            (
                "crabby-task-manager-snapshot".into(),
                "csv".into(),
                export_csv(&self.rows),
            ),
            (
                "crabby-task-manager-snapshot".into(),
                "json".into(),
                export_json(&self.rows, &self.snap),
            ),
            (
                "crabby-task-manager-findings".into(),
                "csv".into(),
                export_findings_csv(&self.health),
            ),
            (
                "crabby-task-manager-history".into(),
                "csv".into(),
                export_history_csv(&self.history),
            ),
        ];
        if let Some(job) = report_job {
            jobs.push(job);
        }
        let mut written: Vec<std::path::PathBuf> = Vec::new();
        let mut failure: Option<String> = None;
        for (stem, ext, body) in &jobs {
            match write_unique(stem, ext, body) {
                Ok(path) => written.push(path),
                Err(e) => {
                    failure = Some(e);
                    break;
                }
            }
        }
        self.status = match failure {
            None => format!(
                "Exported {} processes, {} findings and usage history to {}",
                self.rows.len(),
                self.health.findings.len(),
                written
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            Some(e) if written.is_empty() => format!("Export failed: {e}"),
            Some(e) => format!(
                "Export partially failed: {e}; already written: {}",
                written
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        };
    }

    fn activate(&mut self, id: &str) {
        if let Some(name) = id.strip_prefix("theme:") {
            if let Some(kind) = suite::theme_from_str(name) {
                self.theme = self.a11y.theme(kind);
                self.status = format!("{} theme", suite::theme_name(kind));
            }
            return;
        }
        if let Some(n) = id.strip_prefix("tab:") {
            self.tab = match n {
                "0" => TabChoice::Processes,
                "1" => TabChoice::Performance,
                "2" => TabChoice::Resource,
                "3" => TabChoice::Startup,
                "4" => TabChoice::Insights,
                _ => TabChoice::History,
            };
            if self.tab == TabChoice::Startup {
                self.rescan_startup();
            }
            self.save_tree_prefs();
            return;
        }
        if let Some(pid) = id.strip_prefix("proc:").and_then(|n| n.parse::<u32>().ok()) {
            self.select(pid);
            return;
        }
        if let Some(pid) = id
            .strip_prefix("tree-expander:")
            .and_then(|n| n.parse::<u32>().ok())
        {
            self.select(pid);
            self.toggle_collapsed(pid);
            return;
        }
        if let Some(pid) = id
            .strip_prefix("finding:")
            .and_then(|n| n.parse::<u32>().ok())
        {
            // A finding naming a process jumps to it in the table.
            self.tab = TabChoice::Processes;
            self.query.clear();
            self.select(pid);
            return;
        }
        if let Some(id) = id.strip_prefix("startup:") {
            self.startup_selected = Some(id.to_string());
            return;
        }
        if let Some(name) = id.strip_prefix("history-app:") {
            if self.history_selected.as_deref() == Some(name) {
                // Second activation jumps to the live rows.
                self.tab = TabChoice::Processes;
                self.query = name.to_string();
                self.scroll = 0;
            } else {
                self.history_selected = Some(name.to_string());
            }
            return;
        }
        match id {
            "tree-toggle" if self.tab == TabChoice::Processes => self.toggle_tree_mode(),
            "details-toggle" if self.tab == TabChoice::Processes => {
                self.details_open = !self.details_open;
                if self.details_open {
                    self.refresh_inspection();
                } else {
                    self.inspection = None;
                }
            }
            "export-snapshot" => self.export_snapshot(),
            "pause-toggle" => {
                self.paused = !self.paused;
                self.status = if self.paused {
                    format!("{} — F5 samples once", tr(self.locale, "paused"))
                } else {
                    tr(self.locale, "refreshed").into()
                };
                if !self.paused {
                    self.refresh();
                }
                self.save_tree_prefs();
            }
            "interval-cycle" => {
                self.refresh_secs = match self.refresh_secs {
                    1 => 2,
                    2 => 5,
                    _ => 1,
                };
                self.status = format!("Auto-refresh every {}s", self.refresh_secs);
                self.save_tree_prefs();
            }
            "alert-sooner" | "alert-later" => {
                self.thresholds = self.thresholds.stepped(id == "alert-sooner");
                self.health = evaluate_health(
                    &self.rows,
                    &self.snap,
                    self.tracker.cpu_pct,
                    self.thresholds,
                );
                self.status = self.thresholds.summary_label();
                self.save_tree_prefs();
            }
            "refresh" => {
                self.refresh();
                self.status = tr(self.locale, "refreshed").into();
            }
            "search" => self.search_focus = true,
            "sort:name" => self.set_sort(SortKey::Name),
            "sort:pid" => self.set_sort(SortKey::Pid),
            "sort:cpu" => self.set_sort(SortKey::Cpu),
            "sort:memory" => self.set_sort(SortKey::Memory),
            "sort:threads" => self.set_sort(SortKey::Threads),
            "sort:time" => self.set_sort(SortKey::CpuTime),
            // Process actions only exist on the Processes tab;
            // elsewhere they register disabled and never fire.
            "suspend" if self.tab == TabChoice::Processes => self.request_suspend_toggle(),
            "prio-down" if self.tab == TabChoice::Processes => self.request_priority_step(false),
            "prio-up" if self.tab == TabChoice::Processes => self.request_priority_step(true),
            "efficiency-toggle" if self.tab == TabChoice::Processes => {
                self.request_efficiency_toggle()
            }
            "affinity-cycle" if self.tab == TabChoice::Processes => self.request_affinity_cycle(),
            "end-task" if self.tab == TabChoice::Processes => self.request_kill(KillSignal::Term),
            "end-tree" if self.tab == TabChoice::Processes => {
                self.request_end_tree(KillSignal::Term)
            }
            "force-tree" if self.tab == TabChoice::Processes => {
                self.request_end_tree(KillSignal::Kill)
            }
            "force-kill" if self.tab == TabChoice::Processes => self.request_kill(KillSignal::Kill),
            "startup-toggle" if self.tab == TabChoice::Startup => self.toggle_selected_startup(),
            "history-record-toggle" if self.tab == TabChoice::History => {
                self.history_enabled = !self.history_enabled;
                self.history_clear_armed = false;
                let save_err = if self.history_enabled {
                    None
                } else {
                    self.save_history_file()
                };
                self.status = if let Some(e) = save_err {
                    format!("Usage-history recording off, but stored history was not saved: {e}")
                } else if self.history_enabled {
                    "Usage-history recording on (names only, while this app runs)".into()
                } else {
                    "Usage-history recording off; stored history kept".into()
                };
                self.save_tree_prefs();
            }
            "history-clear" if self.tab == TabChoice::History => {
                if self.history_clear_armed {
                    self.history.clear();
                    self.history_selected = None;
                    self.history_scroll = 0;
                    self.history_clear_armed = false;
                    self.status = match self.save_history_file() {
                        None => "Usage history cleared".into(),
                        Some(e) => format!(
                            "Usage history cleared in memory only; the stored \
                             file still holds it ({e})"
                        ),
                    };
                } else {
                    self.history_clear_armed = true;
                    self.status =
                        "Clear all recorded usage history? Activate again to confirm".into();
                }
            }
            _ => {}
        }
        if id != "search" {
            self.search_focus = self.a11y.focused_id() == Some("search");
        }
    }

    fn after_focus_move(&mut self, outcome: A11yKeyOutcome) {
        if let A11yKeyOutcome::Focused(id) = outcome {
            self.search_focus = id == "search";
            // Tab strip and process list follow focus, matching
            // the platform tab/list patterns; other controls
            // wait for Enter/Space.
            if id.starts_with("tab:")
                || id.starts_with("proc:")
                || id.starts_with("startup:")
                || id.starts_with("history-app:")
            {
                self.activate(&id);
            }
        }
    }

    fn handle_key(&mut self, key: Key, modifiers: Modifiers, page: usize) -> bool {
        if modifiers.alt {
            if let Key::Char(c) = key {
                let outcome = self.a11y.handle_key(A11yKey::AccessKey(c));
                let moved = matches!(outcome, A11yKeyOutcome::Focused(_));
                self.after_focus_move(outcome);
                return moved;
            }
        }
        match key {
            Key::Tab => {
                let outcome = self.a11y.handle_key(if modifiers.shift {
                    A11yKey::ShiftTab
                } else {
                    A11yKey::Tab
                });
                self.after_focus_move(outcome);
                true
            }
            Key::Enter | Key::Space if !self.search_focus => {
                match self.a11y.handle_key(if key == Key::Enter {
                    A11yKey::Enter
                } else {
                    A11yKey::Space
                }) {
                    A11yKeyOutcome::Activate(id) => {
                        self.activate(&id);
                        true
                    }
                    _ => false,
                }
            }
            Key::Left | Key::Right
                if self.tree_mode
                    && self.tab == TabChoice::Processes
                    && (self.search_focus
                        || self
                            .a11y
                            .focused_id()
                            .is_some_and(|id| id.starts_with("proc:"))) =>
            {
                if self.selected.is_none() {
                    if let Some(first) = self.visible().first() {
                        let pid = first.proc.pid;
                        self.select(pid);
                    }
                }
                self.tree_arrow(key == Key::Right)
            }
            Key::Left
            | Key::Right
            | Key::Up
            | Key::Down
            | Key::Home
            | Key::End
            | Key::PageUp
            | Key::PageDown
                if !self.search_focus && self.a11y.focused_id().is_some() =>
            {
                let nav = match key {
                    Key::Left => A11yKey::Left,
                    Key::Right => A11yKey::Right,
                    Key::Up => A11yKey::Up,
                    Key::Down => A11yKey::Down,
                    Key::Home => A11yKey::Home,
                    Key::End => A11yKey::End,
                    Key::PageUp => A11yKey::PageUp,
                    _ => A11yKey::PageDown,
                };
                let outcome = self.a11y.handle_key(nav);
                self.after_focus_move(outcome);
                true
            }
            Key::Escape => {
                if self.history_clear_armed {
                    self.history_clear_armed = false;
                    self.status.clear();
                } else if self.confirm.is_some() {
                    self.confirm = None;
                    self.status.clear();
                } else if !self.query.is_empty() {
                    self.query.clear();
                    self.scroll = 0;
                } else if !self.search_focus {
                    self.search_focus = true;
                    self.a11y.focus("search");
                }
                true
            }
            Key::Backspace if self.search_focus => {
                self.query.pop();
                self.scroll = 0;
                true
            }
            Key::Down if self.search_focus => {
                if self.tab == TabChoice::Startup {
                    self.move_startup_selection(1, page);
                } else if self.tab == TabChoice::History {
                    self.move_history_selection(1, page);
                } else {
                    self.move_selection(1, page);
                }
                true
            }
            Key::Up if self.search_focus => {
                if self.tab == TabChoice::Startup {
                    self.move_startup_selection(-1, page);
                } else if self.tab == TabChoice::History {
                    self.move_history_selection(-1, page);
                } else {
                    self.move_selection(-1, page);
                }
                true
            }
            Key::PageDown if self.search_focus => {
                if self.tab == TabChoice::Startup {
                    self.move_startup_selection(page as i32, page);
                } else if self.tab == TabChoice::History {
                    self.move_history_selection(page as i32, page);
                } else {
                    self.move_selection(page as i32, page);
                }
                true
            }
            Key::PageUp if self.search_focus => {
                if self.tab == TabChoice::Startup {
                    self.move_startup_selection(-(page as i32), page);
                } else if self.tab == TabChoice::History {
                    self.move_history_selection(-(page as i32), page);
                } else {
                    self.move_selection(-(page as i32), page);
                }
                true
            }
            Key::Home if self.search_focus => {
                if self.tab == TabChoice::Startup {
                    self.startup_scroll = 0;
                    if let Some(first) = self.visible_startup().first() {
                        self.startup_selected = Some(first.id.clone());
                    }
                } else {
                    self.scroll = 0;
                    if let Some(first) = self.visible().first() {
                        let pid = first.proc.pid;
                        self.select(pid);
                    }
                }
                true
            }
            Key::End if self.search_focus => {
                if self.tab == TabChoice::Startup {
                    let n = self.visible_startup().len();
                    if n > 0 {
                        self.move_startup_selection(n as i32, page);
                    }
                } else {
                    let n = self.visible().len();
                    if n > 0 {
                        self.move_selection(n as i32, page);
                    }
                }
                true
            }
            Key::Delete
                if modifiers.shift && modifiers.primary() && self.tab == TabChoice::Processes =>
            {
                self.request_end_tree(KillSignal::Kill);
                true
            }
            Key::Delete if modifiers.shift && self.tab == TabChoice::Processes => {
                self.request_end_tree(KillSignal::Term);
                true
            }
            Key::Delete if self.search_focus && self.tab == TabChoice::Processes => {
                self.request_kill(KillSignal::Term);
                true
            }
            Key::F(6) => {
                self.tab = self.tab.next();
                let id = match self.tab {
                    TabChoice::Processes => "tab:0",
                    TabChoice::Performance => "tab:1",
                    TabChoice::Resource => "tab:2",
                    TabChoice::Startup => "tab:3",
                    TabChoice::Insights => "tab:4",
                    TabChoice::History => "tab:5",
                };
                self.a11y.focus(id);
                self.search_focus = false;
                if self.tab == TabChoice::Startup {
                    self.rescan_startup();
                }
                self.save_tree_prefs();
                true
            }
            Key::F(5) => {
                self.refresh();
                true
            }
            Key::Char('r') if modifiers.primary() => {
                self.refresh();
                true
            }
            _ => false,
        }
    }

    fn poll_a11y_commands(&mut self) -> bool {
        let commands = self.a11y_shared.drain_commands();
        if commands.is_empty() {
            return false;
        }
        for command in commands {
            match command {
                ui::A11yCommand::Activate { action_id } => {
                    self.a11y.pointer_focus(&action_id);
                    self.search_focus = action_id == "search";
                    self.activate(&action_id);
                }
                ui::A11yCommand::Focus { action_id } => {
                    if self.a11y.focus(&action_id) {
                        self.search_focus = action_id == "search";
                        if action_id.starts_with("tab:")
                            || action_id.starts_with("proc:")
                            || action_id.starts_with("startup:")
                            || action_id.starts_with("history-app:")
                        {
                            self.activate(&action_id);
                        }
                    }
                }
                ui::A11yCommand::SetText { action_id, text } if action_id == "search" => {
                    self.query = text.chars().take(128).collect();
                    self.scroll = 0;
                    self.search_focus = true;
                }
                ui::A11yCommand::SelectChild {
                    action_id, index, ..
                } => {
                    let tree = self
                        .a11y
                        .semantic_tree("Crabby Task Manager", Rect::new(0.0, 0.0, 1180.0, 760.0));
                    let mut stack = vec![&tree];
                    let mut target = None;
                    while let Some(node) = stack.pop() {
                        if node.action_id.as_deref() == Some(action_id.as_str()) {
                            target = node.children.get(index).and_then(|c| c.action_id.clone());
                            break;
                        }
                        stack.extend(node.children.iter());
                    }
                    if let Some(id) = target {
                        self.a11y.pointer_focus(&id);
                        self.search_focus = id == "search";
                        self.activate(&id);
                    }
                }
                _ => {}
            }
        }
        true
    }

    fn set_sort(&mut self, key: SortKey) {
        if self.sort == key {
            self.descending = !self.descending;
        } else {
            self.sort = key;
            self.descending = key != SortKey::Name;
        }
        sort_rows(&mut self.rows, self.sort, self.descending);
        self.scroll = 0;
        self.save_tree_prefs();
    }
}

// ---------- layout (shared by draw + click) ----------
struct Layout {
    theme_btns: [Rect; 3],
    refresh_btn: Rect,
    cards: [Rect; 4],
    tabs: [Rect; 6],
    search: Rect,
    tree_btn: Rect,
    details_btn: Rect,
    export_btn: Rect,
    pause_btn: Rect,
    interval_btn: Rect,
    table: Rect,
    header: Rect,
    rows_area: Rect,
    suspend_btn: Rect,
    prio_down_btn: Rect,
    prio_up_btn: Rect,
    end_btn: Rect,
    end_tree_btn: Rect,
    force_tree_btn: Rect,
    force_btn: Rect,
    footer: Rect,
}

fn layout(w: f32, h: f32) -> Layout {
    let pad = 24.0;
    let theme_w = 64.0 * 3.0;
    let refresh_btn = Rect::new(w - pad - 92.0, 20.0, 92.0, 36.0);
    let tx = refresh_btn.x() - 12.0 - theme_w;
    let theme_btns = [
        Rect::new(tx, 20.0, 64.0, 36.0),
        Rect::new(tx + 64.0, 20.0, 64.0, 36.0),
        Rect::new(tx + 128.0, 20.0, 64.0, 36.0),
    ];
    let card_y = 84.0;
    let card_h = 118.0;
    let card_w = (w - pad * 2.0 - 36.0) / 4.0;
    let cards = [
        Rect::new(pad, card_y, card_w, card_h),
        Rect::new(pad + (card_w + 12.0), card_y, card_w, card_h),
        Rect::new(pad + (card_w + 12.0) * 2.0, card_y, card_w, card_h),
        Rect::new(pad + (card_w + 12.0) * 3.0, card_y, card_w, card_h),
    ];
    let tab_y = card_y + card_h + 14.0;
    let tabs = [
        Rect::new(pad, tab_y, 126.0, 38.0),
        Rect::new(pad + 134.0, tab_y, 138.0, 38.0),
        Rect::new(pad + 280.0, tab_y, 176.0, 38.0),
        Rect::new(pad + 464.0, tab_y, 112.0, 38.0),
        Rect::new(pad + 584.0, tab_y, 112.0, 38.0),
        Rect::new(pad + 704.0, tab_y, 112.0, 38.0),
    ];
    let search = Rect::new(pad, tab_y + 50.0, 360.0, 38.0);
    let tree_btn = Rect::new(search.right() + 12.0, tab_y + 50.0, 104.0, 38.0);
    let details_btn = Rect::new(tree_btn.right() + 8.0, tab_y + 50.0, 104.0, 38.0);
    let export_btn = Rect::new(details_btn.right() + 8.0, tab_y + 50.0, 104.0, 38.0);
    let pause_btn = Rect::new(w - pad - 212.0, tab_y + 50.0, 100.0, 38.0);
    let interval_btn = Rect::new(w - pad - 104.0, tab_y + 50.0, 104.0, 38.0);
    let footer_h = 84.0;
    let table_y = search.bottom() + 14.0;
    let table = Rect::new(pad, table_y, w - pad * 2.0, h - table_y - footer_h - 16.0);
    let header = Rect::new(table.x(), table.y(), table.width(), header_h());
    let rows_area = Rect::new(
        table.x(),
        table.y() + header_h(),
        table.width(),
        table.height() - header_h(),
    );
    let footer = Rect::new(pad, h - footer_h - 8.0, w - pad * 2.0, footer_h);
    // Seven footer buttons; widths shrink a little from the
    // original six so Force tree fits without crowding the
    // status/hint text on the left.
    let force_btn = Rect::new(footer.right() - 104.0, footer.bottom() - 42.0, 104.0, 38.0);
    let force_tree_btn = Rect::new(
        force_btn.x() - 10.0 - 104.0,
        footer.bottom() - 42.0,
        104.0,
        38.0,
    );
    let end_tree_btn = Rect::new(
        force_tree_btn.x() - 10.0 - 104.0,
        footer.bottom() - 42.0,
        104.0,
        38.0,
    );
    let end_btn = Rect::new(
        end_tree_btn.x() - 10.0 - 132.0,
        footer.bottom() - 42.0,
        132.0,
        38.0,
    );
    let prio_up_btn = Rect::new(
        end_btn.x() - 10.0 - 92.0,
        footer.bottom() - 42.0,
        92.0,
        38.0,
    );
    let prio_down_btn = Rect::new(
        prio_up_btn.x() - 8.0 - 92.0,
        footer.bottom() - 42.0,
        92.0,
        38.0,
    );
    let suspend_btn = Rect::new(
        prio_down_btn.x() - 10.0 - 104.0,
        footer.bottom() - 42.0,
        104.0,
        38.0,
    );
    Layout {
        theme_btns,
        refresh_btn,
        cards,
        tabs,
        search,
        tree_btn,
        details_btn,
        export_btn,
        pause_btn,
        interval_btn,
        table,
        header,
        rows_area,
        suspend_btn,
        prio_down_btn,
        prio_up_btn,
        end_btn,
        end_tree_btn,
        force_tree_btn,
        force_btn,
        footer,
    }
}

/// Column right-edges (Name is left-aligned and flexible).
struct Cols {
    name_x: f32,
    name_w: f32,
    pid_r: f32,
    user_x: f32,
    state_x: f32,
    cpu_r: f32,
    mem_r: f32,
    threads_r: f32,
    time_r: f32,
    // header click zones
    zones: [(SortKey, Rect); 6],
}

fn columns(table: Rect, header_y: f32) -> Cols {
    let right = table.right() - 16.0;
    let time_r = right;
    let threads_r = time_r - 86.0;
    let mem_r = threads_r - 82.0;
    let cpu_r = mem_r - 104.0;
    let state_x = cpu_r - 118.0;
    let user_x = state_x - 104.0;
    let pid_r = user_x - 16.0;
    let name_x = table.x() + 16.0;
    let name_w = (pid_r - 76.0 - name_x).max(80.0);
    let zone = |x: f32, w: f32| Rect::new(x, header_y, w, header_h());
    Cols {
        name_x,
        name_w,
        pid_r,
        user_x,
        state_x,
        cpu_r,
        mem_r,
        threads_r,
        time_r,
        zones: [
            (SortKey::Name, zone(name_x - 8.0, name_w + 8.0)),
            (SortKey::Pid, zone(pid_r - 64.0, 72.0)),
            (SortKey::Cpu, zone(cpu_r - 68.0, 76.0)),
            (SortKey::Memory, zone(mem_r - 84.0, 92.0)),
            (SortKey::Threads, zone(threads_r - 66.0, 74.0)),
            (SortKey::CpuTime, zone(time_r - 78.0, 86.0)),
        ],
    }
}

fn visible_count(l: &Layout) -> usize {
    ((l.rows_area.height() / row_h()).floor() as usize).max(1)
}

// ---------- drawing ----------
fn panel(app: &App, p: &mut Painter, r: Rect, radius: f32) {
    let t = &app.theme;
    if t.is_glass() {
        p.shadow(
            r,
            radius,
            Point::new(0.0, 6.0),
            18.0,
            Color::BLACK.with_alpha(90),
        );
        p.glass_panel(r, radius, t.content, 6.0);
    } else {
        p.rounded_rect(r, radius, t.content);
    }
    p.border(r, radius, 1.0, t.border);
}

fn sparkline(p: &mut Painter, r: Rect, history: &[f32], color: Color, grid: Color) {
    for i in 1..=3 {
        let y = r.y() + r.height() * i as f32 / 4.0;
        p.line(Point::new(r.x(), y), Point::new(r.right(), y), 1.0, grid);
    }
    if history.len() < 2 {
        return;
    }
    let n = history.len();
    let pt = |i: usize| {
        Point::new(
            r.x() + r.width() * i as f32 / (n - 1).max(1) as f32,
            r.bottom() - (history[i].clamp(0.0, 100.0) / 100.0) * r.height(),
        )
    };
    // Area fill under the line (vertical strokes, cheap and smooth).
    for i in 0..history.len() {
        let top = pt(i);
        p.line(
            Point::new(top.x, r.bottom()),
            top,
            (r.width() / n.max(1) as f32).max(1.0),
            color.with_alpha(36),
        );
    }
    for i in 1..history.len() {
        p.line(pt(i - 1), pt(i), 2.0, color);
    }
    let last = pt(history.len() - 1);
    p.circle(last, 3.0, color);
}

fn meter(p: &mut Painter, r: Rect, pct: f32, fill: Color, track: Color) {
    p.rounded_rect(r, r.height() / 2.0, track);
    let w =
        (r.width() * (pct.clamp(0.0, 100.0) / 100.0)).max(if pct > 0.0 { r.height() } else { 0.0 });
    if w > 0.0 {
        p.rounded_rect(
            Rect::new(r.x(), r.y(), w.min(r.width()), r.height()),
            r.height() / 2.0,
            fill,
        );
    }
}

/// Alert-threshold stepper buttons on the Insights tab,
/// shared by draw + hit registration.
fn insights_buttons(l: &Layout) -> (Rect, Rect) {
    let y = l.table.bottom() - 54.0;
    (
        Rect::new(l.table.x() + 18.0, y, 150.0, 38.0),
        Rect::new(l.table.x() + 176.0, y, 150.0, 38.0),
    )
}

/// History tab buttons (record toggle / clear / export),
/// shared by draw + hit registration.
fn history_buttons(l: &Layout) -> (Rect, Rect, Rect) {
    let y = l.table.bottom() - 54.0;
    (
        Rect::new(l.table.x() + 18.0, y, 170.0, 38.0),
        Rect::new(l.table.x() + 196.0, y, 170.0, 38.0),
        Rect::new(l.table.x() + 374.0, y, 150.0, 38.0),
    )
}

/// History rows geometry, shared by draw + hit registration.
fn history_row_rect(l: &Layout, i: usize) -> Rect {
    Rect::new(
        l.table.x() + 12.0,
        l.table.y() + 172.0 + i as f32 * 26.0,
        l.table.width() - 24.0,
        24.0,
    )
}

fn history_visible_rows(l: &Layout) -> usize {
    let avail = l.table.bottom() - 64.0 - (l.table.y() + 172.0);
    ((avail / 26.0).floor() as usize).max(1)
}

fn register_hits(
    app: &App,
    l: &Layout,
    rows: &[(u32, String, f32, u64, String, usize, usize, bool)],
    hits: &mut suite::Hits,
) {
    hits.clear();
    for (i, (name, kind)) in [
        ("Light", ThemeKind::Light),
        ("Dark", ThemeKind::Dark),
        ("Glass", ThemeKind::Glass),
    ]
    .iter()
    .enumerate()
    {
        let on = app.theme.kind == *kind;
        hits.push_semantic(
            l.theme_btns[i],
            format!("theme:{}", name.to_ascii_lowercase()),
            HitMeta::button(format!("{name} theme"))
                .role(ui::Role::RadioButton)
                .group("Theme")
                .selected(on)
                .checked(on),
        );
    }
    hits.push_semantic(
        l.refresh_btn,
        "refresh",
        HitMeta::button(tr(app.locale, "refresh"))
            .access_key('r')
            .shortcut("F5"),
    );
    for (i, tab) in [
        TabChoice::Processes,
        TabChoice::Performance,
        TabChoice::Resource,
        TabChoice::Startup,
        TabChoice::Insights,
        TabChoice::History,
    ]
    .iter()
    .enumerate()
    {
        hits.push_semantic(
            l.tabs[i],
            format!("tab:{i}"),
            HitMeta::button(tr(app.locale, tab.name()))
                .role(ui::Role::Tab)
                .group("Task Manager tabs")
                .selected(app.tab == *tab)
                .shortcut("F6"),
        );
    }
    let summaries = [
        format!(
            "CPU {:.0} percent, {} cores, load {:.2}",
            app.tracker.cpu_pct,
            app.snap.cores.len(),
            app.snap.load.0
        ),
        format!(
            "Memory {:.0} percent, {} of {}",
            app.snap.mem.used_pct(),
            human_kb(app.snap.mem.used_kb()),
            human_kb(app.snap.mem.total_kb)
        ),
        if app.snap.mem.swap_total_kb > 0 {
            format!("Swap {:.0} percent", app.snap.mem.swap_used_pct())
        } else {
            "Swap none configured".into()
        },
        format!(
            "System, {} processes, {} threads, up {}",
            app.snap.procs.len(),
            app.snap.thread_count(),
            human_duration(app.snap.uptime_secs)
        ),
    ];
    for (rect, label) in l.cards.iter().zip(summaries) {
        hits.push_semantic(
            *rect,
            format!("summary:{}", label.split(',').next().unwrap_or("System")),
            HitMeta::button(label).role(ui::Role::Group).disabled(true),
        );
    }
    hits.push_semantic(
        l.search,
        "search",
        HitMeta::button(if app.query.is_empty() {
            match app.tab {
                TabChoice::Startup => tr(app.locale, "search_startup").to_string(),
                TabChoice::History => tr(app.locale, "search_history").to_string(),
                TabChoice::Resource => tr(app.locale, "filter_resources").to_string(),
                _ => tr(app.locale, "search_processes").to_string(),
            }
        } else {
            format!("Search, {}", app.query)
        })
        .role(ui::Role::TextField)
        .access_key('s'),
    );
    if app.tab == TabChoice::Processes {
        hits.push_semantic(
            l.tree_btn,
            "tree-toggle",
            HitMeta::button("Tree view, group processes by parent")
                .role(ui::Role::ToggleButton)
                .checked(app.tree_mode)
                .selected(app.tree_mode)
                .access_key('t'),
        );
        hits.push_semantic(
            l.details_btn,
            "details-toggle",
            HitMeta::button(tr(app.locale, "details"))
                .role(ui::Role::ToggleButton)
                .checked(app.details_open)
                .selected(app.details_open)
                .access_key('d'),
        );
        hits.push_semantic(
            l.export_btn,
            "export-snapshot",
            HitMeta::button(tr(app.locale, "export")).access_key('x'),
        );
        let cols = columns(l.table, l.header.y());
        for (key, zone) in cols.zones {
            let id = match key {
                SortKey::Name => "sort:name",
                SortKey::Pid => "sort:pid",
                SortKey::Cpu => "sort:cpu",
                SortKey::Memory => "sort:memory",
                SortKey::Threads => "sort:threads",
                SortKey::CpuTime => "sort:time",
            };
            hits.push_semantic(
                zone,
                id,
                HitMeta::button(format!(
                    "Sort by {}{}",
                    key.label(),
                    if app.sort == key {
                        if app.descending {
                            ", descending"
                        } else {
                            ", ascending"
                        }
                    } else {
                        ""
                    }
                ))
                .group("Sort columns")
                .selected(app.sort == key),
            );
        }
        for (i, (pid, name, cpu, rss, state, depth, child_count, expanded)) in
            rows.iter().enumerate()
        {
            let rect = Rect::new(
                l.table.x() + 6.0,
                l.rows_area.y() + 4.0 + i as f32 * row_h(),
                l.table.width() - 12.0,
                row_h() - 2.0,
            );
            // Tree semantics: machine-readable expanded/level
            // via HitMeta, plus the same facts in the label
            // for bridges that only expose name/state.
            let tree_label = if app.tree_mode {
                format!(
                    ", level {}{}",
                    depth + 1,
                    if *child_count > 0 {
                        format!(
                            ", {} {}, {}",
                            child_count,
                            if *child_count == 1 {
                                "child"
                            } else {
                                "children"
                            },
                            if *expanded { "expanded" } else { "collapsed" }
                        )
                    } else {
                        String::new()
                    }
                )
            } else {
                String::new()
            };
            hits.push_semantic(
                rect,
                format!("proc:{pid}"),
                HitMeta::button(format!(
                    "{name}, pid {pid}, {state}, CPU {cpu:.1} percent, memory {}{tree_label}",
                    human_kb(*rss)
                ))
                .role(if app.tree_mode {
                    ui::Role::TreeItem
                } else {
                    ui::Role::ListItem
                })
                .group("Processes")
                .selected(app.selected == Some(*pid))
                .expanded(if app.tree_mode && *child_count > 0 {
                    Some(*expanded)
                } else {
                    None
                })
                .level(if app.tree_mode {
                    Some(*depth as u32 + 1)
                } else {
                    None
                }),
            );
            if app.tree_mode && *child_count > 0 {
                let indent = (*depth).min(10) as f32 * 18.0;
                hits.push_semantic(
                    Rect::new(
                        cols.name_x + indent,
                        rect.y(),
                        24.0,
                        rect.height().max(24.0),
                    ),
                    format!("tree-expander:{pid}"),
                    HitMeta::button(format!(
                        "{} {name} subtree",
                        if *expanded { "Collapse" } else { "Expand" }
                    ))
                    .role(ui::Role::ToggleButton)
                    .checked(*expanded)
                    .expanded(Some(*expanded)),
                );
            }
        }
    }
    hits.push_semantic(
        l.pause_btn,
        "pause-toggle",
        HitMeta::button(if app.paused {
            format!("{}, resume auto-refresh", tr(app.locale, "paused"))
        } else {
            format!("{}, pause auto-refresh", tr(app.locale, "pause"))
        })
        .role(ui::Role::ToggleButton)
        .checked(app.paused)
        .selected(app.paused),
    );
    hits.push_semantic(
        l.interval_btn,
        "interval-cycle",
        HitMeta::button(format!(
            "Auto-refresh interval, every {} seconds, activate to change",
            app.refresh_secs
        )),
    );
    if app.tab == TabChoice::Insights {
        let (sooner, later) = insights_buttons(l);
        hits.push_semantic(
            sooner,
            "alert-sooner",
            HitMeta::button(format!(
                "{}, {}",
                tr(app.locale, "alert_sooner"),
                app.thresholds.summary_label()
            )),
        );
        hits.push_semantic(
            later,
            "alert-later",
            HitMeta::button(tr(app.locale, "alert_later")),
        );
        hits.push_semantic(
            Rect::new(
                l.table.x() + 18.0,
                l.table.y() + 12.0,
                l.table.width() - 36.0,
                30.0,
            ),
            "health-summary",
            HitMeta::button(format!(
                "{}, {}",
                tr(app.locale, "health"),
                app.health.summary_label()
            ))
            .role(ui::Role::StatusBar)
            .disabled(true),
        );
        for (i, f) in app.health.findings.iter().take(12).enumerate() {
            if let Some(pid) = f.pid {
                hits.push_semantic(
                    Rect::new(
                        l.table.x() + 12.0,
                        l.table.y() + 84.0 + i as f32 * 30.0,
                        l.table.width() * 0.58,
                        28.0,
                    ),
                    format!("finding:{pid}"),
                    HitMeta::button(format!(
                        "{} finding, {}, activate to show the process",
                        f.severity.label(),
                        f.message
                    ))
                    .role(ui::Role::ListItem)
                    .group("Findings"),
                );
            }
        }
    }
    if app.tab == TabChoice::History {
        hits.push_semantic(
            Rect::new(
                l.table.x() + 18.0,
                l.table.y() + 12.0,
                l.table.width() - 36.0,
                30.0,
            ),
            "history-summary",
            HitMeta::button(format!(
                "{}, {}",
                tr(app.locale, "usage_history"),
                app.history.summary_label()
            ))
            .role(ui::Role::StatusBar)
            .disabled(true),
        );
        let total = app.history.total_cpu_secs();
        for (i, a) in app
            .visible_history()
            .iter()
            .skip(app.history_scroll)
            .take(history_visible_rows(l))
            .enumerate()
        {
            hits.push_semantic(
                history_row_rect(l, i),
                format!("history-app:{}", a.name),
                HitMeta::button(format!(
                    "{}, {}, activate again to show live processes",
                    a.name,
                    app_usage_label(a, total)
                ))
                .role(ui::Role::ListItem)
                .group("Recorded apps")
                .selected(app.history_selected.as_deref() == Some(a.name.as_str())),
            );
        }
        let (record, clear, export) = history_buttons(l);
        hits.push_semantic(
            record,
            "history-record-toggle",
            HitMeta::button(if app.history_enabled {
                format!(
                    "{}, activate to stop recording",
                    tr(app.locale, "recording")
                )
            } else {
                format!("{}, activate to record", tr(app.locale, "record_off"))
            })
            .role(ui::Role::ToggleButton)
            .checked(app.history_enabled)
            .selected(app.history_enabled),
        );
        hits.push_semantic(
            clear,
            "history-clear",
            HitMeta::button(if app.history_clear_armed {
                tr(app.locale, "confirm_clear_history").to_string()
            } else {
                tr(app.locale, "clear_history").to_string()
            })
            .disabled(app.history.is_empty()),
        );
        hits.push_semantic(
            export,
            "export-snapshot",
            HitMeta::button(tr(app.locale, "export")),
        );
    }
    if app.tab == TabChoice::Startup {
        let page = visible_count(l);
        for (i, entry) in app
            .visible_startup()
            .iter()
            .skip(app.startup_scroll)
            .take(page)
            .enumerate()
        {
            let rect = Rect::new(
                l.table.x() + 6.0,
                l.rows_area.y() + 4.0 + i as f32 * row_h(),
                l.table.width() - 12.0,
                row_h() - 2.0,
            );
            hits.push_semantic(
                rect,
                format!("startup:{}", entry.id),
                HitMeta::button(format!(
                    "{}, {}, {}, {} source{}",
                    entry.name,
                    entry.kind.label(),
                    entry.status.label(),
                    entry.source.label(),
                    entry
                        .restriction_label()
                        .map(|r| format!(", {r}"))
                        .unwrap_or_default()
                ))
                .role(ui::Role::ListItem)
                .group("Startup apps")
                .selected(app.startup_selected.as_deref() == Some(entry.id.as_str())),
            );
        }
        let toggle_label = match app.selected_startup() {
            Some(e) if e.status.is_enabled() => format!("Disable {}", e.name),
            Some(e) => format!("Enable {}", e.name),
            None => "Enable or disable selected startup app".to_string(),
        };
        hits.push_semantic(
            l.end_btn,
            "startup-toggle",
            HitMeta::button(toggle_label)
                .disabled(app.selected_startup().is_none_or(|e| !e.can_toggle())),
        );
    }
    let has_sel = app.selected.is_some() && app.tab == TabChoice::Processes;
    let stopped = app
        .selected_row()
        .map(|r| matches!(r.proc.state, 'T' | 't'))
        .unwrap_or(false);
    let priority_known = app.selected.and_then(process_priority_label).is_some();
    let armed = |a: ConfirmAction| app.confirm.map(|(_, c)| c) == Some(a);
    // End tree's label names the descendant count so assistive
    // tech hears the blast radius before arming.
    let tree_label = |signal: KillSignal| match app.selected {
        Some(pid) if has_sel => match end_tree_plan(&app.rows, pid, std::process::id()) {
            Ok(plan) if armed(ConfirmAction::EndTree(signal)) => format!(
                "Confirm {} tree, {} plus {} descendants, {}",
                if signal == KillSignal::Kill {
                    "force-kill"
                } else {
                    "end"
                },
                plan.root_name,
                plan.descendant_count(),
                signal.platform_label()
            ),
            Ok(plan) => format!(
                "{} tree, {} plus {} descendants, {}",
                if signal == KillSignal::Kill {
                    "Force-kill"
                } else {
                    "End"
                },
                plan.root_name,
                plan.descendant_count(),
                signal.platform_label()
            ),
            Err(_) => format!(
                "{} tree, refused for this process",
                if signal == KillSignal::Kill {
                    "Force-kill"
                } else {
                    "End"
                }
            ),
        },
        _ => {
            if signal == KillSignal::Kill {
                tr(app.locale, "force_tree").to_string()
            } else {
                tr(app.locale, "end_tree").to_string()
            }
        }
    };
    let end_tree_label = tree_label(KillSignal::Term);
    let force_tree_label = tree_label(KillSignal::Kill);
    let buttons: [(Rect, &str, String, bool); 7] = [
        (
            l.suspend_btn,
            "suspend",
            if armed(ConfirmAction::SuspendToggle { stopped }) {
                if stopped {
                    tr(app.locale, "confirm_resume").to_string()
                } else {
                    tr(app.locale, "confirm_suspend").to_string()
                }
            } else if stopped {
                tr(app.locale, "resume").to_string()
            } else {
                tr(app.locale, "suspend").to_string()
            },
            has_sel,
        ),
        (
            l.prio_down_btn,
            "prio-down",
            if armed(ConfirmAction::PriorityStep { raise: false }) {
                tr(app.locale, "confirm_priority_down").to_string()
            } else {
                tr(app.locale, "priority_down").to_string()
            },
            has_sel && priority_known,
        ),
        (
            l.prio_up_btn,
            "prio-up",
            if armed(ConfirmAction::PriorityStep { raise: true }) {
                tr(app.locale, "confirm_priority_up").to_string()
            } else {
                tr(app.locale, "priority_up").to_string()
            },
            has_sel && priority_known,
        ),
        (
            l.end_btn,
            "end-task",
            if armed(ConfirmAction::Kill(KillSignal::Term)) {
                tr(app.locale, "confirm_end_task").to_string()
            } else {
                tr(app.locale, "end_task").to_string()
            },
            has_sel,
        ),
        (l.end_tree_btn, "end-tree", end_tree_label, has_sel),
        (l.force_tree_btn, "force-tree", force_tree_label, has_sel),
        (
            l.force_btn,
            "force-kill",
            if armed(ConfirmAction::Kill(KillSignal::Kill)) {
                tr(app.locale, "confirm_force_kill").to_string()
            } else {
                tr(app.locale, "force_kill").to_string()
            },
            has_sel,
        ),
    ];
    if app.tab != TabChoice::Startup {
        for (rect, id, label, enabled) in buttons {
            let mut meta = HitMeta::button(label).disabled(!enabled);
            if id == "end-tree" {
                meta = meta.access_key('e').shortcut("Shift+Delete");
            }
            if id == "force-tree" {
                meta = meta.access_key('f').shortcut("Ctrl+Shift+Delete");
            }
            hits.push_semantic(rect, id, meta);
        }
    }
    if app.tab == TabChoice::Processes && app.details_open && app.selected.is_some() {
        let (eff_btn, aff_btn) = details_button_rects(details_panel_rect(l));
        let eff_armed = matches!(app.confirm, Some((_, ConfirmAction::Efficiency { .. })));
        let aff_armed = matches!(app.confirm, Some((_, ConfirmAction::Affinity { .. })));
        hits.push_semantic(
            eff_btn,
            "efficiency-toggle",
            HitMeta::button(if eff_armed {
                tr(app.locale, "confirm_efficiency").to_string()
            } else {
                tr(app.locale, "efficiency").to_string()
            }),
        );
        hits.push_semantic(
            aff_btn,
            "affinity-cycle",
            HitMeta::button(if aff_armed {
                tr(app.locale, "confirm_affinity").to_string()
            } else {
                tr(app.locale, "affinity").to_string()
            }),
        );
    }
    hits.push_semantic(
        l.footer,
        "status",
        HitMeta::button(if app.status.is_empty() {
            tr(app.locale, "status").to_string()
        } else {
            format!("Status, {}", app.status)
        })
        .role(ui::Role::StatusBar)
        .disabled(true),
    );
}

fn draw(app: &mut App, text: &Text, fb: &mut Framebuffer, w: f32, h: f32, scale: f32) {
    let t = &app.theme;
    let l = layout(w, h);
    let pal = app.a11y.palette(t.kind);
    let mut p = Painter::new(fb);
    p.set_scale(scale);

    suite::draw_background(&mut p, w, h, t.kind, &pal);

    // OS header band (shared suite chrome) drawn after subtitle below.
    let sub = format!(
        "{}  ·  {} processes  ·  {} threads  ·  up {}",
        hostname(),
        app.snap.procs.len(),
        app.snap.thread_count(),
        human_duration(app.snap.uptime_secs)
    );

    suite::draw_os_header(
        &mut p,
        w,
        "Crabby Task Manager",
        &sub,
        t.kind,
        &pal,
        l.theme_btns,
        l.refresh_btn,
        l.refresh_btn.contains(app.hover),
        &|p, s, x, y, size, c| text.draw(p, s, x, y, size, c),
        &|s, size| text.width(s, size),
    );

    draw_cards(app, text, &mut p, &l);
    draw_tabs(app, text, &mut p, &l);

    // Search + result count.
    let s = l.search;
    suite::field_surface(&mut p, s, &pal, app.search_focus);
    p.circle_border(
        Point::new(s.x() + 20.0, s.center().y - 2.0),
        6.0,
        1.8,
        t.text_faint,
    );
    p.line(
        Point::new(s.x() + 24.5, s.center().y + 2.5),
        Point::new(s.x() + 29.0, s.center().y + 7.0),
        1.8,
        t.text_faint,
    );
    if app.query.is_empty() {
        text.draw(
            &mut p,
            match app.tab {
                TabChoice::Resource => tr(app.locale, "filter_hint"),
                TabChoice::Startup => tr(app.locale, "search_startup"),
                TabChoice::History => tr(app.locale, "search_history"),
                _ => tr(app.locale, "search_hint"),
            },
            s.x() + 38.0,
            s.center().y + 5.0,
            14.0,
            t.text_faint,
        );
    } else {
        text.draw(
            &mut p,
            &text.fit(&app.query, 14.0, s.width() - 52.0),
            s.x() + 38.0,
            s.center().y + 5.0,
            14.0,
            t.text,
        );
    }
    let entries = app.visible_entries();
    let vis: Vec<&ProcRow> = entries.iter().map(|e| e.row).collect();
    let count_label = match app.tab {
        TabChoice::Processes if app.query.is_empty() => {
            if app.tree_mode && vis.len() < app.rows.len() {
                format!(
                    "{} of {} processes shown · sorted by {} · tree",
                    vis.len(),
                    app.rows.len(),
                    app.sort.label()
                )
            } else {
                format!(
                    "{} processes · sorted by {}{}",
                    vis.len(),
                    app.sort.label(),
                    if app.tree_mode { " · tree" } else { "" }
                )
            }
        }
        TabChoice::Processes => format!("{} of {} processes match", vis.len(), app.rows.len()),
        TabChoice::Performance => format!(
            "CPU {:.0}% · memory {:.0}% · {} cores",
            app.tracker.cpu_pct,
            app.snap.mem.used_pct(),
            app.snap.cores.len()
        ),
        TabChoice::Resource => app.resources.summary_label(),
        TabChoice::Startup if app.query.is_empty() => app.startup.summary_label(),
        TabChoice::Startup => format!(
            "{} of {} startup apps match",
            app.visible_startup().len(),
            app.startup.entries.len()
        ),
        TabChoice::Insights => format!(
            "{} · {}",
            tr(app.locale, "health"),
            app.health.summary_label()
        ),
        TabChoice::History => app.history.summary_label(),
    };
    // Fitted between the search-row controls and the
    // pause/interval buttons: a long summary must not draw
    // over either.
    text.draw_right(
        &mut p,
        &text.fit(
            &count_label,
            13.0,
            (l.pause_btn.x()
                - if app.tab == TabChoice::Processes {
                    l.export_btn.right()
                } else {
                    s.right()
                }
                - 32.0)
                .max(40.0),
        ),
        l.pause_btn.x() - 16.0,
        s.center().y + 5.0,
        13.0,
        t.text_muted,
    );

    if app.tab == TabChoice::Processes {
        let b = l.tree_btn;
        if app.tree_mode {
            suite::button_surface(
                &mut p,
                b,
                suite::Btn::Accent,
                &suite::palette(t.kind),
                suite::BtnState::default(),
            );
        } else {
            p.rounded_rect(b, 10.0, t.control);
            p.border(b, 10.0, 1.0, t.border);
        }
        text.draw_center(
            &mut p,
            if app.tree_mode {
                tr(app.locale, "tree_on")
            } else {
                tr(app.locale, "tree")
            },
            b.center().x,
            b.center().y + 5.0,
            14.0,
            if app.tree_mode {
                Color::WHITE
            } else {
                t.text_muted
            },
        );
    }

    if app.tab == TabChoice::Processes {
        for (b, label, on) in [
            (l.details_btn, tr(app.locale, "details"), app.details_open),
            (l.export_btn, tr(app.locale, "export"), false),
        ] {
            if on {
                suite::button_surface(
                    &mut p,
                    b,
                    suite::Btn::Accent,
                    &suite::palette(t.kind),
                    suite::BtnState::default(),
                );
            } else {
                p.rounded_rect(b, 10.0, t.control);
                p.border(b, 10.0, 1.0, t.border);
            }
            text.draw_center(
                &mut p,
                label,
                b.center().x,
                b.center().y + 5.0,
                14.0,
                if on { Color::WHITE } else { t.text_muted },
            );
        }
    }
    for (b, label, on) in [
        (
            l.pause_btn,
            if app.paused {
                tr(app.locale, "paused").to_string()
            } else {
                tr(app.locale, "pause").to_string()
            },
            app.paused,
        ),
        (
            l.interval_btn,
            format!("Every {}s", app.refresh_secs),
            false,
        ),
    ] {
        if on {
            suite::button_surface(
                &mut p,
                b,
                suite::Btn::Accent,
                &suite::palette(t.kind),
                suite::BtnState::default(),
            );
        } else {
            p.rounded_rect(b, 10.0, t.control);
            p.border(b, 10.0, 1.0, t.border);
        }
        text.draw_center(
            &mut p,
            &label,
            b.center().x,
            b.center().y + 5.0,
            14.0,
            if on { Color::WHITE } else { t.text_muted },
        );
    }
    match app.tab {
        TabChoice::Processes => draw_table(app, text, &mut p, &l, &entries),
        TabChoice::Performance => draw_performance(app, text, &mut p, &l),
        TabChoice::Resource => draw_resource(app, text, &mut p, &l),
        TabChoice::Startup => draw_startup(app, text, &mut p, &l),
        TabChoice::Insights => draw_insights(app, text, &mut p, &l),
        TabChoice::History => draw_history(app, text, &mut p, &l),
    }
    if app.tab == TabChoice::Processes && app.details_open {
        draw_details(app, text, &mut p, &l);
    }
    draw_footer(app, text, &mut p, &l);
    let page = visible_count(&l);
    let row_infos: Vec<(u32, String, f32, u64, String, usize, usize, bool)> =
        if app.tab == TabChoice::Processes {
            entries
                .iter()
                .skip(app.scroll)
                .take(page)
                .map(|e| {
                    (
                        e.row.proc.pid,
                        e.row.proc.name.clone(),
                        e.row.cpu_pct,
                        e.row.proc.rss_kb,
                        e.row.proc.state_label().to_string(),
                        e.depth,
                        e.child_count,
                        e.expanded,
                    )
                })
                .collect()
        } else {
            Vec::new()
        };
    let mut hits = std::mem::take(&mut app.hits);
    register_hits(app, &l, &row_infos, &mut hits);
    app.hits = hits;
    app.a11y.sync_hits(&app.hits);
    app.a11y.draw_focus_ring(&mut p, &pal);
    if let (Some(node), _issues) = app
        .a11y
        .publish("Crabby Task Manager", Rect::new(0.0, 0.0, w, h))
    {
        app.a11y_shared.set(node);
    }
}

fn draw_cards(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    let t = &app.theme;
    let mem = &app.snap.mem;
    let accent = if t.is_glass() { BRAND } else { t.accent };
    let blue = Color::rgb(0x4c, 0xc2, 0xff);

    // CPU card.
    let r = l.cards[0];
    panel(app, p, r, t.radius_lg);
    text.draw(p, "CPU", r.x() + 16.0, r.y() + 26.0, 12.0, t.text_muted);
    text.draw(
        p,
        &format!("{:.0}%", app.tracker.cpu_pct),
        r.x() + 16.0,
        r.y() + 62.0,
        30.0,
        t.text,
    );
    text.draw(
        p,
        &format!(
            "{} cores · load {:.2}",
            app.snap.cores.len(),
            app.snap.load.0
        ),
        r.x() + 16.0,
        r.y() + 84.0,
        12.0,
        t.text_muted,
    );
    let spark = Rect::new(
        r.x() + r.width() * 0.46,
        r.y() + 18.0,
        r.width() * 0.46,
        58.0,
    );
    sparkline(
        p,
        spark,
        &app.tracker.cpu_history,
        accent,
        t.border.with_alpha(90),
    );
    // Per-core bars along the bottom.
    let cores = &app.tracker.core_pct;
    if !cores.is_empty() {
        let bw = (r.width() - 32.0) / cores.len() as f32;
        for (i, pct) in cores.iter().enumerate() {
            let bx = r.x() + 16.0 + i as f32 * bw;
            let track = Rect::new(bx + 1.0, r.bottom() - 22.0, (bw - 2.0).max(2.0), 8.0);
            meter(p, track, *pct, blue, t.control_hover);
        }
    }

    // Memory card.
    let r = l.cards[1];
    panel(app, p, r, t.radius_lg);
    text.draw(p, "MEMORY", r.x() + 16.0, r.y() + 26.0, 12.0, t.text_muted);
    text.draw(
        p,
        &format!("{:.0}%", mem.used_pct()),
        r.x() + 16.0,
        r.y() + 62.0,
        30.0,
        t.text,
    );
    text.draw(
        p,
        &format!("{} of {}", human_kb(mem.used_kb()), human_kb(mem.total_kb)),
        r.x() + 16.0,
        r.y() + 84.0,
        12.0,
        t.text_muted,
    );
    let spark = Rect::new(
        r.x() + r.width() * 0.46,
        r.y() + 18.0,
        r.width() * 0.46,
        58.0,
    );
    sparkline(
        p,
        spark,
        &app.tracker.mem_history,
        blue,
        t.border.with_alpha(90),
    );
    meter(
        p,
        Rect::new(r.x() + 16.0, r.bottom() - 22.0, r.width() - 32.0, 8.0),
        mem.used_pct(),
        blue,
        t.control_hover,
    );

    // Swap card.
    let r = l.cards[2];
    panel(app, p, r, t.radius_lg);
    text.draw(p, "SWAP", r.x() + 16.0, r.y() + 26.0, 12.0, t.text_muted);
    if mem.swap_total_kb > 0 {
        text.draw(
            p,
            &format!("{:.0}%", mem.swap_used_pct()),
            r.x() + 16.0,
            r.y() + 62.0,
            30.0,
            t.text,
        );
        text.draw(
            p,
            &format!(
                "{} of {} · cache {}",
                human_kb(mem.swap_used_kb()),
                human_kb(mem.swap_total_kb),
                human_kb(mem.cached_kb)
            ),
            r.x() + 16.0,
            r.y() + 84.0,
            12.0,
            t.text_muted,
        );
        meter(
            p,
            Rect::new(r.x() + 16.0, r.bottom() - 22.0, r.width() - 32.0, 8.0),
            mem.swap_used_pct(),
            Color::rgb(0xa7, 0x8b, 0xfa),
            t.control_hover,
        );
    } else {
        text.draw(p, "None", r.x() + 16.0, r.y() + 62.0, 30.0, t.text);
        text.draw(
            p,
            "no swap configured",
            r.x() + 16.0,
            r.y() + 84.0,
            12.0,
            t.text_muted,
        );
    }

    // System card.
    let r = l.cards[3];
    panel(app, p, r, t.radius_lg);
    text.draw(p, "SYSTEM", r.x() + 16.0, r.y() + 26.0, 12.0, t.text_muted);
    let rows = [
        (
            "Load",
            format!(
                "{:.2}  {:.2}  {:.2}",
                app.snap.load.0, app.snap.load.1, app.snap.load.2
            ),
        ),
        ("Uptime", human_duration(app.snap.uptime_secs)),
        (
            "Processes",
            format!(
                "{} ({} running)",
                app.snap.procs.len(),
                app.snap.running_count()
            ),
        ),
        ("Threads", app.snap.thread_count().to_string()),
        (
            "Stall (PSI)",
            if app.snap.pressure.any() {
                let f =
                    |v: Option<f32>| v.map(|x| format!("{x:.0}%")).unwrap_or_else(|| "-".into());
                format!(
                    "cpu {} mem {} io {}",
                    f(app.snap.pressure.cpu_some_avg10),
                    f(app.snap.pressure.memory_some_avg10),
                    f(app.snap.pressure.io_some_avg10)
                )
            } else {
                "unavailable".to_string()
            },
        ),
    ];
    for (i, (k, v)) in rows.iter().enumerate() {
        let y = r.y() + 43.0 + i as f32 * 15.5;
        text.draw(p, k, r.x() + 16.0, y, 13.0, t.text_muted);
        text.draw_right(p, v, r.right() - 16.0, y, 13.0, t.text);
    }
}

// ---------- tabs / Performance / Resource Monitor ----------
fn draw_tabs(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    let t = &app.theme;
    for (i, tab) in [
        TabChoice::Processes,
        TabChoice::Performance,
        TabChoice::Resource,
        TabChoice::Startup,
        TabChoice::Insights,
        TabChoice::History,
    ]
    .iter()
    .enumerate()
    {
        let r = l.tabs[i];
        let on = app.tab == *tab;
        if on {
            suite::button_surface(
                p,
                r,
                suite::Btn::Accent,
                &suite::palette(t.kind),
                suite::BtnState::default(),
            );
        } else {
            p.rounded_rect(r, 10.0, t.control);
            p.border(r, 10.0, 1.0, t.border);
        }
        text.draw_center(
            p,
            tr(app.locale, tab.name()),
            r.center().x,
            r.center().y + 5.0,
            14.0,
            if on { Color::WHITE } else { t.text_muted },
        );
    }
    // Live mini-readout right of the tabs (Windows 11 sidebar style).
    // Unmeasured/unavailable I/O reads as an em dash here; the
    // Resource Monitor tab spells out which state it is.
    let info = format!(
        "CPU {:.0}%   MEM {:.0}%   NET {} / {}   DISK {} / {}",
        app.tracker.cpu_pct,
        app.snap.mem.used_pct(),
        rate_label(app.resources.total_rx_bps()),
        rate_label(app.resources.total_tx_bps()),
        rate_label(app.resources.total_read_bps()),
        rate_label(app.resources.total_write_bps())
    );
    text.draw_right(
        p,
        &text.fit(&info, 13.0, l.table.right() - l.tabs[5].right() - 20.0),
        l.table.right(),
        l.tabs[0].center().y + 5.0,
        13.0,
        t.text_muted,
    );
}

/// Multi-series area graph over 0..=100 scaled values.
fn area_graph(p: &mut Painter, r: Rect, series: &[(Vec<f32>, Color)], grid: Color) {
    for i in 1..=3 {
        let y = r.y() + r.height() * i as f32 / 4.0;
        p.line(Point::new(r.x(), y), Point::new(r.right(), y), 1.0, grid);
    }
    p.border(r, 6.0, 1.0, grid);
    for (hist, color) in series {
        if hist.len() < 2 {
            continue;
        }
        let n = hist.len();
        let pt = |i: usize| {
            Point::new(
                r.x() + r.width() * i as f32 / (n - 1).max(1) as f32,
                r.bottom() - (hist[i].clamp(0.0, 100.0) / 100.0) * r.height(),
            )
        };
        // Area fill as one polygon (thick vertical strokes blob).
        let mut poly: Vec<Point> = (0..n).map(&pt).collect();
        poly.push(Point::new(r.right(), r.bottom()));
        poly.push(Point::new(r.x(), r.bottom()));
        p.polygon(&poly, color.with_alpha(30));
        for i in 1..n {
            p.line(pt(i - 1), pt(i), 2.0, *color);
        }
        p.circle(pt(n - 1), 3.0, *color);
    }
}

fn draw_performance(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    let t = &app.theme;
    let area = l.table;
    panel(app, p, area, t.radius_lg);
    let accent = if t.is_glass() { BRAND } else { t.accent };
    let blue = Color::rgb(0x4c, 0xc2, 0xff);
    let purple = Color::rgb(0xa7, 0x8b, 0xfa);
    let left_w = area.width() * 0.62;
    // CPU big graph. Header carries the history window's
    // average/peak and the busiest core's peak, so a spike
    // that already left the graph is still visible as a
    // number; empty history reports nothing, not 0%.
    let cpu_stats = history_stats(&app.tracker.cpu_history)
        .map(|st| format!("  ·  avg {:.0}%  peak {:.0}%", st.avg, st.peak))
        .unwrap_or_default();
    let busiest = app
        .tracker
        .core_history
        .iter()
        .enumerate()
        .filter_map(|(i, h)| history_stats(h).map(|st| (i, st.peak)))
        .max_by(|a, b| a.1.total_cmp(&b.1))
        .map(|(i, peak)| format!("  ·  busiest C{i} peak {peak:.0}%"))
        .unwrap_or_default();
    let cpu_header = format!(
        "CPU  {:.0}%  ·  {} cores  ·  load {:.2} {:.2} {:.2}{}{}",
        app.tracker.cpu_pct,
        app.snap.cores.len(),
        app.snap.load.0,
        app.snap.load.1,
        app.snap.load.2,
        cpu_stats,
        busiest
    );
    text.draw(
        p,
        &text.fit(&cpu_header, 15.0, left_w - 36.0),
        area.x() + 18.0,
        area.y() + 30.0,
        15.0,
        t.text,
    );
    // Reserve the long-history strip (below) by giving the
    // CPU graph a little less height on tall-enough panels.
    let long_h = if area.height() > 300.0 { 52.0 } else { 0.0 };
    let cpu_g = Rect::new(
        area.x() + 18.0,
        area.y() + 42.0,
        left_w - 36.0,
        area.height() * 0.34 - long_h * 0.55,
    );
    area_graph(
        p,
        cpu_g,
        &[(app.tracker.cpu_history.clone(), accent)],
        t.border.with_alpha(90),
    );
    // Per-core mini bars under CPU graph.
    let cores = &app.tracker.core_pct;
    if !cores.is_empty() {
        let cols = cores.len().min(8);
        let rows = cores.len().div_ceil(cols);
        let bw = (left_w - 36.0) / cols as f32;
        for (i, pct) in cores.iter().enumerate() {
            let bx = area.x() + 18.0 + (i % cols) as f32 * bw;
            let by = cpu_g.bottom() + 12.0 + (i / cols) as f32 * 26.0;
            text.draw(p, &format!("C{i}"), bx, by + 11.0, 11.0, t.text_faint);
            meter(
                p,
                Rect::new(bx + 30.0, by, (bw - 74.0).max(16.0), 10.0),
                *pct,
                blue,
                t.control_hover,
            );
            text.draw_right(
                p,
                &format!("{pct:.0}%"),
                bx + bw - 6.0,
                by + 11.0,
                11.0,
                t.text_muted,
            );
        }
        let _ = rows;
    }
    // Memory graph below cores.
    let mem_y = cpu_g.bottom() + 12.0 + 54.0;
    let mem_stats = history_stats(&app.tracker.mem_history)
        .map(|st| format!("  ·  avg {:.0}%  peak {:.0}%", st.avg, st.peak))
        .unwrap_or_default();
    let mem_header = format!(
        "Memory  {:.0}%  ·  {} of {}  ·  cache {}  ·  swap {}{}",
        app.snap.mem.used_pct(),
        human_kb(app.snap.mem.used_kb()),
        human_kb(app.snap.mem.total_kb),
        human_kb(app.snap.mem.cached_kb),
        human_kb(app.snap.mem.swap_used_kb()),
        mem_stats
    );
    text.draw(
        p,
        &text.fit(&mem_header, 15.0, left_w - 36.0),
        area.x() + 18.0,
        mem_y,
        15.0,
        t.text,
    );
    // Long-history strip under the memory graph: one point
    // per LONG_HISTORY_BUCKET samples (about ten minutes at
    // the 1s refresh). Reserved only when the panel is tall
    // enough that the memory graph stays readable.
    let mem_g = Rect::new(
        area.x() + 18.0,
        mem_y + 12.0,
        left_w - 36.0,
        (area.bottom() - 18.0 - long_h - (mem_y + 12.0)).max(30.0),
    );
    area_graph(
        p,
        mem_g,
        &[(app.tracker.mem_history.clone(), blue)],
        t.border.with_alpha(90),
    );
    if long_h > 0.0 {
        let strip_y = mem_g.bottom() + 8.0;
        let half_w = (left_w - 36.0 - 12.0) / 2.0;
        text.draw(
            p,
            &format!("CPU long history ({LONG_HISTORY_BUCKET}-sample avg)"),
            area.x() + 18.0,
            strip_y + 12.0,
            12.0,
            t.text_muted,
        );
        text.draw(
            p,
            &format!("Memory long history ({LONG_HISTORY_BUCKET}-sample avg)"),
            area.x() + 18.0 + half_w + 12.0,
            strip_y + 12.0,
            12.0,
            t.text_muted,
        );
        let strip_g = Rect::new(area.x() + 18.0, strip_y + 18.0, half_w, long_h - 26.0);
        area_graph(
            p,
            strip_g,
            &[(app.tracker.cpu_long_history.clone(), accent)],
            t.border.with_alpha(90),
        );
        let strip_g2 = Rect::new(
            area.x() + 18.0 + half_w + 12.0,
            strip_y + 18.0,
            half_w,
            long_h - 26.0,
        );
        area_graph(
            p,
            strip_g2,
            &[(app.tracker.mem_long_history.clone(), blue)],
            t.border.with_alpha(90),
        );
    }
    // Right column: pressure + top app groups.
    let rx = area.x() + left_w + 6.0;
    let rw = area.right() - rx - 18.0;
    text.draw(
        p,
        "PRESSURE (PSI, 10s avg)",
        rx,
        area.y() + 30.0,
        12.0,
        t.text_muted,
    );
    let psi = [
        ("CPU stall", app.res_snap.cpu_pressure, accent),
        ("Memory stall", app.res_snap.mem_pressure, blue),
        ("I/O stall", app.res_snap.io_pressure, purple),
    ];
    for (i, (label, pressure, color)) in psi.iter().enumerate() {
        let y = area.y() + 52.0 + i as f32 * 34.0;
        text.draw(p, label, rx, y, 13.0, t.text);
        match pressure {
            Some(psi) => {
                text.draw_right(
                    p,
                    &format!("{:.1}%", psi.some_avg10),
                    rx + rw,
                    y,
                    13.0,
                    t.text_muted,
                );
                meter(
                    p,
                    Rect::new(rx, y + 6.0, rw, 8.0),
                    psi.some_avg10,
                    *color,
                    t.control_hover,
                );
            }
            // No PSI file: say so per row, never a 0.0% bar.
            None => {
                text.draw_right(p, "unavailable", rx + rw, y, 12.5, t.text_faint);
            }
        }
    }
    let gy = area.y() + 52.0 + 3.0 * 34.0 + 26.0;
    text.draw(p, "TOP APPS (grouped by name)", rx, gy, 12.0, t.text_muted);
    for (i, (name, count, cpu, rss)) in group_by_name(&app.rows).into_iter().take(7).enumerate() {
        let y = gy + 24.0 + i as f32 * 24.0;
        if y > area.bottom() - 14.0 {
            break;
        }
        let label = if count > 1 {
            format!("{name} ×{count}")
        } else {
            name
        };
        text.draw(p, &text.fit(&label, 13.0, rw * 0.52), rx, y, 13.0, t.text);
        text.draw_right(
            p,
            &format!("{cpu:.1}% · {}", human_kb(rss)),
            rx + rw,
            y,
            12.5,
            t.text_muted,
        );
    }
}

fn draw_resource(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    let t = &app.theme;
    let area = l.table;
    panel(app, p, area, t.radius_lg);
    let blue = Color::rgb(0x4c, 0xc2, 0xff);
    let green = Color::rgb(0x22, 0xc5, 0x5e);
    let orange = if t.is_glass() { BRAND } else { t.accent };
    let purple = Color::rgb(0xa7, 0x8b, 0xfa);
    let res = &app.resources;
    // Both sources missing: one explicit state, no zeroed graphs.
    if !res.available {
        let (title, detail) = if res.net_source == CounterSource::UnsupportedPlatform
            && res.disk_source == CounterSource::UnsupportedPlatform
        {
            (
                "Network / disk I/O counters are not available on this platform yet.",
                "Linux reads /proc; Windows reads IP Helper + disk counters. Nothing is invented here.",
            )
        } else {
            (
                "Network / disk I/O counters could not be read on this system.",
                "No rates are shown rather than invented zeros.",
            )
        };
        text.draw_center(
            p,
            title,
            area.center().x,
            area.y() + 64.0,
            15.0,
            t.text_muted,
        );
        text.draw_center(
            p,
            detail,
            area.center().x,
            area.y() + 90.0,
            13.0,
            t.text_faint,
        );
        // The concrete failure per source (unreadable file, API
        // error), so "unavailable" is actionable, not a shrug.
        let mut ry = area.y() + 118.0;
        for (what, reason) in [("Network", &res.net_reason), ("Disk", &res.disk_reason)] {
            if let Some(reason) = reason {
                text.draw_center(
                    p,
                    &text.fit(&format!("{what}: {reason}"), 12.0, area.width() - 48.0),
                    area.center().x,
                    ry,
                    12.0,
                    t.text_faint,
                );
                ry += 20.0;
            }
        }
        return;
    }
    let half_w = (area.width() - 48.0) / 2.0;
    let graph_h = (area.height() * 0.36).max(70.0);
    let nx = area.x() + 18.0;
    let dx = nx + half_w + 12.0;
    let ty = area.y() + 42.0 + graph_h + 30.0;
    // One source missing: that half says so; the other half is live.
    let unavailable_half =
        |p: &mut Painter, x: f32, what: &str, source: CounterSource, reason: Option<&str>| {
            text.draw(
                p,
                &text.fit(&source.unavailable_label(what), 14.0, half_w),
                x,
                area.y() + 30.0,
                14.0,
                t.text_muted,
            );
            p.border(
                Rect::new(x, area.y() + 42.0, half_w, graph_h),
                6.0,
                1.0,
                t.border.with_alpha(90),
            );
            text.draw(
                p,
                &text.fit(
                    "No rates are shown rather than invented zeros.",
                    12.0,
                    half_w - 12.0,
                ),
                x + 12.0,
                area.y() + 42.0 + graph_h / 2.0,
                12.0,
                t.text_faint,
            );
            if let Some(reason) = reason {
                text.draw(
                    p,
                    &text.fit(reason, 11.5, half_w - 12.0),
                    x + 12.0,
                    area.y() + 42.0 + graph_h / 2.0 + 22.0,
                    11.5,
                    t.text_faint,
                );
            }
        };
    // ---- Network half ----
    if res.net_source.is_available() {
        let heading = if res.total_rx_bps().is_none() && res.total_tx_bps().is_none() {
            "Network  sampling\u{2026} (rates need two samples)".to_string()
        } else {
            format!(
                "Network  down {}   up {}   (peak down {})",
                rate_label(res.total_rx_bps()),
                rate_label(res.total_tx_bps()),
                human_rate(res.rx_history.peak())
            )
        };
        text.draw(
            p,
            &text.fit(&heading, 15.0, half_w),
            nx,
            area.y() + 30.0,
            15.0,
            t.text,
        );
        area_graph(
            p,
            Rect::new(nx, area.y() + 42.0, half_w, graph_h),
            &[
                (res.rx_history.scaled_pct(), green),
                (res.tx_history.scaled_pct(), blue),
            ],
            t.border.with_alpha(90),
        );
        text.draw(p, "INTERFACES", nx, ty, 12.0, t.text_muted);
        text.draw_right(
            p,
            "down / up \u{b7} total received / sent",
            nx + half_w,
            ty,
            12.0,
            t.text_faint,
        );
        let mut nets = res.net_rates.clone();
        sort_net_rates(&mut nets);
        for (i, r) in filter_net(&nets, &app.query)
            .into_iter()
            .take(6)
            .enumerate()
        {
            let y = ty + 24.0 + i as f32 * 23.0;
            if y > area.bottom() - 12.0 {
                break;
            }
            p.circle(
                Point::new(nx + 5.0, y - 4.0),
                4.0,
                if r.loopback { t.text_faint } else { green },
            );
            text.draw(
                p,
                &text.fit(&r.name, 13.5, half_w * 0.24),
                nx + 16.0,
                y,
                13.5,
                t.text,
            );
            let mut line = format!(
                "down {}  up {}  \u{b7}  {} / {}",
                rate_label(r.rx_bps),
                rate_label(r.tx_bps),
                human_bytes(r.rx_bytes),
                human_bytes(r.tx_bytes)
            );
            if r.errors > 0 {
                line.push_str(&format!("  \u{b7}  {} err/drop", r.errors));
            }
            text.draw_right(p, &line, nx + half_w, y, 12.5, t.text_muted);
        }
    } else {
        unavailable_half(p, nx, "Network", res.net_source, res.net_reason.as_deref());
    }
    // ---- Disk half ----
    if res.disk_source.is_available() {
        let heading = if res.total_read_bps().is_none() && res.total_write_bps().is_none() {
            "Disk  sampling\u{2026} (rates need two samples)".to_string()
        } else {
            format!(
                "Disk  read {}   write {}   (peak read {})",
                rate_label(res.total_read_bps()),
                rate_label(res.total_write_bps()),
                human_rate(res.read_history.peak())
            )
        };
        text.draw(
            p,
            &text.fit(&heading, 15.0, half_w),
            dx,
            area.y() + 30.0,
            15.0,
            t.text,
        );
        area_graph(
            p,
            Rect::new(dx, area.y() + 42.0, half_w, graph_h),
            &[
                (res.read_history.scaled_pct(), orange),
                (res.write_history.scaled_pct(), purple),
            ],
            t.border.with_alpha(90),
        );
        text.draw(p, "DISKS", dx, ty, 12.0, t.text_muted);
        text.draw_right(
            p,
            "read / write \u{b7} busy \u{b7} total",
            dx + half_w,
            ty,
            12.0,
            t.text_faint,
        );
        let mut disks = res.disk_rates.clone();
        sort_disk_rates(&mut disks);
        for (i, r) in filter_disks(&disks, &app.query)
            .into_iter()
            .take(6)
            .enumerate()
        {
            let y = ty + 24.0 + i as f32 * 23.0;
            if y > area.bottom() - 12.0 {
                break;
            }
            p.circle(Point::new(dx + 5.0, y - 4.0), 4.0, orange);
            text.draw(
                p,
                &text.fit(&r.name, 13.5, half_w * 0.20),
                dx + 16.0,
                y,
                13.5,
                t.text,
            );
            let busy = r
                .busy_pct
                .map(|b| format!("{b:.0}%"))
                .unwrap_or_else(|| "\u{2014}".to_string());
            text.draw_right(
                p,
                &format!(
                    "{} / {} \u{b7} {} \u{b7} {} / {}",
                    rate_label(r.read_bps),
                    rate_label(r.write_bps),
                    busy,
                    human_bytes(r.read_bytes),
                    human_bytes(r.write_bytes)
                ),
                dx + half_w,
                y,
                12.5,
                t.text_muted,
            );
        }
    } else {
        unavailable_half(p, dx, "Disk", res.disk_source, res.disk_reason.as_deref());
    }
    text.draw(
        p,
        "Totals exclude loopback and partitions. Graphs scale to their 60-sample peak. \u{2014} = not measured yet.",
        nx,
        area.bottom() - 14.0,
        12.0,
        t.text_faint,
    );
}

/// History tab (Leap-3): recorded per-app usage + system
/// series. Recording runs only while the app is open; gaps
/// are counted in the summary, never interpolated.
fn draw_history(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    let t = &app.theme;
    let area = l.table;
    panel(app, p, area, t.radius_lg);
    let accent = if t.is_glass() { BRAND } else { t.accent };
    text.draw(
        p,
        &text.fit(
            &format!(
                "{} — {}",
                tr(app.locale, "usage_history"),
                if app.history_enabled {
                    tr(app.locale, "recording")
                } else {
                    tr(app.locale, "record_off")
                }
            ),
            16.0,
            area.width() - 36.0,
        ),
        area.x() + 18.0,
        area.y() + 36.0,
        16.0,
        t.text,
    );
    text.draw(
        p,
        &text.fit(&app.history.summary_label(), 12.5, area.width() - 36.0),
        area.x() + 18.0,
        area.y() + 58.0,
        12.5,
        t.text_faint,
    );
    // System series graph (CPU + memory, last 120 points).
    let graph = Rect::new(area.x() + 18.0, area.y() + 68.0, area.width() * 0.58, 74.0);
    let pts: Vec<_> = app.history.points.iter().rev().take(120).collect();
    let cpu: Vec<f32> = pts.iter().rev().map(|pt| pt.cpu_pct).collect();
    let mem: Vec<f32> = pts.iter().rev().map(|pt| pt.mem_pct).collect();
    area_graph(
        p,
        graph,
        &[(cpu, accent), (mem, Color::rgb(0x4c, 0xc2, 0xff))],
        t.border,
    );
    let rx = graph.right() + 18.0;
    let rw = area.right() - rx - 18.0;
    let stats = [
        format!("{} {}", tr(app.locale, "cpu"), "— orange"),
        format!("{} {}", tr(app.locale, "memory"), "— blue"),
        format!(
            "{} samples · {} points · {} apps",
            app.history.total_samples,
            app.history.points.len(),
            app.history.apps.len()
        ),
        "Names only — no command lines stored".to_string(),
        "Recording only while this app runs".to_string(),
    ];
    for (i, line) in stats.iter().enumerate() {
        text.draw(
            p,
            &text.fit(line, 13.0, rw),
            rx,
            area.y() + 84.0 + i as f32 * 19.0,
            13.0,
            t.text_muted,
        );
    }
    text.draw(
        p,
        &tr(app.locale, "top_consumers").to_uppercase(),
        area.x() + 18.0,
        area.y() + 160.0,
        12.0,
        t.text_muted,
    );
    let vis = app.visible_history();
    if vis.is_empty() {
        text.draw(
            p,
            if app.query.is_empty() {
                tr(app.locale, "no_history")
            } else {
                "No recorded apps match your search."
            },
            area.x() + 18.0,
            area.y() + 190.0,
            14.0,
            t.text_muted,
        );
    }
    let total = app.history.total_cpu_secs();
    let max_share = vis
        .first()
        .map(|a| a.cpu_share_pct(total))
        .unwrap_or(0.0)
        .max(1.0);
    for (i, a) in vis
        .iter()
        .skip(app.history_scroll)
        .take(history_visible_rows(l))
        .enumerate()
    {
        let r = history_row_rect(l, i);
        if app.history_selected.as_deref() == Some(a.name.as_str()) {
            p.rounded_rect(r, 8.0, accent.with_alpha(40));
            p.border(r, 8.0, 1.0, accent.with_alpha(160));
        }
        let label = if a.peak_instances > 1 {
            format!("{} ×{}", a.name, a.peak_instances)
        } else {
            a.name.clone()
        };
        text.draw(
            p,
            &text.fit(&label, 13.5, 220.0),
            r.x() + 8.0,
            r.center().y + 5.0,
            13.5,
            t.text,
        );
        let bar = Rect::new(r.x() + 240.0, r.center().y - 5.0, 180.0, 10.0);
        meter(
            p,
            bar,
            (a.cpu_share_pct(total) / max_share * 100.0) as f32,
            accent,
            t.control,
        );
        text.draw_right(
            p,
            &text.fit(
                &format!(
                    "{}{}",
                    app_usage_label(a, total),
                    if a.io_partial { " · io partial" } else { "" }
                ),
                12.5,
                r.width() - 440.0,
            ),
            r.right() - 8.0,
            r.center().y + 5.0,
            12.5,
            t.text_muted,
        );
    }
    let (record, clear, export) = history_buttons(l);
    for (b, label, on, danger) in [
        (
            record,
            if app.history_enabled {
                tr(app.locale, "recording").to_string()
            } else {
                tr(app.locale, "record_off").to_string()
            },
            app.history_enabled,
            false,
        ),
        (
            clear,
            if app.history_clear_armed {
                tr(app.locale, "confirm_clear_history").to_string()
            } else {
                tr(app.locale, "clear_history").to_string()
            },
            app.history_clear_armed,
            true,
        ),
        (export, tr(app.locale, "export").to_string(), false, false),
    ] {
        if on {
            suite::button_surface(
                p,
                b,
                suite::Btn::Accent,
                &suite::palette(t.kind),
                suite::BtnState::default(),
            );
        } else {
            p.rounded_rect(b, 10.0, t.control);
            p.border(b, 10.0, 1.0, if danger { t.danger } else { t.border });
        }
        text.draw_center(
            p,
            &label,
            b.center().x,
            b.center().y + 5.0,
            14.0,
            if on {
                Color::WHITE
            } else if danger {
                t.danger
            } else {
                t.text_muted
            },
        );
    }
}

/// Insights tab (Leap-2): health findings at the user's
/// thresholds, process-state census, per-user and per-name
/// rollups. Findings naming a process are clickable (jump to
/// the row); nothing here acts on a process by itself.
fn draw_insights(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    let t = &app.theme;
    let area = l.table;
    panel(app, p, area, t.radius_lg);
    let health = &app.health;
    let level_color = match health.level {
        Severity::Critical => t.danger,
        Severity::Warning => Color::rgb(0xd9, 0x77, 0x06),
        Severity::Info => Color::rgb(0x22, 0xc5, 0x5e),
    };
    p.circle(
        Point::new(area.x() + 28.0, area.y() + 30.0),
        8.0,
        level_color,
    );
    text.draw(
        p,
        &text.fit(
            &format!("{} — {}", tr(app.locale, "health"), health.summary_label()),
            16.0,
            area.width() - 80.0,
        ),
        area.x() + 48.0,
        area.y() + 36.0,
        16.0,
        t.text,
    );
    text.draw(
        p,
        &text.fit(&app.thresholds.summary_label(), 12.5, area.width() - 66.0),
        area.x() + 48.0,
        area.y() + 58.0,
        12.5,
        t.text_faint,
    );
    let left_w = area.width() * 0.58;
    text.draw(
        p,
        &tr(app.locale, "findings").to_uppercase(),
        area.x() + 18.0,
        area.y() + 86.0,
        12.0,
        t.text_muted,
    );
    if health.findings.is_empty() {
        text.draw(
            p,
            tr(app.locale, "no_findings"),
            area.x() + 18.0,
            area.y() + 116.0,
            14.0,
            t.text_muted,
        );
    }
    for (i, f) in health.findings.iter().take(12).enumerate() {
        let y = area.y() + 112.0 + i as f32 * 30.0;
        if y > area.bottom() - 70.0 {
            break;
        }
        let color = match f.severity {
            Severity::Critical => t.danger,
            Severity::Warning => Color::rgb(0xd9, 0x77, 0x06),
            Severity::Info => t.text_faint,
        };
        p.circle(Point::new(area.x() + 26.0, y - 4.0), 4.5, color);
        text.draw(
            p,
            &text.fit(&f.message, 13.5, left_w - 60.0),
            area.x() + 40.0,
            y,
            13.5,
            t.text,
        );
    }
    if health.findings.len() > 12 {
        text.draw(
            p,
            &format!(
                "…and {} more findings (Export writes them all)",
                health.findings.len() - 12
            ),
            area.x() + 40.0,
            area.y() + 112.0 + 12.0 * 30.0,
            12.5,
            t.text_faint,
        );
    }
    // Right column: census + rollups.
    let rx = area.x() + left_w + 18.0;
    let rw = area.right() - rx - 18.0;
    text.draw(
        p,
        &tr(app.locale, "state_census").to_uppercase(),
        rx,
        area.y() + 86.0,
        12.0,
        t.text_muted,
    );
    text.draw(
        p,
        &text.fit(&health.states.summary_label(), 13.0, rw),
        rx,
        area.y() + 110.0,
        13.0,
        t.text,
    );
    let mut y = area.y() + 146.0;
    text.draw(
        p,
        &tr(app.locale, "top_by_user").to_uppercase(),
        rx,
        y,
        12.0,
        t.text_muted,
    );
    for r in rollup_by_user(&app.rows).into_iter().take(5) {
        y += 24.0;
        text.draw(p, &text.fit(&r.key, 13.0, rw * 0.5), rx, y, 13.0, t.text);
        text.draw_right(
            p,
            &format!(
                "{} proc · {:.1}% · {}",
                r.count,
                r.cpu_pct,
                human_kb(r.rss_kb)
            ),
            rx + rw,
            y,
            12.5,
            t.text_muted,
        );
    }
    y += 36.0;
    text.draw(p, "TOP APPS (grouped by name)", rx, y, 12.0, t.text_muted);
    for r in rollup_by_name(&app.rows).into_iter().take(5) {
        y += 24.0;
        if y > area.bottom() - 70.0 {
            break;
        }
        let label = if r.count > 1 {
            format!("{} ×{}", r.key, r.count)
        } else {
            r.key.clone()
        };
        text.draw(p, &text.fit(&label, 13.0, rw * 0.5), rx, y, 13.0, t.text);
        text.draw_right(
            p,
            &format!("{:.1}% · {}", r.cpu_pct, human_kb(r.rss_kb)),
            rx + rw,
            y,
            12.5,
            t.text_muted,
        );
    }
    // Threshold steppers.
    let (sooner, later) = insights_buttons(l);
    for (b, label) in [
        (sooner, tr(app.locale, "alert_sooner")),
        (later, tr(app.locale, "alert_later")),
    ] {
        p.rounded_rect(
            b,
            10.0,
            if b.contains(app.hover) {
                t.control_hover
            } else {
                t.control
            },
        );
        p.border(b, 10.0, 1.0, t.border);
        text.draw_center(p, label, b.center().x, b.center().y + 5.0, 14.0, t.text);
    }
    text.draw(
        p,
        "Findings name processes; click one to jump to it. Nothing is ended automatically.",
        later.right() + 16.0,
        later.center().y + 5.0,
        12.5,
        t.text_faint,
    );
}

fn draw_table(app: &App, text: &Text, p: &mut Painter, l: &Layout, entries: &[TreeRow<'_>]) {
    let t = &app.theme;
    panel(app, p, l.table, t.radius_lg);
    let cols = columns(l.table, l.header.y());

    // Header.
    let hy = l.header.center().y + 5.0;
    let hdr =
        |p: &mut Painter, label: &str, key: SortKey, draw: &dyn Fn(&mut Painter, &str, Color)| {
            let on = app.sort == key;
            draw(p, label, if on { t.text } else { t.text_muted });
        };
    hdr(p, tr(app.locale, "name"), SortKey::Name, &|p, s, c| {
        text.draw(p, s, cols.name_x, hy, 13.0, c)
    });
    hdr(p, tr(app.locale, "pid"), SortKey::Pid, &|p, s, c| {
        text.draw_right(p, s, cols.pid_r, hy, 13.0, c)
    });
    text.draw(
        p,
        tr(app.locale, "user"),
        cols.user_x,
        hy,
        13.0,
        t.text_muted,
    );
    text.draw(
        p,
        tr(app.locale, "state"),
        cols.state_x,
        hy,
        13.0,
        t.text_muted,
    );
    hdr(p, "CPU %", SortKey::Cpu, &|p, s, c| {
        text.draw_right(p, s, cols.cpu_r, hy, 13.0, c)
    });
    hdr(p, tr(app.locale, "memory"), SortKey::Memory, &|p, s, c| {
        text.draw_right(p, s, cols.mem_r, hy, 13.0, c)
    });
    hdr(
        p,
        tr(app.locale, "threads"),
        SortKey::Threads,
        &|p, s, c| text.draw_right(p, s, cols.threads_r, hy, 13.0, c),
    );
    hdr(
        p,
        tr(app.locale, "cpu_time"),
        SortKey::CpuTime,
        &|p, s, c| text.draw_right(p, s, cols.time_r, hy, 13.0, c),
    );
    // Sort direction triangle next to the active column label.
    {
        let (label, right_edge) = match app.sort {
            SortKey::Name => (
                tr(app.locale, "name"),
                cols.name_x + text.width(tr(app.locale, "name"), 13.0) + 14.0,
            ),
            SortKey::Pid => ("PID", cols.pid_r + 12.0),
            SortKey::Cpu => ("CPU %", cols.cpu_r + 12.0),
            SortKey::Memory => (tr(app.locale, "memory"), cols.mem_r + 12.0),
            SortKey::Threads => (tr(app.locale, "threads"), cols.threads_r + 12.0),
            SortKey::CpuTime => (tr(app.locale, "cpu_time"), cols.time_r + 12.0),
        };
        let _ = label;
        let cx = right_edge - 4.0;
        let cy = l.header.center().y;
        let tri = if app.descending {
            [
                Point::new(cx - 4.0, cy - 3.0),
                Point::new(cx + 4.0, cy - 3.0),
                Point::new(cx, cy + 3.5),
            ]
        } else {
            [
                Point::new(cx - 4.0, cy + 3.0),
                Point::new(cx + 4.0, cy + 3.0),
                Point::new(cx, cy - 3.5),
            ]
        };
        p.polygon(&tri, BRAND);
    }
    p.line(
        Point::new(l.table.x() + 12.0, l.header.bottom()),
        Point::new(l.table.right() - 12.0, l.header.bottom()),
        1.0,
        t.border,
    );

    let vis: Vec<&ProcRow> = entries.iter().map(|e| e.row).collect();
    if vis.is_empty() {
        let owned;
        let msg = if app.rows.is_empty() {
            owned = app
                .snap
                .sampler
                .empty_message(app.snap.sampler_error.as_deref());
            owned.as_str()
        } else {
            "No processes match your search."
        };
        text.draw_center(
            p,
            msg,
            l.table.center().x,
            l.rows_area.y() + 48.0,
            14.0,
            t.text_muted,
        );
        return;
    }

    let page = visible_count(l);
    let max_rss = vis.iter().map(|r| r.proc.rss_kb).max().unwrap_or(1).max(1);
    // Clip rows to the table body so a partial last row never spills.
    p.push_clip(Rect::new(
        l.rows_area.x() + 1.0,
        l.rows_area.y(),
        l.rows_area.width() - 2.0,
        l.rows_area.height() - 4.0,
    ));
    for (i, entry) in entries.iter().skip(app.scroll).take(page).enumerate() {
        let row = entry.row;
        let idx = app.scroll + i;
        let r = Rect::new(
            l.table.x() + 6.0,
            l.rows_area.y() + 4.0 + i as f32 * row_h(),
            l.table.width() - 12.0,
            row_h() - 2.0,
        );
        let selected = app.selected == Some(row.proc.pid);
        suite::list_row(
            p,
            r,
            &suite::palette(t.kind),
            r.contains(app.hover),
            selected,
        );
        if !(selected) && !(r.contains(app.hover)) && idx % 2 == 1 && !t.is_glass() {
            p.rounded_rect(r, 7.0, t.surface_hover.with_alpha(90));
        }
        // Heat tints behind CPU / memory numbers.
        let cpu_heat = (row.cpu_pct / 100.0).clamp(0.0, 1.0);
        if cpu_heat > 0.02 {
            p.rounded_rect(
                Rect::new(cols.cpu_r - 62.0, r.y() + 3.0, 68.0, r.height() - 6.0),
                6.0,
                BRAND.with_alpha((cpu_heat * 64.0) as u8),
            );
        }
        let mem_heat = row.proc.rss_kb as f32 / max_rss as f32;
        if mem_heat > 0.05 {
            p.rounded_rect(
                Rect::new(cols.mem_r - 78.0, r.y() + 3.0, 84.0, r.height() - 6.0),
                6.0,
                Color::rgb(0x4c, 0xc2, 0xff).with_alpha((mem_heat * 48.0) as u8),
            );
        }

        let base = r.center().y + 5.0;
        // State dot + name.
        let dot = match row.proc.state {
            'R' => Color::rgb(0x22, 0xc5, 0x5e),
            'D' => Color::rgb(0xf5, 0x9e, 0x0b),
            'Z' => t.danger,
            'T' | 't' => Color::rgb(0xa7, 0x8b, 0xfa),
            _ => t.text_faint,
        };
        // Tree mode indents by depth (capped so deep chains
        // keep a readable name column) with a triangle
        // expander for parents; flat mode is unchanged.
        let indent = if app.tree_mode {
            entry.depth.min(10) as f32 * 18.0
        } else {
            0.0
        };
        let shift = if app.tree_mode { 14.0 } else { 0.0 };
        if app.tree_mode && entry.child_count > 0 {
            let cx = cols.name_x + indent + 7.0;
            let cy = r.center().y;
            let tri = if entry.expanded {
                [
                    Point::new(cx - 4.0, cy - 3.0),
                    Point::new(cx + 4.0, cy - 3.0),
                    Point::new(cx, cy + 3.5),
                ]
            } else {
                [
                    Point::new(cx - 3.0, cy - 4.0),
                    Point::new(cx - 3.0, cy + 4.0),
                    Point::new(cx + 3.5, cy),
                ]
            };
            p.polygon(&tri, t.text_muted);
        }
        p.circle(
            Point::new(cols.name_x + indent + shift + 4.0, r.center().y),
            4.0,
            dot,
        );
        let name = text.fit(
            &row.proc.name,
            14.0,
            (cols.name_w - 18.0 - indent - shift).max(40.0),
        );
        text.draw(
            p,
            &name,
            cols.name_x + indent + shift + 16.0,
            base,
            14.0,
            t.text,
        );
        let cmd_x = cols.name_x + indent + shift + 16.0 + text.width(&name, 14.0) + 12.0;
        let cmd_max = cols.name_x + cols.name_w - cmd_x;
        if cmd_max > 60.0 && row.proc.cmdline != row.proc.name {
            text.draw(
                p,
                &text.fit(&row.proc.cmdline, 12.0, cmd_max),
                cmd_x,
                base,
                12.0,
                t.text_faint,
            );
        }
        text.draw_right(
            p,
            &row.proc.pid.to_string(),
            cols.pid_r,
            base,
            13.0,
            t.text_muted,
        );
        text.draw(
            p,
            &text.fit(&row.proc.user, 13.0, 92.0),
            cols.user_x,
            base,
            13.0,
            t.text_muted,
        );
        text.draw(
            p,
            row.proc.state_label(),
            cols.state_x,
            base,
            13.0,
            t.text_muted,
        );
        text.draw_right(
            p,
            &format!("{:.1}", row.cpu_pct),
            cols.cpu_r,
            base,
            13.0,
            t.text,
        );
        text.draw_right(
            p,
            &human_kb(row.proc.rss_kb),
            cols.mem_r,
            base,
            13.0,
            t.text,
        );
        text.draw_right(
            p,
            &row.proc.threads.to_string(),
            cols.threads_r,
            base,
            13.0,
            t.text_muted,
        );
        text.draw_right(
            p,
            &human_cpu_time(row.proc.cpu_time_secs()),
            cols.time_r,
            base,
            13.0,
            t.text_muted,
        );
    }
    p.pop_clip();

    // Scrollbar.
    if vis.len() > page {
        let track = Rect::new(
            l.table.right() - 8.0,
            l.rows_area.y() + 6.0,
            4.0,
            l.rows_area.height() - 12.0,
        );
        p.rounded_rect(track, 2.0, t.border.with_alpha(90));
        let thumb_h = (track.height() * page as f32 / vis.len() as f32).max(28.0);
        let max_scroll = vis.len() - page;
        let frac = app.scroll.min(max_scroll) as f32 / max_scroll as f32;
        p.rounded_rect(
            Rect::new(
                track.x(),
                track.y() + (track.height() - thumb_h) * frac,
                4.0,
                thumb_h,
            ),
            2.0,
            t.text_faint,
        );
    }
}

/// Startup tab: login autostart apps with status/source/command.
/// No impact column — boot impact is not measured, and an
/// invented Low/Medium/High would be a guess dressed as data.
fn draw_startup(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    let t = &app.theme;
    panel(app, p, l.table, t.radius_lg);
    let name_x = l.table.x() + 16.0;
    let status_x = l.table.x() + 430.0;
    let source_x = l.table.x() + 560.0;
    let cmd_x = l.table.x() + 700.0;
    let hy = l.header.center().y + 5.0;
    text.draw(p, tr(app.locale, "name"), name_x, hy, 13.0, t.text_muted);
    text.draw(
        p,
        tr(app.locale, "status"),
        status_x,
        hy,
        13.0,
        t.text_muted,
    );
    text.draw(
        p,
        tr(app.locale, "source"),
        source_x,
        hy,
        13.0,
        t.text_muted,
    );
    text.draw(p, tr(app.locale, "command"), cmd_x, hy, 13.0, t.text_muted);
    p.line(
        Point::new(l.table.x() + 12.0, l.header.bottom()),
        Point::new(l.table.right() - 12.0, l.header.bottom()),
        1.0,
        t.border,
    );

    let vis = app.visible_startup();
    if vis.is_empty() {
        let msg = if app.startup.entries.is_empty() {
            app.startup.empty_message()
        } else {
            tr(app.locale, "no_startup_match").to_string()
        };
        // Wrap the honest empty/unsupported explanation instead
        // of clipping it at the panel edge.
        let max_w = l.table.width() - 160.0;
        let mut lines: Vec<String> = Vec::new();
        let mut line = String::new();
        for word in msg.split_whitespace() {
            if !line.is_empty() && text.width(&format!("{line} {word}"), 14.0) > max_w {
                lines.push(std::mem::take(&mut line));
            }
            if !line.is_empty() {
                line.push(' ');
            }
            line.push_str(word);
        }
        if !line.is_empty() {
            lines.push(line);
        }
        for (i, line) in lines.iter().enumerate() {
            text.draw_center(
                p,
                line,
                l.table.center().x,
                l.rows_area.y() + 48.0 + i as f32 * 22.0,
                14.0,
                t.text_muted,
            );
        }
        return;
    }

    let page = visible_count(l);
    p.push_clip(Rect::new(
        l.rows_area.x() + 1.0,
        l.rows_area.y(),
        l.rows_area.width() - 2.0,
        l.rows_area.height() - 4.0,
    ));
    for (i, entry) in vis.iter().skip(app.startup_scroll).take(page).enumerate() {
        let idx = app.startup_scroll + i;
        let r = Rect::new(
            l.table.x() + 6.0,
            l.rows_area.y() + 4.0 + i as f32 * row_h(),
            l.table.width() - 12.0,
            row_h() - 2.0,
        );
        let selected = app.startup_selected.as_deref() == Some(entry.id.as_str());
        suite::list_row(
            p,
            r,
            &suite::palette(t.kind),
            r.contains(app.hover),
            selected,
        );
        if !selected && !r.contains(app.hover) && idx % 2 == 1 && !t.is_glass() {
            p.rounded_rect(r, 7.0, t.surface_hover.with_alpha(90));
        }
        let base = r.center().y + 5.0;
        let enabled = entry.status.is_enabled();
        let dot = if enabled {
            Color::rgb(0x22, 0xc5, 0x5e)
        } else {
            t.text_faint
        };
        p.circle(Point::new(name_x + 4.0, r.center().y), 4.0, dot);
        let name = text.fit(&entry.name, 14.0, status_x - name_x - 120.0);
        text.draw(
            p,
            &name,
            name_x + 16.0,
            base,
            14.0,
            if enabled { t.text } else { t.text_muted },
        );
        let note = entry
            .restriction_label()
            .unwrap_or_else(|| entry.comment.clone());
        let note_x = name_x + 16.0 + text.width(&name, 14.0) + 12.0;
        if note_x < status_x - 70.0 && !note.is_empty() {
            text.draw(
                p,
                &text.fit(&note, 12.0, status_x - note_x - 16.0),
                note_x,
                base,
                12.0,
                t.text_faint,
            );
        }
        // Status pill.
        let pill = Rect::new(status_x, r.center().y - 11.0, 86.0, 22.0);
        p.rounded_rect(
            pill,
            11.0,
            if enabled {
                Color::rgb(0x22, 0xc5, 0x5e).with_alpha(36)
            } else {
                t.control
            },
        );
        text.draw_center(
            p,
            entry.status.label(),
            pill.center().x,
            base,
            12.5,
            if enabled {
                Color::rgb(0x16, 0xa3, 0x4a)
            } else {
                t.text_muted
            },
        );
        let source = if entry.overrides_system {
            match entry.kind {
                StartupKind::XdgDesktop => format!("{} (override)", entry.source.label()),
                StartupKind::LaunchAgent => {
                    format!("{} (same label)", entry.source.label())
                }
                StartupKind::LaunchDaemon => "LaunchDaemon".to_string(),
                StartupKind::WindowsStartupFolder => {
                    format!("{} (Startup folder)", entry.source.label())
                }
                StartupKind::WindowsRegistryRun => windows_registry_scope_of(entry)
                    .map(|scope| scope.label().to_string())
                    .unwrap_or_else(|| entry.source.label().to_string()),
            }
        } else {
            match entry.kind {
                StartupKind::LaunchDaemon => "LaunchDaemon".to_string(),
                StartupKind::WindowsRegistryRun => windows_registry_scope_of(entry)
                    .map(|scope| scope.label().to_string())
                    .unwrap_or_else(|| entry.source.label().to_string()),
                _ => entry.source.label().to_string(),
            }
        };
        text.draw(
            p,
            &text.fit(&source, 13.0, cmd_x - source_x - 16.0),
            source_x,
            base,
            13.0,
            t.text_muted,
        );
        text.draw(
            p,
            &text.fit(&entry.exec, 12.5, l.table.right() - cmd_x - 24.0),
            cmd_x,
            base,
            12.5,
            t.text_faint,
        );
    }
    p.pop_clip();

    if vis.len() > page {
        let track = Rect::new(
            l.table.right() - 8.0,
            l.rows_area.y() + 6.0,
            4.0,
            l.rows_area.height() - 12.0,
        );
        p.rounded_rect(track, 2.0, t.border.with_alpha(90));
        let thumb_h = (track.height() * page as f32 / vis.len() as f32).max(28.0);
        let max_scroll = vis.len() - page;
        let frac = app.startup_scroll.min(max_scroll) as f32 / max_scroll as f32;
        p.rounded_rect(
            Rect::new(
                track.x(),
                track.y() + (track.height() - thumb_h) * frac,
                4.0,
                thumb_h,
            ),
            2.0,
            t.text_faint,
        );
    }
}

/// Details panel geometry, shared by draw + hit registration.
fn details_panel_rect(l: &Layout) -> Rect {
    let w = 420.0f32.min(l.table.width() - 24.0);
    let h = (l.table.height() - 12.0).max(200.0);
    Rect::new(l.table.right() - w - 12.0, l.table.y() + 6.0, w, h)
}

fn details_button_rects(panel: Rect) -> (Rect, Rect) {
    let bw = (panel.width() - 40.0) / 2.0;
    (
        Rect::new(panel.x() + 16.0, panel.bottom() - 52.0, bw, 36.0),
        Rect::new(panel.x() + 24.0 + bw, panel.bottom() - 52.0, bw, 36.0),
    )
}

fn draw_details(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    let t = &app.theme;
    let panel = details_panel_rect(l);
    let w = panel.width();
    // Opaque overlay surface: Glass chrome is translucent and
    // the table behind must not bleed through the text.
    p.rounded_rect(panel, 12.0, t.dialog_surface());
    p.border(panel, 12.0, 1.0, t.border);
    let row = app
        .selected
        .and_then(|pid| app.rows.iter().find(|r| r.proc.pid == pid));
    let mut lines: Vec<String> = match row {
        Some(r) => vec![
            format!("{} — pid {}", r.proc.name, r.proc.pid),
            format!(
                "{}: {}   {}: {}",
                tr(app.locale, "user"),
                r.proc.user,
                tr(app.locale, "state"),
                r.proc.state_label()
            ),
            format!(
                "ppid: {}   {}: {}",
                r.proc.ppid,
                tr(app.locale, "threads"),
                r.proc.threads
            ),
            format!(
                "{}: {}   {}: {}",
                tr(app.locale, "cpu"),
                if r.cpu_pct.is_finite() {
                    format!("{:.1}%", r.cpu_pct)
                } else {
                    "unavailable".into()
                },
                tr(app.locale, "memory"),
                human_kb(r.proc.rss_kb)
            ),
            format!(
                "{}: {}",
                tr(app.locale, "cpu_time"),
                human_cpu_time(r.proc.cpu_time_secs())
            ),
            format!(
                "I/O read: {}   write: {}",
                r.proc
                    .io_read_bytes
                    .map(human_bytes)
                    .unwrap_or_else(|| "unavailable".into()),
                r.proc
                    .io_write_bytes
                    .map(human_bytes)
                    .unwrap_or_else(|| "unavailable".into())
            ),
            match subtree_summary(&app.rows, r.proc.pid, 0) {
                Some(sub) => format!(
                    "subtree: {} proc · {:.1}% CPU · {} RSS · {} threads",
                    sub.descendant_count + 1,
                    sub.cpu_pct,
                    human_kb(sub.rss_kb),
                    sub.threads
                ),
                None => "subtree: unavailable".into(),
            },
            {
                let chain = ancestor_chain(&app.rows, r.proc.pid, 4);
                if chain.is_empty() {
                    "ancestors: none in snapshot".into()
                } else {
                    format!(
                        "ancestors: {}",
                        chain
                            .iter()
                            .map(|(pid, name)| format!("{name} ({pid})"))
                            .collect::<Vec<_>>()
                            .join(" ← ")
                    )
                }
            },
            // cmdline lives in the footer detail line.
        ],
        None => vec![
            tr(app.locale, "details").to_string(),
            tr(app.locale, "select_process").into(),
        ],
    };
    // Deep inspection (threads/fds/memory composition/signals/
    // affinity), cached on refresh; only shown for the pid it
    // was taken from so a selection change never shows stale
    // data under a new name.
    if let (Some(r), Some(insp)) = (row, &app.inspection) {
        // Identity, not pid alone: a reused pid's inspection
        // must never render under this row's name. Unknown
        // (empty/0, non-Linux) fields cannot disprove a match.
        let same_instance = insp.pid == r.proc.pid
            && (insp.name.is_empty() || insp.name == r.proc.name)
            && (insp.start_ticks == 0
                || r.proc.start_ticks == 0
                || insp.start_ticks == r.proc.start_ticks);
        if same_instance {
            lines.push(insp.summary_line());
            if let Some(exe) = &insp.exe {
                lines.push(format!("exe: {exe}"));
            }
            if let Some(cwd) = &insp.cwd {
                lines.push(format!("cwd: {cwd}"));
            }
            if let Some(cgroup) = &insp.cgroup {
                lines.push(format!("cgroup: {cgroup}"));
            }
            let mem = &insp.memory;
            if mem.pss_kb.is_some() || mem.uss_kb().is_some() {
                lines.push(format!(
                    "PSS {} · USS {} · shared {} · swap {}",
                    mem.pss_kb.map(human_kb).unwrap_or_else(|| "n/a".into()),
                    mem.uss_kb().map(human_kb).unwrap_or_else(|| "n/a".into()),
                    mem.shared_kb()
                        .map(human_kb)
                        .unwrap_or_else(|| "n/a".into()),
                    mem.swap_kb.map(human_kb).unwrap_or_else(|| "n/a".into()),
                ));
            }
            if let (Some(v), Some(nv)) =
                (insp.voluntary_ctx_switches, insp.nonvoluntary_ctx_switches)
            {
                lines.push(format!("ctx switches: {v} voluntary · {nv} involuntary"));
            }
            if !insp.signals.blocked.is_empty() || !insp.signals.pending.is_empty() {
                lines.push(format!(
                    "signals blocked: {} · pending: {}",
                    if insp.signals.blocked.is_empty() {
                        "none".into()
                    } else {
                        insp.signals.blocked.join(" ")
                    },
                    if insp.signals.pending.is_empty() {
                        "none".into()
                    } else {
                        insp.signals.pending.join(" ")
                    },
                ));
            }
            if !insp.threads.is_empty() {
                let top: Vec<String> = insp
                    .threads
                    .iter()
                    .take(4)
                    .map(|th| {
                        format!(
                            "{} {} {}",
                            th.tid,
                            th.state,
                            human_cpu_time(th.cpu_time_secs())
                        )
                    })
                    .collect();
                lines.push(format!(
                    "busiest threads: {}{}",
                    top.join(" · "),
                    if insp.threads_truncated {
                        " (list truncated)"
                    } else {
                        ""
                    }
                ));
            }
            if !insp.fds.is_empty() {
                let kinds: Vec<String> = insp
                    .fd_kind_counts()
                    .iter()
                    .map(|(k, n)| format!("{n} {}", k.label()))
                    .collect();
                lines.push(format!(
                    "open fds: {}{}",
                    kinds.join(" · "),
                    if insp.fds_truncated {
                        " (list truncated)"
                    } else {
                        ""
                    }
                ));
            }
            for note in &insp.notes {
                lines.push(note.clone());
            }
            lines.push(efficiency_state(r.proc.pid).label().to_string());
        }
    }
    let max_lines = ((panel.height() - 96.0) / 19.5).max(1.0) as usize;
    for (i, line) in lines.iter().take(max_lines).enumerate() {
        if line.is_empty() {
            continue;
        }
        text.draw(
            p,
            &text.fit(line, if i == 0 { 16.0 } else { 13.0 }, w - 32.0),
            panel.x() + 16.0,
            panel.y() + 30.0 + i as f32 * 19.5,
            if i == 0 { 16.0 } else { 13.0 },
            if i == 0 { t.text } else { t.text_muted },
        );
    }
    // Efficiency / Affinity actions (two-step, like the footer
    // buttons; armed state is named on the button itself).
    if row.is_some() {
        let (eff_btn, aff_btn) = details_button_rects(panel);
        let eff_armed = matches!(app.confirm, Some((_, ConfirmAction::Efficiency { .. })));
        let aff_armed = matches!(app.confirm, Some((_, ConfirmAction::Affinity { .. })));
        for (rect, label, armed) in [
            (
                eff_btn,
                if eff_armed {
                    tr(app.locale, "confirm_efficiency")
                } else {
                    tr(app.locale, "efficiency")
                },
                eff_armed,
            ),
            (
                aff_btn,
                if aff_armed {
                    tr(app.locale, "confirm_affinity")
                } else {
                    tr(app.locale, "affinity")
                },
                aff_armed,
            ),
        ] {
            p.rounded_rect(
                rect,
                10.0,
                if armed {
                    t.danger.with_alpha(36)
                } else if rect.contains(app.hover) {
                    t.control_hover
                } else {
                    t.control
                },
            );
            p.border(rect, 10.0, 1.0, if armed { t.danger } else { t.border });
            text.draw_center(
                p,
                label,
                rect.center().x,
                rect.center().y + 5.0,
                13.5,
                if armed { t.danger } else { t.text },
            );
        }
    }
}

fn draw_footer(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    let t = &app.theme;
    let f = l.footer;
    if app.tab == TabChoice::Startup {
        let detail = match app.selected_startup() {
            Some(e) => format!(
                "{}  ·  {}  ·  {}  ·  {} source{}  ·  {}  ·  {}",
                e.name,
                e.kind.label(),
                e.status.label(),
                e.source.label(),
                if e.overrides_system {
                    match e.kind {
                        StartupKind::XdgDesktop => " (shadows system entry)",
                        StartupKind::LaunchAgent => " (same label as a system agent)",
                        StartupKind::LaunchDaemon => " (same label as a system entry)",
                        StartupKind::WindowsStartupFolder => " (same name in both Startup folders)",
                        StartupKind::WindowsRegistryRun => " (same name in another Run scope)",
                    }
                } else {
                    ""
                },
                e.path.display(),
                e.exec
            ),
            None => match app.startup.kind {
                StartupKind::XdgDesktop => "Select a startup app to enable or disable it. Disabling a system app writes a user override; the system file is never edited.".to_string(),
                StartupKind::LaunchAgent => "Select a LaunchAgent to enable or disable it. Only your own agents can change; system agents and LaunchDaemons are read-only here.".to_string(),
                StartupKind::LaunchDaemon => "LaunchDaemons run at boot and are read-only here; changing one needs administrator rights.".to_string(),
                StartupKind::WindowsStartupFolder | StartupKind::WindowsRegistryRun => "Select a startup app to enable or disable it. Your Startup folder and HKCU Run entries toggle; common-folder, HKLM and RunOnce entries are read-only.".to_string(),
            },
        };
        text.draw(
            p,
            &text.fit(&detail, 13.0, f.width()),
            f.x(),
            f.y() + 18.0,
            13.0,
            t.text_muted,
        );
        let hint = if !app.status.is_empty() {
            app.status.clone()
        } else if app.selected_startup().is_some_and(|e| !e.can_toggle()) {
            if app
                .selected_startup()
                .is_some_and(|e| e.kind == StartupKind::LaunchDaemon)
            {
                "LaunchDaemons are read-only here (administrator-owned, boot-time) · F5 refreshes"
                    .to_string()
            } else {
                match app.selected_startup().map(|e| e.kind) {
                    Some(StartupKind::WindowsStartupFolder) => {
                        "Common Startup-folder entries are read-only here · F5 refreshes"
                            .to_string()
                    }
                    Some(StartupKind::WindowsRegistryRun) => {
                        "HKLM and RunOnce registry entries are read-only here · F5 refreshes"
                            .to_string()
                    }
                    _ => "System LaunchAgents are read-only here · F5 refreshes".to_string(),
                }
            }
        } else {
            "Changes take effect at next login · F5 refreshes".to_string()
        };
        text.draw(
            p,
            &text.fit(&hint, 13.0, (l.end_btn.x() - f.x() - 16.0).max(80.0)),
            f.x(),
            f.bottom() - 18.0,
            13.0,
            t.text_faint,
        );
        let (label, enabled) = match app.selected_startup() {
            Some(e) if e.status.is_enabled() => (tr(app.locale, "disable"), e.can_toggle()),
            Some(e) => (tr(app.locale, "enable"), e.can_toggle()),
            None => (tr(app.locale, "enable_disable"), false),
        };
        let b = l.end_btn;
        p.rounded_rect(
            b,
            10.0,
            if enabled && b.contains(app.hover) {
                t.control_hover
            } else {
                t.control
            },
        );
        p.border(b, 10.0, 1.0, t.border);
        text.draw_center(
            p,
            label,
            b.center().x,
            b.center().y + 5.0,
            14.0,
            if enabled { t.text } else { t.text_faint },
        );
        return;
    }
    if app.tab == TabChoice::History {
        let detail = match app
            .history_selected
            .as_ref()
            .and_then(|n| app.history.apps.get(n))
        {
            Some(a) => format!(
                "{}  ·  {}  ·  io {} read / {} written{}  ·  activate again to show live processes",
                a.name,
                app_usage_label(a, app.history.total_cpu_secs()),
                human_bytes(a.io_read_bytes),
                human_bytes(a.io_write_bytes),
                if a.io_partial { " (partial)" } else { "" }
            ),
            None => "Select a recorded app; recording runs only while this app is open and stores names only, never command lines.".to_string(),
        };
        text.draw(
            p,
            &text.fit(&detail, 13.0, f.width()),
            f.x(),
            f.y() + 18.0,
            13.0,
            t.text_muted,
        );
        let hint = if app.status.is_empty() {
            "F6 tabs · type to search · Up/Down select · gaps are counted, never interpolated"
                .to_string()
        } else {
            app.status.clone()
        };
        text.draw(
            p,
            &text.fit(&hint, 13.0, f.width()),
            f.x(),
            f.bottom() - 18.0,
            13.0,
            if app.history_clear_armed {
                t.danger
            } else {
                t.text_faint
            },
        );
        return;
    }
    // Selected process detail line.
    let priority_label = app.selected.and_then(process_priority_label);
    let priority_seg = priority_label
        .as_ref()
        .map(|label| format!("  ·  priority {label}"))
        .unwrap_or_default();
    let detail = match app.selected_row() {
        Some(r) => format!(
            "{}  ·  pid {} (parent {})  ·  {}  ·  {} {}  ·  {} {}  ·  {} RSS{}{}{}  ·  {}",
            r.proc.name,
            r.proc.pid,
            r.proc.ppid,
            r.proc.state_label(),
            r.proc.threads,
            if r.proc.threads == 1 { "thread" } else { "threads" },
            descendant_count(&app.rows, r.proc.pid),
            if descendant_count(&app.rows, r.proc.pid) == 1 {
                "child"
            } else {
                "children"
            },
            human_kb(r.proc.rss_kb),
            if r.proc.swap_kb > 0 {
                format!("  ·  {} swap", human_kb(r.proc.swap_kb))
            } else {
                String::new()
            },
            match (
                r.proc.io_read_bytes,
                r.proc.io_write_bytes,
                r.proc.fd_count,
                r.proc.handle_count,
            ) {
                (Some(rd), Some(wr), Some(fd), _) => format!(
                    "  ·  io {} read / {} written  ·  {fd} fds",
                    human_bytes(rd),
                    human_bytes(wr)
                ),
                (Some(rd), Some(wr), None, Some(handles)) => format!(
                    "  ·  io {} read / {} written  ·  {handles} handles",
                    human_bytes(rd),
                    human_bytes(wr)
                ),
                _ => "  ·  io/fds unavailable".to_string(),
            },
            priority_seg,
            r.proc.cmdline
        ),
        None => "Select a process to see its command line. CPU % is per-core: 100% is one fully busy core.".into(),
    };
    // An armed End tree confirmation lists descendants; it
    // needs the full footer width, so it takes the detail
    // line while armed (the hint line keeps the short prompt).
    let end_tree_armed = matches!(app.confirm, Some((_, ConfirmAction::EndTree(_))));
    let detail = if end_tree_armed {
        app.status.clone()
    } else {
        detail
    };
    text.draw(
        p,
        &text.fit(&detail, 13.0, f.width()),
        f.x(),
        f.y() + 18.0,
        13.0,
        if end_tree_armed {
            t.danger
        } else {
            t.text_muted
        },
    );
    // Status / hint line (left of the buttons).
    let hint = if end_tree_armed {
        let button = if matches!(
            app.confirm,
            Some((_, ConfirmAction::EndTree(KillSignal::Kill)))
        ) {
            tr(app.locale, "force_tree")
        } else {
            tr(app.locale, "end_tree")
        };
        format!("Click {button} again to confirm \u{b7} Escape disarms")
    } else if app.status.is_empty() {
        if app.tree_mode && app.tab == TabChoice::Processes {
            "Tree view · Left/Right collapse/expand · Alt+T flat · type to search".to_string()
        } else {
            "Tab controls · F6 tabs · type to search · F5 refresh · buttons ask first".to_string()
        }
    } else {
        app.status.clone()
    };
    text.draw(
        p,
        &text.fit(&hint, 13.0, (l.suspend_btn.x() - f.x() - 16.0).max(80.0)),
        f.x(),
        f.bottom() - 18.0,
        13.0,
        if app.confirm.is_some() {
            t.danger
        } else {
            t.text_faint
        },
    );

    let has_sel = app.selected.is_some();
    // Suspend/Resume + priority steppers (reversible actions,
    // neutral styling; End/Force stay danger). All four are
    // confirmation-gated: an armed button says so.
    let stopped = app
        .selected_row()
        .map(|r| matches!(r.proc.state, 'T' | 't'))
        .unwrap_or(false);
    let priority_known = priority_label.is_some();
    let neutral = |p: &mut Painter, r: Rect, label: &str, enabled: bool| {
        p.rounded_rect(
            r,
            10.0,
            if enabled && r.contains(app.hover) {
                t.control_hover
            } else {
                t.control
            },
        );
        p.border(r, 10.0, 1.0, t.border);
        text.draw_center(
            p,
            label,
            r.center().x,
            r.center().y + 5.0,
            13.5,
            if enabled { t.text } else { t.text_faint },
        );
    };
    let suspend_armed = matches!(app.confirm, Some((_, ConfirmAction::SuspendToggle { .. })));
    let prio_down_armed = matches!(
        app.confirm,
        Some((_, ConfirmAction::PriorityStep { raise: false }))
    );
    let prio_up_armed = matches!(
        app.confirm,
        Some((_, ConfirmAction::PriorityStep { raise: true }))
    );
    neutral(
        p,
        l.suspend_btn,
        match (stopped, suspend_armed) {
            (true, true) => tr(app.locale, "confirm_resume"),
            (true, false) => tr(app.locale, "resume"),
            (false, true) => tr(app.locale, "confirm_suspend"),
            (false, false) => tr(app.locale, "suspend"),
        },
        has_sel,
    );
    neutral(
        p,
        l.prio_down_btn,
        if prio_down_armed {
            tr(app.locale, "confirm_priority_down")
        } else {
            tr(app.locale, "priority_down")
        },
        has_sel && priority_known,
    );
    neutral(
        p,
        l.prio_up_btn,
        if prio_up_armed {
            tr(app.locale, "confirm_priority_up")
        } else {
            tr(app.locale, "priority_up")
        },
        has_sel && priority_known,
    );
    let end_armed = matches!(
        app.confirm,
        Some((_, ConfirmAction::Kill(KillSignal::Term)))
    );
    let force_armed = matches!(
        app.confirm,
        Some((_, ConfirmAction::Kill(KillSignal::Kill)))
    );
    // End task (filled danger).
    let eb = l.end_btn;
    p.rounded_rect(
        eb,
        10.0,
        Color::rgb(0xdc, 0x26, 0x26).with_alpha(if has_sel { 255 } else { 90 }),
    );
    text.draw_center(
        p,
        if end_armed {
            tr(app.locale, "confirm_end_task")
        } else {
            tr(app.locale, "end_task")
        },
        eb.center().x,
        eb.center().y + 5.0,
        14.0,
        Color::WHITE,
    );
    // End tree (outlined danger, like Force kill: wider blast
    // radius than End task, same SIGTERM).
    let etb = l.end_tree_btn;
    let end_tree_armed = matches!(
        app.confirm,
        Some((_, ConfirmAction::EndTree(KillSignal::Term)))
    );
    p.rounded_rect(
        etb,
        10.0,
        if end_tree_armed {
            Color::rgb(0xdc, 0x26, 0x26).with_alpha(if has_sel { 255 } else { 90 })
        } else if etb.contains(app.hover) && has_sel {
            t.danger.with_alpha(36)
        } else {
            t.control
        },
    );
    p.border(
        etb,
        10.0,
        1.0,
        t.danger.with_alpha(if has_sel { 255 } else { 90 }),
    );
    text.draw_center(
        p,
        if end_tree_armed {
            tr(app.locale, "confirm_tree")
        } else {
            tr(app.locale, "end_tree")
        },
        etb.center().x,
        etb.center().y + 5.0,
        14.0,
        if end_tree_armed {
            Color::WHITE
        } else {
            t.danger.with_alpha(if has_sel { 255 } else { 120 })
        },
    );
    // Force tree (outlined danger; armed = filled, like End
    // tree, but the label keeps the SIGKILL distinction).
    let ftb = l.force_tree_btn;
    let force_tree_armed = matches!(
        app.confirm,
        Some((_, ConfirmAction::EndTree(KillSignal::Kill)))
    );
    p.rounded_rect(
        ftb,
        10.0,
        if force_tree_armed {
            Color::rgb(0xdc, 0x26, 0x26).with_alpha(if has_sel { 255 } else { 90 })
        } else if ftb.contains(app.hover) && has_sel {
            t.danger.with_alpha(36)
        } else {
            t.control
        },
    );
    p.border(
        ftb,
        10.0,
        1.0,
        t.danger.with_alpha(if has_sel { 255 } else { 90 }),
    );
    text.draw_center(
        p,
        if force_tree_armed {
            tr(app.locale, "confirm_force_tree")
        } else {
            tr(app.locale, "force_tree")
        },
        ftb.center().x,
        ftb.center().y + 5.0,
        14.0,
        if force_tree_armed {
            Color::WHITE
        } else {
            t.danger.with_alpha(if has_sel { 255 } else { 120 })
        },
    );
    // Force kill (outlined danger).
    let fb2 = l.force_btn;
    p.rounded_rect(
        fb2,
        10.0,
        if fb2.contains(app.hover) && has_sel {
            t.danger.with_alpha(36)
        } else {
            t.control
        },
    );
    p.border(
        fb2,
        10.0,
        1.0,
        t.danger.with_alpha(if has_sel { 255 } else { 90 }),
    );
    text.draw_center(
        p,
        if force_armed {
            tr(app.locale, "confirm_force_kill")
        } else {
            tr(app.locale, "force_kill")
        },
        fb2.center().x,
        fb2.center().y + 5.0,
        14.0,
        t.danger.with_alpha(if has_sel { 255 } else { 120 }),
    );
}

// ---------- input ----------
fn click(app: &mut App, x: f32, y: f32, _w: f32, _h: f32) {
    let Some(id) = app.hits.hit(Point::new(x, y)).map(str::to_string) else {
        return;
    };
    if id.starts_with("summary:") || id == "status" {
        return;
    }
    app.a11y.pointer_focus(&id);
    app.search_focus = id == "search";
    app.activate(&id);
}

fn theme_from(choice: ThemeChoice) -> Theme {
    match choice {
        ThemeChoice::Light => suite::theme_for(ThemeKind::Light),
        ThemeChoice::Dark => suite::theme_for(ThemeKind::Dark),
        ThemeChoice::Glass => suite::theme_for(ThemeKind::Glass),
    }
}

fn print_once() {
    let mut tracker = Tracker::new();
    let snap = sample_system();
    let _ = tracker.update(&snap, 1.0);
    std::thread::sleep(Duration::from_millis(400));
    let snap = sample_system();
    let mut rows = tracker.update(&snap, 0.4);
    sort_rows(&mut rows, SortKey::Cpu, true);
    println!(
        "Crabby Task Manager — {} · CPU {:.0}% ({} cores) · memory {} of {} ({:.0}%) · swap {} of {} · load {:.2} {:.2} {:.2} · up {}",
        hostname(),
        tracker.cpu_pct,
        snap.cores.len(),
        human_kb(snap.mem.used_kb()),
        human_kb(snap.mem.total_kb),
        snap.mem.used_pct(),
        human_kb(snap.mem.swap_used_kb()),
        human_kb(snap.mem.swap_total_kb),
        snap.load.0,
        snap.load.1,
        snap.load.2,
        human_duration(snap.uptime_secs),
    );
    println!(
        "{:<24} {:>7} {:<12} {:<10} {:>6} {:>10} {:>7} {:>9}",
        "NAME", "PID", "USER", "STATE", "CPU %", "MEMORY", "THREADS", "CPU TIME"
    );
    for r in rows.iter().take(25) {
        println!(
            "{:<24.24} {:>7} {:<12.12} {:<10} {:>6.1} {:>10} {:>7} {:>9}",
            r.proc.name,
            r.proc.pid,
            r.proc.user,
            r.proc.state_label(),
            r.cpu_pct,
            human_kb(r.proc.rss_kb),
            r.proc.threads,
            human_cpu_time(r.proc.cpu_time_secs()),
        );
    }
    println!("… {} processes total (CPU % is per-core)", rows.len());
    // Two real samples a measured interval apart; summary_label
    // reports sampling/unavailable per source instead of zeros.
    let mut rt = ResourceTracker::new();
    rt.update(&sample_resources(), 1.0);
    let t0 = Instant::now();
    std::thread::sleep(Duration::from_millis(300));
    let res = sample_resources();
    rt.update(&res, t0.elapsed().as_secs_f32());
    let psi = |p: Option<ResourcePressure>| {
        p.map(|p| format!("{:.1}%", p.some_avg10))
            .unwrap_or_else(|| "unavailable".to_string())
    };
    println!(
        "Resource Monitor: {} \u{b7} CPU pressure {} \u{b7} mem pressure {} \u{b7} io pressure {}",
        rt.summary_label(),
        psi(res.cpu_pressure),
        psi(res.mem_pressure),
        psi(res.io_pressure)
    );
    let health = evaluate_health(&rows, &snap, tracker.cpu_pct, AlertThresholds::default());
    println!(
        "Health: {} · {}",
        health.summary_label(),
        health.states.summary_label()
    );
    for f in &health.findings {
        println!("  [{}] {}", f.severity.label(), f.message);
    }
    let startup = scan_startup();
    println!("Startup: {}", startup.summary_label());
    if startup.supported && startup.entries.is_empty() {
        println!("  {}", startup.empty_message());
    }
    for e in &startup.entries {
        println!(
            "  {:<24.24} {:<9} {:<7} {}",
            e.name,
            e.status.label(),
            e.source.label(),
            e.exec
        );
    }
}

/// Screenshot render states (CRABBY_TM_RENDER_STATE): drive the
/// same fields/actions as the window. Confirmation states arm
/// only and never signal or renice the selected process.
/// Unknown/absent names are inert.
fn sample_windows_startup() -> StartupScan {
    let mk = |id: &str, name: &str, source: StartupSource, status: StartupStatus, path: &str| {
        StartupEntry {
            id: id.into(),
            name: name.into(),
            // Resolved .lnk target, as the real scan reports it.
            exec: format!("C:\\Program Files\\{name}\\{}.exe", name.replace(' ', "")),
            comment: "Shortcut (.lnk)".into(),
            icon: String::new(),
            status,
            source,
            kind: StartupKind::WindowsStartupFolder,
            path: path.into(),
            overrides_system: false,
            only_show_in: Vec::new(),
            not_show_in: Vec::new(),
        }
    };
    let reg = |id: &str,
               name: &str,
               comment: &str,
               source: StartupSource,
               status: StartupStatus,
               path: &str| StartupEntry {
        id: id.into(),
        name: name.into(),
        exec: format!(
            "\"C:\\Program Files\\{name}\\{}.exe\" /background",
            name.replace(' ', "")
        ),
        comment: comment.into(),
        icon: String::new(),
        status,
        source,
        kind: StartupKind::WindowsRegistryRun,
        path: path.into(),
        overrides_system: false,
        only_show_in: Vec::new(),
        not_show_in: Vec::new(),
    };
    StartupScan {
        entries: vec![
            mk("user:enabled:Sync Thing.lnk", "Sync Thing", StartupSource::User, StartupStatus::Enabled,
               "C:\\Users\\user\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\Sync Thing.lnk"),
            mk("user:disabled:Old Updater.lnk", "Old Updater", StartupSource::User, StartupStatus::Disabled,
               "C:\\Users\\user\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\Disabled\\Old Updater.lnk"),
            mk("common:enabled:Team Chat.lnk", "Team Chat", StartupSource::Common, StartupStatus::Enabled,
               "C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\Team Chat.lnk"),
            reg("registry:hkcu-run:Notes Sync", "Notes Sync", "HKCU Run",
                StartupSource::User, StartupStatus::Enabled,
                "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Notes Sync"),
            reg("registry:hklm-run:Vendor Agent", "Vendor Agent",
                "HKLM Run · disabled in StartupApproved · read-only: machine-wide Run entries are read-only here",
                StartupSource::Machine, StartupStatus::Disabled,
                "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Vendor Agent"),
            reg("registry:hkcu-runonce:Setup Finish", "Setup Finish",
                "HKCU RunOnce · read-only: RunOnce entries run once at next logon",
                StartupSource::User, StartupStatus::Enabled,
                "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce\\Setup Finish"),
        ],
        kind: StartupKind::WindowsStartupFolder,
        user_dir: "C:\\Users\\user\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup".into(),
        system_dirs: vec!["C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\Startup".into()],
        daemon_dirs: Vec::new(),
        supported: true,
        note: None,
    }
}

fn apply_render_state(app: &mut App, state: Option<&str>) {
    match state {
        // Honest no-counters / first-sample Resource Monitor states,
        // for screenshot QA on a machine whose counters do work.
        Some("io-unsupported") => {
            app.tab = TabChoice::Resource;
            app.res_snap = ResourceSnapshot {
                net_source: CounterSource::UnsupportedPlatform,
                disk_source: CounterSource::UnsupportedPlatform,
                ..Default::default()
            };
            app.resources = ResourceTracker::new();
            app.resources.update(&app.res_snap, 1.0);
        }
        Some("io-unreadable") => {
            app.tab = TabChoice::Resource;
            app.res_snap = ResourceSnapshot {
                net_source: CounterSource::Unreadable,
                disk_source: CounterSource::Unreadable,
                net_reason: Some("GetIfTable2 failed: Windows error 8".into()),
                disk_reason: Some(
                    "PhysicalDrive1: open failed: Windows error 5 \
                 (partial disk total not shown)"
                        .into(),
                ),
                ..Default::default()
            };
            app.resources = ResourceTracker::new();
            app.resources.update(&app.res_snap, 1.0);
        }
        Some("io-sampling") => {
            app.tab = TabChoice::Resource;
            app.res_snap = sample_resources();
            app.resources = ResourceTracker::new();
            app.resources.update(&app.res_snap, 1.0);
        }
        Some(state @ ("suspend-confirm" | "priority-confirm" | "end-confirm")) => {
            let eligible = app
                .visible()
                .iter()
                .map(|r| (r.proc.pid, r.proc.ppid))
                .find(|(pid, ppid)| *pid > 1 && *ppid > 0 && *pid != std::process::id())
                .map(|(pid, _)| pid);
            if let Some(pid) = eligible {
                app.select(pid);
                match state {
                    "suspend-confirm" => app.request_suspend_toggle(),
                    "priority-confirm" => app.request_priority_step(true),
                    // Arms only; render never clicks again, so no
                    // signal is sent.
                    _ => app.request_kill(KillSignal::Term),
                }
            }
        }
        Some("tree") => {
            app.tab = TabChoice::Processes;
            app.query.clear();
            app.tree_mode = true;
            app.sort = SortKey::Name;
            app.descending = false;
            sort_rows(&mut app.rows, app.sort, app.descending);
            app.scroll = 0;
            // Select the first root that has children and
            // collapse the next such root, so the shot shows
            // indentation plus both expander states when the
            // live process table has them.
            let entries = app.visible_entries();
            let parents: Vec<u32> = entries
                .iter()
                .filter(|e| e.depth == 0 && e.child_count > 0)
                .map(|e| e.row.proc.pid)
                .collect();
            if let Some(first) = parents.first() {
                app.select(*first);
            }
            if let Some(second) = parents.get(1) {
                app.collapsed.insert(*second);
            }
            app.status =
                "Tree view: children under their parent · Left/Right collapse/expand".into();
        }
        Some(state @ ("end-tree-confirm" | "force-tree-confirm")) => {
            // Tree mode + armed End tree confirmation listing
            // descendants. Arms only: the mock kill proves no
            // signal is sent while rendering.
            app.tab = TabChoice::Processes;
            app.query.clear();
            app.tree_mode = true;
            app.sort = SortKey::Name;
            app.descending = false;
            sort_rows(&mut app.rows, app.sort, app.descending);
            let best = app
                .rows
                .iter()
                .filter_map(|r| {
                    end_tree_plan(&app.rows, r.proc.pid, std::process::id())
                        .ok()
                        .filter(|p| p.descendant_count() > 0)
                        .map(|p| (p.descendant_count(), r.proc.pid))
                })
                .max();
            if let Some((_, pid)) = best {
                app.select(pid);
                if let Some(pos) = app
                    .visible_entries()
                    .iter()
                    .position(|e| e.row.proc.pid == pid)
                {
                    app.scroll = pos;
                }
                let signal = if state == "force-tree-confirm" {
                    KillSignal::Kill
                } else {
                    KillSignal::Term
                };
                let executed = app.request_end_tree_with(signal, &mut |_, _| {
                    Err("render state must never signal".into())
                });
                debug_assert!(!executed);
            }
        }
        Some("details-inspector") => {
            // Details panel with the deep inspection of this
            // app's own process (real /proc read, read-only).
            app.tab = TabChoice::Processes;
            app.query.clear();
            app.details_open = true;
            let pid = std::process::id();
            if app.rows.iter().any(|r| r.proc.pid == pid) {
                app.select(pid);
            } else if let Some(first) = app.rows.first() {
                let pid = first.proc.pid;
                app.select(pid);
            }
            app.refresh_inspection();
            app.status =
                "Details: threads, fds, PSS/USS, signals, affinity · Efficiency/Affinity ask first"
                    .into();
        }
        Some("efficiency-confirm") => {
            // Armed efficiency confirmation (arms only; render
            // never clicks again, so nothing is reniced).
            app.tab = TabChoice::Processes;
            app.query.clear();
            app.details_open = true;
            if let Some(row) = app
                .rows
                .iter()
                .find(|r| r.proc.pid != std::process::id() && r.proc.pid > 1)
            {
                let pid = row.proc.pid;
                app.select(pid);
                app.refresh_inspection();
                app.request_efficiency_toggle();
            }
        }
        Some("a11y-focus") => {
            app.tab = TabChoice::Processes;
            app.status = "Keyboard focus on End task. Tab moves, Enter or Space activates.".into();
        }
        Some("search") => {
            // Filter to this app's own row through the real query
            // path (same field typing writes to).
            if let Some(row) = app
                .rows
                .iter()
                .find(|r| r.proc.pid == std::process::id())
                .or_else(|| app.rows.first())
            {
                let name = row.proc.name.clone();
                let pid = row.proc.pid;
                app.query = name.chars().take(6).collect();
                app.scroll = 0;
                app.select(pid);
            }
        }
        Some("sort-memory") => {
            app.tab = TabChoice::Processes;
            app.sort = SortKey::Memory;
            app.descending = true;
            sort_rows(&mut app.rows, app.sort, app.descending);
            app.scroll = 0;
            if let Some(top) = app.visible().first() {
                let pid = top.proc.pid;
                app.select(pid);
            }
        }
        Some("search-no-matches") => {
            // Drive the real process filter to its empty result;
            // clear selection/confirmation so no stale detail or
            // armed action survives behind the empty table.
            app.tab = TabChoice::Processes;
            app.query = "zzz-no-such-process".into();
            app.scroll = 0;
            app.selected = None;
            app.confirm = None;
            app.status = "No processes match your search.".into();
        }
        Some("sort-name") => {
            app.tab = TabChoice::Processes;
            app.query.clear();
            app.sort = SortKey::Name;
            app.descending = false;
            sort_rows(&mut app.rows, app.sort, app.descending);
            app.scroll = 0;
            if let Some(top) = app.visible().first() {
                let pid = top.proc.pid;
                app.select(pid);
            }
        }
        Some("force-kill-confirm") => {
            // Arm only: request_kill's first call never signals.
            let eligible = app
                .visible()
                .iter()
                .map(|r| (r.proc.pid, r.proc.ppid))
                .find(|(pid, ppid)| *pid > 1 && *ppid > 0 && *pid != std::process::id())
                .map(|(pid, _)| pid);
            if let Some(pid) = eligible {
                app.tab = TabChoice::Processes;
                app.select(pid);
                app.request_kill(KillSignal::Kill);
            }
        }
        Some("startup") => {
            // Sample entries for screenshot QA, labelled as
            // sample data in the status line; the live tab scans
            // the real autostart directories.
            app.tab = TabChoice::Startup;
            let entry = |id: &str,
                         name: &str,
                         comment: &str,
                         exec: &str,
                         source: StartupSource,
                         status: StartupStatus,
                         overrides: bool,
                         only: &[&str]| StartupEntry {
                id: id.into(),
                name: name.into(),
                comment: comment.into(),
                exec: exec.into(),
                icon: String::new(),
                path: match source {
                    StartupSource::User => {
                        std::path::PathBuf::from("/home/user/.config/autostart").join(id)
                    }
                    StartupSource::System | StartupSource::Common | StartupSource::Machine => {
                        std::path::PathBuf::from("/etc/xdg/autostart").join(id)
                    }
                },
                source,
                kind: StartupKind::XdgDesktop,
                status,
                overrides_system: overrides,
                only_show_in: only.iter().map(|s| s.to_string()).collect(),
                not_show_in: Vec::new(),
            };
            app.startup = StartupScan {
                kind: StartupKind::XdgDesktop,
                entries: vec![
                    entry(
                        "chat.desktop",
                        "Chat",
                        "Team chat, starts minimized",
                        "chat --minimized",
                        StartupSource::System,
                        StartupStatus::Enabled,
                        false,
                        &[],
                    ),
                    entry(
                        "clipboard-history.desktop",
                        "Clipboard History",
                        "Remembers copied text",
                        "clipboard-history --daemon",
                        StartupSource::User,
                        StartupStatus::Disabled,
                        false,
                        &[],
                    ),
                    entry(
                        "cloud-sync.desktop",
                        "Cloud Sync",
                        "Keeps files in sync",
                        "cloud-sync --daemon",
                        StartupSource::User,
                        StartupStatus::Disabled,
                        true,
                        &[],
                    ),
                    entry(
                        "music-player.desktop",
                        "Music Player",
                        "Resume playback at login",
                        "music-player --resume",
                        StartupSource::User,
                        StartupStatus::Enabled,
                        false,
                        &["Crabby"],
                    ),
                    entry(
                        "software-updates.desktop",
                        "Software Updates",
                        "Checks for updates daily",
                        "software-updates --check",
                        StartupSource::System,
                        StartupStatus::Enabled,
                        false,
                        &[],
                    ),
                ],
                user_dir: "/home/user/.config/autostart".into(),
                system_dirs: vec!["/etc/xdg/autostart".into()],
                daemon_dirs: Vec::new(),
                supported: true,
                note: None,
            };
            app.startup_selected = Some("cloud-sync.desktop".into());
            app.startup_scroll = 0;
            app.status =
                "Sample startup entries (screenshot state) — the live tab scans your autostart folders."
                    .into();
        }
        Some("startup-macos") => {
            // Sample LaunchAgents + LaunchDaemons for screenshot
            // QA, labelled as sample data; the live tab scans
            // the real launchd folders on macOS.
            app.tab = TabChoice::Startup;
            let agent = |label: &str,
                         comment: &str,
                         exec: &str,
                         source: StartupSource,
                         status: StartupStatus,
                         same_label: bool| {
                let dir = match source {
                    StartupSource::User => "/Users/user/Library/LaunchAgents",
                    StartupSource::System | StartupSource::Common | StartupSource::Machine => {
                        "/Library/LaunchAgents"
                    }
                };
                let path = std::path::PathBuf::from(dir).join(format!("{label}.plist"));
                StartupEntry {
                    id: path.display().to_string(),
                    name: label.into(),
                    comment: comment.into(),
                    exec: exec.into(),
                    icon: String::new(),
                    path,
                    source,
                    kind: StartupKind::LaunchAgent,
                    status,
                    overrides_system: same_label,
                    only_show_in: Vec::new(),
                    not_show_in: Vec::new(),
                }
            };
            app.startup = StartupScan {
                kind: StartupKind::LaunchAgent,
                entries: vec![
                    agent(
                        "com.example.chat",
                        "runs at login",
                        "/Applications/Chat.app/Contents/MacOS/Chat --minimized",
                        StartupSource::User,
                        StartupStatus::Enabled,
                        false,
                    ),
                    agent(
                        "com.example.cloud-sync",
                        "runs at login · kept alive (conditional)",
                        "\"/Applications/Cloud Sync.app/Contents/MacOS/sync\" --daemon",
                        StartupSource::User,
                        StartupStatus::Enabled,
                        true,
                    ),
                    agent(
                        "com.example.nightly-backup",
                        "on a calendar schedule",
                        "/usr/local/bin/nightly-backup",
                        StartupSource::User,
                        StartupStatus::Disabled,
                        false,
                    ),
                    agent(
                        "com.example.updates",
                        "every 1h · session: Aqua",
                        "/Library/PrivilegedHelperTools/com.example.updates --check",
                        StartupSource::System,
                        StartupStatus::Enabled,
                        false,
                    ),
                    agent(
                        "org.example.clipboard-history",
                        "on demand — does not run at login",
                        "/Applications/Clipboard History.app/Contents/MacOS/history",
                        StartupSource::User,
                        StartupStatus::Enabled,
                        false,
                    ),
                    StartupEntry {
                        id: "/Library/LaunchDaemons/com.example.vpn-helper.plist".into(),
                        name: "com.example.vpn-helper".into(),
                        comment: "runs at boot · as root · kept alive".into(),
                        exec: "/Library/PrivilegedHelperTools/com.example.vpn-helper".into(),
                        icon: String::new(),
                        path: "/Library/LaunchDaemons/com.example.vpn-helper.plist".into(),
                        source: StartupSource::System,
                        kind: StartupKind::LaunchDaemon,
                        status: StartupStatus::Enabled,
                        overrides_system: false,
                        only_show_in: Vec::new(),
                        not_show_in: Vec::new(),
                    },
                    StartupEntry {
                        id: "/Library/LaunchDaemons/com.example.backup-agent.plist".into(),
                        name: "com.example.backup-agent".into(),
                        comment: "on a calendar schedule · as user _backup".into(),
                        exec: "/usr/local/libexec/backup-agent --scheduled".into(),
                        icon: String::new(),
                        path: "/Library/LaunchDaemons/com.example.backup-agent.plist".into(),
                        source: StartupSource::System,
                        kind: StartupKind::LaunchDaemon,
                        status: StartupStatus::Disabled,
                        overrides_system: false,
                        only_show_in: Vec::new(),
                        not_show_in: Vec::new(),
                    },
                ],
                user_dir: "/Users/user/Library/LaunchAgents".into(),
                system_dirs: vec![
                    "/Library/LaunchAgents".into(),
                    "/System/Library/LaunchAgents".into(),
                ],
                daemon_dirs: vec![
                    "/Library/LaunchDaemons".into(),
                    "/System/Library/LaunchDaemons".into(),
                ],
                supported: true,
                note: Some("1 plist skipped (binary, oversized or unreadable)".into()),
            };
            // Select the daemon so the read-only footer and
            // disabled toggle are part of the shot.
            app.startup_selected =
                Some("/Library/LaunchDaemons/com.example.vpn-helper.plist".into());
            app.startup_scroll = 0;
            app.status =
                "Sample LaunchAgents and LaunchDaemons (screenshot state) — the live tab scans the real launchd folders."
                    .into();
        }
        Some("startup-empty") => {
            // Supported XDG scan shape with no entries, labelled
            // as a sample in the status line; the live tab scans
            // the real autostart directories.
            app.tab = TabChoice::Startup;
            app.query.clear();
            app.startup = StartupScan {
                entries: Vec::new(),
                kind: StartupKind::XdgDesktop,
                user_dir: "/home/user/.config/autostart".into(),
                system_dirs: vec!["/etc/xdg/autostart".into()],
                daemon_dirs: Vec::new(),
                supported: true,
                note: None,
            };
            app.startup_selected = None;
            app.startup_scroll = 0;
            app.status =
                "Sample empty startup scan (screenshot state) — the live tab scans your autostart folders."
                    .into();
        }
        Some("insights") => {
            app.tab = TabChoice::Insights;
            app.health = evaluate_health(&app.rows, &app.snap, app.tracker.cpu_pct, app.thresholds);
            app.status = format!("Insights: {}", app.health.summary_label());
        }
        Some("insights-alerts") => {
            // Real findings from the live snapshot at deliberately
            // strict thresholds (labelled in the status line), so
            // the warning state renders on a healthy machine too.
            app.tab = TabChoice::Insights;
            app.thresholds = AlertThresholds {
                cpu_pct: 1.0,
                mem_pct: 1.0,
                swap_pct: 1.0,
                load_per_core: 0.1,
                proc_cpu_pct: 1.0,
                proc_mem_pct: 1.0,
            };
            app.health = evaluate_health(&app.rows, &app.snap, app.tracker.cpu_pct, app.thresholds);
            app.status =
                "Insights at strict sample thresholds (live snapshot, nothing acted on)".into();
        }
        Some("history") => {
            app.tab = TabChoice::History;
            app.query.clear();
            app.history = sample_history();
            app.history_selected = Some("crabbyfiles".into());
            app.history_scroll = 0;
            app.status =
                "Sample recorded usage (screenshot state) — the live tab records while the app runs."
                    .into();
        }
        Some("paused") => {
            app.paused = true;
            app.status = "Paused — F5 samples once".into();
        }
        Some("details") => {
            app.tab = TabChoice::Processes;
            app.details_open = true;
            if app.selected.is_none() {
                app.selected = app.visible().first().map(|r| r.proc.pid);
            }
            app.status = "Process details (screenshot state)".into();
        }
        Some("locale-fr") => {
            app.locale = Locale::Fr;
            app.tab = TabChoice::Processes;
            app.details_open = true;
            if app.selected.is_none() {
                app.selected = app.visible().first().map(|r| r.proc.pid);
            }
            app.status = "Locale fr (screenshot state)".into();
        }
        Some("startup-windows") => {
            app.tab = TabChoice::Startup;
            app.query.clear();
            app.startup = sample_windows_startup();
            app.startup_selected = app.startup.entries.first().map(|e| e.id.clone());
            app.startup_scroll = 0;
            app.status = "Sample Windows Startup-folder and registry Run entries (screenshot state) — the live tab scans the real folders and Run keys on Windows.".into();
        }
        Some("no-selection") => {
            // Guard prompt: an action with nothing selected
            // asks for a selection instead of acting.
            app.tab = TabChoice::Processes;
            app.selected = None;
            app.confirm = None;
            app.request_kill(KillSignal::Term);
        }
        _ => {}
    }
}

fn render_png(app: &mut App, text: &Text, path: &str) {
    // Build a short real history so graphs/CPU% are honest, not flat.
    // 34 samples also fills a few long-history buckets.
    for _ in 0..34 {
        std::thread::sleep(Duration::from_millis(80));
        app.refresh();
    }
    if app.selected.is_none() {
        if let Some(top) = app.visible().first() {
            app.selected = Some(top.proc.pid);
        }
    }
    apply_render_state(app, std::env::var("CRABBY_TM_RENDER_STATE").ok().as_deref());
    let (w, h) = (1180u32, 760u32);
    let mut fb = Framebuffer::new(w, h);
    if std::env::var("CRABBY_TM_RENDER_STATE").as_deref() == Ok("a11y-focus") {
        if let Some(pid) = app.rows.first().map(|r| r.proc.pid) {
            app.select(pid);
        }
        draw(app, text, &mut fb, w as f32, h as f32, 1.0);
        for _ in 0..64 {
            if app.a11y.focused_id() == Some("end-task") {
                break;
            }
            app.handle_key(
                Key::Tab,
                Modifiers::NONE,
                visible_count(&layout(w as f32, h as f32)),
            );
            draw(app, text, &mut fb, w as f32, h as f32, 1.0);
        }
    }
    draw(app, text, &mut fb, w as f32, h as f32, 1.0);
    let png = encode_png_argb(fb.pixels(), w, h);
    if let Err(e) = std::fs::write(path, png) {
        eprintln!("crabby-task-manager: cannot write screenshot {path}: {e}");
        std::process::exit(1);
    }
    println!("rendered {path} ({w}x{h})");
}

/// Create a new export file, never overwriting. Exports
/// carry full command lines, so on Unix the file is 0600
/// regardless of umask.
fn open_export_new(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

/// Write `body` to a brand-new export file (never
/// overwriting), fsynced before success is reported. On a
/// write failure the partial file we just created is
/// removed, so a failed export never leaves a truncated
/// file that looks like a snapshot.
fn write_new_export(path: &std::path::Path, body: &str) -> std::io::Result<()> {
    use std::io::Write;
    let mut file = open_export_new(path)?;
    let result = file
        .write_all(body.as_bytes())
        .and_then(|()| file.sync_all());
    drop(file);
    if let Err(e) = result {
        let _ = std::fs::remove_file(path);
        return Err(e);
    }
    Ok(())
}

fn main() {
    let args = match parse_args(std::env::args().skip(1)) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("crabby-task-manager: {e}");
            std::process::exit(2);
        }
    };
    if args.help {
        print!("{HELP}");
        return;
    }
    if args.once {
        print_once();
        return;
    }
    if args.history || args.export_history.is_some() {
        let history = match history_path_from_env(|k| std::env::var(k).ok()) {
            Some(path) => match load_history(&path) {
                Ok(h) => h,
                Err(e) => {
                    eprintln!("crabby-task-manager: {e}");
                    std::process::exit(1);
                }
            },
            None => {
                eprintln!("crabby-task-manager: usage-history recording is disabled (CRABBY_TM_HISTORY empty or no config dir)");
                std::process::exit(1);
            }
        };
        if let Some(path) = &args.export_history {
            match write_new_export(std::path::Path::new(path), &export_history_csv(&history)) {
                Ok(()) => {
                    println!("exported {} recorded apps to {path}", history.apps.len());
                }
                Err(e) => {
                    eprintln!("crabby-task-manager: export {path}: {e} (never overwrites)");
                    std::process::exit(1);
                }
            }
        }
        if args.history {
            println!("Usage history: {}", history.summary_label());
            let total = history.total_cpu_secs();
            for a in history.top("", 25) {
                println!("{:<24} {}", a.name, app_usage_label(&a, total));
            }
            if history.is_empty() {
                println!("(recording runs while the GUI is open; nothing recorded yet)");
            }
        }
        return;
    }
    if args.health || args.export_insights.is_some() {
        let mut tracker = Tracker::new();
        let snap = sample_system();
        let _ = tracker.update(&snap, 1.0);
        std::thread::sleep(Duration::from_millis(400));
        let snap = sample_system();
        let rows = tracker.update(&snap, 0.4);
        let health = evaluate_health(&rows, &snap, tracker.cpu_pct, AlertThresholds::default());
        if let Some(path) = &args.export_insights {
            match write_new_export(std::path::Path::new(path), &export_findings_csv(&health)) {
                Ok(()) => {
                    println!("exported {} findings to {path}", health.findings.len());
                }
                Err(e) => {
                    eprintln!("crabby-task-manager: export {path}: {e} (never overwrites)");
                    std::process::exit(1);
                }
            }
        }
        if args.health {
            println!(
                "Health: {} · {}",
                health.summary_label(),
                health.states.summary_label()
            );
            println!("{}", health.thresholds.summary_label());
            for f in &health.findings {
                println!("[{}] {}", f.severity.label(), f.message);
            }
            std::process::exit(if !health.assessable {
                2
            } else if health.level >= Severity::Warning {
                1
            } else {
                0
            });
        }
        return;
    }
    if args.export_csv.is_some() || args.export_json.is_some() {
        let mut tracker = Tracker::new();
        let snap = sample_system();
        let _ = tracker.update(&snap, 1.0);
        std::thread::sleep(Duration::from_millis(400));
        let snap = sample_system();
        let mut rows = tracker.update(&snap, 0.4);
        sort_rows(&mut rows, SortKey::Cpu, true);
        for (path, body) in [
            (args.export_csv.as_deref(), export_csv(&rows)),
            (args.export_json.as_deref(), export_json(&rows, &snap)),
        ] {
            if let Some(path) = path {
                match write_new_export(std::path::Path::new(path), &body) {
                    Ok(()) => {
                        println!("exported {} processes to {path}", rows.len());
                    }
                    Err(e) => {
                        eprintln!("crabby-task-manager: export {path}: {e} (never overwrites)");
                        std::process::exit(1);
                    }
                }
            }
        }
        return;
    }
    let choice = args
        .theme
        .or_else(|| {
            std::env::var("CRABBY_TM_THEME")
                .ok()
                .and_then(|v| parse_theme(&v))
        })
        .unwrap_or(ThemeChoice::Glass);
    let mut app = App::new(theme_from(choice), args.tab);
    let text = Text::load();

    if let Some(path) = args
        .render
        .clone()
        .or_else(|| std::env::var("CRABBY_TM_RENDER").ok())
    {
        render_png(&mut app, &text, &path);
        return;
    }
    // Interactive only: render/--once above never read or
    // write the user's tree preferences.
    if let Some(path) = tree_prefs_path_from_env(|k| std::env::var(k).ok()) {
        app.load_tree_prefs(path, !std::env::args().any(|a| a == "--tab"));
    }
    if let Some(path) = history_path_from_env(|k| std::env::var(k).ok()) {
        app.load_history_file(path);
    }

    let config = WindowConfig {
        title: "Crabby Task Manager".into(),
        width: 1100,
        height: 720,
    };
    let mut window = match create_window(&config) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("crabby-task-manager: {e}");
            std::process::exit(1);
        }
    };
    let (mut w, mut h) = window.size();
    #[cfg(unix)]
    let _a11y_server = if std::env::var_os("CRABBY_A11Y_DISABLE").is_none() {
        Some(ui::atspi_server::spawn(
            ui::atspi_server::AtspiConfig::from_env("Crabby Task Manager"),
            app.a11y_shared.clone(),
        ))
    } else {
        None
    };
    loop {
        let mut dirty = true;
        match window.next_event(Duration::from_millis(200)) {
            Some(Event::Close) => break,
            Some(Event::Resize { width, height }) => {
                w = width;
                h = height;
            }
            Some(Event::MouseMove { x, y, .. }) => app.hover = Point::new(x as f32, y as f32),
            Some(Event::MouseDown {
                x,
                y,
                button: MouseButton::Left,
                ..
            }) => click(&mut app, x as f32, y as f32, w as f32, h as f32),
            Some(Event::Wheel { delta_y, .. }) => {
                let page = visible_count(&layout(w as f32, h as f32));
                let step = (delta_y * 3.0).round() as i32;
                if app.tab == TabChoice::Startup {
                    let n = app.visible_startup().len();
                    let max_scroll = n.saturating_sub(page);
                    app.startup_scroll =
                        (app.startup_scroll as i32 + step).clamp(0, max_scroll as i32) as usize;
                } else if app.tab == TabChoice::History {
                    let n = app.visible_history().len();
                    let max_scroll = n.saturating_sub(page);
                    app.history_scroll =
                        (app.history_scroll as i32 + step).clamp(0, max_scroll as i32) as usize;
                } else {
                    let n = app.visible().len();
                    let max_scroll = n.saturating_sub(page);
                    app.scroll = (app.scroll as i32 + step).clamp(0, max_scroll as i32) as usize;
                }
            }
            Some(Event::Text(s)) => {
                if app.search_focus {
                    // Bounded query: filter honours 256 chars,
                    // storage must not grow past that either.
                    let room = 256usize.saturating_sub(app.query.chars().count());
                    app.query.extend(s.chars().take(room));
                    app.scroll = 0;
                }
            }
            Some(Event::Key {
                key,
                pressed: true,
                modifiers,
            }) => {
                let page = visible_count(&layout(w as f32, h as f32));
                if !app.handle_key(key, modifiers, page) {
                    dirty = false;
                }
            }
            _ => {}
        }
        if app.poll_a11y_commands() {
            dirty = true;
        }
        if !app.paused && app.last_refresh.elapsed() >= Duration::from_secs(app.refresh_secs) {
            app.refresh();
            dirty = true;
        }
        if dirty {
            let scale = window.scale_factor();
            let (pw, ph) = ((w as f32 * scale) as u32, (h as f32 * scale) as u32);
            let mut fb = Framebuffer::new(pw.max(1), ph.max(1));
            draw(&mut app, &text, &mut fb, w as f32, h as f32, scale);
            window.present(fb.pixels(), pw, ph);
        }
    }
}

#[cfg(test)]
mod a11y_tests {
    use super::*;

    fn app() -> (App, Text, Framebuffer) {
        let mut app = App::new(theme_from(ThemeChoice::Light), TabChoice::Processes);
        // On a platform whose sampler returns no rows (unsupported
        // platform, sampler failure), End task would stay disabled
        // and unreachable by Tab; seed one synthetic row so
        // traversal parity is tested the same on every platform.
        if app.rows.is_empty() {
            app.rows.push(ProcRow {
                proc: ProcInfo {
                    pid: 424_242,
                    name: "synthetic".into(),
                    state: 'S',
                    ..Default::default()
                },
                cpu_pct: 0.0,
            });
        }
        if let Some(pid) = app.rows.first().map(|r| r.proc.pid) {
            app.select(pid);
        }
        let text = Text::load();
        let mut fb = Framebuffer::new(1180, 760);
        draw(&mut app, &text, &mut fb, 1180.0, 760.0, 1.0);
        (app, text, fb)
    }
    fn redraw(app: &mut App, text: &Text, fb: &mut Framebuffer) {
        draw(app, text, fb, 1180.0, 760.0, 1.0);
    }

    #[test]
    fn tab_traversal_and_activation_parity() {
        let (mut app, text, mut fb) = app();
        let mut seen = Vec::new();
        for _ in 0..40 {
            assert!(app.handle_key(Key::Tab, Modifiers::NONE, 10));
            redraw(&mut app, &text, &mut fb);
            if let Some(id) = app.a11y.focused_id() {
                seen.push(id.to_string());
            }
            if app.a11y.focused_id() == Some("end-task") {
                break;
            }
        }
        assert!(seen.iter().any(|id| id.starts_with("theme:")), "{seen:?}");
        assert!(seen.iter().any(|id| id == "search"), "{seen:?}");
        assert_eq!(app.a11y.focused_id(), Some("end-task"), "{seen:?}");
        // Enter arms (never executes) End task for the selection
        // (pick a process the kill guard allows: not self/system).
        if let Some(pid) = app
            .rows
            .iter()
            .map(|r| r.proc.pid)
            .find(|pid| *pid > 1 && *pid != std::process::id())
        {
            app.select(pid);
            redraw(&mut app, &text, &mut fb);
            assert_eq!(app.a11y.focused_id(), Some("end-task"));
            assert!(app.handle_key(Key::Enter, Modifiers::NONE, 10));
            assert!(matches!(
                app.confirm,
                Some((_, ConfirmAction::Kill(KillSignal::Term)))
            ));
            assert!(app.handle_key(Key::Escape, Modifiers::NONE, 10));
            assert!(app.confirm.is_none());
        }
        // Alt+R mnemonic reaches Refresh.
        assert!(app.handle_key(
            Key::Char('r'),
            Modifiers {
                alt: true,
                ..Modifiers::NONE
            },
            10
        ));
        assert_eq!(app.a11y.focused_id(), Some("refresh"));
    }

    #[test]
    fn tree_roles_audit_and_at_commands() {
        let (mut app, text, mut fb) = app();
        let tree = app
            .a11y
            .semantic_tree("Crabby Task Manager", Rect::new(0.0, 0.0, 1180.0, 760.0));
        let mut roles = Vec::new();
        let mut ids = Vec::new();
        let mut stack = vec![&tree];
        while let Some(node) = stack.pop() {
            roles.push(format!("{:?}:{}", node.role, node.name));
            if let Some(id) = &node.action_id {
                ids.push(id.clone());
            }
            stack.extend(node.children.iter());
        }
        assert!(
            roles.iter().any(|r| r.starts_with("Tab:Processes")),
            "{roles:?}"
        );
        assert!(
            roles.iter().any(|r| r.starts_with("TextField:Search")),
            "{roles:?}"
        );
        assert!(
            roles.iter().any(|r| r.starts_with("StatusBar:")),
            "{roles:?}"
        );
        let mut sorted = ids.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(ids.len(), sorted.len(), "duplicate ids {ids:?}");
        let (_node, issues) = app
            .a11y
            .publish("Crabby Task Manager", Rect::new(0.0, 0.0, 1180.0, 760.0));
        assert!(issues.is_empty(), "{issues:?}");
        // AT SetText drives the same search state as typing.
        app.a11y_shared.push_command(ui::A11yCommand::SetText {
            action_id: "search".into(),
            text: "crabby".into(),
        });
        assert!(app.poll_a11y_commands());
        assert_eq!(app.query, "crabby");
        app.query.clear();
        redraw(&mut app, &text, &mut fb);
        // AT SelectChild on the tab group switches tabs.
        app.a11y_shared.push_command(ui::A11yCommand::SelectChild {
            action_id: "group:Task Manager tabs".into(),
            index: 1,
            mode: ui::SelectMode::Replace,
        });
        assert!(app.poll_a11y_commands());
        assert_eq!(app.tab, TabChoice::Performance);
        redraw(&mut app, &text, &mut fb);
        // Process actions register disabled off the Processes tab.
        let end = app
            .hits
            .entries()
            .find(|(_, id, _)| *id == "end-task")
            .map(|(_, _, m)| m.disabled);
        assert_eq!(end, Some(true));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_app(n: u32) -> App {
        let mut app = App::new(theme_from(ThemeChoice::Light), TabChoice::Processes);
        // Replace live rows with deterministic synthetic ones:
        // rss grows with pid, so memory sort must reverse them.
        app.rows = (0..n)
            .map(|i| ProcRow {
                proc: ProcInfo {
                    pid: 1000 + i,
                    ppid: 1,
                    name: format!("proc{i}"),
                    rss_kb: (i as u64 + 1) * 1024,
                    state: 'S',
                    threads: 1,
                    ..Default::default()
                },
                cpu_pct: 0.0,
            })
            .collect();
        app.selected = None;
        app.scroll = 0;
        app.query.clear();
        app.confirm = None;
        app
    }

    #[test]
    fn render_states_drive_real_fields() {
        let mut app = synthetic_app(60);
        apply_render_state(&mut app, Some("sort-memory"));
        assert_eq!(app.sort, SortKey::Memory);
        assert!(app.descending);
        assert_eq!(app.scroll, 0);
        assert_eq!(app.selected, Some(1059));
        assert!(app
            .rows
            .windows(2)
            .all(|w| w[0].proc.rss_kb >= w[1].proc.rss_kb));

        apply_render_state(&mut app, Some("force-kill-confirm"));
        // Armed only: confirmation pending, nothing signalled.
        assert!(matches!(
            app.confirm,
            Some((_, ConfirmAction::Kill(KillSignal::Kill)))
        ));
        assert!(
            app.status.contains("Click again to confirm"),
            "{}",
            app.status
        );

        let mut app = synthetic_app(60);
        app.selected = Some(1000);
        apply_render_state(&mut app, Some("no-selection"));
        assert_eq!(app.selected, None);
        assert!(app.confirm.is_none());
        assert_eq!(app.status, "Select a process first");

        let mut app = synthetic_app(60);
        app.selected = Some(1000);
        apply_render_state(&mut app, Some("search-no-matches"));
        assert_eq!(app.tab, TabChoice::Processes);
        assert_eq!(app.query, "zzz-no-such-process");
        assert!(app.visible().is_empty());
        assert_eq!(app.selected, None);
        assert!(app.confirm.is_none());
        assert_eq!(app.status, "No processes match your search.");

        let mut app = synthetic_app(60);
        apply_render_state(&mut app, Some("sort-name"));
        assert_eq!(app.sort, SortKey::Name);
        assert!(!app.descending);
        assert_eq!(app.scroll, 0);
        assert!(app
            .rows
            .windows(2)
            .all(|w| { w[0].proc.name.to_lowercase() <= w[1].proc.name.to_lowercase() }));
        assert_eq!(app.selected, app.rows.first().map(|r| r.proc.pid));

        let mut app = synthetic_app(5);
        app.query = "stale".into();
        app.startup_selected = Some("stale.desktop".into());
        apply_render_state(&mut app, Some("startup-empty"));
        assert_eq!(app.tab, TabChoice::Startup);
        assert!(app.query.is_empty());
        assert!(app.startup.supported);
        assert!(app.startup.entries.is_empty());
        assert!(app.visible_startup().is_empty());
        assert_eq!(app.startup_selected, None);
        assert!(app.startup.empty_message().contains("No autostart entries"));
        assert!(app.status.contains("Sample empty"), "{}", app.status);

        // Unknown/absent states are inert.
        let mut app = synthetic_app(5);
        apply_render_state(&mut app, Some("nope"));
        apply_render_state(&mut app, None);
        assert_eq!(app.sort, SortKey::Cpu);
        assert_eq!(app.selected, None);
        assert_eq!(app.scroll, 0);
        assert!(app.confirm.is_none());
    }

    #[test]
    fn tree_mode_grouping_keyboard_search_and_semantics() {
        // Deterministic hierarchy: 1 -> {10 -> {11, 12}, 20},
        // plus orphan 30 (parent absent).
        let mut app = synthetic_app(0);
        let mk = |pid: u32, ppid: u32, name: &str| ProcRow {
            proc: ProcInfo {
                pid,
                ppid,
                name: name.into(),
                state: 'S',
                threads: 1,
                ..Default::default()
            },
            cpu_pct: 0.0,
        };
        app.rows = vec![
            mk(1, 0, "init"),
            mk(10, 1, "shell"),
            mk(11, 10, "editor"),
            mk(12, 10, "compiler"),
            mk(20, 1, "daemon"),
            mk(30, 99, "orphan"),
        ];
        app.activate("tree-toggle");
        assert!(app.tree_mode);
        let flat: Vec<(u32, usize)> = app
            .visible_entries()
            .iter()
            .map(|e| (e.row.proc.pid, e.depth))
            .collect();
        assert_eq!(
            flat,
            vec![(1, 0), (10, 1), (11, 2), (12, 2), (20, 1), (30, 0)]
        );
        // Left collapses the selected parent; selection inside a
        // collapsed subtree moves to the ancestor.
        app.select(11);
        app.toggle_collapsed(10);
        assert_eq!(app.selected, Some(10));
        assert_eq!(
            app.visible().iter().map(|r| r.proc.pid).collect::<Vec<_>>(),
            vec![1, 10, 20, 30]
        );
        // Search ignores collapse: the hidden match reappears,
        // rooted because its parent did not match.
        app.query = "editor".into();
        let found = app.visible_entries();
        assert_eq!(found.len(), 1);
        assert_eq!((found[0].row.proc.pid, found[0].depth), (11, 0));
        app.query.clear();
        // Keyboard: Right expands, Right again goes to first
        // child, Left returns to the parent, Left collapses.
        app.search_focus = true;
        app.select(10);
        assert!(app.handle_key(Key::Right, Modifiers::NONE, 10));
        assert!(!app.collapsed.contains(&10));
        assert!(app.handle_key(Key::Right, Modifiers::NONE, 10));
        assert_eq!(app.selected, Some(11));
        assert!(app.handle_key(Key::Left, Modifiers::NONE, 10));
        assert_eq!(app.selected, Some(10));
        assert!(app.handle_key(Key::Left, Modifiers::NONE, 10));
        assert!(app.collapsed.contains(&10));
        // Sort orders siblings, not the whole table.
        app.collapsed.clear();
        app.set_sort(SortKey::Pid); // descending (numeric default)
        assert_eq!(
            app.visible().iter().map(|r| r.proc.pid).collect::<Vec<_>>(),
            vec![30, 1, 20, 10, 12, 11]
        );
        // Semantics: TreeItem role + level/expanded in label,
        // expander and toggle registered.
        let text = Text::load();
        let mut fb = Framebuffer::new(1180, 760);
        draw(&mut app, &text, &mut fb, 1180.0, 760.0, 1.0);
        let shell = app
            .hits
            .entries()
            .find(|(_, id, _)| *id == "proc:10")
            .map(|(_, _, m)| (m.role, m.label.clone(), m.expanded, m.level))
            .expect("shell row registered");
        assert_eq!(shell.0, ui::Role::TreeItem);
        assert!(shell.1.contains("level 2"), "{}", shell.1);
        assert!(shell.1.contains("2 children, expanded"), "{}", shell.1);
        assert_eq!(shell.2, Some(true), "machine-readable expanded");
        assert_eq!(shell.3, Some(2), "machine-readable level");
        // Leaf rows are not expandable; roots are level 1.
        let leaf = app
            .hits
            .entries()
            .find(|(_, id, _)| *id == "proc:11")
            .map(|(_, _, m)| (m.expanded, m.level))
            .expect("leaf row registered");
        assert_eq!(leaf, (None, Some(3)));
        // The published semantic tree carries expanded/level
        // and groups tree items under a Tree, not a List.
        let (tree, issues) = app
            .a11y
            .publish("Task Manager", Rect::new(0.0, 0.0, 1180.0, 760.0));
        assert!(issues.is_empty(), "{issues:?}");
        let tree = tree.expect("semantic tree");
        fn find<'a>(node: &'a ui::A11yNode, id: &str) -> Option<&'a ui::A11yNode> {
            if node.action_id.as_deref() == Some(id) {
                return Some(node);
            }
            node.children.iter().find_map(|c| find(c, id))
        }
        let group = find(&tree, "group:Processes").expect("processes group");
        assert_eq!(group.role, ui::Role::Tree);
        let shell_node = find(&tree, "proc:10").expect("shell node");
        assert!(shell_node.state.expanded);
        assert!(app
            .hits
            .entries()
            .any(|(_, id, _)| id == "tree-expander:10"));
        assert!(app
            .hits
            .entries()
            .any(|(_, id, m)| id == "tree-toggle" && m.checked));
        // Expander activation collapses via the same path.
        app.activate("tree-expander:10");
        assert!(app.collapsed.contains(&10));
        // Render state drives the real fields; unknown is inert.
        let mut app2 = synthetic_app(0);
        app2.rows = app.rows.clone();
        apply_render_state(&mut app2, Some("tree"));
        assert!(app2.tree_mode);
        assert_eq!(app2.sort, SortKey::Name);
        apply_render_state(&mut app2, Some("nope"));
        assert!(app2.tree_mode);
    }

    #[test]
    fn end_tree_arm_execute_mock_partial_and_safety() {
        let mut app = synthetic_app(0);
        let mk = |pid: u32, ppid: u32, name: &str| ProcRow {
            proc: ProcInfo {
                pid,
                ppid,
                name: name.into(),
                state: 'S',
                threads: 1,
                ..Default::default()
            },
            cpu_pct: 0.0,
        };
        let self_pid = std::process::id();
        app.rows = vec![
            mk(1, 0, "init"),
            mk(10, 1, "shell"),
            mk(11, 10, "editor"),
            mk(13, 11, "lsp"),
            mk(12, 10, "compiler"),
            mk(20, 1, "daemon"),
            mk(self_pid, 20, "crabby-task-manager"),
        ];
        // Arm: confirmation lists count + names, nothing killed.
        app.select(10);
        let mut calls: Vec<u32> = Vec::new();
        assert!(
            !app.request_end_tree_with(KillSignal::Term, &mut |identity, _| {
                calls.push(identity.pid);
                Ok(String::new())
            })
        );
        assert!(calls.is_empty());
        assert_eq!(
            app.confirm,
            Some((10, ConfirmAction::EndTree(KillSignal::Term)))
        );
        assert!(
            app.status
                .contains("+ 3 descendants (lsp, editor, compiler)"),
            "{}",
            app.status
        );
        assert!(app.status.contains("children first"), "{}", app.status);
        // Execute with a mock: children-first, editor fails,
        // walk continues, status reports the partial end.
        assert!(
            app.request_end_tree_with(KillSignal::Term, &mut |identity, sig| {
                let pid = identity.pid;
                calls.push(pid);
                assert_eq!(sig, KillSignal::Term);
                if pid == 11 {
                    Err("permission denied".into())
                } else {
                    Ok(format!("ok {pid}"))
                }
            })
        );
        assert_eq!(calls, vec![13, 11, 12, 10]);
        assert!(app.confirm.is_none());
        assert!(app.status.contains("partial: 3/4"), "{}", app.status);
        assert!(app.status.contains("editor (pid 11)"), "{}", app.status);
        // Safety: PID 1, self and ancestor-of-self never arm.
        for pid in [1, self_pid, 20] {
            app.select(pid);
            assert!(!app.request_end_tree_with(KillSignal::Term, &mut |_, _| Ok(String::new())));
            assert!(app.confirm.is_none(), "pid {pid} armed");
            assert!(app.status.contains("Refusing"), "pid {pid}: {}", app.status);
        }
        // Keyboard: Shift+Delete arms (only arms here; execution
        // above went through the mock, never a real signal).
        app.select(10);
        app.search_focus = true;
        assert!(app.handle_key(
            Key::Delete,
            Modifiers {
                shift: true,
                ..Modifiers::NONE
            },
            10
        ));
        assert_eq!(
            app.confirm,
            Some((10, ConfirmAction::EndTree(KillSignal::Term)))
        );
        assert!(app.handle_key(Key::Escape, Modifiers::NONE, 10));
        assert!(app.confirm.is_none());
        // Semantics: button registered with descendant count;
        // Alt+E focuses it.
        let text = Text::load();
        let mut fb = Framebuffer::new(1180, 760);
        draw(&mut app, &text, &mut fb, 1180.0, 760.0, 1.0);
        let meta = app
            .hits
            .entries()
            .find(|(_, id, _)| *id == "end-tree")
            .map(|(_, _, m)| m.label.clone())
            .expect("end-tree button registered");
        assert_eq!(meta, "End tree, shell plus 3 descendants, SIGTERM");
        assert!(app.handle_key(
            Key::Char('e'),
            Modifiers {
                alt: true,
                ..Modifiers::NONE
            },
            10
        ));
        assert_eq!(app.a11y.focused_id(), Some("end-tree"));
        // Render state arms in tree mode; unknown stays inert.
        let mut app2 = synthetic_app(0);
        app2.rows = app.rows.clone();
        apply_render_state(&mut app2, Some("end-tree-confirm"));
        assert!(app2.tree_mode);
        assert_eq!(
            app2.confirm,
            Some((10, ConfirmAction::EndTree(KillSignal::Term)))
        );
        assert!(app2.status.contains("descendants"), "{}", app2.status);
        apply_render_state(&mut app2, Some("nope"));
        assert_eq!(
            app2.confirm,
            Some((10, ConfirmAction::EndTree(KillSignal::Term)))
        );
    }

    #[test]
    fn force_tree_arm_rearm_execute_mock_and_safety() {
        let mut app = synthetic_app(0);
        let mk = |pid: u32, ppid: u32, name: &str| ProcRow {
            proc: ProcInfo {
                pid,
                ppid,
                name: name.into(),
                state: 'S',
                threads: 1,
                ..Default::default()
            },
            cpu_pct: 0.0,
        };
        let self_pid = std::process::id();
        app.rows = vec![
            mk(1, 0, "init"),
            mk(10, 1, "shell"),
            mk(11, 10, "editor"),
            mk(12, 10, "compiler"),
            mk(20, 1, "daemon"),
            mk(self_pid, 20, "crabby-task-manager"),
        ];
        app.select(10);
        let mut calls: Vec<(u32, KillSignal)> = Vec::new();
        // Arming End tree (SIGTERM) then asking Force tree must
        // re-arm, never execute: the signals are distinct
        // confirmations.
        assert!(
            !app.request_end_tree_with(KillSignal::Term, &mut |identity, sig| {
                calls.push((identity.pid, sig));
                Ok(String::new())
            })
        );
        assert_eq!(
            app.confirm,
            Some((10, ConfirmAction::EndTree(KillSignal::Term)))
        );
        assert!(
            !app.request_end_tree_with(KillSignal::Kill, &mut |identity, sig| {
                calls.push((identity.pid, sig));
                Ok(String::new())
            })
        );
        assert!(calls.is_empty(), "re-arm must not signal: {calls:?}");
        assert_eq!(
            app.confirm,
            Some((10, ConfirmAction::EndTree(KillSignal::Kill)))
        );
        assert!(app.status.contains("Force-kill tree"), "{}", app.status);
        assert!(app.status.contains("SIGKILL"), "{}", app.status);
        assert!(app.status.contains("cannot be caught"), "{}", app.status);
        // Execute through the mock: SIGKILL, children first,
        // partial failure reported, never a clean-end claim.
        assert!(
            app.request_end_tree_with(KillSignal::Kill, &mut |identity, sig| {
                let pid = identity.pid;
                calls.push((pid, sig));
                if pid == 12 {
                    Err("permission denied".into())
                } else {
                    Ok(format!("ok {pid}"))
                }
            })
        );
        assert_eq!(
            calls,
            vec![
                (11, KillSignal::Kill),
                (12, KillSignal::Kill),
                (10, KillSignal::Kill)
            ]
        );
        assert!(app.status.contains("partial: 2/3"), "{}", app.status);
        assert!(app.status.contains("SIGKILL"), "{}", app.status);
        // Safety refusals are identical for the force variant:
        // PID 1, self and ancestor-of-self never arm, and the
        // mock is never called.
        calls.clear();
        for pid in [1, self_pid, 20] {
            app.select(pid);
            assert!(
                !app.request_end_tree_with(KillSignal::Kill, &mut |identity, sig| {
                    calls.push((identity.pid, sig));
                    Ok(String::new())
                })
            );
            assert!(app.confirm.is_none(), "pid {pid} armed");
            assert!(app.status.contains("Refusing"), "pid {pid}: {}", app.status);
        }
        assert!(calls.is_empty());
        // Keyboard: Ctrl+Shift+Delete arms Force tree only;
        // plain Shift+Delete then re-arms End tree.
        app.select(10);
        app.search_focus = true;
        assert!(app.handle_key(
            Key::Delete,
            Modifiers {
                shift: true,
                ctrl: true,
                ..Modifiers::NONE
            },
            10
        ));
        assert_eq!(
            app.confirm,
            Some((10, ConfirmAction::EndTree(KillSignal::Kill)))
        );
        assert!(app.handle_key(
            Key::Delete,
            Modifiers {
                shift: true,
                ..Modifiers::NONE
            },
            10
        ));
        assert_eq!(
            app.confirm,
            Some((10, ConfirmAction::EndTree(KillSignal::Term)))
        );
        assert!(app.handle_key(Key::Escape, Modifiers::NONE, 10));
        // Semantics: Force tree button names blast radius and
        // signal; Alt+F focuses it.
        let text = Text::load();
        let mut fb = Framebuffer::new(1180, 760);
        draw(&mut app, &text, &mut fb, 1180.0, 760.0, 1.0);
        let meta = app
            .hits
            .entries()
            .find(|(_, id, _)| *id == "force-tree")
            .map(|(_, _, m)| m.label.clone())
            .expect("force-tree button registered");
        assert_eq!(meta, "Force-kill tree, shell plus 2 descendants, SIGKILL");
        assert!(app.handle_key(
            Key::Char('f'),
            Modifiers {
                alt: true,
                ..Modifiers::NONE
            },
            10
        ));
        assert_eq!(app.a11y.focused_id(), Some("force-tree"));
        // Render state arms Force tree in tree mode.
        let mut app2 = synthetic_app(0);
        app2.rows = app.rows.clone();
        apply_render_state(&mut app2, Some("force-tree-confirm"));
        assert!(app2.tree_mode);
        assert_eq!(
            app2.confirm,
            Some((10, ConfirmAction::EndTree(KillSignal::Kill)))
        );
        assert!(app2.status.contains("Force-kill tree"), "{}", app2.status);
    }

    #[test]
    fn tree_prefs_persist_mode_and_collapsed_names() {
        // Temp file only: tests never touch the real config.
        let dir = std::env::temp_dir().join(format!("crabby-tm-prefs-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("task-manager.conf");
        let mk = |pid: u32, ppid: u32, name: &str| ProcRow {
            proc: ProcInfo {
                pid,
                ppid,
                name: name.into(),
                state: 'S',
                threads: 1,
                ..Default::default()
            },
            cpu_pct: 0.0,
        };
        let rows = vec![
            mk(10, 1, "shell"),
            mk(11, 10, "editor"),
            mk(20, 1, "shell"),
            mk(21, 20, "compiler"),
            mk(30, 1, "daemon"),
        ];
        let mut app = synthetic_app(0);
        app.rows = rows.clone();
        app.load_tree_prefs(path.clone(), true);
        assert!(!app.tree_mode, "missing file = defaults");
        app.toggle_tree_mode();
        app.toggle_collapsed(10);
        // Per-name: the other "shell" parent collapses too.
        assert!(app.collapsed.contains(&10) && app.collapsed.contains(&20));
        assert!(path.exists(), "toggle must save");
        // Fresh app (new pids, same names) restores mode and
        // collapsed state by name; stale names are retained.
        let mut app2 = synthetic_app(0);
        app2.rows = vec![
            mk(110, 1, "shell"),
            mk(111, 110, "editor"),
            mk(130, 1, "daemon"),
        ];
        app2.load_tree_prefs(path.clone(), true);
        assert!(app2.tree_mode);
        assert!(app2.collapsed.contains(&110));
        assert!(!app2.collapsed.contains(&130));
        assert_eq!(app2.visible().len(), 2, "editor hidden under shell");
        // Expanding saves the removal.
        app2.toggle_collapsed(110);
        let mut app3 = synthetic_app(0);
        app3.rows = app2.rows.clone();
        app3.load_tree_prefs(path.clone(), true);
        assert!(app3.tree_mode);
        assert!(app3.collapsed.is_empty());
        // Stale collapsed name (absent past the threshold)
        // is pruned on load, reported, and written back;
        // a merely absent name is retained and aged.
        std::fs::write(
            &path,
            format!(
                "tree_mode=true\ncollapsed=shell\ncollapsed=ancient\n\
                 collapsed=recent-absent\ncollapsed_unseen={}\tancient\n",
                MAX_COLLAPSED_UNSEEN_LAUNCHES
            ),
        )
        .unwrap();
        let mut app5 = synthetic_app(0);
        app5.rows = vec![mk(210, 1, "shell"), mk(211, 210, "editor")];
        app5.load_tree_prefs(path.clone(), true);
        assert!(app5.collapsed.contains(&210));
        assert!(!app5.collapsed_names.contains("ancient"));
        assert!(app5.collapsed_names.contains("recent-absent"));
        assert_eq!(app5.collapsed_unseen.get("recent-absent"), Some(&1));
        assert!(app5.status.contains("Pruned 1 stale"), "{}", app5.status);
        let written = std::fs::read_to_string(&path).unwrap();
        assert!(!written.contains("ancient"), "{written}");
        assert!(
            written.contains("collapsed_unseen=1\trecent-absent"),
            "{written}"
        );
        // Pid reuse: a collapsed pid whose process exited
        // must not stay collapsed for its new owner.
        app5.rows = vec![mk(210, 1, "other"), mk(211, 210, "editor")];
        app5.apply_collapsed_names();
        assert!(app5.collapsed.is_empty());
        // Malformed file: defaults, no panic, toggles still work.
        std::fs::write(&path, "garbage\x00\ntree_mode=maybe\n").unwrap();
        let mut app4 = synthetic_app(0);
        app4.rows = rows;
        app4.load_tree_prefs(path.clone(), true);
        assert!(!app4.tree_mode);
        // Load alone must not overwrite the malformed file:
        // write-back happens only when aging had collapsed
        // names to age.
        assert_eq!(
            std::fs::read(&path).unwrap(),
            b"garbage\x00\ntree_mode=maybe\n"
        );
        app4.toggle_tree_mode();
        assert!(app4.tree_mode);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn startup_render_state_and_toggle_write_override() {
        let mut app = synthetic_app(5);
        apply_render_state(&mut app, Some("startup"));
        assert_eq!(app.tab, TabChoice::Startup);
        assert_eq!(app.startup.entries.len(), 5);
        assert_eq!(app.startup.enabled_count(), 3);
        assert!(app.status.contains("Sample"), "{}", app.status);
        assert_eq!(
            app.selected_startup().map(|e| e.name.as_str()),
            Some("Cloud Sync")
        );

        // Toggle against real temp dirs: disabling a system entry
        // writes the user override and the rescan shows Disabled.
        let base =
            std::env::temp_dir().join(format!("crabby-tm-main-startup-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let (user, sys) = (base.join("user"), base.join("sys"));
        std::fs::create_dir_all(&sys).unwrap();
        std::fs::write(
            sys.join("sync.desktop"),
            "[Desktop Entry]\nType=Application\nName=Sync\nExec=sync --daemon\n",
        )
        .unwrap();
        app.tab = TabChoice::Startup;
        app.query.clear();
        app.startup = scan_startup_in(&user, std::slice::from_ref(&sys));
        app.startup_selected = Some("sync.desktop".into());
        // rescan_startup() would re-read the real dirs; point the
        // toggle at the temp scan by stubbing through activate on
        // a scan whose user_dir is the temp dir, then verify the
        // file it wrote (status reports the path).
        app.toggle_selected_startup();
        assert!(app.status.contains("disabled"), "{}", app.status);
        let over = std::fs::read_to_string(user.join("sync.desktop")).unwrap();
        assert!(over.contains("Hidden=true"));
        assert!(over.contains("Exec=sync --daemon"));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn whole_app_details_export_locale_and_prefs() {
        let mut app = synthetic_app(3);
        apply_render_state(&mut app, Some("details"));
        assert!(app.details_open);
        apply_render_state(&mut app, Some("locale-fr"));
        assert_eq!(app.locale, Locale::Fr);
        assert_eq!(tr(app.locale, "processes"), "Processus");
        apply_render_state(&mut app, Some("startup-windows"));
        assert_eq!(app.startup.kind, StartupKind::WindowsStartupFolder);
        assert_eq!(app.startup.entries.len(), 6);
        assert!(app.startup.entries[0].can_toggle());
        assert!(!app.startup.entries[2].can_toggle(), "common is read-only");
        assert!(app.startup.entries[3].can_toggle(), "HKCU Run toggles");
        assert!(
            !app.startup.entries[4].can_toggle(),
            "HKLM Run is read-only"
        );
        assert!(!app.startup.entries[5].can_toggle(), "RunOnce is read-only");
        // Export never overwrites: two exports, four files.
        let dir = std::env::temp_dir().join(format!("crabby-tm-export-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_var("CRABBY_TM_EXPORT_DIR", &dir);
        app.export_snapshot();
        app.export_snapshot();
        std::env::remove_var("CRABBY_TM_EXPORT_DIR");
        assert!(dir.join("crabby-task-manager-snapshot.csv").exists());
        assert!(dir.join("crabby-task-manager-snapshot-2.json").exists());
        assert!(dir.join("crabby-task-manager-findings.csv").exists());
        assert!(dir.join("crabby-task-manager-findings-2.csv").exists());
        assert!(dir.join("crabby-task-manager-history.csv").exists());
        assert!(dir.join("crabby-task-manager-history-2.csv").exists());
        assert!(app.status.contains("Exported"), "{}", app.status);
        let _ = std::fs::remove_dir_all(&dir);
        // Sort/tab prefs round-trip through the real file.
        let dir = std::env::temp_dir().join(format!("crabby-tm-prefs2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("task-manager.conf");
        app.prefs_path = Some(path.clone());
        app.set_sort(SortKey::Memory);
        app.activate("tab:1");
        let mut app2 = synthetic_app(0);
        app2.load_tree_prefs(path, true);
        assert_eq!(app2.sort, SortKey::Memory);
        assert_eq!(app2.tab, TabChoice::Performance);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn insights_pause_interval_thresholds_and_finding_jump() {
        let mut app = synthetic_app(4);
        apply_render_state(&mut app, Some("insights"));
        assert_eq!(app.tab, TabChoice::Insights);
        apply_render_state(&mut app, Some("insights-alerts"));
        assert_eq!(app.tab, TabChoice::Insights);
        assert!(app.status.contains("strict sample thresholds"));
        // Pause/interval/threshold controls persist via prefs.
        let dir = std::env::temp_dir().join(format!("crabby-tm-insights-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("task-manager.conf");
        app.prefs_path = Some(path.clone());
        app.activate("pause-toggle");
        assert!(app.paused);
        app.activate("interval-cycle");
        assert_eq!(app.refresh_secs, 2);
        app.activate("alert-sooner");
        assert!(app.thresholds.cpu_pct < 1.0 || app.thresholds.cpu_pct <= 90.0);
        let mut app2 = synthetic_app(0);
        app2.load_tree_prefs(path, true);
        assert!(app2.paused);
        assert_eq!(app2.refresh_secs, 2);
        assert_eq!(app2.tab, TabChoice::Insights);
        assert_eq!(app2.thresholds, app.thresholds);
        let _ = std::fs::remove_dir_all(&dir);
        // A finding jumps to its process row.
        let pid = app.rows[0].proc.pid;
        app.activate(&format!("finding:{pid}"));
        assert_eq!(app.tab, TabChoice::Processes);
        assert_eq!(app.selected, Some(pid));
        // F6 cycles through all six tabs and back.
        let mut seen = Vec::new();
        for _ in 0..6 {
            app.handle_key(Key::F(6), Modifiers::NONE, 10);
            seen.push(app.tab);
        }
        assert!(seen.contains(&TabChoice::Insights));
        assert!(seen.contains(&TabChoice::History));
        assert_eq!(app.tab, TabChoice::Processes);
    }

    #[test]
    fn leap5_history_clear_save_failure_is_honest_and_export_never_overwrites() {
        let mut app = synthetic_app(3);
        apply_render_state(&mut app, Some("history"));
        // Point history at a corrupt stored file: save must
        // refuse, and Clear must not claim the stored data
        // is gone.
        let dir = std::env::temp_dir().join(format!("crabby-tm-clear-fail-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("task-history.conf");
        std::fs::write(&path, "foreign").unwrap();
        app.history_path = Some(path.clone());
        app.activate("history-clear");
        app.activate("history-clear");
        assert!(app.history.is_empty(), "in-memory clear still happens");
        assert!(
            app.status.contains("in memory only"),
            "status must not claim stored clear: {}",
            app.status
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "foreign");
        // Export helper: creates once, refuses existing.
        let out = dir.join("export.csv");
        write_new_export(&out, "a,b\n").unwrap();
        assert_eq!(std::fs::read_to_string(&out).unwrap(), "a,b\n");
        assert!(write_new_export(&out, "x").is_err());
        assert_eq!(std::fs::read_to_string(&out).unwrap(), "a,b\n");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn history_tab_record_clear_and_jump() {
        let mut app = synthetic_app(3);
        apply_render_state(&mut app, Some("history"));
        assert_eq!(app.tab, TabChoice::History);
        assert_eq!(app.history.apps.len(), 5);
        assert!(app.status.contains("Sample recorded usage"));
        // Record toggle flips and persists via prefs struct.
        app.activate("history-record-toggle");
        assert!(!app.history_enabled);
        app.activate("history-record-toggle");
        assert!(app.history_enabled);
        // Clear is two-step: first arms, second clears.
        app.activate("history-clear");
        assert!(app.history_clear_armed);
        assert_eq!(app.history.apps.len(), 5);
        app.activate("history-clear");
        assert!(app.history.is_empty());
        // Selecting a recorded app, then activating again,
        // jumps to the live process search.
        apply_render_state(&mut app, Some("history"));
        app.activate("history-app:rustc");
        assert_eq!(app.history_selected.as_deref(), Some("rustc"));
        app.activate("history-app:rustc");
        assert_eq!(app.tab, TabChoice::Processes);
        assert_eq!(app.query, "rustc");
        // Keyboard selection on the History tab.
        app.tab = TabChoice::History;
        app.query.clear();
        app.search_focus = true;
        app.history_selected = None;
        app.handle_key(Key::Down, Modifiers::NONE, 10);
        assert!(app.history_selected.is_some());
    }
}
