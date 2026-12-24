//! Crabby Search — Spotlight-like unified search overlay on
//! the Crabby UI engine (own platform/render/text/theme
//! crates, no frameworks, no new dependencies, no emojis:
//! icons are drawn vector shapes).
//!
//!   crabby-search [--theme light|dark|glass] [--demo]
//!                 [--query TEXT] [--select N] [--store PATH]
//!                 [--scan-root PATH] [--clipboard-store PATH]
//!                 [--saved-searches PATH]
//!                 [--no-clipboard-store] [--no-saved-searches]
//!                 [--index-maintain] [--index-state PATH]
//!   Saved searches: --saved-list / --saved-add NAME QUERY /
//!   --saved-remove NAME / --saved-run NAME run headlessly
//!   against the resolved saved-searches store (canonical
//!   default, --saved-searches PATH, or
//!   CRABBY_SEARCH_SAVED_SEARCHES) and exit. Clipboard
//!   likewise defaults to its canonical store
//!   (CRABBY_CLIPBOARD_STORE honoured); --no-clipboard-store
//!   / --no-saved-searches opt out. Demo/render never touch
//!   the real stores. In the overlay,
//!   Enter on a saved search applies its query (recording
//!   the run), Ctrl+S saves the current query under a name
//!   typed in the search field, Delete removes the selected
//!   saved search after a confirm press.
//!   --index-maintain runs one index-maintenance pass over
//!   the scan roots (executor + planner), prints the plan,
//!   per-root results and the armed next run, then exits.
//!   In the overlay, the same host ticks on the event loop:
//!   native watcher (inotify/ReadDirectoryChangesW/FSEvents, polling fallback) + next_run_at arming (see index_executor).
//!   crabby-search --render out.png   (headless screenshot)
//! Env equivalents: CRABBY_SEARCH_THEME / _RENDER / _QUERY.
//!
//! Keyboard-first: type to search, Up/Down select, Enter
//! executes, Tab cycles category, Ctrl+1..9 quick-executes,
//! Ctrl+S saves the current query as a saved search,
//! Ctrl+Z undoes, Esc clears then closes. Query-understanding
//! chips (`overlay_chips`) show scope/terms/operators with
//! facet counts, diagnostics with clickable fixes, and
//! zero-result recovery rewrites (click or Alt+1..8). Honest labels:
//! catalog/demo providers say so on every result; Enter acts:
//! calculator/clipboard copy, theme, clear-recents in-overlay,
//! and launch/open/settings/system actions via the validated
//! host plan (spawn chains, trash, new folder; demo dry-runs).

use crabby_suite_ui::chrome;

use std::path::PathBuf;
use std::time::Duration;

use chrome::{Btn, Hits, Pal, Text, CRAB};
use crabby_search::index_executor::{manifest_path_for, HostTick, IndexHost, ManagedRoot};
use crabby_search::index_maintenance::{MaintenanceConditions, MaintenancePolicy, RootKind};
use crabby_search::model::{relative_time, Category, Engine, History, ScoredItem, SourceStatus};
use crabby_search::overlay_chips::{
    build_overlay_chips, facet_chip_labels, ChipAction, ChipTone, OverlayChip, OverlayChips,
};
use crabby_search::{
    demo_history, demo_providers_with_saved, encode_png_argb,
    live_providers_indexed_with_clipboard_and_saved, live_providers_with_clipboard_and_saved,
    resolve_clipboard_store_path, resolve_saved_searches_path, AgentApi, AgentPermissions,
    HostPlan, SavedSearches,
};
use foundation::{Color, Point, Rect};
use platform::{create_window, Event, Key as PKey, MouseButton, WindowConfig};
use render::{Framebuffer, Painter};
use ui::ThemeKind;

const DEMO_NOW_UNIX: i64 = 1_797_372_330;
const CHIPS: [Option<Category>; 8] = [
    None,
    Some(Category::App),
    Some(Category::File),
    Some(Category::Setting),
    Some(Category::Action),
    Some(Category::Calculator),
    Some(Category::Clipboard),
    Some(Category::SavedSearch),
];

struct App {
    kind: ThemeKind,
    hover: Point,
    hits: Hits,
    status: String,
    demo: bool,
    frozen_now: Option<i64>,
    api: AgentApi,
    query: String,
    filter: Option<Category>,
    selected: usize,
    scroll: usize,
    pending_confirm: Option<String>,
    /// Name-entry mode for Ctrl+S: `Some(name being typed)`
    /// while the search field edits the saved-search name
    /// instead of the query (the query is kept aside).
    save_name: Option<String>,
    /// Saved-search name awaiting a second Delete press.
    pending_delete: Option<String>,
    pending_copy: Option<String>,
    can_undo: bool,
    store_path: Option<PathBuf>,
    close_requested: bool,
    /// Index maintenance host (watcher + armed timer), live
    /// mode with a scan root / index only; demo never ticks.
    index_host: Option<IndexHost>,
    /// Query-understanding chips + facet labels, cached per
    /// (query, filter, visible result count) so a redraw does
    /// not re-diagnose or re-harvest suggestion titles. A
    /// provider change that keeps all three identical (rare:
    /// clipboard refresh under an unchanged query) refreshes
    /// on the next keystroke.
    chip_cache: Option<ChipCache>,
    /// Actionable chips from the last drawn frame, in
    /// Alt+1.. order, for click/shortcut resolution.
    chip_actions: Vec<ChipAction>,
}

struct ChipCache {
    query: String,
    filter: Option<Category>,
    result_count: usize,
    chips: OverlayChips,
    facets: Vec<(Option<Category>, String, bool)>,
}

impl App {
    fn new(
        kind: ThemeKind,
        demo: bool,
        scan_root: Option<PathBuf>,
        index_cache: Option<Option<PathBuf>>,
        store_path: Option<PathBuf>,
        clipboard_store: Option<PathBuf>,
        saved: SavedSearches,
        query: String,
        select: usize,
    ) -> Self {
        let now = if demo {
            DEMO_NOW_UNIX
        } else {
            crabby_search::now_unix()
        };
        let providers = if demo {
            demo_providers_with_saved(now, saved.clone())
        } else if let Some(cache) = index_cache {
            match live_providers_indexed_with_clipboard_and_saved(
                now,
                scan_root.clone(),
                cache,
                clipboard_store.clone(),
                saved.clone(),
            ) {
                Ok(providers) => providers,
                Err(e) => {
                    eprintln!(
                        "crabby-search: file index failed ({e}); falling back to bounded scan"
                    );
                    live_providers_with_clipboard_and_saved(
                        now,
                        scan_root,
                        clipboard_store.clone(),
                        saved.clone(),
                    )
                }
            }
        } else {
            live_providers_with_clipboard_and_saved(
                now,
                scan_root,
                clipboard_store.clone(),
                saved.clone(),
            )
        };
        let mut engine = Engine::new(providers);
        if demo {
            engine.history = demo_history(now);
        } else if let Some(path) = &store_path {
            // Bounded lossy read: a hostile/runaway store file
            // must not be slurped whole at startup.
            use std::io::Read;
            let mut bytes = Vec::new();
            if std::fs::File::open(path)
                .and_then(|f| f.take(4 * 1024 * 1024).read_to_end(&mut bytes))
                .is_ok()
            {
                engine.history = History::deserialize(&String::from_utf8_lossy(&bytes));
            }
        }
        let perms = AgentPermissions {
            can_query: true,
            can_execute: true,
            can_read_clipboard: true,
            can_read_sensitive: true,
            require_confirmation: true,
        };
        let status = if demo {
            "Demo data: fixture files, clipboard and saved searches, seeded recents. Catalogs and calculator are real. Ctrl+S saves the current query (demo: memory only).".into()
        } else if clipboard_store.is_some() {
            "Files are live (bounded scan, or the persistent index with --index/--index-cache). Clipboard entries loaded from the Crabby Clipboard store at startup; sensitive entries are hidden. Enter launches apps, opens files/settings pages and runs system actions via the host backend.".into()
        } else {
            "Files are live (bounded scan, or the persistent index with --index/--index-cache). Clipboard is off (opted out, or no per-user data directory); pass --clipboard-store PATH to show Crabby Clipboard entries. Enter launches apps, opens files/settings pages and runs system actions via the host backend.".into()
        };
        Self {
            kind,
            hover: Point::new(-10.0, -10.0),
            hits: Hits::default(),
            status,
            demo,
            frozen_now: demo.then_some(DEMO_NOW_UNIX),
            api: AgentApi::new(engine, perms).with_saved_searches(saved),
            query,
            filter: None,
            selected: select,
            scroll: 0,
            pending_confirm: None,
            save_name: None,
            pending_delete: None,
            pending_copy: None,
            can_undo: false,
            store_path,
            close_requested: false,
            index_host: None,
            chip_cache: None,
            chip_actions: Vec::new(),
        }
    }

    fn now(&self) -> i64 {
        self.frozen_now.unwrap_or_else(crabby_search::now_unix)
    }

    fn results(&self) -> Vec<ScoredItem> {
        self.api
            .engine
            .search(&self.query, self.filter, 60, self.now())
    }

    /// Query-understanding chips + facet labels for the
    /// current query state (see `overlay_chips`). Facets are
    /// counted over the unfiltered top-60 so a category
    /// filter does not zero the other chips; counts are
    /// lower bounds (`60+`) when that list is capped.
    fn chips(
        &mut self,
        results: &[ScoredItem],
    ) -> (OverlayChips, Vec<(Option<Category>, String, bool)>) {
        if let Some(cache) = &self.chip_cache {
            if cache.query == self.query
                && cache.filter == self.filter
                && cache.result_count == results.len()
            {
                return (cache.chips.clone(), cache.facets.clone());
            }
        }
        let unfiltered;
        let facet_base: &[ScoredItem] = if self.filter.is_none() {
            results
        } else {
            unfiltered = self.api.engine.search(&self.query, None, 60, self.now());
            &unfiltered
        };
        let facets = facet_chip_labels(facet_base, facet_base.len() >= 60);
        let titles: Vec<String> = if results.is_empty() && !self.query.trim().is_empty() {
            // Non-clipboard, non-sensitive titles only: clipboard
            // text must never leak into a suggestion chip.
            let scope = crabby_search::parse_query(&self.query).scope;
            self.api.engine.suggestion_titles(scope)
        } else {
            Vec::new()
        };
        let title_refs: Vec<&str> = titles.iter().map(String::as_str).collect();
        let chips = build_overlay_chips(
            &self.query,
            results.len(),
            facet_base.len(),
            self.filter,
            &title_refs,
        );
        self.chip_cache = Some(ChipCache {
            query: self.query.clone(),
            filter: self.filter,
            result_count: results.len(),
            chips: chips.clone(),
            facets: facets.clone(),
        });
        (chips, facets)
    }

    /// Apply actionable chip `index` (Alt+index+1 / click).
    /// Chips only rewrite the query or clear the filter;
    /// they never execute a result.
    fn apply_chip(&mut self, index: usize) {
        let Some(action) = self.chip_actions.get(index).cloned() else {
            return;
        };
        match action {
            ChipAction::ApplyQuery(query) => {
                self.status = format!("Query updated: {query}");
                self.set_query(query);
            }
            ChipAction::ClearFilter => {
                self.filter = None;
                self.selected = 0;
                self.scroll = 0;
                self.pending_confirm = None;
                self.status = "Showing all categories.".into();
            }
        }
    }

    fn persist(&mut self) {
        if self.demo {
            return;
        }
        if let Some(path) = &self.store_path {
            let _ = std::fs::write(path, self.api.engine.history.serialize());
        }
    }

    fn execute_selected(&mut self) {
        let results = self.results();
        let Some(scored) = results.get(self.selected) else {
            self.status = "Nothing to execute. Try a different search.".into();
            return;
        };
        let id = scored.item.id.clone();
        let destructive = scored.item.action.is_destructive();
        if destructive && self.pending_confirm.as_deref() != Some(id.as_str()) {
            self.pending_confirm = Some(id);
            self.status = "Destructive action: press Enter again to confirm, Esc to cancel.".into();
            return;
        }
        self.pending_confirm = None;
        self.pending_delete = None;
        match self.api.execute(&id, destructive, self.now()) {
            Ok(exec) => {
                if let Some(text) = exec.copy_text {
                    self.pending_copy = Some(text);
                }
                if let Some(query) = &exec.apply_query {
                    // Applying a saved search replaces the
                    // query (and clears a Saved-only filter,
                    // which would scope the applied query to
                    // saved searches themselves).
                    let query = query.clone();
                    self.filter = None;
                    self.set_query(query);
                }
                if let Some(theme) = &exec.theme {
                    if let Some(k) = chrome::theme_from_str(theme) {
                        self.kind = k;
                    }
                }
                self.can_undo = exec.undoable;
                self.status = match &exec.host_plan {
                    Some(plan) => {
                        let (status, acted) = run_host_plan(plan, self.demo);
                        // Spotlight behaviour: a plan that really
                        // spawned/changed something closes the
                        // overlay; failures and demo dry-runs
                        // stay open with the honest status.
                        if acted {
                            self.close_requested = true;
                        }
                        status
                    }
                    None => exec.message,
                };
                self.persist();
            }
            Err(e) => self.status = e,
        }
    }

    fn undo(&mut self) {
        match self.api.undo(self.now()) {
            Ok(msg) => {
                self.status = msg;
                self.can_undo = false;
                self.persist();
            }
            Err(e) => self.status = e,
        }
    }

    /// Ctrl+S: enter name-entry mode for saving the current
    /// query. The field edits the name; the query is kept
    /// aside untouched until Enter saves or Esc cancels.
    fn begin_save_search(&mut self) {
        if self.save_name.is_some() {
            return;
        }
        if self.query.trim().is_empty() {
            self.status =
                "Nothing to save: type a query first, then Ctrl+S names it as a saved search."
                    .into();
            return;
        }
        // Prefill with the query (capped at the store name
        // limit) so Enter alone saves; edit to rename.
        let suggested: String = self.query.trim().chars().take(80).collect();
        self.save_name = Some(suggested);
        self.pending_confirm = None;
        self.pending_delete = None;
        self.status = format!(
            "Save search {:?} as: type a name, Enter saves, Esc cancels.",
            self.query.trim()
        );
    }

    fn confirm_save_search(&mut self) {
        let Some(name) = self.save_name.clone() else {
            return;
        };
        match self
            .api
            .save_saved_search(&name, &self.query.clone(), true, self.now())
        {
            Ok(msg) => {
                self.save_name = None;
                self.can_undo = true;
                self.status = format!("{msg} Browse them with the Saved chip or saved: prefix.");
            }
            // Stay in name-entry mode so the name can be fixed.
            Err(e) => self.status = e,
        }
    }

    fn cancel_save_search(&mut self) {
        if self.save_name.take().is_some() {
            self.status = "Save cancelled; query unchanged.".into();
        }
    }

    /// Delete key on a saved-search row: first press arms,
    /// second press deletes through the agent facade
    /// (confirmation + audit + undo), Esc disarms.
    fn delete_selected_saved(&mut self) {
        let results = self.results();
        let Some(scored) = results.get(self.selected) else {
            return;
        };
        let crabby_search::model::ItemAction::ApplySavedSearch(name) = scored.item.action.clone()
        else {
            self.status = "Delete removes a selected saved search; this row is not one.".into();
            return;
        };
        if self.pending_delete.as_deref() != Some(name.as_str()) {
            self.pending_delete = Some(name.clone());
            self.status = format!(
                "Delete saved search {name:?}? Press Delete again to confirm, Esc to cancel."
            );
            return;
        }
        self.pending_delete = None;
        match self.api.delete_saved_search(&name, true, self.now()) {
            Ok(msg) => {
                self.can_undo = true;
                self.status = format!("{msg} Ctrl+Z restores it.");
            }
            Err(e) => self.status = e,
        }
    }

    fn move_selection(&mut self, delta: i32) {
        let len = self.results().len();
        if len == 0 {
            return;
        }
        self.selected = (self.selected.min(len - 1) as i64 + i64::from(delta))
            .clamp(0, len as i64 - 1) as usize;
        self.pending_confirm = None;
        self.pending_delete = None;
    }

    fn set_query(&mut self, query: String) {
        self.query = query;
        self.selected = 0;
        self.scroll = 0;
        self.pending_confirm = None;
        self.pending_delete = None;
    }

    fn click(&mut self, pt: Point) {
        let Some(id) = self.hits.hit(pt).map(str::to_string) else {
            return;
        };
        self.activate(&id);
    }

    fn activate(&mut self, id: &str) {
        if let Some(name) = id.strip_prefix("theme:") {
            if let Some(k) = chrome::theme_from_str(name) {
                self.kind = k;
                self.status = format!("{} theme", chrome::theme_name(k));
            }
            return;
        }
        if let Some(n) = id.strip_prefix("chip:") {
            if let Ok(i) = n.parse::<usize>() {
                self.filter = CHIPS.get(i).copied().flatten();
                self.selected = 0;
                self.scroll = 0;
            }
            return;
        }
        if let Some(n) = id.strip_prefix("qchip:") {
            if let Ok(i) = n.parse::<usize>() {
                self.apply_chip(i);
            }
            return;
        }
        if let Some(n) = id.strip_prefix("row:") {
            if let Ok(i) = n.parse::<usize>() {
                if self.selected == i {
                    self.execute_selected();
                } else {
                    self.selected = i;
                    self.pending_confirm = None;
                }
            }
            return;
        }
        match id {
            "execute" => self.execute_selected(),
            "undo" => self.undo(),
            "clear-query" => self.set_query(String::new()),
            _ => {}
        }
    }
}

// ---------- icons (drawn, never emoji) ----------

fn category_icon(p: &mut Painter, cat: Category, c: Point, color: Color) {
    let (x, y) = (c.x, c.y);
    match cat {
        Category::App => {
            for (dx, dy) in [(-6.0, -6.0), (2.0, -6.0), (-6.0, 2.0), (2.0, 2.0)] {
                p.rounded_rect(Rect::new(x + dx, y + dy, 6.0, 6.0), 1.5, color);
            }
        }
        Category::File => {
            p.polygon(
                &[
                    Point::new(x - 9.0, y - 5.0),
                    Point::new(x - 3.0, y - 5.0),
                    Point::new(x - 1.0, y - 2.0),
                    Point::new(x + 9.0, y - 2.0),
                    Point::new(x + 9.0, y + 7.0),
                    Point::new(x - 9.0, y + 7.0),
                ],
                color,
            );
        }
        Category::Setting => {
            p.circle_border(c, 7.5, 2.4, color);
            p.circle(c, 2.6, color);
            for i in 0..4 {
                let a = i as f32 * std::f32::consts::FRAC_PI_2 + 0.4;
                p.line(
                    Point::new(x + a.cos() * 7.0, y + a.sin() * 7.0),
                    Point::new(x + a.cos() * 10.0, y + a.sin() * 10.0),
                    2.4,
                    color,
                );
            }
        }
        Category::Action => {
            p.polygon(
                &[
                    Point::new(x + 2.0, y - 10.0),
                    Point::new(x - 6.0, y + 1.0),
                    Point::new(x - 1.0, y + 1.0),
                    Point::new(x - 2.0, y + 10.0),
                    Point::new(x + 6.0, y - 1.0),
                    Point::new(x + 1.0, y - 1.0),
                ],
                color,
            );
        }
        Category::Calculator => {
            p.border(Rect::new(x - 7.0, y - 9.0, 14.0, 18.0), 2.0, 2.0, color);
            p.line(
                Point::new(x - 4.0, y - 5.0),
                Point::new(x + 4.0, y - 5.0),
                2.0,
                color,
            );
            for (dx, dy) in [
                (-4.0, 0.0),
                (0.0, 0.0),
                (4.0, 0.0),
                (-4.0, 5.0),
                (0.0, 5.0),
                (4.0, 5.0),
            ] {
                p.circle(Point::new(x + dx, y + dy), 1.3, color);
            }
        }
        Category::Clipboard => {
            p.border(Rect::new(x - 7.0, y - 8.0, 14.0, 17.0), 2.0, 2.0, color);
            p.rounded_rect(Rect::new(x - 3.5, y - 11.0, 7.0, 5.0), 1.5, color);
            p.line(
                Point::new(x - 4.0, y - 1.0),
                Point::new(x + 4.0, y - 1.0),
                1.8,
                color,
            );
            p.line(
                Point::new(x - 4.0, y + 4.0),
                Point::new(x + 2.0, y + 4.0),
                1.8,
                color,
            );
        }
        Category::SavedSearch => {
            // Bookmark ribbon.
            p.polygon(
                &[
                    Point::new(x - 6.0, y - 10.0),
                    Point::new(x + 6.0, y - 10.0),
                    Point::new(x + 6.0, y + 10.0),
                    Point::new(x, y + 4.0),
                    Point::new(x - 6.0, y + 10.0),
                ],
                color,
            );
        }
    }
}

fn search_icon(p: &mut Painter, c: Point, color: Color) {
    p.circle_border(Point::new(c.x - 2.0, c.y - 2.0), 8.0, 2.6, color);
    p.line(
        Point::new(c.x + 4.0, c.y + 4.0),
        Point::new(c.x + 10.0, c.y + 10.0),
        2.8,
        color,
    );
}

/// Result icon: suite apps get their shared per-app tile icon
/// (same glyph+tint as the launcher), everything else keeps the
/// category disc glyph.
fn item_icon(
    text: &Text,
    p: &mut Painter,
    item: &crabby_search::model::SearchItem,
    c: Point,
    size: f32,
    pal: &Pal,
    selected: bool,
) {
    if let Some(slug) = item.id.strip_prefix("apps:") {
        if let Some(icon) = crabby_suite_ui::SUITE_ICONS.iter().find(|i| i.slug == slug) {
            crabby_suite_ui::icons::draw_app_tile_icon(
                text,
                p,
                icon.glyph,
                None,
                icon.tint(),
                c,
                size,
            );
            return;
        }
    }
    p.circle(
        c,
        size / 2.0,
        if selected {
            CRAB.with_alpha(40)
        } else {
            pal.chip
        },
    );
    category_icon(p, item.category, c, CRAB);
}

fn status_color(status: SourceStatus, pal: &Pal) -> Color {
    match status {
        SourceStatus::Live => pal.good,
        SourceStatus::Demo => CRAB,
        SourceStatus::Catalog => pal.warn,
        SourceStatus::NotWired => pal.danger,
    }
}

// ---------- drawing ----------

fn draw(app: &mut App, text: &Text, fb: &mut Framebuffer, w: f32, h: f32, scale: f32) {
    let pal = chrome::palette(app.kind);
    let glass = app.kind == ThemeKind::Glass;
    app.hits.clear();
    let mut p = Painter::new(fb);
    p.set_scale(scale);
    chrome::draw_background(&mut p, w, h, app.kind, &pal);
    chrome::draw_titlebar(
        text,
        &mut p,
        w,
        "Crabby Search",
        "Apps, files, settings, actions, calculator and clipboard in one place",
        app.kind,
        &pal,
        &mut app.hits,
    );

    let x = 28.0;
    let width = w - 56.0;
    let mut y = chrome::title_h() + 18.0;

    // Search field (keyboard focus is always here).
    let field = Rect::new(x, y, width, 62.0);
    if glass {
        p.glass_panel(field, 14.0, pal.field, 7.0);
    } else {
        p.shadow(
            field,
            14.0,
            Point::new(0.0, 3.0),
            8.0,
            Color::BLACK.with_alpha(22),
        );
        p.rounded_rect(field, 14.0, pal.field);
    }
    p.border(field, 14.0, 1.8, CRAB);
    search_icon(&mut p, Point::new(x + 34.0, y + 31.0), CRAB);
    // Name-entry mode (Ctrl+S) edits the saved-search name
    // in the same field; the query stays aside and the
    // status line says what Enter/Esc do.
    let save_label;
    let placeholder = app.query.is_empty() && app.save_name.is_none();
    let shown: &str = if let Some(name) = &app.save_name {
        save_label = if name.is_empty() {
            "Name this saved search…".to_string()
        } else {
            format!("Save as: {name}")
        };
        &save_label
    } else if placeholder {
        "Search apps, files, settings, actions…  try  terminal,  file:report,  saved:,  128*46"
    } else {
        &app.query
    };
    let badge = if app.demo {
        "DEMO DATA"
    } else {
        "LIVE FILE SCAN"
    };
    let badge_w = text.width(badge, 11.0) + 20.0;
    text.draw(
        &mut p,
        &text.fit(shown, 21.0, width - 110.0 - badge_w),
        x + 64.0,
        y + 39.0,
        21.0,
        if placeholder { pal.faint } else { pal.ink },
    );
    if !placeholder {
        // Caret after the query (or the name being typed).
        let qw = text.width(shown, 21.0).min(width - 120.0 - badge_w);
        p.fill_rect(Rect::new(x + 66.0 + qw, y + 18.0, 2.0, 26.0), CRAB);
    }
    let badge_r = Rect::new(x + width - badge_w - 14.0, y + 19.0, badge_w, 24.0);
    p.rounded_rect(badge_r, 12.0, CRAB.with_alpha(64));
    p.border(badge_r, 12.0, 1.0, CRAB.with_alpha(140));
    text.draw_center(
        &mut p,
        badge,
        badge_r.x() + badge_w / 2.0,
        y + 35.0,
        11.0,
        CRAB,
        true,
    );
    y += 74.0;

    // Provider strip: honest source labels, always visible.
    let strip: Vec<String> = app
        .api
        .engine
        .provider_notes()
        .iter()
        .map(|(label, status, _)| format!("{label}: {}", status.label().to_lowercase()))
        .collect();
    text.draw(
        &mut p,
        &text.fit(&strip.join("   ·   "), 12.0, width),
        x + 2.0,
        y + 12.0,
        12.0,
        pal.muted,
    );
    y += 26.0;

    // Results first: category facet counts and the
    // query-understanding chips describe this exact list.
    let results = app.results();
    if app.selected >= results.len() {
        app.selected = results.len().saturating_sub(1);
    }
    let (chips, facets) = app.chips(&results);
    app.chip_actions = chips.actions();

    // Category chips, with facet counts for a non-empty query
    // (zero-count categories render disabled but stay
    // clickable for scope browsing). Empty query keeps plain
    // labels: recents counts would misdescribe the catalog.
    let mut cx = x;
    for (i, chip) in CHIPS.iter().enumerate() {
        let (label, enabled) = if app.query.trim().is_empty() {
            (chip.map(|c| c.label()).unwrap_or("All").to_string(), true)
        } else {
            facets
                .iter()
                .find(|(cat, _, _)| cat == chip)
                .map(|(_, label, enabled)| (label.clone(), *enabled))
                .unwrap_or_else(|| (chip.map(|c| c.label()).unwrap_or("All").to_string(), true))
        };
        let cw = text.width(&label, 13.0) + 30.0;
        let r = Rect::new(cx, y, cw, 32.0);
        let active = app.filter == *chip;
        if active {
            chrome::button_surface(
                &mut p,
                r,
                chrome::Btn::Accent,
                &pal,
                chrome::BtnState::default(),
            );
        } else {
            p.rounded_rect(r, 16.0, pal.chip);
            p.border(r, 16.0, 1.0, pal.border);
        }
        text.draw_center(
            &mut p,
            &label,
            cx + cw / 2.0,
            y + 21.0,
            13.0,
            if active {
                Color::WHITE
            } else if enabled {
                pal.muted
            } else {
                pal.disabled_ink
            },
            active,
        );
        app.hits.push(r, format!("chip:{i}"));
        cx += cw + 8.0;
    }
    text.draw_right(
        &mut p,
        "Tab cycles category",
        x + width,
        y + 21.0,
        12.0,
        pal.faint,
        false,
    );
    y += 46.0;

    // Query-understanding row: how the query was parsed, plus
    // diagnostics and clickable fixes. Recovery chips live in
    // the empty-state panel (draw_list) and continue the
    // Alt+numbering after any fix chips here.
    let mut action_index = 0usize;
    if !chips.explanation.is_empty() || !chips.diagnostics.is_empty() {
        let row_chips: Vec<&OverlayChip> = chips
            .explanation
            .iter()
            .chain(chips.diagnostics.iter())
            .collect();
        y += draw_query_chips(
            app,
            text,
            &mut p,
            &row_chips,
            x,
            y,
            width,
            &pal,
            &mut action_index,
        );
        if let Some(headline) = &chips.headline {
            // On zero results the empty-state panel carries
            // the headline; do not repeat it here.
            if !chips.diagnostics.is_empty() && !results.is_empty() {
                text.draw(
                    &mut p,
                    &text.fit(headline, 12.5, width),
                    x + 2.0,
                    y + 14.0,
                    12.5,
                    pal.muted,
                );
                y += 24.0;
            }
        }
    }

    let list_w = (width * 0.545).min(660.0);
    let main_h = h - chrome::status_h() - y - 16.0;
    draw_list(
        app,
        text,
        &mut p,
        &results,
        &chips,
        action_index,
        x,
        y,
        list_w,
        main_h,
        &pal,
        glass,
    );
    draw_preview(
        app,
        text,
        &mut p,
        results.get(app.selected),
        x + list_w + 16.0,
        y,
        width - list_w - 16.0,
        main_h,
        &pal,
        glass,
    );

    chrome::draw_statusbar(
        text,
        &mut p,
        w,
        h,
        &app.status.clone(),
        "Up/Down select  ·  Enter run  ·  Ctrl+S save search  ·  Ctrl+1-9 quick  ·  Alt+1-8 fix/try  ·  Esc clear/close",
        app.kind,
        &pal,
    );
}

/// Chip colours by tone: (fill, border, ink). Actionable
/// chips (fix/relaxation/suggestion) get the accent outline
/// so they read as buttons; errors/warnings carry their
/// severity colour; the rest stay quiet chrome.
fn chip_colors(tone: ChipTone, pal: &Pal) -> (Color, Color, Color) {
    match tone {
        ChipTone::Scope => (CRAB.with_alpha(36), CRAB.with_alpha(140), pal.accent_ink),
        ChipTone::Term | ChipTone::Phrase | ChipTone::Overflow => (pal.chip, pal.border, pal.muted),
        ChipTone::Exclusion => (
            pal.danger.with_alpha(28),
            pal.danger.with_alpha(120),
            pal.danger,
        ),
        ChipTone::Operator => (pal.warn.with_alpha(28), pal.warn.with_alpha(120), pal.warn),
        ChipTone::Conversion => (pal.good.with_alpha(28), pal.good.with_alpha(120), pal.good),
        ChipTone::Error => (pal.danger.with_alpha(36), pal.danger, pal.danger),
        ChipTone::Warning => (pal.warn.with_alpha(36), pal.warn, pal.warn),
        ChipTone::Info => (pal.info.with_alpha(28), pal.info.with_alpha(120), pal.info),
        ChipTone::Fix | ChipTone::Relaxation | ChipTone::Suggestion => {
            (pal.accent_soft, pal.accent, pal.accent_ink)
        }
    }
}

/// Draw query-understanding chips left-to-right, wrapping to
/// further rows inside `width`. Actionable chips are
/// numbered in display order (`Alt+1` first, continuing
/// across calls via `action_index`), labelled with that
/// number, and registered as `qchip:{index}` hits. Returns
/// the height consumed (0 for no chips).
#[allow(clippy::too_many_arguments)]
fn draw_query_chips(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    chips: &[&OverlayChip],
    x: f32,
    y: f32,
    width: f32,
    pal: &Pal,
    action_index: &mut usize,
) -> f32 {
    if chips.is_empty() {
        return 0.0;
    }
    let chip_h = 26.0;
    let row_gap = 8.0;
    let mut cx = x;
    let mut cy = y;
    for chip in chips {
        let label = if chip.action.is_some() {
            *action_index += 1;
            format!("Alt+{}  {}", action_index, chip.label)
        } else {
            chip.label.clone()
        };
        let label = text.fit(&label, 12.5, width - 28.0);
        let cw = text.width(&label, 12.5) + 24.0;
        if cx > x && cx + cw > x + width {
            cx = x;
            cy += chip_h + row_gap;
        }
        let r = Rect::new(cx, cy, cw, chip_h);
        let (fill, border, ink) = chip_colors(chip.tone, pal);
        p.rounded_rect(r, chip_h / 2.0, fill);
        p.border(r, chip_h / 2.0, 1.0, border);
        if chip.action.is_some() && r.contains(app.hover) {
            p.border(r, chip_h / 2.0, 1.8, pal.focus);
        }
        text.draw_center(
            p,
            &label,
            cx + cw / 2.0,
            cy + 17.5,
            12.5,
            ink,
            chip.action.is_some(),
        );
        if chip.action.is_some() {
            app.hits.push(r, format!("qchip:{}", *action_index - 1));
        }
        cx += cw + 8.0;
    }
    cy - y + chip_h + 10.0
}

#[allow(clippy::too_many_arguments)]
fn draw_list(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    results: &[ScoredItem],
    chips: &OverlayChips,
    mut action_index: usize,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    pal: &Pal,
    glass: bool,
) {
    let heading = if results.is_empty() {
        "No results"
    } else if app.query.trim().is_empty() && app.filter.is_none() {
        "Recents and frequents"
    } else {
        "Top results"
    };
    chrome::heading(text, p, heading, x + 2.0, y + 16.0, pal);
    text.draw_right(
        p,
        &format!(
            "{} result{}",
            results.len(),
            if results.len() == 1 { "" } else { "s" }
        ),
        x + w,
        y + 16.0,
        12.0,
        pal.faint,
        false,
    );
    if results.is_empty() {
        let panel = Rect::new(x, y + 28.0, w, h - 28.0);
        chrome::card(p, panel, pal, glass);
        // Why nothing matched (diagnostic/recovery headline),
        // then clickable widening rewrites, then the generic
        // hint. A clean zero-result query still gets recovery
        // chips; only a query with neither keeps the old text.
        let mut cy = y + 62.0;
        if let Some(headline) = &chips.headline {
            for line in text.wrap(headline, 14.5, w - 44.0, 3) {
                text.draw_bold(p, &line, x + 22.0, cy, 14.5, pal.ink);
                cy += 22.0;
            }
            cy += 6.0;
        }
        if !chips.recovery.is_empty() {
            let recovery: Vec<&OverlayChip> = chips.recovery.iter().collect();
            cy += draw_query_chips(
                app,
                text,
                p,
                &recovery,
                x + 22.0,
                cy - 14.0,
                w - 44.0,
                pal,
                &mut action_index,
            ) + 8.0;
        }
        let hint = if chips.headline.is_some() || !chips.recovery.is_empty() {
            "Click a suggestion or press its Alt+number to apply it. Prefixes scope results: file: clip: app: set: act: saved:, > for actions, = for calculator. Clipboard and saved searches use their canonical stores unless opted out; sensitive entries are always hidden. Ctrl+S saves the current query."
        } else {
            "Nothing matches. Try fewer letters, a category prefix like file: or saved:, > for actions, or a calculation like 128*46. Clipboard and saved searches use their canonical stores unless opted out; sensitive entries are always hidden. Ctrl+S saves the current query."
        };
        for line in text.wrap(hint, 14.0, w - 44.0, 6) {
            if cy > y + h - 24.0 {
                break;
            }
            text.draw(p, &line, x + 22.0, cy, 14.0, pal.muted);
            cy += 21.0;
        }
        return;
    }
    let row_h = 60.0;
    let visible_rows = ((h - 28.0) / row_h).floor().max(1.0) as usize;
    if app.selected < app.scroll {
        app.scroll = app.selected;
    } else if app.selected >= app.scroll + visible_rows {
        app.scroll = app.selected + 1 - visible_rows;
    }
    let now = app.now();
    let mut cy = y + 28.0;
    for (i, scored) in results
        .iter()
        .enumerate()
        .skip(app.scroll)
        .take(visible_rows)
    {
        let item = &scored.item;
        let r = Rect::new(x, cy, w, row_h - 8.0);
        let selected = i == app.selected;
        if selected {
            chrome::card_selected(p, r, pal, glass);
        } else {
            chrome::card(p, r, pal, glass);
            if r.contains(app.hover) {
                p.border(r, 11.0, 1.0, pal.faint);
            }
        }
        // Quick-select number for the first nine rows.
        if i < 9 {
            text.draw_center(
                p,
                &format!("{}", i + 1),
                x + 18.0,
                cy + 32.0,
                12.0,
                pal.faint,
                false,
            );
        }
        let disc = Point::new(x + 52.0, cy + 26.0);
        item_icon(text, p, item, disc, 34.0, pal, selected);
        // Title with matched-letter highlighting.
        let title = text.fit(&item.title, 15.5, w - 300.0);
        draw_highlighted(
            text,
            p,
            &title,
            &scored.matched,
            x + 82.0,
            cy + 24.0,
            15.5,
            pal,
        );
        let mut subtitle = item.subtitle.clone();
        if scored.uses > 0 {
            subtitle = format!(
                "{subtitle}  ·  used {}x, {}",
                scored.uses,
                relative_time(now, scored.last_used_unix)
            );
        }
        text.draw(
            p,
            &text.fit(&subtitle, 12.0, w - 300.0),
            x + 82.0,
            cy + 43.0,
            12.0,
            pal.muted,
        );
        // Right: category + honest status; verb on selection.
        let right_x = x + w - 16.0;
        text.draw_right(
            p,
            item.category.singular(),
            right_x,
            cy + 21.0,
            12.0,
            pal.muted,
            true,
        );
        let status = item.status.label();
        let sw = text.width(status, 11.0);
        p.circle(
            Point::new(right_x - sw - 9.0, cy + 36.0),
            3.5,
            status_color(item.status, pal),
        );
        text.draw_right(
            p,
            status,
            right_x,
            cy + 40.0,
            11.0,
            status_color(item.status, pal),
            false,
        );
        app.hits.push(r, format!("row:{i}"));
        cy += row_h;
    }
    if results.len() > app.scroll + visible_rows {
        text.draw_center(
            p,
            &format!(
                "{} more below - keep pressing Down",
                results.len() - app.scroll - visible_rows
            ),
            x + w / 2.0,
            y + h - 4.0,
            11.5,
            pal.faint,
            false,
        );
    }
}

/// Draw a title, matched chars in crab orange bold.
#[allow(clippy::too_many_arguments)]
fn draw_highlighted(
    text: &Text,
    p: &mut Painter,
    title: &str,
    matched: &[usize],
    x: f32,
    baseline: f32,
    size: f32,
    pal: &Pal,
) {
    if matched.is_empty() {
        text.draw_bold(p, title, x, baseline, size, pal.ink);
        return;
    }
    let mut pen = x;
    for (i, ch) in title.chars().enumerate() {
        let s = ch.to_string();
        if matched.contains(&i) {
            text.draw_bold(p, &s, pen, baseline, size, CRAB);
        } else {
            text.draw_bold(p, &s, pen, baseline, size, pal.ink);
        }
        pen += text.width(&s, size);
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_preview(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    scored: Option<&ScoredItem>,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    pal: &Pal,
    glass: bool,
) {
    let panel = Rect::new(x, y, w, h);
    // Preview paper stays opaque in Glass.
    if glass {
        p.shadow(
            panel,
            12.0,
            Point::new(0.0, 3.0),
            9.0,
            Color::BLACK.with_alpha(60),
        );
        p.rounded_rect(panel, 12.0, pal.paper);
        p.border(panel, 12.0, 1.0, pal.border);
    } else {
        chrome::card(p, panel, pal, glass);
    }
    let Some(scored) = scored else {
        text.draw(
            p,
            "Select a result to preview it.",
            x + 22.0,
            y + 42.0,
            14.0,
            pal.muted,
        );
        return;
    };
    let item = &scored.item;
    // Header: icon disc + heading + chips.
    let disc = Point::new(x + 42.0, y + 44.0);
    item_icon(text, p, item, disc, 48.0, pal, false);
    let heading = text.fit(&item.preview.heading, 19.0, w - 110.0);
    text.draw_bold(p, &heading, x + 80.0, y + 42.0, 19.0, pal.ink);
    text.draw(
        p,
        &text.fit(&item.subtitle, 12.5, w - 110.0),
        x + 80.0,
        y + 64.0,
        12.5,
        pal.muted,
    );
    let mut chip_x = x + 22.0;
    chip_x += chrome::chip(text, p, item.category.label(), chip_x, y + 84.0, pal) + 8.0;
    let status = item.status.label();
    let sw = text.width(status, 11.5) + 18.0;
    p.rounded_rect(
        Rect::new(chip_x, y + 84.0, sw, 22.0),
        11.0,
        status_color(item.status, pal).with_alpha(30),
    );
    text.draw(
        p,
        status,
        chip_x + 9.0,
        y + 99.5,
        11.5,
        status_color(item.status, pal),
    );
    chip_x += sw + 8.0;
    if scored.uses > 0 {
        chrome::chip(
            text,
            p,
            &format!("Used {}x", scored.uses),
            chip_x,
            y + 84.0,
            pal,
        );
    }

    // Body.
    let mut cy = y + 140.0;
    for para in &item.preview.body {
        for line in text.wrap(para, 14.0, w - 44.0, 4) {
            if cy > y + h - 210.0 {
                break;
            }
            text.draw(p, &line, x + 22.0, cy, 14.0, pal.ink);
            cy += 20.0;
        }
        cy += 8.0;
    }

    // Provider note: where this result really came from.
    let note = app
        .api
        .engine
        .provider_notes()
        .into_iter()
        .find(|(label, _, _)| label == &item.provider)
        .map(|(_, _, note)| note)
        .unwrap_or_default();
    if !note.is_empty() && cy < y + h - 230.0 {
        cy += 10.0;
        chrome::heading(text, p, "Source", x + 22.0, cy, pal);
        cy += 22.0;
        for line in text.wrap(&note, 12.5, w - 44.0, 3) {
            text.draw(p, &line, x + 22.0, cy, 12.5, pal.muted);
            cy += 18.0;
        }
        cy += 6.0;
        let rank_note = if crabby_search::parse_query(&app.query).text.is_empty() {
            if scored.uses > 0 {
                "Ranked by recency and frequency".to_string()
            } else {
                "Suggested".to_string()
            }
        } else {
            format!("Match score: {}", scored.score)
        };
        text.draw(
            p,
            &format!("Provider: {}  ·  {rank_note}", item.provider),
            x + 22.0,
            cy,
            12.5,
            pal.faint,
        );
    }

    // Metadata.
    let meta_y = y + h - 188.0;
    p.fill_rect(
        Rect::new(x + 22.0, meta_y - 16.0, w - 44.0, 1.0),
        pal.border,
    );
    for (i, (label, value)) in item.preview.meta.iter().take(5).enumerate() {
        let ry = meta_y + i as f32 * 23.0;
        text.draw(p, label, x + 22.0, ry, 12.5, pal.faint);
        text.draw_right(
            p,
            &text.fit(value, 12.5, w - 170.0),
            x + w - 22.0,
            ry,
            12.5,
            pal.muted,
            false,
        );
    }

    // Action button + undo.
    let by = y + h - 62.0;
    let confirming = app.pending_confirm.as_deref() == Some(item.id.as_str());
    let has_host_plan = crabby_search::host_plan(
        &item.action,
        &item.preview.meta,
        &std::env::var("HOME").unwrap_or_default(),
    )
    .is_some();
    let verb = if confirming {
        format!("Confirm: {}", item.action.verb().to_lowercase())
    } else if has_host_plan && app.demo {
        // Demo dry-runs host plans; say so on the button even
        // though the action counts as wired in live mode.
        format!("{}  (Enter dry-runs in demo)", item.action.verb())
    } else if item.action.is_wired() || has_host_plan {
        format!("{}  (Enter)", item.action.verb())
    } else {
        format!("{} - details  (Enter)", item.action.verb())
    };
    let bw = if app.can_undo {
        w - 44.0 - 118.0
    } else {
        w - 44.0
    };
    let button_r = Rect::new(x + 22.0, by, bw, 42.0);
    chrome::button(
        text,
        p,
        button_r,
        &verb,
        if confirming { Btn::Danger } else { Btn::Accent },
        pal,
        button_r.contains(app.hover),
        14.0,
    );
    app.hits.push(button_r, "execute");
    if app.can_undo {
        let undo_r = Rect::new(x + 22.0 + bw + 10.0, by, 108.0, 42.0);
        chrome::button(
            text,
            p,
            undo_r,
            "Undo",
            Btn::Normal,
            pal,
            undo_r.contains(app.hover),
            14.0,
        );
        app.hits.push(undo_r, "undo");
    }
}

/// Resolve a bare program name next to this executable first
/// (suite siblings), then PATH. Absolute/relative argv[0]
/// passes through unchanged.
fn resolve_program(program: &str) -> Option<PathBuf> {
    if program.contains('/') {
        let p = PathBuf::from(program);
        return p.is_file().then_some(p);
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let sibling = dir.join(program);
            if sibling.is_file() {
                return Some(sibling);
            }
            let sibling_exe = dir.join(format!("{program}.exe"));
            if sibling_exe.is_file() {
                return Some(sibling_exe);
            }
        }
    }
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|d| d.join(program))
        .find(|p| p.is_file())
}

/// Execute a validated host plan and report what actually
/// happened. Demo mode dry-runs: seeded fixture items must
/// never spawn real programs or delete a real trash.
/// Returns (status, acted): `acted` is true only when a
/// program really spawned or the filesystem really changed.
fn run_host_plan(plan: &HostPlan, demo: bool) -> (String, bool) {
    if demo {
        return (
            format!(
                "Demo dry run: {} (nothing spawned or changed).",
                plan.describe()
            ),
            false,
        );
    }
    match plan {
        HostPlan::SpawnChain {
            description,
            argv_chain,
        } => {
            let mut tried: Vec<String> = Vec::new();
            for argv in argv_chain {
                let Some(program) = argv.first() else {
                    continue;
                };
                tried.push(program.clone());
                let Some(resolved) = resolve_program(program) else {
                    continue;
                };
                match std::process::Command::new(&resolved)
                    .args(&argv[1..])
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .spawn()
                {
                    Ok(child) => {
                        return (
                            format!(
                                "{description}: started {} (pid {}).",
                                resolved.display(),
                                child.id()
                            ),
                            true,
                        );
                    }
                    Err(e) => {
                        return (
                            format!("{description}: {} failed to start: {e}", resolved.display()),
                            false,
                        );
                    }
                }
            }
            (
                format!(
                    "{description}: not installed (tried {}); nothing started.",
                    tried.join(", ")
                ),
                false,
            )
        }
        HostPlan::EmptyTrash { dirs } => {
            let mut removed = 0usize;
            let mut errors = 0usize;
            for dir in dirs {
                let Ok(entries) = std::fs::read_dir(dir) else {
                    continue;
                };
                for entry in entries.flatten() {
                    let path = entry.path();
                    let result = if path.is_dir() && !path.is_symlink() {
                        std::fs::remove_dir_all(&path)
                    } else {
                        std::fs::remove_file(&path)
                    };
                    match result {
                        Ok(()) => removed += 1,
                        Err(_) => errors += 1,
                    }
                }
            }
            if errors == 0 {
                (
                    format!("Trash emptied: {removed} item(s) permanently deleted."),
                    removed > 0,
                )
            } else {
                (
                    format!(
                        "Trash partially emptied: {removed} deleted, {errors} could not be removed."
                    ),
                    removed > 0,
                )
            }
        }
        HostPlan::CreateFolder { parent } => {
            for n in 0..100 {
                let name = if n == 0 {
                    "New Folder".to_string()
                } else {
                    format!("New Folder {n}")
                };
                let path = PathBuf::from(parent).join(&name);
                match std::fs::create_dir(&path) {
                    Ok(()) => return (format!("Created {}.", path.display()), true),
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(e) => return (format!("Could not create folder in {parent}: {e}"), false),
                }
            }
            (
                format!("Could not create folder in {parent}: too many New Folder names taken."),
                false,
            )
        }
    }
}

/// Build the index host for the overlay / --index-maintain:
/// scan root (or the home document roots), manifests under
/// the state dir, privacy exclusions on by default.
fn build_index_host(scan_root: Option<PathBuf>, state_dir: PathBuf) -> IndexHost {
    let roots: Vec<PathBuf> = match scan_root {
        Some(root) => vec![root],
        None => crabby_search::providers::home_document_roots(),
    };
    let managed: Vec<ManagedRoot> = roots
        .into_iter()
        .map(|root| {
            let label = root
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .filter(|n| !n.is_empty())
                .unwrap_or_else(|| "root".into());
            let manifest = manifest_path_for(&state_dir, &label);
            ManagedRoot::open(&label, RootKind::Documents, root, manifest)
        })
        .collect();
    let policy = MaintenancePolicy {
        exclusion_patterns: vec![
            ".git".into(),
            "node_modules".into(),
            "target".into(),
            "*.key".into(),
            "*.pem".into(),
        ],
        ..MaintenancePolicy::default()
    };
    IndexHost::new(managed, policy)
}

/// Default index state dir: $XDG_DATA_HOME/crabby-search or
/// ~/.local/share/crabby-search (manifests only).
fn default_index_state_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("CRABBY_SEARCH_INDEX_STATE") {
        return PathBuf::from(dir);
    }
    // Relative env dirs are invalid (XDG spec): never anchor
    // state under a cwd-planted relative path.
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
        let p = PathBuf::from(&xdg);
        if p.is_absolute() {
            return p.join("crabby-search");
        }
    }
    let home = PathBuf::from(std::env::var("HOME").unwrap_or_default());
    if home.is_absolute() {
        return home.join(".local/share/crabby-search");
    }
    std::env::temp_dir().join("crabby-search-state")
}

/// Battery discharging, from /sys where present. Unknown
/// (no battery / unreadable) is false: maintenance may run,
/// and the planner's other guards still apply.
fn on_battery() -> bool {
    let Ok(entries) = std::fs::read_dir("/sys/class/power_supply") else {
        return false;
    };
    entries.flatten().any(|entry| {
        entry.file_name().to_string_lossy().starts_with("BAT")
            && std::fs::read_to_string(entry.path().join("status"))
                .map(|s| s.trim() == "Discharging")
                .unwrap_or(false)
    })
}

fn index_conditions(now: i64) -> MaintenanceConditions {
    MaintenanceConditions {
        now,
        on_battery: on_battery(),
        user_active: false,
        ..MaintenanceConditions::default()
    }
}

// ---------- args + main ----------

struct Args {
    theme: Option<ThemeKind>,
    render: Option<String>,
    demo: bool,
    help: bool,
    query: String,
    select: usize,
    store: Option<PathBuf>,
    clipboard_store: Option<PathBuf>,
    no_clipboard_store: bool,
    saved_searches: Option<PathBuf>,
    no_saved_searches: bool,
    saved_op: Option<SavedOp>,
    scan_root: Option<PathBuf>,
    index: bool,
    index_cache: Option<PathBuf>,
    index_maintain: bool,
    index_state: Option<PathBuf>,
}

/// Headless saved-search operation (runs against the
/// resolved saved-searches store, prints, exits; no window).
enum SavedOp {
    List,
    Add { name: String, query: String },
    Remove { name: String },
    Run { name: String },
}

fn parse_args() -> Result<Args, String> {
    let mut a = Args {
        theme: None,
        render: None,
        demo: false,
        help: false,
        query: String::new(),
        select: 0,
        store: None,
        clipboard_store: None,
        no_clipboard_store: false,
        saved_searches: None,
        no_saved_searches: false,
        saved_op: None,
        scan_root: None,
        index: false,
        index_cache: None,
        index_maintain: false,
        index_state: None,
    };
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        let (key, inline) = match arg.split_once('=') {
            Some((k, v)) => (k.to_string(), Some(v.to_string())),
            None => (arg.clone(), None),
        };
        let value =
            |it: &mut std::iter::Skip<std::env::Args>, name: &str| -> Result<String, String> {
                inline
                    .clone()
                    .or_else(|| it.next())
                    .ok_or_else(|| format!("{name} needs a value"))
            };
        match key.as_str() {
            "--help" | "-h" => a.help = true,
            "--demo" => a.demo = true,
            "--theme" => {
                let v = value(&mut it, "--theme")?;
                a.theme = Some(
                    chrome::theme_from_str(&v)
                        .ok_or_else(|| format!("unknown theme {v:?} (light|dark|glass)"))?,
                );
            }
            "--render" => a.render = Some(value(&mut it, "--render")?),
            "--query" => a.query = value(&mut it, "--query")?,
            "--select" => {
                a.select = value(&mut it, "--select")?
                    .parse()
                    .map_err(|_| "--select needs a number".to_string())?
            }
            "--store" => a.store = Some(PathBuf::from(value(&mut it, "--store")?)),
            "--clipboard-store" => {
                a.clipboard_store = Some(PathBuf::from(value(&mut it, "--clipboard-store")?))
            }
            "--no-clipboard-store" => a.no_clipboard_store = true,
            "--no-saved-searches" => a.no_saved_searches = true,
            "--scan-root" => a.scan_root = Some(PathBuf::from(value(&mut it, "--scan-root")?)),
            "--saved-searches" => {
                a.saved_searches = Some(PathBuf::from(value(&mut it, "--saved-searches")?))
            }
            "--saved-list" => {
                if a.saved_op.is_some() {
                    return Err("only one --saved-* operation at a time".into());
                }
                a.saved_op = Some(SavedOp::List);
            }
            "--saved-add" => {
                if a.saved_op.is_some() {
                    return Err("only one --saved-* operation at a time".into());
                }
                let name = value(&mut it, "--saved-add")?;
                let query = it
                    .next()
                    .ok_or_else(|| "--saved-add needs NAME and QUERY".to_string())?;
                a.saved_op = Some(SavedOp::Add { name, query });
            }
            "--saved-remove" => {
                if a.saved_op.is_some() {
                    return Err("only one --saved-* operation at a time".into());
                }
                let name = value(&mut it, "--saved-remove")?;
                a.saved_op = Some(SavedOp::Remove { name });
            }
            "--saved-run" => {
                if a.saved_op.is_some() {
                    return Err("only one --saved-* operation at a time".into());
                }
                let name = value(&mut it, "--saved-run")?;
                a.saved_op = Some(SavedOp::Run { name });
            }
            "--index" => a.index = true,
            "--index-cache" => {
                a.index_cache = Some(PathBuf::from(value(&mut it, "--index-cache")?))
            }
            "--index-maintain" => a.index_maintain = true,
            "--index-state" => {
                a.index_state = Some(PathBuf::from(value(&mut it, "--index-state")?))
            }
            other => return Err(format!("unknown argument {other:?} (try --help)")),
        }
    }
    if a.no_clipboard_store && a.clipboard_store.is_some() {
        return Err("--no-clipboard-store cannot combine with --clipboard-store".into());
    }
    if a.no_saved_searches && a.saved_searches.is_some() {
        return Err("--no-saved-searches cannot combine with --saved-searches".into());
    }
    if a.no_saved_searches && a.saved_op.is_some() {
        return Err("--no-saved-searches cannot combine with --saved-* operations".into());
    }
    Ok(a)
}

const HELP: &str = "\
Crabby Search — Spotlight-like unified search overlay

Usage: crabby-search [--theme light|dark|glass] [--demo]
                     [--query TEXT] [--select N]
                     [--store PATH] [--scan-root PATH]
                     [--clipboard-store PATH | --no-clipboard-store]
                     [--saved-searches PATH | --no-saved-searches]
                     [--saved-list | --saved-add NAME QUERY |
                      --saved-remove NAME | --saved-run NAME]
                     [--index | --index-cache PATH]
                     [--index-maintain] [--index-state PATH]
                     [--render out.png]

  --theme <name>   Start in Light, Dark or Glass (default: light;
                   env CRABBY_SEARCH_THEME works too)
  --demo           Fixture files/clipboard + seeded recents,
                   labelled (render mode implies demo)
  --query <text>   Start with this query (also for screenshots)
  --select <n>     Start with result n selected (screenshots)
  --store <path>   Persist recents/frequents history here
  --clipboard-store <path>
                   Read Crabby Clipboard history from this store
                   file (read-only, refreshes when the store
                   changes; sensitive entries are hidden).
                   Default: the canonical clipboard store
                   ($XDG_DATA_HOME/crabby/clipboard-history.crabby
                   on Linux, ~/Library/Application Support/
                   Crabby/ on macOS, %APPDATA%\\Crabby\\ on
                   Windows), or $CRABBY_CLIPBOARD_STORE.
  --no-clipboard-store
                   Show no clipboard entries
  --saved-searches <path>
                   Store saved searches in this file (created
                   on first save, refreshes when it changes;
                   a foreign file is never overwritten).
                   Default: the canonical saved-searches store
                   (saved-searches.crabby beside the clipboard
                   store above), or
                   $CRABBY_SEARCH_SAVED_SEARCHES.
                   In the overlay: Enter on a saved search
                   applies its query and records the run,
                   Ctrl+S saves the current query under a
                   typed name, Delete removes the selected
                   saved search after a confirm press
  --no-saved-searches
                   Show/store no saved searches
  --saved-list     Print saved searches and exit
  --saved-add <name> <query>
                   Save or replace a named search and exit
  --saved-remove <name>
                   Delete a saved search and exit
  --saved-run <name>
                   Print the saved query, record the run,
                   and exit
  --scan-root <p>  Live-scan this folder instead of home folders
  --index          Use the CrabbyFiles file index (operator +
                   content search: ext: size: modified: path:
                   kind: content:) instead of the bounded scan
  --index-cache <p> Like --index, persisted at <p> and
                   incrementally updated on later runs
  --index-maintain Run one index-maintenance pass over the
                   scan roots, print plan/results/next run,
                   and exit (no window)
  --index-state <p> Directory for index manifests (default:
                   $XDG_DATA_HOME/crabby-search)
  --render <path>  Render one frame headlessly to a PNG and exit
                   (env CRABBY_SEARCH_RENDER works too)
  --help           This text

Type to search. Prefixes scope results: app: file: set: act:
clip: saved:, > for actions, = for calculator (bare math
works too). Up/Down select, Enter runs, Tab cycles
category, Ctrl+1-9 quick-runs, Ctrl+S saves the current
query as a saved search, Delete removes a selected saved
search (confirm press), Ctrl+Z undoes, Esc clears then
closes. The row
under the category chips shows how the query was understood
(scope, terms, phrases, exclusions, operators) with facet
counts on the category chips; a broken operator or an empty
result list offers fix/widening chips - click one or press
its Alt+1..8 number to apply the rewritten query.

Honest limits: apps/settings/system actions are catalogs
whose Enter runs a validated host plan (spawn/open; a missing
program is reported, never faked; demo dry-runs); files are a
bounded live scan of home folders by
default, or the persistent index with --index/--index-cache
(synchronous at startup, capped); index maintenance runs on
the overlay loop with a native watcher (polling fallback) and an armed
next-run timer (--index-maintain for a one-shot pass);
clipboard
entries come from the resolved clipboard store (canonical
default unless opted out) and refresh when the store
changes, with sensitive entries always hidden; saved
searches come from the resolved saved-searches store and
refresh the same way (demo fixture labelled, foreign files
never overwritten, applying one only rewrites the query;
with no usable per-user data directory both stay off and
say so).
";

/// Run one headless saved-search operation. Exit codes:
/// 0 done, 1 refused/not found, 2 usage (handled by caller).
fn run_saved_op(op: &SavedOp, path: &PathBuf) -> i32 {
    let saved = SavedSearches::from_path(path.clone(), crabby_search::now_unix());
    match op {
        SavedOp::List => {
            let entries = saved.list();
            if entries.is_empty() {
                println!("no saved searches ({})", saved.note());
            }
            for entry in entries {
                println!(
                    "{}\t{}\truns={}\tlast_run={}",
                    entry.name, entry.query, entry.run_count, entry.last_run_unix
                );
            }
            0
        }
        SavedOp::Add { name, query } => match saved.save(name, query, crabby_search::now_unix()) {
            Ok((entry, replaced)) => {
                println!(
                    "saved search {:?} {} ({} total)",
                    entry.name,
                    if replaced { "updated" } else { "stored" },
                    saved.len()
                );
                0
            }
            Err(e) => {
                eprintln!("crabby-search: {e}");
                1
            }
        },
        SavedOp::Remove { name } => match saved.delete(name) {
            Ok(true) => {
                println!("saved search {name:?} deleted ({} remain)", saved.len());
                0
            }
            Ok(false) => {
                eprintln!("crabby-search: no saved search named {name:?}");
                1
            }
            Err(e) => {
                eprintln!("crabby-search: {e}");
                1
            }
        },
        SavedOp::Run { name } => match saved.apply(name, crabby_search::now_unix()) {
            Ok(applied) => {
                if let Some(warning) = &applied.warning {
                    eprintln!("crabby-search: {warning}");
                }
                println!("{}", applied.query);
                0
            }
            Err(e) => {
                eprintln!("crabby-search: {e}");
                1
            }
        },
    }
}

fn main() {
    platform::enable_dpi_awareness();
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("crabby-search: {e}");
            std::process::exit(2);
        }
    };
    if args.help {
        print!("{HELP}");
        return;
    }
    let kind = args
        .theme
        .or_else(|| {
            std::env::var("CRABBY_SEARCH_THEME")
                .ok()
                .and_then(|v| chrome::theme_from_str(&v))
        })
        .unwrap_or(ThemeKind::Light);
    let render = args
        .render
        .clone()
        .or_else(|| std::env::var("CRABBY_SEARCH_RENDER").ok());
    let demo = args.demo || render.is_some();
    let query = if args.query.is_empty() {
        std::env::var("CRABBY_SEARCH_QUERY").unwrap_or_default()
    } else {
        args.query.clone()
    };
    let store = if demo { None } else { args.store.clone() };
    // Demo/render never touch the real stores; a live launch
    // resolves the canonical defaults unless opted out.
    let clipboard_store = if demo {
        None
    } else {
        resolve_clipboard_store_path(args.clipboard_store.clone(), args.no_clipboard_store)
    };
    let index_cache = if demo {
        None
    } else if let Some(cache) = args.index_cache.clone() {
        Some(Some(cache))
    } else if args.index {
        Some(None)
    } else {
        None
    };
    if let Some(op) = &args.saved_op {
        // Headless saved-search ops never open a window and
        // never mix with demo/render/index maintenance.
        if args.demo || render.is_some() || args.index_maintain {
            eprintln!(
                "crabby-search: --saved-* operations cannot combine with --demo, --render or --index-maintain"
            );
            std::process::exit(2);
        }
        let Some(path) =
            resolve_saved_searches_path(args.saved_searches.clone(), args.no_saved_searches)
        else {
            eprintln!(
                "crabby-search: no saved-searches store (no per-user data directory; \
                 pass --saved-searches PATH or set CRABBY_SEARCH_SAVED_SEARCHES)"
            );
            std::process::exit(2);
        };
        std::process::exit(run_saved_op(op, &path));
    }
    if args.index_maintain {
        let state_dir = args
            .index_state
            .clone()
            .unwrap_or_else(default_index_state_dir);
        let mut host = build_index_host(args.scan_root.clone(), state_dir);
        let now = crabby_search::now_unix();
        // First tick is due immediately and runs the pass.
        match host.tick(now, index_conditions(now)) {
            HostTick::Ran {
                summary,
                next_run_at,
            } => {
                println!("{summary}");
                for root in &host.roots {
                    println!(
                        "  {}: {} entries indexed",
                        root.label,
                        root.manifest.entries.len()
                    );
                }
                match next_run_at {
                    Some(at) => println!("next run armed at {at} (in {}s)", (at - now).max(0)),
                    None => println!("no next run armed"),
                }
                println!("{}", host.status_line(now));
            }
            other => println!("index maintenance: {other:?}"),
        }
        return;
    }
    let saved = if demo {
        SavedSearches::demo(DEMO_NOW_UNIX)
    } else if let Some(path) =
        resolve_saved_searches_path(args.saved_searches.clone(), args.no_saved_searches)
    {
        SavedSearches::from_path(path, crabby_search::now_unix())
    } else {
        SavedSearches::not_wired(crabby_search::now_unix())
    };
    let mut app = App::new(
        kind,
        demo,
        args.scan_root.clone(),
        index_cache,
        store,
        clipboard_store,
        saved,
        query,
        args.select,
    );
    if !demo && (args.scan_root.is_some() || args.index || args.index_cache.is_some()) {
        let state_dir = args
            .index_state
            .clone()
            .unwrap_or_else(default_index_state_dir);
        app.index_host = Some(build_index_host(args.scan_root.clone(), state_dir));
    }
    let text = Text::load();

    if let Some(path) = render {
        let (w, h) = (1280u32, 820u32);
        let mut fb = Framebuffer::new(w, h);
        draw(&mut app, &text, &mut fb, w as f32, h as f32, 1.0);
        let png = encode_png_argb(fb.pixels(), w, h);
        if let Some(parent) = PathBuf::from(&path).parent() {
            if !parent.as_os_str().is_empty() {
                let _ = std::fs::create_dir_all(parent);
            }
        }
        std::fs::write(&path, png).expect("write screenshot png");
        println!("rendered {path} ({w}x{h})");
        return;
    }

    let config = WindowConfig {
        title: "Crabby Search".into(),
        width: 1180,
        height: 780,
    };
    let mut window = match create_window(&config) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("crabby-search: {e}");
            std::process::exit(1);
        }
    };
    let (mut w, mut h) = window.size();
    let mut dirty = true;
    loop {
        match window.next_event(Duration::from_millis(100)) {
            Some(Event::Close) => break,
            Some(Event::Resize { width, height }) => {
                w = width;
                h = height;
                dirty = true;
            }
            Some(Event::MouseMove { x, y, .. }) => {
                app.hover = Point::new(x as f32, y as f32);
                dirty = true;
            }
            Some(Event::MouseDown {
                x,
                y,
                button: MouseButton::Left,
                ..
            }) => {
                app.click(Point::new(x as f32, y as f32));
                dirty = true;
            }
            Some(Event::Wheel { delta_y, .. }) => {
                app.move_selection(if delta_y > 0.0 { 1 } else { -1 });
                dirty = true;
            }
            Some(Event::PasteText(s)) => {
                if let Some(name) = &mut app.save_name {
                    for c in s.chars() {
                        if !c.is_control() && name.chars().count() < 80 {
                            name.push(c);
                        }
                    }
                } else {
                    let mut q = app.query.clone();
                    for c in s.chars() {
                        if !c.is_control() && q.len() < 120 {
                            q.push(c);
                        }
                    }
                    app.set_query(q);
                }
                dirty = true;
            }
            Some(Event::Text(s)) => {
                if let Some(name) = &mut app.save_name {
                    for c in s.chars() {
                        if !c.is_control() && name.chars().count() < 80 {
                            name.push(c);
                        }
                    }
                } else {
                    let mut q = app.query.clone();
                    for c in s.chars() {
                        if !c.is_control() && q.len() < 120 {
                            q.push(c);
                        }
                    }
                    if q != app.query {
                        app.set_query(q);
                    }
                }
                dirty = true;
            }
            Some(Event::Key {
                key,
                pressed: true,
                modifiers,
            }) => {
                let primary = modifiers.primary();
                // Name-entry mode owns the field: Enter saves,
                // Esc cancels, Backspace edits the name; other
                // keys do not move selection or execute.
                let key = if app.save_name.is_some() {
                    match key {
                        PKey::Enter => app.confirm_save_search(),
                        PKey::Escape => app.cancel_save_search(),
                        PKey::Backspace => {
                            if let Some(name) = &mut app.save_name {
                                name.pop();
                            }
                        }
                        _ => {}
                    }
                    PKey::Unknown(0)
                } else {
                    key
                };
                match key {
                    PKey::Char(c) if primary && c.eq_ignore_ascii_case(&'s') => {
                        app.begin_save_search()
                    }
                    PKey::Delete => app.delete_selected_saved(),
                    PKey::Char(c) if primary && c.eq_ignore_ascii_case(&'z') => app.undo(),
                    PKey::Char(c) if primary && c.eq_ignore_ascii_case(&'k') => {
                        app.set_query(String::new())
                    }
                    PKey::Char(c) if primary && ('1'..='9').contains(&c) => {
                        app.selected = c as usize - '1' as usize;
                        app.execute_selected();
                    }
                    // Alt+1..8 applies a fix/recovery chip
                    // (query rewrite or clear filter only).
                    PKey::Char(c) if modifiers.alt && ('1'..='8').contains(&c) => {
                        app.apply_chip(c as usize - '1' as usize);
                    }
                    PKey::Backspace => {
                        let mut q = app.query.clone();
                        q.pop();
                        app.set_query(q);
                    }
                    PKey::Enter => app.execute_selected(),
                    PKey::Escape => {
                        if app.pending_confirm.is_some() || app.pending_delete.is_some() {
                            app.pending_confirm = None;
                            app.pending_delete = None;
                            app.status = "Cancelled.".into();
                        } else if !app.query.is_empty() || app.filter.is_some() {
                            app.filter = None;
                            app.set_query(String::new());
                        } else {
                            app.close_requested = true;
                        }
                    }
                    PKey::Tab => {
                        let cur = CHIPS.iter().position(|c| *c == app.filter).unwrap_or(0);
                        let next = if modifiers.shift {
                            (cur + CHIPS.len() - 1) % CHIPS.len()
                        } else {
                            (cur + 1) % CHIPS.len()
                        };
                        app.filter = CHIPS[next];
                        app.selected = 0;
                        app.scroll = 0;
                    }
                    PKey::Down => app.move_selection(1),
                    PKey::Up => app.move_selection(-1),
                    PKey::PageDown => app.move_selection(8),
                    PKey::PageUp => app.move_selection(-8),
                    _ => {}
                }
                dirty = true;
            }
            _ => {}
        }
        if app.close_requested {
            break;
        }
        // Index host tick on the existing 100ms loop timeout:
        // drains the watcher, runs maintenance when the armed
        // time passes or a change settles, re-arms itself.
        if let Some(host) = &mut app.index_host {
            let now = crabby_search::now_unix();
            match host.tick(now, index_conditions(now)) {
                HostTick::Ran { .. } | HostTick::ChangeDetected { .. } => {
                    app.status = host.status_line(now);
                    dirty = true;
                }
                HostTick::Armed { .. } => {}
            }
        }
        if let Some(copy) = app.pending_copy.take() {
            window.set_clipboard_text(copy);
        }
        if dirty {
            let scale = window.scale_factor();
            let (pw, ph) = ((w as f32 * scale) as u32, (h as f32 * scale) as u32);
            let mut fb = Framebuffer::new(pw.max(1), ph.max(1));
            draw(&mut app, &text, &mut fb, w as f32, h as f32, scale);
            window.present(fb.pixels(), pw, ph);
            dirty = false;
        }
    }
    app.persist();
}
