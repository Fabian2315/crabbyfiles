//! Crabby Launcher — suite app registry and customizable Start
//! menu on the Crabby UI engine (own platform/render/text/theme
//! crates, no frameworks, no new dependencies, no emojis: icons
//! are drawn vector glyphs).
//!
//!   crabby-launcher [--theme light|dark|glass]
//!                   [--style windows|linux|crabby] [--demo]
//!                   [--store PATH] [--query TEXT]
//!   crabby-launcher --render out.png   (headless screenshot)
//! Env equivalents: CRABBY_LAUNCHER_THEME / _STYLE / _RENDER /
//! _STORE.
//!
//! The Start style defaults to the host convention (Windows on
//! Windows, Linux elsewhere); the Crabby crab style is an
//! explicit choice. All three are switchable live in the window
//! and share the same registry, search and sections. Launching
//! spawns argv directly, never through a shell; in demo mode
//! launches are dry runs and say so.

use crabby_suite_ui::chrome;

use std::path::PathBuf;
use std::time::Duration;

use chrome::{Btn, Hits, Pal, Text, CRAB};
use crabby_launcher::discover::{
    demo_discovered_fixtures, discover_desktop_apps, discover_start_menu_apps,
};
use crabby_launcher::launch::{
    execute, live_process_names, plan_for, running_ids_from_process_names,
};
use crabby_launcher::persist::{
    default_store_path, load_prefs, save_prefs, LauncherPrefs, StartStyle,
};
use crabby_launcher::registry::{AppEntry, AppSource, Category, IconGlyph, Registry};
use crabby_launcher::start::StartLayout;
use crabby_launcher::{encode_png_argb, now_unix};
use foundation::{Color, Point, Rect};
use platform::{create_window, Event, Key as PKey, MouseButton, WindowConfig};
use render::{Framebuffer, Painter};
use ui::ThemeKind;

const DEMO_NOW_UNIX: i64 = 1_797_372_330; // Tue 2026-12-15 17:05:30 at UTC-5
const TASKBAR_H: f32 = 50.0;
const DETAIL_H: f32 = 66.0;

/// Which section of the registry the menu is showing. Search
/// text overrides the section in every style.
#[derive(Clone, Copy, PartialEq)]
enum Section {
    Home,
    Pinned,
    Recent,
    Frequent,
    Cat(Category),
}

impl Section {
    fn label(self) -> String {
        match self {
            Section::Home => "Home".into(),
            Section::Pinned => "Pinned".into(),
            Section::Recent => "Recent".into(),
            Section::Frequent => "Frequent".into(),
            Section::Cat(c) => c.label().into(),
        }
    }
    fn id(self) -> String {
        match self {
            Section::Home => "section:home".into(),
            Section::Pinned => "section:pinned".into(),
            Section::Recent => "section:recent".into(),
            Section::Frequent => "section:frequent".into(),
            Section::Cat(c) => format!("section:cat:{}", c.label()),
        }
    }
}

struct App {
    kind: ThemeKind,
    style: StartStyle,
    hover: Point,
    hits: Hits,
    status: String,
    demo: bool,
    registry: Registry,
    query: String,
    section: Section,
    selected: Option<String>,
    menu_open: bool,
    /// Pin-group layout loaded from prefs; carried through
    /// every save so groups are never erased by a snapshot.
    layout: StartLayout,
    store_path: Option<PathBuf>,
    discovered_note: String,
    /// App ids in on-screen order from the last draw, for
    /// arrow-key navigation.
    visible: Vec<String>,
    /// App ids believed running: probed from live processes at
    /// startup (Linux /proc; other platforms start empty) plus
    /// everything launched from this session.
    running: std::collections::HashSet<String>,
}

impl App {
    fn new(kind: ThemeKind, style: StartStyle, demo: bool, store_path: Option<PathBuf>) -> Self {
        let mut registry = Registry::with_suite();
        let discovered_note;
        if demo {
            let fixtures = demo_discovered_fixtures();
            let n = registry.add_discovered(fixtures);
            // Seeded usage so Recent/Frequent/Recommended have
            // honest demo content, labelled DEMO DATA.
            for (id, launches, ago) in [
                ("suite:files", 42, 3_600),
                ("suite:terminal", 31, 7_200),
                ("suite:browser", 27, 1_800),
                ("suite:text-editor", 19, 86_400),
                ("suite:clock", 12, 900),
                ("suite:notes", 9, 172_800),
                ("suite:media", 7, 259_200),
                ("desktop:firefox", 5, 5_400),
            ] {
                for _ in 0..launches {
                    registry.record_launch(id, DEMO_NOW_UNIX - ago);
                }
            }
            if !registry.is_pinned("desktop:firefox") {
                registry.toggle_pin("desktop:firefox");
            }
            discovered_note = format!("{n} demo discovered fixtures");
        } else {
            let desktop = discover_desktop_apps();
            let menu = discover_start_menu_apps();
            let (dn, mn) = (desktop.len(), menu.len());
            registry.add_discovered(desktop);
            registry.add_discovered(menu);
            discovered_note = format!("{dn} .desktop + {mn} Start Menu discovered");
        }
        let running = if demo {
            // Seeded so screenshot QA shows the running dot;
            // demo status text already labels all data as demo.
            ["suite:files", "suite:terminal", "suite:browser"]
                .into_iter()
                .map(str::to_string)
                .collect()
        } else {
            running_ids_from_process_names(registry.apps.iter(), &live_process_names())
        };
        let mut app = Self {
            kind,
            style,
            hover: Point::new(-10.0, -10.0),
            hits: Hits::default(),
            status: String::new(),
            demo,
            registry,
            query: String::new(),
            section: Section::Home,
            selected: Some("suite:files".into()),
            menu_open: true,
            layout: StartLayout::new(),
            store_path,
            discovered_note,
            visible: Vec::new(),
            running,
        };
        if demo {
            app.status =
                "Demo data: seeded usage and discovered fixtures. Launches are dry runs.".into();
        } else if let Some(path) = &app.store_path.clone() {
            match load_prefs(path) {
                Ok(prefs) => {
                    app.style = prefs.style;
                    prefs.apply_to(&mut app.registry);
                    app.layout = prefs.layout.clone();
                    // Groups only hold still-pinned apps.
                    let pinned = app.registry.pinned.clone();
                    app.layout.prune(&pinned);
                    app.status = format!(
                        "Loaded pins, usage and Start style from {}. {}",
                        path.display(),
                        app.discovered_note
                    );
                }
                Err(_) => {
                    app.status = format!(
                        "Fresh profile. {} Pins and usage will be saved.",
                        app.discovered_note
                    );
                }
            }
        } else {
            app.status = format!(
                "{}. Pins and usage are session-only (no config directory found).",
                app.discovered_note
            );
        }
        app
    }

    fn persist(&mut self) {
        if self.demo {
            return;
        }
        if let Some(path) = &self.store_path {
            let prefs = LauncherPrefs::from_registry_with_layout(
                self.style,
                &self.registry,
                self.layout.clone(),
            );
            if let Err(e) = save_prefs(&prefs, path) {
                self.status = format!("Could not save launcher prefs: {e}");
            }
        }
    }

    fn now(&self) -> i64 {
        if self.demo {
            DEMO_NOW_UNIX
        } else {
            now_unix()
        }
    }

    /// Entries for the current section / search, cloned for draw.
    fn section_entries(&self) -> Vec<AppEntry> {
        let rows: Vec<&AppEntry> = if !self.query.trim().is_empty() {
            let cat = match self.section {
                Section::Cat(c) => Some(c),
                _ => None,
            };
            self.registry.search(&self.query, cat)
        } else {
            match self.section {
                Section::Home => self.registry.all_sorted(),
                Section::Pinned => self.registry.pinned_apps(),
                Section::Recent => self.registry.recent(48),
                Section::Frequent => self.registry.frequent(48),
                Section::Cat(c) => self.registry.by_category(c),
            }
        };
        rows.into_iter().cloned().collect()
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
        if let Some(slug) = id.strip_prefix("style:") {
            if let Some(style) = StartStyle::from_slug(slug) {
                self.style = style;
                self.menu_open = true;
                self.status = format!("{} Start style: {}", style.label(), style.description());
                self.persist();
            }
            return;
        }
        if id == "start-toggle" {
            self.menu_open = !self.menu_open;
            self.status = if self.menu_open {
                format!("{} Start menu open.", self.style.label())
            } else {
                "Start menu closed. Press the Start button to reopen.".into()
            };
            return;
        }
        if let Some(rest) = id.strip_prefix("section:") {
            self.section = match rest {
                "home" => Section::Home,
                "pinned" => Section::Pinned,
                "recent" => Section::Recent,
                "frequent" => Section::Frequent,
                other => match other.strip_prefix("cat:").and_then(Category::from_label) {
                    Some(c) => Section::Cat(c),
                    None => self.section,
                },
            };
            self.menu_open = true;
            return;
        }
        if let Some(app_id) = id.strip_prefix("pin:") {
            self.selected = Some(app_id.to_string());
            let pinned = self.registry.toggle_pin(app_id);
            let name = self
                .registry
                .get(app_id)
                .map(|a| a.name.clone())
                .unwrap_or_default();
            self.status = if pinned {
                format!("Pinned {name} to Start.")
            } else {
                format!("Unpinned {name} from Start.")
            };
            self.persist();
            return;
        }
        if let Some(app_id) = id.strip_prefix("app:") {
            self.selected = Some(app_id.to_string());
            return;
        }
        match id {
            "launch" => self.launch_selected(),
            "pin-toggle" => {
                if let Some(app_id) = self.selected.clone() {
                    let pinned = self.registry.toggle_pin(&app_id);
                    let name = self
                        .registry
                        .get(&app_id)
                        .map(|a| a.name.clone())
                        .unwrap_or_default();
                    self.status = if pinned {
                        format!("Pinned {name} to Start.")
                    } else {
                        format!("Unpinned {name} from Start.")
                    };
                    self.persist();
                }
            }
            "clear-query" => {
                self.query.clear();
            }
            _ => {}
        }
    }

    fn launch_selected(&mut self) {
        let Some(app_id) = self.selected.clone() else {
            self.status = "Select an app first.".into();
            return;
        };
        let Some(app) = self.registry.get(&app_id).cloned() else {
            self.status = "Selected app is no longer in the registry.".into();
            return;
        };
        match plan_for(&app, &[]) {
            Ok(plan) => {
                if self.demo {
                    self.running.insert(app_id.clone());
                    self.registry.record_launch(&app_id, self.now());
                    self.status = format!(
                        "Demo dry run: would launch {} (argv, no shell).",
                        plan.display()
                    );
                } else {
                    match execute(&plan) {
                        Ok(outcome) => {
                            self.running.insert(app_id.clone());
                            self.registry.record_launch(&app_id, self.now());
                            self.status = format!(
                                "Launched {}: {} (pid {}).",
                                app.name,
                                outcome.how,
                                outcome.pid.map(|p| p.to_string()).unwrap_or_default()
                            );
                            self.persist();
                        }
                        Err(e) => {
                            self.status = e;
                        }
                    }
                }
            }
            Err(e) => {
                self.status = e;
            }
        }
    }

    fn move_selection(&mut self, delta: i32) {
        if self.visible.is_empty() {
            return;
        }
        let cur = self
            .selected
            .as_ref()
            .and_then(|s| self.visible.iter().position(|v| v == s))
            .unwrap_or(0) as i32;
        let next = (cur + delta).clamp(0, self.visible.len() as i32 - 1) as usize;
        self.selected = Some(self.visible[next].clone());
    }
}

// ---------- icons (shared suite-ui glyphs, never emojis) ----------

/// App icon: category-tinted rounded square with a white glyph
/// from `crabby_suite_ui::icons`. Discovered apps without a
/// glyph show their initial letter.
fn draw_app_icon(text: &Text, p: &mut Painter, app: &AppEntry, center: Point, size: f32) {
    let (tint, initial) = if app.source == AppSource::Suite {
        (
            crabby_suite_ui::icons::category_tint(app.category.label()),
            None,
        )
    } else if app.icon == IconGlyph::Generic {
        (
            crabby_suite_ui::icons::DISCOVERED_TINT,
            app.name.chars().next(),
        )
    } else {
        (crabby_suite_ui::icons::DISCOVERED_TINT, None)
    };
    crabby_suite_ui::icons::draw_app_tile_icon(text, p, app.icon, initial, tint, center, size);
}

/// A proper pushpin, drawn from primitives (cap, trapezoid
/// body, collar, needle) so it reads as a pin at badge size
/// instead of the funnel-like outline glyph. `s` is the
/// half-height of the glyph.
fn draw_pin_glyph(p: &mut Painter, c: Point, s: f32, color: Color) {
    // Cap bar.
    p.rounded_rect(
        Rect::new(c.x - 0.58 * s, c.y - 1.02 * s, 1.16 * s, 0.42 * s),
        0.18 * s,
        color,
    );
    // Tapered body.
    p.polygon(
        &[
            Point::new(c.x - 0.78 * s, c.y - 0.52 * s),
            Point::new(c.x + 0.78 * s, c.y - 0.52 * s),
            Point::new(c.x + 0.34 * s, c.y + 0.30 * s),
            Point::new(c.x - 0.34 * s, c.y + 0.30 * s),
        ],
        color,
    );
    // Collar where the needle leaves the body.
    p.rounded_rect(
        Rect::new(c.x - 0.36 * s, c.y + 0.30 * s, 0.72 * s, 0.24 * s),
        0.10 * s,
        color,
    );
    // Needle.
    p.line(
        Point::new(c.x, c.y + 0.54 * s),
        Point::new(c.x, c.y + 1.08 * s),
        (0.24 * s).max(1.5),
        color,
    );
}

/// Width of the pinned pill ("pin glyph + Pinned") at the
/// current text scale; rows reserve this much room so the pill
/// never overlaps the name/description.
fn pinned_pill_w(text: &Text) -> f32 {
    text.width("Pinned", 11.0) + 36.0
}

/// Pin toggle anchored to the top-right inside `anchor` (a tile
/// or row rect): a crab-orange "Pinned" pill when pinned (a
/// round orange badge on narrow tiles, where a pill would cover
/// the icon), a quiet outline pin button otherwise. Hit id
/// `pin:<id>` is pushed after the tile/row hit so it wins.
fn draw_pin_button(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    entry: &AppEntry,
    anchor: Rect,
    pal: &Pal,
    labelled: bool,
) {
    let pinned = app.registry.is_pinned(&entry.id);
    let right = anchor.x() + anchor.width() - 7.0;
    let top = anchor.y() + 7.0;
    let r = if pinned && labelled {
        // Roomy tile/row: labelled pill, unmistakable at a glance.
        let w = pinned_pill_w(text);
        let r = Rect::new(right - w, top, w, 23.0);
        p.shadow(r, 11.5, Point::new(0.0, 1.5), 4.0, CRAB.with_alpha(70));
        p.rounded_rect(r, 11.5, CRAB);
        p.border(r, 11.5, 1.0, Color::WHITE.with_alpha(90));
        draw_pin_glyph(p, Point::new(r.x() + 14.0, r.y() + 11.5), 6.5, Color::WHITE);
        text.draw_bold(p, "Pinned", r.x() + 24.0, r.y() + 15.5, 11.0, Color::WHITE);
        r
    } else if pinned {
        // Narrow tile: filled orange badge with a white pin.
        let r = Rect::new(right - 27.0, top, 27.0, 27.0);
        let c = Point::new(r.x() + 13.5, r.y() + 13.5);
        p.shadow(r, 13.5, Point::new(0.0, 1.5), 4.0, CRAB.with_alpha(70));
        p.circle(c, 13.5, CRAB);
        p.circle_border(c, 13.5, 1.0, Color::WHITE.with_alpha(90));
        draw_pin_glyph(p, c, 7.5, Color::WHITE);
        r
    } else {
        // Unpinned: quiet circular button, fills on hover.
        let r = Rect::new(right - 25.0, top, 25.0, 25.0);
        let c = Point::new(r.x() + 12.5, r.y() + 12.5);
        let hover = r.inflate(3.0).contains(app.hover);
        p.circle(c, 12.5, if hover { pal.card_sel } else { pal.key });
        p.circle_border(c, 12.5, 1.0, pal.border);
        draw_pin_glyph(p, c, 7.6, if hover { pal.ink } else { pal.muted });
        r
    };
    // Slightly generous hit target; still inside the tile/row.
    app.hits.push(r.inflate(3.0), format!("pin:{}", entry.id));
}

/// Running indicator: green dot with a paper ring so it reads
/// on Light, Dark and Glass alike.
fn draw_running_dot(p: &mut Painter, c: Point, pal: &Pal) {
    p.circle(c, 5.0, pal.paper);
    p.circle(c, 3.6, pal.good);
}

// ---------- drawing ----------

fn draw(app: &mut App, text: &Text, fb: &mut Framebuffer, w: f32, h: f32, scale: f32) {
    let pal = chrome::palette(app.kind);
    let glass = app.kind == ThemeKind::Glass;
    app.hits.clear();
    app.visible.clear();
    let mut p = Painter::new(fb);
    p.set_scale(scale);
    chrome::draw_background(&mut p, w, h, app.kind, &pal);
    chrome::draw_titlebar(
        text,
        &mut p,
        w,
        "Crabby Launcher",
        "Suite registry, pinned, recent, frequent and search",
        app.kind,
        &pal,
        &mut app.hits,
    );
    draw_toolbar(app, text, &mut p, w, &pal);
    // Section navigation: the Linux style already navigates from
    // its category sidebar, so a chip row there would only
    // duplicate it and steal a row from the app grid. Windows
    // and Crabby styles have no sidebar, so they keep the pill
    // row as their section nav (same `section:*` hits the
    // sidebar pushes; Tab cycling is unchanged in every style).
    let nav_y = chrome::title_h() + 64.0;
    let cy = if app.style == StartStyle::Linux {
        nav_y
    } else {
        draw_section_nav(app, text, &mut p, w, nav_y, &pal);
        nav_y + 46.0
    };
    let content_h = h - chrome::status_h() - TASKBAR_H - DETAIL_H - cy - 18.0;
    if app.menu_open {
        let searching = !app.query.trim().is_empty();
        if searching || app.section != Section::Home {
            draw_filtered(
                app,
                text,
                &mut p,
                16.0,
                cy,
                w - 32.0,
                content_h,
                &pal,
                glass,
            );
        } else {
            match app.style {
                StartStyle::Windows => draw_windows_home(
                    app,
                    text,
                    &mut p,
                    16.0,
                    cy,
                    w - 32.0,
                    content_h,
                    &pal,
                    glass,
                ),
                StartStyle::Linux => draw_linux_home(
                    app,
                    text,
                    &mut p,
                    16.0,
                    cy,
                    w - 32.0,
                    content_h,
                    &pal,
                    glass,
                ),
                StartStyle::Crabby => draw_crabby_home(
                    app,
                    text,
                    &mut p,
                    16.0,
                    cy,
                    w - 32.0,
                    content_h,
                    &pal,
                    glass,
                ),
            }
        }
    } else {
        draw_closed(
            app,
            text,
            &mut p,
            16.0,
            cy,
            w - 32.0,
            content_h,
            &pal,
            glass,
        );
    }
    draw_detail(app, text, &mut p, w, h, &pal, glass);
    draw_taskbar(app, text, &mut p, w, h, &pal);
    chrome::draw_statusbar(
        text,
        &mut p,
        w,
        h,
        &app.status.clone(),
        "Type to search  ·  Enter launch  ·  F1/F2/F3 Start style",
        app.kind,
        &pal,
    );
}

fn draw_toolbar(app: &mut App, text: &Text, p: &mut Painter, w: f32, pal: &Pal) {
    let y = chrome::title_h() + 12.0;
    // Search field (always focused: typing goes here).
    let field = Rect::new(16.0, y, 430.0, 40.0);
    p.rounded_rect(field, 10.0, pal.field);
    p.border(field, 10.0, 1.6, CRAB);
    crabby_suite_ui::icons::draw_glyph(
        p,
        IconGlyph::Search,
        Point::new(field.x() + 22.0, y + 20.0),
        9.0,
        pal.muted,
    );
    if app.query.is_empty() {
        text.draw(
            p,
            "Search apps, keywords, categories",
            field.x() + 42.0,
            y + 26.0,
            14.0,
            pal.faint,
        );
    } else {
        let shown = text.fit(&app.query, 14.5, field.width() - 92.0);
        text.draw(p, &shown, field.x() + 42.0, y + 26.0, 14.5, pal.ink);
        let clear = Rect::new(field.x() + field.width() - 38.0, y + 6.0, 30.0, 28.0);
        chrome::button(
            text,
            p,
            clear,
            "x",
            Btn::Ghost,
            pal,
            clear.contains(app.hover),
            14.0,
        );
        app.hits.push(clear, "clear-query");
    }
    // Start style switcher.
    let label = "Start style";
    let switch_w = 3.0 * 104.0 + 16.0;
    let sx = w - 16.0 - switch_w;
    text.draw_right(p, label, sx - 14.0, y + 26.0, 13.0, pal.muted, true);
    for (i, style) in StartStyle::ALL.iter().enumerate() {
        let r = Rect::new(sx + i as f32 * 108.0, y, 104.0, 40.0);
        let active = *style == app.style;
        if active {
            p.rounded_rect(r, 8.0, CRAB);
        } else {
            p.rounded_rect(
                r,
                8.0,
                if r.contains(app.hover) {
                    pal.card_sel
                } else {
                    pal.key
                },
            );
            p.border(r, 8.0, 1.0, pal.border);
        }
        // Mini Start glyph inside the button, left of the label.
        draw_start_glyph(
            p,
            *style,
            Point::new(r.x() + 19.0, y + 20.0),
            8.0,
            if active { Color::WHITE } else { CRAB },
        );
        text.draw_bold(
            p,
            style.label(),
            r.x() + 36.0,
            y + 25.0,
            14.0,
            if active { Color::WHITE } else { pal.ink },
        );
        app.hits.push(r, format!("style:{}", style.slug()));
    }
    let mut after_field = field.x() + field.width() + 14.0;
    if app.demo {
        let label = "DEMO DATA";
        let cw = text.width(label, 11.0) + 18.0;
        let r = Rect::new(after_field, y + 8.0, cw, 24.0);
        p.rounded_rect(r, 12.0, CRAB.with_alpha(36));
        p.border(r, 12.0, 1.0, CRAB.with_alpha(140));
        text.draw_center(p, label, r.x() + cw / 2.0, y + 24.0, 11.0, CRAB, true);
        after_field += cw + 16.0;
    }
    // Registry count, right-aligned ahead of the style switcher
    // (it used to share the section chip row and squeeze it).
    // Falls back to the short form rather than truncating.
    let count_right = sx - 14.0 - text.width(label, 13.0) - 20.0;
    let count_full = format!(
        "{} apps \u{b7} {}",
        app.registry.apps.len(),
        app.discovered_note
    );
    let count_short = format!("{} apps", app.registry.apps.len());
    let count = if after_field + text.width(&count_full, 12.0) <= count_right {
        Some(count_full)
    } else if after_field + text.width(&count_short, 12.0) <= count_right {
        Some(count_short)
    } else {
        None
    };
    if let Some(count) = count {
        text.draw_right(p, &count, count_right, y + 25.0, 12.0, pal.faint, false);
    }
}

fn sections(app: &App) -> Vec<Section> {
    let mut out = vec![
        Section::Home,
        Section::Pinned,
        Section::Recent,
        Section::Frequent,
    ];
    for (cat, _) in app.registry.categories_present() {
        out.push(Section::Cat(cat));
    }
    out
}

/// Section nav pills for the styles without a sidebar
/// (Windows/Crabby). Drawn directly rather than through the
/// shared button so labels are never fitted/truncated inside
/// density button padding: each pill is exactly its full label
/// plus 18px padding a side. The app count lives in the
/// toolbar, so the row has the full width; at narrow widths or
/// large text scales the last categories fold away and stay
/// reachable by Tab cycling (and search).
fn draw_section_nav(app: &mut App, text: &Text, p: &mut Painter, w: f32, y: f32, pal: &Pal) {
    let mut cx = 16.0;
    for section in sections(app) {
        let label = section.label();
        let bw = text.width(&label, 13.0) + 36.0;
        if cx + bw > w - 16.0 {
            break;
        }
        let r = Rect::new(cx, y, bw, 34.0);
        let active = section == app.section && app.query.trim().is_empty();
        if active {
            p.shadow(r, 17.0, Point::new(0.0, 2.0), 5.0, CRAB.with_alpha(64));
            p.rounded_rect(r, 17.0, CRAB);
        } else {
            p.rounded_rect(
                r,
                17.0,
                if r.contains(app.hover) {
                    pal.card_sel
                } else {
                    pal.key
                },
            );
            p.border(r, 17.0, 1.0, pal.border);
        }
        text.draw_center(
            p,
            &label,
            r.x() + bw / 2.0,
            y + 21.5,
            13.0,
            if active { Color::WHITE } else { pal.ink },
            active,
        );
        app.hits.push(r, section.id());
        cx += bw + 8.0;
    }
}

/// One app tile in a grid. Registers the hit and visible order.
#[allow(clippy::too_many_arguments)]
fn draw_tile(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    entry: &AppEntry,
    r: Rect,
    pal: &Pal,
    glass: bool,
) {
    let selected = app.selected.as_deref() == Some(entry.id.as_str());
    let hover = r.contains(app.hover);
    if glass {
        p.glass_panel(r, 10.0, if selected { pal.card_sel } else { pal.card }, 7.0);
    } else {
        p.rounded_rect(
            r,
            10.0,
            if selected || hover {
                pal.card_sel
            } else {
                pal.card
            },
        );
    }
    p.border(
        r,
        10.0,
        if selected { 1.8 } else { 1.0 },
        if selected { CRAB } else { pal.border },
    );
    // Icon sits a little low so the pin pill/badge in the
    // top-right corner never covers it.
    let icon_cy = r.y() + r.height() * 0.44;
    draw_app_icon(
        text,
        p,
        entry,
        Point::new(r.x() + r.width() / 2.0, icon_cy),
        if r.height() >= 100.0 { 42.0 } else { 38.0 },
    );
    let name = text.fit(&entry.name, 12.5, r.width() - 12.0);
    let mut name_y = (icon_cy + 40.0).min(r.y() + r.height() - 12.0);
    if !entry.launchable {
        name_y = name_y.min(r.y() + r.height() - 24.0);
    }
    text.draw_center(
        p,
        &name,
        r.x() + r.width() / 2.0,
        name_y,
        12.5,
        pal.ink,
        selected,
    );
    if app.running.contains(&entry.id) {
        draw_running_dot(p, Point::new(r.x() + 12.0, r.y() + 12.0), pal);
    }
    if !entry.launchable {
        text.draw_center(
            p,
            "not launchable",
            r.x() + r.width() / 2.0,
            r.y() + r.height() - 7.0,
            10.0,
            pal.warn,
            false,
        );
    }
    app.hits.push(r, format!("app:{}", entry.id));
    app.visible.push(entry.id.clone());
    // Labelled pill only where the tile is big enough that it
    // cannot cover the icon; smaller tiles get the round badge.
    let labelled = r.width() >= 155.0 && r.height() >= 100.0;
    draw_pin_button(app, text, p, entry, r, pal, labelled);
}

/// Grid of tiles; returns how many were shown (rest are counted
/// in a "+n more" note by the caller).
#[allow(clippy::too_many_arguments)]
fn draw_grid(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    entries: &[AppEntry],
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    cols: usize,
    pal: &Pal,
    glass: bool,
) -> usize {
    let gap = 12.0;
    let tile_w = (w - gap * (cols as f32 - 1.0)) / cols as f32;
    // Large grids get taller, roomier tiles (fewer, bigger
    // targets like a real Start surface); small fixed-height
    // grids (pinned/frequent bands) keep their two rows.
    let target_h = if h > 300.0 { 104.0 } else { 94.0 };
    let rows = ((h + gap) / target_h).floor().max(1.0) as usize;
    let tile_h = ((h - gap * (rows as f32 - 1.0)) / rows as f32).clamp(72.0, 112.0);
    let mut shown = 0;
    for (i, entry) in entries.iter().enumerate() {
        let col = i % cols;
        let row = i / cols;
        if row >= rows {
            break;
        }
        let r = Rect::new(
            x + col as f32 * (tile_w + gap),
            y + row as f32 * (tile_h + gap),
            tile_w,
            tile_h,
        );
        draw_tile(app, text, p, entry, r, pal, glass);
        shown += 1;
    }
    shown
}

/// Compact list row (icon, name, description).
#[allow(clippy::too_many_arguments)]
fn draw_row(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    entry: &AppEntry,
    r: Rect,
    pal: &Pal,
    show_desc: bool,
) {
    let selected = app.selected.as_deref() == Some(entry.id.as_str());
    chrome::list_row(p, r, pal, r.contains(app.hover), selected);
    draw_app_icon(
        text,
        p,
        entry,
        Point::new(r.x() + 24.0, r.y() + r.height() / 2.0),
        32.0,
    );
    // Reserve room for the pin pill/button so text never slides
    // underneath it.
    let pin_reserve = if app.registry.is_pinned(&entry.id) {
        pinned_pill_w(text) + 20.0
    } else {
        44.0
    };
    let text_w = (r.width() - 48.0 - pin_reserve).max(40.0);
    text.draw_bold(
        p,
        &text.fit(&entry.name, 13.5, text_w),
        r.x() + 48.0,
        r.y()
            + if show_desc {
                20.0
            } else {
                r.height() / 2.0 + 5.0
            },
        13.5,
        pal.ink,
    );
    if show_desc {
        text.draw(
            p,
            &text.fit(&entry.description, 11.5, text_w),
            r.x() + 48.0,
            r.y() + 38.0,
            11.5,
            pal.muted,
        );
    }
    if app.running.contains(&entry.id) {
        draw_running_dot(
            p,
            Point::new(r.x() + 38.0, r.y() + r.height() / 2.0 + 13.0),
            pal,
        );
    }
    app.hits.push(r, format!("app:{}", entry.id));
    app.visible.push(entry.id.clone());
    // Anchor so the pill/button sits vertically centred in the row.
    let anchor = Rect::new(
        r.x(),
        r.y() + (r.height() - 24.0) / 2.0 - 7.0,
        r.width(),
        r.height(),
    );
    draw_pin_button(app, text, p, entry, anchor, pal, true);
}

fn more_note(text: &Text, p: &mut Painter, shown: usize, total: usize, x: f32, y: f32, pal: &Pal) {
    if total > shown {
        text.draw(
            p,
            &format!(
                "+{} more - search or pick a category to narrow down",
                total - shown
            ),
            x,
            y,
            12.0,
            pal.faint,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_filtered(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    pal: &Pal,
    glass: bool,
) {
    // Linux style keeps its category sidebar while filtering.
    let (gx, gw) = if app.style == StartStyle::Linux {
        draw_linux_sidebar(app, text, p, x, y, 216.0, h, pal, glass);
        (x + 232.0, w - 232.0)
    } else {
        (x, w)
    };
    let entries = app.section_entries();
    // Keep the selection inside the filtered set so Enter and
    // the detail strip always act on a visible result.
    if !entries.is_empty() && !entries.iter().any(|e| Some(&e.id) == app.selected.as_ref()) {
        app.selected = Some(entries[0].id.clone());
    }
    let panel = Rect::new(gx - 8.0, y, gw + 16.0, h);
    chrome::card(p, panel, pal, glass);
    let title = if app.query.trim().is_empty() {
        format!("{} ({})", app.section.label(), entries.len())
    } else {
        format!("Results for \"{}\" ({})", app.query.trim(), entries.len())
    };
    chrome::heading(text, p, &title, gx + 8.0, y + 26.0, pal);
    if entries.is_empty() {
        let msg = if app.query.trim().is_empty() {
            "Nothing here yet. Launch an app and it will appear in Recent and Frequent."
        } else {
            "No apps match. Try a shorter search or another category."
        };
        text.draw(p, msg, gx + 8.0, y + 60.0, 13.5, pal.muted);
        return;
    }
    // Column count from a target tile width so long names
    // ("Lock Screen (Preview)") fit instead of truncating.
    let cols = ((gw / 172.0).floor() as usize).clamp(4, 7);
    let shown = draw_grid(
        app,
        text,
        p,
        &entries,
        gx + 8.0,
        y + 42.0,
        gw - 16.0,
        h - 72.0,
        cols,
        pal,
        glass,
    );
    more_note(text, p, shown, entries.len(), gx + 8.0, y + h - 12.0, pal);
}

#[allow(clippy::too_many_arguments)]
fn draw_windows_home(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    pal: &Pal,
    glass: bool,
) {
    let left_w = w * 0.60;
    let panel = Rect::new(x, y, left_w, h);
    chrome::card(p, panel, pal, glass);
    chrome::heading(text, p, "Pinned", x + 18.0, y + 28.0, pal);
    text.draw_right(
        p,
        "All apps >",
        x + left_w - 18.0,
        y + 28.0,
        12.5,
        pal.muted,
        false,
    );
    let pinned: Vec<AppEntry> = app.registry.pinned_apps().into_iter().cloned().collect();
    let grid_h = 84.0 * 2.0 + 10.0;
    let shown = draw_grid(
        app,
        text,
        p,
        &pinned,
        x + 18.0,
        y + 42.0,
        left_w - 36.0,
        grid_h,
        6,
        pal,
        glass,
    );
    more_note(
        text,
        p,
        shown,
        pinned.len(),
        x + 18.0,
        y + 42.0 + grid_h + 16.0,
        pal,
    );

    let rec_y = y + 42.0 + grid_h + 34.0;
    chrome::heading(text, p, "Recommended", x + 18.0, rec_y, pal);
    text.draw_right(
        p,
        "By frecency (recent + frequent)",
        x + left_w - 18.0,
        rec_y,
        12.0,
        pal.faint,
        false,
    );
    // Recommended is frecency-ranked (frequency x recency decay),
    // excluding pinned apps; falls back to plain recency when the
    // user has only ever launched pinned apps.
    let now = if app.demo { DEMO_NOW_UNIX } else { now_unix() };
    let mut recent: Vec<AppEntry> = app
        .registry
        .suggested(4, now)
        .into_iter()
        .cloned()
        .collect();
    if recent.is_empty() {
        recent = app.registry.recent(4).into_iter().cloned().collect();
    }
    if recent.is_empty() {
        text.draw(
            p,
            "Apps you launch will be recommended here.",
            x + 18.0,
            rec_y + 30.0,
            13.0,
            pal.muted,
        );
    }
    let mut rows_bottom = rec_y + 12.0;
    for (i, entry) in recent.iter().enumerate() {
        let r = Rect::new(
            x + 12.0,
            rec_y + 12.0 + i as f32 * 48.0,
            left_w - 24.0,
            46.0,
        );
        if r.y() + 46.0 > y + h - 6.0 {
            break;
        }
        draw_row(app, text, p, entry, r, pal, true);
        rows_bottom = r.y() + 48.0;
    }
    // Fill the rest of the panel with discovered (non-suite)
    // apps instead of leaving it blank when few apps qualify
    // as Recommended. Labelled for what they are.
    let discovered: Vec<AppEntry> = app
        .registry
        .all_sorted()
        .into_iter()
        .filter(|a| a.source != AppSource::Suite)
        .cloned()
        .collect();
    let disc_y = rows_bottom + 14.0;
    if !discovered.is_empty() && disc_y + 60.0 <= y + h - 6.0 {
        chrome::heading(text, p, "Discovered apps", x + 18.0, disc_y, pal);
        text.draw_right(
            p,
            &app.discovered_note.clone(),
            x + left_w - 18.0,
            disc_y,
            12.0,
            pal.faint,
            false,
        );
        for (i, entry) in discovered.iter().enumerate() {
            let r = Rect::new(
                x + 12.0,
                disc_y + 12.0 + i as f32 * 48.0,
                left_w - 24.0,
                46.0,
            );
            if r.y() + 46.0 > y + h - 2.0 {
                break;
            }
            draw_row(app, text, p, entry, r, pal, true);
        }
    }

    // All apps alphabetical list.
    let rx = x + left_w + 16.0;
    let rw = x + w - rx;
    let rpanel = Rect::new(rx, y, rw, h);
    chrome::card(p, rpanel, pal, glass);
    chrome::heading(text, p, "All apps", rx + 18.0, y + 28.0, pal);
    let all: Vec<AppEntry> = app.registry.all_sorted().into_iter().cloned().collect();
    let row_h = 35.0;
    let max_rows = ((h - 96.0) / row_h).floor().max(1.0) as usize;
    for (i, entry) in all.iter().take(max_rows).enumerate() {
        let r = Rect::new(
            rx + 10.0,
            y + 42.0 + i as f32 * row_h,
            rw - 20.0,
            row_h - 2.0,
        );
        draw_row(app, text, p, entry, r, pal, false);
    }
    // Note sits directly under the list, not pinned to the
    // panel bottom with a blank gap between.
    more_note(
        text,
        p,
        max_rows.min(all.len()),
        all.len(),
        rx + 18.0,
        (y + 42.0 + max_rows.min(all.len()) as f32 * row_h + 18.0).min(y + h - 14.0),
        pal,
    );
}

#[allow(clippy::too_many_arguments)]
fn draw_linux_sidebar(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    pal: &Pal,
    glass: bool,
) {
    let panel = Rect::new(x, y, w, h);
    if glass {
        p.glass_panel(panel, 10.0, pal.sidebar, 7.0);
        p.border(panel, 10.0, 1.0, pal.border);
    } else {
        p.rounded_rect(panel, 10.0, pal.sidebar);
    }
    let ink = pal.on_chrome;
    let muted = pal.on_chrome_muted;
    let mut cy = y + 14.0;
    let counts: Vec<(Section, usize)> = {
        let mut v = vec![
            (Section::Home, app.registry.apps.len()),
            (Section::Pinned, app.registry.pinned_apps().len()),
            (Section::Recent, app.registry.recent(48).len()),
            (Section::Frequent, app.registry.frequent(48).len()),
        ];
        for (cat, n) in app.registry.categories_present() {
            v.push((Section::Cat(cat), n));
        }
        v
    };
    for (i, (section, count)) in counts.iter().enumerate() {
        if i == 4 {
            cy += 8.0;
            p.fill_rect(
                Rect::new(x + 14.0, cy, w - 28.0, 1.0),
                Color::WHITE.with_alpha(45),
            );
            cy += 10.0;
            text.draw(p, "CATEGORIES", x + 16.0, cy + 12.0, 10.5, muted);
            cy += 22.0;
        }
        let r = Rect::new(x + 8.0, cy, w - 16.0, 34.0);
        if r.y() + 34.0 > y + h - 6.0 {
            break;
        }
        let active = *section == app.section && app.query.trim().is_empty();
        if active {
            p.rounded_rect(r, 9.0, CRAB);
        } else if r.contains(app.hover) {
            p.rounded_rect(r, 9.0, Color::WHITE.with_alpha(24));
        }
        text.draw_bold(
            p,
            &section.label(),
            r.x() + 14.0,
            cy + 22.0,
            13.5,
            if active { Color::WHITE } else { ink },
        );
        text.draw_right(
            p,
            &count.to_string(),
            r.x() + r.width() - 14.0,
            cy + 22.0,
            12.0,
            if active {
                Color::WHITE.with_alpha(210)
            } else {
                muted
            },
            false,
        );
        app.hits.push(r, section.id());
        cy += 38.0;
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_linux_home(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    pal: &Pal,
    glass: bool,
) {
    draw_linux_sidebar(app, text, p, x, y, 216.0, h, pal, glass);
    let gx = x + 232.0;
    let gw = w - 232.0;
    chrome::heading(text, p, "All apps", gx, y + 20.0, pal);
    text.draw_right(
        p,
        "Orange Pinned pill = pinned to Start \u{b7} green dot = running",
        x + w,
        y + 20.0,
        12.0,
        pal.faint,
        false,
    );
    let all: Vec<AppEntry> = app.registry.all_sorted().into_iter().cloned().collect();
    let shown = draw_grid(
        app,
        text,
        p,
        &all,
        gx,
        y + 36.0,
        gw,
        h - 62.0,
        6,
        pal,
        glass,
    );
    more_note(text, p, shown, all.len(), gx, y + h - 4.0, pal);
}

#[allow(clippy::too_many_arguments)]
fn draw_crabby_home(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    pal: &Pal,
    glass: bool,
) {
    // Hero band: big crab mark, suite counts.
    let hero = Rect::new(x, y, w, 84.0);
    p.rounded_rect_gradient(hero, 12.0, chrome::hex(0x1d3d63), chrome::hex(0x10243e));
    p.border(hero, 12.0, 1.0, CRAB.with_alpha(160));
    chrome::crab_mark(p, Point::new(x + 58.0, y + 44.0), 30.0, CRAB);
    text.draw_bold(p, "Crabby Start", x + 112.0, y + 40.0, 24.0, Color::WHITE);
    let suite_n = app
        .registry
        .apps
        .iter()
        .filter(|a| a.source == AppSource::Suite)
        .count();
    let sub = format!(
        "{suite_n} Crabby suite apps · {} total in the registry · {}",
        app.registry.apps.len(),
        app.discovered_note
    );
    text.draw(
        p,
        &sub,
        x + 112.0,
        y + 64.0,
        13.0,
        Color::WHITE.with_alpha(190),
    );
    text.draw_right(
        p,
        "Pure Rust · own engine · no shell launches",
        x + w - 20.0,
        y + 64.0,
        12.0,
        Color::WHITE.with_alpha(150),
        false,
    );

    let py = y + 100.0;
    chrome::heading(text, p, "Pinned", x, py + 16.0, pal);
    let pinned: Vec<AppEntry> = app.registry.pinned_apps().into_iter().cloned().collect();
    let grid_h = 196.0;
    let shown = draw_grid(
        app,
        text,
        p,
        &pinned,
        x,
        py + 28.0,
        w,
        grid_h,
        8,
        pal,
        glass,
    );
    more_note(
        text,
        p,
        shown,
        pinned.len(),
        x,
        py + 28.0 + grid_h + 16.0,
        pal,
    );

    let fy = py + 28.0 + grid_h + 30.0;
    if fy + 100.0 <= y + h {
        chrome::heading(text, p, "Frequent", x, fy + 16.0, pal);
        let frequent: Vec<AppEntry> = app.registry.frequent(8).into_iter().cloned().collect();
        if frequent.is_empty() {
            text.draw(
                p,
                "Apps you launch often will gather here.",
                x,
                fy + 46.0,
                13.0,
                pal.muted,
            );
        } else {
            draw_grid(
                app,
                text,
                p,
                &frequent,
                x,
                fy + 28.0,
                w,
                96.0,
                8,
                pal,
                glass,
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_closed(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    pal: &Pal,
    glass: bool,
) {
    let panel = Rect::new(x, y, w, h);
    chrome::card(p, panel, pal, glass);
    chrome::crab_mark(p, Point::new(x + w / 2.0, y + h / 2.0 - 56.0), 44.0, CRAB);
    text.draw_center(
        p,
        "Start menu closed",
        x + w / 2.0,
        y + h / 2.0 + 28.0,
        20.0,
        pal.ink,
        true,
    );
    text.draw_center(
        p,
        &format!(
            "Press the {} Start button on the taskbar below to reopen it.",
            app.style.label()
        ),
        x + w / 2.0,
        y + h / 2.0 + 54.0,
        13.5,
        pal.muted,
        false,
    );
}

fn draw_detail(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    w: f32,
    h: f32,
    pal: &Pal,
    glass: bool,
) {
    let y = h - chrome::status_h() - TASKBAR_H - DETAIL_H - 8.0;
    let panel = Rect::new(16.0, y, w - 32.0, DETAIL_H);
    chrome::card(p, panel, pal, glass);
    let Some(entry) = app
        .selected
        .as_ref()
        .and_then(|id| app.registry.get(id).cloned())
    else {
        text.draw(
            p,
            "Select an app to see its details.",
            34.0,
            y + 40.0,
            14.0,
            pal.muted,
        );
        return;
    };
    draw_app_icon(text, p, &entry, Point::new(48.0, y + DETAIL_H / 2.0), 44.0);
    // Buttons are sized from their labels with roomy padding so
    // they never truncate, whatever the density sliders say.
    // The button just says "Launch": demo honesty lives in the
    // DEMO DATA pill, the status bar, and the dry-run note on
    // the command line below.
    let pinned = app.registry.is_pinned(&entry.id);
    let pin_label = if pinned { "Unpin" } else { "Pin to Start" };
    let launch_w = text.width("Launch", 13.5) + 68.0;
    let pin_w = text.width(pin_label, 13.0) + 60.0;
    let launch_r = Rect::new(w - 32.0 - launch_w, y + 13.0, launch_w, 40.0);
    let pin_r = Rect::new(launch_r.x() - 12.0 - pin_w, y + 13.0, pin_w, 40.0);
    let cmd = if entry.argv.is_empty() {
        "no launch target".to_string()
    } else if app.demo {
        format!("{} \u{b7} dry run", entry.command_line())
    } else {
        entry.command_line()
    };
    let cmd_w = text.width(&cmd, 12.0).min(260.0);
    let tx = 84.0;
    let text_w = (pin_r.x() - 20.0 - cmd_w - 20.0 - tx).max(120.0);
    let title = format!(
        "{}  ·  {}  ·  {}",
        entry.name,
        entry.category.label(),
        entry.source.label()
    );
    text.draw_bold(
        p,
        &text.fit(&title, 15.0, text_w),
        tx,
        y + 27.0,
        15.0,
        pal.ink,
    );
    let detail = if entry.note.is_empty() {
        entry.description.clone()
    } else {
        format!(
            "{}. {}",
            entry.description.trim_end_matches('.'),
            entry.note
        )
    };
    text.draw(
        p,
        &text.fit(&detail, 12.5, text_w),
        tx,
        y + 47.0,
        12.5,
        pal.muted,
    );
    text.draw_right(
        p,
        &text.fit(&cmd, 12.0, cmd_w),
        pin_r.x() - 20.0,
        y + 40.0,
        12.0,
        pal.faint,
        false,
    );
    chrome::button(
        text,
        p,
        pin_r,
        pin_label,
        Btn::Normal,
        pal,
        pin_r.contains(app.hover),
        13.0,
    );
    app.hits.push(pin_r, "pin-toggle");
    chrome::button(
        text,
        p,
        launch_r,
        "Launch",
        if entry.launchable {
            Btn::Accent
        } else {
            Btn::Disabled
        },
        pal,
        launch_r.contains(app.hover),
        13.5,
    );
    app.hits.push(launch_r, "launch");
}

/// The Start button glyph for a style: Windows four panes,
/// Linux app grid, Crabby crab mark.
fn draw_start_glyph(p: &mut Painter, style: StartStyle, c: Point, s: f32, color: Color) {
    match style {
        StartStyle::Windows => {
            let cell = s * 0.82;
            let gap = s * 0.22;
            for row in 0..2 {
                for col in 0..2 {
                    p.rounded_rect(
                        Rect::new(
                            c.x - cell - gap / 2.0 + col as f32 * (cell + gap),
                            c.y - cell - gap / 2.0 + row as f32 * (cell + gap),
                            cell,
                            cell,
                        ),
                        1.5,
                        color,
                    );
                }
            }
        }
        StartStyle::Linux => {
            for row in 0..3 {
                for col in 0..3 {
                    p.circle(
                        Point::new(
                            c.x + (col as f32 - 1.0) * s * 0.72,
                            c.y + (row as f32 - 1.0) * s * 0.72,
                        ),
                        s * 0.26,
                        color,
                    );
                }
            }
        }
        StartStyle::Crabby => chrome::crab_mark(p, c, s * 0.95, color),
    }
}

fn draw_taskbar(app: &mut App, text: &Text, p: &mut Painter, w: f32, h: f32, pal: &Pal) {
    let y = h - chrome::status_h() - TASKBAR_H;
    p.fill_rect(
        Rect::new(0.0, y, w, TASKBAR_H),
        if app.kind == ThemeKind::Glass {
            chrome::hex(0x10243e)
        } else {
            pal.chrome
        },
    );
    p.fill_rect(Rect::new(0.0, y, w, 2.0), CRAB);
    // Start button: glyph follows the chosen style.
    let start = Rect::new(12.0, y + 7.0, 132.0, TASKBAR_H - 14.0);
    p.rounded_rect(
        start,
        9.0,
        if app.menu_open {
            CRAB
        } else if start.contains(app.hover) {
            Color::WHITE.with_alpha(36)
        } else {
            Color::WHITE.with_alpha(20)
        },
    );
    draw_start_glyph(
        p,
        app.style,
        Point::new(start.x() + 26.0, y + TASKBAR_H / 2.0),
        10.0,
        Color::WHITE,
    );
    text.draw_bold(
        p,
        "Start",
        start.x() + 48.0,
        y + TASKBAR_H / 2.0 + 6.0,
        15.0,
        Color::WHITE,
    );
    app.hits.push(start, "start-toggle");
    // Pinned mini-icons, as on a real taskbar.
    let pinned: Vec<AppEntry> = app.registry.pinned_apps().into_iter().cloned().collect();
    let mut cx = start.x() + start.width() + 22.0;
    for entry in pinned.iter().take(10) {
        let r = Rect::new(cx, y + 8.0, 38.0, TASKBAR_H - 16.0);
        if r.contains(app.hover) {
            p.rounded_rect(r, 8.0, Color::WHITE.with_alpha(30));
        }
        draw_app_icon(
            text,
            p,
            entry,
            Point::new(cx + 19.0, y + TASKBAR_H / 2.0),
            30.0,
        );
        app.hits.push(r, format!("app:{}", entry.id));
        cx += 44.0;
    }
    let right = if app.demo {
        "Taskbar preview · Tue 5:05 PM".to_string()
    } else {
        "Taskbar preview".to_string()
    };
    text.draw_right(
        p,
        &right,
        w - 16.0,
        y + TASKBAR_H / 2.0 + 5.0,
        12.5,
        Color::WHITE.with_alpha(180),
        false,
    );
}

// ---------- args + main ----------

struct Args {
    theme: Option<ThemeKind>,
    style: Option<StartStyle>,
    render: Option<String>,
    demo: bool,
    help: bool,
    store: Option<PathBuf>,
    query: Option<String>,
    section: Option<Section>,
    closed: bool,
}

fn parse_args(args: Vec<String>) -> Result<Args, String> {
    let mut a = Args {
        theme: None,
        style: None,
        render: None,
        demo: false,
        help: false,
        store: None,
        query: None,
        section: None,
        closed: false,
    };
    let mut count = 0usize;
    let mut it = args.into_iter().peekable();
    fn flag(inline: &Option<String>, name: &str) -> Result<(), String> {
        match inline {
            Some(v) => Err(format!("{name} takes no value, got {v:?}")),
            None => Ok(()),
        }
    }
    fn dup(seen: bool, name: &str) -> Result<(), String> {
        if seen {
            Err(format!("{name} given more than once"))
        } else {
            Ok(())
        }
    }
    while let Some(arg) = it.next() {
        count += 1;
        let (key, inline) = match arg.split_once('=') {
            Some((k, v)) => (k.to_string(), Some(v.to_string())),
            None => (arg.clone(), None),
        };
        let value = |it: &mut std::iter::Peekable<std::vec::IntoIter<String>>,
                     name: &str|
         -> Result<String, String> {
            let v = match &inline {
                Some(v) => v.clone(),
                None => match it.peek() {
                    Some(n) if !n.starts_with('-') || n.as_str() == "-" => it.next().unwrap(),
                    _ => return Err(format!("{name} needs a value")),
                },
            };
            if v.is_empty() {
                return Err(format!("{name} needs a non-empty value"));
            }
            Ok(v)
        };
        match key.as_str() {
            "--help" | "-h" => {
                flag(&inline, "--help")?;
                dup(a.help, "--help")?;
                a.help = true;
            }
            "--demo" => {
                flag(&inline, "--demo")?;
                dup(a.demo, "--demo")?;
                a.demo = true;
            }
            "--closed" => {
                flag(&inline, "--closed")?;
                dup(a.closed, "--closed")?;
                a.closed = true;
            }
            "--theme" => {
                dup(a.theme.is_some(), "--theme")?;
                let v = value(&mut it, "--theme")?;
                a.theme = Some(
                    chrome::theme_from_str(&v)
                        .ok_or_else(|| format!("unknown theme {v:?} (light|dark|glass)"))?,
                );
            }
            "--style" => {
                dup(a.style.is_some(), "--style")?;
                let v = value(&mut it, "--style")?;
                a.style = Some(
                    StartStyle::from_slug(&v)
                        .ok_or_else(|| format!("unknown style {v:?} (windows|linux|crabby)"))?,
                );
            }
            "--render" => {
                dup(a.render.is_some(), "--render")?;
                let v = value(&mut it, "--render")?;
                if v.chars().any(char::is_control) {
                    return Err(format!("invalid --render {v:?} (control characters)"));
                }
                a.render = Some(v);
            }
            "--store" => {
                dup(a.store.is_some(), "--store")?;
                let v = value(&mut it, "--store")?;
                if v.chars().any(char::is_control) {
                    return Err(format!("invalid --store {v:?} (control characters)"));
                }
                a.store = Some(PathBuf::from(v));
            }
            "--query" => {
                dup(a.query.is_some(), "--query")?;
                let v = value(&mut it, "--query")?;
                if v.chars().count() > 256
                    || v.chars().any(|c| {
                        c.is_control()
                            || matches!(c, '\u{061c}' | '\u{200e}'..='\u{200f}'
                                | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
                                | '\u{feff}')
                    })
                {
                    return Err("--query must be at most 256 characters with no control or \
                         bidi/format-spoof characters"
                        .into());
                }
                a.query = Some(v);
            }
            "--section" => {
                dup(a.section.is_some(), "--section")?;
                let v = value(&mut it, "--section")?;
                // Exact tokens / exact Category labels only
                // (proof172): lowercasing made documented
                // CATEGORY labels unreachable and case-folded
                // the built-in sections.
                a.section = Some(match v.as_str() {
                    "home" => Section::Home,
                    "pinned" => Section::Pinned,
                    "recent" => Section::Recent,
                    "frequent" => Section::Frequent,
                    _ => Category::from_label(&v)
                        .map(Section::Cat)
                        .ok_or_else(|| format!("unknown section {v:?}"))?,
                });
            }
            other => return Err(format!("unknown argument {other:?} (try --help)")),
        }
    }
    if a.help && count > 1 {
        return Err("--help cannot be combined with other arguments".into());
    }
    Ok(a)
}

fn check_render_destination(path: &std::path::Path) -> Result<(), String> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        #[cfg(unix)]
        let hardlinked = {
            use std::os::unix::fs::MetadataExt;
            meta.nlink() > 1
        };
        #[cfg(not(unix))]
        let hardlinked = false;
        if meta.file_type().is_symlink() || !meta.is_file() || hardlinked {
            return Err(format!(
                "refusing symlinked/non-regular render destination {}",
                path.display()
            ));
        }
    }
    let mut cur = path.parent();
    while let Some(dir) = cur {
        if dir.as_os_str().is_empty() {
            break;
        }
        match std::fs::symlink_metadata(dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    let canonical = std::fs::canonicalize(dir).unwrap_or_default();
                    let exempt = matches!(dir.to_str(), Some("/tmp" | "/var" | "/etc"))
                        && canonical
                            .to_str()
                            .map(|c| c.starts_with("/private/"))
                            .unwrap_or(false);
                    if !exempt {
                        return Err(format!(
                            "refusing symlinked render parent {}",
                            dir.display()
                        ));
                    }
                } else if !meta.is_dir() {
                    return Err(format!(
                        "render parent is not a directory: {}",
                        dir.display()
                    ));
                }
            }
            Err(_) => break,
        }
        cur = dir.parent();
    }
    Ok(())
}

fn write_render_png(path: &str, png: &[u8]) -> Result<(), String> {
    let dest = std::path::Path::new(path);
    check_render_destination(dest)?;
    if let Some(parent) = dest.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| format!("create render parent: {e}"))?;
            check_render_destination(dest)?;
        }
    }
    std::fs::write(dest, png).map_err(|e| format!("write screenshot png: {e}"))
}

fn utf8_args<I: Iterator<Item = std::ffi::OsString>>(args: I) -> Result<Vec<String>, String> {
    args.map(|a| {
        a.into_string()
            .map_err(|_| "argument is not valid UTF-8".to_string())
    })
    .collect()
}

const HELP: &str = "\
Crabby Launcher — suite registry and customizable Start menu

Usage: crabby-launcher [--theme light|dark|glass]
                       [--style windows|linux|crabby] [--demo]
                       [--store PATH] [--query TEXT]
                       [--section home|pinned|recent|frequent|CATEGORY]
                       [--closed] [--render out.png]

  --theme <name>   Start in Light, Dark or Glass (default: light;
                   env CRABBY_LAUNCHER_THEME works too)
  --style <name>   Start style (default: host convention, Windows
                   on Windows, Linux elsewhere; Crabby is opt-in;
                   env CRABBY_LAUNCHER_STYLE works too)
  --demo           Seeded demo registry (labelled); launches are
                   dry runs that show the exact argv
  --store <path>   Persist style, pins, pin groups and usage
                   to this file (env CRABBY_LAUNCHER_STORE
                   too; default: Crabby config directory)
  --query <text>   Start with this search text
  --section <name> Start on this section
  --closed         Start with the menu closed (taskbar only)
  --render <path>  Render one frame headlessly to a PNG and exit
                   (demo state; env CRABBY_LAUNCHER_RENDER too)
  --help           This text

Keys: type to search, Enter launches the selection, arrows move,
Esc clears the search, F1/F2/F3 switch the Start style.

Pin/unpin: click the pin on any tile or row (or in the detail
bar). A green dot marks running apps: probed from live
processes at startup on Linux, plus apps launched from this
session (on Windows/macOS the dot is session-launched only).

Honest limits: binary .lnk shortcuts are parsed for their
target, but only plain local programs launch from here (other
targets show why not); URL shortcuts open through the OS handler.
";

fn main() {
    platform::enable_dpi_awareness();
    let argv = match utf8_args(std::env::args_os().skip(1)) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("crabby-launcher: {e}");
            std::process::exit(2);
        }
    };
    let args = match parse_args(argv) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("crabby-launcher: {e}");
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
            std::env::var("CRABBY_LAUNCHER_THEME")
                .ok()
                .and_then(|v| chrome::theme_from_str(&v))
        })
        .unwrap_or(ThemeKind::Light);
    let style = args
        .style
        .or_else(|| {
            std::env::var("CRABBY_LAUNCHER_STYLE")
                .ok()
                .and_then(|v| StartStyle::from_slug(&v))
        })
        .unwrap_or_else(StartStyle::host_default);
    let render = args.render.clone().or_else(|| {
        std::env::var("CRABBY_LAUNCHER_RENDER")
            .ok()
            .filter(|v| !v.is_empty() && !v.chars().any(char::is_control))
    });
    let demo = args.demo || render.is_some();
    let store = if demo {
        None
    } else {
        args.store
            .clone()
            .or_else(|| {
                std::env::var_os("CRABBY_LAUNCHER_STORE")
                    .map(PathBuf::from)
                    .filter(|p| !p.as_os_str().is_empty())
            })
            .or_else(default_store_path)
    };
    let mut app = App::new(kind, style, demo, store);
    if let Some(q) = &args.query {
        app.query = q.clone();
    }
    if let Some(section) = args.section {
        app.section = section;
    }
    if args.closed {
        app.menu_open = false;
    }
    let text = Text::load();

    if let Some(path) = render {
        let (w, h) = (1280u32, 820u32);
        let mut fb = Framebuffer::new(w, h);
        draw(&mut app, &text, &mut fb, w as f32, h as f32, 1.0);
        let png = encode_png_argb(fb.pixels(), w, h);
        if let Err(e) = write_render_png(&path, &png) {
            eprintln!("crabby-launcher: {e}");
            std::process::exit(2);
        }
        println!("rendered {path} ({w}x{h})");
        return;
    }

    let config = WindowConfig {
        title: "Crabby Launcher".into(),
        width: 1180,
        height: 780,
    };
    let mut window = match create_window(&config) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("crabby-launcher: {e}");
            std::process::exit(1);
        }
    };
    let (mut w, mut h) = window.size();
    let mut dirty = true;
    loop {
        match window.next_event(Duration::from_millis(250)) {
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
            Some(Event::Text(s)) => {
                for c in s.chars() {
                    if !c.is_control() && app.query.len() < 64 {
                        app.query.push(c);
                        app.menu_open = true;
                    }
                }
                dirty = true;
            }
            Some(Event::Key {
                key, pressed: true, ..
            }) => {
                match key {
                    PKey::Backspace => {
                        app.query.pop();
                    }
                    PKey::Enter => app.launch_selected(),
                    PKey::Escape => {
                        if !app.query.is_empty() {
                            app.query.clear();
                        } else {
                            app.menu_open = false;
                        }
                    }
                    PKey::Left | PKey::Up => app.move_selection(-1),
                    PKey::Right | PKey::Down => app.move_selection(1),
                    PKey::F(1) => app.activate("style:windows"),
                    PKey::F(2) => app.activate("style:linux"),
                    PKey::F(3) => app.activate("style:crabby"),
                    PKey::Tab => {
                        let all = sections(&app);
                        let cur = all.iter().position(|s| *s == app.section).unwrap_or(0);
                        app.section = all[(cur + 1) % all.len()];
                        app.menu_open = true;
                    }
                    _ => {}
                }
                dirty = true;
            }
            _ => {}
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

#[cfg(test)]
mod args_tests {
    use super::{parse_args, utf8_args, write_render_png};

    #[test]
    fn strict_args_utf8_render_guard() {
        let p = |v: &[&str]| parse_args(v.iter().map(|s| s.to_string()).collect());
        assert!(p(&["--demo", "--query", "clock"]).is_ok());
        assert!(p(&["--query", "bad\nquery"]).is_err());
        assert!(p(&["--query", &"x".repeat(257)]).is_err());
        assert!(p(&["--query=-clock"]).is_ok());
        for bad in [
            vec!["--demo", "--demo"],
            vec!["--closed=x"],
            vec!["--store", "a", "--store", "b"],
            vec!["--render", "--demo"],
            vec!["--render="],
            vec!["--help", "--demo"],
            vec!["--bogus"],
        ] {
            assert!(p(&bad).is_err(), "{bad:?}");
        }
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            assert!(utf8_args([std::ffi::OsString::from_vec(vec![0xff])].into_iter()).is_err());
            let base =
                std::env::temp_dir().join(format!("crabby-launcher-render-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&base);
            std::fs::create_dir_all(base.join("real")).unwrap();
            std::fs::write(base.join("real/victim.png"), b"keep").unwrap();
            std::os::unix::fs::symlink(base.join("real/victim.png"), base.join("link.png"))
                .unwrap();
            std::os::unix::fs::symlink(base.join("real"), base.join("linkdir")).unwrap();
            assert!(write_render_png(base.join("link.png").to_str().unwrap(), b"x").is_err());
            assert!(
                write_render_png(base.join("linkdir/new.png").to_str().unwrap(), b"x").is_err()
            );
            // A hard link to another file is not a safe render
            // destination either: writing would truncate it.
            std::fs::hard_link(base.join("real/victim.png"), base.join("hard.png")).unwrap();
            assert!(write_render_png(base.join("hard.png").to_str().unwrap(), b"x").is_err());
            assert_eq!(
                std::fs::read(base.join("real/victim.png")).unwrap(),
                b"keep"
            );
            let _ = std::fs::remove_dir_all(&base);
        }
    }

    #[test]
    fn proof172_section_exact_and_query_no_bidi_spoof() {
        let p = |v: &[&str]| parse_args(v.iter().map(|s| s.to_string()).collect());
        for ok in [
            "home",
            "pinned",
            "recent",
            "frequent",
            "Productivity",
            "Internet",
        ] {
            assert!(p(&["--section", ok]).is_ok(), "{ok}");
        }
        for bad in [
            "HOME",
            "Home",
            "productivity",
            "PRODUCTIVITY",
            " home",
            "home ",
        ] {
            assert!(p(&["--section", bad]).is_err(), "{bad:?}");
        }
        for bad in [
            "a\u{202e}b",
            "a\u{2066}b",
            "a\u{200f}b",
            "a\u{feff}b",
            "a\u{2028}b",
        ] {
            assert!(p(&["--query", bad]).is_err(), "query {bad:?}");
        }
        assert!(p(&["--query", "clock"]).is_ok());
        assert!(p(&["--render", "out\n.png"]).is_err());
        assert!(p(&["--store", "a\tb"]).is_err());
    }
}
