//! Crabby Device Manager — standalone app on the Crabby UI engine
//! (own platform/render/text/theme crates, no frameworks, no new
//! dependencies). Category sidebar, searchable device list, properties
//! pane, and confirmation-gated Enable / Disable / Uninstall actions
//! backed by the semantic agent API in the library crate.
//!
//!   crabby-devmgr [--theme light|dark|glass]
//!   crabby-devmgr --render out.png   (headless screenshot)
//!   crabby-devmgr --once [--json] [--search q] [--category name]
//! Env equivalents: CRABBY_DEVMGR_THEME, CRABBY_DEVMGR_RENDER.

use std::cell::RefCell;
use std::collections::HashMap;
use std::time::Duration;

use crabby_devmgr::*;
use crabby_suite_ui::chrome as suite;
use crabby_text::{AlphaBitmap, Font};
use foundation::{Color, Point, Rect};
use platform::{create_window, Event, Key, MouseButton, WindowConfig};
use render::{Framebuffer, Painter};
use ui::{Theme, ThemeKind};

const BRAND: Color = Color::rgb(0xf0, 0x64, 0x23);
/// Density-scaled (was const 54.0 at 100%).
fn row_h() -> f32 {
    54.0 / 40.0 * crabby_suite_ui::density_metrics().row_h
}
/// Density-scaled (was const 38.0 at 100%).
fn cat_row_h() -> f32 {
    38.0 / 40.0 * crabby_suite_ui::density_metrics().row_h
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
    /// Greedy word wrap into at most `max_lines` fitted lines.
    fn wrap(&self, s: &str, size: f32, max: f32, max_lines: usize) -> Vec<String> {
        let mut lines: Vec<String> = Vec::new();
        let mut cur = String::new();
        for word in s.split_whitespace() {
            let cand = if cur.is_empty() {
                word.to_string()
            } else {
                format!("{cur} {word}")
            };
            if self.width(&cand, size) <= max || cur.is_empty() {
                cur = cand;
            } else {
                lines.push(cur);
                cur = word.to_string();
                if lines.len() == max_lines {
                    break;
                }
            }
        }
        if lines.len() < max_lines && !cur.is_empty() {
            lines.push(cur);
        }
        lines.into_iter().map(|l| self.fit(&l, size, max)).collect()
    }
}

// ---------- app state ----------
struct App {
    theme: Theme,
    mgr: DeviceManager,
    category: Option<Category>,
    query: String,
    selected: Option<String>,
    scroll: usize,
    hover: Point,
    status: String,
    confirm: Option<(String, Action)>,
    permission: Permission,
    locale: Locale,
    problems_only: bool,
}

fn local_permission() -> Permission {
    // Root on Linux may uninstall; everyone else is an operator and the
    // agent API will honestly refuse admin actions.
    #[cfg(target_os = "linux")]
    {
        if let Ok(status) =
            read_bounded_text(std::path::Path::new("/proc/self/status"), 64 * 1024).ok_or(())
        {
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("Uid:") {
                    if rest.split_whitespace().next() == Some("0") {
                        return Permission::Admin;
                    }
                }
            }
        }
    }
    Permission::Operator
}

impl App {
    fn with_locale(
        theme: Theme,
        query: String,
        category: Option<Category>,
        locale: Locale,
        problems_only: bool,
    ) -> Self {
        let mut app = Self {
            theme,
            mgr: DeviceManager::system(),
            category,
            query,
            selected: None,
            scroll: 0,
            hover: Point::new(-100.0, -100.0),
            status: platform_note().into(),
            confirm: None,
            permission: local_permission(),
            locale,
            problems_only,
        };
        app.select_first_interesting();
        app
    }
    fn visible(&self) -> Vec<&Device> {
        self.mgr
            .list_devices(&DeviceFilter {
                category: self.category,
                status: None,
                query: self.query.clone(),
            })
            .into_iter()
            .filter(|d| !self.problems_only || is_problem(d))
            .collect()
    }
    fn toggle_problems(&mut self) {
        self.problems_only = !self.problems_only;
        self.scroll = 0;
        self.status = if self.problems_only {
            format!(
                "{}: {} devices need attention. Ctrl+P shows all.",
                self.locale.tr("problems_only"),
                self.visible().len()
            )
        } else {
            "Showing all devices.".into()
        };
        if self
            .selected_device()
            .map_or(true, |d| self.problems_only && !is_problem(d))
        {
            self.selected = self.visible().first().map(|d| d.id.clone());
        }
        self.save_prefs();
    }
    fn export_inventory(&mut self) {
        // Never clobber: create_new with a numeric suffix, 0600 on Unix
        // (inventory carries device ids/locations), no symlink following.
        let dir = std::env::var_os("HOME")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| ".".into());
        let body = export_csv(self.mgr.devices());
        let mut result = Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "export name exhausted",
        ));
        for n in 0..100u32 {
            let name = if n == 0 {
                "devmgr-inventory.csv".to_string()
            } else {
                format!("devmgr-inventory-{n}.csv")
            };
            let path = dir.join(name);
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            match opts.open(&path) {
                Ok(mut f) => {
                    use std::io::Write;
                    result = f
                        .write_all(body.as_bytes())
                        .and_then(|()| f.sync_all())
                        .map(|()| path);
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => result = Err(e),
                Err(e) => {
                    result = Err(e);
                    break;
                }
            }
        }
        self.status = match result {
            Ok(path) => format!(
                "Exported {} devices to {}",
                self.mgr.devices().len(),
                path.display()
            ),
            Err(e) => format!("Export failed: {e}"),
        };
    }
    fn save_prefs(&self) {
        let prefs = Prefs {
            theme: match self.theme.kind {
                ThemeKind::Light => "light",
                ThemeKind::Dark => "dark",
                ThemeKind::Glass => "glass",
            }
            .into(),
            locale: self.locale,
            category: self.category,
            problems_only: self.problems_only,
        };
        let _ = prefs.save();
    }
    fn selected_device(&self) -> Option<&Device> {
        self.selected
            .as_deref()
            .and_then(|id| self.mgr.get_device(id))
    }
    fn select_first_interesting(&mut self) {
        let vis = self.visible();
        let pick = vis
            .iter()
            .find(|d| {
                d.category == Category::Network && d.status == Status::Working && d.driver.is_some()
            })
            .or_else(|| {
                vis.iter()
                    .find(|d| d.category == Category::Network && d.status == Status::Working)
            })
            .or_else(|| vis.first());
        self.selected = pick.map(|d| d.id.clone());
    }
    fn refresh(&mut self) {
        let n = self.mgr.refresh();
        if let Some(id) = &self.selected {
            if self.mgr.get_device(id).is_none() {
                self.selected = None;
                self.confirm = None;
            }
        }
        if self.selected.is_none() {
            self.select_first_interesting();
        }
        self.scroll = self.scroll.min(self.visible().len().saturating_sub(1));
        self.status = format!("Refreshed: {n} devices. {}", platform_note());
    }
    fn move_selection(&mut self, delta: i32, page: usize) {
        let vis = self.visible();
        if vis.is_empty() {
            return;
        }
        let cur = self
            .selected
            .as_ref()
            .and_then(|id| vis.iter().position(|d| &d.id == id))
            .unwrap_or(0) as i32;
        let next = (cur + delta).clamp(0, vis.len() as i32 - 1) as usize;
        self.selected = Some(vis[next].id.clone());
        self.confirm = None;
        if next < self.scroll {
            self.scroll = next;
        } else if next >= self.scroll + page {
            self.scroll = next + 1 - page;
        }
    }
    /// Destructive actions open the opaque confirmation dialog first;
    /// enable/rescan run immediately through the agent API.
    fn request_action(&mut self, action: Action) {
        if action == Action::Rescan {
            self.run_action(None, action);
            return;
        }
        let Some(dev) = self.selected_device().cloned() else {
            self.status = "Select a device first".into();
            return;
        };
        if let Err(reason) = can_perform(&dev, action) {
            self.status = reason;
            return;
        }
        if action.needs_confirmation() {
            self.confirm = Some((dev.id.clone(), action));
        } else {
            self.run_action(Some(dev.id), action);
        }
    }
    fn run_action(&mut self, device_id: Option<String>, action: Action) {
        let result = self.mgr.perform_action(
            "local user",
            self.permission,
            device_id.as_deref(),
            action,
            true,
        );
        self.status = match result {
            Ok(outcome) => {
                let undo = if outcome.undoable {
                    " Undo is available (Ctrl+Z)."
                } else {
                    ""
                };
                format!("{}{}", outcome.message, undo)
            }
            Err(e) => e.to_string(),
        };
        // Reflect the new hardware state honestly.
        let keep = self.selected.clone();
        self.mgr.refresh();
        self.selected = keep.filter(|id| self.mgr.get_device(id).is_some());
        if self.selected.is_none() {
            self.select_first_interesting();
        }
    }
    fn undo(&mut self) {
        self.status = match self.mgr.undo_last("local user", self.permission) {
            Ok(outcome) => outcome.message,
            Err(e) => e.to_string(),
        };
        self.mgr.refresh();
    }
}

// ---------- layout (shared by draw + click) ----------
struct Layout {
    theme_btns: [Rect; 3],
    search: Rect,
    refresh_btn: Rect,
    rescan_btn: Rect,
    sidebar: Rect,
    list: Rect,
    detail: Rect,
    footer: Rect,
    enable_btn: Rect,
    uninstall_btn: Rect,
    update_btn: Rect,
}

fn layout(w: f32, h: f32) -> Layout {
    let pad = 24.0;
    let theme_w = 64.0 * 3.0;
    let theme_btns = [
        Rect::new(w - pad - theme_w, 20.0, 64.0, 36.0),
        Rect::new(w - pad - theme_w + 64.0, 20.0, 64.0, 36.0),
        Rect::new(w - pad - theme_w + 128.0, 20.0, 64.0, 36.0),
    ];
    let search = Rect::new(pad, 84.0, 380.0, 38.0);
    let rescan_btn = Rect::new(w - pad - 196.0, 84.0, 196.0, 38.0);
    let refresh_btn = Rect::new(rescan_btn.x() - 12.0 - 96.0, 84.0, 96.0, 38.0);
    let body_y = 138.0;
    let body_h = h - body_y - 56.0;
    let sidebar = Rect::new(pad, body_y, 216.0, body_h);
    let detail_w = 324.0;
    let detail = Rect::new(w - pad - detail_w, body_y, detail_w, body_h);
    let list = Rect::new(
        sidebar.right() + 14.0,
        body_y,
        detail.x() - sidebar.right() - 28.0,
        body_h,
    );
    let footer = Rect::new(pad, h - 44.0, w - pad * 2.0, 32.0);
    // Detail action buttons pinned to the detail panel bottom.
    let btn_y = detail.bottom() - 16.0 - 38.0;
    let enable_btn = Rect::new(detail.x() + 16.0, btn_y, 136.0, 38.0);
    let uninstall_btn = Rect::new(detail.right() - 16.0 - 136.0, btn_y, 136.0, 38.0);
    let update_btn = Rect::new(
        detail.x() + 16.0,
        btn_y - 12.0 - 38.0,
        detail.width() - 32.0,
        38.0,
    );
    Layout {
        theme_btns,
        search,
        refresh_btn,
        rescan_btn,
        sidebar,
        list,
        detail,
        footer,
        enable_btn,
        uninstall_btn,
        update_btn,
    }
}

fn page_size(l: &Layout) -> usize {
    (((l.list.height() - 16.0) / row_h()).floor() as usize).max(1)
}

fn dialog_rect(w: f32, h: f32) -> Rect {
    Rect::new(w / 2.0 - 240.0, h / 2.0 - 130.0, 480.0, 260.0)
}
fn dialog_buttons(d: Rect) -> (Rect, Rect) {
    let cancel = Rect::new(
        d.right() - 16.0 - 240.0,
        d.bottom() - 16.0 - 40.0,
        112.0,
        40.0,
    );
    let confirm = Rect::new(
        d.right() - 16.0 - 112.0,
        d.bottom() - 16.0 - 40.0,
        112.0,
        40.0,
    );
    (cancel, confirm)
}

// ---------- drawing helpers ----------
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

fn button(
    app: &App,
    text: &Text,
    p: &mut Painter,
    r: Rect,
    label: &str,
    filled: Option<Color>,
    enabled: bool,
) {
    let t = &app.theme;
    match filled {
        Some(c) => {
            // Caller-chosen fill (e.g. danger) on the shared radius.
            let rad = crabby_suite_ui::density_metrics().radius_md;
            p.rounded_rect_gradient(
                r,
                rad,
                c.lerp(Color::WHITE, 0.10),
                c.with_alpha(if enabled { 255 } else { 90 }),
            );
            p.border(r, rad, 1.0, c.lerp(Color::BLACK, 0.18));
        }
        None => {
            let pal = suite::palette(t.kind);
            let style = if enabled {
                suite::Btn::Normal
            } else {
                suite::Btn::Disabled
            };
            suite::button_surface(
                p,
                r,
                style,
                &pal,
                suite::BtnState {
                    hover: enabled && r.contains(app.hover),
                    ..Default::default()
                },
            );
        }
    }
    let col = if filled.is_some() {
        Color::WHITE
    } else if enabled {
        t.text
    } else {
        t.text_faint
    };
    text.draw_center(p, label, r.center().x, r.center().y + 5.0, 13.5, col);
}

fn chip_color(app: &App) -> Color {
    if app.theme.is_glass() {
        Color::WHITE.with_alpha(30)
    } else {
        app.theme.control_hover.with_alpha(170)
    }
}

fn status_color(app: &App, status: Status) -> Color {
    match status {
        Status::Working => Color::rgb(0x22, 0xc5, 0x5e),
        Status::NoDriver => Color::rgb(0xf5, 0x9e, 0x0b),
        Status::Disabled => app.theme.danger,
        Status::Unknown => app.theme.text_faint,
    }
}

fn status_pill(app: &App, text: &Text, p: &mut Painter, right: f32, cy: f32, status: Status) {
    let label = status.short_label();
    let w = text.width(label, 12.0) + 26.0;
    let r = Rect::new(right - w, cy - 11.0, w, 22.0);
    let c = status_color(app, status);
    p.rounded_rect(r, 11.0, c.with_alpha(36));
    p.circle(Point::new(r.x() + 12.0, cy), 3.5, c);
    text.draw(p, label, r.x() + 20.0, cy + 4.5, 12.0, app.theme.text);
}

/// Vector category icons (no emojis, no image assets): simple strokes
/// drawn with the painter, consistent 22px box around `c`.
fn category_icon(p: &mut Painter, cat: Option<Category>, c: Point, color: Color) {
    let s = 1.8;
    let (x, y) = (c.x, c.y);
    match cat {
        None => {
            for (dx, dy) in [(-6.0, -6.0), (2.0, -6.0), (-6.0, 2.0), (2.0, 2.0)] {
                p.border(Rect::new(x + dx, y + dy, 7.0, 7.0), 2.0, s, color);
            }
        }
        Some(Category::Processors) => {
            p.border(Rect::new(x - 7.0, y - 7.0, 14.0, 14.0), 2.5, s, color);
            p.border(Rect::new(x - 3.5, y - 3.5, 7.0, 7.0), 1.5, s, color);
            for i in -1..=1 {
                let o = i as f32 * 5.0;
                p.line(
                    Point::new(x + o, y - 11.0),
                    Point::new(x + o, y - 7.0),
                    s,
                    color,
                );
                p.line(
                    Point::new(x + o, y + 7.0),
                    Point::new(x + o, y + 11.0),
                    s,
                    color,
                );
                p.line(
                    Point::new(x - 11.0, y + o),
                    Point::new(x - 7.0, y + o),
                    s,
                    color,
                );
                p.line(
                    Point::new(x + 7.0, y + o),
                    Point::new(x + 11.0, y + o),
                    s,
                    color,
                );
            }
        }
        Some(Category::Display) => {
            p.border(Rect::new(x - 11.0, y - 8.0, 22.0, 15.0), 2.5, s, color);
            p.line(Point::new(x, y + 7.0), Point::new(x, y + 11.0), s, color);
            p.line(
                Point::new(x - 6.0, y + 11.0),
                Point::new(x + 6.0, y + 11.0),
                s,
                color,
            );
        }
        Some(Category::Network) => {
            p.circle_border(c, 10.0, s, color);
            p.line(Point::new(x - 10.0, y), Point::new(x + 10.0, y), s, color);
            p.line(Point::new(x, y - 10.0), Point::new(x, y + 10.0), s, color);
            p.circle_border(c, 5.0, 1.2, color.with_alpha(160));
        }
        Some(Category::Storage) => {
            for i in 0..3 {
                let ry = y - 9.0 + i as f32 * 7.0;
                p.border(Rect::new(x - 10.0, ry, 20.0, 6.0), 3.0, s, color);
            }
            p.circle(Point::new(x + 6.0, y + 8.0), 1.6, color);
        }
        Some(Category::Usb) => {
            p.line(Point::new(x, y + 11.0), Point::new(x, y - 4.0), s, color);
            p.polygon(
                &[
                    Point::new(x - 4.0, y - 4.0),
                    Point::new(x + 4.0, y - 4.0),
                    Point::new(x, y - 11.0),
                ],
                color,
            );
            p.line(
                Point::new(x, y + 4.0),
                Point::new(x - 8.0, y - 2.0),
                s,
                color,
            );
            p.circle_border(Point::new(x - 8.0, y - 5.0), 3.0, s, color);
            p.line(
                Point::new(x, y + 7.0),
                Point::new(x + 8.0, y + 1.0),
                s,
                color,
            );
            p.border(Rect::new(x + 5.0, y - 5.0, 6.0, 6.0), 1.5, s, color);
        }
        Some(Category::Input) => {
            p.border(Rect::new(x - 11.0, y - 7.0, 22.0, 14.0), 3.0, s, color);
            for row in 0..2 {
                for col in 0..4 {
                    p.circle(
                        Point::new(x - 7.5 + col as f32 * 5.0, y - 3.0 + row as f32 * 5.0),
                        1.3,
                        color,
                    );
                }
            }
            p.line(
                Point::new(x - 5.0, y + 4.5),
                Point::new(x + 5.0, y + 4.5),
                s,
                color,
            );
        }
        Some(Category::Audio) => {
            p.polygon(
                &[
                    Point::new(x - 10.0, y - 3.0),
                    Point::new(x - 5.0, y - 3.0),
                    Point::new(x + 1.0, y - 9.0),
                    Point::new(x + 1.0, y + 9.0),
                    Point::new(x - 5.0, y + 3.0),
                    Point::new(x - 10.0, y + 3.0),
                ],
                color,
            );
            p.circle_border(Point::new(x + 3.0, y), 5.0, s, color);
            p.circle_border(Point::new(x + 3.0, y), 9.0, 1.4, color.with_alpha(150));
        }
        Some(Category::Power) => {
            p.border(Rect::new(x - 11.0, y - 6.0, 20.0, 12.0), 3.0, s, color);
            p.rounded_rect(Rect::new(x - 8.0, y - 3.0, 11.0, 6.0), 2.0, color);
            p.line(
                Point::new(x + 11.0, y - 3.0),
                Point::new(x + 11.0, y + 3.0),
                2.6,
                color,
            );
        }
        Some(Category::System) => {
            p.circle_border(c, 6.5, s, color);
            p.circle(c, 2.2, color);
            for i in 0..8 {
                let a = i as f32 * std::f32::consts::FRAC_PI_4;
                p.line(
                    Point::new(x + a.cos() * 8.0, y + a.sin() * 8.0),
                    Point::new(x + a.cos() * 11.0, y + a.sin() * 11.0),
                    2.2,
                    color,
                );
            }
        }
        Some(Category::Firmware) => {
            p.border(Rect::new(x - 8.0, y - 10.0, 16.0, 20.0), 2.5, s, color);
            p.polygon(
                &[
                    Point::new(x + 2.0, y - 6.0),
                    Point::new(x - 3.0, y + 1.0),
                    Point::new(x, y + 1.0),
                    Point::new(x - 2.0, y + 6.0),
                    Point::new(x + 3.0, y - 1.0),
                    Point::new(x, y - 1.0),
                ],
                color,
            );
        }
        Some(Category::Other) => {
            p.circle_border(c, 10.0, s, color);
            p.circle(c, 2.0, color);
            p.line(Point::new(x, y - 6.0), Point::new(x, y - 2.0), s, color);
        }
    }
}

// ---------- main draw ----------
fn draw(app: &App, text: &Text, fb: &mut Framebuffer, w: f32, h: f32, scale: f32) {
    let t = &app.theme;
    let l = layout(w, h);
    let mut p = Painter::new(fb);
    p.set_scale(scale);

    suite::draw_background(&mut p, w, h, t.kind, &suite::palette(t.kind));

    let devices = app.mgr.devices();
    let working = devices
        .iter()
        .filter(|d| d.status == Status::Working)
        .count();
    let no_driver = devices
        .iter()
        .filter(|d| d.status == Status::NoDriver)
        .count();
    let disabled = devices
        .iter()
        .filter(|d| d.status == Status::Disabled)
        .count();
    let sub = format!(
        "{} devices  ·  {} working  ·  {} no driver  ·  {} disabled  ·  {}",
        devices.len(),
        working,
        no_driver,
        disabled,
        app.permission.label()
    );
    // Navy OS header band (shared suite chrome); Refresh/Scan stay
    // in the toolbar row below, so the band carries no action.
    suite::draw_os_header_ex(
        &mut p,
        w,
        &format!("Crabby {}", app.locale.tr("title")),
        &sub,
        t.kind,
        &suite::palette(t.kind),
        l.theme_btns,
        l.theme_btns[0].x(),
        None,
        &|p, s, x, y, size, c| text.draw(p, s, x, y, size, c),
        &|s, size| text.width(s, size),
    );

    // Search + actions.
    let s = l.search;
    suite::field_surface(&mut p, s, &suite::palette(t.kind), false);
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
            "Search name, driver, vendor or ID…",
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
    button(
        app,
        text,
        &mut p,
        l.refresh_btn,
        app.locale.tr("refresh"),
        None,
        true,
    );
    button(
        app,
        text,
        &mut p,
        l.rescan_btn,
        app.locale.tr("rescan"),
        None,
        true,
    );
    let vis = app.visible();
    let count_label = format!(
        "{} of {} devices{}",
        vis.len(),
        devices.len(),
        app.category
            .map(|c| format!(" in {}", c.label()))
            .unwrap_or_default()
    );
    text.draw(
        &mut p,
        &text.fit(&count_label, 13.0, l.refresh_btn.x() - s.right() - 24.0),
        s.right() + 16.0,
        s.center().y + 5.0,
        13.0,
        t.text_muted,
    );

    draw_sidebar(app, text, &mut p, &l);
    draw_list(app, text, &mut p, &l, &vis);
    draw_detail(app, text, &mut p, &l);

    // Footer status / hints.
    let hint = if app.status.is_empty() {
        "Type to search · Up/Down select · F5 refresh · Ctrl+P problems · Ctrl+E export · Ctrl+Z undo".to_string()
    } else {
        app.status.clone()
    };
    text.draw(
        &mut p,
        &text.fit(&hint, 13.0, l.footer.width()),
        l.footer.x(),
        l.footer.center().y + 5.0,
        13.0,
        t.text_faint,
    );

    if let Some((id, action)) = &app.confirm {
        draw_confirm(app, text, &mut p, w, h, id, *action);
    }
}

fn draw_sidebar(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    let t = &app.theme;
    panel(app, p, l.sidebar, t.radius_lg);
    text.draw(
        p,
        "CATEGORIES",
        l.sidebar.x() + 16.0,
        l.sidebar.y() + 28.0,
        12.0,
        t.text_muted,
    );
    let counts = app.mgr.category_counts();
    let total: usize = counts.iter().map(|(_, n)| n).sum();
    let mut rows: Vec<(Option<Category>, &str, usize)> =
        vec![(None, app.locale.tr("all_devices"), total)];
    for (cat, n) in &counts {
        rows.push((Some(*cat), app.locale.category(*cat), *n));
    }
    for (i, (cat, label, n)) in rows.iter().enumerate() {
        let r = Rect::new(
            l.sidebar.x() + 8.0,
            l.sidebar.y() + 42.0 + i as f32 * cat_row_h(),
            l.sidebar.width() - 16.0,
            cat_row_h() - 4.0,
        );
        if r.bottom() > l.sidebar.bottom() - 8.0 {
            break;
        }
        let selected = app.category == *cat;
        suite::list_row(
            p,
            r,
            &suite::palette(t.kind),
            r.contains(app.hover),
            selected,
        );
        let icon_col = if selected {
            if t.is_glass() {
                BRAND
            } else {
                t.accent
            }
        } else {
            t.text_muted
        };
        category_icon(p, *cat, Point::new(r.x() + 24.0, r.center().y), icon_col);
        text.draw(
            p,
            &text.fit(label, 13.5, r.width() - 92.0),
            r.x() + 46.0,
            r.center().y + 5.0,
            13.5,
            if selected { t.text } else { t.text_muted },
        );
        // Count pill.
        let label_n = n.to_string();
        let pw = text.width(&label_n, 12.0) + 16.0;
        let pill = Rect::new(r.right() - 10.0 - pw, r.center().y - 11.0, pw, 22.0);
        p.rounded_rect(pill, 11.0, chip_color(app));
        text.draw_center(
            p,
            &label_n,
            pill.center().x,
            pill.center().y + 4.5,
            12.0,
            t.text_muted,
        );
    }
}

fn draw_list(app: &App, text: &Text, p: &mut Painter, l: &Layout, vis: &[&Device]) {
    let t = &app.theme;
    panel(app, p, l.list, t.radius_lg);
    if vis.is_empty() {
        let msg = if app.mgr.devices().is_empty() {
            platform_note()
        } else {
            "No devices match your search or category."
        };
        for (i, line) in text
            .wrap(msg, 14.0, l.list.width() - 48.0, 3)
            .iter()
            .enumerate()
        {
            text.draw_center(
                p,
                line,
                l.list.center().x,
                l.list.y() + 56.0 + i as f32 * 20.0,
                14.0,
                t.text_muted,
            );
        }
        return;
    }
    let page = page_size(l);
    p.push_clip(Rect::new(
        l.list.x() + 1.0,
        l.list.y() + 4.0,
        l.list.width() - 2.0,
        l.list.height() - 8.0,
    ));
    for (i, dev) in vis.iter().skip(app.scroll).take(page).enumerate() {
        let r = Rect::new(
            l.list.x() + 6.0,
            l.list.y() + 8.0 + i as f32 * row_h(),
            l.list.width() - 12.0,
            row_h() - 4.0,
        );
        let selected = app.selected.as_deref() == Some(dev.id.as_str());
        suite::list_row(
            p,
            r,
            &suite::palette(t.kind),
            r.contains(app.hover),
            selected,
        );
        // Icon chip.
        let chip = Rect::new(r.x() + 10.0, r.center().y - 18.0, 36.0, 36.0);
        p.rounded_rect(chip, 9.0, chip_color(app));
        category_icon(
            p,
            Some(dev.category),
            chip.center(),
            if selected && !t.is_glass() {
                t.accent
            } else if selected {
                BRAND
            } else {
                t.text_muted
            },
        );
        let pill_w = text.width(dev.status.short_label(), 12.0) + 26.0;
        let name_max = r.width() - 64.0 - pill_w - 18.0;
        text.draw(
            p,
            &text.fit(&dev.name, 14.0, name_max),
            r.x() + 58.0,
            r.y() + 22.0,
            14.0,
            t.text,
        );
        let sub = match (&dev.manufacturer, &dev.driver) {
            (Some(m), Some(d)) => format!("{m}  ·  driver {d}"),
            (Some(m), None) => format!("{m}  ·  {}", dev.location),
            (None, Some(d)) => format!("driver {d}  ·  {}", dev.location),
            (None, None) => dev.location.clone(),
        };
        text.draw(
            p,
            &text.fit(&sub, 12.0, name_max),
            r.x() + 58.0,
            r.y() + 41.0,
            12.0,
            t.text_muted,
        );
        status_pill(app, text, p, r.right() - 12.0, r.center().y, dev.status);
    }
    p.pop_clip();
    if vis.len() > page {
        let track = Rect::new(
            l.list.right() - 8.0,
            l.list.y() + 10.0,
            4.0,
            l.list.height() - 20.0,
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

fn draw_detail(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    let t = &app.theme;
    panel(app, p, l.detail, t.radius_lg);
    let Some(dev) = app.selected_device() else {
        text.draw_center(
            p,
            "Select a device to see its properties.",
            l.detail.center().x,
            l.detail.y() + 56.0,
            13.5,
            t.text_muted,
        );
        return;
    };
    let x = l.detail.x() + 18.0;
    let inner_w = l.detail.width() - 36.0;
    // Icon + name (up to 2 lines) + category.
    let chip = Rect::new(x, l.detail.y() + 18.0, 44.0, 44.0);
    p.rounded_rect(chip, 11.0, chip_color(app));
    category_icon(
        p,
        Some(dev.category),
        chip.center(),
        if t.is_glass() { BRAND } else { t.accent },
    );
    let name_lines = text.wrap(&dev.name, 16.0, inner_w - 58.0, 2);
    for (i, line) in name_lines.iter().enumerate() {
        text.draw(
            p,
            line,
            x + 58.0,
            l.detail.y() + 38.0 + i as f32 * 20.0,
            16.0,
            t.text,
        );
    }
    let cat_y = l.detail.y() + 38.0 + name_lines.len() as f32 * 20.0;
    text.draw(p, dev.category.label(), x + 58.0, cat_y, 12.5, t.text_muted);
    status_pill(
        app,
        text,
        p,
        l.detail.right() - 18.0,
        cat_y + 18.0,
        dev.status,
    );
    text.draw(p, dev.status.label(), x, cat_y + 22.0, 13.0, t.text_muted);

    // Property rows.
    let mut rows: Vec<(String, String)> = vec![
        (
            "Manufacturer".into(),
            dev.manufacturer.clone().unwrap_or_else(|| "—".into()),
        ),
        (
            "Driver".into(),
            dev.driver.clone().unwrap_or_else(|| "None bound".into()),
        ),
        ("Location".into(), dev.location.clone()),
        ("Device ID".into(), dev.id.clone()),
    ];
    rows.extend(dev.properties.iter().cloned());
    let rows_top = cat_y + 44.0;
    let diag_h = 124.0;
    let diag_top = l.update_btn.y() - 14.0 - diag_h;
    let rows_bottom = diag_top - 12.0;
    p.push_clip(Rect::new(
        l.detail.x() + 1.0,
        rows_top - 16.0,
        l.detail.width() - 2.0,
        rows_bottom - rows_top + 16.0,
    ));
    let mut y = rows_top;
    for (k, v) in &rows {
        if y > rows_bottom {
            break;
        }
        text.draw(p, &text.fit(k, 12.5, 118.0), x, y, 12.5, t.text_muted);
        let vlines = text.wrap(v, 12.5, inner_w - 128.0, 2);
        for (i, line) in vlines.iter().enumerate() {
            text.draw(p, line, x + 128.0, y + i as f32 * 16.0, 12.5, t.text);
        }
        y += 22.0 + (vlines.len().saturating_sub(1) as f32) * 16.0;
    }
    p.pop_clip();

    // Actions.
    let toggle = if dev.status == Status::Disabled {
        Action::Enable
    } else {
        Action::Disable
    };
    let toggle_ok = can_perform(dev, toggle).is_ok();
    button(
        app,
        text,
        p,
        l.enable_btn,
        toggle.label(),
        Some(if toggle == Action::Enable {
            Color::rgb(0x16, 0xa3, 0x4a)
        } else if t.is_glass() {
            BRAND
        } else {
            t.accent
        }),
        toggle_ok,
    );
    let uninstall_ok = can_perform(dev, Action::Uninstall).is_ok();
    // Outlined danger button.
    let ub = l.uninstall_btn;
    p.rounded_rect(
        ub,
        10.0,
        if uninstall_ok && ub.contains(app.hover) {
            t.danger.with_alpha(36)
        } else {
            t.control
        },
    );
    p.border(
        ub,
        10.0,
        1.0,
        t.danger.with_alpha(if uninstall_ok { 255 } else { 90 }),
    );
    text.draw_center(
        p,
        "Uninstall device",
        ub.center().x,
        ub.center().y + 5.0,
        13.5,
        t.danger.with_alpha(if uninstall_ok { 255 } else { 120 }),
    );
    // Diagnosis card: honest verdict + driver-update reality,
    // anchored above the actions so properties never overlap it.
    let diag = diagnose(dev);
    let sev_color = match diag.severity {
        Severity::Ok => Color::rgb(0x16, 0xa3, 0x4a),
        Severity::Info => t.accent,
        Severity::Warning => Color::rgb(0xd9, 0x77, 0x06),
        Severity::Problem => t.danger,
    };
    let card = Rect::new(x, diag_top, inner_w, diag_h);
    p.rounded_rect(card, 12.0, sev_color.with_alpha(22));
    p.border(card, 12.0, 1.0, sev_color.with_alpha(140));
    p.rounded_rect(Rect::new(x, diag_top, 4.0, diag_h), 2.0, sev_color);
    text.draw(p, "DIAGNOSIS", x + 14.0, diag_top + 22.0, 10.5, sev_color);
    text.draw(
        p,
        &text.fit(&diag.headline, 14.0, inner_w - 28.0),
        x + 14.0,
        diag_top + 42.0,
        14.0,
        t.text,
    );
    let mut dy = diag_top + 60.0;
    for line in text.wrap(&diag.detail, 12.0, inner_w - 28.0, 2) {
        text.draw(p, &line, x + 14.0, dy, 12.0, t.text_muted);
        dy += 16.0;
    }
    text.draw(
        p,
        &text.fit(&diag.driver_update.summary, 11.5, inner_w - 28.0),
        x + 14.0,
        diag_top + diag_h - 14.0,
        11.5,
        t.text_faint,
    );
    button(app, text, p, l.update_btn, "Update driver", None, true);
}

fn draw_confirm(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32, id: &str, action: Action) {
    let t = &app.theme;
    // Dim the chrome; the dialog itself is fully opaque in every theme.
    p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::BLACK.with_alpha(120));
    let d = dialog_rect(w, h);
    p.shadow(
        d,
        16.0,
        Point::new(0.0, 10.0),
        28.0,
        Color::BLACK.with_alpha(140),
    );
    p.rounded_rect(d, 16.0, t.dialog_surface());
    p.border(d, 16.0, 1.0, t.border);
    let dev_name = app
        .mgr
        .get_device(id)
        .map(|dev| dev.name.clone())
        .unwrap_or_else(|| id.to_string());
    text.draw(
        p,
        &format!("{}?", action.label()),
        d.x() + 24.0,
        d.y() + 42.0,
        19.0,
        t.text,
    );
    let body = match action {
        Action::Disable => format!(
            "Disabling {dev_name} stops it working immediately. You can enable it again here, or undo with Ctrl+Z."
        ),
        Action::Uninstall => format!(
            "Uninstalling {dev_name} removes it from the system until the next hardware scan or restart. This needs administrator permission. Undo rescans the bus."
        ),
        _ => format!("Apply {} to {dev_name}?", action.label()),
    };
    for (i, line) in text
        .wrap(&body, 14.0, d.width() - 48.0, 5)
        .iter()
        .enumerate()
    {
        text.draw(
            p,
            line,
            d.x() + 24.0,
            d.y() + 76.0 + i as f32 * 20.0,
            14.0,
            t.text_muted,
        );
    }
    let (cancel, confirm) = dialog_buttons(d);
    button(app, text, p, cancel, "Cancel", None, true);
    button(
        app,
        text,
        p,
        confirm,
        action.label(),
        Some(if action == Action::Uninstall {
            Color::rgb(0xdc, 0x26, 0x26)
        } else if t.is_glass() {
            BRAND
        } else {
            t.accent
        }),
        true,
    );
}

// ---------- input ----------
fn click(app: &mut App, x: f32, y: f32, w: f32, h: f32) {
    let pt = Point::new(x, y);
    // Modal confirmation captures all clicks.
    if let Some((id, action)) = app.confirm.clone() {
        let (cancel, confirm) = dialog_buttons(dialog_rect(w, h));
        if cancel.contains(pt) {
            app.confirm = None;
            app.status = "Cancelled".into();
        } else if confirm.contains(pt) {
            app.confirm = None;
            app.run_action(Some(id), action);
        }
        return;
    }
    let l = layout(w, h);
    for (i, kind) in [ThemeKind::Light, ThemeKind::Dark, ThemeKind::Glass]
        .iter()
        .enumerate()
    {
        if l.theme_btns[i].contains(pt) {
            app.theme = match kind {
                ThemeKind::Light => suite::theme_for(ThemeKind::Light),
                ThemeKind::Dark => suite::theme_for(ThemeKind::Dark),
                ThemeKind::Glass => suite::theme_for(ThemeKind::Glass),
            };
            return;
        }
    }
    if l.refresh_btn.contains(pt) {
        app.refresh();
        return;
    }
    if l.rescan_btn.contains(pt) {
        app.request_action(Action::Rescan);
        return;
    }
    // Sidebar categories.
    if l.sidebar.contains(pt) {
        let counts = app.mgr.category_counts();
        let mut cats: Vec<Option<Category>> = vec![None];
        cats.extend(counts.iter().map(|(c, _)| Some(*c)));
        let idx = ((y - l.sidebar.y() - 42.0) / cat_row_h()).floor();
        if idx >= 0.0 {
            if let Some(cat) = cats.get(idx as usize) {
                app.category = *cat;
                app.scroll = 0;
                if app
                    .selected_device()
                    .map_or(true, |d| app.category.map_or(false, |c| d.category != c))
                {
                    app.select_first_interesting();
                }
            }
        }
        return;
    }
    // Detail actions.
    if let Some(dev) = app.selected_device().cloned() {
        if l.enable_btn.contains(pt) {
            let toggle = if dev.status == Status::Disabled {
                Action::Enable
            } else {
                Action::Disable
            };
            app.request_action(toggle);
            return;
        }
        if l.uninstall_btn.contains(pt) {
            app.request_action(Action::Uninstall);
            return;
        }
        if l.update_btn.contains(pt) {
            app.request_action(Action::UpdateDriver);
            return;
        }
    }
    // Device list.
    if l.list.contains(pt) {
        let idx = app.scroll + ((y - l.list.y() - 8.0) / row_h()).floor().max(0.0) as usize;
        let vis = app.visible();
        if let Some(dev) = vis.get(idx) {
            app.selected = Some(dev.id.clone());
            app.confirm = None;
        }
    }
}

fn theme_from(choice: ThemeChoice) -> Theme {
    match choice {
        ThemeChoice::Light => suite::theme_for(ThemeKind::Light),
        ThemeChoice::Dark => suite::theme_for(ThemeKind::Dark),
        ThemeChoice::Glass => suite::theme_for(ThemeKind::Glass),
    }
}

fn print_once(args: &Args) {
    let mgr = DeviceManager::system();
    let filter = DeviceFilter {
        category: args.category,
        status: None,
        query: args.search.clone(),
    };
    let vis: Vec<&Device> = mgr
        .list_devices(&filter)
        .into_iter()
        .filter(|d| !args.problems_only || is_problem(d))
        .collect();
    if let Some(kind) = &args.export {
        let owned: Vec<Device> = vis.iter().map(|d| (*d).clone()).collect();
        print!(
            "{}",
            if kind == "csv" {
                export_csv(&owned)
            } else {
                export_text(&owned)
            }
        );
        return;
    }
    if args.json {
        println!("{}", devices_to_json(&vis));
        return;
    }
    println!(
        "Crabby Device Manager — {} devices ({} shown). {}",
        mgr.devices().len(),
        vis.len(),
        platform_note()
    );
    let mut current: Option<Category> = None;
    for dev in &vis {
        if current != Some(dev.category) {
            current = Some(dev.category);
            println!("\n{}", dev.category.label());
        }
        println!(
            "  {:<52.52} {:<14} driver: {}",
            dev.name,
            dev.status.short_label(),
            dev.driver.as_deref().unwrap_or("none")
        );
    }
}

fn render_png(app: &App, text: &Text, path: &str) {
    let (w, h) = (1240u32, 780u32);
    let mut fb = Framebuffer::new(w, h);
    draw(app, text, &mut fb, w as f32, h as f32, 1.0);
    let png = encode_png_argb(fb.pixels(), w, h);
    if let Err(e) = write_render_png(path, &png) {
        eprintln!("{e}");
        std::process::exit(1);
    }
    println!("rendered {path} ({w}x{h})");
}

fn main() {
    let argv = match utf8_args(std::env::args_os().skip(1)) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("crabby-devmgr: {e}");
            std::process::exit(2);
        }
    };
    let args = match parse_args(argv.into_iter()) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("crabby-devmgr: {e}");
            std::process::exit(2);
        }
    };
    if args.help {
        print!("{HELP}");
        return;
    }
    if args.once || args.json || args.export.is_some() {
        print_once(&args);
        return;
    }
    // Screenshot renders are hermetic: explicit args only, never the
    // operator's saved prefs (theme/locale/category/problems filter).
    let rendering = args.render.is_some() || std::env::var_os("CRABBY_DEVMGR_RENDER").is_some();
    let prefs = if rendering {
        Prefs::default()
    } else {
        Prefs::load()
    };
    let choice = args
        .theme
        .or_else(|| {
            std::env::var("CRABBY_DEVMGR_THEME")
                .ok()
                .and_then(|v| parse_theme(&v))
        })
        .or_else(|| parse_theme(&prefs.theme))
        .unwrap_or(ThemeChoice::Glass);
    let locale = args.locale.unwrap_or(prefs.locale);
    let app = App::with_locale(
        theme_from(choice),
        args.search.clone(),
        args.category.or(prefs.category),
        locale,
        args.problems_only || prefs.problems_only,
    );
    let text = Text::load();

    if let Some(path) = args
        .render
        .clone()
        .or_else(|| std::env::var("CRABBY_DEVMGR_RENDER").ok())
    {
        render_png(&app, &text, &path);
        return;
    }

    let config = WindowConfig {
        title: "Crabby Device Manager".into(),
        width: 1180,
        height: 740,
    };
    let mut window = match create_window(&config) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("crabby-devmgr: {e}");
            std::process::exit(1);
        }
    };
    let (mut w, mut h) = window.size();
    let mut app = app;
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
                if app.confirm.is_none() {
                    let page = page_size(&layout(w as f32, h as f32));
                    let n = app.visible().len();
                    let max_scroll = n.saturating_sub(page);
                    let step = (delta_y * 3.0).round() as i32;
                    app.scroll = (app.scroll as i32 + step).clamp(0, max_scroll as i32) as usize;
                }
            }
            Some(Event::Text(s)) => {
                if app.confirm.is_none() {
                    app.query.push_str(&s);
                    app.scroll = 0;
                }
            }
            Some(Event::Key {
                key,
                pressed: true,
                modifiers,
            }) => {
                let page = page_size(&layout(w as f32, h as f32));
                match key {
                    Key::Escape => {
                        if app.confirm.is_some() {
                            app.confirm = None;
                            app.status = "Cancelled".into();
                        } else {
                            app.query.clear();
                            app.category = None;
                            app.scroll = 0;
                        }
                    }
                    Key::Enter => {
                        if let Some((id, action)) = app.confirm.take() {
                            app.run_action(Some(id), action);
                        }
                    }
                    Key::Backspace => {
                        if app.confirm.is_none() {
                            app.query.pop();
                            app.scroll = 0;
                        }
                    }
                    Key::Down => app.move_selection(1, page),
                    Key::Up => app.move_selection(-1, page),
                    Key::PageDown => app.move_selection(page as i32, page),
                    Key::PageUp => app.move_selection(-(page as i32), page),
                    Key::Home => {
                        app.scroll = 0;
                        app.move_selection(-(app.visible().len() as i32), page);
                    }
                    Key::End => {
                        let n = app.visible().len();
                        app.move_selection(n as i32, page);
                    }
                    Key::F(5) => app.refresh(),
                    Key::Char('r') if modifiers.primary() => app.refresh(),
                    Key::Char('z') if modifiers.primary() => app.undo(),
                    Key::Char('p') if modifiers.primary() => app.toggle_problems(),
                    Key::Char('e') if modifiers.primary() => app.export_inventory(),
                    _ => dirty = false,
                }
            }
            _ => {}
        }
        if dirty {
            let scale = window.scale_factor();
            let (pw, ph) = ((w as f32 * scale) as u32, (h as f32 * scale) as u32);
            let mut fb = Framebuffer::new(pw.max(1), ph.max(1));
            draw(&app, &text, &mut fb, w as f32, h as f32, scale);
            window.present(fb.pixels(), pw, ph);
        }
    }
}
