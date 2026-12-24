//! Crabby Disk Management - standalone app on the Crabby UI engine
//! (own platform/render/text/theme crates, no frameworks, no new
//! dependencies). Disks, partitions and mounted volumes with
//! capacity/free bars, a graphical partition map, and guarded
//! actions: mount/unmount via udisksctl after confirmation, while
//! format/create/delete/resize are DANGEROUS-labelled, typed-
//! confirmation-gated, and disabled (never executed) in this build.
//!
//!   crabby-diskmgr [--theme light|dark|glass]
//!   crabby-diskmgr --render out.png   (headless screenshot)
//!   crabby-diskmgr --once | --json | --actions <id>
//! Env equivalents: CRABBY_DISKMGR_THEME, CRABBY_DISKMGR_RENDER.
//! CRABBY_DISKMGR_RENDER_DIALOG=format|delete|unmount opens that
//! confirmation dialog in the rendered frame (visual QA).

use std::cell::RefCell;
use std::collections::HashMap;
use std::time::{Duration, Instant};

use crabby_diskmgr::*;
use crabby_suite_ui::chrome as suite;
use crabby_text::{AlphaBitmap, Font};
use foundation::{Color, Point, Rect};
use platform::{create_window, Event, Key, MouseButton, WindowConfig};
use render::{Framebuffer, Painter};
use ui::{Theme, ThemeKind};

const BRAND: Color = Color::rgb(0xf0, 0x64, 0x23);
const SEGMENT_COLORS: [Color; 6] = [
    Color::rgb(0xf0, 0x64, 0x23),
    Color::rgb(0x2f, 0x81, 0xf7),
    Color::rgb(0xa7, 0x8b, 0xfa),
    Color::rgb(0x22, 0xc5, 0x5e),
    Color::rgb(0x14, 0xb8, 0xa6),
    Color::rgb(0xf5, 0x9e, 0x0b),
];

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
    /// Greedy word wrap to `max` width; returns at most `max_lines`.
    fn wrap(&self, s: &str, size: f32, max: f32, max_lines: usize) -> Vec<String> {
        let mut lines = Vec::new();
        let mut cur = String::new();
        for word in s.split_whitespace() {
            let trial = if cur.is_empty() {
                word.to_string()
            } else {
                format!("{cur} {word}")
            };
            if self.width(&trial, size) > max && !cur.is_empty() {
                lines.push(cur);
                cur = word.to_string();
                if lines.len() >= max_lines {
                    return lines;
                }
            } else {
                cur = trial;
            }
        }
        if !cur.is_empty() && lines.len() < max_lines {
            lines.push(cur);
        }
        lines
    }
}

// ---------- vector icons (no emoji, no bitmap assets) ----------

/// Hard-drive glyph: rounded chassis, centered platter ring with
/// spindle + actuator arm, activity LEDs along the bottom edge.
/// (Centered platter: an off-center ring read as a magnifier.)
fn draw_disk_icon(p: &mut Painter, cx: f32, cy: f32, r: f32, color: Color, bg: Color) {
    let body = Rect::new(cx - r * 1.08, cy - r * 0.80, r * 2.16, r * 1.60);
    p.rounded_rect_gradient(body, r * 0.30, color.lerp(Color::WHITE, 0.14), color);
    p.circle_border(Point::new(cx - r * 0.34, cy - r * 0.10), r * 0.42, 2.0, bg);
    p.circle(Point::new(cx - r * 0.34, cy - r * 0.10), r * 0.11, bg);
    // Bay slots right of the platter (no diagonal: that read as a
    // magnifier handle at list size).
    for i in 0..3 {
        let ly = cy - r * 0.38 + i as f32 * r * 0.30;
        p.line(
            Point::new(cx + r * 0.28, ly),
            Point::new(cx + r * 0.78, ly),
            2.0,
            bg.with_alpha(210),
        );
    }
    p.circle(Point::new(cx - r * 0.72, cy + r * 0.56), r * 0.10, bg);
    p.circle(
        Point::new(cx - r * 0.42, cy + r * 0.56),
        r * 0.10,
        bg.with_alpha(150),
    );
}

/// Warning triangle with exclamation mark.
fn draw_warning_icon(p: &mut Painter, cx: f32, cy: f32, r: f32, color: Color, fg: Color) {
    let tri = [
        Point::new(cx, cy - r),
        Point::new(cx + r * 0.95, cy + r * 0.78),
        Point::new(cx - r * 0.95, cy + r * 0.78),
    ];
    p.polygon(&tri, color);
    p.rounded_rect(Rect::new(cx - 1.6, cy - r * 0.34, 3.2, r * 0.62), 1.6, fg);
    p.circle(Point::new(cx, cy + r * 0.48), 2.0, fg);
}

/// Padlock for disabled destructive buttons.
fn draw_lock_icon(p: &mut Painter, cx: f32, cy: f32, color: Color) {
    p.circle_border(Point::new(cx, cy - 3.0), 5.0, 2.0, color);
    p.rounded_rect(Rect::new(cx - 7.0, cy - 3.0, 14.0, 11.0), 2.5, color);
}

// ---------- app state ----------

struct Dialog {
    kind: ActionKind,
    target_id: String,
    descriptor: ActionDescriptor,
    typed: String,
}

struct App {
    theme: Theme,
    /// GUI chrome locale (en/fr/de/es), persisted in DiskPrefs.
    /// Data (device names, labels, mount points) is never
    /// translated; only chrome strings go through the catalog.
    locale: String,
    mgr: DiskManager,
    selected_disk: Option<String>,
    selected_part: Option<String>,
    hover: Point,
    status: String,
    dialog: Option<Dialog>,
    io: IoTracker,
    last_io: Instant,
    vol_sort: VolumeSort,
}

impl App {
    fn new(theme: Theme, locale: &str) -> Self {
        let locale = normalize_locale(locale).to_string();
        let mgr = DiskManager::new();
        let selected_disk = mgr.snapshot.disks.first().map(|d| d.name.clone());
        let selected_part = mgr
            .snapshot
            .disks
            .first()
            .and_then(|d| d.partitions.first())
            .map(|p| p.name.clone());
        let status = if mgr.snapshot.note.is_empty() {
            label(&locale, "status_initial").to_string()
        } else {
            mgr.snapshot.note.clone()
        };
        let mut io = IoTracker::new();
        io.update(&sample_disk_io(), 1.0);
        Self {
            theme,
            locale,
            mgr,
            selected_disk,
            selected_part,
            hover: Point::new(-100.0, -100.0),
            status,
            dialog: None,
            io,
            last_io: Instant::now(),
            vol_sort: VolumeSort::UsedPct,
        }
    }

    fn l(&self, key: &str) -> &'static str {
        label(&self.locale, key)
    }
    fn lf(&self, key: &str, args: &[(&str, &str)]) -> String {
        label_filled(&self.locale, key, args)
    }
    /// Cycle en -> fr -> de -> es, persist, and announce in the
    /// new locale. An open dialog keeps its target/typed text:
    /// typed confirmation is the exact target id in every locale.
    fn cycle_locale(&mut self) {
        self.locale = next_locale(&self.locale).to_string();
        let mut prefs = DiskPrefs::load();
        prefs.locale = self.locale.clone();
        prefs.theme = match self.theme.kind {
            ThemeKind::Light => "light",
            ThemeKind::Dark => "dark",
            ThemeKind::Glass => "glass",
        }
        .into();
        prefs.selected_disk = self.selected_disk.clone();
        let _ = prefs.save();
        self.status = format!("{}: {}", self.l("language"), self.locale.to_uppercase());
    }

    fn disk(&self) -> Option<&Disk> {
        let name = self.selected_disk.as_ref()?;
        self.mgr.snapshot.find_disk(name)
    }

    fn partition(&self) -> Option<&Partition> {
        let name = self.selected_part.as_ref()?;
        self.mgr.snapshot.find_partition(name).map(|(_, p)| p)
    }

    /// Target for footer actions: selected partition, else the
    /// whole disk (partition-less devices act as one volume).
    fn action_target(&self) -> Option<String> {
        if let Some(p) = &self.selected_part {
            if self.mgr.snapshot.find_partition(p).is_some() {
                return Some(p.clone());
            }
        }
        self.selected_disk.clone()
    }

    fn select_disk(&mut self, name: &str) {
        self.selected_disk = Some(name.to_string());
        self.selected_part = self
            .mgr
            .snapshot
            .find_disk(name)
            .and_then(|d| d.partitions.first())
            .map(|p| p.name.clone());
        self.dialog = None;
    }

    fn sample_io(&mut self) {
        let dt = self.last_io.elapsed().as_secs_f32().max(0.05);
        self.io.update(&sample_disk_io(), dt);
        self.last_io = Instant::now();
    }

    fn refresh(&mut self) {
        self.mgr.refresh();
        self.sample_io();
        if self
            .selected_disk
            .as_ref()
            .map(|n| self.mgr.snapshot.find_disk(n).is_none())
            .unwrap_or(true)
        {
            self.selected_disk = self.mgr.snapshot.disks.first().map(|d| d.name.clone());
        }
        if let Some(name) = self.selected_disk.clone() {
            let keep = self
                .selected_part
                .as_ref()
                .map(|p| self.mgr.snapshot.find_partition(p).is_some())
                .unwrap_or(false);
            if !keep {
                self.selected_part = self
                    .mgr
                    .snapshot
                    .find_disk(&name)
                    .and_then(|d| d.partitions.first())
                    .map(|p| p.name.clone());
            }
        }
        self.status = self.l("refreshed").into();
    }

    /// Open the confirmation dialog for an action, or explain in
    /// the status line why it is denied for this target.
    fn request_action(&mut self, kind: ActionKind) {
        let Some(target) = self.action_target() else {
            self.status = self.l("select_first").into();
            return;
        };
        let actions = match self.mgr.actions_for(&target) {
            Ok(a) => a,
            Err(e) => {
                self.status = e.to_string();
                return;
            }
        };
        let Some(descriptor) = actions.into_iter().find(|a| a.kind == kind) else {
            self.status = self.lf(
                "does_not_apply",
                &[
                    ("action", action_label(&self.locale, kind)),
                    ("target", &target),
                ],
            );
            return;
        };
        if let Permission::Denied(why) = &descriptor.permission {
            self.status = self.lf(
                "refused",
                &[("action", action_label(&self.locale, kind)), ("why", why)],
            );
            self.mgr
                .audit
                .record("gui", kind.id(), &target, "refused", why);
            return;
        }
        self.dialog = Some(Dialog {
            kind,
            target_id: target,
            descriptor,
            typed: String::new(),
        });
    }

    fn dialog_ready(&self) -> bool {
        match &self.dialog {
            None => false,
            Some(d) => {
                if d.kind == ActionKind::ChangeLabel {
                    !d.typed.trim().is_empty()
                } else {
                    !d.descriptor.requires_typed_confirmation || d.typed == d.target_id
                }
            }
        }
    }

    fn confirm_dialog(&mut self) {
        if !self.dialog_ready() {
            return;
        }
        let Some(d) = self.dialog.take() else { return };
        let mut req = ActionRequest::new(d.kind, &d.target_id, "gui");
        req.confirmed = true;
        if d.descriptor.requires_typed_confirmation {
            req.typed_confirmation = Some(d.typed.clone());
        }
        if d.kind == ActionKind::ChangeLabel {
            req.new_label = Some(d.typed.clone());
        }
        self.status = match self.mgr.execute(&req) {
            Ok(msg) => msg,
            Err(e) => format!(
                "{} {}: {e}",
                action_label(&self.locale, d.kind),
                d.target_id
            ),
        };
        // execute() refreshes the snapshot on success; keep selection.
        if self
            .selected_disk
            .as_ref()
            .map(|n| self.mgr.snapshot.find_disk(n).is_none())
            .unwrap_or(false)
        {
            self.selected_disk = self.mgr.snapshot.disks.first().map(|x| x.name.clone());
        }
    }

    fn move_disk_selection(&mut self, delta: i32) {
        let disks = &self.mgr.snapshot.disks;
        if disks.is_empty() {
            return;
        }
        let cur = self
            .selected_disk
            .as_ref()
            .and_then(|n| disks.iter().position(|d| &d.name == n))
            .unwrap_or(0) as i32;
        let next = (cur + delta).clamp(0, disks.len() as i32 - 1) as usize;
        let name = disks[next].name.clone();
        self.select_disk(&name);
    }
}

// ---------- localised enum labels ----------
// Library `label()` strings stay English for CLI/JSON/agent
// surfaces; the GUI maps the same enums through the catalog.

fn action_label(locale: &str, kind: ActionKind) -> &'static str {
    label(
        locale,
        match kind {
            ActionKind::Refresh => "action_refresh",
            ActionKind::Mount => "action_mount",
            ActionKind::Unmount => "action_unmount",
            ActionKind::CheckFilesystem => "action_check_filesystem",
            ActionKind::ChangeLabel => "action_change_label",
            ActionKind::Format => "action_format",
            ActionKind::CreatePartition => "action_create_partition",
            ActionKind::DeletePartition => "action_delete_partition",
            ActionKind::ResizePartition => "action_resize_partition",
        },
    )
}
fn risk_label(locale: &str, risk: Risk) -> &'static str {
    label(
        locale,
        match risk {
            Risk::ReadOnly => "risk_readonly",
            Risk::Safe => "risk_safe",
            Risk::Caution => "risk_caution",
            Risk::Destructive => "risk_destructive",
        },
    )
}
fn permission_label(locale: &str, perm: &Permission) -> String {
    match perm {
        Permission::Allowed => label(locale, "perm_allowed").into(),
        Permission::RequiresConfirmation => label(locale, "perm_confirm").into(),
        Permission::Denied(why) => label_filled(locale, "perm_denied", &[("why", why)]),
        Permission::NotImplemented(why) => {
            // The one library reason the GUI can name exactly;
            // other reasons stay as the library wrote them.
            let why =
                if why == "destructive actions are disabled by default in Crabby Disk Management" {
                    label(locale, "perm_disabled_why")
                } else {
                    why.as_str()
                };
            label_filled(locale, "perm_notimpl", &[("why", why)])
        }
    }
}
fn kind_label(locale: &str, kind: DiskKind) -> &'static str {
    label(
        locale,
        match kind {
            DiskKind::Physical => "kind_physical",
            DiskKind::Virtual => "kind_virtual",
            DiskKind::PersistentMemory => "kind_pmem",
            DiskKind::DeviceMapper => "kind_devmapper",
            DiskKind::Loop => "kind_loop",
            DiskKind::Unknown => "kind_unknown",
        },
    )
}
fn media_label_loc(locale: &str, disk: &Disk) -> &'static str {
    label(
        locale,
        match disk.rotational {
            Some(true) => "media_hdd",
            Some(false) => "media_ssd",
            None => "media_unknown",
        },
    )
}
fn health_short_loc(locale: &str, health: &Health) -> &'static str {
    label(
        locale,
        match health {
            Health::Unknown(_) => "health_unknown_short",
            Health::Signals(s) if s.attention().is_some() => "health_attention_short",
            Health::Signals(_) => "health_signals_short",
        },
    )
}
fn sort_label_loc(locale: &str, sort: VolumeSort) -> &'static str {
    label(
        locale,
        match sort {
            VolumeSort::UsedPct => "sort_used_pct",
            VolumeSort::Total => "sort_size",
            VolumeSort::Free => "sort_free",
            VolumeSort::MountPoint => "sort_mount",
        },
    )
}

// ---------- layout (shared by draw + click) ----------

struct Layout {
    theme_btns: [Rect; 3],
    locale_btn: Rect,
    refresh_btn: Rect,
    cards: [Rect; 4],
    disk_list: Rect,
    detail: Rect,
    map_bar: Rect,
    part_rows: Rect,
    volumes: Rect,
    mount_btn: Rect,
    check_btn: Rect,
    label_btn: Rect,
    format_btn: Rect,
    delete_btn: Rect,
    footer: Rect,
}

/// Density-scaled (was const 58.0 at 100%).
fn disk_row_h() -> f32 {
    58.0 / 40.0 * crabby_suite_ui::density_metrics().row_h
}
/// Density-scaled (was const 36.0 at 100%).
fn part_row_h() -> f32 {
    36.0 / 40.0 * crabby_suite_ui::density_metrics().row_h
}

fn layout(w: f32, h: f32) -> Layout {
    let pad = 24.0;
    let refresh_btn = Rect::new(w - pad - 112.0, 20.0, 112.0, 36.0);
    let tx = refresh_btn.x() - 12.0 - 64.0 * 3.0;
    let theme_btns = [
        Rect::new(tx, 20.0, 64.0, 36.0),
        Rect::new(tx + 64.0, 20.0, 64.0, 36.0),
        Rect::new(tx + 128.0, 20.0, 64.0, 36.0),
    ];
    let locale_btn = Rect::new(tx - 12.0 - 56.0, 20.0, 56.0, 36.0);
    let card_y = 84.0;
    let card_h = 104.0;
    let card_w = (w - pad * 2.0 - 36.0) / 4.0;
    let cards = [
        Rect::new(pad, card_y, card_w, card_h),
        Rect::new(pad + (card_w + 12.0), card_y, card_w, card_h),
        Rect::new(pad + (card_w + 12.0) * 2.0, card_y, card_w, card_h),
        Rect::new(pad + (card_w + 12.0) * 3.0, card_y, card_w, card_h),
    ];
    let main_y = card_y + card_h + 16.0;
    let footer_h = 76.0;
    let main_h = h - main_y - footer_h - 16.0;
    let disk_list = Rect::new(pad, main_y, 304.0, main_h);
    let detail = Rect::new(
        disk_list.right() + 16.0,
        main_y,
        w - pad - disk_list.right() - 16.0,
        main_h,
    );
    // Detail internals: title/meta, map bar, partition rows, volumes.
    let map_bar = Rect::new(
        detail.x() + 18.0,
        detail.y() + 96.0,
        detail.width() - 36.0,
        52.0,
    );
    let volumes_h = 118.0;
    let volumes = Rect::new(
        detail.x() + 18.0,
        detail.bottom() - volumes_h - 14.0,
        detail.width() - 36.0,
        volumes_h,
    );
    let part_rows = Rect::new(
        detail.x() + 18.0,
        map_bar.bottom() + 34.0,
        detail.width() - 36.0,
        (volumes.y() - 12.0) - (map_bar.bottom() + 34.0),
    );
    let footer = Rect::new(pad, h - footer_h - 8.0, w - pad * 2.0, footer_h);
    let delete_btn = Rect::new(footer.right() - 158.0, footer.bottom() - 42.0, 158.0, 38.0);
    let format_btn = Rect::new(
        delete_btn.x() - 12.0 - 128.0,
        footer.bottom() - 42.0,
        128.0,
        38.0,
    );
    let mount_btn = Rect::new(
        format_btn.x() - 12.0 - 138.0,
        footer.bottom() - 42.0,
        138.0,
        38.0,
    );
    let label_btn = Rect::new(
        mount_btn.x() - 12.0 - 118.0,
        footer.bottom() - 42.0,
        118.0,
        38.0,
    );
    let check_btn = Rect::new(
        label_btn.x() - 12.0 - 118.0,
        footer.bottom() - 42.0,
        118.0,
        38.0,
    );
    Layout {
        theme_btns,
        locale_btn,
        refresh_btn,
        cards,
        disk_list,
        detail,
        map_bar,
        part_rows,
        volumes,
        mount_btn,
        check_btn,
        label_btn,
        format_btn,
        delete_btn,
        footer,
    }
}

fn dialog_rect(w: f32, h: f32) -> Rect {
    let (dw, dh) = (540.0, 360.0);
    Rect::new((w - dw) / 2.0, (h - dh) / 2.0, dw, dh)
}

fn dialog_buttons(w: f32, h: f32) -> (Rect, Rect) {
    let d = dialog_rect(w, h);
    let confirm = Rect::new(
        d.right() - 24.0 - 190.0,
        d.bottom() - 24.0 - 40.0,
        190.0,
        40.0,
    );
    let cancel = Rect::new(confirm.x() - 12.0 - 110.0, confirm.y(), 110.0, 40.0);
    (cancel, confirm)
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

fn usage_bar(p: &mut Painter, r: Rect, usage: &Usage, track: Color) {
    p.rounded_rect(r, r.height() / 2.0, track);
    let fill = match usage.pressure() {
        Pressure::Normal => Color::rgb(0x2f, 0x81, 0xf7),
        Pressure::Warning => Color::rgb(0xf5, 0x9e, 0x0b),
        Pressure::Critical => Color::rgb(0xdc, 0x26, 0x26),
    };
    let w =
        (r.width() * (usage.used_pct().clamp(0.0, 100.0) / 100.0)).max(if usage.used_pct() > 0.0 {
            r.height()
        } else {
            0.0
        });
    if w > 0.0 {
        p.rounded_rect(
            Rect::new(r.x(), r.y(), w.min(r.width()), r.height()),
            r.height() / 2.0,
            fill,
        );
    }
}

fn badge(text: &Text, p: &mut Painter, x: f32, cy: f32, label: &str, fg: Color, bg: Color) -> f32 {
    let w = text.width(label, 11.0) + 14.0;
    let r = Rect::new(x, cy - 10.0, w, 20.0);
    p.rounded_rect(r, 10.0, bg);
    text.draw_center(p, label, r.center().x, cy + 4.0, 11.0, fg);
    x + w + 6.0
}

fn draw(app: &App, text: &Text, fb: &mut Framebuffer, w: f32, h: f32, scale: f32) {
    let t = &app.theme;
    let l = layout(w, h);
    let mut p = Painter::new(fb);
    p.set_scale(scale);
    let snap = &app.mgr.snapshot;

    suite::draw_background(&mut p, w, h, t.kind, &suite::palette(t.kind));

    // OS header band (shared suite chrome) drawn after subtitle below.
    let sub = app.lf(
        "subtitle",
        &[
            ("disks", &snap.disks.len().to_string()),
            ("parts", &snap.partition_count().to_string()),
            ("vols", &snap.mounted_volume_count().to_string()),
            ("cap", &human_bytes(snap.total_capacity_bytes())),
        ],
    );

    suite::draw_os_header_ex(
        &mut p,
        w,
        app.l("window_title"),
        &sub,
        t.kind,
        &suite::palette(t.kind),
        l.theme_btns,
        l.locale_btn.x(),
        Some((
            app.l("refresh"),
            l.refresh_btn,
            l.refresh_btn.contains(app.hover),
            false,
        )),
        &|p, s, x, y, size, c| text.draw(p, s, x, y, size, c),
        &|s, size| text.width(s, size),
    );
    // Language cycle button (EN/FR/DE/ES), ghost like Refresh.
    {
        let pal = suite::palette(t.kind);
        let r = l.locale_btn;
        p.rounded_rect(
            r,
            6.0,
            if r.contains(app.hover) {
                pal.hover
            } else {
                pal.key
            },
        );
        p.border(r, 6.0, 1.0, pal.border);
        text.draw_center(
            &mut p,
            &app.locale.to_uppercase(),
            r.center().x,
            r.center().y + 4.5,
            13.0,
            pal.on_chrome,
        );
    }

    draw_cards(app, text, &mut p, &l);
    draw_disk_list(app, text, &mut p, &l);
    draw_detail(app, text, &mut p, &l);
    draw_footer(app, text, &mut p, &l);
    if app.dialog.is_some() {
        draw_dialog(app, text, &mut p, w, h);
    }
}

fn draw_cards(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    let t = &app.theme;
    let snap = &app.mgr.snapshot;

    // Capacity card.
    let r = l.cards[0];
    panel(app, p, r, t.radius_lg);
    text.draw(
        p,
        app.l("total_capacity"),
        r.x() + 16.0,
        r.y() + 26.0,
        12.0,
        t.text_muted,
    );
    text.draw(
        p,
        &human_bytes(snap.total_capacity_bytes()),
        r.x() + 16.0,
        r.y() + 62.0,
        30.0,
        t.text,
    );
    text.draw(
        p,
        &text.fit(
            &app.lf("across_disks", &[("n", &snap.disks.len().to_string())]),
            12.0,
            r.width() - 32.0,
        ),
        r.x() + 16.0,
        r.y() + 86.0,
        12.0,
        t.text_muted,
    );

    // Mounted volumes + root free.
    let r = l.cards[1];
    panel(app, p, r, t.radius_lg);
    text.draw(
        p,
        app.l("mounted_volumes"),
        r.x() + 16.0,
        r.y() + 26.0,
        12.0,
        t.text_muted,
    );
    text.draw(
        p,
        &snap.mounted_volume_count().to_string(),
        r.x() + 16.0,
        r.y() + 62.0,
        30.0,
        t.text,
    );
    let root_line = match snap.usage_at("/") {
        Some(u) => app.lf(
            "root_free",
            &[
                ("free", &human_bytes(u.available_bytes)),
                ("total", &human_bytes(u.total_bytes)),
                ("pct", &format!("{:.0}", u.used_pct())),
            ],
        ),
        None => app.l("root_unavailable").into(),
    };
    text.draw(
        p,
        &root_line,
        r.x() + 16.0,
        r.y() + 86.0,
        12.0,
        t.text_muted,
    );
    if let Some(u) = snap.usage_at("/") {
        usage_bar(
            p,
            Rect::new(
                r.x() + r.width() * 0.52,
                r.y() + 34.0,
                r.width() * 0.40,
                10.0,
            ),
            &u,
            t.control_hover,
        );
    }

    // Partitions + unallocated.
    let r = l.cards[2];
    panel(app, p, r, t.radius_lg);
    text.draw(
        p,
        app.l("partitions"),
        r.x() + 16.0,
        r.y() + 26.0,
        12.0,
        t.text_muted,
    );
    text.draw(
        p,
        &snap.partition_count().to_string(),
        r.x() + 16.0,
        r.y() + 62.0,
        30.0,
        t.text,
    );
    let unalloc: u64 = snap
        .disks
        .iter()
        .filter(|d| !d.partitions.is_empty())
        .fold(0u64, |a, d| a.saturating_add(d.unallocated_bytes()));
    text.draw(
        p,
        &text.fit(
            &app.lf("unallocated", &[("size", &human_bytes(unalloc))]),
            12.0,
            r.width() - 32.0,
        ),
        r.x() + 16.0,
        r.y() + 86.0,
        12.0,
        t.text_muted,
    );

    // Disk I/O + drive-health card: live I/O rates/history plus
    // real kernel health signals from sysfs, labelled as such.
    // No SMART verdict is claimed (health logs need privileged
    // ioctls this tool does not perform).
    let r = l.cards[3];
    panel(app, p, r, t.radius_lg);
    text.draw(
        p,
        app.l("disk_io_health"),
        r.x() + 16.0,
        r.y() + 26.0,
        12.0,
        t.text_muted,
    );
    let disks = &app.mgr.snapshot.disks;
    let attention = disks.iter().find(|d| d.health.needs_attention());
    let with_signals = disks
        .iter()
        .filter(|d| matches!(d.health, Health::Signals(_)))
        .count();
    text.draw(
        p,
        &format!(
            "{} / {}",
            human_rate(app.io.total_read_bps()),
            human_rate(app.io.total_write_bps())
        ),
        r.x() + 16.0,
        r.y() + 58.0,
        21.0,
        t.text,
    );
    let health_line = if let Some(d) = attention {
        app.lf(
            "health_attention",
            &[("name", &d.name), ("detail", &d.health.label())],
        )
    } else if with_signals > 0 {
        app.lf("health_signals", &[("n", &with_signals.to_string())])
    } else {
        app.l("health_unknown_line").to_string()
    };
    text.draw(
        p,
        &text.fit(&health_line, 12.0, r.width() - 32.0),
        r.x() + 16.0,
        r.y() + 80.0,
        12.0,
        t.text_muted,
    );
    // Warning triangle only when something actually needs
    // attention (or nothing could be read) — not for the normal
    // "kernel signals, no SMART verdict" state.
    if attention.is_some() || with_signals == 0 {
        draw_warning_icon(
            p,
            r.right() - 30.0,
            r.y() + 42.0,
            15.0,
            Color::rgb(0xf5, 0x9e, 0x0b),
            Color::WHITE,
        );
    }
    // Dual sparkline (read orange, write blue), peak-scaled.
    let g = Rect::new(r.x() + 16.0, r.bottom() - 22.0, r.width() - 32.0, 10.0);
    p.line(
        Point::new(g.x(), g.bottom()),
        Point::new(g.right(), g.bottom()),
        1.0,
        t.border,
    );
    for (hist, color) in [
        (app.io.read_history.scaled_pct(), BRAND),
        (
            app.io.write_history.scaled_pct(),
            Color::rgb(0x2f, 0x81, 0xf7),
        ),
    ] {
        if hist.len() < 2 {
            continue;
        }
        let n = hist.len();
        let pt = |i: usize| {
            Point::new(
                g.x() + g.width() * i as f32 / (n - 1).max(1) as f32,
                g.bottom() - hist[i].clamp(0.0, 100.0) / 100.0 * g.height(),
            )
        };
        for i in 1..n {
            p.line(pt(i - 1), pt(i), 1.8, color);
        }
    }
}

fn draw_disk_list(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    let t = &app.theme;
    panel(app, p, l.disk_list, t.radius_lg);
    text.draw(
        p,
        &app.l("disks").to_uppercase(),
        l.disk_list.x() + 16.0,
        l.disk_list.y() + 26.0,
        12.0,
        t.text_muted,
    );
    let disks = &app.mgr.snapshot.disks;
    if disks.is_empty() {
        let msg = if app.mgr.snapshot.note.is_empty() {
            app.l("no_disks")
        } else {
            &app.mgr.snapshot.note
        };
        for (i, line) in text
            .wrap(msg, 13.0, l.disk_list.width() - 32.0, 6)
            .iter()
            .enumerate()
        {
            text.draw(
                p,
                line,
                l.disk_list.x() + 16.0,
                l.disk_list.y() + 54.0 + i as f32 * 19.0,
                13.0,
                t.text_muted,
            );
        }
        return;
    }
    let max_rows = (((l.disk_list.height() - 44.0) / disk_row_h()).floor() as usize).max(1);
    p.push_clip(Rect::new(
        l.disk_list.x() + 1.0,
        l.disk_list.y() + 36.0,
        l.disk_list.width() - 2.0,
        l.disk_list.height() - 40.0,
    ));
    for (i, disk) in disks.iter().take(max_rows).enumerate() {
        let r = Rect::new(
            l.disk_list.x() + 8.0,
            l.disk_list.y() + 38.0 + i as f32 * disk_row_h(),
            l.disk_list.width() - 16.0,
            disk_row_h() - 4.0,
        );
        let selected = app.selected_disk.as_deref() == Some(disk.name.as_str());
        suite::list_row(
            p,
            r,
            &suite::palette(t.kind),
            r.contains(app.hover),
            selected,
        );
        let icon_color = if selected { BRAND } else { t.text_muted };
        draw_disk_icon(
            p,
            r.x() + 26.0,
            r.center().y,
            15.0,
            icon_color,
            if t.is_glass() || t.kind == ThemeKind::Dark {
                Color::rgb(0x1b, 0x1b, 0x1b)
            } else {
                Color::WHITE
            },
        );
        let tx = r.x() + 52.0;
        let title = text.fit(&disk.display_name(), 14.0, r.right() - tx - 70.0);
        text.draw(p, &title, tx, r.y() + 22.0, 14.0, t.text);
        text.draw_right(
            p,
            &human_bytes(disk.size_bytes),
            r.right() - 12.0,
            r.y() + 22.0,
            14.0,
            t.text,
        );
        let mut meta = format!(
            "{}  ·  {}",
            kind_label(&app.locale, disk.kind),
            disk.device_path()
        );
        if disk.partitions.len() > 1 {
            meta.push_str(&format!(
                "  ·  {}",
                app.lf(
                    "partition_count",
                    &[("n", &disk.partitions.len().to_string())]
                )
            ));
        } else if disk.partitions.len() == 1 {
            meta.push_str(&format!("  ·  {}", app.l("partition_one")));
        }
        text.draw(
            p,
            &text.fit(&meta, 12.0, r.right() - tx - 30.0),
            tx,
            r.y() + 42.0,
            12.0,
            t.text_muted,
        );
        // Badges at the right of the meta line would collide with
        // long paths; put state dots instead: green mounted,
        // amber read-only, grey idle.
        let dot = if disk.read_only {
            Color::rgb(0xf5, 0x9e, 0x0b)
        } else if disk.is_mounted() {
            Color::rgb(0x22, 0xc5, 0x5e)
        } else {
            t.text_faint
        };
        p.circle(Point::new(r.right() - 16.0, r.y() + 38.0), 4.0, dot);
    }
    p.pop_clip();
    if disks.len() > max_rows {
        text.draw(
            p,
            &app.lf(
                "more_disks",
                &[("n", &(disks.len() - max_rows).to_string())],
            ),
            l.disk_list.x() + 16.0,
            l.disk_list.bottom() - 12.0,
            12.0,
            t.text_faint,
        );
    }
}

fn segment_color(i: usize, is_unallocated: bool, t: &Theme) -> Color {
    if is_unallocated {
        t.control_hover
    } else {
        SEGMENT_COLORS[i % SEGMENT_COLORS.len()]
    }
}

fn draw_detail(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    let t = &app.theme;
    panel(app, p, l.detail, t.radius_lg);
    let Some(disk) = app.disk() else {
        text.draw_center(
            p,
            app.l("select_disk"),
            l.detail.center().x,
            l.detail.center().y,
            14.0,
            t.text_muted,
        );
        return;
    };
    let x = l.detail.x() + 18.0;
    text.draw(
        p,
        &text.fit(&disk.display_name(), 19.0, l.detail.width() - 220.0),
        x,
        l.detail.y() + 32.0,
        19.0,
        t.text,
    );
    text.draw_right(
        p,
        &human_bytes(disk.size_bytes),
        l.detail.right() - 18.0,
        l.detail.y() + 32.0,
        19.0,
        t.text,
    );
    let mut meta = format!(
        "{}  ·  {}  ·  {}",
        kind_label(&app.locale, disk.kind),
        disk.device_path(),
        media_label_loc(&app.locale, disk)
    );
    if let Some(v) = &disk.vendor {
        if !v.starts_with("0x") {
            meta.push_str(&format!("  ·  {v}"));
        }
    }
    text.draw(
        p,
        &text.fit(&meta, 13.0, l.detail.width() - 36.0),
        x,
        l.detail.y() + 54.0,
        13.0,
        t.text_muted,
    );
    // Badges: removable / read-only / system / health.
    let mut bx = x;
    let by = l.detail.y() + 74.0;
    if disk.removable {
        bx = badge(text, p, bx, by, app.l("removable"), t.text, t.control_hover);
    }
    if disk.read_only {
        bx = badge(
            text,
            p,
            bx,
            by,
            app.l("read_only"),
            Color::WHITE,
            Color::rgb(0xf5, 0x9e, 0x0b),
        );
    }
    if disk.has_system_mount() {
        bx = badge(
            text,
            p,
            bx,
            by,
            app.l("system_disk"),
            Color::WHITE,
            Color::rgb(0xdc, 0x26, 0x26),
        );
    }
    let _ = badge(
        text,
        p,
        bx,
        by,
        &app.lf(
            "health",
            &[("v", health_short_loc(&app.locale, &disk.health))],
        ),
        t.text_muted,
        t.control_hover,
    );

    // Graphical partition map.
    let segs = partition_map(disk);
    let bar = l.map_bar;
    p.rounded_rect(bar, 10.0, t.control_hover);
    let mut sx = bar.x();
    for (i, seg) in segs.iter().enumerate() {
        let sw = bar.width() * seg.fraction;
        let r = Rect::new(
            sx + 1.0,
            bar.y() + 1.0,
            (sw - 2.0).max(2.0),
            bar.height() - 2.0,
        );
        let is_unalloc = seg.partition.is_none();
        let selected =
            seg.partition.is_some() && app.selected_part.as_deref() == seg.partition.as_deref();
        let seg_col = segment_color(i, is_unalloc, t);
        p.rounded_rect_gradient(
            r,
            8.0,
            seg_col.lerp(Color::WHITE, 0.16),
            seg_col.lerp(Color::BLACK, 0.10),
        );
        p.fill_rect(
            Rect::new(r.x() + 8.0, r.y() + 1.0, (r.width() - 16.0).max(0.0), 1.0),
            Color::WHITE.with_alpha(90),
        );
        if selected {
            p.border(r, 8.0, 2.5, Color::WHITE);
            p.border(
                Rect::new(r.x() - 2.0, r.y() - 2.0, r.width() + 4.0, r.height() + 4.0),
                10.0,
                1.5,
                BRAND,
            );
        }
        if sw > 74.0 {
            let fg = if is_unalloc {
                t.text_muted
            } else {
                Color::WHITE
            };
            text.draw_center(
                p,
                &text.fit(&seg.label, 13.0, sw - 12.0),
                r.center().x,
                r.center().y - 2.0,
                13.0,
                fg,
            );
            text.draw_center(
                p,
                &human_bytes(seg.size_bytes),
                r.center().x,
                r.center().y + 16.0,
                12.0,
                fg,
            );
        } else if sw > 34.0 {
            let fg = if is_unalloc {
                t.text_muted
            } else {
                Color::WHITE
            };
            text.draw_center(
                p,
                &text.fit(&seg.label, 11.0, sw - 6.0),
                r.center().x,
                r.center().y + 4.0,
                11.0,
                fg,
            );
        }
        sx += sw;
    }
    p.border(bar, 10.0, 1.0, t.border);

    draw_partition_rows(app, text, p, l, disk);
    draw_volumes(app, text, p, l);
}

fn draw_partition_rows(app: &App, text: &Text, p: &mut Painter, l: &Layout, disk: &Disk) {
    let t = &app.theme;
    let area = l.part_rows;
    // Column layout inside the rows area.
    let name_x = area.x() + 14.0;
    let fs_x = area.x() + area.width() * 0.30;
    let size_r = area.x() + area.width() * 0.46;
    let bar_x = area.x() + area.width() * 0.49;
    let bar_w = area.width() * 0.20;
    let free_r = area.x() + area.width() * 0.82;
    let mount_x = area.x() + area.width() * 0.84;

    let hy = area.y() + 14.0;
    for (label, x, right, max_w) in [
        (app.l("col_partition"), name_x, false, fs_x - name_x - 8.0),
        (
            app.l("col_filesystem"),
            fs_x,
            false,
            size_r - fs_x - text.width("150 GiB", 13.0) - 8.0,
        ),
        (app.l("col_size"), size_r, true, area.width() * 0.16),
        (app.l("col_used"), bar_x, false, bar_w),
        (app.l("col_free"), free_r, true, area.width() * 0.16),
        (
            app.l("col_mount"),
            mount_x,
            false,
            area.right() - mount_x - 8.0,
        ),
    ] {
        let label = text.fit(label, 12.0, max_w.max(24.0));
        if right {
            text.draw_right(p, &label, x, hy, 12.0, t.text_muted);
        } else {
            text.draw(p, &label, x, hy, 12.0, t.text_muted);
        }
    }
    p.line(
        Point::new(area.x() + 6.0, area.y() + 22.0),
        Point::new(area.right() - 6.0, area.y() + 22.0),
        1.0,
        t.border,
    );

    // Rows: partitions, or one whole-device row when there is no
    // partition table.
    struct Row {
        name: String,
        fs: String,
        size: u64,
        usage: Option<Usage>,
        mount: String,
        selectable: Option<String>,
        color_idx: usize,
    }
    let rows: Vec<Row> = if disk.partitions.is_empty() {
        vec![Row {
            name: disk.display_name(),
            fs: disk
                .filesystem
                .clone()
                .unwrap_or_else(|| app.l("unknown").into()),
            size: disk.size_bytes,
            usage: disk.usage,
            mount: if disk.mount_points.is_empty() {
                app.l("not_mounted").into()
            } else {
                disk.mount_points.join(", ")
            },
            selectable: None,
            color_idx: 0,
        }]
    } else {
        disk.partitions
            .iter()
            .enumerate()
            .map(|(i, part)| Row {
                name: part.display_name(),
                fs: part
                    .filesystem
                    .clone()
                    .unwrap_or_else(|| app.l("unknown").into()),
                size: part.size_bytes,
                usage: part.usage,
                mount: if part.mount_points.is_empty() {
                    app.l("not_mounted").into()
                } else {
                    short_mounts(&part.mount_points)
                },
                selectable: Some(part.name.clone()),
                color_idx: i,
            })
            .collect()
    };

    let max_rows = (((area.height() - 28.0) / part_row_h()).floor() as usize).max(1);
    for (i, row) in rows.iter().take(max_rows).enumerate() {
        let r = Rect::new(
            area.x() + 4.0,
            area.y() + 26.0 + i as f32 * part_row_h(),
            area.width() - 8.0,
            part_row_h() - 3.0,
        );
        let selected =
            row.selectable.is_some() && app.selected_part.as_deref() == row.selectable.as_deref();
        suite::list_row(
            p,
            r,
            &suite::palette(t.kind),
            r.contains(app.hover),
            selected,
        );
        let base = r.center().y + 5.0;
        p.rounded_rect(
            Rect::new(name_x - 2.0, r.center().y - 7.0, 14.0, 14.0),
            4.0,
            SEGMENT_COLORS[row.color_idx % SEGMENT_COLORS.len()],
        );
        text.draw(
            p,
            &text.fit(&row.name, 14.0, fs_x - name_x - 26.0),
            name_x + 20.0,
            base,
            14.0,
            t.text,
        );
        text.draw(p, &row.fs, fs_x, base, 13.0, t.text_muted);
        text.draw_right(p, &human_bytes(row.size), size_r, base, 13.0, t.text);
        match &row.usage {
            Some(u) => {
                usage_bar(
                    p,
                    Rect::new(bar_x, r.center().y - 5.0, bar_w, 10.0),
                    u,
                    t.control_hover,
                );
                text.draw(
                    p,
                    &format!("{:.0}%", u.used_pct()),
                    bar_x + bar_w + 8.0,
                    base,
                    12.0,
                    t.text_muted,
                );
                text.draw_right(
                    p,
                    &human_bytes(u.available_bytes),
                    free_r,
                    base,
                    13.0,
                    t.text,
                );
            }
            None => {
                text.draw(p, "-", bar_x, base, 13.0, t.text_faint);
                text.draw_right(p, "-", free_r, base, 13.0, t.text_faint);
            }
        }
        text.draw(
            p,
            &text.fit(&row.mount, 13.0, area.right() - mount_x - 10.0),
            mount_x,
            base,
            13.0,
            if row.mount == app.l("not_mounted") {
                t.text_faint
            } else {
                t.text
            },
        );
    }
    if rows.len() > max_rows {
        text.draw(
            p,
            &app.lf(
                "more_partitions",
                &[("n", &(rows.len() - max_rows).to_string())],
            ),
            name_x,
            area.bottom() - 4.0,
            12.0,
            t.text_faint,
        );
    }
}

fn draw_volumes(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    let t = &app.theme;
    let area = l.volumes;
    p.line(
        Point::new(area.x(), area.y()),
        Point::new(area.right(), area.y()),
        1.0,
        t.border,
    );
    text.draw(
        p,
        app.l("mounted_volumes"),
        area.x(),
        area.y() + 20.0,
        12.0,
        t.text_muted,
    );
    let cap = capacity_summary(&app.mgr.snapshot);
    text.draw_right(
        p,
        &app.lf(
            "sort_line",
            &[
                ("used", &human_bytes(cap.used_bytes)),
                ("total", &human_bytes(cap.total_bytes)),
                ("pct", &format!("{:.0}", cap.used_pct())),
                ("sort", sort_label_loc(&app.locale, app.vol_sort)),
            ],
        ),
        area.right(),
        area.y() + 20.0,
        12.0,
        t.text_faint,
    );
    // Root first, then largest first: the volumes a user is
    // looking for, not every small tmpfs.
    let mut vols: Vec<&Volume> = app.mgr.snapshot.volumes.iter().collect();
    sort_volumes(
        &mut vols,
        app.vol_sort,
        app.vol_sort != VolumeSort::MountPoint,
    );
    // One row per source device: bind mounts of the same volume
    // (common in containers) collapse to their first mount point.
    let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
    vols.retain(|v| seen.insert(v.source.as_str()));
    let max_rows = 4;
    for (i, v) in vols.iter().take(max_rows).enumerate() {
        let y = area.y() + 42.0 + i as f32 * 20.0;
        let label = format!("{}  ({}, {})", v.mount_point, v.source, v.filesystem);
        text.draw(
            p,
            &text.fit(&label, 13.0, area.width() * 0.55),
            area.x(),
            y,
            13.0,
            t.text,
        );
        if let Some(u) = &v.usage {
            usage_bar(
                p,
                Rect::new(
                    area.x() + area.width() * 0.57,
                    y - 9.0,
                    area.width() * 0.11,
                    9.0,
                ),
                u,
                t.control_hover,
            );
            text.draw_right(
                p,
                &app.lf(
                    "free_of",
                    &[
                        ("free", &human_bytes(u.available_bytes)),
                        ("total", &human_bytes(u.total_bytes)),
                        ("pct", &format!("{:.0}", u.used_pct())),
                    ],
                ),
                area.right(),
                y,
                12.0,
                t.text_muted,
            );
        } else {
            text.draw_right(
                p,
                app.l("usage_unavailable"),
                area.right(),
                y,
                12.0,
                t.text_faint,
            );
        }
    }
    if vols.len() > max_rows {
        text.draw(
            p,
            &app.lf(
                "more_volumes",
                &[(
                    "n",
                    &app.mgr
                        .snapshot
                        .volumes
                        .len()
                        .saturating_sub(max_rows)
                        .to_string(),
                )],
            ),
            area.x(),
            area.y() + 42.0 + max_rows as f32 * 20.0,
            12.0,
            t.text_faint,
        );
    }
    if vols.is_empty() {
        text.draw(
            p,
            app.l("no_volumes"),
            area.x(),
            area.y() + 42.0,
            13.0,
            t.text_muted,
        );
    }
}

fn draw_footer(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    let t = &app.theme;
    let f = l.footer;
    let detail = match (app.disk(), app.partition()) {
        (Some(d), Some(part)) => format!(
            "{} {} {}  ·  {}  ·  {}{}  ·  {}{}",
            part.display_name(),
            app.l("on_disk"),
            d.name,
            human_bytes(part.size_bytes),
            part.filesystem
                .as_deref()
                .unwrap_or_else(|| app.l("filesystem_unknown")),
            part.label
                .as_ref()
                .map(|l| format!("  ·  {} {l}", app.l("label_word")))
                .unwrap_or_default(),
            if part.mount_points.is_empty() {
                app.l("not_mounted").to_string()
            } else {
                app.lf("mounted_at", &[("pts", &part.mount_points.join(", "))])
            },
            part.usage
                .map(|u| format!(
                    "  ·  {}",
                    app.lf(
                        "free_used",
                        &[
                            ("free", &human_bytes(u.available_bytes)),
                            ("pct", &format!("{:.0}", u.used_pct())),
                        ],
                    )
                ))
                .unwrap_or_default(),
        ),
        (Some(d), None) => format!(
            "{}  ·  {}  ·  {}  ·  {}",
            d.display_name(),
            human_bytes(d.size_bytes),
            kind_label(&app.locale, d.kind),
            d.health.label()
        ),
        _ => app.l("no_disk_selected").into(),
    };
    text.draw(
        p,
        &text.fit(&detail, 13.0, f.width()),
        f.x(),
        f.y() + 18.0,
        13.0,
        t.text_muted,
    );
    text.draw(
        p,
        &text.fit(&app.status, 13.0, l.check_btn.x() - f.x() - 16.0),
        f.x(),
        f.bottom() - 18.0,
        13.0,
        t.text_faint,
    );

    // Mount/Unmount (contextual, runnable) + destructive pair
    // (outlined danger with a lock: gated and disabled).
    let target_mounted = app
        .partition()
        .map(|p| p.is_mounted())
        .or_else(|| {
            app.disk()
                .map(|d| d.is_mounted() && d.partitions.is_empty())
        })
        .unwrap_or(false);
    let mb = l.mount_btn;
    p.rounded_rect(
        mb,
        10.0,
        if mb.contains(app.hover) {
            t.control_hover
        } else {
            t.control
        },
    );
    p.border(mb, 10.0, 1.0, t.border);
    text.draw_center(
        p,
        &text.fit(
            if target_mounted {
                app.l("unmount_btn")
            } else {
                app.l("mount_btn")
            },
            14.0,
            mb.width() - 16.0,
        ),
        mb.center().x,
        mb.center().y + 5.0,
        14.0,
        t.text,
    );
    for (btn, label) in [
        (l.check_btn, app.l("check_btn")),
        (l.label_btn, app.l("label_btn")),
    ] {
        p.rounded_rect(
            btn,
            10.0,
            if btn.contains(app.hover) {
                t.control_hover
            } else {
                t.control
            },
        );
        p.border(btn, 10.0, 1.0, t.border);
        text.draw_center(
            p,
            &text.fit(label, 14.0, btn.width() - 16.0),
            btn.center().x,
            btn.center().y + 5.0,
            14.0,
            t.text,
        );
    }
    for (btn, label) in [
        (l.format_btn, app.l("format_btn")),
        (l.delete_btn, app.l("delete_btn")),
    ] {
        p.rounded_rect(
            btn,
            10.0,
            if btn.contains(app.hover) {
                t.danger.with_alpha(30)
            } else {
                t.control
            },
        );
        p.border(btn, 10.0, 1.0, t.danger.with_alpha(170));
        draw_lock_icon(
            p,
            btn.x() + 20.0,
            btn.center().y - 2.0,
            t.danger.with_alpha(200),
        );
        text.draw_center(
            p,
            &text.fit(label, 14.0, btn.width() - 44.0),
            btn.center().x + 10.0,
            btn.center().y + 5.0,
            14.0,
            t.danger,
        );
    }
}

/// Confirmation dialog. Always opaque, even in Glass: chrome may be
/// glass, but a data-destruction prompt must be unmistakable.
fn draw_dialog(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    let t = &app.theme;
    let Some(d) = &app.dialog else { return };
    p.rounded_rect(Rect::new(0.0, 0.0, w, h), 0.0, Color::BLACK.with_alpha(150));
    let r = dialog_rect(w, h);
    let destructive = d.kind.is_destructive();
    // Opaque surface in every theme.
    let surface = match t.kind {
        ThemeKind::Light => Color::WHITE,
        ThemeKind::Dark | ThemeKind::Glass => Color::rgb(0x24, 0x24, 0x28),
    };
    let ink = match t.kind {
        ThemeKind::Light => Color::rgb(0x1b, 0x1b, 0x1b),
        ThemeKind::Dark | ThemeKind::Glass => Color::rgb(0xf2, 0xf2, 0xf2),
    };
    let muted = match t.kind {
        ThemeKind::Light => Color::rgb(0x5d, 0x5d, 0x5d),
        ThemeKind::Dark | ThemeKind::Glass => Color::rgb(0xb8, 0xb8, 0xb8),
    };
    p.shadow(
        r,
        16.0,
        Point::new(0.0, 10.0),
        28.0,
        Color::BLACK.with_alpha(160),
    );
    p.rounded_rect(r, 16.0, surface);
    p.border(
        r,
        16.0,
        2.0,
        if destructive {
            Color::rgb(0xdc, 0x26, 0x26)
        } else {
            t.border
        },
    );

    let x = r.x() + 28.0;
    if destructive {
        draw_warning_icon(
            p,
            x + 16.0,
            r.y() + 44.0,
            17.0,
            Color::rgb(0xdc, 0x26, 0x26),
            Color::WHITE,
        );
    } else {
        draw_disk_icon(p, x + 16.0, r.y() + 44.0, 16.0, BRAND, Color::WHITE);
    }
    let title = if destructive {
        format!(
            "{} {} - {}",
            action_label(&app.locale, d.kind),
            d.target_id,
            app.l("dangerous")
        )
    } else {
        format!("{} {}?", action_label(&app.locale, d.kind), d.target_id)
    };
    text.draw(p, &title, x + 48.0, r.y() + 52.0, 20.0, ink);

    let explanation = {
        let target = if d.target_id.starts_with('/') {
            d.target_id.clone()
        } else {
            format!("/dev/{}", d.target_id)
        };
        match d.kind {
            ActionKind::Format
            | ActionKind::CreatePartition
            | ActionKind::DeletePartition
            | ActionKind::ResizePartition => app.lf(
                "expl_destructive",
                &[
                    ("action", action_label(&app.locale, d.kind)),
                    ("target", &d.target_id),
                ],
            ),
            ActionKind::Mount => app.lf("expl_mount", &[("target", &target)]),
            ActionKind::Unmount => app.lf("expl_unmount", &[("target", &target)]),
            ActionKind::CheckFilesystem => app.lf("expl_check", &[("target", &target)]),
            ActionKind::ChangeLabel => app.lf("expl_label", &[("target", &target)]),
            ActionKind::Refresh => d.descriptor.explanation.clone(),
        }
    };
    let mut y = r.y() + 86.0;
    for line in text.wrap(&explanation, 14.0, r.width() - 56.0, 4) {
        text.draw(p, &line, x, y, 14.0, muted);
        y += 20.0;
    }
    y += 6.0;
    let risk_line = format!(
        "{}: {}  ·  {}: {}",
        app.l("risk"),
        risk_label(&app.locale, d.descriptor.risk),
        app.l("permission"),
        permission_label(&app.locale, &d.descriptor.permission)
    );
    for line in text.wrap(&risk_line, 13.0, r.width() - 56.0, 3) {
        text.draw(
            p,
            &line,
            x,
            y,
            13.0,
            if destructive {
                Color::rgb(0xdc, 0x26, 0x26)
            } else {
                muted
            },
        );
        y += 19.0;
    }

    if d.descriptor.requires_typed_confirmation || d.kind == ActionKind::ChangeLabel {
        y += 10.0;
        text.draw(
            p,
            &if d.kind == ActionKind::ChangeLabel {
                app.l("new_label").to_string()
            } else {
                app.lf("type_exactly", &[("id", &d.target_id)])
            },
            x,
            y,
            14.0,
            ink,
        );
        let input = Rect::new(x, y + 12.0, r.width() - 56.0, 42.0);
        p.rounded_rect(input, 10.0, surface);
        p.border(
            input,
            10.0,
            1.5,
            if d.typed == d.target_id
                || (d.kind == ActionKind::ChangeLabel && !d.typed.trim().is_empty())
            {
                Color::rgb(0x22, 0xc5, 0x5e)
            } else {
                Color::rgb(0xdc, 0x26, 0x26).with_alpha(160)
            },
        );
        if d.typed.is_empty() {
            text.draw(
                p,
                &d.target_id,
                input.x() + 14.0,
                input.center().y + 5.0,
                15.0,
                muted.with_alpha(140),
            );
        } else {
            text.draw(
                p,
                &d.typed,
                input.x() + 14.0,
                input.center().y + 5.0,
                15.0,
                ink,
            );
            let caret_x = input.x() + 14.0 + text.width(&d.typed, 15.0) + 2.0;
            p.line(
                Point::new(caret_x, input.center().y - 9.0),
                Point::new(caret_x, input.center().y + 9.0),
                1.6,
                ink,
            );
        }
        for (i, line) in text
            .wrap(
                if d.kind == ActionKind::ChangeLabel {
                    app.l("setlabel_note")
                } else {
                    app.l("disabled_note")
                },
                12.5,
                r.width() - 56.0,
                2,
            )
            .iter()
            .enumerate()
        {
            text.draw(
                p,
                line,
                x,
                input.bottom() + 24.0 + i as f32 * 17.0,
                12.5,
                muted,
            );
        }
    }

    let (cancel, confirm) = dialog_buttons(w, h);
    p.rounded_rect(cancel, 10.0, surface);
    p.border(cancel, 10.0, 1.0, muted.with_alpha(160));
    text.draw_center(
        p,
        app.l("cancel"),
        cancel.center().x,
        cancel.center().y + 5.0,
        14.0,
        ink,
    );
    let ready = app.dialog_ready();
    let confirm_bg = if destructive {
        Color::rgb(0xdc, 0x26, 0x26).with_alpha(if ready { 255 } else { 90 })
    } else if ready {
        BRAND
    } else {
        BRAND.with_alpha(90)
    };
    p.rounded_rect(confirm, 10.0, confirm_bg);
    let confirm_label = if destructive {
        format!(
            "{} {}",
            action_label(&app.locale, d.kind),
            app.l("disabled_suffix")
        )
    } else {
        action_label(&app.locale, d.kind).to_string()
    };
    text.draw_center(
        p,
        &confirm_label,
        confirm.center().x,
        confirm.center().y + 5.0,
        14.0,
        Color::WHITE,
    );
}

// ---------- input ----------

fn click(app: &mut App, x: f32, y: f32, w: f32, h: f32) {
    let pt = Point::new(x, y);
    // Dialog captures all clicks while open.
    if app.dialog.is_some() {
        let (cancel, confirm) = dialog_buttons(w, h);
        if cancel.contains(pt) {
            app.dialog = None;
            app.status = app.l("cancelled").into();
        } else if confirm.contains(pt) {
            app.confirm_dialog();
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
    if l.locale_btn.contains(pt) {
        app.cycle_locale();
        return;
    }
    if l.mount_btn.contains(pt) {
        let mounted = app
            .partition()
            .map(|p| p.is_mounted())
            .or_else(|| {
                app.disk()
                    .map(|d| d.is_mounted() && d.partitions.is_empty())
            })
            .unwrap_or(false);
        app.request_action(if mounted {
            ActionKind::Unmount
        } else {
            ActionKind::Mount
        });
        return;
    }
    if l.check_btn.contains(pt) {
        app.request_action(ActionKind::CheckFilesystem);
        return;
    }
    if l.label_btn.contains(pt) {
        app.request_action(ActionKind::ChangeLabel);
        return;
    }
    if l.format_btn.contains(pt) {
        app.request_action(ActionKind::Format);
        return;
    }
    if l.delete_btn.contains(pt) {
        app.request_action(ActionKind::DeletePartition);
        return;
    }
    if l.volumes.contains(pt) && y < l.volumes.y() + 28.0 {
        app.vol_sort = app.vol_sort.next();
        app.status = app.lf(
            "volumes_sorted",
            &[("sort", sort_label_loc(&app.locale, app.vol_sort))],
        );
        return;
    }
    // Disk list rows.
    if l.disk_list.contains(pt) && y > l.disk_list.y() + 36.0 {
        let idx = ((y - l.disk_list.y() - 38.0) / disk_row_h())
            .floor()
            .max(0.0) as usize;
        if let Some(disk) = app.mgr.snapshot.disks.get(idx) {
            let name = disk.name.clone();
            app.select_disk(&name);
        }
        return;
    }
    // Partition map segments.
    if l.map_bar.contains(pt) {
        if let Some(disk) = app.disk().cloned() {
            let segs = partition_map(&disk);
            let mut sx = l.map_bar.x();
            for seg in &segs {
                let sw = l.map_bar.width() * seg.fraction;
                if x >= sx && x < sx + sw {
                    if let Some(part) = &seg.partition {
                        app.selected_part = Some(part.clone());
                    }
                    return;
                }
                sx += sw;
            }
        }
        return;
    }
    // Partition rows.
    if l.part_rows.contains(pt) && y > l.part_rows.y() + 26.0 {
        let idx = ((y - l.part_rows.y() - 26.0) / part_row_h())
            .floor()
            .max(0.0) as usize;
        if let Some(disk) = app.disk() {
            if let Some(part) = disk.partitions.get(idx) {
                app.selected_part = Some(part.name.clone());
            }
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

fn short_mounts(mounts: &[String]) -> String {
    if mounts.len() <= 3 {
        mounts.join(", ")
    } else {
        format!("{}, +{} more", mounts[..3].join(", "), mounts.len() - 3)
    }
}

fn print_once(snap: &DiskSnapshot) {
    println!(
        "Crabby Disk Management - {} disks, {} partitions, {} mounted volumes, {} total capacity",
        snap.disks.len(),
        snap.partition_count(),
        snap.mounted_volume_count(),
        human_bytes(snap.total_capacity_bytes())
    );
    if !snap.note.is_empty() {
        println!("{}", snap.note);
    }
    for w in &snap.warnings {
        println!("warning: {w}");
    }
    for disk in &snap.disks {
        println!(
            "\n{}  {}  {}  {}{}{}  health: {}",
            disk.device_path(),
            disk.display_name(),
            disk.kind.label(),
            human_bytes(disk.size_bytes),
            if disk.removable { "  removable" } else { "" },
            if disk.read_only { "  read-only" } else { "" },
            disk.health.short_label(),
        );
        if disk.partitions.is_empty() {
            println!(
                "  (no partition table){}{}",
                disk.filesystem
                    .as_ref()
                    .map(|f| format!("  {f}"))
                    .unwrap_or_default(),
                if disk.mount_points.is_empty() {
                    String::new()
                } else {
                    format!("  mounted at {}", short_mounts(&disk.mount_points))
                }
            );
            if let Some(u) = &disk.usage {
                println!(
                    "  {} used of {} ({:.0}%), {} free",
                    human_bytes(u.used_bytes()),
                    human_bytes(u.total_bytes),
                    u.used_pct(),
                    human_bytes(u.available_bytes)
                );
            }
        }
        for part in &disk.partitions {
            println!(
                "  {:<14} {:>10}  {:<10} {:<18} {}",
                part.name,
                human_bytes(part.size_bytes),
                part.filesystem.as_deref().unwrap_or("unknown"),
                part.label.as_deref().unwrap_or("-"),
                if part.mount_points.is_empty() {
                    "not mounted".to_string()
                } else {
                    short_mounts(&part.mount_points)
                },
            );
            if let Some(u) = &part.usage {
                println!(
                    "  {:<14} {} used of {} ({:.0}%), {} free",
                    "",
                    human_bytes(u.used_bytes()),
                    human_bytes(u.total_bytes),
                    u.used_pct(),
                    human_bytes(u.available_bytes)
                );
            }
        }
        let unalloc = disk.unallocated_bytes();
        if !disk.partitions.is_empty() && unalloc > 4 * 1024 * 1024 {
            println!("  unallocated: {}", human_bytes(unalloc));
        }
    }
    println!("\nMounted volumes:");
    for v in &snap.volumes {
        println!(
            "  {:<28} {:<22} {:<10} {}",
            v.mount_point,
            v.source,
            v.filesystem,
            v.usage
                .map(|u| format!(
                    "{} free of {} ({:.0}% used)",
                    human_bytes(u.available_bytes),
                    human_bytes(u.total_bytes),
                    u.used_pct()
                ))
                .unwrap_or_else(|| "usage unavailable".into()),
        );
    }
    let cap = capacity_summary(snap);
    println!(
        "\nCapacity (deduped by source): {} used of {} ({:.0}%), {} available across {} volumes{}",
        human_bytes(cap.used_bytes),
        human_bytes(cap.total_bytes),
        cap.used_pct(),
        human_bytes(cap.available_bytes),
        cap.volumes,
        if cap.warning + cap.critical > 0 {
            format!(" · {} warning, {} critical", cap.warning, cap.critical)
        } else {
            String::new()
        }
    );
    let mix: Vec<String> = filesystem_mix(snap)
        .iter()
        .map(|(fs, n, b)| format!("{fs} x{n} ({})", human_bytes(*b)))
        .collect();
    if !mix.is_empty() {
        println!("Filesystems: {}", mix.join(", "));
    }
    let mut io = IoTracker::new();
    io.update(&sample_disk_io(), 1.0);
    std::thread::sleep(Duration::from_millis(300));
    io.update(&sample_disk_io(), 0.3);
    println!(
        "Disk I/O: read {} write {} (whole disks; /proc/diskstats)",
        human_rate(io.total_read_bps()),
        human_rate(io.total_write_bps())
    );
    println!(
        "\nSafety: format/create/delete/resize are disabled and never execute; \
         mount/unmount/check/label go through udisks2 (polkit decides) and refuse system mounts where relevant."
    );
}

fn render_png(app: &mut App, text: &Text, path: &str) {
    // Optional visual-QA hook: open a confirmation dialog in-frame.
    if let Ok(which) = std::env::var("CRABBY_DISKMGR_RENDER_DIALOG") {
        let kind = match which.as_str() {
            "format" => Some(ActionKind::Format),
            "delete" => Some(ActionKind::DeletePartition),
            "unmount" => Some(ActionKind::Unmount),
            "mount" => Some(ActionKind::Mount),
            _ => None,
        };
        if let Some(kind) = kind {
            // For the dialog shot prefer a target the action can
            // actually be described for (not a denied system mount).
            if app.dialog.is_none() {
                app.request_action(kind);
            }
            if app.dialog.is_none() {
                // Fall back: pick the first partition the action is
                // not denied for, so the dialog itself is QA-able.
                let candidates: Vec<(String, String)> = app
                    .mgr
                    .snapshot
                    .disks
                    .iter()
                    .flat_map(|d| {
                        d.partitions
                            .iter()
                            .map(|p| (d.name.clone(), p.name.clone()))
                            .collect::<Vec<_>>()
                    })
                    .collect();
                for (disk_name, part_name) in candidates {
                    app.select_disk(&disk_name);
                    app.selected_part = Some(part_name);
                    app.request_action(kind);
                    if app.dialog.is_some() {
                        break;
                    }
                }
            }
            // Show the typed-confirmation state mid-entry.
            if let Some(d) = &mut app.dialog {
                if d.descriptor.requires_typed_confirmation {
                    d.typed = d.target_id.clone();
                }
            }
        }
    }
    for _ in 0..12 {
        std::thread::sleep(Duration::from_millis(70));
        app.sample_io();
    }
    let (w, h) = (1180u32, 760u32);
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
            eprintln!("crabby-diskmgr: {e}");
            std::process::exit(2);
        }
    };
    let args = match parse_args(argv.into_iter()) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("crabby-diskmgr: {e}");
            std::process::exit(2);
        }
    };
    if args.help {
        print!("{HELP}");
        return;
    }
    if args.fstab {
        for e in read_fstab() {
            println!(
                "{} {} {} {} dump={} pass={}",
                e.spec,
                e.mount_point,
                e.fs_type,
                e.options.join(","),
                e.dump,
                e.pass
            );
        }
        return;
    }
    if let Some(path) = &args.table_for {
        match probe_partition_table(path) {
            Ok(t) => {
                println!(
                    "{} table{} header_crc={:?} entries_crc={:?}",
                    t.kind,
                    t.disk_guid
                        .as_ref()
                        .map(|g| format!(" {g}"))
                        .unwrap_or_default(),
                    t.header_crc_ok,
                    t.entries_crc_ok
                );
                for w in &t.warnings {
                    println!("warning: {w}");
                }
                for p in &t.partitions {
                    println!(
                        "#{} {} {} LBA {}..{} ({} sectors){}",
                        p.index,
                        p.type_name,
                        p.name,
                        p.first_lba,
                        p.last_lba,
                        p.sectors(),
                        if p.bootable { " bootable" } else { "" }
                    );
                }
            }
            Err(e) => {
                eprintln!("crabby-diskmgr: {e}");
                std::process::exit(1);
            }
        }
        return;
    }
    if args.once || args.json || args.actions_for.is_some() {
        let mgr = DiskManager::new();
        if args.json {
            println!("{}", snapshot_to_json(&mgr.snapshot));
        } else if let Some(id) = &args.actions_for {
            match mgr.actions_for(id) {
                Ok(actions) => println!("{}", actions_to_json(&actions)),
                Err(e) => {
                    eprintln!("crabby-diskmgr: {e}");
                    std::process::exit(1);
                }
            }
        } else {
            print_once(&mgr.snapshot);
        }
        return;
    }

    let mut prefs = DiskPrefs::load();
    if let Some(loc) = &args.locale {
        prefs.locale = loc.clone();
    }
    let choice = args
        .theme
        .or_else(|| {
            std::env::var("CRABBY_DISKMGR_THEME")
                .ok()
                .and_then(|v| parse_theme(&v))
        })
        .or_else(|| parse_theme(&prefs.theme))
        .unwrap_or(ThemeChoice::Glass);
    prefs.theme = match choice {
        ThemeChoice::Light => "light",
        ThemeChoice::Dark => "dark",
        ThemeChoice::Glass => "glass",
    }
    .into();
    let mut app = App::new(theme_from(choice), &prefs.locale);
    if let Some(sel) = &prefs.selected_disk {
        if app.mgr.snapshot.disks.iter().any(|d| &d.name == sel) {
            app.select_disk(sel);
        }
    }
    prefs.selected_disk = app.selected_disk.clone();
    // Headless renders stay hermetic: never mutate real prefs.
    if args.render.is_none() && std::env::var_os("CRABBY_DISKMGR_RENDER").is_none() {
        let _ = prefs.save();
    }
    let text = Text::load();

    if let Some(path) = args
        .render
        .clone()
        .or_else(|| std::env::var("CRABBY_DISKMGR_RENDER").ok())
    {
        render_png(&mut app, &text, &path);
        return;
    }

    let config = WindowConfig {
        title: label(&app.locale, "window_title").into(),
        width: 1100,
        height: 720,
    };
    let mut window = match create_window(&config) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("crabby-diskmgr: {e}");
            std::process::exit(1);
        }
    };
    let (mut w, mut h) = window.size();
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
            Some(Event::Text(s)) => {
                if let Some(d) = &mut app.dialog {
                    if d.descriptor.requires_typed_confirmation || d.kind == ActionKind::ChangeLabel
                    {
                        for c in s.chars().filter(|c| !c.is_control()) {
                            if d.typed.chars().count() < 256 {
                                d.typed.push(c);
                            }
                        }
                    }
                } else {
                    dirty = false;
                }
            }
            Some(Event::Key {
                key,
                pressed: true,
                modifiers,
            }) => match key {
                Key::Escape => {
                    if app.dialog.is_some() {
                        app.dialog = None;
                        app.status = app.l("cancelled").into();
                    } else {
                        dirty = false;
                    }
                }
                Key::Backspace => {
                    if let Some(d) = &mut app.dialog {
                        d.typed.pop();
                    } else {
                        dirty = false;
                    }
                }
                Key::Enter => {
                    if app.dialog.is_some() {
                        app.confirm_dialog();
                    } else {
                        dirty = false;
                    }
                }
                Key::Down if app.dialog.is_none() => app.move_disk_selection(1),
                Key::Up if app.dialog.is_none() => app.move_disk_selection(-1),
                Key::Delete if app.dialog.is_none() => {
                    app.request_action(ActionKind::DeletePartition)
                }
                Key::F(5) => app.refresh(),
                Key::Char('r') if modifiers.primary() => app.refresh(),
                _ => dirty = false,
            },
            _ => {}
        }
        if app.last_io.elapsed() >= Duration::from_secs(1) && app.dialog.is_none() {
            app.sample_io();
            dirty = true;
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
