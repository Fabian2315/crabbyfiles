//! Crabby Window Management — tiling / workspaces / Alt-Tab
//! demo surface on the Crabby UI engine (own platform/render/
//! text/theme crates, no frameworks, no new dependencies, no
//! emojis: icons are drawn vector shapes).
//!
//!   crabby-wm [--theme light|dark|glass]
//!             [--view tiling|overview|alttab|snap|dialog]
//!   crabby-wm --render out.png   (headless screenshot)
//!   crabby-wm --list-windows     (real X11/EWMH readout)
//!   crabby-wm --wayland-list-windows
//!             (real Wayland toplevel readout, zwlr)
//!   crabby-wm --publish-foreground-app FILE [--watch-secs N]
//!             (foreground-app seam producer, EWMH/Wayland-fed)
//! Env equivalents: CRABBY_WM_THEME / _VIEW / _RENDER.
//!
//! Honest scope: on a Wayland session whose compositor offers
//! `zwlr_foreign_toplevel_manager_v1`, the canvas windows are
//! the real toplevels enumerated from the compositor (and
//! workspaces from `ext-workspace-v1` when offered), labelled
//! as such; otherwise they are model windows. The sidebar
//! shows the real host probe (session, DRM outputs, compositor
//! process on Linux), `--list-windows` lists real windows
//! read-only from an X11/EWMH window manager, and gated CLI
//! control (`--control` / `--wayland-control`, dry-run by
//! default) can ask the host WM/compositor to
//! focus/restate/close real windows; the GUI itself does not
//! drive control. Closing a
//! window always asks first, in the UI and in the agent API;
//! there is no kill action anywhere.

use crabby_suite_ui::chrome;

use std::time::Duration;

use chrome::{Btn, Hits, Pal, Text, CRAB};
use crabby_wm::encode_png_argb;
use crabby_wm::model::{
    demo_wm, AltTabSession, Direction, FocusPolicy, Geo, LayoutKind, Placement, SnapLayout,
    SnapZone, Window, WindowState, Wm,
};
use crabby_wm::probe::{probe_host, SessionProbe};
use foundation::{Color, Point, Rect};
use platform::{create_window, Event, Key as PKey, MouseButton, WindowConfig};
use render::{Framebuffer, Painter};
use ui::ThemeKind;

const SIDEBAR_W: f32 = 252.0;

#[derive(Clone, Copy, PartialEq)]
enum View {
    Tiling,
    Overview,
    AltTab,
    Snap,
}

impl View {
    fn from_str(s: &str) -> Option<View> {
        // Exact documented tokens only (proof172): no case-fold
        // or alias repair, so CLI/env/view: hit ids agree.
        match s {
            "tiling" => Some(View::Tiling),
            "overview" => Some(View::Overview),
            "alttab" => Some(View::AltTab),
            "snap" => Some(View::Snap),
            _ => None,
        }
    }
    fn label(self) -> &'static str {
        match self {
            View::Tiling => "Tiling",
            View::Overview => "Overview",
            View::AltTab => "Alt-Tab",
            View::Snap => "Snap",
        }
    }
}

/// Hit-id numeric suffix exactly as the writer formats it
/// (`ws:{id}` / `win:{id}` / `snap-layout:{i}`): canonical
/// decimal, no sign, padding or leading zeros (proof172).
fn canonical_hit_id(n: &str) -> Option<u64> {
    if n.is_empty() || !n.bytes().all(|b| b.is_ascii_digit()) || (n.len() > 1 && n.starts_with('0'))
    {
        return None;
    }
    n.parse().ok()
}

struct App {
    kind: ThemeKind,
    hover: Point,
    hits: Hits,
    status: String,
    wm: Wm,
    probe: SessionProbe,
    view: View,
    alt_tab: Option<AltTabSession>,
    confirm_close: Option<u64>,
    snap_layout: Option<SnapLayout>,
    /// Honest window-source label: real Wayland toplevels
    /// when the compositor offered them, else model.
    source_label: String,
}

impl App {
    fn new(kind: ThemeKind, view: View, dialog: bool) -> Self {
        let mut wm = demo_wm();
        let probe = probe_host();
        // On a Wayland session, source the window list from
        // the compositor's foreign-toplevel enumeration when
        // offered (short deadline: this is GUI startup, and
        // a slow compositor must not hang it). Failure keeps
        // the model desktop, labelled as such.
        let mut source_label = "model windows only".to_string();
        let mut status =
            "Model desktop: master-stack on workspace 1. Click a window, try Alt-Tab.".to_string();
        if probe.kind == crabby_wm::SessionKind::Wayland {
            match crabby_wm::WaylandWm::connect_env(Duration::from_secs(1)) {
                Ok(conn) if conn.has_toplevel_manager() => {
                    if let Ok(workspaces) = conn.workspaces() {
                        crabby_wm::wayland_sync_workspaces_into(&mut wm, &workspaces);
                    }
                    match conn.toplevels() {
                        Ok(snap) => {
                            let count = snap.toplevels.len();
                            crabby_wm::wayland_sync_into(&mut wm, &snap);
                            source_label = "real Wayland toplevels (zwlr), model canvas".into();
                            status = format!(
                                "{count} real toplevel(s) from the compositor                                  (zwlr-foreign-toplevel); canvas layout is a model."
                            );
                        }
                        Err(e) => {
                            status = format!("Model desktop (Wayland readout failed: {e})");
                        }
                    }
                }
                Ok(conn) => {
                    if let Ok(workspaces) = conn.workspaces() {
                        crabby_wm::wayland_sync_workspaces_into(&mut wm, &workspaces);
                    }
                    status = "Model windows: compositor offers ext-workspace but no                               foreign-toplevel global."
                        .into();
                }
                Err(_) => {
                    status = "Model desktop: compositor offers no foreign-toplevel                               or ext-workspace global (e.g. GNOME/Mutter)."
                        .into();
                }
            }
        }
        let mut app = Self {
            kind,
            hover: Point::new(-10.0, -10.0),
            hits: Hits::default(),
            status,
            wm,
            probe,
            view,
            alt_tab: None,
            confirm_close: None,
            snap_layout: None,
            source_label,
        };
        if view == View::AltTab {
            app.begin_alt_tab();
        }
        if view == View::Snap {
            app.enter_snap();
        }
        if dialog {
            app.confirm_close = app.wm.focused;
        }
        app
    }

    fn primary_id(&self) -> u64 {
        self.wm.primary_monitor().map(|m| m.id).unwrap_or(0)
    }
    fn active_workspace(&self) -> u64 {
        self.wm
            .primary_monitor()
            .map(|m| m.workspace)
            .unwrap_or_else(|| self.wm.workspaces[0].id)
    }

    fn begin_alt_tab(&mut self) {
        self.alt_tab = Some(self.wm.alt_tab_begin(false));
        self.view = View::AltTab;
        self.status = "Alt-Tab: Tab cycles, Enter switches, Esc cancels.".into();
    }

    /// Snap view: apply the Main + stack snap layout to the
    /// active workspace so the zones are visible, not just
    /// buttons. Model windows only, like every view here.
    fn enter_snap(&mut self) {
        let ws = self.active_workspace();
        match self.wm.apply_snap_layout(ws, SnapLayout::MainAndStack) {
            Ok(n) => {
                self.snap_layout = Some(SnapLayout::MainAndStack);
                self.status = format!(
                    "Snap layout Main + stack applied to {n} model window(s). Drag-to-edge zones: 15."
                );
            }
            Err(e) => self.status = e,
        }
        self.alt_tab = None;
        self.view = View::Snap;
    }

    fn commit_alt_tab(&mut self) {
        if let Some(session) = self.alt_tab.take() {
            if let Some(id) = self.wm.alt_tab_commit(&session) {
                let title = self
                    .wm
                    .window(id)
                    .map(|w| w.title.clone())
                    .unwrap_or_default();
                self.status = format!("Switched to {title}");
            }
        }
        self.view = View::Tiling;
    }

    fn click(&mut self, pt: Point) {
        if let Some(id) = self.hits.hit(pt).map(str::to_string) {
            self.activate(&id);
        }
    }

    fn activate(&mut self, id: &str) {
        if let Some(name) = id.strip_prefix("theme:") {
            if let Some(k) = chrome::theme_from_str(name) {
                self.kind = k;
                self.status = format!("{} theme", chrome::theme_name(k));
            }
            return;
        }
        if self.confirm_close.is_some() {
            match id {
                "dialog:cancel" => {
                    self.confirm_close = None;
                    self.status = "Close cancelled. Nothing was closed.".into();
                }
                "dialog:confirm" => {
                    if let Some(wid) = self.confirm_close.take() {
                        match self.wm.close_window(wid) {
                            Ok(gone) => {
                                self.status = format!("Closed {:?} after confirmation.", gone.title)
                            }
                            Err(e) => self.status = e,
                        }
                    }
                }
                _ => {}
            }
            return;
        }
        if let Some(n) = id.strip_prefix("ws:") {
            if let Some(ws) = canonical_hit_id(n) {
                let primary = self.primary_id();
                if self.wm.switch_workspace(primary, ws).is_ok() {
                    let name = self
                        .wm
                        .workspace(ws)
                        .map(|w| w.name.clone())
                        .unwrap_or_default();
                    self.status = format!("Workspace {name} on the primary display.");
                    self.view = View::Tiling;
                }
            }
            return;
        }
        if let Some(n) = id.strip_prefix("layout:") {
            if let Some(layout) = LayoutKind::from_label(n) {
                let ws = self.active_workspace();
                if self.wm.set_layout(ws, layout).is_ok() {
                    self.status = format!("Layout: {} (tiled windows reflowed).", layout.label());
                }
            }
            return;
        }
        if let Some(n) = id.strip_prefix("view:") {
            match n {
                "tiling" => {
                    self.view = View::Tiling;
                    self.alt_tab = None;
                }
                "overview" => {
                    self.view = View::Overview;
                    self.alt_tab = None;
                    self.status = "Workspace overview: click a workspace to switch.".into();
                }
                "alttab" => self.begin_alt_tab(),
                "snap" => self.enter_snap(),
                _ => {}
            }
            return;
        }
        if let Some(n) = id.strip_prefix("win:") {
            if let Some(wid) = canonical_hit_id(n) {
                if self.view == View::AltTab {
                    if let Some(session) = &mut self.alt_tab {
                        if let Some(pos) = session.order.iter().position(|x| *x == wid) {
                            session.index = pos;
                        }
                    }
                    self.commit_alt_tab();
                } else if self.wm.focus(wid) {
                    let title = self
                        .wm
                        .window(wid)
                        .map(|w| w.title.clone())
                        .unwrap_or_default();
                    self.status = format!("Focused {title}");
                }
            }
            return;
        }
        if let Some(n) = id.strip_prefix("snap-layout:") {
            if let Some(i) = canonical_hit_id(n).and_then(|i| usize::try_from(i).ok()) {
                if let Some(layout) = SnapLayout::ALL.get(i).copied() {
                    let ws = self.active_workspace();
                    match self.wm.apply_snap_layout(ws, layout) {
                        Ok(count) => {
                            self.snap_layout = Some(layout);
                            self.status = format!(
                                "Snap layout {} applied to {count} model window(s).",
                                layout.label()
                            );
                        }
                        Err(e) => self.status = e,
                    }
                }
            }
            return;
        }
        let focused = self.wm.focused;
        match id {
            "snap:left" => self.with_focused(
                |wm, wid| wm.snap(wid, SnapZone::LeftHalf),
                "Snapped left half.",
            ),
            "snap:right" => self.with_focused(
                |wm, wid| wm.snap(wid, SnapZone::RightHalf),
                "Snapped right half.",
            ),
            "snap:quad" => {
                let ws = self.active_workspace();
                match self.wm.apply_snap_layout(ws, SnapLayout::Quad) {
                    Ok(n) => {
                        self.snap_layout = Some(SnapLayout::Quad);
                        self.status = format!("Quad snap layout applied to {n} window(s).");
                    }
                    Err(e) => self.status = e,
                }
            }
            "act:float" => {
                if let Some(wid) = focused {
                    let floating = self
                        .wm
                        .window(wid)
                        .is_some_and(|w| w.placement == Placement::Floating);
                    let _ = self.wm.set_floating(wid, !floating);
                    self.status = if floating {
                        "Window returned to the tiling layout.".into()
                    } else {
                        "Window is floating now; tiles reflowed around it.".into()
                    };
                }
            }
            "act:min" => self.with_focused(
                |wm, wid| wm.set_state(wid, WindowState::Minimized),
                "Minimized. Focus moved to the previous window.",
            ),
            "act:max" => self.with_focused(|wm, wid| wm.toggle_maximize(wid), "Maximize toggled."),
            "act:full" => {
                if let Some(wid) = focused {
                    let full = self
                        .wm
                        .window(wid)
                        .is_some_and(|w| w.state == WindowState::Fullscreen);
                    let target = if full {
                        WindowState::Normal
                    } else {
                        WindowState::Fullscreen
                    };
                    self.with_focused(|wm, w| wm.set_state(w, target), "Fullscreen toggled.");
                }
            }
            "act:close" => {
                if let Some(wid) = focused {
                    // Never close without confirmation.
                    self.confirm_close = Some(wid);
                }
            }
            "act:alttab" => self.begin_alt_tab(),
            "act:policy" => {
                let all = FocusPolicy::ALL;
                let idx = all
                    .iter()
                    .position(|p| *p == self.wm.focus_policy)
                    .unwrap_or(0);
                self.wm.focus_policy = all[(idx + 1) % all.len()];
                self.status = format!("Focus policy: {}.", self.wm.focus_policy.label());
            }
            "act:newws" => match self.wm.create_workspace("") {
                Ok(ws) => {
                    let primary = self.primary_id();
                    let _ = self.wm.switch_workspace(primary, ws);
                    self.status = "New workspace created and shown.".into();
                }
                Err(e) => self.status = e,
            },
            _ => {}
        }
    }

    fn with_focused(&mut self, f: impl FnOnce(&mut Wm, u64) -> Result<(), String>, ok_msg: &str) {
        match self.wm.focused {
            Some(wid) => match f(&mut self.wm, wid) {
                Ok(()) => self.status = ok_msg.to_string(),
                Err(e) => self.status = e,
            },
            None => self.status = "No focused window.".into(),
        }
    }

    fn key(&mut self, key: PKey, shift: bool, alt: bool) {
        if self.confirm_close.is_some() {
            match key {
                PKey::Escape => self.activate("dialog:cancel"),
                PKey::Enter => self.activate("dialog:confirm"),
                _ => {}
            }
            return;
        }
        match key {
            PKey::Tab => {
                if self.alt_tab.is_none() {
                    self.begin_alt_tab();
                    if shift {
                        if let Some(s) = &mut self.alt_tab {
                            s.cycle(false);
                            s.cycle(false);
                        }
                    }
                } else if let Some(s) = &mut self.alt_tab {
                    s.cycle(!shift);
                }
            }
            PKey::Enter if self.alt_tab.is_some() => self.commit_alt_tab(),
            PKey::Escape => {
                if self.alt_tab.take().is_some() {
                    self.view = View::Tiling;
                    self.status = "Alt-Tab cancelled; focus unchanged.".into();
                }
            }
            PKey::Left => self.focus_dir(Direction::Left),
            PKey::Right => self.focus_dir(Direction::Right),
            PKey::Up => self.focus_dir(Direction::Up),
            PKey::Down => self.focus_dir(Direction::Down),
            PKey::Char(c) if !alt => match c {
                '1'..='9' => {
                    let idx = c as usize - '1' as usize;
                    if let Some(ws) = self.wm.workspaces.get(idx).map(|w| w.id) {
                        self.activate(&format!("ws:{ws}"));
                    }
                }
                'q' | 'Q' => self.activate("act:close"),
                'f' | 'F' => self.activate("act:full"),
                'm' | 'M' => self.activate("act:min"),
                _ => {}
            },
            _ => {}
        }
    }

    fn focus_dir(&mut self, dir: Direction) {
        match self.wm.focus_direction(dir) {
            Some(id) => {
                let title = self
                    .wm
                    .window(id)
                    .map(|w| w.title.clone())
                    .unwrap_or_default();
                self.status = format!("Focused {title}");
            }
            None => self.status = format!("No window to the {dir:?}."),
        }
    }
}

// ---------- drawing ----------

fn app_color(app: &str) -> Color {
    const COLORS: [u32; 8] = [
        0xf06423, 0x2e6fb8, 0x1f9d6b, 0x8e5bb5, 0xc9a227, 0x2a9db8, 0xb84a6b, 0x5b7a3a,
    ];
    let hash = app
        .bytes()
        .fold(0usize, |a, b| a.wrapping_mul(31) + b as usize);
    chrome::hex(COLORS[hash % COLORS.len()])
}

/// Map a model rect into a canvas rect for a monitor.
fn map_rect(rect: Geo, work: Geo, canvas: Rect) -> Rect {
    let sx = canvas.width() / work.w as f32;
    let sy = canvas.height() / work.h as f32;
    let x = canvas.x() + (rect.x - work.x) as f32 * sx;
    let y = canvas.y() + (rect.y - work.y) as f32 * sy;
    let w = rect.w as f32 * sx;
    let h = rect.h as f32 * sy;
    // Clamp into the canvas (fullscreen covers the panel area too).
    let x = x.clamp(canvas.x(), canvas.x() + canvas.width() - 8.0);
    let y = y.clamp(canvas.y(), canvas.y() + canvas.height() - 8.0);
    Rect::new(
        x,
        y,
        w.min(canvas.x() + canvas.width() - x).max(8.0),
        h.min(canvas.y() + canvas.height() - y).max(8.0),
    )
}

fn draw_mini_window(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    win: &Window,
    r: Rect,
    pal: &Pal,
    glass: bool,
    interactive: bool,
) {
    let focused = app.wm.focused == Some(win.id);
    // Body: opaque paper in every theme (content surface).
    p.shadow(
        r,
        9.0,
        Point::new(0.0, 3.0),
        8.0,
        Color::BLACK.with_alpha(40),
    );
    p.rounded_rect(r, 9.0, pal.paper);
    let bar_h = if r.height() > 90.0 { 27.0 } else { 21.0 };
    let bar = Rect::new(r.x(), r.y(), r.width(), bar_h);
    let bar_color = if focused {
        chrome::hex(0x10243e)
    } else if glass {
        chrome::hex(0x22385a)
    } else {
        pal.chip
    };
    p.rounded_rect(bar, 9.0, bar_color);
    p.fill_rect(
        Rect::new(r.x(), r.y() + bar_h - 9.0, r.width(), 9.0),
        bar_color,
    );
    // App tile + title.
    let tile = 15.0;
    let tx = r.x() + 8.0;
    let ty = r.y() + (bar_h - tile) / 2.0;
    p.rounded_rect(Rect::new(tx, ty, tile, tile), 4.0, app_color(&win.app));
    let initial = win.app.chars().last().unwrap_or('C').to_string();
    // Last word initial reads better ("Crabby Terminal" -> T).
    let initial = win
        .app
        .split_whitespace()
        .last()
        .and_then(|w| w.chars().next())
        .map(|c| c.to_string())
        .unwrap_or(initial);
    text.draw_center(
        p,
        &initial,
        tx + tile / 2.0,
        ty + 12.0,
        10.5,
        Color::WHITE,
        true,
    );
    let title_color = if focused || glass {
        Color::WHITE
    } else {
        pal.ink
    };
    let title = text.fit(
        &win.title,
        11.5,
        (r.width() - if interactive { 96.0 } else { 42.0 }).max(10.0),
    );
    text.draw(
        p,
        &title,
        tx + tile + 7.0,
        r.y() + bar_h / 2.0 + 4.0,
        11.5,
        title_color,
    );
    // Window controls: drawn shapes (min / max / close).
    if interactive && r.width() > 130.0 {
        let cy = r.y() + bar_h / 2.0;
        let mut cx = r.x() + r.width() - 16.0;
        let glyph = if focused || glass {
            Color::WHITE.with_alpha(215)
        } else {
            pal.muted
        };
        // close X
        p.line(
            Point::new(cx - 4.0, cy - 4.0),
            Point::new(cx + 4.0, cy + 4.0),
            1.6,
            glyph,
        );
        p.line(
            Point::new(cx - 4.0, cy + 4.0),
            Point::new(cx + 4.0, cy - 4.0),
            1.6,
            glyph,
        );
        cx -= 24.0;
        p.border(Rect::new(cx - 4.5, cy - 4.5, 9.0, 9.0), 1.5, 1.5, glyph);
        cx -= 24.0;
        p.line(
            Point::new(cx - 5.0, cy + 3.0),
            Point::new(cx + 5.0, cy + 3.0),
            1.8,
            glyph,
        );
    }
    // Mock content lines.
    if r.height() > bar_h + 34.0 {
        let lx = r.x() + 14.0;
        let lw = (r.width() - 28.0).max(10.0);
        for i in 0..6 {
            let ly = r.y() + bar_h + 14.0 + i as f32 * 15.0;
            if ly + 7.0 > r.y() + r.height() - 34.0 {
                break;
            }
            let frac = [0.92, 0.78, 0.55, 0.84, 0.64, 0.42][i];
            p.rounded_rect(
                Rect::new(lx, ly, lw * frac, 7.0),
                3.5,
                pal.faint.with_alpha(if glass { 90 } else { 70 }),
            );
        }
    }
    if r.height() > 200.0 && r.width() > 180.0 {
        let gs = 54.0;
        let gx = r.x() + (r.width() - gs) / 2.0;
        let gy = r.y() + bar_h + (r.height() - bar_h - gs) / 2.0;
        p.rounded_rect(
            Rect::new(gx, gy, gs, gs),
            13.0,
            app_color(&win.app).with_alpha(46),
        );
        text.draw_center(
            p,
            &initial,
            gx + gs / 2.0,
            gy + 37.0,
            27.0,
            app_color(&win.app).with_alpha(150),
            true,
        );
    }
    // Bottom status strip, like a real app window.
    if r.height() > 150.0 && r.width() > 200.0 {
        let strip = Rect::new(r.x() + 1.0, r.bottom() - 23.0, r.width() - 2.0, 22.0);
        p.fill_rect(strip, pal.chip.with_alpha(120));
        text.draw(
            p,
            &text.fit(&win.app, 10.5, r.width() - 90.0),
            r.x() + 12.0,
            r.bottom() - 8.0,
            10.5,
            pal.muted,
        );
        text.draw_right(
            p,
            win.state.label(),
            r.right() - 12.0,
            r.bottom() - 8.0,
            10.5,
            pal.faint,
            false,
        );
    }
    // Placement chip for floating/snapped.
    if win.placement != Placement::Tiled && r.height() > 64.0 {
        let label = win.placement.label();
        let w = text.width(&label, 10.5) + 16.0;
        let chip_y = if r.height() > 150.0 {
            r.bottom() - 52.0
        } else {
            r.bottom() - 26.0
        };
        let chip = Rect::new(r.x() + 10.0, chip_y, w, 18.0);
        p.rounded_rect(chip, 9.0, CRAB.with_alpha(235));
        text.draw(
            p,
            &label,
            chip.x() + 8.0,
            chip.y() + 13.0,
            10.5,
            Color::WHITE,
        );
    }
    p.border(
        r,
        9.0,
        if focused { 2.6 } else { 1.0 },
        if focused { CRAB } else { pal.border },
    );
    if interactive {
        app.hits.push(r, format!("win:{}", win.id));
    }
}

fn draw_canvas(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    outer: Rect,
    pal: &Pal,
    glass: bool,
    interactive: bool,
) {
    let primary = app.wm.primary_monitor().cloned().expect("primary");
    let ws = app
        .wm
        .workspace(primary.workspace)
        .cloned()
        .expect("workspace");
    // Bezel + label bar.
    p.rounded_rect(outer, 14.0, chrome::hex(0x0d1c30));
    let label = format!(
        "{} · {} · {} · {}x{} @{}%",
        primary.name,
        ws.name,
        ws.layout.label(),
        primary.rect.w,
        primary.rect.h,
        primary.scale_milli / 10
    );
    text.draw(
        p,
        &text.fit(&label, 12.0, outer.width() - 28.0),
        outer.x() + 14.0,
        outer.y() + 21.0,
        12.0,
        Color::WHITE.with_alpha(215),
    );
    let model = "MODEL";
    let mw = text.width(model, 10.5) + 16.0;
    let chip = Rect::new(
        outer.x() + outer.width() - mw - 12.0,
        outer.y() + 7.0,
        mw,
        19.0,
    );
    p.rounded_rect(chip, 9.5, CRAB);
    text.draw_center(
        p,
        model,
        chip.x() + mw / 2.0,
        chip.y() + 13.5,
        10.5,
        Color::WHITE,
        true,
    );
    let inner = Rect::new(
        outer.x() + 10.0,
        outer.y() + 32.0,
        outer.width() - 20.0,
        outer.height() - 42.0,
    );
    // Desktop backdrop inside the bezel.
    if glass {
        p.rounded_rect_gradient(inner, 8.0, chrome::hex(0x24466e), chrome::hex(0x12263f));
    } else if app.kind == ThemeKind::Dark {
        p.rounded_rect(inner, 8.0, chrome::hex(0x162c47));
    } else {
        p.rounded_rect(inner, 8.0, chrome::hex(0xe9e0cb));
    }
    // Windows in z-order, visible on this monitor only.
    let ids = app.wm.z_order.clone();
    for id in ids {
        let Some(win) = app.wm.window(id).cloned() else {
            continue;
        };
        if win.monitor != primary.id || !app.wm.is_visible(&win) {
            continue;
        }
        let r = map_rect(win.rect, primary.work_area, inner);
        draw_mini_window(app, text, p, &win, r, pal, glass, interactive);
    }
}

fn draw_sidebar(app: &mut App, text: &Text, p: &mut Painter, h: f32, pal: &Pal, glass: bool) {
    let r = Rect::new(
        0.0,
        chrome::title_h(),
        SIDEBAR_W,
        h - chrome::title_h() - chrome::status_h(),
    );
    chrome::panel(p, r, pal.sidebar, glass);
    let x = 16.0;
    let w = SIDEBAR_W - 32.0;
    let mut y = chrome::title_h() + 16.0;
    let on = pal.on_chrome;
    let muted = pal.on_chrome_muted;

    text.draw_bold(p, "WORKSPACES", x, y + 12.0, 11.5, muted);
    let new_r = Rect::new(x + w - 64.0, y - 4.0, 64.0, 24.0);
    p.rounded_rect(new_r, 7.0, Color::WHITE.with_alpha(24));
    text.draw_center(
        p,
        "+ New",
        new_r.x() + 32.0,
        new_r.y() + 16.5,
        11.5,
        on,
        false,
    );
    app.hits.push(new_r, "act:newws");
    y += 26.0;
    let active = app.active_workspace();
    for ws in app.wm.workspaces.clone() {
        let row = Rect::new(x, y, w, 42.0);
        let is_active = ws.id == active;
        let shown_elsewhere = app
            .wm
            .monitors
            .iter()
            .any(|m| m.workspace == ws.id && !m.primary);
        if is_active {
            p.rounded_rect(row, 9.0, CRAB.with_alpha(235));
        } else if row.contains(app.hover) {
            p.rounded_rect(row, 9.0, Color::WHITE.with_alpha(22));
        } else {
            p.rounded_rect(row, 9.0, Color::WHITE.with_alpha(12));
        }
        text.draw_bold(p, &ws.name, x + 12.0, y + 19.0, 13.0, on);
        let sub = format!(
            "{} · {} window(s){}",
            ws.layout.label(),
            app.wm.windows_on(ws.id).len(),
            if shown_elsewhere {
                " · on display 2"
            } else {
                ""
            }
        );
        text.draw(
            p,
            &sub,
            x + 12.0,
            y + 35.0,
            11.0,
            if is_active {
                Color::WHITE.with_alpha(220)
            } else {
                muted
            },
        );
        app.hits.push(row, format!("ws:{}", ws.id));
        y += 48.0;
    }

    y += 6.0;
    text.draw_bold(p, "LAYOUT (ACTIVE WORKSPACE)", x, y + 12.0, 11.5, muted);
    y += 22.0;
    let cur_layout = app
        .wm
        .workspace(active)
        .map(|w| w.layout)
        .unwrap_or(LayoutKind::Bsp);
    for (i, layout) in LayoutKind::ALL.iter().enumerate() {
        let bw = (w - 8.0) / 2.0;
        let bx = x + (i % 2) as f32 * (bw + 8.0);
        let by = y + (i / 2) as f32 * 40.0;
        let r = Rect::new(bx, by, bw, 34.0);
        let sel = *layout == cur_layout;
        p.rounded_rect(
            r,
            8.0,
            if sel {
                CRAB
            } else {
                Color::WHITE.with_alpha(20)
            },
        );
        if !sel {
            p.border(r, 8.0, 1.0, Color::WHITE.with_alpha(40));
        }
        text.draw_center(
            p,
            layout.label(),
            bx + bw / 2.0,
            by + 21.5,
            12.0,
            if sel { Color::WHITE } else { on },
            sel,
        );
        app.hits.push(r, format!("layout:{}", layout.label()));
    }
    y += 86.0;

    text.draw_bold(p, "VIEW", x, y + 12.0, 11.5, muted);
    y += 22.0;
    for (i, view) in [View::Tiling, View::Overview, View::AltTab, View::Snap]
        .iter()
        .enumerate()
    {
        let bw = (w - 8.0) / 2.0;
        let bx = x + (i % 2) as f32 * (bw + 8.0);
        let by = y + (i / 2) as f32 * 42.0;
        let r = Rect::new(bx, by, bw, 34.0);
        let sel = *view == app.view;
        p.rounded_rect(
            r,
            8.0,
            if sel {
                CRAB
            } else {
                Color::WHITE.with_alpha(20)
            },
        );
        if !sel {
            p.border(r, 8.0, 1.0, Color::WHITE.with_alpha(40));
        }
        text.draw_center(
            p,
            view.label(),
            bx + bw / 2.0,
            by + 21.5,
            12.0,
            if sel { Color::WHITE } else { on },
            sel,
        );
        app.hits.push(
            r,
            format!(
                "view:{}",
                view.label().to_ascii_lowercase().replace('-', "")
            ),
        );
    }
    y += 90.0;

    // Focus policy cycler.
    let r = Rect::new(x, y, w, 34.0);
    p.rounded_rect(r, 8.0, Color::WHITE.with_alpha(16));
    p.border(r, 8.0, 1.0, Color::WHITE.with_alpha(36));
    text.draw(
        p,
        &format!("Focus: {}", app.wm.focus_policy.label()),
        x + 12.0,
        y + 21.5,
        12.0,
        on,
    );
    app.hits.push(r, "act:policy");
    y += 48.0;

    // Real host probe, with the honest control path.
    let card_h = (h - chrome::status_h() - 14.0 - y).max(60.0);
    let card = Rect::new(x, y, w, card_h);
    p.rounded_rect(card, 10.0, Color::WHITE.with_alpha(14));
    p.border(card, 10.0, 1.0, Color::WHITE.with_alpha(34));
    text.draw_bold(p, "HOST PROBE (REAL)", x + 12.0, y + 20.0, 11.5, muted);
    let mut ly = y + 40.0;
    for line in text.wrap(&app.probe.summary(), 11.5, w - 24.0, 3) {
        text.draw(p, &line, x + 12.0, ly, 11.5, on);
        ly += 16.0;
    }
    for line in text.wrap(app.probe.control_path(), 11.0, w - 24.0, 4) {
        if ly > y + card_h - 10.0 {
            break;
        }
        text.draw(p, &line, x + 12.0, ly, 11.0, muted);
        ly += 15.0;
    }
    ly += 8.0;
    if ly < y + card_h - 70.0 {
        p.fill_rect(
            Rect::new(x + 12.0, ly, w - 24.0, 1.0),
            Color::WHITE.with_alpha(36),
        );
        ly += 18.0;
        text.draw_bold(p, "DISPLAYS (MODEL)", x + 12.0, ly, 11.0, muted);
        ly += 17.0;
        for m in app.wm.monitors.clone() {
            if ly > y + card_h - 12.0 {
                break;
            }
            let ws_name = app
                .wm
                .workspace(m.workspace)
                .map(|s| s.name.clone())
                .unwrap_or_default();
            text.draw(
                p,
                &text.fit(
                    &format!("{} · {}x{} · {}", m.name, m.rect.w, m.rect.h, ws_name),
                    11.0,
                    w - 24.0,
                ),
                x + 12.0,
                ly,
                11.0,
                on,
            );
            ly += 16.0;
        }
        ly += 6.0;
        for hint in [
            "Super+1..9  workspace",
            "Super+H/J/K/L  focus",
            "Super+Q  close (asks)",
        ] {
            if ly > y + card_h - 12.0 {
                break;
            }
            text.draw(p, hint, x + 12.0, ly, 11.0, muted);
            ly += 16.0;
        }
    }
}

fn draw_controls(app: &mut App, text: &Text, p: &mut Painter, x: f32, y: f32, w: f32, pal: &Pal) {
    let buttons: [(&str, &str, Btn); 9] = [
        ("Alt-Tab", "act:alttab", Btn::Accent),
        ("Snap left", "snap:left", Btn::Normal),
        ("Snap right", "snap:right", Btn::Normal),
        ("Quad layout", "snap:quad", Btn::Normal),
        ("Float / tile", "act:float", Btn::Normal),
        ("Minimize", "act:min", Btn::Op),
        ("Maximize", "act:max", Btn::Op),
        ("Fullscreen", "act:full", Btn::Op),
        ("Close", "act:close", Btn::Danger),
    ];
    let gap = 8.0;
    // Widths follow label length so long labels ("Quad layout",
    // "Fullscreen") never truncate while short ones stay compact.
    let weights: Vec<f32> = buttons
        .iter()
        .map(|(label, _, _)| 44.0 + label.chars().count() as f32 * 7.4)
        .collect();
    let total: f32 = weights.iter().sum::<f32>() + gap * (buttons.len() as f32 - 1.0);
    let scale = w / total;
    let mut bx = x;
    for (i, (label, id, style)) in buttons.iter().enumerate() {
        let bw = weights[i] * scale;
        let r = Rect::new(bx, y, bw, 38.0);
        bx += bw + gap;
        chrome::button(text, p, r, label, *style, pal, r.contains(app.hover), 12.5);
        app.hits.push(r, *id);
    }
}

/// Snap Assist: floating layout picker over the canvas, like the
/// Windows 11 snap-layout flyout. Thumbnails are drawn from the
/// real model geometry (`SnapLayout::rects`), and clicking one
/// applies that layout to the model windows. Model only: no real
/// window is moved (see the host probe).
fn draw_snap_assist(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    canvas: Rect,
    pal: &Pal,
    glass: bool,
) {
    let thumb_w = 96.0;
    let thumb_h = 54.0;
    let gap = 10.0;
    let panel_w = SnapLayout::ALL.len() as f32 * (thumb_w + gap) - gap + 32.0;
    let panel_h = thumb_h + 62.0;
    let panel = Rect::new(
        canvas.x() + (canvas.width() - panel_w) / 2.0,
        canvas.y() + 44.0,
        panel_w,
        panel_h,
    );
    p.shadow(
        panel,
        16.0,
        Point::new(0.0, 10.0),
        28.0,
        Color::BLACK.with_alpha(120),
    );
    if glass {
        p.glass_panel(panel, 16.0, pal.paper, 8.0);
        p.border(panel, 16.0, 1.0, pal.border);
    } else {
        p.rounded_rect(panel, 16.0, pal.paper);
        p.border(panel, 16.0, 1.0, pal.border);
    }
    text.draw_bold(
        p,
        "Snap layouts",
        panel.x() + 16.0,
        panel.y() + 24.0,
        13.5,
        pal.ink,
    );
    text.draw_right(
        p,
        &app.source_label,
        panel.right() - 16.0,
        panel.y() + 24.0,
        11.0,
        pal.faint,
        false,
    );
    for (i, layout) in SnapLayout::ALL.iter().enumerate() {
        let tx = panel.x() + 16.0 + i as f32 * (thumb_w + gap);
        let thumb = Rect::new(tx, panel.y() + 34.0, thumb_w, thumb_h);
        let selected = app.snap_layout == Some(*layout);
        let hover = thumb.contains(app.hover);
        p.rounded_rect(thumb, 8.0, if hover { pal.hover } else { pal.chip });
        // Zone rects from real model geometry, scaled to thumb.
        let area = Geo::new(0, 0, 1920, 1040);
        for zone in layout.rects(area, 24) {
            let zx = thumb.x() + 5.0 + zone.x as f32 / 1920.0 * (thumb_w - 10.0);
            let zy = thumb.y() + 5.0 + zone.y as f32 / 1040.0 * (thumb_h - 10.0);
            let zw = zone.w as f32 / 1920.0 * (thumb_w - 10.0);
            let zh = zone.h as f32 / 1040.0 * (thumb_h - 10.0);
            p.rounded_rect(
                Rect::new(zx, zy, zw.max(4.0), zh.max(4.0)),
                3.0,
                if selected || hover {
                    CRAB.with_alpha(220)
                } else {
                    pal.muted.with_alpha(150)
                },
            );
        }
        p.border(
            thumb,
            8.0,
            if selected { 2.2 } else { 1.0 },
            if selected {
                CRAB
            } else if hover {
                pal.muted
            } else {
                pal.border
            },
        );
        let label = text.fit(layout.label(), 11.0, thumb_w);
        text.draw_center(
            p,
            &label,
            tx + thumb_w / 2.0,
            panel.bottom() - 8.0,
            11.0,
            if selected { pal.ink } else { pal.muted },
            selected,
        );
        app.hits.push(thumb, format!("snap-layout:{i}"));
    }
}

fn draw_overview(app: &mut App, text: &Text, p: &mut Painter, area: Rect, pal: &Pal, glass: bool) {
    let workspaces = app.wm.workspaces.clone();
    let cols = 2usize;
    let rows = workspaces.len().div_ceil(cols).max(1);
    let gap = 16.0;
    let cw = (area.width() - gap * (cols as f32 - 1.0)) / cols as f32;
    let ch = (area.height() - gap * (rows as f32 - 1.0)) / rows as f32;
    for (i, ws) in workspaces.iter().enumerate() {
        let cx = area.x() + (i % cols) as f32 * (cw + gap);
        let cy = area.y() + (i / cols) as f32 * (ch + gap);
        let card = Rect::new(cx, cy, cw, ch);
        chrome::card(p, card, pal, glass);
        let is_active = ws.id == app.active_workspace();
        text.draw_bold(p, &ws.name, cx + 16.0, cy + 28.0, 15.0, pal.ink);
        let sub = format!(
            "{} · {} window(s){}",
            ws.layout.label(),
            app.wm.windows_on(ws.id).len(),
            if is_active { " · showing" } else { "" }
        );
        text.draw_right(p, &sub, cx + cw - 16.0, cy + 28.0, 12.0, pal.muted, false);
        if is_active {
            p.border(card, 10.0, 2.2, CRAB);
        }
        // Mini preview against the monitor those windows live on.
        let preview = Rect::new(cx + 14.0, cy + 42.0, cw - 28.0, ch - 56.0);
        p.rounded_rect(
            preview,
            8.0,
            if glass {
                chrome::hex(0x1a3049)
            } else if app.kind == ThemeKind::Dark {
                chrome::hex(0x162c47)
            } else {
                chrome::hex(0xe9e0cb)
            },
        );
        let wins: Vec<Window> = app
            .wm
            .windows_on(ws.id)
            .into_iter()
            .filter(|w| w.state != WindowState::Minimized)
            .cloned()
            .collect();
        if wins.is_empty() {
            text.draw_center(
                p,
                "Empty workspace",
                cx + cw / 2.0,
                cy + ch / 2.0 + 16.0,
                13.0,
                pal.muted,
                false,
            );
        }
        for win in &wins {
            let work = app
                .wm
                .monitor(win.monitor)
                .map(|m| m.work_area)
                .unwrap_or(Geo::new(0, 0, 1920, 1040));
            let r = map_rect(win.rect, work, preview.inset(6.0, 6.0, 6.0, 6.0));
            draw_mini_window(app, text, p, win, r, pal, glass, false);
        }
        app.hits.push(card, format!("ws:{}", ws.id));
    }
}

fn draw_alt_tab(app: &mut App, text: &Text, p: &mut Painter, w: f32, h: f32, pal: &Pal) {
    // Dim the desktop behind the switcher.
    p.fill_rect(
        Rect::new(
            SIDEBAR_W,
            chrome::title_h(),
            w - SIDEBAR_W,
            h - chrome::title_h() - chrome::status_h(),
        ),
        Color::BLACK.with_alpha(105),
    );
    let Some(session) = app.alt_tab.clone() else {
        return;
    };
    let shown: Vec<u64> = session.order.iter().take(7).copied().collect();
    let tile_w = 124.0;
    let tile_h = 148.0;
    let gap = 12.0;
    let panel_w = shown.len() as f32 * tile_w + (shown.len() as f32 + 1.0) * gap;
    let panel_h = tile_h + 92.0;
    let px = SIDEBAR_W + ((w - SIDEBAR_W) - panel_w) / 2.0;
    let py = chrome::title_h() + ((h - chrome::title_h() - chrome::status_h()) - panel_h) / 2.0;
    let panel = Rect::new(px, py, panel_w, panel_h);
    // Opaque switcher panel in every theme.
    p.shadow(
        panel,
        16.0,
        Point::new(0.0, 8.0),
        18.0,
        Color::BLACK.with_alpha(90),
    );
    p.rounded_rect(panel, 16.0, chrome::hex(0x10243e));
    p.border(panel, 16.0, 1.0, Color::WHITE.with_alpha(60));
    text.draw_bold(p, "Switch window", px + 18.0, py + 30.0, 15.0, Color::WHITE);
    text.draw_right(
        p,
        "most recently used first",
        px + panel_w - 18.0,
        py + 30.0,
        11.5,
        Color::WHITE.with_alpha(165),
        false,
    );
    for (i, id) in shown.iter().enumerate() {
        let Some(win) = app.wm.window(*id).cloned() else {
            continue;
        };
        let tx = px + gap + i as f32 * (tile_w + gap);
        let ty = py + 44.0;
        let tile = Rect::new(tx, ty, tile_w, tile_h);
        let selected = session.index == i;
        p.rounded_rect(
            tile,
            12.0,
            if selected {
                Color::WHITE.with_alpha(38)
            } else {
                Color::WHITE.with_alpha(14)
            },
        );
        if selected {
            p.border(tile, 12.0, 2.6, CRAB);
        }
        // App glyph tile.
        let glyph = Rect::new(tx + (tile_w - 46.0) / 2.0, ty + 14.0, 46.0, 46.0);
        p.rounded_rect(glyph, 11.0, app_color(&win.app));
        let initial = win
            .app
            .split_whitespace()
            .last()
            .and_then(|s| s.chars().next())
            .map(|c| c.to_string())
            .unwrap_or_else(|| "C".into());
        text.draw_center(
            p,
            &initial,
            tx + tile_w / 2.0,
            ty + 45.0,
            22.0,
            Color::WHITE,
            true,
        );
        let app_name = text.fit(&win.app, 11.5, tile_w - 14.0);
        text.draw_center(
            p,
            &app_name,
            tx + tile_w / 2.0,
            ty + 80.0,
            11.5,
            Color::WHITE,
            selected,
        );
        for (li, line) in text
            .wrap(&win.title, 10.5, tile_w - 16.0, 2)
            .iter()
            .enumerate()
        {
            text.draw_center(
                p,
                line,
                tx + tile_w / 2.0,
                ty + 97.0 + li as f32 * 14.0,
                10.5,
                Color::WHITE.with_alpha(185),
                false,
            );
        }
        let ws_name = app
            .wm
            .workspace(win.workspace)
            .map(|s| s.name.clone())
            .unwrap_or_default();
        let state = if win.state == WindowState::Minimized {
            " · minimized"
        } else {
            ""
        };
        text.draw_center(
            p,
            &text.fit(&format!("{ws_name}{state}"), 10.0, tile_w - 12.0),
            tx + tile_w / 2.0,
            ty + tile_h - 10.0,
            10.0,
            Color::WHITE.with_alpha(150),
            false,
        );
        app.hits.push(tile, format!("win:{id}"));
    }
    let _ = pal;
    text.draw_center(
        p,
        "Alt+Tab next  ·  Alt+Shift+Tab previous  ·  Enter switch  ·  Esc cancel",
        px + panel_w / 2.0,
        py + panel_h - 16.0,
        12.0,
        Color::WHITE.with_alpha(200),
        false,
    );
}

fn draw_confirm(app: &mut App, text: &Text, p: &mut Painter, w: f32, h: f32, pal: &Pal) {
    let Some(id) = app.confirm_close else {
        return;
    };
    p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::BLACK.with_alpha(120));
    let (title, app_name) = app
        .wm
        .window(id)
        .map(|win| (win.title.clone(), win.app.clone()))
        .unwrap_or_default();
    let dw = 460.0;
    let dh = 208.0;
    let dx = (w - dw) / 2.0;
    let dy = (h - dh) / 2.0;
    let dialog = Rect::new(dx, dy, dw, dh);
    // Opaque dialog in every theme, Glass included.
    p.shadow(
        dialog,
        14.0,
        Point::new(0.0, 8.0),
        18.0,
        Color::BLACK.with_alpha(100),
    );
    p.rounded_rect(dialog, 14.0, pal.paper);
    p.border(dialog, 14.0, 1.0, pal.border);
    p.fill_rect(Rect::new(dx + 16.0, dy, dw - 32.0, 4.0), CRAB);
    text.draw_bold(p, "Close this window?", dx + 24.0, dy + 42.0, 17.0, pal.ink);
    let mut ly = dy + 70.0;
    for line in text.wrap(
        &format!("{title} ({app_name}) will be closed. Crabby never closes or kills a window without your confirmation."),
        13.0,
        dw - 48.0,
        3,
    ) {
        text.draw(p, &line, dx + 24.0, ly, 13.0, pal.muted);
        ly += 19.0;
    }
    let cancel = Rect::new(
        dx + dw - 24.0 - 118.0 - 10.0 - 118.0,
        dy + dh - 62.0,
        118.0,
        40.0,
    );
    let confirm = Rect::new(dx + dw - 24.0 - 118.0, dy + dh - 62.0, 118.0, 40.0);
    chrome::button(
        text,
        p,
        cancel,
        "Cancel",
        Btn::Normal,
        pal,
        cancel.contains(app.hover),
        13.5,
    );
    chrome::button(
        text,
        p,
        confirm,
        "Close window",
        Btn::Accent,
        pal,
        confirm.contains(app.hover),
        13.5,
    );
    app.hits.push(cancel, "dialog:cancel");
    app.hits.push(confirm, "dialog:confirm");
}

fn draw(app: &mut App, text: &Text, fb: &mut Framebuffer, w: f32, h: f32, scale: f32) {
    app.hits.clear();
    let pal = chrome::palette(app.kind);
    let glass = app.kind == ThemeKind::Glass;
    let mut p = Painter::new(fb);
    p.set_scale(scale);
    chrome::draw_background(&mut p, w, h, app.kind, &pal);
    chrome::draw_titlebar(
        text,
        &mut p,
        w,
        "Crabby Window Management",
        "Tiling · workspaces · Alt-Tab · snap — model desktop, honest probe",
        app.kind,
        &pal,
        &mut app.hits,
    );
    draw_sidebar(app, text, &mut p, h, &pal, glass);

    let main_x = SIDEBAR_W + 18.0;
    let main_w = w - main_x - 18.0;
    let main_y = chrome::title_h() + 16.0;
    let main_h = h - main_y - chrome::status_h() - 14.0;
    match app.view {
        View::Tiling | View::AltTab | View::Snap => {
            let canvas = Rect::new(main_x, main_y, main_w, main_h - 118.0);
            draw_canvas(
                app,
                text,
                &mut p,
                canvas,
                &pal,
                glass,
                app.view != View::AltTab,
            );
            // Minimized strip.
            let minimized: Vec<Window> = app
                .wm
                .windows
                .iter()
                .filter(|win| win.state == WindowState::Minimized)
                .cloned()
                .collect();
            let strip_y = main_y + main_h - 108.0;
            if minimized.is_empty() {
                text.draw(
                    &mut p,
                    "No minimized windows. Super+1..9 workspaces · Super+H/J/K/L focus · Super+Q close (asks first)",
                    main_x,
                    strip_y + 18.0,
                    12.0,
                    pal.muted,
                );
            } else {
                text.draw_bold(
                    &mut p,
                    "Minimized:",
                    main_x,
                    strip_y + 18.0,
                    12.0,
                    pal.muted,
                );
                let mut cx = main_x + 112.0;
                for win in &minimized {
                    let label = text.fit(&win.title, 12.0, 220.0);
                    let cw = text.width(&label, 12.0) + 26.0;
                    let chip = Rect::new(cx, strip_y, cw, 26.0);
                    p.rounded_rect(chip, 13.0, pal.chip);
                    p.border(chip, 13.0, 1.0, pal.border);
                    text.draw(&mut p, &label, cx + 13.0, strip_y + 17.5, 12.0, pal.ink);
                    app.hits.push(chip, format!("win:{}", win.id));
                    cx += cw + 8.0;
                }
            }
            draw_controls(
                app,
                text,
                &mut p,
                main_x,
                main_y + main_h - 66.0,
                main_w,
                &pal,
            );
            text.draw(
                &mut p,
                "Arrows move focus · 1-9 switch workspace · Tab opens Alt-Tab · Q asks before closing",
                main_x,
                main_y + main_h - 8.0,
                11.5,
                pal.faint,
            );
            if app.view == View::Snap {
                draw_snap_assist(app, text, &mut p, canvas, &pal, glass);
            }
            if app.view == View::AltTab {
                draw_alt_tab(app, text, &mut p, w, h, &pal);
            }
        }
        View::Overview => {
            draw_overview(
                app,
                text,
                &mut p,
                Rect::new(main_x, main_y, main_w, main_h),
                &pal,
                glass,
            );
        }
    }
    draw_confirm(app, text, &mut p, w, h, &pal);
    let right = format!(
        "{} windows · {} workspaces · {} displays · {}",
        app.wm.windows.len(),
        app.wm.workspaces.len(),
        app.wm.monitors.len(),
        app.source_label
    );
    chrome::draw_statusbar(
        text,
        &mut p,
        w,
        h,
        &app.status.clone(),
        &right,
        app.kind,
        &pal,
    );
}

// ---------- args + main ----------

struct Args {
    theme: Option<ThemeKind>,
    view: Option<View>,
    dialog: bool,
    render: Option<String>,
    list_windows: bool,
    control: Option<String>,
    wayland_list_windows: bool,
    wayland_control: Option<String>,
    wayland_list_workspaces: bool,
    wayland_activate_workspace: Option<String>,
    confirm: bool,
    yes: bool,
    display: Option<String>,
    publish_foreground_app: Option<String>,
    watch_secs: Option<u64>,
    help: bool,
}

fn parse_args() -> Result<Args, String> {
    parse_args_from(std::env::args().skip(1))
}

/// Strict parser: unknown flags, duplicates, values attached
/// to boolean flags, empty/missing values (a following
/// `--flag` is never swallowed as a value; use `--flag=value`
/// for a value that starts with `--`), and conflicting modes
/// are all usage errors. `--help` still wins over mode
/// conflicts, but not over syntax errors.
fn parse_args_from(args: impl IntoIterator<Item = String>) -> Result<Args, String> {
    let mut a = Args {
        theme: None,
        view: None,
        dialog: false,
        render: None,
        list_windows: false,
        control: None,
        wayland_list_windows: false,
        wayland_control: None,
        wayland_list_workspaces: false,
        wayland_activate_workspace: None,
        confirm: false,
        yes: false,
        display: None,
        publish_foreground_app: None,
        watch_secs: None,
        help: false,
    };
    let mut it = args.into_iter().collect::<Vec<_>>().into_iter();
    while let Some(arg) = it.next() {
        let (key, inline) = match arg.split_once('=') {
            Some((k, v)) => (k.to_string(), Some(v.to_string())),
            None => (arg.clone(), None),
        };
        // A value flag's value: inline `--flag=value`, else the
        // next argument unless it looks like another flag.
        let value = |it: &mut std::vec::IntoIter<String>, name: &str| -> Result<String, String> {
            let v = match inline.clone() {
                Some(v) => v,
                None => match it.next() {
                    Some(next) if !next.starts_with("--") => next,
                    _ => return Err(format!("{name} needs a value")),
                },
            };
            if v.is_empty() {
                return Err(format!("{name} needs a non-empty value"));
            }
            Ok(v)
        };
        let no_value = |name: &str| -> Result<(), String> {
            if inline.is_some() {
                return Err(format!("{name} takes no value"));
            }
            Ok(())
        };
        match key.as_str() {
            "--help" | "-h" => {
                no_value("--help")?;
                a.help = true;
            }
            "--theme" => {
                if a.theme.is_some() {
                    return Err("duplicate --theme".into());
                }
                let v = value(&mut it, "--theme")?;
                a.theme = Some(
                    chrome::theme_from_str(&v)
                        .ok_or_else(|| format!("unknown theme {v:?} (light|dark|glass)"))?,
                );
            }
            "--view" => {
                if a.view.is_some() {
                    return Err("duplicate --view".into());
                }
                let v = value(&mut it, "--view")?;
                if v == "dialog" {
                    a.dialog = true;
                    a.view = Some(View::Tiling);
                } else {
                    a.view = Some(View::from_str(&v).ok_or_else(|| {
                        format!("unknown view {v:?} (tiling|overview|alttab|snap|dialog)")
                    })?);
                }
            }
            "--render" => {
                if a.render.is_some() {
                    return Err("duplicate --render".into());
                }
                let v = value(&mut it, "--render")?;
                if v.chars().any(char::is_control) {
                    return Err(format!("invalid --render {v:?} (control characters)"));
                }
                a.render = Some(v);
            }
            "--list-windows" => {
                no_value("--list-windows")?;
                if a.list_windows {
                    return Err("duplicate --list-windows".into());
                }
                a.list_windows = true;
            }
            "--control" => {
                if a.control.is_some() {
                    return Err("duplicate --control".into());
                }
                a.control = Some(value(&mut it, "--control")?);
            }
            "--wayland-list-windows" => {
                no_value("--wayland-list-windows")?;
                if a.wayland_list_windows {
                    return Err("duplicate --wayland-list-windows".into());
                }
                a.wayland_list_windows = true;
            }
            "--wayland-control" => {
                if a.wayland_control.is_some() {
                    return Err("duplicate --wayland-control".into());
                }
                a.wayland_control = Some(value(&mut it, "--wayland-control")?);
            }
            "--wayland-list-workspaces" => {
                no_value("--wayland-list-workspaces")?;
                if a.wayland_list_workspaces {
                    return Err("duplicate --wayland-list-workspaces".into());
                }
                a.wayland_list_workspaces = true;
            }
            "--wayland-activate-workspace" => {
                if a.wayland_activate_workspace.is_some() {
                    return Err("duplicate --wayland-activate-workspace".into());
                }
                a.wayland_activate_workspace =
                    Some(value(&mut it, "--wayland-activate-workspace")?);
            }
            "--confirm" => {
                no_value("--confirm")?;
                if a.confirm {
                    return Err("duplicate --confirm".into());
                }
                a.confirm = true;
            }
            "--yes" => {
                no_value("--yes")?;
                if a.yes {
                    return Err("duplicate --yes".into());
                }
                a.yes = true;
            }
            "--display" => {
                if a.display.is_some() {
                    return Err("duplicate --display".into());
                }
                let v = value(&mut it, "--display")?;
                if v.chars().any(|c| {
                    c.is_control()
                        || c.is_whitespace()
                        || matches!(c, '\u{00ad}' | '\u{061c}' | '\u{180b}'..='\u{180f}'
                            | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                            | '\u{2060}'..='\u{206f}' | '\u{feff}')
                }) {
                    return Err(format!(
                        "invalid --display {v:?} (whitespace/control/format characters)"
                    ));
                }
                a.display = Some(v);
            }
            "--publish-foreground-app" => {
                if a.publish_foreground_app.is_some() {
                    return Err("duplicate --publish-foreground-app".into());
                }
                let v = value(&mut it, "--publish-foreground-app")?;
                if v.chars().any(char::is_control) {
                    return Err(format!(
                        "invalid --publish-foreground-app {v:?} (control characters)"
                    ));
                }
                a.publish_foreground_app = Some(v);
            }
            "--watch-secs" => {
                if a.watch_secs.is_some() {
                    return Err("duplicate --watch-secs".into());
                }
                let v = value(&mut it, "--watch-secs")?;
                a.watch_secs = Some(parse_watch_secs(&v)?);
            }
            other => return Err(format!("unknown argument {other:?} (try --help)")),
        }
    }
    if !a.help {
        let modes = [
            a.list_windows,
            a.control.is_some(),
            a.wayland_list_windows,
            a.wayland_control.is_some(),
            a.wayland_list_workspaces,
            a.wayland_activate_workspace.is_some(),
            a.render.is_some(),
            a.publish_foreground_app.is_some(),
        ]
        .iter()
        .filter(|m| **m)
        .count();
        if modes > 1 {
            return Err(
                "--list-windows, --control, --wayland-list-windows, --wayland-control, \
                 --wayland-list-workspaces, --wayland-activate-workspace, --render and \
                 --publish-foreground-app are mutually exclusive"
                    .into(),
            );
        }
        if a.watch_secs.is_some() && a.publish_foreground_app.is_none() {
            return Err("--watch-secs requires --publish-foreground-app".into());
        }
        if a.yes
            && a.control.is_none()
            && a.wayland_control.is_none()
            && a.wayland_activate_workspace.is_none()
        {
            return Err(
                "--yes requires --control, --wayland-control or --wayland-activate-workspace"
                    .into(),
            );
        }
        if a.confirm && a.wayland_control.is_none() {
            return Err("--confirm requires --wayland-control".into());
        }
        if a.display.is_some()
            && !a.list_windows
            && a.control.is_none()
            && a.publish_foreground_app.is_none()
        {
            return Err(
                "--display requires --list-windows, --control or --publish-foreground-app".into(),
            );
        }
        if (a.theme.is_some() || a.view.is_some())
            && (a.list_windows
                || a.control.is_some()
                || a.wayland_list_windows
                || a.wayland_control.is_some()
                || a.wayland_list_workspaces
                || a.wayland_activate_workspace.is_some()
                || a.publish_foreground_app.is_some())
        {
            return Err("--theme/--view apply to the GUI and --render, not to the \
                 list/control/publish modes"
                .into());
        }
    }
    Ok(a)
}

/// `--watch-secs N`: canonical decimal, 5..=120. The bounds
/// are the seam contract: poll no faster than 5s, and never
/// let the stamp age past the 120s producer refresh cadence
/// between checks.
fn parse_watch_secs(v: &str) -> Result<u64, String> {
    let canonical = !v.is_empty()
        && v.bytes().all(|b| b.is_ascii_digit())
        && (v.len() == 1 || !v.starts_with('0'));
    let n: u64 = if canonical {
        v.parse()
            .map_err(|_| format!("invalid --watch-secs {v:?} (5..=120)"))?
    } else {
        return Err(format!("invalid --watch-secs {v:?} (5..=120)"));
    };
    if !(5..=120).contains(&n) {
        return Err(format!("invalid --watch-secs {v:?} (5..=120)"));
    }
    Ok(n)
}

const HELP: &str = "\
Crabby Window Management — tiling, workspaces, Alt-Tab, snap

Usage: crabby-wm [--theme light|dark|glass]
                 [--view tiling|overview|alttab|snap|dialog]
                 [--render out.png]
                 [--list-windows [--display :0]]
                 [--control SPEC [--yes] [--display :0]]
                 [--wayland-list-windows]
                 [--wayland-control SPEC [--yes] [--confirm]]
                 [--wayland-list-workspaces]
                 [--wayland-activate-workspace SEL [--yes]]
                 [--publish-foreground-app FILE
                    [--watch-secs N] [--display :0]]

  --theme <name>   Light, Dark or Glass (default: light;
                   env CRABBY_WM_THEME works too)
  --view <name>    Start view (env CRABBY_WM_VIEW too);
                   'dialog' shows the close confirmation
  --render <path>  Render one frame headlessly to a PNG
                   (env CRABBY_WM_RENDER too)
  --list-windows   List real windows read-only from the
                   X11/EWMH window manager and exit
  --display <name> X display for --list-windows/--control/
                   --publish-foreground-app (with the last,
                   pins the X11 readout even in a Wayland
                   session)
  --publish-foreground-app <file>
                   Publish the foreground app identity to
                   the shell's foreground-app seam file and
                   exit. X11: the EWMH active window's
                   WM_CLASS class. Wayland session (no
                   --display): the activated toplevel's
                   app_id via zwlr_foreign_toplevel_manager_v1
                   (wlroots compositors), falling back to
                   ext_foreign_toplevel_list_v1 where only
                   that is offered (sole mapped toplevel
                   only; it has no activation state).
                   Never a window title. Explicit
                   'none' when no identity is established
                   (no EWMH WM / neither global offered,
                   no, several or minimized active/sole
                   toplevels, invalid class/app_id). The parent directory must exist;
                   symlinks are refused. On a readout error,
                   'none' is still published (fail closed)
                   and the exit code is 1.
  --watch-secs <n> With --publish-foreground-app only:
                   keep publishing until killed, on identity
                   change or when the stamp is 60s old. X11
                   re-checks every n seconds (5..=120);
                   Wayland holds the compositor connection
                   and wakes on activation changes, using n
                   as the reconnect cadence after an error.
                   A readout error publishes 'none' and
                   keeps watching; a publish error exits 1.
  --control <spec> EWMH control request, DRY RUN unless --yes:
                   activate:ID | minimize:ID | close:ID |
                   moveresize:ID:x,y,w,h |
                   state:ID:add|remove|toggle:STATE |
                   desktop:ID:N|sticky | switch:N
                   (ID decimal or 0xHEX, desktops 1-based).
                   Sending also needs the capability opted in
                   via CRABBY_WM_EWMH_CONTROL=focus,move,state,
                   workspace,close (deny by default; 'all'
                   never includes close). Close is a polite
                   request, never a kill.
  --yes            Actually send --control (and confirm
                   close), --wayland-control or
                   --wayland-activate-workspace
  --wayland-list-windows
                   List real toplevels read-only from the
                   compositor via zwlr_foreign_toplevel_
                   manager_v1 (wlroots compositors; GNOME/
                   Mutter offers no such global and this
                   exits 1 saying so) and exit
  --wayland-control <spec>
                   Wayland toplevel control request, DRY
                   RUN unless --yes: activate:SEL |
                   close:SEL | maximize:SEL |
                   unmaximize:SEL | minimize:SEL |
                   unminimize:SEL | fullscreen:SEL
                   [:output:N] | unfullscreen:SEL
                   (SEL = index from --wayland-list-
                   windows, or app:<app_id> matching
                   exactly one toplevel). Sending also
                   needs the capability opted in via
                   CRABBY_WM_WAYLAND_CONTROL=focus,state,
                   workspace,close (deny by default;
                   'all' never includes close). Close is
                   a polite request, never a kill, and
                   additionally needs --confirm.
  --confirm        Per-call confirmation for a
                   --wayland-control close (required
                   even for the dry run)
  --wayland-list-workspaces
                   List workspaces/groups read-only via
                   ext-workspace-v1 and exit (exits 1
                   where the compositor does not offer it)
  --wayland-activate-workspace <sel>
                   Activate a workspace by index (from
                   --wayland-list-workspaces) or exact
                   name/id, DRY RUN unless --yes; needs
                   CRABBY_WM_WAYLAND_CONTROL=workspace
  --help           This text

On a Wayland session offering zwlr-foreign-toplevel, the
canvas windows are the real toplevels enumerated from the
compositor (labelled in the status bar; workspaces from
ext-workspace-v1 when offered); otherwise the canvas is a
model desktop. The host probe in the sidebar reads the real
session/DRM/compositor state on Linux, --list-windows reads
the real EWMH window list, --control and --wayland-control
(gated, dry-run by default) can ask the host WM/compositor
to focus/restate/close real windows, and
--publish-foreground-app feeds the shell's foreground-app
seam from the same EWMH readout, or from the compositor's
foreign-toplevel readout in a Wayland session. The GUI
itself does not drive control. Closing always asks first.
";

/// `--wayland-list-windows`: real toplevels from the
/// compositor, read-only. Exit 1 where the global is not
/// offered (GNOME/Mutter) — never an invented list.
fn run_wayland_list_windows() -> i32 {
    let conn = match crabby_wm::WaylandWm::connect_env(crabby_wm::WAYLAND_TIMEOUT) {
        Ok(conn) => conn,
        Err(e) => {
            eprintln!("crabby-wm: {e}");
            return 1;
        }
    };
    match conn.toplevels() {
        Ok(snap) => {
            println!("{}", snap.summary());
            for (i, out) in snap.outputs.iter().enumerate() {
                println!(
                    "output {i}: id={} {}",
                    out.id,
                    out.name.as_deref().unwrap_or("(unnamed)")
                );
            }
            for (i, top) in snap.toplevels.iter().enumerate() {
                let mut flags = Vec::new();
                if top.activated {
                    flags.push("activated");
                }
                if top.maximized {
                    flags.push("maximized");
                }
                if top.minimized {
                    flags.push("minimized");
                }
                if top.fullscreen {
                    flags.push("fullscreen");
                }
                let outputs = top
                    .outputs
                    .iter()
                    .map(|id| {
                        snap.outputs
                            .iter()
                            .position(|o| o.id == *id)
                            .map(|i| i.to_string())
                            .unwrap_or_else(|| "?".into())
                    })
                    .collect::<Vec<_>>()
                    .join(",");
                println!(
                    "{i} handle={} [{}] {} outputs=[{}]{}",
                    top.handle,
                    if top.app_id.is_empty() {
                        "(no app_id)"
                    } else {
                        &top.app_id
                    },
                    top.title,
                    outputs,
                    if flags.is_empty() {
                        String::new()
                    } else {
                        format!(" {}", flags.join(","))
                    },
                );
            }
            0
        }
        Err(e) => {
            eprintln!("crabby-wm: {e}");
            1
        }
    }
}

/// `--wayland-control`: dry-run by default. Sending
/// requires `--yes` *and* the capability opted in via
/// `CRABBY_WM_WAYLAND_CONTROL`; close additionally requires
/// `--confirm` (even to dry-run it).
fn run_wayland_control(spec: &str, yes: bool, confirm: bool) -> i32 {
    let req = match crabby_wm::wayland_parse_cli_spec(spec) {
        Ok(req) => req,
        Err(e) => {
            eprintln!("crabby-wm: {e}");
            return 2;
        }
    };
    let gate = match crabby_wm::WaylandGate::from_env() {
        Ok(gate) => gate,
        Err(e) => {
            eprintln!("crabby-wm: {e}");
            return 2;
        }
    };
    // Gate/confirmation refusals happen before connecting.
    if let Err(e) = crabby_wm::wayland_check_control_gate(&req, &gate, confirm) {
        eprintln!("crabby-wm: {e}");
        return 1;
    }
    let mut conn = match crabby_wm::WaylandWm::connect_env(crabby_wm::WAYLAND_TIMEOUT) {
        Ok(conn) => conn,
        Err(e) => {
            eprintln!("crabby-wm: {e}");
            return 1;
        }
    };
    if !yes {
        let snap = match conn.toplevels() {
            Ok(snap) => snap,
            Err(e) => {
                eprintln!("crabby-wm: {e}");
                return 1;
            }
        };
        match crabby_wm::wayland_plan_control(&req, &gate, confirm, &snap) {
            Ok(planned) => {
                println!(
                    "DRY RUN (nothing sent): {} [handle {} opcode {}]",
                    planned.description, planned.handle, planned.opcode
                );
                println!("re-run with --yes to send (capability must stay opted in)");
                0
            }
            Err(e) => {
                eprintln!("crabby-wm: {e}");
                1
            }
        }
    } else {
        match conn.control(&req, &gate, confirm) {
            Ok(description) => {
                println!(
                    "sent: {description} (the compositor may still ignore it; \
                     verify with --wayland-list-windows)"
                );
                0
            }
            Err(e) => {
                eprintln!("crabby-wm: {e}");
                1
            }
        }
    }
}

/// `--wayland-list-workspaces`: ext-workspace-v1 readout.
fn run_wayland_list_workspaces() -> i32 {
    let conn = match crabby_wm::WaylandWm::connect_env(crabby_wm::WAYLAND_TIMEOUT) {
        Ok(conn) => conn,
        Err(e) => {
            eprintln!("crabby-wm: {e}");
            return 1;
        }
    };
    match conn.workspaces() {
        Ok(snap) => {
            println!("{}", snap.summary());
            for (i, group) in snap.groups.iter().enumerate() {
                println!(
                    "group {i}: handle={} outputs={:?} workspaces={:?}",
                    group.handle, group.outputs, group.workspaces
                );
            }
            for (i, ws) in snap.workspaces.iter().enumerate() {
                let mut flags = Vec::new();
                if ws.active {
                    flags.push("active");
                }
                if ws.urgent {
                    flags.push("urgent");
                }
                if ws.hidden {
                    flags.push("hidden");
                }
                println!(
                    "{i} handle={} id={} name={:?} coordinates={:?}{}",
                    ws.handle,
                    ws.id.as_deref().unwrap_or("-"),
                    ws.name,
                    ws.coordinates,
                    if flags.is_empty() {
                        String::new()
                    } else {
                        format!(" {}", flags.join(","))
                    },
                );
            }
            0
        }
        Err(e) => {
            eprintln!("crabby-wm: {e}");
            1
        }
    }
}

/// `--wayland-activate-workspace`: dry-run unless `--yes`,
/// gated by `CRABBY_WM_WAYLAND_CONTROL=workspace`.
fn run_wayland_activate_workspace(selector: &str, yes: bool) -> i32 {
    let selector = match crabby_wm::WorkspaceSelector::parse(selector) {
        Ok(selector) => selector,
        Err(e) => {
            eprintln!("crabby-wm: {e}");
            return 2;
        }
    };
    let gate = match crabby_wm::WaylandGate::from_env() {
        Ok(gate) => gate,
        Err(e) => {
            eprintln!("crabby-wm: {e}");
            return 2;
        }
    };
    if let Err(e) = gate.require("workspace") {
        eprintln!("crabby-wm: {e}");
        return 1;
    }
    let mut conn = match crabby_wm::WaylandWm::connect_env(crabby_wm::WAYLAND_TIMEOUT) {
        Ok(conn) => conn,
        Err(e) => {
            eprintln!("crabby-wm: {e}");
            return 1;
        }
    };
    let req = crabby_wm::WaylandWorkspaceRequest::Activate(selector);
    if !yes {
        let snap = match conn.workspaces() {
            Ok(snap) => snap,
            Err(e) => {
                eprintln!("crabby-wm: {e}");
                return 1;
            }
        };
        match crabby_wm::wayland_plan_workspace(&req, &gate, false, &snap) {
            Ok(planned) => {
                println!("DRY RUN (nothing sent): {}", planned.description);
                println!("re-run with --yes to send (capability must stay opted in)");
                0
            }
            Err(e) => {
                eprintln!("crabby-wm: {e}");
                1
            }
        }
    } else {
        match conn.workspace_control(&req, &gate, false) {
            Ok(description) => {
                println!("sent: {description} (verify with --wayland-list-workspaces)");
                0
            }
            Err(e) => {
                eprintln!("crabby-wm: {e}");
                1
            }
        }
    }
}

/// `--control`: dry-run by default. Sending requires `--yes`
/// (which is also the per-call close confirmation) *and* the
/// capability opted in via `CRABBY_WM_EWMH_CONTROL`.
fn run_control(spec: &str, yes: bool, display: Option<&str>) -> i32 {
    let req = match crabby_wm::ewmh_parse_cli_spec(spec) {
        Ok(req) => req,
        Err(e) => {
            eprintln!("crabby-wm: {e}");
            return 2;
        }
    };
    let gate = match crabby_wm::ControlGate::from_env() {
        Ok(gate) => gate,
        Err(e) => {
            eprintln!("crabby-wm: {e}");
            return 2;
        }
    };
    if !yes {
        // Plan against a live snapshot when reachable so stale
        // ids/desktops are caught in the dry run too. Without
        // a snapshot the dry run cannot validate the target,
        // so it must not report a successful plan; a close
        // dry-run likewise still needs --yes confirmation.
        let snap = match crabby_wm::ewmh_list_windows(display) {
            Ok(snap) => snap,
            Err(e) => {
                eprintln!("crabby-wm: cannot validate dry run: {e}");
                return 1;
            }
        };
        match crabby_wm::ewmh_plan(&req, &gate, false, Some(&snap)) {
            Ok(planned) => {
                println!(
                    "DRY RUN (nothing sent): {} [{} data={:?}]",
                    planned.description, planned.message_type, planned.data
                );
                println!("re-run with --yes to send (capability must stay opted in)");
                0
            }
            Err(e) => {
                eprintln!("crabby-wm: {e}");
                1
            }
        }
    } else {
        match crabby_wm::ewmh_execute(display, &req, &gate, true) {
            Ok(description) => {
                println!("sent: {description} (the WM may still adjust or ignore it; verify with --list-windows)");
                0
            }
            Err(e) => {
                eprintln!("crabby-wm: {e}");
                1
            }
        }
    }
}

/// One X11 foreground reading: the identity to publish,
/// plus the snapshot error when the readout itself failed
/// or no EWMH WM answered. An error reading always carries
/// `None` — publish explicit `none`, fail closed, never the
/// last known identity.
fn read_foreground_identity(display: Option<&str>) -> (Option<String>, Option<String>) {
    match crabby_wm::ewmh_list_windows(display) {
        Ok(snap) if snap.supported => (crabby_wm::foreground_identity_from_snapshot(&snap), None),
        Ok(snap) => (
            None,
            Some(format!(
                "no EWMH window manager answered on {}",
                snap.display
            )),
        ),
        Err(e) => (None, Some(e)),
    }
}

/// Publish one reading when the seam needs it (identity
/// change or stamp refresh), naming any readout error that
/// came with it. `Err` means the publish itself failed and
/// the producer should exit — a supervisor should restart
/// a producer that cannot write its seam.
fn publish_foreground_reading(
    path: &std::path::Path,
    pid: u32,
    published: &mut Option<crabby_wm::PublishedForeground>,
    identity: Option<String>,
    readout_error: Option<&str>,
) -> Result<(), ()> {
    let now = crabby_wm::now_unix().max(0) as u64;
    if !crabby_wm::should_publish_foreground(published.as_ref(), identity.as_deref(), now) {
        return Ok(());
    }
    match crabby_wm::publish_foreground_app(path, identity.as_deref(), pid, now) {
        Ok(_) => {
            let name = identity.as_deref().unwrap_or("none (explicit)");
            match readout_error {
                None => println!("published foreground app {name} to {path:?}"),
                Some(e) => {
                    eprintln!("crabby-wm: {e}; published foreground app {name} to {path:?}")
                }
            }
            *published = Some(crabby_wm::PublishedForeground {
                app: identity,
                epoch_secs: now,
            });
            Ok(())
        }
        Err(e) => {
            match readout_error {
                None => eprintln!("crabby-wm: could not publish foreground app: {e}"),
                Some(read_e) => {
                    eprintln!("crabby-wm: {read_e}; and could not publish foreground app none: {e}")
                }
            }
            Err(())
        }
    }
}

/// `--publish-foreground-app` on X11: one-shot, or a watch
/// loop re-reading the EWMH snapshot every `watch_secs`.
/// Exit 0 on publish (explicit `none` included), 1 on
/// snapshot/publish error. On a snapshot error `none` is
/// still published first (fail closed for the family gate)
/// and the error is named; in watch mode a snapshot error
/// keeps watching (the X session may come back).
fn run_publish_foreground_app_x11(
    path: &std::path::Path,
    display: Option<&str>,
    watch_secs: Option<u64>,
) -> i32 {
    let pid = std::process::id();
    let mut published: Option<crabby_wm::PublishedForeground> = None;
    loop {
        let (identity, snapshot_error) = read_foreground_identity(display);
        if publish_foreground_reading(
            path,
            pid,
            &mut published,
            identity,
            snapshot_error.as_deref(),
        )
        .is_err()
        {
            return 1;
        }
        match watch_secs {
            None => return if snapshot_error.is_some() { 1 } else { 0 },
            Some(secs) => std::thread::sleep(Duration::from_secs(secs)),
        }
    }
}

/// `--publish-foreground-app` on Wayland: one-shot, or a
/// watch loop holding the compositor connection and waking
/// on activation changes. Same exit and fail-closed rules
/// as the X11 producer: an unsupported/unreachable/broken
/// compositor publishes explicit `none` (exit 1 one-shot);
/// in watch mode it keeps retrying on the `watch_secs`
/// cadence (the compositor may come back), and a publish
/// error exits. While connected, the poll slice is the
/// watch cadence capped at the seam's stamp-refresh age,
/// so an unchanged identity is still republished in time
/// and a change is published as it commits, not at the
/// next tick.
fn run_publish_foreground_app_wayland(path: &std::path::Path, watch_secs: Option<u64>) -> i32 {
    let pid = std::process::id();
    let mut published: Option<crabby_wm::PublishedForeground> = None;
    loop {
        let mut conn = match crabby_wm::WaylandForeground::connect_env(
            crabby_wm::WAYLAND_FOREGROUND_HANDSHAKE_TIMEOUT,
        ) {
            Ok(conn) => conn,
            Err(e) => {
                if publish_foreground_reading(path, pid, &mut published, None, Some(&e)).is_err() {
                    return 1;
                }
                match watch_secs {
                    None => return 1,
                    Some(secs) => {
                        std::thread::sleep(Duration::from_secs(secs));
                        continue;
                    }
                }
            }
        };
        if publish_foreground_reading(path, pid, &mut published, conn.identity(), None).is_err() {
            return 1;
        }
        let Some(secs) = watch_secs else {
            return 0;
        };
        loop {
            let now = crabby_wm::now_unix().max(0) as u64;
            let stamp_age = published
                .as_ref()
                .map(|p| now.saturating_sub(p.epoch_secs))
                .unwrap_or(crabby_wm::FOREGROUND_REFRESH_SECS);
            let slice = secs
                .min(
                    crabby_wm::FOREGROUND_REFRESH_SECS
                        .saturating_sub(stamp_age)
                        .max(1),
                )
                .max(1);
            match conn.poll(Duration::from_secs(slice)) {
                Ok(_) => {
                    if publish_foreground_reading(path, pid, &mut published, conn.identity(), None)
                        .is_err()
                    {
                        return 1;
                    }
                }
                Err(e) => {
                    if publish_foreground_reading(path, pid, &mut published, None, Some(&e))
                        .is_err()
                    {
                        return 1;
                    }
                    break;
                }
            }
        }
        std::thread::sleep(Duration::from_secs(secs));
    }
}

/// `--publish-foreground-app`: pick the readout for the
/// session (see `select_foreground_source`: `--display`
/// pins X11, a Wayland session uses the compositor's
/// foreign-toplevel readout, anything else is X11/EWMH)
/// and run it.
fn run_publish_foreground_app(path: &str, display: Option<&str>, watch_secs: Option<u64>) -> i32 {
    let path = std::path::Path::new(path);
    let wayland_display = std::env::var("WAYLAND_DISPLAY").ok();
    let session_type = std::env::var("XDG_SESSION_TYPE").ok();
    match crabby_wm::select_foreground_source(
        display,
        wayland_display.as_deref(),
        session_type.as_deref(),
    ) {
        crabby_wm::ForegroundSource::Wayland => {
            run_publish_foreground_app_wayland(path, watch_secs)
        }
        crabby_wm::ForegroundSource::X11 => {
            run_publish_foreground_app_x11(path, display, watch_secs)
        }
    }
}

fn main() {
    platform::enable_dpi_awareness();
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("crabby-wm: {e}");
            std::process::exit(2);
        }
    };
    if args.help {
        print!("{HELP}");
        return;
    }
    if args.list_windows {
        match crabby_wm::ewmh_list_windows(args.display.as_deref()) {
            Ok(snap) => {
                println!("{}", snap.summary());
                if let Some(active) = snap.active_window {
                    println!("active: 0x{active:x}");
                }
                for win in &snap.windows {
                    let desktop = win
                        .desktop
                        .map(|d| (d + 1).to_string())
                        .unwrap_or_else(|| "all".into());
                    let rect = win
                        .rect
                        .map(|r| format!("{}x{}+{}+{}", r.w, r.h, r.x, r.y))
                        .unwrap_or_else(|| "?".into());
                    let mut flags = Vec::new();
                    if win.minimized {
                        flags.push("minimized");
                    }
                    if win.maximized {
                        flags.push("maximized");
                    }
                    if win.fullscreen {
                        flags.push("fullscreen");
                    }
                    if win.always_on_top {
                        flags.push("above");
                    }
                    if win.urgent {
                        flags.push("urgent");
                    }
                    println!(
                        "0x{:x} desktop={} {} [{}] {} ({}){}",
                        win.id,
                        desktop,
                        rect,
                        win.app,
                        win.title,
                        win.pid
                            .map(|p| format!("pid {p}"))
                            .unwrap_or_else(|| "pid ?".into()),
                        if flags.is_empty() {
                            String::new()
                        } else {
                            format!(" {}", flags.join(","))
                        },
                    );
                }
                if !snap.supported {
                    std::process::exit(1);
                }
            }
            Err(e) => {
                eprintln!("crabby-wm: {e}");
                std::process::exit(1);
            }
        }
        return;
    }
    if let Some(spec) = &args.control {
        let code = run_control(spec, args.yes, args.display.as_deref());
        std::process::exit(code);
    }
    if args.wayland_list_windows {
        std::process::exit(run_wayland_list_windows());
    }
    if let Some(spec) = &args.wayland_control {
        std::process::exit(run_wayland_control(spec, args.yes, args.confirm));
    }
    if args.wayland_list_workspaces {
        std::process::exit(run_wayland_list_workspaces());
    }
    if let Some(selector) = &args.wayland_activate_workspace {
        std::process::exit(run_wayland_activate_workspace(selector, args.yes));
    }
    if let Some(path) = &args.publish_foreground_app {
        let code = run_publish_foreground_app(path, args.display.as_deref(), args.watch_secs);
        std::process::exit(code);
    }
    let kind = args
        .theme
        .or_else(|| {
            std::env::var("CRABBY_WM_THEME")
                .ok()
                .and_then(|v| chrome::theme_from_str(&v))
        })
        .unwrap_or(ThemeKind::Light);
    let view = args
        .view
        .or_else(|| {
            std::env::var("CRABBY_WM_VIEW")
                .ok()
                .and_then(|v| View::from_str(&v))
        })
        .unwrap_or(View::Tiling);
    let render = args.render.clone().or_else(|| {
        std::env::var("CRABBY_WM_RENDER")
            .ok()
            .filter(|v| !v.is_empty() && !v.chars().any(char::is_control))
    });
    let mut app = App::new(kind, view, args.dialog);
    let text = Text::load();

    if let Some(path) = render {
        let (w, h) = (1280u32, 820u32);
        let mut fb = Framebuffer::new(w, h);
        draw(&mut app, &text, &mut fb, w as f32, h as f32, 1.0);
        let png = encode_png_argb(fb.pixels(), w, h);
        if let Some(parent) = std::path::PathBuf::from(&path).parent() {
            if !parent.as_os_str().is_empty() {
                let _ = std::fs::create_dir_all(parent);
            }
        }
        std::fs::write(&path, png).expect("write screenshot png");
        println!("rendered {path} ({w}x{h})");
        return;
    }

    let config = WindowConfig {
        title: "Crabby Window Management".into(),
        width: 1220,
        height: 780,
    };
    let mut window = match create_window(&config) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("crabby-wm: {e}");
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
            Some(Event::Key {
                key,
                pressed: true,
                modifiers,
            }) => {
                app.key(key, modifiers.shift, modifiers.alt);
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
}

#[cfg(test)]
mod cli_tests {
    use super::*;

    fn parse(argv: &[&str]) -> Result<Args, String> {
        parse_args_from(argv.iter().map(|s| s.to_string()))
    }

    #[test]
    fn publish_and_watch_parse() {
        let a = parse(&["--publish-foreground-app", "/tmp/fg.txt"]).unwrap();
        assert_eq!(a.publish_foreground_app.as_deref(), Some("/tmp/fg.txt"));
        assert_eq!(a.watch_secs, None);
        let a = parse(&[
            "--publish-foreground-app=/tmp/fg.txt",
            "--watch-secs",
            "30",
            "--display",
            ":0",
        ])
        .unwrap();
        assert_eq!(a.watch_secs, Some(30));
        assert_eq!(a.display.as_deref(), Some(":0"));
        // Bounds are inclusive.
        assert_eq!(
            parse(&["--publish-foreground-app", "f", "--watch-secs=5"])
                .unwrap()
                .watch_secs,
            Some(5)
        );
        assert_eq!(
            parse(&["--publish-foreground-app", "f", "--watch-secs=120"])
                .unwrap()
                .watch_secs,
            Some(120)
        );
        // A value starting with `--` works in inline form.
        let a = parse(&["--publish-foreground-app=--odd-name"]).unwrap();
        assert_eq!(a.publish_foreground_app.as_deref(), Some("--odd-name"));
    }

    #[test]
    fn watch_secs_is_strict() {
        for bad in [
            "0",
            "4",
            "121",
            "030",
            "+30",
            "-30",
            "30.0",
            " 30",
            "30 ",
            "abc",
            "999999999999999999999",
        ] {
            let argv = ["--publish-foreground-app", "f", "--watch-secs", bad];
            // A leading-dash value is not swallowed as a value.
            assert!(parse(&argv).is_err(), "{bad:?}");
            let inline = format!("--watch-secs={bad}");
            assert!(
                parse(&["--publish-foreground-app", "f", &inline]).is_err(),
                "{bad:?} inline"
            );
        }
    }

    #[test]
    fn publish_conflicts_and_duplicates_are_usage_errors() {
        for argv in [
            vec!["--watch-secs", "30"],
            vec!["--publish-foreground-app"],
            vec!["--publish-foreground-app", "--watch-secs", "30"],
            vec!["--publish-foreground-app="],
            vec![
                "--publish-foreground-app",
                "a",
                "--publish-foreground-app",
                "b",
            ],
            vec![
                "--publish-foreground-app",
                "a",
                "--watch-secs",
                "30",
                "--watch-secs",
                "31",
            ],
            vec!["--publish-foreground-app", "a", "--list-windows"],
            vec!["--publish-foreground-app", "a", "--control", "activate:1"],
            vec!["--publish-foreground-app", "a", "--render", "out.png"],
            vec!["--publish-foreground-app", "a", "--yes"],
            vec!["--publish-foreground-app", "a", "--theme", "dark"],
            vec!["--publish-foreground-app", "a", "--view", "tiling"],
            vec![
                "--publish-foreground-app",
                "a",
                "--display",
                ":0",
                "--display",
                ":1",
            ],
            vec!["--publish-foreground-app", "a", "--bogus"],
            vec!["--publish-foreground-app", "a", "positional"],
        ] {
            assert!(parse(&argv).is_err(), "{argv:?}");
        }
    }

    #[test]
    fn wayland_modes_parse() {
        assert!(
            parse(&["--wayland-list-windows"])
                .unwrap()
                .wayland_list_windows
        );
        assert!(
            parse(&["--wayland-list-workspaces"])
                .unwrap()
                .wayland_list_workspaces
        );
        let a = parse(&["--wayland-control", "close:0", "--confirm", "--yes"]).unwrap();
        assert_eq!(a.wayland_control.as_deref(), Some("close:0"));
        assert!(a.confirm && a.yes);
        let a = parse(&["--wayland-activate-workspace=Code", "--yes"]).unwrap();
        assert_eq!(a.wayland_activate_workspace.as_deref(), Some("Code"));
        // Help wins over mode conflicts, not syntax errors.
        assert!(parse(&["--help", "--wayland-list-windows", "--list-windows"]).is_ok());
    }

    #[test]
    fn wayland_modes_stay_strict() {
        for argv in [
            vec!["--wayland-list-windows=x"],
            vec!["--wayland-list-workspaces=x"],
            vec!["--confirm=true", "--wayland-control", "close:0"],
            vec!["--wayland-list-windows", "--wayland-list-windows"],
            vec![
                "--wayland-control",
                "activate:0",
                "--wayland-control",
                "activate:1",
            ],
            vec!["--wayland-list-windows", "--list-windows"],
            vec!["--wayland-list-windows", "--wayland-list-workspaces"],
            vec!["--wayland-control", "activate:0", "--control", "activate:1"],
            vec!["--wayland-activate-workspace", "1", "--render", "out.png"],
            vec!["--confirm"],
            vec!["--confirm", "--control", "close:1"],
            vec!["--wayland-list-windows", "--yes"],
            vec!["--wayland-list-windows", "--display", ":0"],
            vec!["--wayland-list-workspaces", "--theme", "dark"],
            vec!["--wayland-control"],
            vec!["--wayland-activate-workspace"],
        ] {
            assert!(parse(&argv).is_err(), "{argv:?}");
        }
    }

    #[test]
    fn existing_modes_stay_strict() {
        // Previously-working invocations still parse.
        assert!(parse(&[]).is_ok());
        assert!(parse(&["--theme", "glass", "--view", "alttab"]).is_ok());
        assert!(parse(&["--view", "overview", "--render", "out.png"]).is_ok());
        assert!(parse(&["--list-windows", "--display", ":0"]).is_ok());
        assert!(parse(&["--control", "close:0x200", "--yes"]).is_ok());
        assert!(parse(&["--help"]).unwrap().help);
        // Help wins over mode conflicts, not syntax errors.
        assert!(parse(&["--help", "--list-windows", "--control", "activate:1"]).is_ok());
        for argv in [
            vec!["--list-windows=x"],
            vec!["--yes=true", "--control", "activate:1"],
            vec!["--help=x"],
            vec!["--list-windows", "--list-windows"],
            vec!["--theme", "dark", "--theme", "light"],
            vec!["--list-windows", "--control", "activate:1"],
            vec!["--yes"],
            vec!["--display", ":0"],
            vec!["--render"],
            vec!["--render", "--theme", "dark"],
            vec!["--bogus"],
        ] {
            assert!(parse(&argv).is_err(), "{argv:?}");
        }
    }

    #[test]
    fn proof172_view_and_display_exact_grammar() {
        for ok in ["tiling", "overview", "alttab", "snap", "dialog"] {
            assert!(parse(&["--view", ok]).is_ok(), "{ok}");
        }
        for bad in [
            "TILING", "Tiling", "Dialog", "DIALOG", "alt-tab", "AltTab", " tiling", "tiling ",
        ] {
            assert!(parse(&["--view", bad]).is_err(), "{bad:?}");
            assert!(View::from_str(bad).is_none(), "{bad:?}");
        }
        for bad in [
            " :0",
            ":0 ",
            ":0\u{200b}",
            ":0\u{202e}",
            "\u{00a0}:0",
            ":0\t",
        ] {
            assert!(
                parse(&["--list-windows", "--display", bad]).is_err(),
                "display {bad:?}"
            );
        }
        assert!(parse(&["--list-windows", "--display", ":0"]).is_ok());
        assert!(parse(&["--render", "out\n.png"]).is_err());
    }

    #[test]
    fn proof172_hit_ids_canonical_decimal_only() {
        let mut app = App::new(ThemeKind::Light, View::Tiling, false);
        let start = app.active_workspace();
        for bad in ["ws:03", "ws:+3", "ws: 3", "ws:3 ", "ws:0x3"] {
            app.activate(bad);
            assert_eq!(app.active_workspace(), start, "{bad}");
        }
        app.activate("ws:3");
        assert_ne!(app.active_workspace(), start);
        let focused = app.wm.focused;
        let other = app
            .wm
            .windows
            .iter()
            .map(|w| w.id)
            .find(|id| Some(*id) != focused)
            .expect("a non-focused window");
        for bad in [format!("win:0{other}"), format!("win:+{other}")] {
            app.activate(&bad);
            assert_eq!(app.wm.focused, focused, "{bad}");
        }
        let status = app.status.clone();
        app.activate("snap-layout:01");
        assert_eq!(app.status, status);
        app.activate("snap-layout:+1");
        assert_eq!(app.status, status);
    }
}
