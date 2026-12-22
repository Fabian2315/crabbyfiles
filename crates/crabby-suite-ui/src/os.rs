//! OS visual layer shared by the Crabby shell and suite apps.
//!
//! One place for the things that make Crabby read as an operating
//! system rather than a set of flat panels: richer theme tokens
//! (accent, elevation layers, strokes, acrylic, radius and type
//! scales), a procedural mesh wallpaper (no external assets),
//! acrylic surfaces with a highlight edge, real window chrome
//! (title bar, min/max/close with hover states, focus dimming,
//! layered shadow, snap hints) and vector system-tray glyphs.
//!
//! Windows-familiar layout, Crabby identity: neutral OS surfaces
//! with the crab-orange accent reserved for primary actions and
//! selection, and the drawn crab mark. No emojis, no image
//! assets, no cloned branding.

use foundation::{Color, Point, Rect};
use render::Painter;
use ui::ThemeKind;

use crate::chrome::{crab_mark, hex, CRAB};

/// Radius scale (logical px).
pub const RADIUS_SM: f32 = 4.0;
pub const RADIUS_MD: f32 = 6.0;
pub const RADIUS_LG: f32 = 8.0;
pub const RADIUS_XL: f32 = 12.0;
/// Type scale (logical px).
pub const TYPE_CAPTION: f32 = 12.0;
pub const TYPE_BODY: f32 = 14.0;
pub const TYPE_BODY_LG: f32 = 16.0;
pub const TYPE_TITLE: f32 = 16.0;
pub const TYPE_DISPLAY: f32 = 32.0;
/// Window title-bar height used by [`draw_window_chrome`].
pub const WINDOW_TITLE_H: f32 = 44.0;

/// Minimal text surface window chrome needs, so the shell (which
/// carries its own glyph cache) and suite apps share the chrome.
pub trait ChromeText {
    fn width(&self, s: &str, size: f32) -> f32;
    fn fit(&self, s: &str, size: f32, max: f32) -> String;
    fn draw(&self, p: &mut Painter, s: &str, x: f32, baseline: f32, size: f32, color: Color);
    fn draw_bold(&self, p: &mut Painter, s: &str, x: f32, baseline: f32, size: f32, color: Color);
}

impl ChromeText for crate::chrome::Text {
    fn width(&self, s: &str, size: f32) -> f32 {
        crate::chrome::Text::width(self, s, size)
    }
    fn fit(&self, s: &str, size: f32, max: f32) -> String {
        crate::chrome::Text::fit(self, s, size, max)
    }
    fn draw(&self, p: &mut Painter, s: &str, x: f32, baseline: f32, size: f32, color: Color) {
        crate::chrome::Text::draw(self, p, s, x, baseline, size, color)
    }
    fn draw_bold(&self, p: &mut Painter, s: &str, x: f32, baseline: f32, size: f32, color: Color) {
        crate::chrome::Text::draw_bold(self, p, s, x, baseline, size, color)
    }
}

/// Richer design tokens than the legacy flat palette: accent +
/// soft accent, four elevation surfaces, two stroke weights,
/// hover/selected fills and the acrylic tint for floating chrome.
#[derive(Clone, Copy, Debug)]
pub struct OsTokens {
    pub kind: ThemeKind,
    pub accent: Color,
    pub accent_soft: Color,
    pub accent_ink: Color,
    /// Elevation layers, back to front.
    pub surface0: Color,
    pub surface1: Color,
    pub surface2: Color,
    pub surface3: Color,
    pub hover: Color,
    pub selected: Color,
    pub stroke: Color,
    pub stroke_strong: Color,
    pub text: Color,
    pub muted: Color,
    pub faint: Color,
    /// Translucent tint for taskbar / Start / flyouts.
    pub acrylic: Color,
    pub acrylic_strong: Color,
    pub shadow: Color,
    pub danger: Color,
}

pub fn tokens(kind: ThemeKind, accent: Color) -> OsTokens {
    match kind {
        ThemeKind::Light => OsTokens {
            kind,
            accent,
            accent_soft: accent.with_alpha(34),
            accent_ink: Color::WHITE,
            surface0: hex(0xf3f3f3),
            surface1: hex(0xf9f9f9),
            surface2: Color::WHITE,
            surface3: Color::WHITE,
            hover: Color::BLACK.with_alpha(14),
            selected: accent.with_alpha(38),
            stroke: Color::BLACK.with_alpha(28),
            stroke_strong: Color::BLACK.with_alpha(52),
            text: hex(0x1b1b1b),
            muted: hex(0x4d4d4d),
            faint: hex(0x595959),
            acrylic: Color::rgb(0xf3, 0xf3, 0xf3).with_alpha(232),
            acrylic_strong: Color::rgb(0xf8, 0xfa, 0xfc).with_alpha(252),
            shadow: Color::BLACK.with_alpha(56),
            danger: hex(0xc42b1c),
        },
        ThemeKind::Dark => OsTokens {
            kind,
            accent,
            accent_soft: accent.with_alpha(46),
            accent_ink: Color::WHITE,
            surface0: hex(0x202020),
            surface1: hex(0x2b2b2b),
            surface2: hex(0x2d2d2d),
            surface3: hex(0x383838),
            hover: Color::WHITE.with_alpha(20),
            selected: accent.with_alpha(56),
            stroke: Color::WHITE.with_alpha(30),
            stroke_strong: Color::WHITE.with_alpha(58),
            text: hex(0xffffff),
            muted: hex(0xd0d0d0),
            faint: hex(0xb3b3b3),
            acrylic: Color::rgb(0x20, 0x20, 0x20).with_alpha(236),
            acrylic_strong: Color::rgb(0x2b, 0x2b, 0x2b).with_alpha(252),
            shadow: Color::BLACK.with_alpha(130),
            danger: hex(0xe81123),
        },
        ThemeKind::Glass => OsTokens {
            kind,
            accent,
            accent_soft: accent.with_alpha(64),
            accent_ink: Color::WHITE,
            surface0: Color::rgb(0x20, 0x20, 0x20).with_alpha(150),
            surface1: Color::rgb(0x28, 0x28, 0x28).with_alpha(168),
            surface2: Color::WHITE.with_alpha(30),
            surface3: Color::WHITE.with_alpha(46),
            hover: Color::WHITE.with_alpha(34),
            selected: accent.with_alpha(84),
            stroke: Color::WHITE.with_alpha(64),
            stroke_strong: Color::WHITE.with_alpha(104),
            text: hex(0xffffff),
            muted: hex(0xd8d8d8),
            faint: hex(0xbcbcbc),
            acrylic: Color::rgb(0x20, 0x20, 0x20).with_alpha(210),
            acrylic_strong: Color::rgb(0x28, 0x28, 0x28).with_alpha(236),
            shadow: Color::BLACK.with_alpha(150),
            danger: hex(0xe81123),
        },
    }
}

impl OsTokens {
    pub fn is_light(&self) -> bool {
        self.kind == ThemeKind::Light
    }
    /// Ink that stays readable on the wallpaper itself.
    pub fn wallpaper_ink(&self) -> Color {
        if self.is_light() {
            hex(0x14283f)
        } else {
            Color::WHITE
        }
    }
    pub fn wallpaper_muted(&self) -> Color {
        if self.is_light() {
            hex(0x35506b).with_alpha(215)
        } else {
            Color::WHITE.with_alpha(205)
        }
    }
}

/// Procedural mesh wallpaper: multi-stop diagonal-feeling gradient,
/// soft colour glows, sweeping translucent ribbons and a fine
/// contour ring motif around the crab accent. `variant` selects
/// the user's wallpaper family (ocean/sunset/forest/mono); theme
/// decides how light the scene is, so Light finally gets a light
/// desktop instead of the same dark navy.
pub fn draw_wallpaper(p: &mut Painter, rect: Rect, tok: &OsTokens, variant: &str) {
    let (top, mid, bottom, glow_a, glow_b) = wallpaper_stops(tok, variant);
    // Multi-stop vertical gradient in fine bands (fast span fills).
    let bands = 72;
    for i in 0..bands {
        let t0 = i as f32 / bands as f32;
        let y = rect.y() + rect.height() * t0;
        let h = rect.height() / bands as f32 + 1.0;
        let c = if t0 < 0.52 {
            top.lerp(mid, t0 / 0.52)
        } else {
            mid.lerp(bottom, (t0 - 0.52) / 0.48)
        };
        p.fill_rect(Rect::new(rect.x(), y, rect.width(), h), c);
    }
    let (w, h) = (rect.width(), rect.height());
    // Soft glows: concentric, falling alpha (no hard-edged blobs).
    soft_glow(
        p,
        Point::new(rect.x() + w * 0.84, rect.y() + h * 0.16),
        w.max(h) * 0.30,
        glow_a,
    );
    soft_glow(
        p,
        Point::new(rect.x() + w * 0.08, rect.y() + h * 0.88),
        w.max(h) * 0.26,
        glow_b,
    );
    soft_glow(
        p,
        Point::new(rect.x() + w * 0.46, rect.y() + h * 0.62),
        w.max(h) * 0.22,
        tok.accent.with_alpha(if tok.is_light() { 26 } else { 34 }),
    );
    // Sweeping ribbons: two translucent diagonal bands give the
    // scene direction/depth instead of a flat wash.
    let ribbon = if tok.is_light() {
        Color::WHITE.with_alpha(34)
    } else {
        Color::WHITE.with_alpha(13)
    };
    p.polygon(
        &[
            Point::new(rect.x() + w * 0.30, rect.bottom()),
            Point::new(rect.x() + w * 0.78, rect.y()),
            Point::new(rect.x() + w * 0.94, rect.y()),
            Point::new(rect.x() + w * 0.52, rect.bottom()),
        ],
        ribbon,
    );
    p.polygon(
        &[
            Point::new(rect.x() + w * 0.52, rect.bottom()),
            Point::new(rect.x() + w * 0.96, rect.y()),
            Point::new(rect.right(), rect.y()),
            Point::new(rect.x() + w * 0.66, rect.bottom()),
        ],
        tok.accent.with_alpha(if tok.is_light() { 14 } else { 17 }),
    );
    // Contour rings, top-right: quiet topographic motif.
    let ring_c = Point::new(rect.x() + w * 0.86, rect.y() + h * 0.20);
    for i in 0..5 {
        let r = 46.0 + i as f32 * 42.0;
        p.circle_border(
            ring_c,
            r,
            1.2,
            if tok.is_light() {
                Color::rgb(0x2c, 0x5a, 0x84).with_alpha(36)
            } else {
                Color::WHITE.with_alpha(30)
            },
        );
    }
    // Bottom vignette so the taskbar separates from the scene.
    let vh = (h * 0.16).min(130.0);
    for i in 0..24 {
        let t = i as f32 / 24.0;
        p.fill_rect(
            Rect::new(rect.x(), rect.bottom() - vh + vh * t, w, vh / 24.0 + 1.0),
            Color::BLACK.with_alpha((t * t * 52.0) as u8),
        );
    }
}

fn wallpaper_stops(tok: &OsTokens, variant: &str) -> (Color, Color, Color, Color, Color) {
    let light = tok.is_light();
    match (variant, light) {
        ("sunset", true) => (
            hex(0xfde8d7),
            hex(0xf6c9b8),
            hex(0xd9a7c4),
            hex(0xff8a5c).with_alpha(52),
            hex(0x8b5cf6).with_alpha(40),
        ),
        ("sunset", false) => (
            hex(0x4a2340),
            hex(0x6e2b3e),
            hex(0x241426),
            hex(0xff7a45).with_alpha(58),
            hex(0x8b5cf6).with_alpha(46),
        ),
        ("forest", true) => (
            hex(0xe4f2e4),
            hex(0xbfe0cd),
            hex(0x8fc3ad),
            hex(0x2f9e6e).with_alpha(46),
            hex(0x2e7db8).with_alpha(38),
        ),
        ("forest", false) => (
            hex(0x173d2e),
            hex(0x1d4a38),
            hex(0x0b2119),
            hex(0x35c48d).with_alpha(50),
            hex(0x2e7db8).with_alpha(42),
        ),
        ("mono", true) => (
            hex(0xf2f3f5),
            hex(0xdfe3e8),
            hex(0xc3ccd6),
            hex(0x8a97a5).with_alpha(44),
            tok.accent.with_alpha(30),
        ),
        ("mono", false) => (
            hex(0x2e343c),
            hex(0x232830),
            hex(0x12151a),
            hex(0x9db2c7).with_alpha(40),
            tok.accent.with_alpha(40),
        ),
        // Ocean (default Crabby scene).
        (_, true) => (
            hex(0xdcecfb),
            hex(0xa9cdec),
            hex(0x6f9fd8),
            hex(0xff8a5c).with_alpha(46),
            hex(0x2ec4b6).with_alpha(48),
        ),
        (_, false) => (
            hex(0x1d4066),
            hex(0x17365c),
            hex(0x0a1a30),
            hex(0xff7a45).with_alpha(54),
            hex(0x2ec4b6).with_alpha(48),
        ),
    }
}

fn soft_glow(p: &mut Painter, c: Point, radius: f32, color: Color) {
    // Largest/faintest first; alpha accumulates toward the centre.
    for i in (1..=8).rev() {
        let t = i as f32 / 8.0;
        let a = (color.a as f32 * (1.0 - t) * (1.0 - t) * 0.42) as u8;
        if a > 0 {
            p.circle(c, radius * t, color.with_alpha(a));
        }
    }
    p.circle(c, radius * 0.14, color.with_alpha(color.a / 3));
}

/// Acrylic surface: backdrop-blurred tint, 1px stroke and a top
/// highlight edge — the taskbar/Start/flyout material.
pub fn draw_acrylic(p: &mut Painter, r: Rect, radius: f32, tok: &OsTokens, strong: bool) {
    let tint = if strong {
        tok.acrylic_strong
    } else {
        tok.acrylic
    };
    if tok.kind == ThemeKind::Glass {
        // Real backdrop blur only where translucency is the point;
        // Light/Dark acrylic is near-opaque, so a gradient gives
        // the same material without per-pixel blur taps.
        p.glass_panel(r, radius, tint, 9.0);
    } else {
        p.rounded_rect_gradient(r, radius, tint.lerp(Color::WHITE, 0.06), tint);
    }
    p.border(r, radius, 1.0, tok.stroke);
    // Highlight edge along the top inside the radius.
    let inset = (radius * 0.9).min(r.width() / 2.0);
    p.line(
        Point::new(r.x() + inset, r.y() + 1.0),
        Point::new(r.right() - inset, r.y() + 1.0),
        1.0,
        Color::WHITE.with_alpha(if tok.is_light() { 150 } else { 72 }),
    );
}

/// Elevated card with layered shadow, stroke and hover/selected
/// states. Returns nothing; caller registers hits.
pub fn draw_card(p: &mut Painter, r: Rect, tok: &OsTokens, hover: bool, selected: bool) {
    let rad = crate::density::metrics().radius_lg;
    p.shadow(
        r,
        rad,
        Point::new(0.0, 3.0),
        10.0,
        tok.shadow.with_alpha(tok.shadow.a / 2),
    );
    let fill = if selected {
        tok.selected
    } else if hover {
        tok.surface3
    } else {
        tok.surface2
    };
    // Translucent fills (Glass) need the acrylic path to read as
    // material; opaque fills paint directly.
    if fill.a < 250 {
        p.glass_panel(r, rad, tok.surface1, 7.0);
        p.rounded_rect(r, rad, fill);
    } else {
        p.rounded_rect(r, rad, fill);
    }
    p.border(
        r,
        rad,
        if selected { 1.6 } else { 1.0 },
        if selected { tok.accent } else { tok.stroke },
    );
    if selected {
        p.rounded_rect(
            Rect::new(r.x(), r.y() + 10.0, 3.5, r.height() - 20.0),
            1.75,
            tok.accent,
        );
    }
}

/// Keyboard focus ring: accent double stroke outside the control.
pub fn draw_focus_ring(p: &mut Painter, r: Rect, radius: f32, tok: &OsTokens) {
    let outer = Rect::new(r.x() - 2.5, r.y() - 2.5, r.width() + 5.0, r.height() + 5.0);
    p.border(outer, radius + 2.5, 2.0, tok.accent.with_alpha(200));
}

// ---------- window chrome ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WindowButton {
    Minimize,
    Maximize,
    Close,
}

/// Caption-button rects for a window: three 46px targets flush to
/// the top-right, inside the title bar.
pub fn window_button_rects(win: Rect) -> [(WindowButton, Rect); 3] {
    // Caption buttons stay inside the window: narrower than
    // three full buttons they shrink to thirds instead of
    // starting left of the window over neighbouring content,
    // and hostile geometry yields finite empty rects.
    let finite = |v: f32| if v.is_finite() { v } else { 0.0 };
    let win = Rect::new(
        finite(win.x()),
        finite(win.y()),
        finite(win.width()).max(0.0),
        finite(win.height()).max(0.0),
    );
    let bw = (46.0 * crate::density::current().ui()).min(win.width() / 3.0);
    let bh = crate::density::metrics().title_h.min(win.height()).max(0.0);
    let x = win.right() - bw * 3.0;
    [
        (WindowButton::Minimize, Rect::new(x, win.y(), bw, bh)),
        (WindowButton::Maximize, Rect::new(x + bw, win.y(), bw, bh)),
        (
            WindowButton::Close,
            Rect::new(x + bw * 2.0, win.y(), bw, bh),
        ),
    ]
}

/// Draw the full window frame: layered shadow, rounded acrylic/
/// opaque surface, title bar (app tile + title + subtitle),
/// caption buttons with hover states (close goes red), and
/// focus vs unfocused dimming. Returns the content rect below
/// the title bar. Caller owns hit handling via
/// [`window_button_rects`]; `hover` is the pointer position.
#[allow(clippy::too_many_arguments)]
pub fn draw_window_chrome(
    text: &impl ChromeText,
    p: &mut Painter,
    win: Rect,
    title: &str,
    subtitle: &str,
    tok: &OsTokens,
    focused: bool,
    hover: Point,
) -> Rect {
    let m = crate::density::metrics();
    let radius = m.radius_xl;
    let title_h = m.title_h;
    // Layered shadow: tight contact + wide ambient.
    p.shadow(
        win,
        radius,
        Point::new(0.0, 4.0),
        12.0,
        tok.shadow.with_alpha(if focused {
            tok.shadow.a
        } else {
            tok.shadow.a / 2
        }),
    );
    p.shadow(
        win,
        radius,
        Point::new(0.0, 18.0),
        42.0,
        tok.shadow.with_alpha(if focused {
            (tok.shadow.a as u16 * 3 / 4) as u8
        } else {
            tok.shadow.a / 3
        }),
    );
    // Body surface.
    if tok.kind == ThemeKind::Glass {
        p.glass_panel(win, radius, tok.acrylic_strong, 10.0);
    } else {
        p.rounded_rect(win, radius, tok.surface1);
    }
    // Title bar band: subtle elevation + accent hairline when focused.
    let title_bar = Rect::new(win.x(), win.y(), win.width(), title_h);
    p.push_clip(win);
    if tok.kind == ThemeKind::Glass {
        // Translucent elevation only; never force alpha opaque
        // (Glass surface2 is white at low alpha).
        p.fill_rect(
            title_bar,
            Color::WHITE.with_alpha(if focused { 22 } else { 10 }),
        );
    } else {
        p.fill_rect(
            title_bar,
            tok.surface2.with_alpha(if focused { 255 } else { 170 }),
        );
    }
    p.fill_rect(
        Rect::new(win.x(), win.y() + title_h - 1.0, win.width(), 1.0),
        tok.stroke,
    );
    if focused {
        p.fill_rect(
            Rect::new(
                win.x() + m.space_lg,
                win.y() + title_h - 2.0,
                56.0 * crate::density::current().ui(),
                2.0,
            ),
            tok.accent,
        );
    }
    p.pop_clip();
    p.border(
        win,
        radius,
        1.0,
        if focused {
            tok.stroke_strong
        } else {
            tok.stroke
        },
    );
    // App tile with the crab mark + title/subtitle.
    let tile_s = m.icon_lg;
    let tile = Rect::new(
        win.x() + m.space_lg,
        win.y() + (title_h - tile_s) / 2.0,
        tile_s,
        tile_s,
    );
    p.rounded_rect(tile, m.radius_md, tok.accent);
    p.border(tile, m.radius_md, 1.0, Color::WHITE.with_alpha(70));
    crab_mark(
        p,
        Point::new(tile.center().x, tile.center().y + 1.0),
        tile_s * 0.30,
        Color::WHITE,
    );
    let ink = if focused { tok.text } else { tok.faint };
    let sub_ink = if focused { tok.muted } else { tok.faint };
    let max_w = (win.width() - 210.0 * crate::density::current().ui()).max(0.0);
    text.draw_bold(
        p,
        &text.fit(title, TYPE_BODY_LG, max_w),
        tile.right() + m.space_md,
        win.y()
            + if subtitle.is_empty() {
                title_h / 2.0
                    + text.width("x", TYPE_BODY_LG) * 0.0
                    + 6.0 * crate::density::current().text()
            } else {
                title_h / 2.0 - 2.0
            },
        TYPE_BODY_LG,
        ink,
    );
    if !subtitle.is_empty() {
        text.draw(
            p,
            &text.fit(subtitle, TYPE_CAPTION, max_w),
            tile.right() + m.space_md,
            win.y() + title_h / 2.0 + 14.0 * crate::density::current().text(),
            TYPE_CAPTION,
            sub_ink,
        );
    }
    draw_window_buttons(p, win, tok, focused, hover);
    // Content starts below the title bar but never below the
    // window itself (short/hostile windows), and the returned
    // rect is always finite with non-negative size.
    let finite = |v: f32| if v.is_finite() { v } else { 0.0 };
    let win_h = finite(win.height()).max(0.0);
    let title_eff = title_h.min(win_h);
    Rect::new(
        finite(win.x()),
        finite(win.y()) + title_eff,
        finite(win.width()).max(0.0),
        (win_h - title_eff).max(0.0),
    )
}

pub fn draw_window_buttons(
    p: &mut Painter,
    win: Rect,
    tok: &OsTokens,
    focused: bool,
    hover: Point,
) {
    for (btn, r) in window_button_rects(win) {
        let hov = r.contains(hover);
        if hov {
            let fill = if btn == WindowButton::Close {
                tok.danger
            } else {
                tok.hover
            };
            // Square-ish hover, clipped by the window's corner.
            p.push_clip(win);
            p.fill_rect(r, fill);
            p.pop_clip();
        }
        let ink = if hov && btn == WindowButton::Close {
            Color::WHITE
        } else if focused {
            tok.text
        } else {
            tok.faint
        };
        let c = r.center();
        let s = 5.5;
        let wdt = 1.4;
        match btn {
            WindowButton::Minimize => {
                p.line(
                    Point::new(c.x - s, c.y + 2.0),
                    Point::new(c.x + s, c.y + 2.0),
                    wdt,
                    ink,
                );
            }
            WindowButton::Maximize => {
                p.border(Rect::new(c.x - s, c.y - s, s * 2.0, s * 2.0), 1.5, wdt, ink);
            }
            WindowButton::Close => {
                p.line(
                    Point::new(c.x - s, c.y - s),
                    Point::new(c.x + s, c.y + s),
                    wdt,
                    ink,
                );
                p.line(
                    Point::new(c.x + s, c.y - s),
                    Point::new(c.x - s, c.y + s),
                    wdt,
                    ink,
                );
            }
        }
    }
}

/// Snap-layout hint: translucent accent preview of the half the
/// window would snap to, with the quadrant picker dots. Drawn
/// while dragging toward a screen edge (feasible, cheap).
pub fn draw_snap_hint(p: &mut Painter, area: Rect, tok: &OsTokens) {
    let inset = Rect::new(
        area.x() + 10.0,
        area.y() + 10.0,
        area.width() - 20.0,
        area.height() - 20.0,
    );
    p.rounded_rect(inset, RADIUS_LG, tok.accent.with_alpha(36));
    p.border(inset, RADIUS_LG, 1.6, tok.accent.with_alpha(190));
    // Quadrant picker.
    let picker = Rect::new(inset.center().x - 52.0, inset.y() + 16.0, 104.0, 40.0);
    draw_acrylic(p, picker, RADIUS_MD, tok, true);
    for i in 0..4 {
        let cell = Rect::new(
            picker.x() + 10.0 + (i % 2) as f32 * 44.0,
            picker.y() + 8.0 + (i / 2) as f32 * 14.0,
            40.0,
            10.0,
        );
        p.rounded_rect(cell, 3.0, if i == 0 { tok.accent } else { tok.hover });
        p.border(cell, 3.0, 1.0, tok.stroke);
    }
}

// ---------- system tray glyphs ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrayGlyph {
    Wifi,
    Volume,
    Battery,
    ChevronUp,
    Bell,
    Search,
    Power,
    Bluetooth,
}

/// Vector tray/status glyph centred at `c`, `s` = half-size.
pub fn draw_tray_glyph(p: &mut Painter, glyph: TrayGlyph, c: Point, s: f32, color: Color) {
    let w = (s * 0.16).max(1.3);
    match glyph {
        TrayGlyph::Wifi => {
            for (r, a) in [(s * 0.95, 255u8), (s * 0.62, 255), (s * 0.32, 255)] {
                arc(
                    p,
                    Point::new(c.x, c.y + s * 0.55),
                    r,
                    -2.35,
                    -0.79,
                    w,
                    color.with_alpha(a),
                );
            }
            p.circle(Point::new(c.x, c.y + s * 0.55), s * 0.13, color);
        }
        TrayGlyph::Volume => {
            p.polygon(
                &[
                    Point::new(c.x - s * 0.85, c.y - s * 0.28),
                    Point::new(c.x - s * 0.35, c.y - s * 0.28),
                    Point::new(c.x + s * 0.12, c.y - s * 0.72),
                    Point::new(c.x + s * 0.12, c.y + s * 0.72),
                    Point::new(c.x - s * 0.35, c.y + s * 0.28),
                    Point::new(c.x - s * 0.85, c.y + s * 0.28),
                ],
                color,
            );
            arc(
                p,
                Point::new(c.x + s * 0.18, c.y),
                s * 0.42,
                -0.9,
                0.9,
                w,
                color,
            );
            arc(
                p,
                Point::new(c.x + s * 0.18, c.y),
                s * 0.72,
                -0.9,
                0.9,
                w,
                color.with_alpha(170),
            );
        }
        TrayGlyph::Battery => {
            let body = Rect::new(c.x - s, c.y - s * 0.52, s * 1.78, s * 1.04);
            p.border(body, s * 0.22, w, color);
            p.rounded_rect(
                Rect::new(
                    body.x() + 2.5,
                    body.y() + 2.5,
                    (body.width() - 5.0) * 0.72,
                    body.height() - 5.0,
                ),
                s * 0.14,
                color,
            );
            p.rounded_rect(
                Rect::new(body.right() + 1.5, c.y - s * 0.24, 3.0, s * 0.48),
                1.5,
                color,
            );
        }
        TrayGlyph::ChevronUp => {
            p.line(
                Point::new(c.x - s * 0.6, c.y + s * 0.3),
                Point::new(c.x, c.y - s * 0.35),
                w,
                color,
            );
            p.line(
                Point::new(c.x, c.y - s * 0.35),
                Point::new(c.x + s * 0.6, c.y + s * 0.3),
                w,
                color,
            );
        }
        TrayGlyph::Bell => {
            arc(
                p,
                Point::new(c.x, c.y - s * 0.05),
                s * 0.58,
                std::f32::consts::PI,
                std::f32::consts::TAU,
                w,
                color,
            );
            p.line(
                Point::new(c.x - s * 0.58, c.y - s * 0.05),
                Point::new(c.x - s * 0.72, c.y + s * 0.55),
                w,
                color,
            );
            p.line(
                Point::new(c.x + s * 0.58, c.y - s * 0.05),
                Point::new(c.x + s * 0.72, c.y + s * 0.55),
                w,
                color,
            );
            p.line(
                Point::new(c.x - s * 0.78, c.y + s * 0.58),
                Point::new(c.x + s * 0.78, c.y + s * 0.58),
                w,
                color,
            );
            p.circle(Point::new(c.x, c.y + s * 0.82), s * 0.14, color);
            p.circle(Point::new(c.x, c.y - s * 0.78), s * 0.12, color);
        }
        TrayGlyph::Search => {
            p.circle_border(
                Point::new(c.x - s * 0.18, c.y - s * 0.18),
                s * 0.58,
                w,
                color,
            );
            p.line(
                Point::new(c.x + s * 0.28, c.y + s * 0.28),
                Point::new(c.x + s * 0.82, c.y + s * 0.82),
                w * 1.15,
                color,
            );
        }
        TrayGlyph::Power => {
            arc(
                p,
                c,
                s * 0.72,
                -1.15,
                std::f32::consts::TAU - 1.99,
                w,
                color,
            );
            p.line(
                Point::new(c.x, c.y - s * 0.95),
                Point::new(c.x, c.y - s * 0.1),
                w,
                color,
            );
        }
        TrayGlyph::Bluetooth => {
            let pts = [
                Point::new(c.x, c.y - s * 0.9),
                Point::new(c.x + s * 0.55, c.y - s * 0.32),
                Point::new(c.x - s * 0.45, c.y + s * 0.55),
                Point::new(c.x + s * 0.55, c.y + s * 0.32),
                Point::new(c.x, c.y + s * 0.9),
            ];
            for i in 0..pts.len() - 1 {
                p.line(pts[i], pts[i + 1], w, color);
            }
            p.line(
                Point::new(c.x, c.y - s * 0.9),
                Point::new(c.x, c.y + s * 0.9),
                w,
                color,
            );
        }
    }
}

fn arc(p: &mut Painter, c: Point, r: f32, a0: f32, a1: f32, w: f32, color: Color) {
    let steps = 24;
    let mut prev = Point::new(c.x + r * a0.cos(), c.y + r * a0.sin());
    for i in 1..=steps {
        let a = a0 + (a1 - a0) * i as f32 / steps as f32;
        let pt = Point::new(c.x + r * a.cos(), c.y + r * a.sin());
        p.line(prev, pt, w, color);
        prev = pt;
    }
}

/// User avatar: accent gradient disc with the crab mark — the
/// Start-menu identity row, no photo asset needed.
pub fn draw_avatar(p: &mut Painter, c: Point, r: f32, tok: &OsTokens) {
    p.circle(c, r, tok.accent.lerp(hex(0x8b5cf6), 0.35));
    p.circle(
        Point::new(c.x - r * 0.32, c.y - r * 0.38),
        r * 0.62,
        Color::WHITE.with_alpha(52),
    );
    p.circle_border(c, r, 1.2, Color::WHITE.with_alpha(110));
    crab_mark(p, Point::new(c.x, c.y + r * 0.08), r * 0.52, Color::WHITE);
}

/// Running-app indicator under a taskbar button: wide accent pill
/// for the focused app, small dot for merely-running.
pub fn draw_running_indicator(p: &mut Painter, btn: Rect, tok: &OsTokens, focused: bool) {
    if focused {
        p.rounded_rect(
            Rect::new(btn.center().x - 13.0, btn.bottom() - 4.0, 26.0, 3.5),
            1.75,
            tok.accent,
        );
    } else {
        p.circle(
            Point::new(btn.center().x, btn.bottom() - 3.0),
            2.4,
            tok.muted,
        );
    }
}

/// Default accent (crab orange) tokens for a theme.
pub fn default_tokens(kind: ThemeKind) -> OsTokens {
    tokens(kind, CRAB)
}

#[cfg(test)]
mod tests {
    use super::*;
    use render::Framebuffer;

    fn distinct_colors(fb: &Framebuffer) -> usize {
        let mut seen = std::collections::HashSet::new();
        for px in fb.pixels().iter().step_by(37) {
            seen.insert(*px);
        }
        seen.len()
    }

    #[test]
    fn wallpaper_is_a_scene_not_a_flat_fill() {
        for kind in [ThemeKind::Light, ThemeKind::Dark, ThemeKind::Glass] {
            let tok = default_tokens(kind);
            let mut fb = Framebuffer::new(640, 400);
            {
                let mut p = Painter::new(&mut fb);
                draw_wallpaper(&mut p, Rect::new(0.0, 0.0, 640.0, 400.0), &tok, "ocean");
            }
            assert!(
                distinct_colors(&fb) > 60,
                "{kind:?} wallpaper too flat: {}",
                distinct_colors(&fb)
            );
            // Light desktop is actually light; Dark/Glass are not.
            let lum = Color::from_argb_u32(fb.pixels()[200 * 640 + 320]).luminance();
            if kind == ThemeKind::Light {
                assert!(lum > 0.45, "light wallpaper lum {lum}");
            } else {
                assert!(lum < 0.45, "{kind:?} wallpaper lum {lum}");
            }
        }
    }

    #[test]
    fn window_buttons_geometry_and_close_hover() {
        let win = Rect::new(60.0, 40.0, 560.0, 360.0);
        let btns = window_button_rects(win);
        for w in btns.windows(2) {
            assert!(w[0].1.right() <= w[1].1.x() + 0.1);
        }
        assert_eq!(btns[2].1.right(), win.right());
        let tok = default_tokens(ThemeKind::Dark);
        let text = crate::chrome::Text::load();
        let mut fb = Framebuffer::new(680, 440);
        {
            let mut p = Painter::new(&mut fb);
            draw_wallpaper(&mut p, Rect::new(0.0, 0.0, 680.0, 440.0), &tok, "ocean");
            // Hover the close button.
            let close_c = btns[2].1.center();
            let content = draw_window_chrome(
                &text, &mut p, win, "Settings", "System", &tok, true, close_c,
            );
            assert_eq!(content.y(), win.y() + crate::density::metrics().title_h);
        }
        // Close hover paints danger red near the button corner.
        let px = Color::from_argb_u32(fb.pixels()[48 * 680 + 612]);
        assert!(px.r > 160 && px.g < 90, "close hover not red: {px:?}");
    }

    #[test]
    fn focused_window_differs_from_unfocused() {
        let text = crate::chrome::Text::load();
        let tok = default_tokens(ThemeKind::Light);
        let render = |focused: bool| {
            let mut fb = Framebuffer::new(680, 440);
            {
                let mut p = Painter::new(&mut fb);
                draw_wallpaper(&mut p, Rect::new(0.0, 0.0, 680.0, 440.0), &tok, "ocean");
                draw_window_chrome(
                    &text,
                    &mut p,
                    Rect::new(60.0, 40.0, 560.0, 360.0),
                    "Files",
                    "",
                    &tok,
                    focused,
                    Point::new(-10.0, -10.0),
                );
            }
            fb.pixels().to_vec()
        };
        assert_ne!(render(true), render(false));
    }

    #[test]
    fn tray_glyphs_and_acrylic_paint() {
        let tok = default_tokens(ThemeKind::Glass);
        let mut fb = Framebuffer::new(400, 200);
        {
            let mut p = Painter::new(&mut fb);
            draw_wallpaper(&mut p, Rect::new(0.0, 0.0, 400.0, 200.0), &tok, "ocean");
            draw_acrylic(
                &mut p,
                Rect::new(10.0, 120.0, 380.0, 64.0),
                14.0,
                &tok,
                false,
            );
            for (i, g) in [
                TrayGlyph::Wifi,
                TrayGlyph::Volume,
                TrayGlyph::Battery,
                TrayGlyph::Bell,
                TrayGlyph::Search,
                TrayGlyph::Power,
                TrayGlyph::Bluetooth,
                TrayGlyph::ChevronUp,
            ]
            .iter()
            .enumerate()
            {
                draw_tray_glyph(
                    &mut p,
                    *g,
                    Point::new(40.0 + i as f32 * 44.0, 152.0),
                    11.0,
                    Color::WHITE,
                );
            }
            draw_snap_hint(&mut p, Rect::new(10.0, 10.0, 180.0, 100.0), &tok);
            draw_avatar(&mut p, Point::new(330.0, 50.0), 22.0, &tok);
        }
        assert!(distinct_colors(&fb) > 60);
    }

    #[test]
    fn tokens_elevation_and_accent() {
        for kind in [ThemeKind::Light, ThemeKind::Dark, ThemeKind::Glass] {
            let tok = tokens(kind, CRAB);
            assert_eq!(tok.accent, CRAB);
            assert!(tok.acrylic.a < 255, "{kind:?} acrylic must be translucent");
            assert!(tok.text.contrast_ratio(tok.surface1.with_alpha(255)) > 4.5);
        }
    }

    #[test]
    fn proof61_window_chrome_stays_inside_small_windows() {
        let _guard = crate::density::TEST_DENSITY_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::density::set_current(crate::UiDensity::default());
        // Narrower than three 46px caption buttons: they used
        // to start left of the window, over neighbouring
        // content, while still claiming the close corner.
        let win = Rect::new(10.0, 20.0, 90.0, 30.0);
        let btns = window_button_rects(win);
        for (_, r) in btns {
            assert!(r.x() >= win.x() && r.right() <= win.right(), "{r:?}");
            assert!(r.y() >= win.y() && r.bottom() <= win.bottom(), "{r:?}");
            assert!(r.width() > 0.0 && r.height() > 0.0, "{r:?}");
        }
        assert_eq!(btns[2].1.right(), win.right());
        for win in [
            Rect::new(f32::NAN, f32::NAN, f32::NAN, f32::NAN),
            Rect::new(0.0, 0.0, 300.0, -10.0),
        ] {
            for (_, r) in window_button_rects(win) {
                assert!(
                    r.x().is_finite() && r.y().is_finite() && r.width() >= 0.0 && r.height() >= 0.0,
                    "{r:?}"
                );
            }
        }
        // Shorter than the title bar: the returned content rect
        // used to start below the window's bottom edge.
        let text = crate::chrome::Text::load();
        let tok = default_tokens(ThemeKind::Dark);
        let mut fb = Framebuffer::new(320, 40);
        let mut p = Painter::new(&mut fb);
        let win = Rect::new(0.0, 0.0, 300.0, 20.0);
        let content = draw_window_chrome(
            &text,
            &mut p,
            win,
            "Settings",
            "System",
            &tok,
            true,
            Point::new(-1.0, -1.0),
        );
        assert!(content.y() <= win.bottom(), "{content:?}");
        assert!(content.bottom() <= win.bottom(), "{content:?}");
        crate::density::set_current(crate::UiDensity::default());
    }
}
