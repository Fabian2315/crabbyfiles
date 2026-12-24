//! Shared window chrome for Crabby suite apps: glyph-cached text,
//! the Crabby design system (neutral OS surfaces in the WinUI /
//! Explorer family — mica chrome, white/charcoal content, hairline
//! dividers, flat control fills with a stronger bottom stroke —
//! with crab orange reserved for primary actions, selection and
//! focus) in Light, Dark and Glass,
//! a drawn crab mark (vector shapes, never an emoji or image),
//! title bar with theme switcher, status bar, buttons, tabs,
//! chips / status pills, search bar, modal dialog panel and a
//! click-hit registry. This is the single shared copy for every
//! suite app (crate `crabby-suite-ui`); do not fork it per app.
//!
//! Glass rule (suite-wide): only chrome is translucent. Content
//! surfaces that carry reading material (paper, canvas, display)
//! stay opaque in every theme.

use std::cell::RefCell;
use std::collections::HashMap;

use crabby_text::{AlphaBitmap, Font};
use foundation::{Color, Point, Rect};
use render::Painter;
use ui::{ThemeKind, UiScaleSettings};

pub const CRAB: Color = Color::rgb(0xf0, 0x64, 0x23);
#[allow(dead_code)]
pub const NAVY: Color = Color::rgb(0x10, 0x24, 0x3e);
pub const TITLE_H: f32 = 48.0;
pub const STATUS_H: f32 = 28.0;
/// Density-scaled title-bar height (layout code should use this,
/// not the 100% [`TITLE_H`] constant).
pub fn title_h() -> f32 {
    crate::density::metrics().title_h
}
pub fn status_h() -> f32 {
    crate::density::metrics().status_h
}

/// Typography scale (logical px). One scale for the whole suite so
/// apps stop inventing sizes: display > title > heading > body >
/// caption > micro. Bold is the weight axis (see `Text::draw_bold`).
pub mod type_scale {
    pub const DISPLAY: f32 = 32.0;
    pub const TITLE: f32 = 16.0;
    pub const SUBTITLE: f32 = 12.0;
    pub const HEADING: f32 = 14.0;
    pub const BODY: f32 = 14.0;
    pub const BODY_LG: f32 = 16.0;
    pub const CAPTION: f32 = 12.0;
    pub const MICRO: f32 = 11.0;
}

/// Corner-radius scale: controls < cards < dialogs.
pub mod radius {
    pub const CONTROL: f32 = 6.0;
    pub const CARD: f32 = 8.0;
    pub const DIALOG: f32 = 12.0;
    pub const PILL: f32 = 11.0;
}

pub fn hex(v: u32) -> Color {
    Color::from_argb_u32(0xff00_0000 | v)
}

pub fn theme_from_str(s: &str) -> Option<ThemeKind> {
    match s.to_ascii_lowercase().as_str() {
        "light" => Some(ThemeKind::Light),
        "dark" => Some(ThemeKind::Dark),
        "glass" => Some(ThemeKind::Glass),
        _ => None,
    }
}

/// Characters that spoof or corrupt a displayed/accessible
/// name: controls, bidi embeddings/overrides/isolates, line and
/// paragraph separators, zero-width and deprecated format
/// characters, soft hyphen, BOM and annotation anchors.
pub(crate) fn is_spoof_char(c: char) -> bool {
    // Canonical extended set (proof94, parity with auth/widgets):
    // a narrower AT/SVG/path list let Mongolian separators,
    // Hangul/braille fillers, tag chars and variation-selector
    // supplement spoof accessible names and settings paths.
    c.is_control()
        || (c as u32 & 0xffff) >= 0xfffe
        || matches!(c, '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{115f}'..='\u{1160}'
        | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}'
        | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
        | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
        | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
        | '\u{fff9}'..='\u{fffc}' | '\u{1bca0}'..='\u{1bca3}'
        | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e007f}'
        | '\u{e0100}'..='\u{e01ef}' | '\u{13430}'..='\u{1343f}' | '\u{fdd0}'..='\u{fdef}' | '\u{fff0}'..='\u{fff8}')
}

/// Accessible-name text with spoof characters removed (tab /
/// newline become a space so words do not fuse), bounded so a
/// hostile label is not a memory sink.
pub(crate) fn sanitize_at_text(s: &str) -> String {
    s.chars()
        .filter_map(|c| match c {
            '\t' | '\n' | '\r' => Some(' '),
            c if is_spoof_char(c) => None,
            c => Some(c),
        })
        .take(512)
        .collect()
}

/// Nominal text sizes are design tokens (<= ~34px, density
/// scales after); anything astronomical is hostile geometry,
/// not a headline.
fn valid_text_size(size: f32) -> bool {
    size.is_finite() && size > 0.0 && size <= 512.0
}

pub fn theme_name(kind: ThemeKind) -> &'static str {
    match kind {
        ThemeKind::Light => "Light",
        ThemeKind::Dark => "Dark",
        ThemeKind::Glass => "Glass",
    }
}

// ---------- text (glyph cache, same approach as explorer/shell) ----------
pub struct Text {
    font: Option<Font>,
    /// Real semibold/bold face when the system has one; emphasis
    /// drawn with it instead of double-striking the regular face
    /// (which reads as blur at UI sizes).
    font_bold: Option<Font>,
    cache: RefCell<HashMap<(char, u32, bool), (AlphaBitmap, f32)>>,
}

impl Text {
    pub fn load() -> Self {
        // Every suite app loads chrome text at startup: publish
        // the shared density/scale/text settings once so shared
        // chrome honours Shell/Explorer Settings without each
        // app wiring it up. (Shell publishes explicitly on change.)
        static DENSITY_ONCE: std::sync::Once = std::sync::Once::new();
        DENSITY_ONCE.call_once(|| {
            crate::density::load_and_publish();
        });
        Self {
            font: crabby_text::load_ui_font(),
            font_bold: crabby_text::load_ui_font_semibold(),
            cache: RefCell::new(HashMap::new()),
        }
    }
    #[allow(dead_code)]
    pub fn has_font(&self) -> bool {
        self.font.is_some()
    }
    pub fn width(&self, s: &str, size: f32) -> f32 {
        // Invalid sizes measure as zero rather than NaN/negative
        // widths that slip past every `<= max` fit guard.
        if !valid_text_size(size) {
            return 0.0;
        }
        let size = size * crate::density::current().text();
        let w = self
            .font
            .as_ref()
            .map(|f| f.measure(s, size))
            .unwrap_or(s.len() as f32 * size * 0.55);
        // A hostile string/font metric must not hand callers an
        // infinite or NaN width to lay out against.
        if w.is_finite() {
            w.clamp(0.0, 10_000_000.0)
        } else {
            0.0
        }
    }
    /// Measured width in the weight it will be drawn in
    /// (semibold is wider; fitting bold labels against regular
    /// metrics overflowed button padding).
    pub fn width_styled(&self, s: &str, size: f32, bold: bool) -> f32 {
        if !valid_text_size(size) {
            return 0.0;
        }
        let size = size * crate::density::current().text();
        let font = if bold {
            self.font_bold.as_ref().or(self.font.as_ref())
        } else {
            self.font.as_ref()
        };
        let w = font
            .map(|f| f.measure(s, size))
            .unwrap_or(s.len() as f32 * size * 0.55);
        if w.is_finite() {
            w.clamp(0.0, 10_000_000.0)
        } else {
            0.0
        }
    }
    /// Effective (density-scaled) size for a nominal text size.
    pub fn scaled(&self, size: f32) -> f32 {
        if !valid_text_size(size) {
            return 0.0;
        }
        size * crate::density::current().text()
    }
    pub fn draw(&self, p: &mut Painter, s: &str, x: f32, baseline: f32, size: f32, color: Color) {
        self.draw_styled(p, s, x, baseline, size, color, false);
    }
    pub fn draw_bold(
        &self,
        p: &mut Painter,
        s: &str,
        x: f32,
        baseline: f32,
        size: f32,
        color: Color,
    ) {
        self.draw_styled(p, s, x, baseline, size, color, true);
    }
    /// Draw right-aligned ending at `right`.
    pub fn draw_right(
        &self,
        p: &mut Painter,
        s: &str,
        right: f32,
        baseline: f32,
        size: f32,
        color: Color,
        bold: bool,
    ) {
        let w = self.width_styled(s, size, bold);
        self.draw_styled(p, s, right - w, baseline, size, color, bold);
    }
    /// Draw centered on `cx`.
    pub fn draw_center(
        &self,
        p: &mut Painter,
        s: &str,
        cx: f32,
        baseline: f32,
        size: f32,
        color: Color,
        bold: bool,
    ) {
        let w = self.width_styled(s, size, bold);
        self.draw_styled(p, s, cx - w / 2.0, baseline, size, color, bold);
    }
    fn draw_styled(
        &self,
        p: &mut Painter,
        s: &str,
        x: f32,
        baseline: f32,
        size: f32,
        color: Color,
        bold: bool,
    ) {
        if !valid_text_size(size) || !x.is_finite() || !baseline.is_finite() {
            return;
        }
        let real_bold = bold && self.font_bold.is_some();
        let Some(font) = (if real_bold {
            self.font_bold.as_ref()
        } else {
            self.font.as_ref()
        }) else {
            return;
        };
        let size = size * crate::density::current().text();
        let k = p.scale();
        let ds = size * k;
        // A hostile painter scale must not rasterize gigantic
        // glyph bitmaps.
        if !ds.is_finite() || ds <= 0.0 || ds > 4096.0 || !k.is_finite() || k <= 0.0 {
            return;
        }
        let mut pen = x;
        for ch in s.chars().take(16_384) {
            if ch == '\n' {
                continue;
            }
            let key = (ch, (ds * 16.0).round() as u32, real_bold);
            let mut cache = self.cache.borrow_mut();
            if !cache.contains_key(&key) {
                // Bound the glyph cache: hostile text at many
                // sizes must not grow it for the process life.
                if cache.len() >= 4096 {
                    cache.clear();
                }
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
            if bold && !real_bold {
                // No heavier face on this system: synthetic
                // emphasis, offset scaled with size so small
                // text does not smear.
                p.glyph_at(
                    bmp,
                    pen + bmp.left as f32 / k + (size * 0.035).clamp(0.3, 0.7),
                    baseline - bmp.top as f32 / k,
                    color,
                );
            }
            drop(cache);
            pen += adv;
        }
    }
    /// Truncate with an ellipsis to fit `max` logical pixels.
    pub fn fit(&self, s: &str, size: f32, max: f32) -> String {
        if !valid_text_size(size) || !max.is_finite() || max <= 0.0 {
            return String::new();
        }
        if self.width(s, size) <= max {
            return s.into();
        }
        // The ellipsis itself must fit; a box narrower than it
        // gets no text rather than an overflowing glyph.
        if self.width("…", size) > max {
            return String::new();
        }
        // Incremental widths: re-measuring the whole trial
        // string per char made fit O(n^2) cmap lookups, and
        // fit runs per row label per frame. Advance widths
        // sum (no kerning in `measure`), so this matches.
        // Account for the candidate char too: checking only
        // `out + ellipsis` let the fitted string overflow its
        // box by one glyph (visual QA, v0.2 prep).
        let ellipsis_w = self.width("…", size);
        let mut out = String::new();
        let mut out_w = 0.0f32;
        for ch in s.chars() {
            let mut buf = [0u8; 4];
            let ch_w = self.width(ch.encode_utf8(&mut buf), size);
            if out_w + ch_w + ellipsis_w > max {
                break;
            }
            out_w += ch_w;
            out.push(ch);
        }
        out.push('…');
        out
    }
    /// [`Text::fit`] in the drawn weight.
    pub fn fit_styled(&self, s: &str, size: f32, max: f32, bold: bool) -> String {
        if !bold || self.font_bold.is_none() {
            return self.fit(s, size, max);
        }
        if !valid_text_size(size) || !max.is_finite() || max <= 0.0 {
            return String::new();
        }
        if self.width_styled(s, size, true) <= max {
            return s.into();
        }
        if self.width_styled("…", size, true) > max {
            return String::new();
        }
        let mut out = String::new();
        for ch in s.chars() {
            let mut trial = out.clone();
            trial.push(ch);
            trial.push('…');
            if self.width_styled(&trial, size, true) > max {
                break;
            }
            out.push(ch);
        }
        out.push('…');
        out
    }
    /// Word-wrap plain text to at most `max_lines` lines.
    pub fn wrap(&self, s: &str, size: f32, max_w: f32, max_lines: usize) -> Vec<String> {
        if !valid_text_size(size) || !max_w.is_finite() || max_w <= 0.0 || max_lines == 0 {
            return Vec::new();
        }
        // Caller-supplied cap, bounded: wrap output is lines of
        // UI text, not an allocation licence.
        let max_lines = max_lines.min(1024);
        // One sentinel line past the cap proves content was
        // dropped, so the kept last line can be ellipsis-marked.
        let mut lines: Vec<String> = Vec::new();
        for para in s.split('\n') {
            let mut cur = String::new();
            for word in para.split_whitespace() {
                // A single word wider than the box (paths, URLs,
                // hashes) is hard-broken across lines instead of
                // overflowing the card/dialog (visual QA, v0.2).
                let mut word = word;
                while self.width(word, size) > max_w && max_w > 0.0 {
                    if !cur.is_empty() {
                        lines.push(std::mem::take(&mut cur));
                        if lines.len() > max_lines {
                            break;
                        }
                    }
                    let mut head = String::new();
                    for ch in word.chars() {
                        let mut trial = head.clone();
                        trial.push(ch);
                        if self.width(&trial, size) > max_w {
                            break;
                        }
                        head.push(ch);
                    }
                    if head.is_empty() {
                        break;
                    }
                    let rest = &word[head.len()..];
                    lines.push(head);
                    word = rest;
                    if lines.len() > max_lines {
                        break;
                    }
                }
                if lines.len() > max_lines {
                    break;
                }
                let trial = if cur.is_empty() {
                    word.to_string()
                } else {
                    format!("{cur} {word}")
                };
                if self.width(&trial, size) <= max_w || cur.is_empty() {
                    cur = trial;
                } else {
                    lines.push(std::mem::take(&mut cur));
                    cur = word.to_string();
                    if lines.len() > max_lines {
                        break;
                    }
                }
            }
            if lines.len() <= max_lines {
                lines.push(cur);
            }
            if lines.len() > max_lines {
                break;
            }
        }
        let truncated = lines.len() > max_lines;
        lines.truncate(max_lines);
        if lines.len() == max_lines {
            if let Some(last) = lines.last_mut() {
                *last = self.fit(last, size, max_w);
                // Content was dropped: say so with an ellipsis
                // even when the last kept line fits on its own.
                if truncated && !last.ends_with('…') {
                    let marked = format!("{last}…");
                    *last = if self.width(&marked, size) <= max_w {
                        marked
                    } else {
                        self.fit(&marked, size, max_w)
                    };
                }
            }
        }
        lines
    }
}

// ---------- palette ----------
/// Semantic palette. Consumers must draw from these tokens, never
/// hardcode hex: that is what lets one design-system change lift
/// every suite app at once. Surfaces are flat (WinUI/Explorer
/// family); `*_top`/`*_bottom` pairs remain for the few places a
/// caller still asks for a gradient and differ only slightly.
/// `accent` is a *fill* (white text on it meets AA in every
/// theme); `accent_ink` is the same hue as *text* on resting
/// surfaces (also AA) — conflating the two made dark-theme
/// accent text and light-theme button labels fail contrast.
#[derive(Clone, Copy)]
#[allow(dead_code)]
pub struct Pal {
    pub chrome: Color,
    pub chrome_top: Color,
    pub chrome_bottom: Color,
    pub sidebar: Color,
    pub sidebar_top: Color,
    pub sidebar_bottom: Color,
    pub bg: Color,
    pub bg_top: Color,
    pub bg_bottom: Color,
    pub card: Color,
    pub card_top: Color,
    pub card_sel: Color,
    pub paper: Color,
    pub ink: Color,
    pub muted: Color,
    pub faint: Color,
    pub border: Color,
    pub border_strong: Color,
    pub chip: Color,
    pub field: Color,
    pub key: Color,
    pub key_op: Color,
    pub hover: Color,
    pub pressed: Color,
    /// Primary-action fill (deepened crab so white bold text meets
    /// WCAG AA; brand `CRAB` itself is for marks/decoration).
    pub accent: Color,
    /// Deeper accent for pressed/hover fill steps (white text
    /// on it also meets AA).
    pub accent_top: Color,
    pub accent_soft: Color,
    pub on_accent: Color,
    /// Accent as text/icon ink on resting surfaces (AA).
    pub accent_ink: Color,
    /// Keyboard focus ring.
    pub focus: Color,
    /// Hairline pane/section separator.
    pub divider: Color,
    /// Disabled label ink.
    pub disabled_ink: Color,
    /// Floating-surface shadow colour.
    pub shadow: Color,
    /// Sea-teal secondary accent (info, links, focus in charts).
    pub info: Color,
    pub on_chrome: Color,
    pub on_chrome_muted: Color,
    pub good: Color,
    pub warn: Color,
    pub danger: Color,
    /// OS elevation/stroke/acrylic tokens (see `os`).
    pub surface0: Color,
    pub surface1: Color,
    pub surface2: Color,
    pub surface3: Color,
    pub selected: Color,
    pub stroke_strong: Color,
    pub acrylic: Color,
}

pub fn palette(kind: ThemeKind) -> Pal {
    match kind {
        // Light: mica chrome (#f3f3f3), near-white nav pane,
        // white content — the Explorer layering. Crab orange
        // appears only on primary actions/selection/focus.
        ThemeKind::Light => Pal {
            chrome: hex(0xf3f3f3),
            chrome_top: hex(0xf3f3f3),
            chrome_bottom: hex(0xf3f3f3),
            sidebar: hex(0xf9f9f9),
            sidebar_top: hex(0xf9f9f9),
            sidebar_bottom: hex(0xf9f9f9),
            bg: hex(0xf3f3f3),
            bg_top: hex(0xf3f3f3),
            bg_bottom: hex(0xf3f3f3),
            card: hex(0xffffff),
            card_top: hex(0xffffff),
            card_sel: hex(0xfdeadd),
            paper: hex(0xffffff),
            ink: hex(0x1b1b1b),
            muted: hex(0x4d4d4d),
            faint: hex(0x595959),
            border: hex(0xe0e0e0),
            border_strong: hex(0xc4c4c4),
            chip: hex(0xf0f0f0),
            field: hex(0xffffff),
            key: hex(0xfbfbfb),
            key_op: hex(0xf3f3f3),
            hover: hex(0xf0f0f0),
            pressed: hex(0xe6e6e6),
            accent: hex(0xb93f0c),
            accent_top: hex(0xa8380a),
            accent_soft: hex(0xfdeadd),
            on_accent: Color::WHITE,
            accent_ink: hex(0xa8380a),
            focus: hex(0xa8380a),
            divider: hex(0xe5e5e5),
            disabled_ink: hex(0x8a8a8a),
            shadow: Color::BLACK.with_alpha(28),
            info: hex(0x0b6e7a),
            on_chrome: hex(0x1b1b1b),
            on_chrome_muted: hex(0x4d4d4d),
            good: hex(0x146c43),
            warn: hex(0x8a5200),
            danger: hex(0xb3261e),
            surface0: hex(0xf3f3f3),
            surface1: hex(0xf9f9f9),
            surface2: hex(0xffffff),
            surface3: hex(0xffffff),
            selected: CRAB.with_alpha(36),
            stroke_strong: Color::BLACK.with_alpha(90),
            acrylic: Color::rgb(0xf3, 0xf3, 0xf3).with_alpha(232),
        },
        // Dark: neutral charcoal layering (#202020 chrome,
        // #2b2b2b nav, #272727 content), not navy.
        ThemeKind::Dark => Pal {
            chrome: hex(0x202020),
            chrome_top: hex(0x202020),
            chrome_bottom: hex(0x202020),
            sidebar: hex(0x2b2b2b),
            sidebar_top: hex(0x2b2b2b),
            sidebar_bottom: hex(0x2b2b2b),
            bg: hex(0x202020),
            bg_top: hex(0x202020),
            bg_bottom: hex(0x202020),
            card: hex(0x2d2d2d),
            card_top: hex(0x2d2d2d),
            card_sel: hex(0x453022),
            paper: hex(0x272727),
            ink: hex(0xffffff),
            muted: hex(0xd0d0d0),
            faint: hex(0xb3b3b3),
            border: hex(0x3d3d3d),
            border_strong: hex(0x555555),
            chip: hex(0x383838),
            field: hex(0x2d2d2d),
            key: hex(0x2d2d2d),
            key_op: hex(0x262626),
            hover: hex(0x383838),
            pressed: hex(0x242424),
            accent: hex(0xb93f0c),
            accent_top: hex(0xa8380a),
            accent_soft: hex(0x453022),
            on_accent: Color::WHITE,
            accent_ink: hex(0xf59a5f),
            focus: hex(0xf59a5f),
            divider: hex(0x333333),
            disabled_ink: hex(0x7a7a7a),
            shadow: Color::BLACK.with_alpha(90),
            info: hex(0x4cc2ff),
            on_chrome: hex(0xffffff),
            on_chrome_muted: hex(0xc8c8c8),
            good: hex(0x6ccb8f),
            warn: hex(0xf0b35e),
            danger: hex(0xf5a49a),
            surface0: hex(0x202020),
            surface1: hex(0x2b2b2b),
            surface2: hex(0x2d2d2d),
            surface3: hex(0x383838),
            selected: CRAB.with_alpha(56),
            stroke_strong: Color::WHITE.with_alpha(70),
            acrylic: Color::rgb(0x20, 0x20, 0x20).with_alpha(236),
        },
        // Glass: neutral frosted chrome over a deep neutral
        // gradient; reading surfaces stay opaque (Glass rule).
        ThemeKind::Glass => Pal {
            chrome: Color::rgb(0x20, 0x20, 0x20).with_alpha(172),
            chrome_top: Color::rgb(0x20, 0x20, 0x20).with_alpha(172),
            chrome_bottom: Color::rgb(0x20, 0x20, 0x20).with_alpha(172),
            sidebar: Color::rgb(0x28, 0x28, 0x28).with_alpha(156),
            sidebar_top: Color::rgb(0x28, 0x28, 0x28).with_alpha(156),
            sidebar_bottom: Color::rgb(0x28, 0x28, 0x28).with_alpha(156),
            bg: Color::rgb(0x20, 0x20, 0x20).with_alpha(110),
            bg_top: hex(0x33383f),
            bg_bottom: hex(0x14171c),
            card: Color::WHITE.with_alpha(24),
            card_top: Color::WHITE.with_alpha(24),
            card_sel: CRAB.with_alpha(72),
            paper: hex(0x272727),
            ink: hex(0xffffff),
            muted: hex(0xd8d8d8),
            faint: hex(0xbcbcbc),
            border: Color::WHITE.with_alpha(48),
            border_strong: Color::WHITE.with_alpha(96),
            chip: Color::WHITE.with_alpha(28),
            field: Color::WHITE.with_alpha(22),
            key: Color::WHITE.with_alpha(28),
            key_op: Color::WHITE.with_alpha(16),
            hover: Color::WHITE.with_alpha(38),
            pressed: Color::WHITE.with_alpha(16),
            accent: hex(0xb93f0c),
            accent_top: hex(0xa8380a),
            accent_soft: CRAB.with_alpha(72),
            on_accent: Color::WHITE,
            accent_ink: hex(0xffa26b),
            focus: hex(0xffa26b),
            divider: Color::WHITE.with_alpha(34),
            disabled_ink: hex(0x9a9a9a),
            shadow: Color::BLACK.with_alpha(110),
            info: hex(0x7dd3fc),
            on_chrome: hex(0xffffff),
            on_chrome_muted: hex(0xd0d0d0),
            good: hex(0x7fd6a4),
            warn: hex(0xf5c26b),
            danger: hex(0xffa79c),
            surface0: Color::rgb(0x20, 0x20, 0x20).with_alpha(150),
            surface1: Color::rgb(0x28, 0x28, 0x28).with_alpha(168),
            surface2: Color::WHITE.with_alpha(24),
            surface3: Color::WHITE.with_alpha(38),
            selected: CRAB.with_alpha(72),
            stroke_strong: Color::WHITE.with_alpha(96),
            acrylic: Color::rgb(0x20, 0x20, 0x20).with_alpha(210),
        },
    }
}

/// The suite design system as a `ui::Theme`, for apps that still
/// carry the shared `Theme` struct (Recipe C): the neutral OS
/// palette tokens above, with spacing/radius/row/control metrics
/// from the current density sliders. Glass keeps translucent
/// chrome over an opaque-enough content surface (the Glass rule).
pub fn theme_for(kind: ThemeKind) -> ui::Theme {
    let pal = palette(kind);
    let m = crate::density::metrics();
    let d = crate::density::current();
    let mut t = match kind {
        ThemeKind::Light => ui::Theme::light(),
        ThemeKind::Dark => ui::Theme::dark(),
        ThemeKind::Glass => ui::Theme::glass(),
    };
    t.background = if kind == ThemeKind::Glass {
        pal.bg_bottom
    } else {
        pal.bg
    };
    t.surface = pal.surface1;
    t.content = if kind == ThemeKind::Glass {
        pal.paper.with_alpha(208)
    } else {
        pal.paper
    };
    t.control = pal.key;
    t.control_hover = pal.hover;
    t.surface_hover = pal.hover;
    t.surface_selected = pal.accent_soft;
    t.border = pal.border;
    t.text = pal.ink;
    t.text_muted = pal.muted;
    t.text_faint = pal.faint;
    // Theme.accent doubles as small text, so it takes the
    // text-safe accent ink (AA on resting surfaces in every
    // theme); button fills use pal.accent via button_surface.
    t.accent = pal.accent_ink;
    t.accent_hover = pal.accent_ink.lerp(
        if kind == ThemeKind::Light {
            Color::BLACK
        } else {
            Color::WHITE
        },
        0.10,
    );
    t.accent_pressed = pal.accent_ink.lerp(
        if kind == ThemeKind::Light {
            Color::BLACK
        } else {
            Color::WHITE
        },
        0.20,
    );
    t.focus_ring = pal.focus;
    t.divider = pal.divider;
    t.text_disabled = pal.disabled_ink;
    t.shadow = pal.shadow;
    t.control_pressed = pal.pressed;
    t.accent_text = if kind == ThemeKind::Light {
        Color::WHITE
    } else {
        hex(0x2a1503)
    };
    t.danger = pal.danger;
    t.danger_text = if kind == ThemeKind::Light {
        Color::WHITE
    } else {
        pal.paper
    };
    t.spacing_xs = m.space_xs;
    t.spacing_sm = m.space_sm;
    t.spacing_md = m.space_md;
    t.spacing_lg = m.space_lg;
    t.radius_sm = m.radius_sm;
    t.radius_md = m.radius_md;
    t.radius_lg = m.radius_lg;
    t.row_height = m.row_h;
    t.font_size = 14.0 * d.text();
    t.button_pad_x = m.button_pad_x;
    t.button_pad_y = m.button_pad_y;
    t.control_height = m.control_h;
    t.settings_row_height = m.settings_row_h;
    t.icon_size = m.icon;
    t.density = d.density_preset();
    t.ui_scale_pct = d.ui_scale_pct;
    t.text_scale_pct = d.text_scale_pct;
    t
}

// ---------- hit registry ----------
/// Semantic metadata for one hit: what keyboard focus and
/// assistive technology see for the same control the pointer
/// hits. `Hits::push` fills a plain button labelled by its id
/// (existing call sites keep working, and the semantics audit
/// will flag ids that read like code); `push_semantic` is the
/// accessible path every new control should take.
#[derive(Clone, Debug)]
pub struct HitMeta {
    pub label: String,
    pub role: ui::Role,
    pub checked: bool,
    pub selected: bool,
    pub disabled: bool,
    /// Alt+letter mnemonic, when the control has one.
    pub access_key: Option<char>,
    /// Roving-group name (tab list, toolbar, list): members share
    /// one Tab stop, arrows move inside.
    pub group: Option<String>,
    /// Keyboard shortcut text for AT ("Ctrl+F"), when any.
    pub shortcut: Option<String>,
    /// Tree-item expansion state: `Some(true)` expanded,
    /// `Some(false)` collapsed, `None` not expandable (leaf
    /// or non-tree control). Maps to `A11yState::expanded`.
    pub expanded: Option<bool>,
    /// 1-based tree depth for tree items. Maps to
    /// `SemanticNode::level`.
    pub level: Option<u32>,
}

impl HitMeta {
    pub fn button(label: impl Into<String>) -> Self {
        Self {
            label: sanitize_at_text(&label.into()),
            role: ui::Role::Button,
            checked: false,
            selected: false,
            disabled: false,
            access_key: None,
            group: None,
            shortcut: None,
            expanded: None,
            level: None,
        }
    }
    pub fn role(mut self, role: ui::Role) -> Self {
        self.role = role;
        self
    }
    pub fn checked(mut self, checked: bool) -> Self {
        self.checked = checked;
        self
    }
    pub fn selected(mut self, selected: bool) -> Self {
        self.selected = selected;
        self
    }
    pub fn disabled(mut self, disabled: bool) -> Self {
        self.disabled = disabled;
        self
    }
    pub fn access_key(mut self, key: char) -> Self {
        // A mnemonic is one printable, non-space character; a
        // control/format/space key can never be typed as
        // Alt+key and only spoofs the AT shortcut text.
        self.access_key = (!is_spoof_char(key) && !key.is_whitespace()).then_some(key);
        self
    }
    pub fn group(mut self, group: impl Into<String>) -> Self {
        let group = sanitize_at_text(&group.into());
        self.group = (!group.is_empty()).then_some(group);
        self
    }
    pub fn shortcut(mut self, shortcut: impl Into<String>) -> Self {
        let shortcut = sanitize_at_text(&shortcut.into());
        self.shortcut = (!shortcut.is_empty()).then_some(shortcut);
        self
    }
    pub fn expanded(mut self, expanded: Option<bool>) -> Self {
        self.expanded = expanded;
        self
    }
    pub fn level(mut self, level: Option<u32>) -> Self {
        self.level = level.map(|l| l.clamp(1, 64));
        self
    }
}

fn rect_is_finite(r: Rect) -> bool {
    r.x().is_finite() && r.y().is_finite() && r.width().is_finite() && r.height().is_finite()
}

#[derive(Default)]
pub struct Hits {
    items: Vec<(Rect, String)>,
    meta: Vec<HitMeta>,
    ids: std::collections::HashSet<String>,
}

/// Per-frame registry ceiling: visible controls, not a store.
const MAX_HITS: usize = 16_384;

impl Hits {
    pub fn clear(&mut self) {
        self.items.clear();
        self.meta.clear();
        self.ids.clear();
    }
    fn register(&mut self, rect: Rect, id: String, mut meta: HitMeta) {
        // Degenerate rects are neither clickable nor focusable
        // and poison AT bounds/group unions. Empty, oversized
        // or spoof-char ids ambiguously alias the activated
        // action; duplicate ids make pointer topmost-wins and
        // focus-by-id disagree, so the first registration wins.
        if !rect_is_finite(rect)
            || rect.width() <= 0.0
            || rect.height() <= 0.0
            || id.is_empty()
            || id.chars().count() > 512
            || id.chars().any(is_spoof_char)
            || self.items.len() >= MAX_HITS
            || !self.ids.insert(id.clone())
        {
            return;
        }
        // Public HitMeta fields can be tampered after the
        // builders ran; sanitize at the gate AT reads through.
        meta.label = sanitize_at_text(&meta.label);
        meta.group = meta
            .group
            .map(|g| sanitize_at_text(&g))
            .filter(|g| !g.is_empty());
        meta.shortcut = meta
            .shortcut
            .map(|s| sanitize_at_text(&s))
            .filter(|s| !s.is_empty());
        meta.access_key = meta
            .access_key
            .filter(|k| !is_spoof_char(*k) && !k.is_whitespace());
        meta.level = meta.level.map(|l| l.clamp(1, 64));
        self.meta.push(meta);
        self.items.push((rect, id));
    }
    pub fn push(&mut self, rect: Rect, id: impl Into<String>) {
        let id = id.into();
        let meta = HitMeta::button(id.clone());
        self.register(rect, id, meta);
    }
    /// Register a hit with its accessible name/role/state. This
    /// is what makes the control reachable by Tab, arrows,
    /// Alt+letter and screen readers, not just the pointer.
    pub fn push_semantic(&mut self, rect: Rect, id: impl Into<String>, meta: HitMeta) {
        self.register(rect, id.into(), meta);
    }
    /// Every hit with its metadata, in registration (document)
    /// order: the shared source for pointer, keyboard and AT.
    pub fn entries(&self) -> impl Iterator<Item = (Rect, &str, &HitMeta)> {
        self.items
            .iter()
            .zip(self.meta.iter())
            .map(|((r, id), m)| (*r, id.as_str(), m))
    }
    pub fn len(&self) -> usize {
        self.items.len()
    }
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }
    /// Current hit count, for later `clip_from`.
    pub fn mark(&self) -> usize {
        self.items.len()
    }
    /// Intersect hits pushed since `mark` with `view`, dropping
    /// any left empty. Scrolled board cards are drawn clipped
    /// to the board area, so their hits must be clipped the
    /// same way or invisible card parts stay clickable.
    /// (Ported from crabby-widgets, its last local chrome copy.)
    pub fn clip_from(&mut self, mark: usize, view: Rect) {
        // A stale mark past the current registry (previous
        // frame, after clear) clips everything: treating it as
        // "all pre-mark" left hidden hits clickable.
        let mark = if mark > self.items.len() { 0 } else { mark };
        let mut kept = Vec::with_capacity(self.items.len());
        let mut kept_meta = Vec::with_capacity(self.meta.len());
        let items = std::mem::take(&mut self.items);
        let meta = std::mem::take(&mut self.meta);
        for (i, ((r, id), m)) in items.into_iter().zip(meta).enumerate() {
            if i < mark {
                kept.push((r, id));
                kept_meta.push(m);
                continue;
            }
            let x0 = r.x().max(view.x());
            let y0 = r.y().max(view.y());
            let x1 = (r.x() + r.width()).min(view.x() + view.width());
            let y1 = (r.y() + r.height()).min(view.y() + view.height());
            if x1 > x0 && y1 > y0 {
                kept.push((Rect::new(x0, y0, x1 - x0, y1 - y0), id));
                kept_meta.push(m);
            }
        }
        self.ids = kept.iter().map(|(_, id)| id.clone()).collect();
        self.items = kept;
        self.meta = kept_meta;
    }
    /// Keep only hits whose id starts with `prefix` (modal
    /// dialogs: keyboard/AT/pointer see dialog controls only,
    /// never the covered app underneath).
    pub fn retain_id_prefix(&mut self, prefix: &str) {
        if prefix.is_empty() {
            // Empty prefix would retain the covered app under a
            // modal; fail closed instead.
            self.clear();
            return;
        }
        let items = std::mem::take(&mut self.items);
        let meta = std::mem::take(&mut self.meta);
        self.ids.clear();
        for ((r, id), m) in items.into_iter().zip(meta) {
            if id.starts_with(prefix) {
                self.ids.insert(id.clone());
                self.items.push((r, id));
                self.meta.push(m);
            }
        }
    }
    /// Topmost (last pushed) hit wins.
    pub fn hit(&self, pt: Point) -> Option<&str> {
        self.items
            .iter()
            .rev()
            .find(|(r, _)| r.contains(pt))
            .map(|(_, id)| id.as_str())
    }
}

// ---------- drawing helpers ----------
pub fn draw_background(p: &mut Painter, w: f32, h: f32, kind: ThemeKind, pal: &Pal) {
    // App windows sit on a flat OS surface, not a wallpaper
    // scene: the old procedural wallpaper calmed by a translucent
    // wash made every app look muddy and cost a full-window
    // paint. Glass keeps a deep neutral gradient for the frost
    // to refract; Light/Dark are flat mica/charcoal.
    if kind == ThemeKind::Glass {
        p.rounded_rect_gradient(Rect::new(0.0, 0.0, w, h), 0.0, pal.bg_top, pal.bg_bottom);
    } else {
        p.fill_rect(Rect::new(0.0, 0.0, w, h), pal.bg);
    }
}
pub fn panel(p: &mut Painter, r: Rect, fill: Color, glass: bool) {
    // Flat pane fill. (The old derived gradient + white top
    // sheen on every sidebar/toolbar was the main "web theme"
    // tell; OS panes separate with hairline dividers, which
    // callers draw, not with shading.)
    if glass {
        p.glass_panel(r, 0.0, fill, 7.0);
    } else {
        p.fill_rect(r, fill);
    }
}

/// Gradient variant of [`panel`] for sidebars/title bands.
pub fn panel_gradient(p: &mut Painter, r: Rect, top: Color, bottom: Color, glass: bool) {
    if glass {
        p.glass_panel(r, 0.0, top, 7.0);
    } else {
        // Flat mid-tone: gradient chrome is gone, but callers
        // passing a top/bottom pair keep a sensible fill.
        p.fill_rect(r, top.lerp(bottom, 0.5));
    }
}

/// Resting card: flat surface + hairline border (glass cards
/// frost). No shadow/sheen — elevation is reserved for floating
/// surfaces (dialogs, menus).
pub fn card(p: &mut Painter, r: Rect, pal: &Pal, glass: bool) {
    // Resting card: flat fill + hairline border, no shadow or
    // sheen (WinUI layering). Shadow is for floating surfaces.
    let rad = crate::density::metrics().radius_lg;
    if glass {
        p.glass_panel(r, rad, pal.card, 7.0);
    } else {
        p.rounded_rect(r, rad, pal.card);
    }
    p.border(r, rad, 1.0, pal.border);
}

/// Selected card/row surface: accent-soft fill, 1px accent-ink
/// border and a left accent bar (the suite's selection language).
pub fn card_selected(p: &mut Painter, r: Rect, pal: &Pal, glass: bool) {
    let rad = crate::density::metrics().radius_lg;
    if glass {
        p.glass_panel(r, rad, pal.card_sel, 7.0);
    } else {
        p.rounded_rect(r, rad, pal.card_sel);
    }
    p.border(r, rad, 1.0, pal.accent_ink);
    p.rounded_rect(
        Rect::new(r.x() + 4.0, r.y() + 8.0, 3.0, (r.height() - 16.0).max(4.0)),
        1.5,
        pal.accent_ink,
    );
}

/// One list row surface (navigation / file / message lists):
/// quiet at rest, `hover` fill under the pointer, accent-soft
/// with left bar when selected.
pub fn list_row(p: &mut Painter, r: Rect, pal: &Pal, hover: bool, selected: bool) {
    let rad = crate::density::metrics().radius_md;
    if selected {
        p.rounded_rect(r, rad, pal.accent_soft);
        p.rounded_rect(
            Rect::new(r.x() + 3.0, r.y() + 6.0, 3.0, (r.height() - 12.0).max(4.0)),
            1.5,
            pal.accent_ink,
        );
    } else if hover {
        p.rounded_rect(r, rad, pal.hover);
    }
}

/// Slim overlay-style scrollbar thumb on a faint track. `frac` is
/// the visible fraction (0..=1), `pos` the scroll position of the
/// thumb start as a fraction of the scrollable range. Draws
/// nothing when everything fits.
pub fn draw_scrollbar(
    p: &mut Painter,
    track: Rect,
    pal: &Pal,
    frac: f32,
    pos: f32,
    vertical: bool,
) {
    if !rect_is_finite(track)
        || track.width() <= 0.0
        || track.height() <= 0.0
        || !frac.is_finite()
        || frac <= 0.0
        || frac >= 1.0
    {
        return;
    }
    let frac = frac.clamp(0.05, 1.0);
    let pos = if pos.is_nan() {
        0.0
    } else {
        pos.clamp(0.0, 1.0)
    };
    p.rounded_rect(track, 3.0, pal.divider);
    // The 28px minimum thumb never exceeds its track, and the
    // cross-axis inset never makes a negative-size thumb.
    let thumb = if vertical {
        let th = (track.height() * frac).max(28.0).min(track.height());
        let tw = (track.width() - 2.0).clamp(0.0, track.width());
        Rect::new(
            track.x() + (track.width() - tw) / 2.0,
            track.y() + (track.height() - th) * pos,
            tw,
            th,
        )
    } else {
        let tw = (track.width() * frac).max(28.0).min(track.width());
        let th = (track.height() - 2.0).clamp(0.0, track.height());
        Rect::new(
            track.x() + (track.width() - tw) * pos,
            track.y() + (track.height() - th) / 2.0,
            tw,
            th,
        )
    };
    p.rounded_rect(thumb, 3.0, pal.faint.with_alpha(170));
}

/// Window caption controls (minimize / maximize / close) for
/// shells and window managers that own the window frame; hit ids
/// `window:minimize|maximize|close`. Suite apps do NOT draw these
/// in their title bar — the host OS/WM owns caption buttons, and
/// drawing inert copies would be fake functionality. `hover` is
/// the pointer position; close hovers danger-red, Windows-style.
pub fn draw_window_controls(
    p: &mut Painter,
    right: f32,
    y: f32,
    pal: &Pal,
    hover: Point,
    hits: &mut Hits,
) {
    let (bw, bh) = (46.0, 32.0);
    let ids = ["window:minimize", "window:maximize", "window:close"];
    for (i, id) in ids.iter().enumerate() {
        let r = Rect::new(right - bw * (3 - i) as f32, y, bw, bh);
        let hov = r.contains(hover);
        if hov {
            p.fill_rect(r, if i == 2 { pal.danger } else { pal.hover });
        }
        let ink = if hov && i == 2 {
            Color::WHITE
        } else {
            pal.on_chrome
        };
        let (cx, cy) = (r.x() + bw / 2.0, r.y() + bh / 2.0);
        match i {
            0 => p.line(
                Point::new(cx - 6.0, cy + 3.0),
                Point::new(cx + 6.0, cy + 3.0),
                1.4,
                ink,
            ),
            1 => p.border(Rect::new(cx - 5.5, cy - 5.5, 11.0, 11.0), 2.0, 1.4, ink),
            _ => {
                p.line(
                    Point::new(cx - 5.0, cy - 5.0),
                    Point::new(cx + 5.0, cy + 5.0),
                    1.4,
                    ink,
                );
                p.line(
                    Point::new(cx + 5.0, cy - 5.0),
                    Point::new(cx - 5.0, cy + 5.0),
                    1.4,
                    ink,
                );
            }
        }
        let label = ["Minimize", "Maximize", "Close"][i];
        hits.push_semantic(r, *id, HitMeta::button(label));
    }
}

/// The drawn crab mark: body, claws, legs, eye stalks. `s` is the
/// half-width of the mark.
pub fn crab_mark(p: &mut Painter, c: Point, s: f32, color: Color) {
    let (x, y) = (c.x, c.y);
    // Legs.
    for i in 0..3 {
        let dy = -s * 0.1 + i as f32 * s * 0.34;
        p.line(
            Point::new(x - s * 0.62, y + dy),
            Point::new(x - s * 1.05, y + dy + s * 0.42),
            s * 0.13,
            color,
        );
        p.line(
            Point::new(x + s * 0.62, y + dy),
            Point::new(x + s * 1.05, y + dy + s * 0.42),
            s * 0.13,
            color,
        );
    }
    // Claw arms + claws.
    p.line(
        Point::new(x - s * 0.55, y - s * 0.3),
        Point::new(x - s * 0.95, y - s * 0.72),
        s * 0.16,
        color,
    );
    p.line(
        Point::new(x + s * 0.55, y - s * 0.3),
        Point::new(x + s * 0.95, y - s * 0.72),
        s * 0.16,
        color,
    );
    p.circle(Point::new(x - s * 1.0, y - s * 0.82), s * 0.34, color);
    p.circle(Point::new(x + s * 1.0, y - s * 0.82), s * 0.34, color);
    // Body (wide rounded rect reads as a shell at small sizes).
    p.rounded_rect(
        Rect::new(x - s * 0.78, y - s * 0.52, s * 1.56, s * 1.04),
        s * 0.5,
        color,
    );
    // Eye stalks + eyes.
    p.line(
        Point::new(x - s * 0.28, y - s * 0.5),
        Point::new(x - s * 0.34, y - s * 0.86),
        s * 0.11,
        color,
    );
    p.line(
        Point::new(x + s * 0.28, y - s * 0.5),
        Point::new(x + s * 0.34, y - s * 0.86),
        s * 0.11,
        color,
    );
    p.circle(Point::new(x - s * 0.36, y - s * 0.92), s * 0.16, color);
    p.circle(Point::new(x + s * 0.36, y - s * 0.92), s * 0.16, color);
}

/// Title bar: flat mica/charcoal chrome (frosted in Glass), the
/// crab mark on a solid accent app-icon tile, app title +
/// subtitle, and a segmented Light/Dark/Glass switcher on the
/// right (hit ids `theme:light|dark|glass`). A hairline divider
/// separates chrome from content. Caption buttons belong to the
/// host OS/WM (see [`draw_window_controls`]).
#[allow(clippy::too_many_arguments)]
pub fn draw_titlebar(
    text: &Text,
    p: &mut Painter,
    w: f32,
    title: &str,
    subtitle: &str,
    kind: ThemeKind,
    pal: &Pal,
    hits: &mut Hits,
) {
    let glass = kind == ThemeKind::Glass;
    let m = crate::density::metrics();
    let th = m.title_h;
    panel(p, Rect::new(0.0, 0.0, w, th), pal.chrome, glass);
    p.fill_rect(Rect::new(0.0, th - 1.0, w, 1.0), pal.divider);
    let tile_s = (th - 16.0).max(20.0);
    let tile = Rect::new(m.space_lg, th / 2.0 - tile_s / 2.0, tile_s, tile_s);
    p.rounded_rect(tile, m.radius_md, pal.accent);
    crab_mark(
        p,
        Point::new(tile.center().x, tile.center().y + 1.0),
        tile_s * 0.30,
        Color::WHITE,
    );
    let tx = tile.right() + m.space_md;
    // Reserve the switcher's real width (it grows with the UI /
    // text density sliders), not a fixed 220px, so a long title
    // can never slide under the Light/Dark/Glass track.
    let seg_bw = (62.0 * crate::density::current().ui())
        .max(text.width("Glass", 12.5) + m.button_pad_x * 1.4);
    let title_max = (w - tx - (seg_bw * 3.0 + 8.0) - m.space_lg - m.space_md).max(0.0);
    let title_fit = text.fit_styled(title, type_scale::TITLE, title_max, true);
    let sub_fit = text.fit(subtitle, type_scale::SUBTITLE, title_max);
    if sub_fit.is_empty() {
        text.draw_bold(
            p,
            &title_fit,
            tx,
            th / 2.0 + text.scaled(type_scale::TITLE) * 0.36,
            type_scale::TITLE,
            pal.on_chrome,
        );
    } else {
        text.draw_bold(
            p,
            &title_fit,
            tx,
            th / 2.0 - 2.0,
            type_scale::TITLE,
            pal.on_chrome,
        );
        text.draw(
            p,
            &sub_fit,
            tx,
            th / 2.0 + 14.0 * crate::density::current().text(),
            type_scale::SUBTITLE,
            pal.on_chrome_muted,
        );
    }
    // Segmented theme switcher: quiet track, raised active
    // segment in the card fill (not an orange pill).
    let labels = [
        ("Light", ThemeKind::Light),
        ("Dark", ThemeKind::Dark),
        ("Glass", ThemeKind::Glass),
    ];
    let bw = seg_bw;
    let bh = m.control_h * 0.86;
    let track = Rect::new(
        w - m.space_lg - bw * 3.0 - m.space_sm,
        (th - bh - 8.0) / 2.0,
        bw * 3.0 + 8.0,
        bh + 8.0,
    );
    p.rounded_rect(track, m.radius_md, pal.key_op);
    p.border(track, m.radius_md, 1.0, pal.divider);
    let mut x = track.x() + 4.0;
    for (label, k) in labels {
        let r = Rect::new(x, track.y() + 4.0, bw, bh);
        let active = k == kind;
        if active {
            p.rounded_rect(r, m.radius_sm + 1.0, pal.surface3);
            p.border(r, m.radius_sm + 1.0, 1.0, pal.border);
        }
        text.draw_center(
            p,
            label,
            x + bw / 2.0,
            r.center().y + text.scaled(12.5) * 0.36,
            12.5,
            if active {
                pal.on_chrome
            } else {
                pal.on_chrome_muted
            },
            active,
        );
        hits.push_semantic(
            r,
            format!("theme:{}", label.to_ascii_lowercase()),
            HitMeta::button(format!("{label} theme"))
                .role(ui::Role::RadioButton)
                .selected(active)
                .checked(active)
                .group("Theme"),
        );
        x += bw;
    }
}

/// Status bar: flat chrome with a hairline divider on top and a
/// small accent status dot before the left message. In Glass the
/// chrome token is translucent but the bar still sits over the
/// window's own gradient, so text stays readable.
#[allow(clippy::too_many_arguments)]
pub fn draw_statusbar(
    text: &Text,
    p: &mut Painter,
    w: f32,
    h: f32,
    left: &str,
    right: &str,
    kind: ThemeKind,
    pal: &Pal,
) {
    let _ = kind;
    let m = crate::density::metrics();
    let sh = m.status_h;
    p.fill_rect(Rect::new(0.0, h - sh, w, sh), pal.chrome);
    p.fill_rect(Rect::new(0.0, h - sh, w, 1.0), pal.divider);
    p.circle(
        Point::new(m.space_lg + 3.0, h - sh / 2.0),
        3.0,
        pal.accent_ink,
    );
    // Fit the right message too (capped at 45% of the bar): an
    // unfitted long right string used to overlap the left one.
    let right_fit = text.fit(right, 12.0, (w * 0.45).max(0.0));
    let right_w = text.width(&right_fit, 12.0);
    let left_fit = text.fit(left, 12.0, (w - right_w - m.space_xl * 2.0 - 14.0).max(0.0));
    let baseline = h - sh / 2.0 + text.scaled(12.0) * 0.36;
    text.draw(
        p,
        &left_fit,
        m.space_lg + 14.0,
        baseline,
        12.0,
        pal.on_chrome,
    );
    text.draw_right(
        p,
        &right_fit,
        w - m.space_lg,
        baseline,
        12.0,
        pal.on_chrome_muted,
        false,
    );
}

/// OS header band for the admin/system suite apps (Firewall,
/// Services, Event Viewer, Disk Management, Task Manager) whose
/// layouts predate [`draw_titlebar`]: the same flat chrome,
/// solid crab app tile, title/subtitle, segmented
/// Light/Dark/Glass switcher and a ghost Refresh button, fitted to
/// the apps' existing 68px header geometry and click rects (hit
/// handling stays in each app, unchanged). Text goes through
/// closures because those apps carry a local glyph-cache `Text`.
/// A hairline divider separates the band from content, exactly
/// like the titlebar/status bar pair the newer apps use.
#[allow(clippy::too_many_arguments)]
pub fn draw_os_header(
    p: &mut Painter,
    w: f32,
    title: &str,
    subtitle: &str,
    kind: ThemeKind,
    pal: &Pal,
    theme_btns: [Rect; 3],
    refresh: Rect,
    refresh_hover: bool,
    draw_text: &dyn Fn(&mut Painter, &str, f32, f32, f32, Color),
    text_width: &dyn Fn(&str, f32) -> f32,
) {
    draw_os_header_ex(
        p,
        w,
        title,
        subtitle,
        kind,
        pal,
        theme_btns,
        theme_btns[0].x(),
        Some(("Refresh", refresh, refresh_hover, false)),
        draw_text,
        text_width,
    );
}

/// [`draw_os_header`] with a caller-chosen header action (label,
/// rect, hover, accent-filled vs ghost) or none, and an explicit
/// x limit for title/subtitle fitting (apps with a search field
/// between the subtitle and the theme switcher pass its left edge).
/// Round 6 brought Backup, Device Manager, Security, Recovery and
/// Calendar onto this band; their click rects are unchanged.
#[allow(clippy::too_many_arguments)]
pub fn draw_os_header_ex(
    p: &mut Painter,
    w: f32,
    title: &str,
    subtitle: &str,
    kind: ThemeKind,
    pal: &Pal,
    theme_btns: [Rect; 3],
    title_limit_x: f32,
    action: Option<(&str, Rect, bool, bool)>,
    draw_text: &dyn Fn(&mut Painter, &str, f32, f32, f32, Color),
    text_width: &dyn Fn(&str, f32) -> f32,
) {
    const BAND_H: f32 = 68.0;
    let _ = kind;
    p.fill_rect(Rect::new(0.0, 0.0, w, BAND_H), pal.chrome);
    p.fill_rect(Rect::new(0.0, BAND_H - 1.0, w, 1.0), pal.divider);
    // Crab app tile.
    let tile = Rect::new(24.0, 14.0, 40.0, 40.0);
    p.rounded_rect(tile, 8.0, pal.accent);
    crab_mark(
        p,
        Point::new(tile.center().x, tile.center().y + 1.0),
        11.0,
        Color::WHITE,
    );
    // Title + subtitle, fitted clear of the switcher.
    let fit = |s: &str, size: f32, max: f32| -> String {
        if max <= 0.0 || text_width("…", size) > max {
            return String::new();
        }
        if text_width(s, size) <= max {
            return s.to_string();
        }
        let mut out = String::new();
        for ch in s.chars() {
            if text_width(&format!("{out}{ch}…"), size) > max {
                break;
            }
            out.push(ch);
        }
        format!("{out}…")
    };
    let max_w = (title_limit_x - 88.0).max(0.0);
    draw_text(p, &fit(title, 20.0, max_w), 76.0, 34.0, 20.0, pal.on_chrome);
    draw_text(
        p,
        &fit(subtitle, 12.5, max_w),
        77.0,
        55.0,
        12.5,
        pal.on_chrome_muted,
    );
    // Segmented theme switcher on a quiet track.
    let seg = Rect::new(
        theme_btns[0].x(),
        theme_btns[0].y(),
        theme_btns[2].right() - theme_btns[0].x(),
        theme_btns[0].height(),
    );
    p.rounded_rect(seg, 8.0, pal.key_op);
    p.border(seg, 8.0, 1.0, pal.divider);
    for (i, (label, k)) in [
        ("Light", ThemeKind::Light),
        ("Dark", ThemeKind::Dark),
        ("Glass", ThemeKind::Glass),
    ]
    .iter()
    .enumerate()
    {
        let r = theme_btns[i];
        let active = kind == *k;
        if active {
            let inner = Rect::new(r.x() + 3.0, r.y() + 3.0, r.width() - 6.0, r.height() - 6.0);
            p.rounded_rect(inner, 6.0, pal.surface3);
            p.border(inner, 6.0, 1.0, pal.border);
        }
        let tw = text_width(label, 13.0);
        draw_text(
            p,
            label,
            r.center().x - tw / 2.0,
            r.center().y + 4.5,
            13.0,
            if active {
                pal.on_chrome
            } else {
                pal.on_chrome_muted
            },
        );
    }
    // Header action: ghost control by default, solid accent for
    // the app's primary action (e.g. Backup's Run demo backup).
    if let Some((label, rect, hover, accent)) = action {
        let ink = if accent {
            p.rounded_rect(rect, 6.0, if hover { pal.accent_top } else { pal.accent });
            Color::WHITE
        } else {
            p.rounded_rect(rect, 6.0, if hover { pal.hover } else { pal.key });
            p.border(rect, 6.0, 1.0, pal.border);
            pal.on_chrome
        };
        let label = fit(label, 13.0, rect.width() - 24.0);
        let tw = text_width(&label, 13.0);
        draw_text(
            p,
            &label,
            rect.center().x - tw / 2.0,
            rect.center().y + 4.5,
            13.0,
            ink,
        );
    }
}

#[derive(Clone, Copy, PartialEq)]
#[allow(dead_code)]
pub enum Btn {
    Normal,
    /// Operator/function key: tinted fill, muted ink.
    Op,
    Accent,
    Ghost,
    Danger,
    Selected,
    Disabled,
}

/// Width a button needs for `label` at `size` under `settings`:
/// text plus `button_pad_x` on both sides (16px/side default).
pub fn button_width(text: &Text, label: &str, size: f32, settings: UiScaleSettings) -> f32 {
    text.width(label, size) + settings.metrics().button_pad_x * 2.0
}

/// Interaction state for [`button_ex`]. `button` covers the common
/// hover-only case; apps with keyboard focus / press tracking use
/// the full state so focus rings and pressed depth render.
#[derive(Clone, Copy, Default)]
pub struct BtnState {
    pub hover: bool,
    pub pressed: bool,
    pub focused: bool,
}

/// A rounded button; returns nothing, caller registers the hit.
/// Flat control material (see [`button_surface`]); Accent is the
/// primary action (solid crab, white semibold).
/// Label is fitted inside the density button padding.
#[allow(clippy::too_many_arguments)]
pub fn button(
    text: &Text,
    p: &mut Painter,
    r: Rect,
    label: &str,
    style: Btn,
    pal: &Pal,
    hover: bool,
    size: f32,
) {
    button_ex(
        text,
        p,
        r,
        label,
        style,
        pal,
        BtnState {
            hover,
            ..Default::default()
        },
        size,
    )
}

/// [`button`] with pressed/focused states.
#[allow(clippy::too_many_arguments)]
pub fn button_ex(
    text: &Text,
    p: &mut Painter,
    r: Rect,
    label: &str,
    style: Btn,
    pal: &Pal,
    state: BtnState,
    size: f32,
) {
    button_impl(
        text,
        p,
        r,
        label,
        style,
        pal,
        state,
        size,
        UiScaleSettings::default(),
    )
}

/// [`button`] with explicit density/scale settings (label padding
/// follows `settings`; plain `button`/`button_ex` follow the
/// process-global density sliders).
#[allow(clippy::too_many_arguments)]
pub fn button_with_density(
    text: &Text,
    p: &mut Painter,
    r: Rect,
    label: &str,
    style: Btn,
    pal: &Pal,
    hover: bool,
    size: f32,
    settings: UiScaleSettings,
) {
    button_impl(
        text,
        p,
        r,
        label,
        style,
        pal,
        BtnState {
            hover,
            ..Default::default()
        },
        size,
        settings,
    )
}

/// The material half of [`button_ex`]: gradient fill, border,
/// shadow and focus ring at the density radius, returning the
/// label ink colour and whether it is bold. Apps that still carry
/// their own text/palette types (Recipe C in
/// `docs/SUITE_UI_MIGRATION.md`) adopt the shared button material
/// through this and draw their label on top, instead of forking
/// the fill/border logic per app.
pub fn button_surface(
    p: &mut Painter,
    r: Rect,
    style: Btn,
    pal: &Pal,
    state: BtnState,
) -> (Color, bool) {
    // Flat WinUI control material: solid fill, hairline stroke
    // with a stronger bottom edge on resting controls, accent
    // solid for primary. No gradients, sheen or drop shadows —
    // those made every button look like a web CTA.
    let hover = state.hover && style != Btn::Disabled;
    let (fill, ink, bold, border, bottom_stroke) = match style {
        Btn::Normal => (
            if state.pressed {
                pal.pressed
            } else if hover {
                pal.hover
            } else {
                pal.key
            },
            pal.ink,
            false,
            Some(pal.border),
            !state.pressed,
        ),
        Btn::Op => (
            if state.pressed {
                pal.pressed
            } else if hover {
                pal.hover
            } else {
                pal.key_op
            },
            pal.ink,
            false,
            Some(pal.border),
            !state.pressed,
        ),
        Btn::Accent => (
            if state.pressed || hover {
                pal.accent_top
            } else {
                pal.accent
            },
            pal.on_accent,
            true,
            None,
            false,
        ),
        Btn::Ghost => (
            if state.pressed {
                pal.pressed
            } else if hover {
                pal.hover
            } else {
                Color::TRANSPARENT
            },
            if hover { pal.ink } else { pal.muted },
            false,
            None,
            false,
        ),
        Btn::Danger => {
            let a = if state.pressed {
                52
            } else if hover {
                36
            } else {
                20
            };
            (
                pal.danger.with_alpha(a),
                pal.danger,
                false,
                Some(pal.danger.with_alpha(140)),
                false,
            )
        }
        Btn::Selected => (pal.accent_soft, pal.ink, true, Some(pal.accent_ink), false),
        Btn::Disabled => (pal.chip, pal.disabled_ink, false, Some(pal.divider), false),
    };
    let m = crate::density::metrics();
    let rad = m.radius_md;
    if fill.a > 0 {
        p.rounded_rect(r, rad, fill);
    }
    if let Some(bc) = border {
        p.border(r, rad, 1.0, bc);
    }
    if bottom_stroke {
        // WinUI control stroke: the bottom edge carries the
        // depth cue instead of a shadow.
        p.fill_rect(
            Rect::new(
                r.x() + rad,
                r.bottom() - 1.0,
                (r.width() - rad * 2.0).max(0.0),
                1.0,
            ),
            pal.border_strong,
        );
    }
    if state.focused && style != Btn::Disabled {
        p.border(r.inflate(2.0), rad + 2.0, 2.0, pal.focus);
    }
    (ink, bold)
}

#[allow(clippy::too_many_arguments)]
fn button_impl(
    text: &Text,
    p: &mut Painter,
    r: Rect,
    label: &str,
    style: Btn,
    pal: &Pal,
    state: BtnState,
    size: f32,
    settings: UiScaleSettings,
) {
    let (ink, bold) = button_surface(p, r, style, pal, state);
    let m = crate::density::metrics();
    // Generous horizontal padding (density slider): labels are
    // fitted inside button_pad_x on both sides, never edge-to-edge.
    // Explicit settings win; the default (plain `button`) follows
    // the process-global density sliders.
    let pad_x = if settings == UiScaleSettings::default() {
        m.button_pad_x
    } else {
        settings.metrics().button_pad_x
    };
    let label = text.fit_styled(label, size, (r.width() - pad_x * 2.0).max(8.0), bold);
    text.draw_center(
        p,
        &label,
        r.x() + r.width() / 2.0,
        r.y() + r.height() / 2.0 + text.scaled(size) * 0.36,
        size,
        ink,
        bold,
    );
}

#[allow(dead_code)]
pub fn chip(text: &Text, p: &mut Painter, label: &str, x: f32, y: f32, pal: &Pal) -> f32 {
    let m = crate::density::metrics();
    let w = text.width(label, type_scale::CAPTION) + m.button_pad_x * 1.5;
    let r = Rect::new(x, y, w, m.chip_h);
    p.rounded_rect(r, m.chip_h / 2.0, pal.chip);
    p.border(r, m.chip_h / 2.0, 1.0, pal.divider);
    text.draw(
        p,
        label,
        x + m.button_pad_x * 0.75,
        y + m.chip_h / 2.0 + text.scaled(type_scale::CAPTION) * 0.36,
        type_scale::CAPTION,
        pal.muted,
    );
    w
}

/// A tab strip; hit ids are `tab:<index>`. Returns strip height
/// used. Active tab is a raised card with a rounded accent
/// underline pill; inactive tabs are quiet text with hover fill.
#[allow(dead_code)]
pub fn tab_strip(
    text: &Text,
    p: &mut Painter,
    x: f32,
    y: f32,
    tabs: &[&str],
    active: usize,
    pal: &Pal,
    hover: Point,
    hits: &mut Hits,
) -> f32 {
    let m = crate::density::metrics();
    let mut cx = x;
    for (i, label) in tabs.iter().enumerate() {
        let w = text.width(label, 13.5) + m.button_pad_x * 2.0;
        let r = Rect::new(cx, y, w, m.tab_h);
        let is_active = i == active;
        if is_active {
            p.rounded_rect(r, m.radius_md, pal.card);
            p.border(r, m.radius_md, 1.0, pal.border);
            p.rounded_rect(
                Rect::new(
                    cx + m.space_md,
                    y + m.tab_h - 5.0,
                    (w - m.space_md * 2.0).max(8.0),
                    3.0,
                ),
                1.5,
                pal.accent_ink,
            );
        } else if r.contains(hover) {
            p.rounded_rect(r, m.radius_md, pal.hover);
        }
        text.draw_center(
            p,
            label,
            cx + w / 2.0,
            y + m.tab_h / 2.0 + text.scaled(13.5) * 0.36,
            13.5,
            if is_active { pal.ink } else { pal.muted },
            is_active,
        );
        hits.push_semantic(
            r,
            format!("tab:{i}"),
            HitMeta::button(*label)
                .role(ui::Role::Tab)
                .selected(is_active)
                .group("Tabs"),
        );
        cx += w + m.space_sm;
    }
    m.tab_h
}

/// Section heading inside a card: solid accent bar + semibold.
pub fn heading(text: &Text, p: &mut Painter, label: &str, x: f32, y: f32, pal: &Pal) {
    let m = crate::density::metrics();
    let s = text.scaled(type_scale::HEADING);
    p.rounded_rect(
        Rect::new(x, y - s * 0.82, 3.0, s * 1.12),
        1.5,
        pal.accent_ink,
    );
    text.draw_bold(p, label, x + m.space_md, y, type_scale::HEADING, pal.ink);
}

/// Tone for [`status_pill`].
#[derive(Clone, Copy, PartialEq)]
pub enum PillTone {
    /// Quiet chip fill, muted ink (identical to [`chip`]).
    Neutral,
    /// Crab-orange outline pill, bold (e.g. a "DEMO DATA" badge).
    Accent,
    Good,
    Warn,
    Danger,
}

/// A status pill at (`x`, `y`), density `chip_h` tall; returns its
/// width so callers can chain pills. Semantic tones carry a status
/// dot; `Neutral` is a bordered quiet chip.
pub fn status_pill(
    text: &Text,
    p: &mut Painter,
    label: &str,
    x: f32,
    y: f32,
    pal: &Pal,
    tone: PillTone,
) -> f32 {
    match tone {
        PillTone::Neutral => chip(text, p, label, x, y, pal),
        PillTone::Accent | PillTone::Good | PillTone::Warn | PillTone::Danger => {
            let ink = match tone {
                PillTone::Accent => pal.accent_ink,
                PillTone::Good => pal.good,
                PillTone::Warn => pal.warn,
                _ => pal.danger,
            };
            let text_ink = ink;
            let m = crate::density::metrics();
            let w = text.width(label, type_scale::MICRO) + m.button_pad_x * 1.5 + 12.0;
            let r = Rect::new(x, y, w, m.chip_h);
            p.rounded_rect(r, m.chip_h / 2.0, ink.with_alpha(30));
            p.border(r, m.chip_h / 2.0, 1.0, ink.with_alpha(140));
            p.circle(Point::new(x + 11.0, y + m.chip_h / 2.0), 3.2, ink);
            text.draw_bold(
                p,
                label,
                x + 19.0,
                y + m.chip_h / 2.0 + text.scaled(type_scale::MICRO) * 0.36,
                type_scale::MICRO,
                text_ink,
            );
            w
        }
    }
}

/// Field material (search/text inputs): flat fill, hairline
/// stroke, accent underline when focused. The surface half of
/// [`search_bar`], for apps with their own text type.
pub fn field_surface(p: &mut Painter, r: Rect, pal: &Pal, focused: bool) {
    // WinUI text-box material: flat field fill, hairline stroke,
    // and a 2px accent underline when focused (no glow ring).
    let m = crate::density::metrics();
    p.rounded_rect(r, m.radius_md, pal.field);
    p.border(
        r,
        m.radius_md,
        1.0,
        if focused {
            pal.border_strong
        } else {
            pal.border
        },
    );
    if focused {
        p.fill_rect(
            Rect::new(
                r.x() + m.radius_md,
                r.bottom() - 2.0,
                (r.width() - m.radius_md * 2.0).max(0.0),
                2.0,
            ),
            pal.focus,
        );
    }
}

/// Search field: flat rounded field, accent underline when
/// focused, query or placeholder
/// text starting at `text_inset` from the left edge (room for a
/// caller-drawn icon). Caller registers the hit rect.
#[allow(clippy::too_many_arguments)]
pub fn search_bar(
    text: &Text,
    p: &mut Painter,
    r: Rect,
    query: &str,
    placeholder: &str,
    focused: bool,
    pal: &Pal,
    text_inset: f32,
) {
    let m = crate::density::metrics();
    field_surface(p, r, pal, focused);
    let shown = if query.is_empty() { placeholder } else { query };
    text.draw(
        p,
        &text.fit(
            shown,
            type_scale::BODY,
            r.width() - text_inset - m.button_pad_x,
        ),
        r.x() + text_inset,
        r.y() + r.height() / 2.0 + text.scaled(type_scale::BODY) * 0.36,
        type_scale::BODY,
        if query.is_empty() { pal.faint } else { pal.ink },
    );
}

/// Centered modal dialog rect, clamped inside the window with a
/// 16px margin.
pub fn dialog_rect(w: f32, h: f32, dw: f32, dh: f32) -> Rect {
    // Sanitize every input: a floor larger than the window
    // used to centre the dialog partly offscreen, and NaN /
    // negative sizes produced non-finite or inverted rects
    // callers then placed buttons into.
    let dim = |v: f32| if v.is_finite() { v.max(0.0) } else { 0.0 };
    let (w, h) = (dim(w), dim(h));
    let avail = |v: f32| if v > 32.0 { v - 32.0 } else { v };
    let dw = dim(dw).min(avail(w));
    let dh = dim(dh).min(avail(h));
    Rect::new((w - dw) / 2.0, (h - dh) / 2.0, dw, dh)
}

/// Modal dialog: dim backdrop, then a fully opaque flat panel
/// (the Glass rule — dialogs carry reading material, so they never
/// go translucent), a [`heading`] title and wrapped body text.
/// Returns the dialog rect so the caller can place its buttons
/// and register hits; the caller owns dismissal behaviour.
#[allow(clippy::too_many_arguments)]
pub fn draw_dialog(
    text: &Text,
    p: &mut Painter,
    w: f32,
    h: f32,
    dw: f32,
    dh: f32,
    title: &str,
    body: &str,
    pal: &Pal,
) -> Rect {
    p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::BLACK.with_alpha(110));
    let m = crate::density::metrics();
    let d = dialog_rect(w, h, dw, dh);
    // Floating surface: this one earns a shadow.
    p.shadow(
        d,
        m.radius_xl,
        Point::new(0.0, 8.0),
        24.0,
        Color::BLACK.with_alpha(64),
    );
    p.rounded_rect(d, m.radius_xl, pal.paper);
    p.border(d, m.radius_xl, 1.0, pal.border_strong);
    let title_fit = text.fit(
        title,
        type_scale::HEADING,
        (d.width() - m.card_pad * 2.0 - m.space_md).max(0.0),
    );
    heading(
        text,
        p,
        &title_fit,
        d.x() + m.card_pad,
        d.y() + m.card_pad + text.scaled(13.5),
        pal,
    );
    let lines = text.wrap(body, 13.5, d.width() - m.card_pad * 2.0, 8);
    for (i, line) in lines.iter().enumerate() {
        text.draw(
            p,
            line,
            d.x() + m.card_pad,
            d.y()
                + m.card_pad
                + text.scaled(13.5)
                + m.space_lg
                + i as f32 * text.scaled(13.5) * 1.45,
            13.5,
            pal.muted,
        );
    }
    d
}

#[cfg(test)]
mod tests {
    use super::*;
    use render::Framebuffer;

    #[test]
    fn theme_parse_and_name_roundtrip() {
        for (s, k, name) in [
            ("light", ThemeKind::Light, "Light"),
            ("DARK", ThemeKind::Dark, "Dark"),
            ("Glass", ThemeKind::Glass, "Glass"),
        ] {
            assert_eq!(theme_from_str(s), Some(k));
            assert_eq!(theme_name(k), name);
        }
        assert_eq!(theme_from_str("sepia"), None);
    }

    #[test]
    fn retain_id_prefix_keeps_only_modal_hits() {
        let mut h = Hits::default();
        h.push(Rect::new(0.0, 0.0, 10.0, 10.0), "save");
        h.push_semantic(
            Rect::new(0.0, 20.0, 10.0, 10.0),
            "font-use",
            HitMeta::button("Use font"),
        );
        h.retain_id_prefix("font");
        assert_eq!(h.len(), 1);
        assert_eq!(h.entries().next().unwrap().1, "font-use");
    }

    #[test]
    fn fit_never_overflows_its_box() {
        // Density is process-global and scales text width: hold
        // the shared test lock at default density so a parallel
        // test's large preset cannot widen text mid-assertion
        // (Windows CI failure, 2026-12-16).
        let _guard = crate::density::TEST_DENSITY_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::density::set_current(crate::UiDensity::default());
        let text = Text::load();
        for max in [0.0, 1.0, 5.0, 12.0, 30.0, 64.0, 120.0] {
            let fitted = text.fit("A very long suite window title here", 14.0, max);
            assert!(
                text.width(&fitted, 14.0) <= max + 0.01,
                "fit overflow: {fitted:?} at max {max}"
            );
        }
        assert_eq!(text.fit("short", 14.0, 500.0), "short");
    }

    #[test]
    fn wrap_breaks_long_words_and_marks_truncation() {
        // Same density-global race as fit_never_overflows_its_box.
        let _guard = crate::density::TEST_DENSITY_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::density::set_current(crate::UiDensity::default());
        let text = Text::load();
        let lines = text.wrap(
            "/home/user/a/very/long/path/that/keeps/going/file.txt and more words here",
            13.0,
            90.0,
            8,
        );
        assert!(lines.len() > 1);
        for line in &lines {
            assert!(text.width(line, 13.0) <= 90.01, "wrap overflow: {line:?}");
        }
        let capped = text.wrap("one two three four five six seven eight", 13.0, 60.0, 2);
        assert_eq!(capped.len(), 2);
        assert!(
            capped[1].ends_with('…'),
            "dropped content unmarked: {capped:?}"
        );
    }

    #[test]
    fn palette_text_tokens_meet_wcag_aa() {
        // Every text ink on every surface it can sit on, all
        // themes. Glass surfaces composite over the gradient's
        // lightest stop (worst case for light text).
        for kind in [ThemeKind::Light, ThemeKind::Dark, ThemeKind::Glass] {
            let pal = palette(kind);
            let base = pal.bg_bottom.with_alpha(255);
            let surfaces = [
                ("bg", pal.bg.blend_over(base)),
                ("chrome", pal.chrome.blend_over(base)),
                ("sidebar", pal.sidebar.blend_over(base)),
                ("paper", pal.paper.blend_over(base)),
                ("card", pal.card.blend_over(pal.paper.blend_over(base))),
                ("hover", pal.hover.blend_over(base)),
                ("chip", pal.chip.blend_over(base)),
                ("accent_soft", pal.accent_soft.blend_over(base)),
                ("field", pal.field.blend_over(base)),
            ];
            for (ink_name, ink) in [
                ("ink", pal.ink),
                ("muted", pal.muted),
                ("faint", pal.faint),
                ("accent_ink", pal.accent_ink),
                ("info", pal.info),
                ("good", pal.good),
                ("warn", pal.warn),
                ("danger", pal.danger),
                ("on_chrome", pal.on_chrome),
                ("on_chrome_muted", pal.on_chrome_muted),
            ] {
                for (bg_name, bg) in surfaces {
                    // on_chrome only sits on chrome/sidebar.
                    if ink_name.starts_with("on_chrome")
                        && !matches!(bg_name, "chrome" | "sidebar" | "bg")
                    {
                        continue;
                    }
                    let ratio = ink.contrast_ratio(bg);
                    assert!(
                        ratio >= 4.5,
                        "{kind:?} {ink_name} on {bg_name} = {ratio:.2}:1 < 4.5"
                    );
                }
            }
            // Primary-action label on both accent fill steps.
            for fill in [pal.accent, pal.accent_top] {
                assert!(
                    pal.on_accent.contrast_ratio(fill) >= 4.5,
                    "{kind:?} on_accent on accent fill = {:.2}:1",
                    pal.on_accent.contrast_ratio(fill)
                );
            }
            // Light chrome is light, dark chrome is dark: the
            // old navy-in-Light palette is gone for good.
            match kind {
                ThemeKind::Light => assert!(pal.chrome.luminance() > 0.8),
                _ => assert!(pal.chrome.blend_over(base).luminance() < 0.2),
            }
        }
    }

    #[test]
    fn glass_content_surfaces_stay_opaque() {
        let pal = palette(ThemeKind::Glass);
        // Paper (reading material) is opaque; chrome is not.
        assert_eq!(pal.paper.a, 255);
        assert!(pal.chrome.a < 255);
        for kind in [ThemeKind::Light, ThemeKind::Dark] {
            assert_eq!(palette(kind).chrome.a, 255);
        }
    }

    #[test]
    fn hits_topmost_wins() {
        let mut hits = Hits::default();
        hits.push(Rect::new(0.0, 0.0, 100.0, 100.0), "under");
        hits.push(Rect::new(10.0, 10.0, 20.0, 20.0), "over");
        assert_eq!(hits.hit(Point::new(15.0, 15.0)), Some("over"));
        assert_eq!(hits.hit(Point::new(50.0, 50.0)), Some("under"));
        assert_eq!(hits.hit(Point::new(500.0, 500.0)), None);
        hits.clear();
        assert_eq!(hits.hit(Point::new(15.0, 15.0)), None);
    }

    #[test]
    fn hits_clip_from_intersects_scrolled_hits() {
        let mut hits = Hits::default();
        hits.push(Rect::new(0.0, 0.0, 50.0, 50.0), "chrome");
        let mark = hits.mark();
        hits.push(Rect::new(0.0, 80.0, 50.0, 50.0), "card-partly");
        hits.push(Rect::new(0.0, 300.0, 50.0, 50.0), "card-hidden");
        hits.clip_from(mark, Rect::new(0.0, 0.0, 100.0, 100.0));
        // Pre-mark hits untouched; partly visible card clipped
        // to the view; fully hidden card dropped.
        assert_eq!(hits.hit(Point::new(10.0, 10.0)), Some("chrome"));
        assert_eq!(hits.hit(Point::new(10.0, 90.0)), Some("card-partly"));
        assert_eq!(hits.hit(Point::new(10.0, 110.0)), None);
        assert_eq!(hits.hit(Point::new(10.0, 310.0)), None);
    }

    #[test]
    fn button_padding_increased_and_density_aware() {
        // Global density is process-wide: hold the shared test
        // lock so a parallel test cannot reset the preset
        // mid-assertion (Nix flake failure, round 8 CI).
        let _guard = crate::density::TEST_DENSITY_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::density::set_current(crate::UiDensity::default());
        let text = Text::load();
        let d = UiScaleSettings::default();
        let w = button_width(&text, "Save", 14.0, d);
        // 16px padding each side (was a 5px label clip).
        assert!((w - text.width("Save", 14.0) - 32.0).abs() < 0.01);
        let compact = UiScaleSettings::new(ui::Density::Compact, 100, 100);
        let spacious = UiScaleSettings::new(ui::Density::Spacious, 150, 100);
        assert!(button_width(&text, "Save", 14.0, compact) < w);
        assert!(button_width(&text, "Save", 14.0, spacious) > w);
        // Chip/tab geometry follows the global density sliders.
        let pal = palette(ThemeKind::Light);
        let mut fb = Framebuffer::new(640, 200);
        let mut p = Painter::new(&mut fb);
        let mut hits = Hits::default();
        crate::density::set_current(crate::UiDensity::preset("large").unwrap());
        let h = tab_strip(
            &text,
            &mut p,
            10.0,
            10.0,
            &["Files", "Settings"],
            0,
            &pal,
            Point::new(-1.0, -1.0),
            &mut hits,
        );
        assert!(h > 36.0, "large preset tab height {h}");
        // Font-independent: chip is label width plus 1.5x the
        // (large-preset) button padding. An absolute threshold
        // flakes with whichever font the sandbox provides.
        let chip_w = chip(&text, &mut p, "Ready", 10.0, 90.0, &pal);
        let pad = crate::density::metrics().button_pad_x;
        let label_w = text.width("Ready", type_scale::CAPTION);
        assert!(
            (chip_w - label_w - pad * 1.5).abs() < 0.01,
            "chip {chip_w} != label {label_w} + 1.5*{pad}"
        );
        assert!(pad > 16.0, "large preset padding {pad}");
        crate::density::set_current(crate::UiDensity::default());
    }

    #[test]
    fn dialog_rect_centers_and_clamps() {
        let d = dialog_rect(800.0, 600.0, 400.0, 200.0);
        assert_eq!(
            (d.x(), d.y(), d.width(), d.height()),
            (200.0, 200.0, 400.0, 200.0)
        );
        let d = dialog_rect(300.0, 200.0, 900.0, 900.0);
        assert!(d.x() >= 0.0 && d.y() >= 0.0 && d.width() <= 300.0 && d.height() <= 200.0);
    }

    #[test]
    fn chrome_renders_all_themes() {
        // Title bar, search bar, pills and dialog paint non-blank
        // output in Light, Dark and Glass.
        let text = Text::load();
        for kind in [ThemeKind::Light, ThemeKind::Dark, ThemeKind::Glass] {
            let pal = palette(kind);
            let mut fb = Framebuffer::new(640, 400);
            {
                let mut p = Painter::new(&mut fb);
                let mut hits = Hits::default();
                draw_background(&mut p, 640.0, 400.0, kind, &pal);
                draw_titlebar(
                    &text,
                    &mut p,
                    640.0,
                    "Crabby Test",
                    "suite-ui",
                    kind,
                    &pal,
                    &mut hits,
                );
                search_bar(
                    &text,
                    &mut p,
                    Rect::new(20.0, 80.0, 360.0, 42.0),
                    "",
                    "Search",
                    true,
                    &pal,
                    46.0,
                );
                let mut x = 20.0;
                for tone in [
                    PillTone::Neutral,
                    PillTone::Accent,
                    PillTone::Good,
                    PillTone::Warn,
                    PillTone::Danger,
                ] {
                    x += status_pill(&text, &mut p, "Status", x, 140.0, &pal, tone) + 8.0;
                }
                draw_dialog(
                    &text,
                    &mut p,
                    640.0,
                    400.0,
                    380.0,
                    190.0,
                    "Confirm",
                    "Dialog body stays opaque in every theme.",
                    &pal,
                );
                draw_statusbar(&text, &mut p, 640.0, 400.0, "Ready", "suite-ui", kind, &pal);
                assert!(hits.hit(Point::new(600.0, 27.0)).is_some());
            }
            let painted = fb.pixels().iter().filter(|&&px| px != 0).count();
            assert!(painted > 640 * 400 / 2, "{kind:?} painted {painted}");
            // Dialog centre is opaque paper, even in Glass.
            let centre = fb.pixels()[200 * 640 + 320];
            assert_eq!(centre >> 24, 0xff, "{kind:?} dialog centre alpha");
        }
    }
    #[test]
    fn palette_text_contrast_meets_aa() {
        for kind in [ThemeKind::Light, ThemeKind::Dark, ThemeKind::Glass] {
            let pal = palette(kind);
            // Reading text on opaque content surfaces.
            assert!(
                pal.ink.contrast_ratio(pal.paper) >= 4.5,
                "{kind:?} ink/paper {}",
                pal.ink.contrast_ratio(pal.paper)
            );
            assert!(
                pal.muted.contrast_ratio(pal.paper) >= 4.5,
                "{kind:?} muted/paper {}",
                pal.muted.contrast_ratio(pal.paper)
            );
            // Primary button + title bar text.
            assert!(
                pal.on_accent.contrast_ratio(pal.accent) >= 4.5,
                "{kind:?} on_accent/accent {}",
                pal.on_accent.contrast_ratio(pal.accent)
            );
            let chrome = pal.chrome.blend_over(pal.bg_bottom);
            assert!(
                pal.on_chrome.contrast_ratio(chrome) >= 4.5,
                "{kind:?} on_chrome/chrome {}",
                pal.on_chrome.contrast_ratio(chrome)
            );
            assert!(
                pal.on_chrome_muted.contrast_ratio(chrome) >= 4.5,
                "{kind:?} on_chrome_muted/chrome {}",
                pal.on_chrome_muted.contrast_ratio(chrome)
            );
            // Semantic inks readable on paper.
            for (name, c) in [
                ("good", pal.good),
                ("warn", pal.warn),
                ("danger", pal.danger),
                ("info", pal.info),
            ] {
                assert!(
                    c.contrast_ratio(pal.paper) >= 3.0,
                    "{kind:?} {name}/paper {}",
                    c.contrast_ratio(pal.paper)
                );
            }
        }
    }

    #[test]
    fn design_system_components_render_and_hit() {
        let text = Text::load();
        for kind in [ThemeKind::Light, ThemeKind::Dark, ThemeKind::Glass] {
            let pal = palette(kind);
            let mut fb = Framebuffer::new(640, 420);
            let mut hits = Hits::default();
            {
                let mut p = Painter::new(&mut fb);
                draw_background(&mut p, 640.0, 420.0, kind, &pal);
                card(
                    &mut p,
                    Rect::new(20.0, 20.0, 280.0, 120.0),
                    &pal,
                    kind == ThemeKind::Glass,
                );
                card_selected(
                    &mut p,
                    Rect::new(320.0, 20.0, 280.0, 120.0),
                    &pal,
                    kind == ThemeKind::Glass,
                );
                list_row(
                    &mut p,
                    Rect::new(20.0, 160.0, 280.0, 36.0),
                    &pal,
                    true,
                    false,
                );
                list_row(
                    &mut p,
                    Rect::new(20.0, 200.0, 280.0, 36.0),
                    &pal,
                    false,
                    true,
                );
                for (i, style) in [
                    Btn::Normal,
                    Btn::Accent,
                    Btn::Ghost,
                    Btn::Danger,
                    Btn::Selected,
                    Btn::Disabled,
                ]
                .iter()
                .enumerate()
                {
                    button_ex(
                        &text,
                        &mut p,
                        Rect::new(320.0, 160.0 + i as f32 * 40.0, 150.0, 32.0),
                        "Button",
                        *style,
                        &pal,
                        BtnState {
                            hover: i % 2 == 0,
                            pressed: i == 1,
                            focused: i == 2,
                        },
                        13.0,
                    );
                }
                draw_scrollbar(
                    &mut p,
                    Rect::new(612.0, 20.0, 8.0, 300.0),
                    &pal,
                    0.4,
                    0.5,
                    true,
                );
                draw_window_controls(&mut p, 640.0, 0.0, &pal, Point::new(630.0, 16.0), &mut hits);
            }
            assert_eq!(hits.hit(Point::new(630.0, 16.0)), Some("window:close"));
            assert_eq!(hits.hit(Point::new(530.0, 16.0)), Some("window:minimize"));
            let painted = fb.pixels().iter().filter(|&&px| px != 0).count();
            assert!(painted > 640 * 420 / 2, "{kind:?} painted {painted}");
        }
    }

    #[test]
    fn proof61_text_fit_wrap_reject_invalid_geometry() {
        let _guard = crate::density::TEST_DENSITY_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::density::set_current(crate::UiDensity::default());
        let text = Text::load();
        // NaN comparisons are all false, so every guard in
        // fit/wrap used to wave hostile geometry through and
        // return overflowing text as if it fitted.
        assert_eq!(text.fit("hello world", 14.0, f32::NAN), "");
        assert_eq!(text.fit("hello world", f32::NAN, 100.0), "");
        assert_eq!(text.fit("hello world", -14.0, 100.0), "");
        assert_eq!(text.width("hello", f32::NAN), 0.0);
        assert_eq!(text.scaled(f32::INFINITY), 0.0);
        assert!(text.wrap("hello world", 13.0, f32::NAN, 4).is_empty());
        assert!(text.wrap("hello world", 13.0, -10.0, 4).is_empty());
        assert!(text.wrap("hello world", f32::NAN, 100.0, 4).is_empty());
    }

    #[test]
    fn proof61_hits_fail_closed_on_hostile_registry_state() {
        // Non-finite rects are never legitimate controls: an
        // infinite rect hits everywhere and poisons AT bounds.
        let mut h = Hits::default();
        h.push(Rect::new(0.0, 0.0, f32::INFINITY, 40.0), "everywhere");
        h.push(Rect::new(f32::NAN, 0.0, 40.0, 40.0), "nowhere");
        assert_eq!(h.len(), 0);
        assert_eq!(h.hit(Point::new(10.0, 10.0)), None);
        // A stale mark from a previous frame (past the current
        // registry) must clip everything, not nothing: the
        // unclipped card below the view stays clickable
        // otherwise.
        let mut h = Hits::default();
        h.push(Rect::new(0.0, 300.0, 50.0, 50.0), "card-hidden");
        h.clip_from(999, Rect::new(0.0, 0.0, 100.0, 100.0));
        assert_eq!(h.len(), 0);
        // An empty modal prefix is a caller bug; fail closed
        // (no controls) rather than exposing the covered app.
        let mut h = Hits::default();
        h.push(Rect::new(0.0, 0.0, 10.0, 10.0), "save");
        h.retain_id_prefix("");
        assert_eq!(h.len(), 0);
    }

    #[test]
    fn proof61_dialog_rect_stays_inside_hostile_windows() {
        // The 120px floor used to push the dialog offscreen in
        // windows narrower than the floor plus margins.
        let d = dialog_rect(100.0, 80.0, 400.0, 400.0);
        assert!(d.x() >= 0.0 && d.y() >= 0.0, "{d:?}");
        assert!(d.right() <= 100.0 && d.bottom() <= 80.0, "{d:?}");
        assert!(d.width() > 0.0 && d.height() > 0.0, "{d:?}");
        for d in [
            dialog_rect(800.0, 600.0, -50.0, -50.0),
            dialog_rect(f32::NAN, f32::NAN, f32::NAN, f32::NAN),
            dialog_rect(-100.0, -100.0, 400.0, 400.0),
        ] {
            assert!(
                d.x().is_finite()
                    && d.y().is_finite()
                    && d.width().is_finite()
                    && d.height().is_finite()
                    && d.width() >= 0.0
                    && d.height() >= 0.0,
                "{d:?}"
            );
        }
    }

    #[test]
    fn proof61_scrollbar_thumb_stays_in_track() {
        let pal = palette(ThemeKind::Light);
        // Track shorter than the 28px minimum thumb: the thumb
        // used to paint above (and below) its track.
        let mut fb = Framebuffer::new(80, 80);
        {
            let mut p = Painter::new(&mut fb);
            draw_scrollbar(
                &mut p,
                Rect::new(10.0, 10.0, 8.0, 20.0),
                &pal,
                0.5,
                1.0,
                true,
            );
        }
        for y in 0..80usize {
            if !(10..30).contains(&y) {
                assert!(
                    fb.pixels()[y * 80..y * 80 + 80].iter().all(|&px| px == 0),
                    "scrollbar painted outside track at row {y}"
                );
            }
        }
        // Unknown visible fraction draws nothing, not a track
        // with a NaN thumb.
        let mut fb = Framebuffer::new(80, 80);
        {
            let mut p = Painter::new(&mut fb);
            draw_scrollbar(
                &mut p,
                Rect::new(10.0, 10.0, 8.0, 60.0),
                &pal,
                f32::NAN,
                f32::NAN,
                true,
            );
        }
        assert!(fb.pixels().iter().all(|&px| px == 0));
    }

    #[test]
    fn proof74_hits_reject_degenerate_duplicate_and_spoofed_ids() {
        let mut h = Hits::default();
        // Zero/negative-area rects are not clickable or focusable
        // controls; they poison AT bounds and group unions.
        h.push(Rect::new(0.0, 0.0, 0.0, 40.0), "zero-w");
        h.push(Rect::new(0.0, 0.0, 40.0, -10.0), "neg-h");
        // Empty and control/format-char ids spoof or ambiguously
        // alias the action a click/Tab/Enter activates.
        h.push(Rect::new(0.0, 0.0, 40.0, 40.0), "");
        h.push(Rect::new(0.0, 0.0, 40.0, 40.0), "save\u{202e}");
        h.push(Rect::new(0.0, 0.0, 40.0, 40.0), "save\nnow");
        h.push(Rect::new(0.0, 0.0, 40.0, 40.0), "save\u{2066}");
        assert_eq!(h.len(), 0);
        // Duplicate ids: pointer topmost-wins vs focus-by-id
        // disagree about which control activates. First wins.
        h.push(Rect::new(0.0, 0.0, 40.0, 40.0), "save");
        h.push_semantic(
            Rect::new(100.0, 0.0, 40.0, 40.0),
            "save",
            HitMeta::button("Save copy"),
        );
        assert_eq!(h.len(), 1);
        assert_eq!(h.hit(Point::new(110.0, 10.0)), None);
        // The registry is per-frame UI, not an unbounded store.
        let mut big = Hits::default();
        for i in 0..20_000 {
            big.push(Rect::new(0.0, 0.0, 10.0, 10.0), format!("id:{i}"));
        }
        assert!(big.len() <= 16_384, "registry grew to {}", big.len());
    }

    #[test]
    fn proof74_hitmeta_sanitizes_spoofed_at_text() {
        let m = HitMeta::button("Delete\u{2066}all\u{2028}now\u{00ad}")
            .group("\u{202e}")
            .shortcut("Ctrl+\u{0}F")
            .access_key('\u{202e}')
            .level(Some(u32::MAX));
        assert!(
            !m.label
                .chars()
                .any(|c| c.is_control() || c == '\u{2066}' || c == '\u{00ad}'),
            "{:?}",
            m.label
        );
        assert_eq!(m.group, None);
        assert_eq!(m.shortcut.as_deref(), Some("Ctrl+F"));
        assert_eq!(m.access_key, None);
        assert_eq!(m.level, Some(64));
        assert_eq!(HitMeta::button("x").access_key(' ').access_key, None);
        assert_eq!(HitMeta::button("x").access_key('n').access_key, Some('n'));
        // Public fields can be tampered after construction;
        // push_semantic is the gate AT actually reads through.
        let mut h = Hits::default();
        let mut meta = HitMeta::button("ok");
        meta.label = "Pay\u{2067}now".into();
        meta.group = Some("Grp\u{202e}".into());
        h.push_semantic(Rect::new(0.0, 0.0, 40.0, 40.0), "pay", meta);
        let (_, _, m) = h.entries().next().unwrap();
        assert!(!m.label.contains('\u{2067}'), "{:?}", m.label);
        assert!(!m.group.as_deref().unwrap().contains('\u{202e}'));
        // Accessible names are bounded, not a memory sink.
        let long = HitMeta::button("x".repeat(100_000));
        assert!(long.label.chars().count() <= 512);
    }

    #[test]
    fn proof74_text_geometry_is_bounded() {
        let _guard = crate::density::TEST_DENSITY_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::density::set_current(crate::UiDensity::default());
        let text = Text::load();
        // Finite-but-astronomical sizes overflowed width/scaled
        // to inf and rasterized gigantic glyph bitmaps.
        assert_eq!(text.width("hi", 1.0e30), 0.0);
        assert_eq!(text.scaled(1.0e30), 0.0);
        assert_eq!(text.fit("hello", 1.0e30, 100.0), "");
        // An infinite box is not a fit verdict.
        assert_eq!(text.fit("hello", 14.0, f32::INFINITY), "");
        assert!(text.wrap("hello world", 13.0, f32::INFINITY, 4).is_empty());
        // max_lines is caller input, not an allocation licence.
        let many = "word ".repeat(5_000);
        let lines = text.wrap(&many, 13.0, 60.0, usize::MAX);
        assert!(lines.len() <= 1024, "wrap produced {} lines", lines.len());
    }
}

#[cfg(test)]
mod proof94_tests {
    use super::*;
    #[test]
    fn proof94_extended_format_set_sanitized() {
        for c in [
            '\u{034f}',
            '\u{115f}',
            '\u{1160}',
            '\u{17b4}',
            '\u{180b}',
            '\u{180f}',
            '\u{2800}',
            '\u{3164}',
            '\u{fe0f}',
            '\u{ffa0}',
            '\u{fffc}',
            '\u{1bca0}',
            '\u{1d173}',
            '\u{e0000}',
            '\u{e0100}',
        ] {
            assert!(is_spoof_char(c), "{c:?}");
            assert!(
                !sanitize_at_text(&format!("Pay{c}now")).contains(c),
                "{c:?}"
            );
        }
        let mut h = Hits::default();
        h.push(Rect::new(0.0, 0.0, 40.0, 40.0), "save\u{180b}");
        h.push(Rect::new(0.0, 0.0, 40.0, 40.0), "save\u{e0100}");
        assert_eq!(h.len(), 0);
    }
}

#[cfg(test)]
mod proof106_tests {
    use super::*;
    #[test]
    fn proof106_canonical_parity_extra_format_set() {
        // Parity with agent-types/agent-host/office canonical set:
        // Egyptian format controls, unassigned specials and plane
        // noncharacters render as nothing/replacement and must not
        // split identity/display judgement.
        for c in [
            '\u{13430}',
            '\u{1343f}',
            '\u{fdd0}',
            '\u{fdef}',
            '\u{fff0}',
            '\u{fff8}',
            '\u{fffe}',
            '\u{ffff}',
            '\u{1fffe}',
            '\u{10ffff}',
        ] {
            assert!(is_spoof_char(c), "{c:?} must be format-spoof");
        }
        assert!(!(is_spoof_char('a')));
    }
}
