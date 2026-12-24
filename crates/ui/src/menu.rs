//! Context menu widget: grouped entries with icons, logic + rendering.
//!
//! Entries are items, group headers, or separators. Construction
//! normalizes the list (no leading/trailing/duplicate separators, no
//! header without items under it), so callers can assemble groups
//! conditionally without producing stray rules. Menus taller than the
//! viewport scroll: the highlight is kept visible, the wheel steps by
//! entry, and chevrons mark hidden entries above/below.
//!
//! The highlight cross-fades between rows (see
//! [`crate::animation::HoverFade`]); with reduced motion it snaps.
//!
//! The menu does not own fonts. Text is measured/drawn through the
//! [`TextDraw`] callback trait, implemented by the app with the text engine.

use crate::animation::HoverFade;
use crate::theme::Theme;
use foundation::{Color, Point, Rect};
use render::Painter;

/// Text measurement/drawing supplied by the host (app + text engine).
pub trait TextDraw {
    fn measure(&self, text: &str, size: f32) -> f32;
    /// Draw `text` with its baseline at (`x`, `y_baseline`).
    fn draw(
        &self,
        painter: &mut Painter,
        text: &str,
        x: f32,
        y_baseline: f32,
        size: f32,
        color: Color,
    );
}

/// Small stroked glyph shown in a menu item's icon column. Drawn by
/// the menu itself with painter primitives (no icon font, no emoji),
/// in the same visual language as the app chrome.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MenuIcon {
    Open,
    QuickLook,
    Copy,
    Cut,
    Paste,
    CopyPath,
    Rename,
    BatchRename,
    Trash,
    Share,
    Tag,
    Pin,
    Compare,
    Organize,
    Shelf,
    Archive,
    Extract,
    Properties,
    Refresh,
    Settings,
    NewFolder,
    Eye,
    List,
    Grid,
    Columns,
    Gallery,
    Terminal,
    Search,
    Speed,
    Folder,
    Duplicates,
    Treemap,
    Migration,
    Up,
    Close,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MenuItem {
    pub id: &'static str,
    pub label: String,
    pub shortcut: Option<String>,
    pub enabled: bool,
    pub checked: bool,
    pub icon: Option<MenuIcon>,
    /// Destructive action (e.g. Move to Trash): label + icon in the
    /// theme's danger colour.
    pub danger: bool,
}

fn clean_menu_text(s: String, max_chars: usize) -> String {
    s.chars()
        .filter(|c| !c.is_control() && !crate::accessibility::is_format_char(*c))
        .take(max_chars)
        .collect()
}

impl MenuItem {
    pub fn new(id: &'static str, label: impl Into<String>) -> Self {
        Self {
            id,
            label: clean_menu_text(label.into(), 256),
            shortcut: None,
            enabled: true,
            checked: false,
            icon: None,
            danger: false,
        }
    }
    pub fn shortcut(mut self, s: impl Into<String>) -> Self {
        // An empty shortcut string means "none" so callers can pass
        // table-driven values without branching.
        let s = clean_menu_text(s.into(), 64);
        self.shortcut = if s.is_empty() { None } else { Some(s) };
        self
    }
    pub fn disabled(mut self) -> Self {
        self.enabled = false;
        self
    }
    pub fn checked(mut self, v: bool) -> Self {
        self.checked = v;
        self
    }
    pub fn icon(mut self, icon: MenuIcon) -> Self {
        self.icon = Some(icon);
        self
    }
    pub fn danger(mut self) -> Self {
        self.danger = true;
        self
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MenuEntry {
    Item(MenuItem),
    /// Group heading (small caps, muted). Not selectable.
    Header(String),
    Separator,
}

impl MenuEntry {
    pub fn header(label: impl Into<String>) -> Self {
        MenuEntry::Header(clean_menu_text(label.into(), 128))
    }
    fn height(&self) -> f32 {
        match self {
            MenuEntry::Item(_) => ITEM_HEIGHT,
            MenuEntry::Header(_) => HEADER_HEIGHT,
            MenuEntry::Separator => SEPARATOR_HEIGHT,
        }
    }
    fn is_item(&self) -> bool {
        matches!(self, MenuEntry::Item(_))
    }
}

/// Drop separators/headers that would render as stray chrome:
/// leading, trailing, or duplicated separators, and headers with no
/// item before the next header/separator/end. A header directly
/// after a separator makes the separator redundant, so it goes too.
fn normalize(entries: Vec<MenuEntry>) -> Vec<MenuEntry> {
    let mut out: Vec<MenuEntry> = Vec::with_capacity(entries.len());
    for (i, entry) in entries.iter().enumerate() {
        match entry {
            MenuEntry::Separator => {
                let next_is_item = entries[i + 1..]
                    .iter()
                    .find(|e| !matches!(e, MenuEntry::Separator))
                    .is_some_and(|e| e.is_item());
                if next_is_item && matches!(out.last(), Some(MenuEntry::Item(_))) {
                    out.push(MenuEntry::Separator);
                }
            }
            MenuEntry::Header(label) => {
                let has_items = entries[i + 1..]
                    .iter()
                    .take_while(|e| e.is_item())
                    .next()
                    .is_some();
                if has_items {
                    if matches!(out.last(), Some(MenuEntry::Separator)) {
                        out.pop();
                    }
                    out.push(MenuEntry::Header(label.clone()));
                }
            }
            MenuEntry::Item(_) => out.push(entry.clone()),
        }
    }
    while matches!(
        out.last(),
        Some(MenuEntry::Separator | MenuEntry::Header(_))
    ) {
        out.pop();
    }
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MenuKey {
    Up,
    Down,
    Home,
    End,
    PageUp,
    PageDown,
    Enter,
    Space,
    Escape,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MenuOutcome {
    None,
    Dismissed,
    Activated(&'static str),
}

pub const ITEM_HEIGHT: f32 = 32.0;
pub const HEADER_HEIGHT: f32 = 24.0;
pub const SEPARATOR_HEIGHT: f32 = 9.0;
pub const MENU_PADDING: f32 = 4.0;
pub const MENU_MIN_WIDTH: f32 = 248.0;
/// Icon column: glyph box plus the label inset that clears it.
const ICON_X: f32 = 12.0;
const ICON_SIZE: f32 = 18.0;
const LABEL_X: f32 = 42.0;

#[derive(Clone, Debug)]
pub struct ContextMenu {
    entries: Vec<MenuEntry>,
    highlighted: Option<usize>,
    /// Row the highlight is fading away from, with its fade value.
    fading_from: Option<usize>,
    highlight_fade: HoverFade,
    reduced_motion: bool,
    position: Point,
    width: f32,
    /// Visible height cap from the viewport (content may be taller).
    max_height: f32,
    /// Content-space scroll offset; always aligned to an entry top
    /// so rows are never half-drawn.
    scroll: f32,
    /// Type-ahead buffer + last keystroke (host logical ms).
    type_ahead: String,
    type_ahead_at_ms: u64,
}

impl ContextMenu {
    pub fn new(entries: Vec<MenuEntry>) -> Self {
        // Bounded menu: entries come from app/plugin tables; an
        // unbounded menu is a layout/paint DoS.
        const MAX_MENU_ENTRIES: usize = 512;
        let mut entries = entries;
        entries.truncate(MAX_MENU_ENTRIES);
        // Re-sanitise regardless of construction path: MenuEntry::
        // Header and MenuItem's pub fields bypass the cleaning
        // constructors, and duplicate/empty ids would make
        // activation ambiguous (first wins, as in Dialog).
        let mut seen_ids = std::collections::HashSet::new();
        let entries: Vec<MenuEntry> = entries
            .into_iter()
            .filter_map(|e| match e {
                MenuEntry::Header(h) => {
                    let h = clean_menu_text(h, 128);
                    if h.trim().is_empty() {
                        None
                    } else {
                        Some(MenuEntry::Header(h))
                    }
                }
                MenuEntry::Item(mut item) => {
                    if item.id.is_empty() || !seen_ids.insert(item.id) {
                        return None;
                    }
                    item.label = clean_menu_text(item.label, 256);
                    if item.label.trim().is_empty() {
                        item.label = item.id.to_string();
                    }
                    item.shortcut = item
                        .shortcut
                        .map(|s| clean_menu_text(s, 64))
                        .filter(|s| !s.is_empty());
                    Some(MenuEntry::Item(item))
                }
                MenuEntry::Separator => Some(MenuEntry::Separator),
            })
            .collect();
        let entries = normalize(entries);
        let highlighted = entries
            .iter()
            .position(|e| matches!(e, MenuEntry::Item(i) if i.enabled));
        let mut highlight_fade = HoverFade::new();
        highlight_fade.set_hovered(true, true);
        Self {
            entries,
            highlighted,
            fading_from: None,
            highlight_fade,
            reduced_motion: false,
            position: Point::new(0.0, 0.0),
            width: MENU_MIN_WIDTH,
            max_height: f32::INFINITY,
            scroll: 0.0,
            type_ahead: String::new(),
            type_ahead_at_ms: 0,
        }
    }

    pub fn highlighted_item(&self) -> Option<&MenuItem> {
        match self.entries.get(self.highlighted?) {
            Some(MenuEntry::Item(item)) => Some(item),
            _ => None,
        }
    }

    /// Highlight by stable id (AT / automation path). False when
    /// missing or disabled.
    pub fn highlight_id(&mut self, id: &str) -> bool {
        let pos = self
            .entries
            .iter()
            .position(|e| matches!(e, MenuEntry::Item(i) if i.id == id && i.enabled));
        match pos {
            Some(i) => {
                self.set_highlight(Some(i));
                true
            }
            None => false,
        }
    }

    /// Type-ahead (keyboard): printable characters accumulate
    /// for 800 ms and jump to the next enabled item whose label
    /// starts with the buffer (wrapping). Repeating one letter
    /// cycles through items starting with it, matching native
    /// menus. Returns true when an item matched (the highlight
    /// may already be on it while the buffer keeps refining).
    pub fn handle_char(&mut self, ch: char, now_ms: u64) -> bool {
        if ch.is_control() || crate::accessibility::is_format_char(ch) {
            return false;
        }
        if now_ms.saturating_sub(self.type_ahead_at_ms) > 800 {
            self.type_ahead.clear();
        }
        self.type_ahead_at_ms = now_ms;
        // Same-letter cycling: "ccc" means next c-item, not a
        // literal "ccc" prefix search.
        let repeated = !self.type_ahead.is_empty()
            && self.type_ahead.chars().all(|c| c.eq_ignore_ascii_case(&ch));
        if repeated {
            self.type_ahead.clear();
        }
        if self.type_ahead.chars().count() < 32 {
            self.type_ahead.push(ch);
        }
        let needle = self.type_ahead.to_lowercase();
        let n = self.entries.len();
        if n == 0 {
            return false;
        }
        let start = self.highlighted.map(|h| h + 1).unwrap_or(0);
        for step in 0..n {
            let i = (start + step) % n;
            if let MenuEntry::Item(item) = &self.entries[i] {
                if item.enabled && item.label.to_lowercase().starts_with(&needle) {
                    self.set_highlight(Some(i));
                    return true;
                }
            }
        }
        false
    }

    pub fn entries(&self) -> &[MenuEntry] {
        &self.entries
    }
    pub fn highlighted(&self) -> Option<usize> {
        self.highlighted
    }
    pub fn position(&self) -> Point {
        self.position
    }
    pub fn set_reduced_motion(&mut self, reduced: bool) {
        self.reduced_motion = reduced;
        if reduced {
            self.highlight_fade.tick(0.0, true);
            self.fading_from = None;
        }
    }
    /// Advance the highlight cross-fade; true while still animating
    /// (host keeps redrawing).
    pub fn tick(&mut self, dt: f32) -> bool {
        self.highlight_fade.tick(dt, self.reduced_motion);
        if self.highlight_fade.settled() {
            self.fading_from = None;
            false
        } else {
            true
        }
    }
    pub fn animating(&self) -> bool {
        !self.highlight_fade.settled()
    }

    fn content_height(&self) -> f32 {
        MENU_PADDING * 2.0 + self.entries.iter().map(|e| e.height()).sum::<f32>()
    }

    pub fn height(&self) -> f32 {
        self.content_height().min(self.max_height)
    }

    fn scrollable(&self) -> bool {
        self.content_height() > self.height() + 0.5
    }

    /// Size the menu to its content and clamp it inside `viewport`.
    /// Content taller than the viewport scrolls instead of clipping.
    pub fn open_at(&mut self, at: Point, viewport: Rect, text: &dyn TextDraw, font_size: f32) {
        // Sanitise host inputs: a NaN measure/viewport/font must
        // not poison menu geometry for the whole session.
        let font_size = if font_size.is_finite() {
            font_size.clamp(8.0, 64.0)
        } else {
            14.0
        };
        let viewport = Rect::new(
            if viewport.x().is_finite() {
                viewport.x()
            } else {
                0.0
            },
            if viewport.y().is_finite() {
                viewport.y()
            } else {
                0.0
            },
            if viewport.width().is_finite() {
                viewport.width().clamp(0.0, 100_000.0)
            } else {
                800.0
            },
            if viewport.height().is_finite() {
                viewport.height().clamp(0.0, 100_000.0)
            } else {
                600.0
            },
        );
        let at = Point::new(
            if at.x.is_finite() { at.x } else { viewport.x() },
            if at.y.is_finite() { at.y } else { viewport.y() },
        );
        let measure = |s: &str, size: f32| {
            let m = text.measure(s, size);
            if m.is_finite() {
                m.clamp(0.0, 100_000.0)
            } else {
                0.0
            }
        };
        let mut w = MENU_MIN_WIDTH;
        for e in &self.entries {
            match e {
                MenuEntry::Item(i) => {
                    let mut need = LABEL_X + 16.0 + measure(&i.label, font_size);
                    if let Some(s) = &i.shortcut {
                        need += 28.0 + measure(s, font_size);
                    }
                    w = w.max(need);
                }
                MenuEntry::Header(label) => {
                    w = w.max(LABEL_X + 16.0 + measure(label, font_size - 2.5));
                }
                MenuEntry::Separator => {}
            }
        }
        self.width = w.min((viewport.width() - 16.0).max(160.0));
        self.max_height = (viewport.height() - 16.0).max(ITEM_HEIGHT * 3.0);
        self.type_ahead.clear();
        let h = self.height();
        let x =
            at.x.min(viewport.right() - self.width - 8.0)
                .max(viewport.left() + 8.0);
        let y =
            at.y.min(viewport.bottom() - h - 8.0)
                .max(viewport.top() + 8.0);
        self.position = Point::new(x, y);
        self.scroll = 0.0;
        self.ensure_highlight_visible();
    }

    pub fn bounds(&self) -> Rect {
        Rect::new(self.position.x, self.position.y, self.width, self.height())
    }

    /// Content-space top of entry `index`.
    fn entry_top(&self, index: usize) -> f32 {
        MENU_PADDING
            + self.entries[..index.min(self.entries.len())]
                .iter()
                .map(|e| e.height())
                .sum::<f32>()
    }

    /// Screen rect of an entry (may lie outside the visible bounds
    /// when scrolled away).
    pub fn item_rect(&self, index: usize) -> Option<Rect> {
        let entry = self.entries.get(index)?;
        Some(Rect::new(
            self.position.x + MENU_PADDING,
            self.position.y + self.entry_top(index) - self.scroll,
            self.width - MENU_PADDING * 2.0,
            entry.height(),
        ))
    }

    fn max_scroll(&self) -> f32 {
        (self.content_height() - self.height()).max(0.0)
    }

    /// Snap a scroll offset down to an entry top, clamped to the
    /// scroll range. The very bottom is exact (not snapped) so the
    /// last entry can sit flush with the bottom padding; the
    /// partially-scrolled top row is skipped by render.
    fn snap_scroll(&self, want: f32) -> f32 {
        let want = want.clamp(0.0, self.max_scroll());
        if want <= 0.0 {
            return 0.0;
        }
        if want >= self.max_scroll() - 0.5 {
            return self.max_scroll();
        }
        let mut best = 0.0;
        for i in 0..self.entries.len() {
            let top = self.entry_top(i) - MENU_PADDING;
            if top <= want + 0.5 {
                best = top;
            }
        }
        best
    }

    fn ensure_highlight_visible(&mut self) {
        let Some(i) = self.highlighted else { return };
        if !self.scrollable() {
            self.scroll = 0.0;
            return;
        }
        let top = self.entry_top(i) - MENU_PADDING;
        let bottom = top + self.entries[i].height() + MENU_PADDING * 2.0;
        let view_h = self.height();
        if top < self.scroll {
            self.scroll = self.snap_scroll(top);
        } else if bottom - self.scroll > view_h {
            self.scroll = self.snap_scroll(bottom - view_h);
            if bottom - self.scroll > view_h {
                // Snapping down hid the row's bottom; use the exact
                // offset (top row partially scrolled, skipped).
                self.scroll = (bottom - view_h).min(self.max_scroll());
            }
        }
    }

    /// Wheel over the menu: step by entries. Returns true if the
    /// scroll offset changed. `delta_y > 0` scrolls down (matching
    /// the app's wheel convention).
    pub fn mouse_wheel(&mut self, delta_y: f32) -> bool {
        if !self.scrollable() || !delta_y.is_finite() || delta_y == 0.0 {
            return false;
        }
        let step = ITEM_HEIGHT * delta_y.signum();
        let next = self.snap_scroll(self.scroll + step);
        // snap_scroll rounds down to an entry top; when stepping
        // down that can stick, so advance one entry explicitly.
        let next = if delta_y > 0.0 && next <= self.scroll + 0.5 {
            let mut candidate = self.max_scroll();
            for i in 0..self.entries.len() {
                let top = self.entry_top(i) - MENU_PADDING;
                if top > self.scroll + 0.5 {
                    candidate = top.min(self.max_scroll());
                    break;
                }
            }
            candidate
        } else {
            next
        };
        let changed = (next - self.scroll).abs() > 0.5;
        self.scroll = next;
        changed
    }

    fn selectable(&self, i: usize) -> bool {
        matches!(self.entries.get(i), Some(MenuEntry::Item(item)) if item.enabled)
    }

    fn set_highlight(&mut self, next: Option<usize>) {
        if next == self.highlighted {
            return;
        }
        self.fading_from = self.highlighted;
        self.highlighted = next;
        self.highlight_fade = HoverFade::new();
        self.highlight_fade.set_hovered(true, self.reduced_motion);
        if self.reduced_motion {
            self.fading_from = None;
        }
        self.ensure_highlight_visible();
    }

    fn step(&mut self, dir: isize) {
        if self.entries.is_empty() {
            return;
        }
        let n = self.entries.len() as isize;
        let mut i = self
            .highlighted
            .map(|h| h as isize)
            .unwrap_or(if dir > 0 { -1 } else { 0 });
        for _ in 0..n {
            i = (i + dir).rem_euclid(n);
            if self.selectable(i as usize) {
                self.set_highlight(Some(i as usize));
                return;
            }
        }
        self.set_highlight(None);
    }

    fn page_step(&mut self, dir: isize) {
        // Cap by entry count: before open_at, height() is
        // infinite and the uncapped loop effectively hung.
        let rows = ((self.height() / ITEM_HEIGHT).floor() as isize)
            .clamp(1, self.entries.len().max(1) as isize);
        for _ in 0..rows {
            self.step(dir);
        }
    }

    pub fn handle_key(&mut self, key: MenuKey) -> MenuOutcome {
        match key {
            MenuKey::Down => {
                self.step(1);
                MenuOutcome::None
            }
            MenuKey::Up => {
                self.step(-1);
                MenuOutcome::None
            }
            MenuKey::PageDown => {
                self.page_step(1);
                MenuOutcome::None
            }
            MenuKey::PageUp => {
                self.page_step(-1);
                MenuOutcome::None
            }
            MenuKey::Home => {
                let first = (0..self.entries.len()).find(|&i| self.selectable(i));
                self.set_highlight(first);
                MenuOutcome::None
            }
            MenuKey::End => {
                let last = (0..self.entries.len()).rev().find(|&i| self.selectable(i));
                self.set_highlight(last);
                MenuOutcome::None
            }
            MenuKey::Enter | MenuKey::Space => match self.highlighted {
                Some(i) if self.selectable(i) => match &self.entries[i] {
                    MenuEntry::Item(item) => MenuOutcome::Activated(item.id),
                    _ => MenuOutcome::None,
                },
                _ => MenuOutcome::None,
            },
            MenuKey::Escape => MenuOutcome::Dismissed,
        }
    }

    /// Hover sync. Returns true if highlight changed.
    pub fn mouse_move(&mut self, p: Point) -> bool {
        if !self.bounds().contains(p) {
            return false;
        }
        for i in 0..self.entries.len() {
            if self.selectable(i) {
                if let Some(r) = self.item_rect(i) {
                    if r.contains(p) && self.bounds().contains(r.center()) {
                        let changed = self.highlighted != Some(i);
                        if changed {
                            self.set_highlight(Some(i));
                        }
                        return changed;
                    }
                }
            }
        }
        false
    }

    /// Click: activate item, dismiss on outside click, ignore
    /// headers/separators/disabled.
    pub fn mouse_click(&mut self, p: Point) -> MenuOutcome {
        if !self.bounds().contains(p) {
            return MenuOutcome::Dismissed;
        }
        for i in 0..self.entries.len() {
            if let Some(r) = self.item_rect(i) {
                if r.contains(p) && self.bounds().contains(r.center()) {
                    return if self.selectable(i) {
                        match &self.entries[i] {
                            MenuEntry::Item(item) => MenuOutcome::Activated(item.id),
                            _ => MenuOutcome::None,
                        }
                    } else {
                        MenuOutcome::None
                    };
                }
            }
        }
        MenuOutcome::None
    }

    pub fn render(&self, painter: &mut Painter, theme: &Theme, text: &dyn TextDraw) {
        let b = self.bounds();
        let shadow = Color::from_argb_u32(0x3300_0000);
        painter.shadow(b, theme.radius_md, Point::new(0.0, 6.0), 20.0, shadow);
        painter.rounded_rect(b, theme.radius_md, theme.dialog_surface());
        painter.border(b, theme.radius_md, 1.0, theme.border);
        let size = theme.font_size;
        let fade = self.highlight_fade.value();
        painter.push_clip(b.inflate(-1.0));
        for (i, e) in self.entries.iter().enumerate() {
            let Some(r) = self.item_rect(i) else { continue };
            // Only fully-visible rows paint: text drawing is not
            // clipped by the painter, so a half-scrolled row would
            // leak glyphs outside the menu.
            if r.top() < b.top() + MENU_PADDING - 0.5
                || r.bottom() > b.bottom() - MENU_PADDING + 0.5
            {
                continue;
            }
            match e {
                MenuEntry::Separator => {
                    let y = r.center().y;
                    painter.line(
                        Point::new(r.left() + LABEL_X, y),
                        Point::new(r.right() - 12.0, y),
                        1.0,
                        theme.border,
                    );
                }
                MenuEntry::Header(label) => {
                    let label = label.to_uppercase();
                    text.draw(
                        painter,
                        &label,
                        r.left() + LABEL_X,
                        r.bottom() - 7.0,
                        (size - 2.5).max(10.0),
                        theme.text_faint,
                    );
                }
                MenuEntry::Item(item) => {
                    // Highlight cross-fade: incoming row fades in,
                    // outgoing row fades out underneath it.
                    if self.fading_from == Some(i) && item.enabled && fade < 1.0 {
                        painter.rounded_rect(
                            r,
                            theme.radius_sm,
                            theme.surface_selected.scale_alpha(1.0 - fade),
                        );
                    }
                    if self.highlighted == Some(i) && item.enabled {
                        painter.rounded_rect(
                            r,
                            theme.radius_sm,
                            theme.surface_selected.scale_alpha(fade.max(0.15)),
                        );
                    }
                    let color = if !item.enabled {
                        theme.text_muted.with_alpha(150)
                    } else if item.danger {
                        theme.danger
                    } else {
                        theme.text
                    };
                    let icon_color = if !item.enabled {
                        theme.text_muted.with_alpha(130)
                    } else if item.danger {
                        theme.danger
                    } else if item.checked {
                        theme.accent
                    } else {
                        theme.text_muted
                    };
                    if let Some(icon) = item.icon {
                        draw_menu_icon(
                            painter,
                            Rect::new(
                                r.left() + ICON_X,
                                r.center().y - ICON_SIZE / 2.0,
                                ICON_SIZE,
                                ICON_SIZE,
                            ),
                            icon,
                            icon_color,
                        );
                    }
                    if item.checked {
                        // Accent check badge overlapping the icon's
                        // lower-right corner (or the empty icon slot).
                        let cx = r.left() + ICON_X + ICON_SIZE - 2.0;
                        let cy = r.center().y + ICON_SIZE / 2.0 - 2.0;
                        painter.circle(Point::new(cx, cy), 6.0, theme.accent);
                        painter.line(
                            Point::new(cx - 3.0, cy),
                            Point::new(cx - 1.0, cy + 2.5),
                            1.6,
                            theme.accent_text,
                        );
                        painter.line(
                            Point::new(cx - 1.0, cy + 2.5),
                            Point::new(cx + 3.5, cy - 2.5),
                            1.6,
                            theme.accent_text,
                        );
                    }
                    let baseline = r.center().y + size * 0.36;
                    text.draw(
                        painter,
                        &item.label,
                        r.left() + LABEL_X,
                        baseline,
                        size,
                        color,
                    );
                    if let Some(s) = &item.shortcut {
                        let w = text.measure(s, size - 1.0);
                        text.draw(
                            painter,
                            s,
                            r.right() - 12.0 - w,
                            baseline,
                            size - 1.0,
                            if item.enabled {
                                theme.text_muted
                            } else {
                                theme.text_muted.with_alpha(150)
                            },
                        );
                    }
                }
            }
        }
        painter.pop_clip();
        // Scroll affordances: chevrons when entries hide above/below.
        if self.scrollable() {
            let cx = b.center().x;
            if self.scroll > 0.5 {
                chevron(
                    painter,
                    Point::new(cx, b.top() + 7.0),
                    true,
                    theme.text_muted,
                );
            }
            if self.scroll < self.max_scroll() - 0.5 {
                chevron(
                    painter,
                    Point::new(cx, b.bottom() - 7.0),
                    false,
                    theme.text_muted,
                );
            }
        }
    }
}

fn chevron(p: &mut Painter, c: Point, up: bool, color: Color) {
    let dy = if up { 3.0 } else { -3.0 };
    p.line(
        Point::new(c.x - 5.0, c.y + dy),
        Point::new(c.x, c.y - dy),
        1.8,
        color,
    );
    p.line(
        Point::new(c.x, c.y - dy),
        Point::new(c.x + 5.0, c.y + dy),
        1.8,
        color,
    );
}

/// Stroke-drawn menu glyphs, sized to `r` (square). Kept deliberately
/// simple: they read at 18px and match the app's chrome glyphs.
fn draw_menu_icon(p: &mut Painter, r: Rect, icon: MenuIcon, color: Color) {
    let c = r.center();
    let s = r.width().min(r.height());
    let w = (s * 0.09).clamp(1.3, 2.0);
    let pt = |x: f32, y: f32| Point::new(c.x + x * s, c.y + y * s);
    let line = |p: &mut Painter, a: (f32, f32), b: (f32, f32)| {
        p.line(pt(a.0, a.1), pt(b.0, b.1), w, color);
    };
    match icon {
        MenuIcon::Open | MenuIcon::Folder | MenuIcon::NewFolder => {
            // Folder outline with tab; Open/NewFolder add a mark.
            let body = Rect::new(c.x - s * 0.38, c.y - s * 0.26, s * 0.76, s * 0.56);
            p.border(body, 2.5, w, color);
            line(p, (-0.38, -0.26), (-0.12, -0.26));
            line(p, (-0.12, -0.26), (-0.04, -0.14));
            if icon == MenuIcon::NewFolder {
                line(p, (0.0, -0.02), (0.0, 0.20));
                line(p, (-0.11, 0.09), (0.11, 0.09));
            } else if icon == MenuIcon::Open {
                line(p, (-0.12, 0.14), (0.12, -0.06));
                line(p, (0.0, -0.06), (0.12, -0.06));
                line(p, (0.12, -0.06), (0.12, 0.06));
            }
        }
        MenuIcon::QuickLook | MenuIcon::Eye => {
            p.polygon(
                &[
                    pt(-0.40, 0.0),
                    pt(-0.16, -0.24),
                    pt(0.16, -0.24),
                    pt(0.40, 0.0),
                    pt(0.16, 0.24),
                    pt(-0.16, 0.24),
                ],
                color.with_alpha(45),
            );
            p.circle_border(c, s * 0.14, w, color);
            p.circle(c, s * 0.06, color);
        }
        MenuIcon::Copy | MenuIcon::Duplicates => {
            let back = Rect::new(c.x - s * 0.10, c.y - s * 0.36, s * 0.44, s * 0.56);
            let front = Rect::new(c.x - s * 0.34, c.y - s * 0.18, s * 0.44, s * 0.56);
            p.border(back, 2.5, w, color.with_alpha(160));
            p.rounded_rect(front, 2.5, color.with_alpha(40));
            p.border(front, 2.5, w, color);
        }
        MenuIcon::Cut => {
            p.circle_border(pt(-0.22, -0.22), s * 0.13, w, color);
            p.circle_border(pt(-0.22, 0.22), s * 0.13, w, color);
            line(p, (-0.12, -0.14), (0.36, 0.30));
            line(p, (-0.12, 0.14), (0.36, -0.30));
        }
        MenuIcon::Paste => {
            let body = Rect::new(c.x - s * 0.28, c.y - s * 0.34, s * 0.56, s * 0.70);
            p.border(body, 3.0, w, color);
            p.rounded_rect(
                Rect::new(c.x - s * 0.14, c.y - s * 0.42, s * 0.28, s * 0.16),
                2.0,
                color,
            );
            line(p, (-0.14, -0.02), (0.14, -0.02));
            line(p, (-0.14, 0.14), (0.14, 0.14));
        }
        MenuIcon::CopyPath => {
            // Chain link.
            p.circle_border(pt(-0.16, 0.10), s * 0.18, w, color);
            p.circle_border(pt(0.16, -0.10), s * 0.18, w, color);
            line(p, (-0.10, 0.04), (0.10, -0.04));
        }
        MenuIcon::Rename => {
            // Pencil diagonal.
            line(p, (-0.30, 0.32), (0.22, -0.20));
            line(p, (-0.18, 0.36), (0.34, -0.16));
            line(p, (0.22, -0.20), (0.34, -0.16));
            line(p, (-0.30, 0.32), (-0.36, 0.38));
            line(p, (-0.34, 0.40), (-0.04, 0.40));
        }
        MenuIcon::BatchRename => {
            for (i, y) in [-0.26, 0.0, 0.26].iter().enumerate() {
                line(p, (-0.36, *y), (0.02, *y));
                let x = 0.16 + i as f32 * 0.02;
                line(p, (x, *y - 0.08), (x + 0.16, *y));
                line(p, (x + 0.16, *y), (x, *y + 0.08));
            }
        }
        MenuIcon::Trash => {
            let body = Rect::new(c.x - s * 0.26, c.y - s * 0.18, s * 0.52, s * 0.54);
            p.border(body, 2.5, w, color);
            line(p, (-0.34, -0.26), (0.34, -0.26));
            line(p, (-0.10, -0.26), (-0.10, -0.38));
            line(p, (-0.10, -0.38), (0.10, -0.38));
            line(p, (0.10, -0.38), (0.10, -0.26));
            line(p, (-0.10, -0.04), (-0.10, 0.24));
            line(p, (0.10, -0.04), (0.10, 0.24));
        }
        MenuIcon::Share => {
            // Nodes + links (nearby sharing).
            line(p, (-0.24, 0.0), (0.20, -0.26));
            line(p, (-0.24, 0.0), (0.20, 0.26));
            p.circle(pt(-0.28, 0.0), s * 0.11, color);
            p.circle(pt(0.26, -0.28), s * 0.11, color);
            p.circle(pt(0.26, 0.28), s * 0.11, color);
        }
        MenuIcon::Tag => {
            p.polygon(
                &[
                    pt(-0.34, -0.10),
                    pt(-0.10, -0.34),
                    pt(0.34, -0.34),
                    pt(0.34, 0.10),
                    pt(-0.10, 0.34),
                ],
                color.with_alpha(55),
            );
            p.circle(pt(0.18, -0.18), s * 0.07, color);
        }
        MenuIcon::Pin => {
            line(p, (0.0, -0.38), (0.0, 0.10));
            p.polygon(
                &[
                    pt(-0.20, 0.10),
                    pt(0.20, 0.10),
                    pt(0.10, -0.16),
                    pt(-0.10, -0.16),
                ],
                color,
            );
            line(p, (0.0, 0.10), (0.0, 0.38));
        }
        MenuIcon::Compare => {
            let left = Rect::new(c.x - s * 0.38, c.y - s * 0.30, s * 0.32, s * 0.60);
            let right = Rect::new(c.x + s * 0.06, c.y - s * 0.30, s * 0.32, s * 0.60);
            p.border(left, 2.5, w, color);
            p.border(right, 2.5, w, color);
            line(p, (-0.28, -0.10), (-0.16, -0.10));
            line(p, (0.16, 0.08), (0.28, 0.08));
        }
        MenuIcon::Organize => {
            // Funnel into rows.
            p.polygon(
                &[
                    pt(-0.36, -0.32),
                    pt(0.36, -0.32),
                    pt(0.10, 0.02),
                    pt(-0.10, 0.02),
                ],
                color.with_alpha(70),
            );
            line(p, (0.0, 0.02), (0.0, 0.30));
            line(p, (-0.18, 0.38), (0.18, 0.38));
        }
        MenuIcon::Shelf => {
            line(p, (-0.38, 0.28), (0.38, 0.28));
            line(p, (-0.38, 0.28), (-0.38, 0.02));
            line(p, (0.38, 0.28), (0.38, 0.02));
            let a = Rect::new(c.x - s * 0.30, c.y - s * 0.22, s * 0.24, s * 0.42);
            let b = Rect::new(c.x + s * 0.02, c.y - s * 0.30, s * 0.24, s * 0.50);
            p.border(a, 2.0, w, color);
            p.border(b, 2.0, w, color);
        }
        MenuIcon::Archive | MenuIcon::Extract => {
            let body = Rect::new(c.x - s * 0.30, c.y - s * 0.36, s * 0.60, s * 0.72);
            p.border(body, 3.0, w, color);
            for i in 0..4 {
                let y = -0.24 + i as f32 * 0.16;
                let off = if i % 2 == 0 { -0.05 } else { 0.05 };
                p.rounded_rect(
                    Rect::new(c.x + (off - 0.05) * s, c.y + y * s, s * 0.10, s * 0.09),
                    1.0,
                    color,
                );
            }
            if icon == MenuIcon::Extract {
                line(p, (0.18, 0.16), (0.36, 0.34));
                line(p, (0.20, 0.34), (0.36, 0.34));
                line(p, (0.36, 0.18), (0.36, 0.34));
            }
        }
        MenuIcon::Properties => {
            p.circle_border(c, s * 0.34, w, color);
            p.circle(pt(0.0, -0.16), s * 0.06, color);
            line(p, (0.0, -0.02), (0.0, 0.22));
        }
        MenuIcon::Refresh => {
            let rad = s * 0.30;
            let mut prev: Option<Point> = None;
            for i in 0..=14 {
                let a = -1.1 + i as f32 / 14.0 * 5.0;
                let cur = Point::new(c.x + rad * a.cos(), c.y + rad * a.sin());
                if let Some(pr) = prev {
                    p.line(pr, cur, w, color);
                }
                prev = Some(cur);
            }
            let tip = Point::new(c.x + rad * (-1.1f32).cos(), c.y + rad * (-1.1f32).sin());
            p.polygon(
                &[
                    Point::new(tip.x + s * 0.20, tip.y - s * 0.02),
                    Point::new(tip.x - s * 0.04, tip.y - s * 0.20),
                    Point::new(tip.x - s * 0.02, tip.y + s * 0.12),
                ],
                color,
            );
        }
        MenuIcon::Settings => {
            for i in 0..8 {
                let a = i as f32 * std::f32::consts::FRAC_PI_4;
                p.line(
                    Point::new(c.x + s * 0.24 * a.cos(), c.y + s * 0.24 * a.sin()),
                    Point::new(c.x + s * 0.38 * a.cos(), c.y + s * 0.38 * a.sin()),
                    w * 1.4,
                    color,
                );
            }
            p.circle_border(c, s * 0.24, w, color);
            p.circle(c, s * 0.08, color);
        }
        MenuIcon::List => {
            for y in [-0.24, 0.0, 0.24] {
                p.circle(pt(-0.30, y), s * 0.05, color);
                line(p, (-0.16, y), (0.34, y));
            }
        }
        MenuIcon::Grid => {
            for dx in [-0.34, 0.06] {
                for dy in [-0.34, 0.06] {
                    p.rounded_rect(
                        Rect::new(c.x + s * dx, c.y + s * dy, s * 0.28, s * 0.28),
                        2.0,
                        color,
                    );
                }
            }
        }
        MenuIcon::Columns => {
            for i in 0..3 {
                let x = c.x - s * 0.38 + i as f32 * s * 0.28;
                p.border(
                    Rect::new(x, c.y - s * 0.32, s * 0.22, s * 0.64),
                    2.0,
                    w,
                    color,
                );
            }
        }
        MenuIcon::Gallery => {
            let body = Rect::new(c.x - s * 0.38, c.y - s * 0.30, s * 0.76, s * 0.60);
            p.border(body, 3.0, w, color);
            p.circle(pt(0.16, -0.12), s * 0.07, color);
            p.polygon(&[pt(-0.30, 0.22), pt(-0.06, -0.02), pt(0.12, 0.22)], color);
        }
        MenuIcon::Terminal => {
            let body = Rect::new(c.x - s * 0.40, c.y - s * 0.32, s * 0.80, s * 0.64);
            p.rounded_rect(body, 3.0, color.with_alpha(45));
            p.border(body, 3.0, w, color);
            line(p, (-0.22, -0.12), (-0.06, 0.0));
            line(p, (-0.06, 0.0), (-0.22, 0.12));
            line(p, (0.02, 0.14), (0.22, 0.14));
        }
        MenuIcon::Search => {
            p.circle_border(pt(-0.08, -0.08), s * 0.26, w, color);
            line(p, (0.10, 0.10), (0.34, 0.34));
        }
        MenuIcon::Speed => {
            // Gauge with needle.
            let rad = s * 0.34;
            let mut prev: Option<Point> = None;
            for i in 0..=16 {
                let a = std::f32::consts::PI * (0.85 + i as f32 / 16.0 * 1.3);
                let cur = Point::new(c.x + rad * a.cos(), c.y + s * 0.10 + rad * a.sin());
                if let Some(pr) = prev {
                    p.line(pr, cur, w, color);
                }
                prev = Some(cur);
            }
            line(p, (0.0, 0.10), (0.22, -0.16));
            p.circle(pt(0.0, 0.10), s * 0.07, color);
        }
        MenuIcon::Treemap => {
            let a = Rect::new(c.x - s * 0.38, c.y - s * 0.34, s * 0.44, s * 0.68);
            let b = Rect::new(c.x + s * 0.10, c.y - s * 0.34, s * 0.28, s * 0.32);
            let d = Rect::new(c.x + s * 0.10, c.y + s * 0.02, s * 0.28, s * 0.32);
            p.border(a, 2.0, w, color);
            p.rounded_rect(b, 2.0, color.with_alpha(90));
            p.border(d, 2.0, w, color);
        }
        MenuIcon::Migration => {
            line(p, (-0.36, 0.0), (0.24, 0.0));
            line(p, (0.08, -0.16), (0.26, 0.0));
            line(p, (0.08, 0.16), (0.26, 0.0));
            line(p, (0.36, -0.30), (0.36, 0.30));
        }
        MenuIcon::Up => {
            line(p, (-0.26, 0.14), (0.0, -0.18));
            line(p, (0.0, -0.18), (0.26, 0.14));
            line(p, (-0.30, 0.34), (0.30, 0.34));
        }
        MenuIcon::Close => {
            line(p, (-0.22, -0.22), (0.22, 0.22));
            line(p, (0.22, -0.22), (-0.22, 0.22));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use render::Framebuffer;

    struct FakeText;
    impl TextDraw for FakeText {
        fn measure(&self, t: &str, size: f32) -> f32 {
            t.chars().count() as f32 * size * 0.5
        }
        fn draw(&self, _p: &mut Painter, _t: &str, _x: f32, _y: f32, _s: f32, _c: Color) {}
    }

    fn menu() -> ContextMenu {
        ContextMenu::new(vec![
            MenuEntry::Item(MenuItem::new("open", "Open").icon(MenuIcon::Open)),
            MenuEntry::Separator,
            MenuEntry::Item(MenuItem::new("copy", "Copy Path").shortcut("Ctrl+Shift+C")),
            MenuEntry::Item(MenuItem::new("del", "Delete").disabled()),
            MenuEntry::Item(MenuItem::new("props", "Properties")),
        ])
    }

    #[test]
    fn keyboard_skips_separator_and_disabled_wraps() {
        let mut m = menu();
        assert_eq!(m.highlighted(), Some(0));
        m.handle_key(MenuKey::Down);
        assert_eq!(m.highlighted(), Some(2));
        m.handle_key(MenuKey::Down);
        assert_eq!(m.highlighted(), Some(4));
        m.handle_key(MenuKey::Down);
        assert_eq!(m.highlighted(), Some(0));
        m.handle_key(MenuKey::Up);
        assert_eq!(m.highlighted(), Some(4));
        m.handle_key(MenuKey::Home);
        assert_eq!(m.highlighted(), Some(0));
        m.handle_key(MenuKey::End);
        assert_eq!(m.highlighted(), Some(4));
        assert_eq!(
            m.handle_key(MenuKey::Enter),
            MenuOutcome::Activated("props")
        );
        assert_eq!(m.handle_key(MenuKey::Escape), MenuOutcome::Dismissed);
    }

    #[test]
    fn open_clamps_and_mouse() {
        let mut m = menu();
        m.open_at(
            Point::new(790.0, 590.0),
            Rect::new(0.0, 0.0, 800.0, 600.0),
            &FakeText,
            14.0,
        );
        assert!(m.bounds().right() <= 800.0 && m.bounds().bottom() <= 600.0);
        let r = m.item_rect(2).unwrap();
        assert!(m.mouse_move(r.center()));
        assert_eq!(m.highlighted(), Some(2));
        assert_eq!(m.mouse_click(r.center()), MenuOutcome::Activated("copy"));
        assert_eq!(m.mouse_click(Point::new(1.0, 1.0)), MenuOutcome::Dismissed);
        let d = m.item_rect(3).unwrap();
        assert_eq!(m.mouse_click(d.center()), MenuOutcome::None);
    }

    #[test]
    fn render_paints_surface() {
        let mut m = menu();
        m.open_at(
            Point::new(10.0, 10.0),
            Rect::new(0.0, 0.0, 800.0, 600.0),
            &FakeText,
            14.0,
        );
        let mut fb = Framebuffer::new(800, 600);
        let theme = Theme::light();
        {
            let mut p = Painter::new(&mut fb);
            p.clear(theme.background);
            m.render(&mut p, &theme, &FakeText);
        }
        // Highlighted row (right of the icon column) is selected.
        let r = m.item_rect(0).unwrap();
        assert_eq!(
            fb.get_pixel((r.right() - 20.0) as i32, r.center().y as i32),
            theme.surface_selected
        );
    }

    #[test]
    fn grouping_normalizes_stray_chrome() {
        let m = ContextMenu::new(vec![
            MenuEntry::Separator,
            MenuEntry::header("Empty group"),
            MenuEntry::Separator,
            MenuEntry::header("Clipboard"),
            MenuEntry::Item(MenuItem::new("copy", "Copy")),
            MenuEntry::Separator,
            MenuEntry::Separator,
            MenuEntry::header("View"),
            MenuEntry::Item(MenuItem::new("grid", "Grid")),
            MenuEntry::Separator,
            MenuEntry::header("Trailing"),
        ]);
        let kinds: Vec<&str> = m
            .entries()
            .iter()
            .map(|e| match e {
                MenuEntry::Item(i) => i.id,
                MenuEntry::Header(_) => "header",
                MenuEntry::Separator => "sep",
            })
            .collect();
        // Header replaces the separator before it; empty/trailing
        // groups and duplicate separators vanish.
        assert_eq!(kinds, ["header", "copy", "header", "grid"]);
    }

    #[test]
    fn headers_are_not_selectable() {
        let mut m = ContextMenu::new(vec![
            MenuEntry::header("Group"),
            MenuEntry::Item(MenuItem::new("a", "A")),
            MenuEntry::header("Other"),
            MenuEntry::Item(MenuItem::new("b", "B")),
        ]);
        m.open_at(
            Point::new(10.0, 10.0),
            Rect::new(0.0, 0.0, 800.0, 600.0),
            &FakeText,
            14.0,
        );
        assert_eq!(m.highlighted(), Some(1));
        m.handle_key(MenuKey::Down);
        assert_eq!(m.highlighted(), Some(3));
        let header = m.item_rect(0).unwrap();
        assert!(!m.mouse_move(header.center()));
        assert_eq!(m.mouse_click(header.center()), MenuOutcome::None);
        assert_eq!(m.highlighted(), Some(3));
    }

    #[test]
    fn tall_menu_scrolls_and_keeps_highlight_visible() {
        let entries: Vec<MenuEntry> = (0..30)
            .map(|i| {
                MenuEntry::Item(MenuItem::new(
                    Box::leak(format!("item-{i}").into_boxed_str()),
                    format!("Item {i}"),
                ))
            })
            .collect();
        let mut m = ContextMenu::new(entries);
        m.open_at(
            Point::new(10.0, 10.0),
            Rect::new(0.0, 0.0, 800.0, 400.0),
            &FakeText,
            14.0,
        );
        assert!(m.bounds().bottom() <= 400.0);
        assert!(m.scrollable());
        m.handle_key(MenuKey::End);
        let last = m.item_rect(29).unwrap();
        assert!(
            last.bottom() <= m.bounds().bottom() - MENU_PADDING + 0.5,
            "last row visible after End: {last:?} in {:?}",
            m.bounds()
        );
        m.handle_key(MenuKey::Home);
        let first = m.item_rect(0).unwrap();
        assert!(first.top() >= m.bounds().top());
        // Wheel steps down and back up.
        assert!(m.mouse_wheel(1.0));
        let scrolled_first = m.item_rect(0).unwrap();
        assert!(scrolled_first.top() < first.top());
        assert!(m.mouse_wheel(-1.0));
        assert_eq!(m.item_rect(0).unwrap().top(), first.top());
        // Page keys move by roughly a screenful.
        m.handle_key(MenuKey::PageDown);
        assert!(m.highlighted().unwrap() >= 5);
    }

    #[test]
    fn highlight_fades_unless_reduced_motion() {
        let mut m = menu();
        m.open_at(
            Point::new(10.0, 10.0),
            Rect::new(0.0, 0.0, 800.0, 600.0),
            &FakeText,
            14.0,
        );
        m.handle_key(MenuKey::Down);
        assert!(m.animating());
        assert!(m.tick(0.05));
        for _ in 0..30 {
            m.tick(1.0 / 60.0);
        }
        assert!(!m.animating());
        m.set_reduced_motion(true);
        m.handle_key(MenuKey::Down);
        assert!(!m.animating());
    }

    #[test]
    fn icons_and_checked_badge_paint() {
        let mut m = ContextMenu::new(vec![
            MenuEntry::Item(
                MenuItem::new("grid", "Grid")
                    .icon(MenuIcon::Grid)
                    .checked(true),
            ),
            MenuEntry::Item(
                MenuItem::new("trash", "Trash")
                    .icon(MenuIcon::Trash)
                    .danger(),
            ),
        ]);
        m.open_at(
            Point::new(10.0, 10.0),
            Rect::new(0.0, 0.0, 800.0, 600.0),
            &FakeText,
            14.0,
        );
        let mut fb = Framebuffer::new(800, 600);
        let theme = Theme::light();
        {
            let mut p = Painter::new(&mut fb);
            p.clear(theme.background);
            m.render(&mut p, &theme, &FakeText);
        }
        // Some non-surface pixels exist in the icon column of row 0.
        let r = m.item_rect(0).unwrap();
        let mut painted = 0;
        for y in r.top() as i32..r.bottom() as i32 {
            for x in (r.left() + 8.0) as i32..(r.left() + 36.0) as i32 {
                let px = fb.get_pixel(x, y);
                if px != theme.surface && px != theme.surface_selected {
                    painted += 1;
                }
            }
        }
        assert!(painted > 20, "icon column painted {painted} px");
    }
    #[test]
    fn type_ahead_jumps_cycles_and_expires() {
        let item = |id: &'static str, label: &str| MenuEntry::Item(MenuItem::new(id, label));
        let mut m = ContextMenu::new(vec![
            item("copy", "Copy"),
            item("cut", "Cut"),
            item("paste", "Paste"),
            item("rename", "Rename"),
        ]);
        assert!(m.handle_char('p', 0));
        assert_eq!(m.highlighted_item().unwrap().id, "paste");
        // Buffer accumulates within the window: "re" -> Rename.
        let mut m2 = ContextMenu::new(vec![
            item("copy", "Copy"),
            item("refresh", "Refresh"),
            item("rename", "Rename"),
        ]);
        assert!(m2.handle_char('r', 0));
        assert_eq!(m2.highlighted_item().unwrap().id, "refresh");
        assert!(m2.handle_char('e', 100));
        assert!(m2.handle_char('n', 200));
        assert_eq!(m2.highlighted_item().unwrap().id, "rename");
        // Same-letter cycling.
        let mut m3 = ContextMenu::new(vec![
            item("copy", "Copy"),
            item("cut", "Cut"),
            item("paste", "Paste"),
        ]);
        m3.handle_char('c', 0);
        let first = m3.highlighted_item().unwrap().id;
        m3.handle_char('c', 100);
        let second = m3.highlighted_item().unwrap().id;
        assert_ne!(first, second);
        // Expired buffer restarts.
        assert!(m3.handle_char('p', 5_000));
        assert_eq!(m3.highlighted_item().unwrap().id, "paste");
        // Disabled items are skipped; highlight_id honours that.
        let mut m4 = ContextMenu::new(vec![
            MenuEntry::Item(MenuItem::new("open", "Open").disabled()),
            item("options", "Options"),
        ]);
        let _ = m4.handle_char('o', 0);
        assert_eq!(m4.highlighted_item().unwrap().id, "options");
        assert!(!m4.highlight_id("open"));
        assert!(m4.highlight_id("options"));
    }

    #[test]
    fn page_keys_before_open_do_not_hang_and_entries_are_capped() {
        let mut m = ContextMenu::new(
            (0..1000)
                .map(|_| MenuEntry::Item(MenuItem::new("x", "Item")))
                .collect(),
        );
        assert!(m.entries().len() <= 512);
        // height() is infinite before open_at: this used to loop ~forever.
        assert_eq!(m.handle_key(MenuKey::PageDown), MenuOutcome::None);
        assert_eq!(m.handle_key(MenuKey::PageUp), MenuOutcome::None);
        assert_eq!(m.mouse_wheel(f32::NAN), false);
    }
    #[test]
    fn proof62_menu_sanitizes_direct_entries_and_duplicate_ids() {
        // Direct variant/field construction bypasses MenuItem::new/header():
        // ContextMenu::new must still bound/clean and drop empty/duplicate ids.
        let mut raw = MenuItem::new("open", "Open");
        raw.label = "Safe\u{202e}evil\u{200b}".to_string();
        let m = ContextMenu::new(vec![
            MenuEntry::Header("Head\u{202e}er".to_string()),
            MenuEntry::Item(raw),
            MenuEntry::Item(MenuItem::new("open", "Duplicate")),
            MenuEntry::Item(MenuItem::new("", "Empty id")),
            MenuEntry::Item(MenuItem::new("quit", "Quit")),
        ]);
        let labels: Vec<String> = m
            .entries()
            .iter()
            .map(|e| match e {
                MenuEntry::Item(i) => format!("{}:{}", i.id, i.label),
                MenuEntry::Header(h) => format!("H:{h}"),
                MenuEntry::Separator => "S".into(),
            })
            .collect();
        assert_eq!(labels, ["H:Header", "open:Safeevil", "quit:Quit"]);
    }
}
