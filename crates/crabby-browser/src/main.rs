//! Crabby Browser — standalone browser shell on the Crabby UI
//! engine (own platform/render/text/theme crates, no frameworks,
//! no webview, no emojis: every icon is drawn vector geometry).
//!
//! Scope, honestly: tabs, address bar with search fallback,
//! back/forward, history, bookmarks, reading list, downloads
//! list, find-in-page,
//! reader mode, privacy settings and clear-data, Light/Dark/Glass
//! themes -- plus a minimal pure-Rust web engine slice: file://,
//! data:text/html|plain, http:// and https:// (foundation TLS)
//! fetch, own HTML DOM, basic CSS box/inline layout, clickable
//! links, reader fallback, a JavaScript subset interpreter
//! (inline + external scripts, DOM hooks), external stylesheets,
//! gzip decoding, a real cookie jar + HTTP cache, flex/grid
//! layout subset, floats/positioning, webfonts (WOFF/TTF),
//! decoded images, interactive form widgets with GET/POST
//! (urlencoded) submission, and profile persistence.
//! Remaining limits are labeled in-page.
//!
//!   crabby-browser [--theme light|dark|glass] [URL]
//!   crabby-browser --render out.png [--page start|history|
//!       bookmarks|reading|downloads|settings|web|engine|js|js2|layout|posfloat|cssmedia|mediaqueries|cssvars|csscalc|csscolors|overflow|rootoverflow|radius|contain|fetch|promise|mapset|about|menu|find|clear|reader|autofill|print|historysearch|omnibox|tabgroups|permissions|picker-select|picker-color|picker-file|dialog|cssgen|cssanim|webanim|a11y-focus|i18n|reading-edit|group-edit|tabdrag|tabgroups-narrow|rtl|reading-meta|sw|tabselect|groupdrag|tearoff|reading-snapshot|rtl-internal|rtl-find|rtl-dialog|rtl-start|rtl-about|rtl-print|rtl-autofill|favicon|download-retry]//!       [--width PX] [--height PX] (render size, default 1280x800)
//!       (--page web/engine renders the bundled fixture offline)
//!   crabby-browser --once   (text summary, then exit)
//! Env equivalents: CRABBY_BROWSER_THEME / _RENDER / _PAGE.
//! Keys: Ctrl+T/W/L/F/D/H/J, Ctrl+Tab, Ctrl+1..9, Ctrl+Shift+T
//! restore closed, Ctrl+Shift+L reading list, Alt+Left/Right,
//! Ctrl +/-/0 zoom, F5 reload.

use std::cell::RefCell;
use std::collections::HashMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crabby_browser::*;
use crabby_suite_ui::chrome as suite;
use crabby_text::{AlphaBitmap, Font};
use foundation::{Color, Point, Rect};
use platform::{create_window, Event, Key, MouseButton, WindowConfig};
use render::{CornerRadii as RenderRadii, Framebuffer, Painter};
use ui::{Theme, ThemeKind};

const NAVY: Color = Color::rgb(0x12, 0x22, 0x38);
const NAVY2: Color = Color::rgb(0x1e, 0x3a, 0x5f);
const CRAB: Color = Color::rgb(0xf0, 0x64, 0x23);
const PAPER: Color = Color::rgb(0xf7, 0xf3, 0xec);
const GREEN: Color = Color::rgb(0x2e, 0x9e, 0x5b);

/// Density-scaled (was const 44.0 at 100%).
fn tab_bar_h() -> f32 {
    44.0 / 38.0 * crabby_suite_ui::density_metrics().tab_h
}
/// Density-scaled (was const 52.0 at 100%).
fn toolbar_h() -> f32 {
    52.0 * crabby_suite_ui::current_density()
        .ui()
        .max(crabby_suite_ui::current_density().text())
}
/// Density-scaled (was const 34.0 at 100%).
fn bookmarks_h() -> f32 {
    34.0 * crabby_suite_ui::current_density()
        .ui()
        .max(crabby_suite_ui::current_density().text())
}
/// Density-scaled (was const 28.0 at 100%).
fn status_h() -> f32 {
    28.0 / 32.0 * crabby_suite_ui::density_metrics().status_h
}
fn chrome_h() -> f32 {
    tab_bar_h() + toolbar_h() + bookmarks_h()
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// ---------- text (same glyph-cache approach as the other apps) ----------
struct Text {
    font: Option<Font>,
    /// Glyph cache keyed by (face identity, char, size):
    /// 0 = UI font, otherwise the webfont Arc pointer.
    cache: RefCell<HashMap<(usize, char, u32), (AlphaBitmap, f32)>>,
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
        self.width_font(s, size, None)
    }
    /// Width with an optional loaded webfont: covered
    /// codepoints measure with that face, the rest with the
    /// UI font -- the same split layout measured and paint
    /// rasterizes.
    fn width_font(&self, s: &str, size: f32, webfont: Option<&Font>) -> f32 {
        let scaled = size * crabby_suite_ui::current_density().text();
        match webfont {
            Some(font) => s
                .chars()
                .map(|ch| {
                    if font.has_glyph(ch) {
                        font.measure(&ch.to_string(), scaled)
                    } else {
                        self.width(&ch.to_string(), size)
                    }
                })
                .sum(),
            None => self
                .font
                .as_ref()
                .map(|f| f.measure(s, scaled))
                .unwrap_or(s.len() as f32 * scaled * 0.55),
        }
    }
    fn draw(&self, p: &mut Painter, s: &str, x: f32, baseline: f32, size: f32, color: Color) {
        self.draw_font(p, s, x, baseline, size, color, None);
    }
    fn draw_font(
        &self,
        p: &mut Painter,
        s: &str,
        x: f32,
        baseline: f32,
        size: f32,
        color: Color,
        webfont: Option<&Font>,
    ) {
        let size = size * crabby_suite_ui::current_density().text();
        let Some(ui_font) = &self.font else { return };
        let k = p.scale();
        let ds = size * k;
        let mut pen = x;
        for ch in s.chars() {
            // Per-codepoint fallback, mirroring measure.
            let (font, face_id) = match webfont {
                Some(font) if font.has_glyph(ch) => (font, font as *const Font as usize),
                _ => (ui_font, 0usize),
            };
            let key = (face_id, ch, (ds * 16.0).round() as u32);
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
    fn draw_right(&self, p: &mut Painter, s: &str, right: f32, baseline: f32, size: f32, c: Color) {
        self.draw(p, s, right - self.width(s, size), baseline, size, c);
    }
    fn draw_center(&self, p: &mut Painter, s: &str, cx: f32, baseline: f32, size: f32, c: Color) {
        self.draw(p, s, cx - self.width(s, size) / 2.0, baseline, size, c);
    }
    fn fit(&self, s: &str, size: f32, max: f32) -> String {
        if max <= 0.0 {
            return String::new();
        }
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
    fn wrap(&self, s: &str, size: f32, max: f32) -> Vec<String> {
        let mut lines = Vec::new();
        let mut line = String::new();
        for word in s.split_whitespace() {
            let candidate = if line.is_empty() {
                word.to_string()
            } else {
                format!("{line} {word}")
            };
            if self.width(&candidate, size) > max && !line.is_empty() {
                lines.push(line);
                line = word.to_string();
            } else {
                line = candidate;
            }
        }
        if !line.is_empty() {
            lines.push(line);
        }
        lines
    }
}

// ---------- vector icons (no emojis, no icon font) ----------
fn icon_x(p: &mut Painter, c: Point, r: f32, color: Color) {
    p.line(
        Point::new(c.x - r, c.y - r),
        Point::new(c.x + r, c.y + r),
        1.6,
        color,
    );
    p.line(
        Point::new(c.x + r, c.y - r),
        Point::new(c.x - r, c.y + r),
        1.6,
        color,
    );
}
fn icon_plus(p: &mut Painter, c: Point, r: f32, color: Color) {
    p.line(
        Point::new(c.x - r, c.y),
        Point::new(c.x + r, c.y),
        1.8,
        color,
    );
    p.line(
        Point::new(c.x, c.y - r),
        Point::new(c.x, c.y + r),
        1.8,
        color,
    );
}
fn icon_chevron(p: &mut Painter, c: Point, r: f32, dir: f32, color: Color) {
    p.line(
        Point::new(c.x + dir * r * 0.6, c.y - r),
        Point::new(c.x - dir * r * 0.6, c.y),
        2.0,
        color,
    );
    p.line(
        Point::new(c.x - dir * r * 0.6, c.y),
        Point::new(c.x + dir * r * 0.6, c.y + r),
        2.0,
        color,
    );
}
fn icon_reload(p: &mut Painter, c: Point, r: f32, color: Color) {
    let mut prev: Option<Point> = None;
    for i in 0..=20 {
        let a = -0.5 + (i as f32 / 20.0) * 4.6; // arc leaving a gap top-right
        let pt = Point::new(c.x + r * a.cos(), c.y + r * a.sin());
        if let Some(pr) = prev {
            p.line(pr, pt, 2.0, color);
        }
        prev = Some(pt);
    }
    let tip = Point::new(c.x + r * (-0.5f32).cos(), c.y + r * (-0.5f32).sin());
    p.polygon(
        &[
            tip,
            Point::new(tip.x - 1.0, tip.y - 7.0),
            Point::new(tip.x + 6.0, tip.y - 1.0),
        ],
        color,
    );
}
fn icon_home(p: &mut Painter, c: Point, r: f32, color: Color) {
    p.polygon(
        &[
            Point::new(c.x - r, c.y - r * 0.1),
            Point::new(c.x, c.y - r),
            Point::new(c.x + r, c.y - r * 0.1),
            Point::new(c.x + r * 0.72, c.y - r * 0.1),
            Point::new(c.x + r * 0.72, c.y + r),
            Point::new(c.x - r * 0.72, c.y + r),
            Point::new(c.x - r * 0.72, c.y - r * 0.1),
        ],
        color,
    );
}
fn icon_lock(p: &mut Painter, c: Point, color: Color) {
    p.rounded_rect(Rect::new(c.x - 6.0, c.y - 1.0, 12.0, 9.0), 2.0, color);
    let mut prev: Option<Point> = None;
    for i in 0..=12 {
        let a = std::f32::consts::PI + (i as f32 / 12.0) * std::f32::consts::PI;
        let pt = Point::new(c.x + 4.5 * a.cos(), c.y - 1.0 + 5.0 * a.sin());
        if let Some(pr) = prev {
            p.line(pr, pt, 1.8, color);
        }
        prev = Some(pt);
    }
}
fn icon_globe(p: &mut Painter, c: Point, r: f32, color: Color) {
    p.circle_border(c, r, 1.6, color);
    p.line(
        Point::new(c.x - r, c.y),
        Point::new(c.x + r, c.y),
        1.2,
        color,
    );
    // Meridian ellipse as two arcs.
    for sign in [-1.0f32, 1.0] {
        let mut prev: Option<Point> = None;
        for i in 0..=16 {
            let a = -std::f32::consts::FRAC_PI_2 + (i as f32 / 16.0) * std::f32::consts::PI;
            let pt = Point::new(c.x + sign * r * 0.45 * a.cos(), c.y + r * a.sin());
            if let Some(pr) = prev {
                p.line(pr, pt, 1.2, color);
            }
            prev = Some(pt);
        }
    }
}
fn icon_star(p: &mut Painter, c: Point, r: f32, color: Color, filled: bool) {
    let mut pts = Vec::new();
    for i in 0..10 {
        let a = -std::f32::consts::FRAC_PI_2 + (i as f32) * std::f32::consts::PI / 5.0;
        let rad = if i % 2 == 0 { r } else { r * 0.45 };
        pts.push(Point::new(c.x + rad * a.cos(), c.y + rad * a.sin()));
    }
    if filled {
        p.polygon(&pts, color);
    } else {
        for i in 0..10 {
            p.line(pts[i], pts[(i + 1) % 10], 1.5, color);
        }
    }
}
fn icon_search(p: &mut Painter, c: Point, r: f32, color: Color) {
    p.circle_border(Point::new(c.x - 2.0, c.y - 2.0), r * 0.72, 2.0, color);
    p.line(
        Point::new(c.x + r * 0.35, c.y + r * 0.35),
        Point::new(c.x + r, c.y + r),
        2.2,
        color,
    );
}
fn icon_download(p: &mut Painter, c: Point, r: f32, color: Color) {
    p.line(
        Point::new(c.x, c.y - r),
        Point::new(c.x, c.y + r * 0.45),
        2.0,
        color,
    );
    p.line(
        Point::new(c.x - r * 0.55, c.y - r * 0.1),
        Point::new(c.x, c.y + r * 0.5),
        2.0,
        color,
    );
    p.line(
        Point::new(c.x + r * 0.55, c.y - r * 0.1),
        Point::new(c.x, c.y + r * 0.5),
        2.0,
        color,
    );
    p.line(
        Point::new(c.x - r, c.y + r),
        Point::new(c.x + r, c.y + r),
        2.0,
        color,
    );
    p.line(
        Point::new(c.x - r, c.y + r * 0.55),
        Point::new(c.x - r, c.y + r),
        2.0,
        color,
    );
    p.line(
        Point::new(c.x + r, c.y + r * 0.55),
        Point::new(c.x + r, c.y + r),
        2.0,
        color,
    );
}
fn icon_clock(p: &mut Painter, c: Point, r: f32, color: Color) {
    p.circle_border(c, r, 1.8, color);
    p.line(c, Point::new(c.x, c.y - r * 0.62), 1.8, color);
    p.line(c, Point::new(c.x + r * 0.5, c.y + r * 0.25), 1.8, color);
}
fn icon_menu_dots(p: &mut Painter, c: Point, color: Color) {
    for dy in [-6.0, 0.0, 6.0] {
        p.circle(Point::new(c.x, c.y + dy), 2.0, color);
    }
}
fn icon_shield(p: &mut Painter, c: Point, r: f32, color: Color) {
    p.polygon(
        &[
            Point::new(c.x, c.y - r),
            Point::new(c.x + r * 0.85, c.y - r * 0.65),
            Point::new(c.x + r * 0.85, c.y + r * 0.1),
            Point::new(c.x, c.y + r),
            Point::new(c.x - r * 0.85, c.y + r * 0.1),
            Point::new(c.x - r * 0.85, c.y - r * 0.65),
        ],
        color,
    );
}
fn icon_book(p: &mut Painter, c: Point, r: f32, color: Color) {
    p.border(
        Rect::new(c.x - r * 0.8, c.y - r, r * 1.6, r * 2.0),
        2.0,
        1.8,
        color,
    );
    p.line(
        Point::new(c.x - r * 0.8, c.y - r * 0.55),
        Point::new(c.x + r * 0.8, c.y - r * 0.55),
        1.4,
        color,
    );
}
fn icon_pin(p: &mut Painter, c: Point, color: Color) {
    p.circle(Point::new(c.x, c.y - 3.0), 4.5, color);
    p.line(
        Point::new(c.x, c.y + 1.0),
        Point::new(c.x, c.y + 8.0),
        1.8,
        color,
    );
}

/// The crab mark: ellipse body, two claws, legs, eye stalks.
/// Drawn geometry only — the same mark at favicon and hero size.
fn draw_crab(p: &mut Painter, cx: f32, cy: f32, s: f32, body: Color) {
    // Legs.
    for side in [-1.0f32, 1.0] {
        for i in 0..3 {
            let y = cy + s * (0.05 + i as f32 * 0.22);
            p.line(
                Point::new(cx + side * s * 0.75, y),
                Point::new(cx + side * s * 1.25, y + s * 0.28),
                (s * 0.11).max(1.2),
                body,
            );
        }
        // Claw: arm + pincer circle with a notch.
        p.line(
            Point::new(cx + side * s * 0.7, cy - s * 0.25),
            Point::new(cx + side * s * 1.15, cy - s * 0.7),
            (s * 0.14).max(1.4),
            body,
        );
        p.circle(
            Point::new(cx + side * s * 1.28, cy - s * 0.82),
            s * 0.34,
            body,
        );
    }
    // Body ellipse.
    let mut pts = Vec::new();
    for i in 0..28 {
        let a = (i as f32 / 28.0) * std::f32::consts::TAU;
        pts.push(Point::new(cx + s * 0.95 * a.cos(), cy + s * 0.62 * a.sin()));
    }
    p.polygon(&pts, body);
    // Eye stalks + eyes.
    for side in [-1.0f32, 1.0] {
        p.line(
            Point::new(cx + side * s * 0.3, cy - s * 0.5),
            Point::new(cx + side * s * 0.34, cy - s * 0.85),
            (s * 0.09).max(1.0),
            body,
        );
        p.circle(
            Point::new(cx + side * s * 0.34, cy - s * 0.92),
            s * 0.17,
            Color::WHITE,
        );
        p.circle(
            Point::new(cx + side * s * 0.34, cy - s * 0.92),
            s * 0.085,
            NAVY,
        );
    }
}

// ---------- app state ----------
#[derive(Clone, Debug)]
enum Action {
    Tab(usize),
    CloseTab(usize),
    NewTab,
    Back,
    Forward,
    Reload,
    Home,
    AddressFocus,
    Star,
    FindToggle,
    DownloadsPage,
    MenuToggle,
    Theme(ThemeKind),
    Bookmark(String),
    Tile(String),
    MenuItem(&'static str),
    Toggle(&'static str),
    Tracking(TrackingProtection),
    Engine(SearchEngine),
    ClearOpen,
    ClearToggle(&'static str),
    ClearConfirm,
    ClearCancel,
    FindNext,
    FindPrev,
    FindClose,
    ReaderOpen,
    ReaderClose,
    AutofillClose,
    HistoryOpen(String),
    HistoryRemove(String),
    BookmarkRemove(u64),
    ReadingOpen(u64),
    ReadingSnapshot(u64),
    ReadingSnapshotExport(u64),
    ReadingSnapshotClear(u64),
    ReadingToggleRead(u64),
    ReadingRemove(u64),
    ReadingEdit(u64),
    ClearReadReading,
    ReadingSortCycle,
    ReadingUnreadToggle,
    ReadingTagFilter(Option<String>),
    ReadingImport,
    ReadingExport,
    GroupEdit(u64),
    EditorField(usize),
    EditorColor(GroupColor),
    EditorSave,
    EditorCancel,
    PermissionsPage,
    PermDefault(PermissionKind, Decision),
    PermSite(String, PermissionKind, Decision),
    PermResetSite(String),
    PermResetAll,
    SuggestionRow(usize),
    GroupChip(u64),
    DownloadPauseResume(u64),
    DownloadCancel(u64),
    ClearFinishedDownloads,
    SettingsPage,
    Link {
        url: String,
        download: Option<String>,
        referrer_policy: Option<ReferrerPolicy>,
        path: Vec<usize>,
    },
    PrintOpen,
    PrintClose,
    PrintSavePdf,
    PrintCycle(&'static str),
    PrintScale(i16),
    FindCase,
    FindWord,
    ReaderAdjust(&'static str),
    ManagerFocus,
    ZoomStep(i16),
    ZoomReset,
    PickerOption(usize),
    PickerColor(String),
    PickerFileRow(usize),
    PickerUp,
    PickerConfirm,
    PickerCancel,
    ScriptDialogOk,
    LanguageCycle,
}

struct App {
    theme: Theme,
    session: Session,
    history: History,
    bookmarks: Bookmarks,
    reading_list: ReadingList,
    /// Reading page view state (Leap-15): sort order, exact-tag
    /// filter chip, unread-only toggle. View-only, not persisted.
    reading_sort: ReadingSort,
    reading_tag: Option<String>,
    reading_unread_only: bool,
    /// Open modal chrome editor (reading item / tab group).
    editor: Option<ChromeEditor>,
    /// In-progress tab drag (Leap-16 drag-to-group; Leap-17
    /// multi-select block / whole-group / tear-off), if any.
    tab_drag: Option<TabDrag>,
    /// Leap-17 tab multi-selection (Ctrl/Cmd-click toggle,
    /// Shift-click range). Painted only above one tab.
    selection: TabSelection,
    /// Physical drop cells from the last strip paint, for
    /// drag target resolution between frames.
    strip_drop_cells: Vec<DropCell>,
    site_permissions: SitePermissions,
    downloads: Downloads,
    privacy: PrivacySettings,
    stores: DataStores,
    address: String,
    address_focused: bool,
    omnibox: Omnibox,
    find_open: bool,
    find: FindInPage,
    menu_open: bool,
    clear_dialog: Option<ClearSelection>,
    reader_open: bool,
    /// Offline snapshot open in the reader overlay (Leap-18):
    /// (title, source label, paragraphs). Cleared on close /
    /// navigate; the live page reader is used when None.
    snapshot_reader: Option<(String, String, Vec<String>)>,
    autofill_open: bool,
    autofill: AutofillProfile,
    reader_prefs: ReaderPrefs,
    reader_scroll: f32,
    site_zoom: SiteZoom,
    print_open: bool,
    print_settings: PrintSettings,
    manager_query: String,
    manager_focused: bool,
    /// Engine-loaded page for the active tab, if any.
    page: Option<LoadedPage>,
    page_error: Option<String>,
    page_scroll: f32,
    /// Horizontal page scroll, for content wider than the
    /// viewport when the propagated viewport overflow-x is
    /// user-scrollable. Locked at 0 by `overflow-x: hidden`
    /// on html/body (the draw clamp enforces it).
    page_scroll_x: f32,
    /// `#fragment` waiting for the next page layout to scroll to.
    pending_anchor: Option<String>,
    /// Last page canvas size (CSS px), for `@media`/`matchMedia`
    /// before the first draw of a freshly loaded page.
    viewport: (f32, f32),
    /// (initiator URL, effective referrer policy) for the
    /// navigation being started; consumed by load_url.
    pending_initiator: Option<(String, ReferrerPolicy)>,
    /// Referer value the in-flight navigation sent, handed
    /// to the loaded document as `document.referrer`.
    pending_document_referrer: String,
    /// `download` attribute of the link being followed.
    pending_download_attr: Option<String>,
    /// Queued `alert()` dialogs from page scripts.
    script_dialogs: std::collections::VecDeque<String>,
    /// `location.href = ...` target waiting to be followed.
    pending_script_navigation: Option<String>,
    /// Programmatic scrolls waiting for the next page layout
    /// (applied in order + clamped there, like `pending_anchor`).
    pending_scroll_requests: Vec<ScrollRequest>,
    /// Script-navigation chain for loop protection.
    script_nav_chain: Vec<String>,
    following_script_nav: bool,
    hover: Point,
    status: String,
    hits: Vec<(Rect, Action)>,
    /// Interactive form-widget state for the loaded page.
    form_state: FormState,
    /// Control rects from the last page draw (click targets).
    control_rects: Vec<(Rect, ControlHit)>,
    /// Scroll offsets for overflow:auto/scroll boxes on the
    /// loaded page, keyed by ScrollBox::key.
    scroll_state: ScrollState,
    /// Scroll boxes from the last page draw, in screen coords
    /// (wheel routing + scrollbar drag/track hit-testing).
    page_scroll_boxes: Vec<ScrollBox>,
    /// Active scrollbar thumb drag, if any.
    scroll_drag: Option<ScrollDrag>,
    /// Profile directory when persistence is enabled (real runs;
    /// never for --render/--demo screenshot QA).
    /// Open select/color/file picker overlay, if any.
    picker: Option<Picker>,
    /// Files chosen in the file picker, by control key:
    /// (file name, bytes) for the next submission.
    file_choices: HashMap<String, (String, Vec<u8>)>,
    profile_dir: Option<std::path::PathBuf>,
    last_profile_save: Option<std::time::Instant>,
    /// Keyboard focus / semantics / high contrast over the
    /// same hit registry the pointer uses.
    a11y: crabby_suite_ui::SuiteA11y,
    /// Actions parallel to the a11y hit ids ("a{index}").
    a11y_actions: Vec<Option<Action>>,
    a11y_control_start: usize,
    a11y_focus_pending: bool,
    locale: foundation::i18n::Locale,
}

/// An in-progress scrollbar thumb drag: which box/axis, and
/// where inside the thumb the pointer grabbed it (px from the
/// thumb start), so the thumb does not jump to the pointer.
struct ScrollDrag {
    key: String,
    vertical: bool,
    grab: f32,
}

struct LoadedPage {
    url: String,
    doc: Document,
    truncated: bool,
    /// Retained JS runtime for input-event dispatch.
    runtime: Option<PageRuntime>,
    /// Leap-21 animation clock state for this page, ticked
    /// before every page layout/paint.
    anim: AnimationRuntime,
    /// Page epoch the clock counts monotonic ms from (load).
    anim_epoch: std::time::Instant,
    /// Screenshot QA: `CRABBY_BROWSER_ANIM_MS` pins the clock
    /// to a fixed frame time; seeded once at t=0 so
    /// registration/start events fire before the pinned tick.
    anim_seeded: bool,
}

impl LoadedPage {
    fn new(
        url: String,
        doc: Document,
        truncated: bool,
        runtime: Option<PageRuntime>,
    ) -> LoadedPage {
        // The shell clock shares the page realm's
        // document-timeline epoch (Leap-22), so script
        // animation start times and frame times agree.
        let anim_epoch = runtime
            .as_ref()
            .map(|runtime| runtime.timeline_epoch())
            .unwrap_or_else(std::time::Instant::now);
        LoadedPage {
            url,
            doc,
            truncated,
            runtime,
            anim: AnimationRuntime::new(),
            anim_epoch,
            anim_seeded: false,
        }
    }

    /// Current clock time in monotonic ms. The env override
    /// exists for deterministic screenshot QA only.
    fn anim_now_ms(&self) -> f64 {
        if let Ok(pinned) = std::env::var("CRABBY_BROWSER_ANIM_MS") {
            if let Ok(ms) = pinned.parse::<f64>() {
                return ms.max(0.0);
            }
        }
        self.anim_epoch.elapsed().as_secs_f64() * 1000.0
    }
}

/// Bundled fixture rendered offline for screenshot QA (--page
/// web/engine) and labeled as a demo in the page banner. Real
/// navigation fetches the typed URL; this never pretends to be it.
const DEMO_PAGE_HTML: &str = include_str!("../tests/fixtures/article.html");
const DEMO_PAGE_URL: &str = "https://example.com/news/tide.html";
const JS_DEMO_HTML: &str = include_str!("../tests/fixtures/js.html");
const JS2_DEMO_HTML: &str = include_str!("../tests/fixtures/js2.html");
const JS2_DEMO_URL: &str = "https://example.com/js2-demo.html";
const LAYOUT_DEMO_HTML: &str = include_str!("../tests/fixtures/layout.html");
const LAYOUT_DEMO_URL: &str = "https://example.com/layout.html";
const POSFLOAT_DEMO_HTML: &str = include_str!("../tests/fixtures/posfloat.html");
const CSSMEDIA_DEMO_HTML: &str = include_str!("../tests/fixtures/cssmedia.html");
const OVERFLOW_DEMO_HTML: &str = include_str!("../tests/fixtures/overflow.html");
const OVERFLOW_DEMO_URL: &str = "https://example.com/overflow.html";
const ROOT_OVERFLOW_DEMO_HTML: &str = include_str!("../tests/fixtures/root-overflow.html");
const ROOT_OVERFLOW_DEMO_URL: &str = "https://example.com/root-overflow.html";
const RADIUS_DEMO_HTML: &str = include_str!("../tests/fixtures/border-radius.html");
const RADIUS_DEMO_URL: &str = "https://example.com/border-radius.html";
const CONTAIN_DEMO_HTML: &str = include_str!("../tests/fixtures/contain.html");
const CONTAIN_DEMO_URL: &str = "https://example.com/contain.html";
const FETCH_DEMO_HTML: &str = include_str!("../tests/fixtures/fetch.html");
const FETCH_DEMO_URL: &str = "https://example.com/fetch.html";
const PROMISE_DEMO_HTML: &str = include_str!("../tests/fixtures/promise.html");
const PROMISE_DEMO_URL: &str = "https://example.com/promise.html";
const SW_DEMO_HTML: &str = include_str!("../tests/fixtures/service-worker.html");
const SW_DEMO_URL: &str = "https://sw-demo.example/index.html";
const MAP_SET_DEMO_HTML: &str = include_str!("../tests/fixtures/map-set.html");
const MAP_SET_DEMO_URL: &str = "https://example.com/map-set.html";
const MEDIA_QUERIES_DEMO_HTML: &str = include_str!("../tests/fixtures/media-queries.html");
const MEDIA_QUERIES_DEMO_URL: &str = "https://example.com/media-queries.html";
const CSS_GENERATED_DEMO_HTML: &str = include_str!("../tests/fixtures/css-generated.html");
const CSS_ANIM_DEMO_HTML: &str = include_str!("../tests/fixtures/css-anim.html");
const CSS_ANIM_DEMO_URL: &str = "https://example.com/css-anim.html";
const WEB_ANIM_DEMO_HTML: &str = include_str!("../tests/fixtures/web-anim.html");
const WEB_ANIM_DEMO_URL: &str = "https://example.com/web-anim.html";
const CSS_GENERATED_DEMO_URL: &str = "https://example.com/css-generated.html";
const CSS_VARIABLES_DEMO_HTML: &str = include_str!("../tests/fixtures/css-variables.html");
const CSS_VARIABLES_DEMO_URL: &str = "https://example.com/css-variables.html";
const CSS_CALC_DEMO_HTML: &str = include_str!("../tests/fixtures/css-calc.html");
const CSS_CALC_DEMO_URL: &str = "https://example.com/css-calc.html";
const CSS_COLORS_DEMO_HTML: &str = include_str!("../tests/fixtures/css-colors.html");
const CSS_COLORS_DEMO_URL: &str = "https://example.com/css-colors.html";
const CSSMEDIA_DEMO_URL: &str = "https://example.com/cssmedia.html";
const POSFLOAT_DEMO_URL: &str = "https://example.com/posfloat.html";
const JS_DEMO_URL: &str = "https://example.com/js-demo.html";
/// Form-controls fixture for picker screenshot QA
/// (--page picker-select|picker-color|picker-file): the picker
/// opens over this page exactly as a click would open it.
const PICKER_DEMO_HTML: &str = r##"<!DOCTYPE html><html><head><title>Trip booking</title>
<style>body{font-family:sans-serif;margin:40px}label{display:block;margin:18px 0 6px}</style></head>
<body><h1>Book a tide-pool tour</h1>
<form method="post" enctype="multipart/form-data" action="/book">
<label>Destination</label>
<select name="destination"><option value="north">North pools</option>
<option value="south" selected>South pools</option>
<option value="deep" disabled>Deep reef (sold out)</option>
<option value="night">Night walk</option><option value="dawn">Dawn walk</option></select>
<label>Tour color</label><input type="color" name="tour_color" value="#f06423">
<label>Waiver (PDF or image)</label>
<input type="file" name="waiver" accept=".pdf,image/*">
<p><input type="submit" value="Book tour"></p></form></body></html>"##;
const PICKER_DEMO_URL: &str = "https://example.com/book.html";

const SAMPLE_ARTICLE: &str = r#"<html><head><title>The Tide Pool Gazette</title>
<style>body{margin:0}</style></head><body>
<nav><p>Home Sections Subscribe Sign in</p></nav>
<script>trackEverything();</script>
<h1>Crabs Return to the Tide Pools</h1>
<p>After a quiet winter, the tide pools below the lighthouse are busy again.
Shore crabs have returned in numbers the harbour warden calls the best in a
decade, and every rock pool now holds a small, determined tenant.</p>
<p>Biologists credit the mild spring and the new no-take zone along the
eastern shore. A crab that keeps its pool, they note, keeps its neighbours
honest: algae stays cropped, snails stay cautious, and the whole pool runs
like a well-kept harbour.</p>
<p>Visitors are asked to look without lifting. A turned rock is a roof
removed, and the tenants, however small, notice. The warden's advice is
simple: crouch, wait, and let the pool introduce itself.</p>
<footer><p>Copyright the Gazette. All rights reserved.</p></footer>
</body></html>"#;

impl App {
    fn new(theme: Theme) -> Self {
        let mut bookmarks = Bookmarks::new();
        let now = now_secs();
        bookmarks.add("CrabbyFiles", "https://crabbyfiles.com/", "", now);
        bookmarks.add(
            "CrabbyFiles on GitHub",
            "https://github.com/crabbyfiles/crabbyfiles",
            "",
            now,
        );
        Self {
            theme,
            session: Session::new(),
            history: History::new(),
            bookmarks,
            reading_list: ReadingList::new(),
            reading_sort: ReadingSort::Recent,
            reading_tag: None,
            reading_unread_only: false,
            editor: None,
            tab_drag: None,
            selection: TabSelection::new(),
            strip_drop_cells: Vec::new(),
            site_permissions: SitePermissions::new(),
            downloads: Downloads::new(),
            privacy: PrivacySettings::default(),
            stores: DataStores::default(),
            address: String::new(),
            address_focused: false,
            omnibox: Omnibox::new(),
            find_open: false,
            find: FindInPage::new(),
            menu_open: false,
            clear_dialog: None,
            reader_open: false,
            snapshot_reader: None,
            autofill_open: false,
            autofill: AutofillProfile::default(),
            reader_prefs: ReaderPrefs::default(),
            reader_scroll: 0.0,
            site_zoom: SiteZoom::new(),
            print_open: false,
            print_settings: PrintSettings::default(),
            manager_query: String::new(),
            manager_focused: false,
            page: None,
            page_error: None,
            page_scroll: 0.0,
            page_scroll_x: 0.0,
            pending_anchor: None,
            viewport: (1180.0, 600.0),
            pending_initiator: None,
            pending_document_referrer: String::new(),
            pending_download_attr: None,
            script_dialogs: std::collections::VecDeque::new(),
            pending_script_navigation: None,
            pending_scroll_requests: Vec::new(),
            script_nav_chain: Vec::new(),
            following_script_nav: false,
            hover: Point::new(-100.0, -100.0),
            status: crabby_browser::i18n::tr(&crabby_browser::i18n::detect_locale(None), "ready"),
            hits: Vec::new(),
            form_state: FormState::new(),
            control_rects: Vec::new(),
            scroll_state: ScrollState::new(),
            page_scroll_boxes: Vec::new(),
            scroll_drag: None,
            picker: None,
            file_choices: HashMap::new(),
            profile_dir: None,
            last_profile_save: None,
            a11y: crabby_suite_ui::SuiteA11y::load(),
            a11y_actions: Vec::new(),
            a11y_control_start: 0,
            a11y_focus_pending: false,
            locale: crabby_browser::i18n::detect_locale(None),
        }
    }

    fn tr(&self, key: &str) -> String {
        crabby_browser::i18n::tr(&self.locale, key)
    }

    /// Activate the a11y-focused control (Enter/Space).
    fn a11y_activate(&mut self, id: &str) {
        let Some(index) = id.strip_prefix('a').and_then(|n| n.parse::<usize>().ok()) else {
            return;
        };
        if let Some(Some(action)) = self.a11y_actions.get(index).cloned() {
            self.apply(action);
        } else if index >= self.a11y_control_start {
            let control_index = index - self.a11y_control_start;
            if let Some((rect, control)) = self.control_rects.get(control_index).cloned() {
                self.apply_control(&control, 0.5, 0.5, rect);
            }
        }
    }

    fn set_language(&mut self, tag: &str) {
        self.locale = foundation::i18n::Locale::parse(tag);
        self.a11y.set_rtl(self.locale.is_rtl());
    }

    fn rtl(&self) -> bool {
        self.locale.is_rtl()
    }

    /// Save the active page for later with Leap-16 metadata:
    /// reader paragraphs from the loaded page (when it is the
    /// active tab's page) become site/length tags and an
    /// excerpt note; an unloaded page saves with the site tag
    /// only. User-edited tags/notes are never overwritten.
    fn save_current_reading(&mut self) {
        let entry = self.session.active().current.clone();
        let paragraphs: Vec<String> = self
            .page_for_current()
            .map(|page| page.doc.reader_paragraphs())
            .unwrap_or_default();
        // Leap-19: real favicon capture (discovery + fetch +
        // decode + thumbnail) when the page is loaded. A
        // failed capture keeps the generated tile; nothing
        // is faked and saving never fails over an icon.
        let favicon = self
            .page_for_current()
            .and_then(|page| fetch_favicon_for_document(&page.doc));
        match self.reading_list.save_with_metadata(
            &entry.url,
            &entry.title,
            &paragraphs,
            now_secs(),
        ) {
            Some((id, meta)) => {
                if favicon.is_some() {
                    self.reading_list.set_favicon(id, favicon);
                }
                let has_snapshot = self.reading_list.snapshot_for(id).is_some();
                self.status = if has_snapshot {
                    format!(
                        "{} \u{b7} {} {}",
                        self.tr("snapshot_saved"),
                        meta.reading_minutes.max(1),
                        self.tr("min_read")
                    )
                } else if meta.reading_minutes > 0 {
                    format!(
                        "{} \u{b7} {} {} \u{b7} {}",
                        self.tr("saved_with_tags"),
                        meta.reading_minutes,
                        self.tr("min_read"),
                        meta.tags
                            .iter()
                            .map(|t| format!("#{t}"))
                            .collect::<Vec<_>>()
                            .join(" ")
                    )
                } else if meta.tags.is_empty() {
                    self.tr("saved_to_reading")
                } else {
                    format!(
                        "{} \u{b7} {}",
                        self.tr("saved_with_tags"),
                        meta.tags
                            .iter()
                            .map(|t| format!("#{t}"))
                            .collect::<Vec<_>>()
                            .join(" ")
                    )
                };
            }
            None => {
                self.status = "This page cannot be saved to the reading list".into();
            }
        }
    }

    /// Finish a tab drag on pointer-up: apply the drop and
    /// report it in the status line. A click (no threshold
    /// crossed) leaves the activation from mouse-down alone,
    /// except a chip click toggles collapse here (Leap-17
    /// defers it so the chip can also start a group drag)
    /// and a plain click on a selected tab collapses the
    /// multi-selection to that tab.
    fn finish_tab_drag(&mut self) {
        let Some(drag) = self.tab_drag.take() else {
            return;
        };
        let payload = drag.payload_ids.clone();
        match apply_drop(&mut self.session, &drag) {
            DragEffect::Grouped(gid) => {
                let label = self
                    .session
                    .group(gid)
                    .map(|g| g.label())
                    .unwrap_or_default();
                self.status = if payload.len() > 1 {
                    format!("{} {}: {label}", payload.len(), self.tr("tabs_grouped"))
                } else {
                    format!("{}: {label}", self.tr("tab_grouped"))
                };
                self.selection.clear();
            }
            DragEffect::Reordered(_) => self.status = self.tr("tab_moved"),
            DragEffect::UngroupedToEnd => self.status = self.tr("group_removed"),
            DragEffect::MovedBlock { count, .. } => {
                self.status = format!("{count} {}", self.tr("tabs_moved"));
            }
            DragEffect::GroupMoved { .. } => {
                self.status = self.tr("group_moved");
            }
            DragEffect::TearOff(plan) => {
                self.spawn_tear_off(&plan, &payload);
            }
            DragEffect::Click => {
                if let Some(gid) = drag.group_drag {
                    // Chip click: collapse/expand, as before.
                    self.apply(Action::GroupChip(gid));
                } else if self.selection.len() > 1 && self.selection.contains(drag.tab_id) {
                    let session = &self.session;
                    self.selection.select_single(session, drag.tab_id);
                }
            }
            DragEffect::NoChange => {}
        }
        self.selection.prune(&self.session);
        self.sync_address();
    }

    /// Leap-17 tear-off: write the bounded handoff file,
    /// spawn this binary with `--tearoff <file>`, and only
    /// then remove the payload from this window. Any failure
    /// before the spawn leaves the session untouched and
    /// says so; the child deletes the handoff after reading.
    fn spawn_tear_off(&mut self, plan: &TearOffPlan, payload: &[u64]) -> bool {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!(
            "crabby-browser-tearoff-{}-{stamp}.txt",
            std::process::id()
        ));
        let spawned = std::fs::write(&path, plan.encode()).and_then(|()| {
            let exe = std::env::current_exe()?;
            let mut cmd = std::process::Command::new(exe);
            cmd.arg("--tearoff").arg(&path);
            cmd.arg("--lang").arg(self.locale.tag());
            cmd.spawn()
        });
        match spawned {
            Ok(_child) => {
                let left = remove_torn_tabs(&mut self.session, payload);
                self.selection.clear();
                self.status = format!("{left} {}", self.tr("torn_off"));
                self.sync_address();
                true
            }
            Err(_) => {
                let _ = std::fs::remove_file(&path);
                self.status = self.tr("tear_off_failed");
                false
            }
        }
    }

    /// Menu/keyboard tear-off of the current selection, or
    /// the active tab's whole group, or just the active tab.
    fn tear_off_current(&mut self) {
        let (payload, group_drag) = if self.selection.len() > 1 {
            (self.selection.ordered_ids(&self.session), None)
        } else if let Some(gid) = self.session.active().group_id {
            (
                self.session
                    .group_members(gid)
                    .iter()
                    .map(|i| self.session.tabs()[*i].id)
                    .collect(),
                Some(gid),
            )
        } else {
            (vec![self.session.active().id], None)
        };
        match plan_tear_off(&self.session, &payload, group_drag) {
            Some(plan) => {
                self.spawn_tear_off(&plan, &payload);
            }
            None => self.status = self.tr("tear_off_failed"),
        }
    }

    /// Ctrl+Shift+Left/Right: move the active tab visually,
    /// or the whole multi-selection / active group as a block
    /// (Leap-17). The logical delta flips in RTL so the tabs
    /// follow the arrow key on screen; pinned/group rules
    /// match drag.
    fn move_active_tab_visual(&mut self, visual_delta: isize) {
        let delta = if self.rtl() {
            -visual_delta
        } else {
            visual_delta
        };
        if self.selection.len() > 1 {
            let payload = self.selection.ordered_ids(&self.session);
            if move_block_keyboard(&mut self.session, &payload, None, delta).is_some() {
                self.status = format!("{} {}", payload.len(), self.tr("tabs_moved"));
                self.sync_address();
            }
            return;
        }
        let index = self.session.active_index();
        if move_tab_keyboard(&mut self.session, index, delta).is_some() {
            self.status = self.tr("tab_moved");
            self.sync_address();
        } else if self.session.active().pinned {
            self.status = self.tr("pinned_not_grouped");
        }
    }

    /// Deterministic sample data for screenshot QA only (--render /
    /// --demo). Never seeded in a normal launch.
    fn seed_demo(&mut self) {
        let now = now_secs();
        for (url, title, visits) in [
            (
                "https://crabbyfiles.com/",
                "CrabbyFiles - a pure Rust file explorer",
                6,
            ),
            (
                "https://github.com/crabbyfiles/crabbyfiles",
                "crabbyfiles/crabbyfiles on GitHub",
                4,
            ),
            ("https://www.rust-lang.org/", "Rust Programming Language", 3),
            (
                "https://duckduckgo.com/?q=pure+rust+browser+engine",
                "pure rust browser engine - Search",
                2,
            ),
            ("https://example.com/", "Example Domain", 1),
        ] {
            for i in 0..visits {
                self.history
                    .record(url, title, now - 3600 * (visits - i) as u64);
            }
        }
        self.bookmarks
            .add("Rust", "https://www.rust-lang.org/", "Reading", now);
        self.bookmarks
            .add("Example", "https://example.com/", "", now);
        self.reading_list.save(
            "https://crabbyfiles.com/",
            "CrabbyFiles - a pure Rust file explorer",
            &["rust"],
            "",
            now - 7200,
        );
        if let Some(id) = self.reading_list.save(
            "https://www.rust-lang.org/",
            "Rust Programming Language",
            &["rust", "docs"],
            "",
            now - 3600,
        ) {
            self.reading_list.mark_read(id, now - 1800);
        }
        let done = self.downloads.start(
            "https://crabbyfiles.com/releases/crabbyfiles-0.1.3-linux-x86_64.zip",
            Some(4_812_544),
            now - 600,
        );
        self.downloads.complete(
            done,
            4_812_544,
            "/home/user/Downloads/crabbyfiles-0.1.3-linux-x86_64.zip",
        );
        let failed = self.downloads.start(
            "https://example.com/files/missing-report.pdf",
            None,
            now - 120,
        );
        self.downloads
            .fail(failed, "Download failed: server returned 404 Not Found");
        let paused = self.downloads.start(
            "https://example.com/files/field-guide.pdf",
            Some(18_874_368),
            now - 300,
        );
        self.downloads.advance(paused, 7_340_032);
        self.downloads.pause(paused);
        self.autofill = AutofillProfile {
            given_name: "Ada".into(),
            family_name: "Lovelace".into(),
            email: "ada@example.com".into(),
            phone: "+1 555 010 2030".into(),
            street: "12 Analytical Way".into(),
            city: "London".into(),
            region: "LDN".into(),
            postal_code: "SW1A 1AA".into(),
            country: "United Kingdom".into(),
            username: "ada".into(),
        };
        self.sync_stores();
        // A second tab so the tab strip reads like a real session.
        self.session.open_tab(
            NavEntry::new("https://crabbyfiles.com/", "CrabbyFiles"),
            false,
        );
        self.session.activate(0);
        self.sync_address();
    }

    /// Refresh the displayed cookie/cache counts from the real
    /// engine stores (they are no longer modeled counters).
    fn sync_stores(&mut self) {
        let (storage_origins, storage_entries) = storage_counts();
        let (sw_registrations, _sw_origins, sw_cache_entries, _sw_bytes) = sw_counts();
        self.stores = DataStores {
            cookie_count: cookie_count(),
            cache_bytes: cache_bytes(),
            storage_origins,
            storage_entries,
            service_worker_registrations: sw_registrations,
            cache_storage_entries: sw_cache_entries,
        };
    }

    fn current_internal(&self) -> Option<InternalPage> {
        let url = &self.session.active().current.url;
        url.strip_prefix("crabby://")
            .and_then(InternalPage::from_name)
    }

    fn sync_address(&mut self) {
        if self.address_focused {
            return;
        }
        let url = &self.session.active().current.url;
        self.address = if url == InternalPage::Start.url() {
            String::new()
        } else if url.starts_with("data:") && url.len() > 90 {
            format!("{}...", &url[..87])
        } else {
            url.clone()
        };
    }

    fn navigate_entry(&mut self, entry: NavEntry) {
        if !entry.url.starts_with("data:") {
            self.history.record(&entry.url, &entry.title, now_secs());
        }
        self.session.active_mut().navigate(entry);
        if let Some(zoom) = self
            .site_zoom
            .get(&self.session.active().current.url.clone())
        {
            self.session.active_mut().set_zoom(zoom);
        }
        self.manager_query.clear();
        self.manager_focused = false;
        self.form_state.clear();
        self.control_rects.clear();
        self.scroll_state.clear();
        self.page_scroll_boxes.clear();
        self.scroll_drag = None;
        self.reader_open = false;
        self.snapshot_reader = None;
        self.page_scroll = 0.0;
        self.page_scroll_x = 0.0;
        self.menu_open = false;
        self.sync_address();
        self.refresh_find();
    }

    /// Fetch + parse one URL through the engine slice. Sets
    /// self.page / self.page_error and returns (final_url,
    /// title), or None when the response became a download
    /// (the current page stays, as in real browsers).
    /// Synchronous: the UI blocks during fetch (labeled limit).
    fn load_url(&mut self, url: &str, fallback_title: &str) -> Option<(String, String)> {
        let fetched = match self.pending_initiator.take() {
            Some((initiator, policy)) => {
                self.pending_document_referrer =
                    referrer_header(policy, &initiator, url).unwrap_or_default();
                fetch_from_with_policy(url, &initiator, policy)
            }
            None => {
                self.pending_document_referrer = String::new();
                fetch(url)
            }
        };
        self.load_fetched(fetched, url, fallback_title)
    }

    /// Save a fetched response as a real download and record
    /// it in the downloads list (complete or failed, with the
    /// saved path). The current page is left untouched.
    fn handle_download(&mut self, fetched: Fetched, filename: String, reason: DownloadReason) {
        let total = fetched.bytes.len() as u64;
        let id = self
            .downloads
            .start_named(&fetched.final_url, &filename, Some(total), now_secs());
        if fetched.truncated {
            let msg = format!(
                "Download failed: {filename} is larger than the 32 MiB download limit; nothing was saved"
            );
            self.downloads.fail(id, msg.clone());
            self.status = msg;
            return;
        }
        if !(200..300).contains(&fetched.status) {
            let msg = format!(
                "Download failed: server returned {} {}",
                fetched.status, fetched.status_text
            );
            self.downloads.fail(id, msg.clone());
            self.status = msg;
            return;
        }
        // Record validators for resume, then verify size (and
        // any pinned digest) before a byte reaches disk.
        let (etag, last_modified) = validators_from_headers(&fetched.headers);
        self.downloads
            .note_response(id, Some(total), etag.as_deref(), last_modified.as_deref());
        let digest = match self.downloads.verify_bytes(id, &fetched.bytes) {
            Ok(digest) => digest,
            Err(msg) => {
                self.status = format!("Download failed: {msg}");
                self.sync_stores();
                return;
            }
        };
        let override_dir =
            std::env::var_os("CRABBY_BROWSER_DOWNLOADS").map(std::path::PathBuf::from);
        let dir = downloads_dir(override_dir.as_deref());
        // Leap-18 streaming writer: chunked append to the
        // stable .part, size+SHA-256 verified at publish.
        // (The fetch above is still whole-body; the write /
        // resume layer streams -- see GAPS.)
        let streamed = (|| -> std::io::Result<std::path::PathBuf> {
            let mut part = PartDownload::begin(&dir, &filename)?;
            for chunk in fetched.bytes.chunks(64 * 1024) {
                part.write_chunk(chunk)?;
            }
            let (path, _digest) = part.finish(Some(total), Some(&digest))?;
            Ok(path)
        })();
        match streamed {
            Ok(path) => {
                self.downloads
                    .complete_verified(id, total, &path.to_string_lossy(), Some(&digest));
                let warn = if is_executable_name(&filename) {
                    " Warning: this file type can run programs; only open it if you trust the source."
                } else {
                    ""
                };
                self.status = format!(
                    "Downloaded {} ({}) to {} - {}.{warn}",
                    filename,
                    human_bytes(total),
                    path.display(),
                    reason.label()
                );
            }
            Err(e) => {
                // Leap-19: the .part stays for ranged resume;
                // record its exact size so Resume re-plans
                // from disk truth.
                let held = self.held_part_bytes(&filename);
                self.downloads.note_held(id, held);
                let msg = format!(
                    "Download failed: could not save {filename}: {e}; {} held for retry",
                    human_bytes(held)
                );
                self.downloads.fail(id, msg.clone());
                self.status = msg;
            }
        }
        self.sync_stores();
    }

    /// Downloads directory honoring the QA override env.
    fn downloads_dir_now(&self) -> std::path::PathBuf {
        let override_dir =
            std::env::var_os("CRABBY_BROWSER_DOWNLOADS").map(std::path::PathBuf::from);
        downloads_dir(override_dir.as_deref())
    }

    /// Held `.part` size on disk for one download (regular
    /// file only; a planted symlink counts as nothing held).
    fn held_part_bytes(&self, filename: &str) -> u64 {
        let part = part_path_for(&self.downloads_dir_now(), filename);
        match std::fs::symlink_metadata(&part) {
            Ok(meta) if meta.is_file() && !meta.file_type().is_symlink() => meta.len(),
            _ => 0,
        }
    }

    /// Pause/resume/retry wiring (Leap-19). Pause records
    /// the exact held `.part` size and holds the row Paused
    /// (the fetch itself is synchronous, so pause cannot
    /// interrupt an in-flight body -- labeled in GAPS);
    /// Resume/Retry issues a real ranged request through
    /// `fetch_range` and feeds the streaming writer.
    fn pause_or_resume_download(&mut self, id: u64) {
        let Some(row) = self.downloads.get(id).cloned() else {
            return;
        };
        match row.state {
            DownloadState::Active | DownloadState::Queued => {
                let held = self.held_part_bytes(&row.filename).max(row.received_bytes);
                self.downloads.hold_paused(id, held);
                self.status = format!(
                    "Paused {} - {} held; Resume continues with a ranged request",
                    row.filename,
                    human_bytes(held)
                );
                self.save_profile();
            }
            DownloadState::Paused | DownloadState::Failed => self.resume_download(id),
            _ => {}
        }
    }

    fn resume_download(&mut self, id: u64) {
        let Some(plan) = self.downloads.retry(id) else {
            let reason = match self.downloads.resume_plan(id) {
                Some(ResumePlan::NotResumable { reason }) => reason,
                _ => "not resumable",
            };
            self.status = format!("Download cannot resume: {reason}");
            return;
        };
        self.downloads.activate(id);
        let Some(row) = self.downloads.get(id).cloned() else {
            return;
        };
        let dir = self.downloads_dir_now();
        let fail = |app: &mut App, msg: String| {
            app.downloads.fail(id, msg.clone());
            app.status = msg;
            app.save_profile();
        };
        match plan {
            ResumePlan::VerifyOnly => {
                // All bytes held: verify + publish, no fetch.
                let held = self.held_part_bytes(&row.filename);
                match PartDownload::resume(&dir, &row.filename, held) {
                    Ok((part, _)) => {
                        match part.finish(row.total_bytes, row.expected_sha256.as_deref()) {
                            Ok((path, digest)) => {
                                let total = row.total_bytes.unwrap_or(held);
                                self.downloads.complete_verified(
                                    id,
                                    total,
                                    &path.to_string_lossy(),
                                    Some(&digest),
                                );
                                self.status = format!(
                                    "Downloaded {} ({}) to {} - verified held bytes, no fetch needed",
                                    row.filename,
                                    human_bytes(total),
                                    path.display()
                                );
                                self.save_profile();
                            }
                            Err(e) => fail(self, format!("Download failed: {e}")),
                        }
                    }
                    Err(e) => fail(self, format!("Download failed: {e}")),
                }
            }
            ResumePlan::Fresh { reason } => {
                self.status = format!("Restarting {} from byte 0 ({reason})", row.filename);
                match fetch(&row.source_url) {
                    Ok(fetched) => self.finish_resumed_body(id, &row, fetched, None),
                    Err(e) => fail(
                        self,
                        format!("Download failed: could not fetch {}: {e}", row.filename),
                    ),
                }
            }
            ResumePlan::Range { from, if_range } => {
                // The disk is the truth: re-plan from the
                // exact held offset, never the recorded one.
                let held = self.held_part_bytes(&row.filename);
                if held == 0 {
                    self.status = format!(
                        "Restarting {} from byte 0 (no held .part on disk)",
                        row.filename
                    );
                    match fetch(&row.source_url) {
                        Ok(fetched) => self.finish_resumed_body(id, &row, fetched, None),
                        Err(e) => fail(
                            self,
                            format!("Download failed: could not fetch {}: {e}", row.filename),
                        ),
                    }
                    return;
                }
                let _ = from;
                self.status = format!(
                    "Resuming {} at {} with Range + If-Range",
                    row.filename,
                    human_bytes(held)
                );
                match fetch_range(&row.source_url, held, Some(&if_range)) {
                    Ok(fetched) => {
                        self.finish_resumed_body(id, &row, fetched, Some(held));
                    }
                    Err(e) => {
                        self.downloads.note_held(id, held);
                        fail(
                            self,
                            format!(
                                "Download failed: ranged resume of {} failed ({e}); {} held for retry",
                                row.filename,
                                human_bytes(held)
                            ),
                        );
                    }
                }
            }
            ResumePlan::NotResumable { reason } => {
                self.status = format!("Download cannot resume: {reason}");
            }
        }
    }

    /// Feed a resume/restart response into the streaming
    /// writer: verdict first (206 append / 200 restart /
    /// reject keeps held bytes), then chunked writes,
    /// size+SHA-256 verification and no-clobber publish.
    /// `held` is Some(offset) for a ranged response, None
    /// for a fresh whole-body restart.
    fn finish_resumed_body(
        &mut self,
        id: u64,
        row: &Download,
        fetched: Fetched,
        held: Option<u64>,
    ) {
        let dir = self.downloads_dir_now();
        if fetched.truncated {
            self.downloads.fail(
                id,
                "Download failed: response is larger than the 32 MiB download limit; held bytes kept",
            );
            self.status =
                "Download failed: larger than the 32 MiB download limit; held bytes kept".into();
            self.save_profile();
            return;
        }
        let verdict = match held {
            Some(offset) => {
                range_verdict(fetched.status, &fetched.headers, offset, row.total_bytes)
            }
            None => {
                if (200..300).contains(&fetched.status) {
                    RangeVerdict::RestartFromBody
                } else {
                    RangeVerdict::Reject
                }
            }
        };
        if verdict == RangeVerdict::Reject {
            if let Some(offset) = held {
                self.downloads.note_held(id, offset);
            }
            let msg = format!(
                "Download failed: resume response {} {} was rejected; {} held for retry",
                fetched.status,
                fetched.status_text,
                human_bytes(held.unwrap_or(0))
            );
            self.downloads.fail(id, msg.clone());
            self.status = msg;
            self.save_profile();
            return;
        }
        // Total: Content-Range total on append, body length
        // on restart, recorded total otherwise.
        let range_total = fetched
            .headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case("content-range"))
            .and_then(|(_, v)| parse_content_range(v))
            .and_then(|cr| cr.total);
        let total = match verdict {
            RangeVerdict::Append => range_total
                .or(row.total_bytes)
                .unwrap_or_else(|| held.unwrap_or(0) + fetched.bytes.len() as u64),
            _ => fetched.bytes.len() as u64,
        };
        let (etag, last_modified) = validators_from_headers(&fetched.headers);
        self.downloads
            .note_response(id, Some(total), etag.as_deref(), last_modified.as_deref());
        let streamed = (|| -> std::io::Result<(std::path::PathBuf, String)> {
            let mut part = match held {
                Some(offset) => PartDownload::resume(&dir, &row.filename, offset)?.0,
                None => PartDownload::begin(&dir, &row.filename)?,
            };
            part.apply_verdict(verdict)?;
            for chunk in fetched.bytes.chunks(64 * 1024) {
                part.write_chunk(chunk)?;
            }
            part.finish(Some(total), row.expected_sha256.as_deref())
        })();
        match streamed {
            Ok((path, digest)) => {
                self.downloads
                    .complete_verified(id, total, &path.to_string_lossy(), Some(&digest));
                let how = match verdict {
                    RangeVerdict::Append => {
                        format!("resumed at {} (206 append)", human_bytes(held.unwrap_or(0)))
                    }
                    _ => "restarted from byte 0 (server sent the full body)".to_string(),
                };
                self.status = format!(
                    "Downloaded {} ({}) to {} - {how}",
                    row.filename,
                    human_bytes(total),
                    path.display()
                );
            }
            Err(e) => {
                let held_now = self.held_part_bytes(&row.filename);
                self.downloads.note_held(id, held_now);
                let msg = format!(
                    "Download failed: could not save {}: {e}; {} held for retry",
                    row.filename,
                    human_bytes(held_now)
                );
                self.downloads.fail(id, msg.clone());
                self.status = msg;
            }
        }
        self.save_profile();
    }

    /// Parse + present an already-fetched response (navigation
    /// GET or form POST). Sets self.page / self.page_error.
    /// Returns None when the response became a download.
    fn load_fetched(
        &mut self,
        fetched: Result<Fetched, FetchError>,
        url: &str,
        fallback_title: &str,
    ) -> Option<(String, String)> {
        let download_attr = self.pending_download_attr.take();
        match fetched {
            Ok(fetched) => {
                if let NavigationDisposition::Download { filename, reason } = decide_download(
                    &fetched.final_url,
                    &fetched.content_type,
                    &fetched.headers,
                    download_attr.as_deref(),
                ) {
                    self.handle_download(fetched, filename, reason);
                    return None;
                }
                self.page = None;
                self.page_error = None;
                self.page_scroll = 0.0;
                self.page_scroll_x = 0.0;
                self.scroll_state.clear();
                self.page_scroll_boxes.clear();
                self.scroll_drag = None;
                let is_image = fetched.content_type.starts_with("image/");
                let mut doc = if fetched.is_html {
                    parse_html(&fetched.body, &fetched.final_url)
                } else if is_image {
                    // Top-level image: an image page around the
                    // own decoder, like other browsers.
                    let name = fetched
                        .final_url
                        .rsplit('/')
                        .next()
                        .unwrap_or("image")
                        .split(['?', '#'])
                        .next()
                        .unwrap_or("image");
                    parse_html(
                        &format!(
                            "<html><head><title>{name}</title></head><body style=\"margin:24px;background:#20242c;text-align:center\"><img src=\"{}\" alt=\"{name}\"></body></html>",
                            fetched.final_url.replace('"', "%22")
                        ),
                        &fetched.final_url,
                    )
                } else {
                    Document::from_plain_text(&fetched.body, &fetched.final_url)
                };
                let mut script_navigation = None;
                let mut script_scroll = Vec::new();
                let mut runtime = None;
                self.apply_media_env(&mut doc);
                if fetched.is_html {
                    // Header CSP before any subresource/script:
                    // meta policies were collected at parse,
                    // header policies intersect with them.
                    doc.referrer = std::mem::take(&mut self.pending_document_referrer);
                    doc.apply_response_security_headers(&fetched.headers);
                    // External CSS first (document order), then
                    // webfonts, scripts, then images.
                    doc.load_external_stylesheets();
                    doc.load_webfonts();
                    let (report, page_runtime) = run_document_scripts_with_runtime(&mut doc);
                    doc.load_images();
                    script_navigation = report.navigation;
                    script_scroll = report.scroll_requests;
                    self.script_dialogs.extend(report.alert_messages);
                    runtime = Some(page_runtime);
                } else if is_image {
                    doc.load_images();
                }
                let title = if doc.title.is_empty() {
                    fallback_title.to_string()
                } else {
                    doc.title.clone()
                };
                self.status = if !(200..300).contains(&fetched.status) {
                    format!(
                        "Server returned {} {} for {} (error page shown)",
                        fetched.status, fetched.status_text, fetched.final_url
                    )
                } else if let Some(target) = &script_navigation {
                    format!(
                        "Loaded {}; following script navigation to {target}",
                        fetched.final_url
                    )
                } else if fetched.body_truncated {
                    format!(
                        "Loaded {} (truncated at 2 MiB engine limit)",
                        fetched.final_url
                    )
                } else if fetched.from_cache {
                    format!("Loaded {} (from cache)", fetched.final_url)
                } else {
                    format!("Loaded {}", fetched.final_url)
                };
                self.sync_stores();
                if let Some(fragment) = fetched.final_url.split('#').nth(1) {
                    if !fragment.is_empty() {
                        self.pending_anchor = Some(fragment.to_string());
                    }
                }
                if let Some(target) = script_navigation {
                    self.pending_script_navigation =
                        resolve_url(&fetched.final_url, &target).or(Some(target));
                }
                self.pending_scroll_requests.extend(script_scroll);
                let final_url = fetched.final_url.clone();
                self.page = Some(LoadedPage::new(
                    fetched.final_url,
                    doc,
                    fetched.body_truncated,
                    runtime,
                ));
                Some((final_url, title))
            }
            Err(e) => {
                self.page = None;
                self.page_error = Some(e.to_string());
                self.page_scroll = 0.0;
                self.page_scroll_x = 0.0;
                self.scroll_state.clear();
                self.page_scroll_boxes.clear();
                self.scroll_drag = None;
                self.status = e.to_string();
                Some((url.to_string(), fallback_title.to_string()))
            }
        }
    }

    /// Offline fixture for screenshot QA, labeled in the banner.
    fn load_demo_page(&mut self) {
        self.load_fixture_page(DEMO_PAGE_HTML, DEMO_PAGE_URL);
    }

    /// Offline JS fixture for screenshot QA (--page js): the
    /// heading/list/status only exist after the script runs.
    fn load_js_demo_page(&mut self) {
        self.load_fixture_page(JS_DEMO_HTML, JS_DEMO_URL);
    }

    /// Classes/modules/regex/async + SVG fixture (--page js2).
    fn load_js2_demo_page(&mut self) {
        self.load_fixture_page(JS2_DEMO_HTML, JS2_DEMO_URL);
    }

    /// Flex/grid/images/widgets fixture for screenshot QA.
    fn load_layout_demo_page(&mut self) {
        self.load_fixture_page(LAYOUT_DEMO_HTML, LAYOUT_DEMO_URL);
    }

    /// Floats/positioning/webfont fixture for screenshot QA.
    fn load_posfloat_demo_page(&mut self) {
        self.load_fixture_page(POSFLOAT_DEMO_HTML, POSFLOAT_DEMO_URL);
    }

    /// Selectors/@media/destructuring fixture for screenshot QA.
    fn load_cssmedia_demo_page(&mut self) {
        self.load_fixture_page(CSSMEDIA_DEMO_HTML, CSSMEDIA_DEMO_URL);
    }

    /// Overflow fixture for screenshot QA. Seeds the auto/scroll
    /// boxes partway scrolled (as a wheel/drag would leave them)
    /// so the render shows translated content and mid-track
    /// thumbs, not just top-anchored bars.
    fn load_overflow_demo_page(&mut self) {
        self.load_fixture_page(OVERFLOW_DEMO_HTML, OVERFLOW_DEMO_URL);
        if let Some(page) = &self.page {
            let layout = layout_document_viewport(
                &page.doc,
                1180.0,
                640.0,
                1.0,
                &approx_measure,
                &self.form_state,
            );
            for b in &layout.scroll_boxes {
                self.scroll_state
                    .set(&b.key, b.max_x() * 0.4, b.max_y() * 0.45);
            }
        }
    }

    /// Root-propagation + inline-block overflow fixture for
    /// screenshot QA (--page rootoverflow). Seeds the
    /// auto/scroll chips partway scrolled, like the overflow
    /// fixture; the page itself demonstrates propagated
    /// overflow-x:hidden (wide banner cut, no h-bar) and
    /// overflow-y:scroll (v-bar despite fitting).
    fn load_root_overflow_demo_page(&mut self) {
        self.load_fixture_page(ROOT_OVERFLOW_DEMO_HTML, ROOT_OVERFLOW_DEMO_URL);
        if let Some(page) = &self.page {
            let layout = layout_document_viewport(
                &page.doc,
                1180.0,
                640.0,
                1.0,
                &approx_measure,
                &self.form_state,
            );
            for b in &layout.scroll_boxes {
                self.scroll_state
                    .set(&b.key, b.max_x() * 0.4, b.max_y() * 0.45);
            }
        }
    }

    /// Point a document's `@media`/`matchMedia` environment at
    /// the current canvas size and shell theme. Called before
    /// scripts run and again at draw time (resize/theme change
    /// re-evaluates CSS; already-run scripts keep the env they
    /// saw, and matchMedia listeners are not fired yet).
    /// Border-radius fixture for screenshot QA (--page
    /// radius). Seeds the auto scroller/chip partway
    /// scrolled, like the overflow fixture, so bars show
    /// inside the rounded clip.
    fn load_radius_demo_page(&mut self) {
        self.load_fixture_page(RADIUS_DEMO_HTML, RADIUS_DEMO_URL);
        if let Some(page) = &self.page {
            let layout = layout_document_viewport(
                &page.doc,
                1180.0,
                640.0,
                1.0,
                &approx_measure,
                &self.form_state,
            );
            for b in &layout.scroll_boxes {
                self.scroll_state
                    .set(&b.key, b.max_x() * 0.4, b.max_y() * 0.45);
            }
        }
    }

    /// CSS containment fixture for screenshot QA (--page
    /// contain). Seeds the paint+overflow:auto box partway
    /// scrolled, like the overflow fixture; the page itself
    /// demonstrates paint clipping, layout float/abs/fixed
    /// containment, strict/placeholder sizing, and body
    /// containment disabling overflow propagation.
    fn load_contain_demo_page(&mut self) {
        self.load_fixture_page(CONTAIN_DEMO_HTML, CONTAIN_DEMO_URL);
        if let Some(page) = &self.page {
            let layout = layout_document_viewport(
                &page.doc,
                1180.0,
                640.0,
                1.0,
                &approx_measure,
                &self.form_state,
            );
            for b in &layout.scroll_boxes {
                self.scroll_state
                    .set(&b.key, b.max_x() * 0.4, b.max_y() * 0.45);
            }
        }
    }

    /// Fetch/FormData/URLSearchParams fixture (--page fetch):
    /// rows only exist after the async script settles.
    fn load_fetch_demo_page(&mut self) {
        self.load_fixture_page(FETCH_DEMO_HTML, FETCH_DEMO_URL);
    }

    /// Promise combinators fixture (--page promise): rows only
    /// exist after the async script settles.
    fn load_promise_demo_page(&mut self) {
        self.load_fixture_page(PROMISE_DEMO_HTML, PROMISE_DEMO_URL);
    }

    /// Media Queries 4 fixture (--page mediaqueries): rows
    /// turn green only when their condition really matches.
    fn load_media_queries_demo_page(&mut self) {
        self.load_fixture_page(MEDIA_QUERIES_DEMO_HTML, MEDIA_QUERIES_DEMO_URL);
    }

    /// Generated content / opacity / text-transform fixture
    /// (--page cssgen).
    /// CSS animations/transitions clock fixture (--page
    /// cssanim). Pin a frame with CRABBY_BROWSER_ANIM_MS for
    /// deterministic screenshot QA.
    fn load_css_anim_demo_page(&mut self) {
        self.load_fixture_page(CSS_ANIM_DEMO_HTML, CSS_ANIM_DEMO_URL);
    }

    /// Web Animations API fixture (--page webanim, Leap-22).
    /// Pin a frame with CRABBY_BROWSER_ANIM_MS.
    fn load_web_anim_demo_page(&mut self) {
        self.load_fixture_page(WEB_ANIM_DEMO_HTML, WEB_ANIM_DEMO_URL);
    }

    fn load_css_generated_demo_page(&mut self) {
        self.load_fixture_page(CSS_GENERATED_DEMO_HTML, CSS_GENERATED_DEMO_URL);
    }

    /// CSS custom properties fixture (--page cssvars): rows
    /// turn green only when their var() really resolves.
    fn load_css_variables_demo_page(&mut self) {
        self.load_fixture_page(CSS_VARIABLES_DEMO_HTML, CSS_VARIABLES_DEMO_URL);
    }

    /// CSS calc() fixture (--page csscalc): bars sized only by
    /// calc()/min()/clamp() expressions.
    fn load_css_calc_demo_page(&mut self) {
        self.load_fixture_page(CSS_CALC_DEMO_HTML, CSS_CALC_DEMO_URL);
    }

    /// CSS hsl()/hwb() fixture (--page csscolors): swatches
    /// painted only by functional color notations.
    fn load_css_colors_demo_page(&mut self) {
        self.load_fixture_page(CSS_COLORS_DEMO_HTML, CSS_COLORS_DEMO_URL);
    }

    /// Map/Set collections fixture (--page mapset): rows only
    /// exist after the script runs.
    fn load_map_set_demo_page(&mut self) {
        self.load_fixture_page(MAP_SET_DEMO_HTML, MAP_SET_DEMO_URL);
    }

    /// Service-worker fixture (--page sw, Leap-18/19): seeds an
    /// in-memory registration + cache on the fixture origin
    /// (demo/render runs never open the profile, so nothing
    /// persists), then loads the fixture page whose script
    /// reads the real controller/registration/caches and
    /// fetches through the worker. Labeled in the page note.
    fn load_sw_demo_page(&mut self) {
        use crabby_browser::service_worker as sw;
        let scope = "https://sw-demo.example/";
        if sw::sw_registration_by_scope(scope).is_none() {
            let request = sw::RegistrationRequest {
                scope: scope.to_string(),
                script_url: "https://sw-demo.example/sw.js".to_string(),
            };
            let source = "self.addEventListener('fetch', (e) => {\
                e.respondWith(caches.match(e.request).then((hit) =>\
                  hit || new Response('from-worker',\
                    { headers: { 'Content-Type': 'text/plain' } })));\
              });\
              self.addEventListener('message', (e) => {\
                if (e.ports && e.ports[0]) {\
                  e.ports[0].postMessage('hello from worker port');\
                } else if (e.source) {\
                  e.source.postMessage({ echo: e.data });\
                }\
              });\
              const bc = new BroadcastChannel('crabby-sw-demo');\
              bc.onmessage = (e) => { bc.postMessage('heard ' + e.data); };";
            if sw::sw_register(&request, source.to_string()).is_ok() {
                sw::sw_install_succeeded(scope, false, false);
                sw::sw_activate_succeeded(scope);
                sw::sw_claim(scope);
                let _ = sw::cache_put(
                    "https://sw-demo.example",
                    "v1",
                    "GET",
                    "https://sw-demo.example/offline.html",
                    sw::CachedResponse {
                        status: 200,
                        headers: vec![("content-type".into(), "text/plain".into())],
                        body: b"offline-page served from Cache Storage".to_vec(),
                    },
                );
                let _ = sw::sw_preload_set(scope, Some(true), None);
            }
        }
        self.load_fixture_page(SW_DEMO_HTML, SW_DEMO_URL);
        self.status =
            "Service worker fixture: seeded offline worker (demo seed, not persisted)".into();
    }

    fn apply_media_env(&self, doc: &mut Document) {
        doc.set_media_env(
            self.viewport.0,
            self.viewport.1,
            matches!(self.theme.kind, ThemeKind::Dark | ThemeKind::Glass),
        );
        doc.set_media_resolution(self.session.active().zoom);
    }

    fn load_fixture_page(&mut self, html: &str, url: &str) {
        self.page_error = None;
        self.page_scroll = 0.0;
        self.page_scroll_x = 0.0;
        let mut doc = parse_html(html, url);
        self.apply_media_env(&mut doc);
        doc.load_external_stylesheets();
        doc.load_webfonts();
        let (report, runtime) = run_document_scripts_with_runtime(&mut doc);
        self.script_dialogs.extend(report.alert_messages);
        self.pending_scroll_requests.extend(report.scroll_requests);
        doc.load_images();
        let title = doc.title.clone();
        self.page = Some(LoadedPage::new(url.to_string(), doc, false, Some(runtime)));
        self.navigate_entry(NavEntry::new(url, title));
        self.session.active_mut().load_state = LoadState::Ready;
        self.status = "Demo fixture rendered by the engine slice (offline)".into();
        self.sync_address();
    }

    fn finish_load(&mut self) {
        self.session.active_mut().load_state = if self.page.is_some() {
            LoadState::Ready
        } else {
            LoadState::Blocked
        };
    }

    /// Recompute address-bar suggestions from local stores
    /// (Leap-7). Local only: no autocomplete network request.
    fn refresh_omnibox(&mut self) {
        if self.address_focused {
            let typed = self.address.clone();
            self.omnibox.refresh(
                &typed,
                &self.history,
                &self.bookmarks,
                &self.reading_list,
                self.privacy.search_engine,
            );
        } else {
            self.omnibox.close();
        }
    }

    fn navigate_input(&mut self, input: &str) {
        self.omnibox.close();
        if !self.following_script_nav {
            self.script_nav_chain.clear();
            self.pending_script_navigation = None;
        }
        match parse_address(input, self.privacy.search_engine) {
            Address::Internal(page) => {
                self.page = None;
                self.page_error = None;
                self.status = page.title().into();
                self.navigate_entry(NavEntry::new(page.url(), page.title()));
            }
            Address::Web(mut url) => {
                // Typing the current page URL with a #fragment
                // scrolls instead of reloading.
                let typed = url.display();
                let current = self.session.active().current.url.clone();
                let strip_frag = |u: &str| u.split('#').next().unwrap_or(u).to_string();
                if self.page_for_current().is_some()
                    && typed.contains('#')
                    && strip_frag(&typed) == strip_frag(&current)
                {
                    self.navigate_link(&typed, None, None, &[]);
                    self.address_focused = false;
                    self.sync_address();
                    return;
                }
                let mut note = String::new();
                if self
                    .privacy
                    .should_upgrade_to_https(&url.scheme, url.is_local())
                {
                    url.scheme = "https".into();
                    note = "Upgraded to HTTPS (HTTPS-only mode). ".into();
                }
                let fallback = url.host_label().to_string();
                if let Some((final_url, title)) = self.load_url(&url.display(), &fallback) {
                    self.navigate_entry(NavEntry::new(final_url, title));
                    self.finish_load();
                    if !note.is_empty() && self.page.is_some() {
                        self.status = format!("{note}{}", self.status);
                    }
                }
            }
            Address::Data { url } => {
                if let Some((final_url, title)) = self.load_url(&url, "Data page") {
                    self.navigate_entry(NavEntry::new(final_url, title));
                    self.finish_load();
                }
            }
            Address::Search { query, url } => {
                let fallback = format!("{query} - Search");
                if let Some((final_url, title)) = self.load_url(&url.display(), &fallback) {
                    self.navigate_entry(NavEntry::new(final_url, title));
                    self.finish_load();
                }
            }
            Address::Invalid { reason, .. } => {
                self.status = reason;
                self.session.active_mut().load_state = LoadState::Blocked;
            }
        }
        self.address_focused = false;
        self.sync_address();
        self.follow_script_navigation();
    }

    /// Follow `location.href = ...` navigations with loop
    /// protection (max 5 hops, no repeats in one chain).
    fn follow_script_navigation(&mut self) {
        while let Some(target) = self.pending_script_navigation.take() {
            if is_blocked_link(&target) {
                self.status =
                    format!("Script navigation to a blocked scheme was refused: {target}");
                return;
            }
            if self.script_nav_chain.len() >= 5 || self.script_nav_chain.contains(&target) {
                self.status = format!("Script navigation stopped (loop protection): {target}");
                return;
            }
            self.script_nav_chain.push(target.clone());
            let policy = self
                .page
                .as_ref()
                .map(|page| page.doc.referrer_policy)
                .unwrap_or_default();
            self.pending_initiator = Some((self.session.active().current.url.clone(), policy));
            self.following_script_nav = true;
            self.navigate_input(&target);
            self.following_script_nav = false;
            self.pending_initiator = None;
        }
    }

    /// Fire coalesced `scroll`/`scrollend` events queued by
    /// shell scrolls (wheel/drag/keyboard/layout clamp) synced
    /// into the realm during draw. Called from the event loop
    /// after input handling, never during draw. Handler scroll
    /// requests queue for the next layout like any dispatch.
    fn dispatch_pending_scroll_events(&mut self) {
        let Some(page) = self.page.as_mut() else {
            return;
        };
        if !page
            .runtime
            .as_ref()
            .map(|runtime| runtime.has_pending_scroll_events())
            .unwrap_or(false)
        {
            return;
        }
        let Some(runtime) = page.runtime.take() else {
            return;
        };
        let (outcome, runtime) = dispatch_scroll_events(&mut page.doc, runtime);
        page.runtime = Some(runtime);
        let page_url = page.url.clone();
        self.script_dialogs.extend(outcome.alerts.iter().cloned());
        if let Some(target) = &outcome.navigation {
            self.pending_script_navigation =
                resolve_url(&page_url, target).or_else(|| Some(target.clone()));
        }
        self.pending_scroll_requests
            .extend(outcome.scroll_requests.iter().cloned());
        if let Some(first) = outcome.errors.first() {
            self.status = format!("Script error: {first}");
        }
        if self.pending_script_navigation.is_some() {
            self.follow_script_navigation();
        }
    }

    /// Dispatch one input event into the loaded page's JS
    /// runtime. Queues alert dialogs, records script
    /// navigation for following, and surfaces handler errors
    /// in the status bar.
    fn dispatch_page(
        &mut self,
        path: Option<&[usize]>,
        event: &str,
        key: Option<&str>,
        value: Option<&str>,
    ) -> DispatchOutcome {
        let Some(page) = self.page.as_mut() else {
            return DispatchOutcome::default();
        };
        let Some(runtime) = page.runtime.take() else {
            return DispatchOutcome::default();
        };
        let (outcome, runtime) =
            dispatch_page_event(&mut page.doc, runtime, path, event, key, value);
        page.runtime = Some(runtime);
        let page_url = page.url.clone();
        self.script_dialogs.extend(outcome.alerts.iter().cloned());
        if let Some(target) = &outcome.navigation {
            self.pending_script_navigation =
                resolve_url(&page_url, target).or_else(|| Some(target.clone()));
        }
        self.pending_scroll_requests
            .extend(outcome.scroll_requests.iter().cloned());
        if let Some(first) = outcome.errors.first() {
            self.status = format!("Script error: {first}");
        }
        outcome
    }

    /// Leap-21: tick the page animation clock at the current
    /// frame time and dispatch due animation/transition
    /// events into the page realm (handlers may mutate the
    /// DOM, which the following layout then paints; a class
    /// change from a handler starts its transition on the
    /// next tick). Returns the frame time for layout.
    fn tick_animations(&mut self) -> f64 {
        // Only the visible page clocks; a backgrounded page
        // freezes (its epoch keeps running, so on return the
        // clock reconciles in one tick, events coalesced).
        if self.page_for_current().is_none() {
            return self.page.as_ref().map(|p| p.anim_now_ms()).unwrap_or(0.0);
        }
        let now_ms = self.page.as_ref().map(|p| p.anim_now_ms()).unwrap_or(0.0);
        // Screenshot QA pins the clock: step in 50ms frames
        // from load to the pinned time, dispatching each
        // frame's events before the next tick, exactly as the
        // live loop would -- so handler class changes start
        // their transitions and mid-transition frames paint.
        let pinned = std::env::var("CRABBY_BROWSER_ANIM_MS").is_ok();
        let steps: Vec<f64> = if pinned {
            let mut steps = Vec::new();
            let mut t = 0.0;
            while t < now_ms && steps.len() < 2000 {
                steps.push(t);
                t += 50.0;
            }
            steps.push(now_ms);
            steps
        } else {
            vec![now_ms]
        };
        for step_ms in steps {
            let events = {
                let Some(page) = self.page.as_mut() else {
                    return now_ms;
                };
                if pinned && page.anim_seeded && step_ms < now_ms {
                    continue;
                }
                // Adopt script animations created since the
                // last frame (Leap-22) before ticking, so
                // they sample into this frame's layout.
                if let Some(runtime) = &page.runtime {
                    let handles = runtime.web_animation_handles();
                    page.anim.adopt_web_animations(&handles);
                }
                page.anim.tick(&page.doc, step_ms)
            };
            for event in events {
                self.dispatch_anim_event(&event);
            }
            self.drain_web_animation_events(step_ms);
        }
        if pinned {
            if let Some(page) = self.page.as_mut() {
                page.anim_seeded = true;
            }
        }
        if self.pending_script_navigation.is_some() {
            self.follow_script_navigation();
        }
        now_ms
    }

    /// Dispatch one clock event into the page realm with the
    /// AnimationEvent/TransitionEvent field shape.
    fn dispatch_anim_event(&mut self, event: &AnimEvent) {
        let detail = if event.kind.is_animation() {
            vec![
                (
                    "animationName".to_string(),
                    EventDetailValue::Str(event.name.clone()),
                ),
                (
                    "elapsedTime".to_string(),
                    EventDetailValue::Num(event.elapsed_ms / 1000.0),
                ),
                (
                    "pseudoElement".to_string(),
                    EventDetailValue::Str(String::new()),
                ),
            ]
        } else {
            vec![
                (
                    "propertyName".to_string(),
                    EventDetailValue::Str(event.name.clone()),
                ),
                (
                    "elapsedTime".to_string(),
                    EventDetailValue::Num(event.elapsed_ms / 1000.0),
                ),
                (
                    "pseudoElement".to_string(),
                    EventDetailValue::Str(String::new()),
                ),
            ]
        };
        let Some(page) = self.page.as_mut() else {
            return;
        };
        let Some(runtime) = page.runtime.take() else {
            return;
        };
        let (outcome, runtime) = dispatch_page_event_detailed(
            &mut page.doc,
            runtime,
            Some(&event.path),
            event.kind.event_type(),
            None,
            None,
            &detail,
        );
        page.runtime = Some(runtime);
        let page_url = page.url.clone();
        self.script_dialogs.extend(outcome.alerts.iter().cloned());
        if let Some(target) = &outcome.navigation {
            self.pending_script_navigation =
                resolve_url(&page_url, target).or_else(|| Some(target.clone()));
        }
        self.pending_scroll_requests
            .extend(outcome.scroll_requests.iter().cloned());
        if let Some(first) = outcome.errors.first() {
            self.status = format!("Script error: {first}");
        }
    }

    /// Leap-22: dispatch queued script-animation
    /// finish/cancel events (and settle finished promises)
    /// into the page realm at the frame's timeline time.
    /// Handlers may mutate the DOM or start new animations;
    /// both paint on the following layout.
    fn drain_web_animation_events(&mut self, step_ms: f64) {
        let Some(page) = self.page.as_mut() else {
            return;
        };
        if !page
            .runtime
            .as_ref()
            .map(|runtime| runtime.has_web_animations())
            .unwrap_or(false)
        {
            return;
        }
        let Some(runtime) = page.runtime.take() else {
            return;
        };
        let (outcome, runtime) = drain_page_animations(&mut page.doc, runtime, step_ms);
        page.runtime = Some(runtime);
        let page_url = page.url.clone();
        self.script_dialogs.extend(outcome.alerts.iter().cloned());
        if let Some(target) = &outcome.navigation {
            self.pending_script_navigation =
                resolve_url(&page_url, target).or_else(|| Some(target.clone()));
        }
        self.pending_scroll_requests
            .extend(outcome.scroll_requests.iter().cloned());
        if let Some(first) = outcome.errors.first() {
            self.status = format!("Script error: {first}");
        }
    }

    /// Event-loop wake timeout: 16ms frame cadence while the
    /// page clock has active-phase work, one wake at a long
    /// delay's end, otherwise the idle 200ms poll.
    fn animation_timeout(&self) -> Duration {
        let Some(page) = self.page_for_current() else {
            return Duration::from_millis(200);
        };
        let now_ms = page.anim_now_ms();
        match page.anim.next_wakeup_ms(now_ms) {
            Some(wake) => {
                let wait = (wake - now_ms).clamp(1.0, 200.0);
                Duration::from_millis(wait as u64)
            }
            None => Duration::from_millis(200),
        }
    }

    /// A clock wake came due (timeout with no input event):
    /// repaint so the next frame samples and dispatches.
    fn animations_due(&self) -> bool {
        let Some(page) = self.page_for_current() else {
            return false;
        };
        page.anim.has_active(page.anim_now_ms())
    }

    fn dispatch_control(&mut self, control: &ControlHit, event: &str) -> DispatchOutcome {
        let value = self
            .form_state
            .values
            .get(&control.key)
            .cloned()
            .unwrap_or_else(|| control.value.clone());
        let outcome = self.dispatch_page(Some(&control.path), event, None, Some(&value));
        // Script may have rewritten the control's value.
        if let Some(page) = &self.page {
            if let Some(el) = element_at_path(&page.doc.root, &control.path) {
                if let Some(v) = el.attr("value") {
                    if v != value {
                        self.form_state.set_value(&control.key, v.to_string());
                    }
                }
            }
        }
        outcome
    }

    fn dispatch_control_by_key(&mut self, key: &str, event: &str) {
        if let Some(control) = self
            .control_rects
            .iter()
            .find(|(_, c)| c.key == key)
            .map(|(_, c)| c.clone())
        {
            self.dispatch_control(&control, event);
            self.follow_script_navigation();
        }
    }

    /// Link click from a rendered page. Script/data links and
    /// other non-navigable schemes are refused, never run.
    fn navigate_link(
        &mut self,
        url: &str,
        download: Option<String>,
        element_policy: Option<ReferrerPolicy>,
        path: &[usize],
    ) {
        // Page click handlers run first; preventDefault (or
        // `return false`) stops the navigation.
        if !path.is_empty() {
            let outcome = self.dispatch_page(Some(path), "click", None, None);
            if outcome.default_prevented {
                self.follow_script_navigation();
                return;
            }
            if self.pending_script_navigation.is_some() {
                self.follow_script_navigation();
                return;
            }
        }
        if is_blocked_link(url) {
            self.status = self.tr("blocked_link");
            return;
        }
        if url.starts_with("crabby://") {
            self.navigate_input(url);
            return;
        }
        // Fragment-only navigation stays on the loaded page and
        // scrolls to the anchor (applied on next layout, when
        // anchor positions are known).
        let current = self.session.active().current.url.clone();
        let strip_frag = |u: &str| u.split('#').next().unwrap_or(u).to_string();
        if strip_frag(url) == strip_frag(&current) && url.contains('#') {
            let fragment = url.split('#').nth(1).unwrap_or("").to_string();
            let title = self.session.active().title().to_string();
            self.navigate_entry(NavEntry::new(url, title));
            self.pending_anchor = Some(fragment);
            self.sync_address();
            return;
        }
        let policy = element_policy.unwrap_or_else(|| {
            self.page
                .as_ref()
                .map(|page| page.doc.referrer_policy)
                .unwrap_or_default()
        });
        self.pending_initiator = Some((self.session.active().current.url.clone(), policy));
        self.pending_download_attr = download;
        self.navigate_input(url);
        self.pending_initiator = None;
        self.pending_download_attr = None;
    }

    fn go(&mut self, delta: isize) {
        let tab = self.session.active_mut();
        let moved = if delta < 0 {
            tab.go_back().map(|e| e.url.clone())
        } else {
            tab.go_forward().map(|e| e.url.clone())
        };
        if let Some(url) = moved {
            self.reader_open = false;
            self.snapshot_reader = None;
            self.page_scroll = 0.0;
            self.page_scroll_x = 0.0;
            if url.starts_with("crabby://") {
                self.page = None;
                self.page_error = None;
                self.status = url;
            } else {
                // Back/forward reloads through the HTTP cache.
                let fallback = self.session.active().title().to_string();
                let _ = self.load_url(&url, &fallback);
                self.finish_load();
            }
            self.sync_address();
            self.refresh_find();
        }
    }

    /// Text the find bar searches: the internal page's own words.
    fn page_for_current(&self) -> Option<&LoadedPage> {
        let url = &self.session.active().current.url;
        self.page.as_ref().filter(|page| &page.url == url)
    }

    fn page_text(&self) -> String {
        if self.reader_open {
            return self.reader_text();
        }
        if let Some(page) = self.page_for_current() {
            return page.doc.plain_text();
        }
        match self.current_internal() {
            Some(InternalPage::Start) => {
                "Crabby Browser Search or enter web address Shortcuts CrabbyFiles \
                 Engine status Tabs history bookmarks downloads find privacy are real. \
                 Simple pages render with the minimal engine slice and a JavaScript subset. \
                 Privacy Tracking protection No telemetry"
                    .into()
            }
            Some(InternalPage::History) => self
                .history
                .entries()
                .iter()
                .map(|e| format!("{} {}", e.title, e.url))
                .collect::<Vec<_>>()
                .join("\n"),
            Some(InternalPage::Bookmarks) => self
                .bookmarks
                .items()
                .iter()
                .map(|b| format!("{} {}", b.title, b.url))
                .collect::<Vec<_>>()
                .join("\n"),
            Some(InternalPage::ReadingList) => self
                .reading_list
                .items()
                .iter()
                .map(|i| format!("{} {}", i.title, i.url))
                .collect::<Vec<_>>()
                .join("\n"),
            Some(InternalPage::Downloads) => self
                .downloads
                .items()
                .iter()
                .map(|d| format!("{} {}", d.filename, d.state.label()))
                .collect::<Vec<_>>()
                .join("\n"),
            Some(InternalPage::Settings) => {
                "Settings Privacy Tracking protection Cookies Do Not Track HTTPS only Clear data"
                    .into()
            }
            Some(InternalPage::Permissions) => self
                .site_permissions
                .site_rows("", now_secs())
                .iter()
                .map(|r| format!("{} {} {}", r.origin, r.kind.label(), r.decision.label()))
                .collect::<Vec<_>>()
                .join("\n"),
            Some(InternalPage::About) => {
                "About Crabby Browser Pure Rust Own UI engine Minimal HTML CSS engine slice".into()
            }
            None => format!(
                "{} {} Page not loaded Reader",
                self.session.active().title(),
                self.session.active().current.url
            ),
        }
    }

    fn reader_text(&self) -> String {
        if let Some(page) = self.page_for_current() {
            let mut text = page.doc.title.clone();
            for para in page.doc.reader_paragraphs() {
                text.push_str("\n\n");
                text.push_str(&para);
            }
            text
        } else {
            extract_reader(SAMPLE_ARTICLE).plain_text()
        }
    }

    fn refresh_find(&mut self) {
        if self.find_open && !self.find.query.is_empty() {
            let query = self.find.query.clone();
            let text = self.page_text();
            self.find.search(&text, &query);
        }
    }

    fn stash_scroll(&mut self) {
        self.session.active_mut().scroll = self.page_scroll;
    }
    fn restore_scroll(&mut self) {
        self.page_scroll = self.session.active().scroll;
    }
    /// Wheel over the page: the innermost overflow box under
    /// the pointer that can still move in the wheel direction
    /// consumes it (48px per line, same as page scroll);
    /// otherwise the wheel bubbles to the page. Returns true
    /// when a box consumed it.
    fn wheel_over_page(&mut self, pt: Point, delta_x: f32, delta_y: f32) -> bool {
        let (dx, dy) = (delta_x * 48.0, delta_y * 48.0);
        let target = self
            .page_scroll_boxes
            .iter()
            .rev()
            .find(|b| {
                b.contains(pt.x, pt.y)
                    && ((dy > 0.0 && b.scroll_y < b.max_y() - 0.5)
                        || (dy < 0.0 && b.scroll_y > 0.5)
                        || (dx > 0.0 && b.scroll_x < b.max_x() - 0.5)
                        || (dx < 0.0 && b.scroll_x > 0.5))
            })
            .cloned();
        match target {
            Some(b) => {
                self.scroll_state.set(
                    &b.key,
                    (b.scroll_x + dx).clamp(0.0, b.max_x()),
                    (b.scroll_y + dy).clamp(0.0, b.max_y()),
                );
                true
            }
            None => false,
        }
    }

    /// Mouse-down on a scrollbar: thumb starts a drag, track
    /// pages toward the click (one page per click; hold-to-
    /// repeat is not modeled). Returns true when a bar was hit,
    /// so links/controls under the bar do not also fire.
    fn scrollbar_mouse_down(&mut self, pt: Point) -> bool {
        let hit = self
            .page_scroll_boxes
            .iter()
            .rev()
            .find_map(|b| b.scrollbar_hit(pt.x, pt.y).map(|h| (b.clone(), h)));
        let Some((b, hit)) = hit else {
            return false;
        };
        match hit {
            ScrollbarHit::VerticalThumb => {
                let thumb = b.vbar_thumb().expect("thumb hit implies thumb");
                self.scroll_drag = Some(ScrollDrag {
                    key: b.key.clone(),
                    vertical: true,
                    grab: pt.y - thumb.y,
                });
            }
            ScrollbarHit::HorizontalThumb => {
                let thumb = b.hbar_thumb().expect("thumb hit implies thumb");
                self.scroll_drag = Some(ScrollDrag {
                    key: b.key.clone(),
                    vertical: false,
                    grab: pt.x - thumb.x,
                });
            }
            ScrollbarHit::VerticalTrackBefore | ScrollbarHit::VerticalTrackAfter => {
                let page = b.h * 0.9;
                let dy = if hit == ScrollbarHit::VerticalTrackBefore {
                    -page
                } else {
                    page
                };
                self.scroll_state
                    .set(&b.key, b.scroll_x, (b.scroll_y + dy).clamp(0.0, b.max_y()));
            }
            ScrollbarHit::HorizontalTrackBefore | ScrollbarHit::HorizontalTrackAfter => {
                let page = b.w * 0.9;
                let dx = if hit == ScrollbarHit::HorizontalTrackBefore {
                    -page
                } else {
                    page
                };
                self.scroll_state
                    .set(&b.key, (b.scroll_x + dx).clamp(0.0, b.max_x()), b.scroll_y);
            }
        }
        true
    }

    /// Pointer moved during a thumb drag: map the thumb start
    /// back through the engine geometry to a scroll offset.
    fn scrollbar_drag_to(&mut self, pt: Point) {
        let Some(drag) = &self.scroll_drag else {
            return;
        };
        let (key, vertical, grab) = (drag.key.clone(), drag.vertical, drag.grab);
        let Some(b) = self
            .page_scroll_boxes
            .iter()
            .find(|b| b.key == key)
            .cloned()
        else {
            return;
        };
        if vertical {
            if let Some(track) = b.vbar_track() {
                let offset =
                    scrollbar_offset_for_thumb(track.h, b.h, b.content_h, pt.y - grab - track.y);
                self.scroll_state.set(&b.key, b.scroll_x, offset);
            }
        } else if let Some(track) = b.hbar_track() {
            let offset =
                scrollbar_offset_for_thumb(track.w, b.w, b.content_w, pt.x - grab - track.x);
            self.scroll_state.set(&b.key, offset, b.scroll_y);
        }
    }

    fn apply_zoom_step(&mut self, delta: i16) {
        if delta > 0 {
            self.session.active_mut().zoom_in();
        } else if delta < 0 {
            self.session.active_mut().zoom_out();
        } else {
            self.session.active_mut().set_zoom(1.0);
        }
        let (url, zoom) = {
            let tab = self.session.active();
            (tab.current.url.clone(), tab.zoom)
        };
        self.site_zoom.set(&url, zoom);
        self.status = format!("{} {}", self.tr("zoom"), self.session.active().zoom_label());
    }

    /// Title + paragraphs the print model paginates: reader
    /// extraction for web pages, the page's own words internally.
    fn print_document(&self) -> (String, Vec<String>) {
        if let Some(page) = self.page_for_current() {
            let title = if page.doc.title.is_empty() {
                self.session.active().title().to_string()
            } else {
                page.doc.title.clone()
            };
            return (title, page.doc.reader_paragraphs());
        }
        let title = self.session.active().title().to_string();
        let paras = self
            .page_text()
            .lines()
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty())
            .collect();
        (title, paras)
    }

    fn save_pdf(&mut self) {
        let (title, paras) = self.print_document();
        let pages = paginate(&self.print_settings, &title, &paras);
        let selected = match parse_page_range(&self.print_settings.range_text, pages.len()) {
            Ok(sel) => sel,
            Err(e) => {
                self.status = e;
                return;
            }
        };
        let url = self.session.active().current.url.clone();
        let out = render_pdf(&self.print_settings, &title, &url, &pages, &selected);
        let dir = std::env::var_os("HOME")
            .map(|h| std::path::PathBuf::from(h).join("Downloads"))
            .filter(|d| d.is_dir())
            .or_else(|| self.profile_dir.clone())
            .unwrap_or_else(|| std::path::PathBuf::from("."));
        let stem = sanitize_filename(&title);
        let stem = if stem.is_empty() || stem == "download" {
            "crabby-page".to_string()
        } else {
            stem.trim_end_matches(".pdf").to_string()
        };
        let mut path = dir.join(format!("{stem}.pdf"));
        let mut n = 2;
        while path.exists() {
            path = dir.join(format!("{stem} ({n}).pdf"));
            n += 1;
        }
        match std::fs::write(&path, &out.bytes) {
            Ok(()) => {
                self.print_open = false;
                self.status = if out.replaced_chars > 0 {
                    format!(
                        "Saved {} page(s) to {} ({} characters outside Latin-1 became ?)",
                        out.pages_written,
                        path.display(),
                        out.replaced_chars
                    )
                } else {
                    format!("Saved {} page(s) to {}", out.pages_written, path.display())
                };
            }
            Err(e) => self.status = format!("Could not save PDF: {e}"),
        }
    }

    /// Persist the profile (real runs only). Failures surface in
    /// the status bar instead of being silently dropped.
    /// Throttled save for the event loop: mouse-move redraws
    /// must not fsync the profile dozens of times a second.
    fn save_profile_throttled(&mut self) {
        let due = self
            .last_profile_save
            .map(|t| t.elapsed() >= Duration::from_secs(2))
            .unwrap_or(true);
        if due {
            self.save_profile();
        }
    }

    /// Final save on window close: this is the only place
    /// clear-on-exit applies (it used to clear cookies/cache on
    /// every interaction save, defeating both).
    fn save_profile_on_exit(&mut self) {
        if self.profile_dir.is_some() && self.privacy.clear_on_exit {
            // What the settings row promises: history, cookies,
            // cache and site storage. The session is reset too,
            // or restored tabs would resurrect the very URLs
            // history-clearing was meant to erase. Bookmarks,
            // the reading list, settings and the downloads list
            // are user-kept data and stay.
            clear_cookies();
            clear_cache();
            clear_web_storage();
            clear_service_workers();
            crabby_browser::sw_drop_all_worker_realms();
            self.history.clear();
            self.session = Session::new();
            self.sync_stores();
        }
        self.save_profile();
    }

    fn save_profile(&mut self) {
        let Some(dir) = self.profile_dir.clone() else {
            return;
        };
        self.last_profile_save = Some(std::time::Instant::now());
        let profile = Profile {
            history: self.history.clone(),
            bookmarks: self.bookmarks.clone(),
            reading_list: self.reading_list.clone(),
            site_permissions: self.site_permissions.clone(),
            downloads: self.downloads.clone(),
            privacy: self.privacy.clone(),
            session: Some(self.session.clone()),
            reader_prefs: self.reader_prefs,
            site_zoom: self.site_zoom.clone(),
            theme: Some(
                match self.theme.kind {
                    ThemeKind::Light => "light",
                    ThemeKind::Dark => "dark",
                    ThemeKind::Glass => "glass",
                }
                .to_string(),
            ),
            language: Some(self.locale.tag()),
            skipped_lines: 0,
        };
        if let Err(e) = profile.save_to(&dir) {
            self.status = format!("Profile could not be saved: {e}");
        }
    }

    /// Load a saved profile into this app. Returns a status note.
    fn load_profile(&mut self, dir: std::path::PathBuf) -> String {
        self.profile_dir = Some(dir.clone());
        // Persistent cookies + HTTP cache live under the profile
        // directory. This is the only path that writes them to
        // disk; demo/render runs never reach here, so screenshot
        // QA stays deterministic and profile-free.
        let mut net_note = match open_net_state(&dir) {
            Ok(()) => None,
            Err(e) => Some(format!("Cookie/cache storage unavailable: {e}")),
        };
        if let Err(e) = open_web_storage(&dir) {
            net_note = Some(format!("Site storage unavailable: {e}"));
        }
        if let Err(e) = open_service_workers(&dir) {
            net_note = Some(format!("Service worker storage unavailable: {e}"));
        }
        match Profile::load_from(&dir) {
            Ok(profile) => {
                let restored = !profile.history.is_empty()
                    || !profile.bookmarks.is_empty()
                    || !profile.reading_list.is_empty()
                    || profile.session.is_some();
                if !profile.history.is_empty() {
                    self.history = profile.history;
                }
                if !profile.bookmarks.is_empty() {
                    self.bookmarks = profile.bookmarks;
                }
                if !profile.reading_list.is_empty() {
                    self.reading_list = profile.reading_list;
                }
                self.site_permissions = profile.site_permissions;
                self.downloads = profile.downloads;
                self.privacy = profile.privacy;
                self.reader_prefs = profile.reader_prefs;
                self.site_zoom = profile.site_zoom;
                if let Some(session) = profile.session {
                    self.session = session;
                }
                if let Some(language) = &profile.language {
                    self.set_language(language);
                }
                if let Some(theme) = &profile.theme {
                    if let Some(kind) = parse_theme(theme) {
                        self.theme = theme_for(kind);
                    }
                }
                set_block_third_party_cookies(self.privacy.block_third_party_cookies);
                self.sync_stores();
                self.sync_address();
                if let Some(note) = net_note {
                    note
                } else if profile.skipped_lines > 0 {
                    format!(
                        "Profile restored ({} corrupt line(s) skipped)",
                        profile.skipped_lines
                    )
                } else if restored {
                    self.tr("profile_restored")
                } else {
                    "Ready".into()
                }
            }
            Err(e) => format!("Profile could not be loaded: {e}"),
        }
    }

    /// Click on a form widget. `fraction`/`fraction_y` are the
    /// click position within the control (range thumbs, image
    /// submit coordinates).
    fn apply_control(
        &mut self,
        control: &ControlHit,
        fraction: f32,
        fraction_y: f32,
        anchor: Rect,
    ) {
        if control.disabled {
            self.status = "That control is disabled".into();
            return;
        }
        // Page click handlers first; preventDefault stops the
        // default action (toggle/submit/picker).
        let click = self.dispatch_control(control, "click");
        if click.default_prevented {
            self.form_state.focused = Some(control.key.clone());
            self.follow_script_navigation();
            return;
        }
        if self.pending_script_navigation.is_some() {
            self.follow_script_navigation();
            return;
        }
        match &control.kind {
            ControlKind::Checkbox => {
                self.form_state.set_checked(&control.key, !control.checked);
                self.form_state.focused = Some(control.key.clone());
                self.dispatch_control(control, "change");
            }
            ControlKind::Radio => {
                for (rect, other) in self.control_rects.clone() {
                    let _ = rect;
                    if other.name == control.name && matches!(other.kind, ControlKind::Radio) {
                        self.form_state.set_checked(&other.key, false);
                    }
                }
                self.form_state.set_checked(&control.key, true);
                self.form_state.focused = Some(control.key.clone());
                self.dispatch_control(control, "change");
            }
            ControlKind::Select { .. } => self.open_select_picker(control, anchor),
            ControlKind::Range { min, max, step } => {
                let raw = min + fraction.clamp(0.0, 1.0) * (max - min);
                let snapped = ((raw - min) / step).round() * step + min;
                let snapped = snapped.clamp(*min, *max);
                self.form_state
                    .set_value(&control.key, format!("{snapped}"));
                self.form_state.focused = Some(control.key.clone());
                self.dispatch_control(control, "input");
                self.dispatch_control(control, "change");
            }
            ControlKind::Text { .. } | ControlKind::TextArea { .. } => {
                self.form_state.focused = Some(control.key.clone());
                self.address_focused = false;
            }
            ControlKind::Button {
                submit,
                reset,
                image,
            } => {
                if *reset {
                    self.reset_form(control);
                } else if *submit {
                    // Image buttons report the click point in
                    // CSS px from the border box (control size
                    // is zoomed document px).
                    let image_click = if *image {
                        let zoom = self.session.active().zoom.max(0.01);
                        Some((
                            (fraction.clamp(0.0, 1.0) * control.w / zoom) as i32,
                            (fraction_y.clamp(0.0, 1.0) * control.h / zoom) as i32,
                        ))
                    } else {
                        None
                    };
                    self.submit_form(control, image_click);
                } else {
                    self.status = "Button clicked".into();
                }
            }
            ControlKind::File { .. } => self.open_file_picker(control),
            ControlKind::Color => self.open_color_picker(control),
            ControlKind::Progress { .. } | ControlKind::Meter { .. } => {}
        }
        self.follow_script_navigation();
    }

    /// DOM path of the nth <form> in the loaded page.
    fn form_path(&self, index: usize) -> Option<Vec<usize>> {
        fn walk(
            el: &Element,
            path: &mut Vec<usize>,
            want: usize,
            seen: &mut usize,
        ) -> Option<Vec<usize>> {
            if el.tag == "form" {
                if *seen == want {
                    return Some(path.clone());
                }
                *seen += 1;
            }
            for (i, child) in el.children.iter().enumerate() {
                if let Node::Element(child_el) = child {
                    path.push(i);
                    if let Some(found) = walk(child_el, path, want, seen) {
                        return Some(found);
                    }
                    path.pop();
                }
            }
            None
        }
        let page = self.page.as_ref()?;
        walk(&page.doc.root, &mut Vec::new(), index, &mut 0)
    }

    fn form_controls(&self, control: &ControlHit) -> Vec<ControlHit> {
        self.control_rects
            .iter()
            .map(|(_, c)| c.clone())
            .filter(|c| c.form == control.form)
            .collect()
    }

    fn reset_form(&mut self, control: &ControlHit) {
        if let Some(info) = &control.form {
            if let Some(path) = self.form_path(info.index) {
                let outcome = self.dispatch_page(Some(&path), "reset", None, None);
                if outcome.default_prevented {
                    self.follow_script_navigation();
                    return;
                }
            }
        }
        for c in self.form_controls(control) {
            self.form_state.values.remove(&c.key);
            self.form_state.checked.remove(&c.key);
            self.file_choices.remove(&c.key);
        }
        self.status = "Form reset to its defaults".into();
    }

    /// Submit through the forms backend (`Document::forms`):
    /// widget state is overlaid onto the backend form so hidden
    /// fields, select option *values* (not labels), `form=`
    /// controls, enctype (urlencoded/text-plain/multipart),
    /// submitter overrides and constraint validation all behave
    /// as the backend specifies. The shell used to rebuild
    /// entries itself and silently dropped hidden fields, sent
    /// select labels, and downgraded multipart to urlencoded.
    fn submit_form(&mut self, control: &ControlHit, image_click: Option<(i32, i32)>) {
        // Page submit handlers can cancel the submission.
        if let Some(info) = &control.form {
            if let Some(path) = self.form_path(info.index) {
                let outcome = self.dispatch_page(Some(&path), "submit", None, None);
                if outcome.default_prevented {
                    self.status = "Submission cancelled by page script".into();
                    self.follow_script_navigation();
                    return;
                }
                if self.pending_script_navigation.is_some() {
                    self.follow_script_navigation();
                    return;
                }
            }
        }
        let Some(info) = &control.form else {
            self.status = "That control is not associated with a form; nothing was sent".into();
            return;
        };
        let Some(page) = &self.page else {
            self.status = "No page loaded; nothing was sent".into();
            return;
        };
        let mut forms = page.doc.forms();
        if info.index >= forms.len() {
            self.status = "Form could not be located in the page; nothing was sent".into();
            return;
        }
        let mut form = forms.remove(info.index);
        // Overlay widget state, matching backend controls by
        // name + kind + occurrence (document order on both
        // sides for controls the layout emitted).
        let widgets = self.form_controls(control);
        let mut consumed = vec![false; form.controls.len()];
        let mut submitter: Option<usize> = None;
        for widget in &widgets {
            let want_kind = match &widget.kind {
                ControlKind::Checkbox => Some(FormControlKind::Checkbox),
                ControlKind::Radio => Some(FormControlKind::Radio),
                ControlKind::Select { .. } => Some(FormControlKind::Select),
                ControlKind::TextArea { .. } => Some(FormControlKind::Textarea),
                ControlKind::Button { image: true, .. } => Some(FormControlKind::Image),
                ControlKind::Button { submit: true, .. } => Some(FormControlKind::Submit),
                ControlKind::Text { .. } | ControlKind::Range { .. } | ControlKind::Color => {
                    Some(FormControlKind::Text)
                }
                ControlKind::File { .. } => Some(FormControlKind::File),
                _ => None,
            };
            let Some(want_kind) = want_kind else { continue };
            let idx = form.controls.iter().enumerate().position(|(i, c)| {
                !consumed[i]
                    && c.kind == want_kind
                    && c.name == widget.name
                    && (!matches!(
                        want_kind,
                        FormControlKind::Checkbox | FormControlKind::Radio
                    ) || c.value == widget.value)
            });
            let Some(idx) = idx else { continue };
            consumed[idx] = true;
            match &widget.kind {
                ControlKind::Checkbox | ControlKind::Radio => {
                    form.controls[idx].checked = widget.checked;
                }
                ControlKind::Select { options, .. } => {
                    for opt in form.controls[idx].options.iter_mut() {
                        opt.selected = options.iter().any(|o| o.value == opt.value && o.selected);
                    }
                    form.controls[idx].value = widget.value.clone();
                }
                ControlKind::Button { .. } => {
                    if widget.key == control.key {
                        submitter = Some(idx);
                        form.controls[idx].image_click = image_click;
                    }
                }
                ControlKind::File { .. } => {
                    form.controls[idx].file = self.file_choices.get(&widget.key).cloned();
                    form.controls[idx].value = widget.value.clone();
                }
                _ => {
                    form.controls[idx].value = widget.value.clone();
                }
            }
        }
        // Implicit submission (Enter in a text field) activates
        // the form's default button, as in browsers.
        if submitter.is_none() && !matches!(control.kind, ControlKind::Button { submit: true, .. })
        {
            submitter = form.controls.iter().position(|c| {
                matches!(c.kind, FormControlKind::Submit | FormControlKind::Image) && !c.disabled
            });
        }
        let problems = form.validate_for_submitter(submitter);
        if !problems.is_empty() {
            self.status = format!("Form not submitted: {}", problems.join("; "));
            return;
        }
        let notes = form.notes.clone();
        let mut submission = match form.build_submission(submitter, None) {
            Ok(s) => s,
            Err(e) => {
                self.status = format!("Form not submitted: {e}");
                return;
            }
        };
        // CSP form-action / sandbox allow-forms gate, with
        // upgrade-insecure-requests rewriting http actions.
        let document_url = page.doc.source_url.clone();
        let document_policy = page.doc.referrer_policy;
        match page
            .doc
            .csp
            .check_form_action(&document_url, &hsts_upgraded_url(&submission.url))
        {
            Ok(url) => submission.url = url,
            Err(e) => {
                self.status = format!("Form not submitted: {e}");
                return;
            }
        }
        match submission.method {
            FormMethod::Get => {
                self.pending_initiator = Some((document_url.clone(), document_policy));
                self.navigate_input(&submission.url);
                self.pending_initiator = None;
            }
            FormMethod::Post => {
                let mut request = HttpRequest::post(
                    submission
                        .content_type
                        .as_deref()
                        .unwrap_or("application/x-www-form-urlencoded"),
                    submission.body,
                );
                // Browsers send Origin on form POSTs.
                request.origin = origin_of(&document_url);
                request.credentials = CredentialsMode::Include;
                request.referrer_url = Some(document_url.clone());
                request.referrer_policy = Some(document_policy);
                self.pending_document_referrer =
                    referrer_header(document_policy, &document_url, &submission.url)
                        .unwrap_or_default();
                // Form POST navigation: SameSite compares
                // against the submitting document.
                let fetched = fetch_request_from(
                    &submission.url,
                    &request,
                    &document_url,
                    document_policy,
                );
                if let Some((final_url, title)) =
                    self.load_fetched(fetched, &submission.url, "Form submission")
                {
                    self.navigate_entry(NavEntry::new(final_url, title));
                    self.finish_load();
                }
            }
            FormMethod::Dialog => {
                self.status = "method=dialog forms do not submit; nothing was sent".into();
                return;
            }
        }
        if let Some(note) = notes.first() {
            self.status = format!("Submitted. Note: {note}");
        }
        self.save_profile();
    }

    /// Open the modal editor for one reading-list item
    /// (Leap-15). The editor state machine seeds from the live
    /// item; saving writes back through `ReadingList::update`.
    fn open_reading_editor(&mut self, id: u64) {
        match self.reading_list.items().iter().find(|i| i.id == id) {
            Some(item) => {
                self.editor = Some(ChromeEditor::for_reading(item));
                self.menu_open = false;
                self.status = self.tr("editor_hint");
            }
            None => {
                self.status = "That reading-list item no longer exists".into();
            }
        }
    }

    /// Open the modal editor for one tab group (rename +
    /// recolor). Entry points: the chip edit zone and the menu.
    fn open_group_editor(&mut self, id: u64) {
        match self.session.group(id).cloned() {
            Some(group) => {
                let members = self.session.group_members(id).len();
                self.editor = Some(ChromeEditor::for_group(&group, members));
                self.menu_open = false;
                self.status = self.tr("editor_hint");
            }
            None => {
                self.status = "That tab group no longer exists".into();
            }
        }
    }

    /// Save the open editor. Validation/apply errors keep the
    /// dialog open with the error shown; success closes it and
    /// persists the profile (reading list and session groups
    /// both live there).
    fn save_editor(&mut self) {
        let Some(mut editor) = self.editor.take() else {
            return;
        };
        let result = if editor.is_group() {
            editor.apply_group(&mut self.session)
        } else {
            editor.apply_reading(&mut self.reading_list)
        };
        match result {
            Ok(status) => {
                self.status = status;
                self.save_profile();
            }
            Err(msg) => {
                self.status = msg;
                self.editor = Some(editor);
            }
        }
    }

    fn cancel_editor(&mut self) {
        if self.editor.take().is_some() {
            self.status = "Edit cancelled; nothing changed".into();
        }
    }

    /// Keyboard for the open editor. True = consumed. While the
    /// modal is open it owns the keyboard: Tab/Shift+Tab move
    /// between fields, Enter saves, Esc cancels, Backspace
    /// edits, and every other key (browser shortcuts included)
    /// is swallowed so Ctrl+W cannot close a tab mid-edit.
    fn editor_key(&mut self, key: Key, shift: bool) -> bool {
        if self.editor.is_none() {
            return false;
        }
        match key {
            Key::Escape => self.cancel_editor(),
            Key::Enter => self.save_editor(),
            Key::Backspace => {
                if let Some(editor) = &mut self.editor {
                    editor.backspace();
                }
            }
            Key::Tab => {
                if let Some(editor) = &mut self.editor {
                    if shift {
                        editor.focus_prev();
                    } else {
                        editor.focus_next();
                    }
                }
            }
            _ => {}
        }
        true
    }

    /// Export the reading list as a Netscape HTML file in the
    /// Downloads folder (the format `import_html` and other
    /// browsers read), atomically and collision-free via the
    /// download save path.
    fn export_reading_list(&mut self) {
        if self.reading_list.is_empty() {
            self.status = "Reading list is empty; nothing to export".into();
            return;
        }
        let html = self.reading_list.export_html();
        let override_dir =
            std::env::var_os("CRABBY_BROWSER_DOWNLOADS").map(std::path::PathBuf::from);
        let dir = downloads_dir(override_dir.as_deref());
        match save_download(&dir, "crabby-reading-list.html", html.as_bytes()) {
            Ok(path) => {
                self.status = format!(
                    "Exported {} reading item(s) to {}",
                    self.reading_list.len(),
                    path.display()
                );
            }
            Err(e) => {
                self.status = format!("Reading-list export failed: {e}");
            }
        }
    }

    /// Export one item's offline snapshot as a standalone
    /// HTML archive in Downloads (Leap-19), atomically and
    /// collision-free via the download save path.
    fn export_reading_snapshot(&mut self, id: u64) {
        let item = self
            .reading_list
            .items()
            .iter()
            .find(|i| i.id == id)
            .cloned();
        let (Some(item), Some(html)) = (item, self.reading_list.export_snapshot_html(id)) else {
            self.status = "No offline snapshot for this item".into();
            return;
        };
        let override_dir =
            std::env::var_os("CRABBY_BROWSER_DOWNLOADS").map(std::path::PathBuf::from);
        let dir = downloads_dir(override_dir.as_deref());
        let filename = snapshot_export_filename(&item);
        match save_download(&dir, &filename, html.as_bytes()) {
            Ok(path) => {
                self.status = format!("{}: {}", self.tr("export_snapshot"), path.display());
            }
            Err(e) => {
                self.status = format!("Snapshot export failed: {e}");
            }
        }
    }

    /// Import a Netscape HTML file (our export or a Chrome /
    /// Firefox bookmark file) chosen in the file picker. The
    /// read is capped; parsing/merging is the backend's
    /// hostile-input-safe `import_html`.
    fn import_reading_list(&mut self, path: &std::path::Path) {
        const MAX_IMPORT_BYTES: u64 = 8 * 1024 * 1024;
        let bytes = match std::fs::metadata(path) {
            Ok(meta) if meta.len() > MAX_IMPORT_BYTES => {
                self.status = format!(
                    "{} is {} - reading-list imports are capped at {}",
                    path.file_name().unwrap_or_default().to_string_lossy(),
                    human_bytes(meta.len()),
                    human_bytes(MAX_IMPORT_BYTES)
                );
                return;
            }
            Ok(_) => match std::fs::read(path) {
                Ok(bytes) => bytes,
                Err(e) => {
                    self.status = format!("Could not read that file: {e}");
                    return;
                }
            },
            Err(e) => {
                self.status = format!("Could not read that file: {e}");
                return;
            }
        };
        let html = String::from_utf8_lossy(&bytes);
        let before = self.reading_list.len();
        let added = self.reading_list.import_html(&html, now_secs());
        self.status = if added > 0 {
            format!(
                "Imported {added} reading item(s) from {} ({} total)",
                path.file_name().unwrap_or_default().to_string_lossy(),
                self.reading_list.len()
            )
        } else if self.reading_list.len() > before {
            "Import merged into existing reading items; none added".into()
        } else {
            "No new reading items in that file (duplicates merge, other schemes are refused)".into()
        };
        self.save_profile();
    }

    /// Current value of the focused text control, if any.
    fn focused_control(&self) -> Option<ControlHit> {
        let key = self.form_state.focused.as_ref()?;
        self.control_rects
            .iter()
            .find(|(_, c)| &c.key == key)
            .map(|(_, c)| c.clone())
    }

    fn apply(&mut self, action: Action) {
        match action {
            Action::Tab(i) => {
                self.stash_scroll();
                self.session.activate(i);
                self.restore_scroll();
                self.reader_open = false;
                self.snapshot_reader = None;
                self.sync_address();
                self.refresh_find();
            }
            Action::CloseTab(i) => {
                self.stash_scroll();
                if let Some(title) = self.session.close_tab(i) {
                    self.status = format!("Closed {title} - Ctrl+Shift+T restores");
                }
                self.restore_scroll();
                self.sync_address();
            }
            Action::GroupChip(id) => {
                if let Some(collapsed) = self.session.toggle_group_collapsed(id) {
                    let label = self
                        .session
                        .group(id)
                        .map(|g| g.label())
                        .unwrap_or_default();
                    self.status = format!(
                        "{}: {label} ({})",
                        self.tr("tab_group"),
                        if collapsed { "collapsed" } else { "expanded" }
                    );
                }
            }
            Action::NewTab => {
                self.stash_scroll();
                // A new tab from a grouped tab joins its group.
                let group_id = self.session.active().group_id;
                let idx = self.session.open_start_tab();
                if let Some(gid) = group_id {
                    self.session.add_tab_to_group(idx, gid);
                }
                self.page_scroll = 0.0;
                self.page_scroll_x = 0.0;
                self.address_focused = true;
                self.address.clear();
                self.omnibox.close();
                self.status = self.tr("new_tab");
            }
            Action::Back => self.go(-1),
            Action::Forward => self.go(1),
            Action::Reload => {
                self.session.active_mut().reload();
                let url = self.session.active().current.url.clone();
                if url.starts_with("crabby://") {
                    self.status = "Reloaded internal page".into();
                } else {
                    let fallback = self.session.active().title().to_string();
                    let _ = self.load_url(&url, &fallback);
                    self.finish_load();
                    self.refresh_find();
                }
            }
            Action::Link {
                url,
                download,
                referrer_policy,
                path,
            } => self.navigate_link(&url, download, referrer_policy, &path),
            Action::Home => self.navigate_input(InternalPage::Start.url()),
            Action::AddressFocus => {
                self.address_focused = true;
                if self.address.is_empty() {
                    self.address = self.session.active().current.url.clone();
                    if self.address == InternalPage::Start.url() {
                        self.address.clear();
                    }
                }
                self.refresh_omnibox();
            }
            Action::SuggestionRow(index) => {
                if let Some(input) = self.omnibox.accept_index(index) {
                    self.navigate_input(&input);
                }
            }
            Action::Star => {
                let entry = self.session.active().current.clone();
                if entry.url.starts_with("crabby://") || entry.url.starts_with("data:") {
                    self.status = "Internal and data pages cannot be bookmarked".into();
                } else {
                    let now_bookmarked =
                        self.bookmarks.toggle(&entry.title, &entry.url, now_secs());
                    self.status = if now_bookmarked {
                        self.tr("bookmark_added")
                    } else {
                        self.tr("bookmark_removed")
                    };
                }
            }
            Action::FindToggle => {
                self.find_open = !self.find_open;
                self.menu_open = false;
                self.refresh_find();
            }
            Action::DownloadsPage => self.navigate_input(InternalPage::Downloads.url()),
            Action::MenuToggle => self.menu_open = !self.menu_open,
            Action::Theme(kind) => {
                self.theme = theme_for(kind);
                self.status = format!("{}: {:?}", self.tr("theme"), kind);
            }
            Action::Bookmark(url) | Action::Tile(url) | Action::HistoryOpen(url) => {
                self.navigate_input(&url)
            }
            Action::MenuItem(item) => {
                self.menu_open = false;
                match item {
                    "history" => self.navigate_input(InternalPage::History.url()),
                    "bookmarks" => self.navigate_input(InternalPage::Bookmarks.url()),
                    "reading-list" => self.navigate_input(InternalPage::ReadingList.url()),
                    "save-reading" => self.save_current_reading(),
                    "downloads" => self.navigate_input(InternalPage::Downloads.url()),
                    "settings" => self.navigate_input(InternalPage::Settings.url()),
                    "site-permissions" => self.navigate_input(InternalPage::Permissions.url()),
                    "about" => self.navigate_input(InternalPage::About.url()),
                    "find" => {
                        self.find_open = true;
                        self.refresh_find();
                    }
                    "reader" => self.reader_open = true,
                    "autofill" => self.autofill_open = true,
                    "print" => self.print_open = true,
                    "group-this-tab" => {
                        let idx = self.session.active_index();
                        if self.session.tabs()[idx].pinned {
                            self.status = self.tr("pinned_not_grouped");
                        } else if self.session.tabs()[idx].group_id.is_some() {
                            self.session.remove_tab_from_group(idx);
                            self.status = self.tr("group_removed");
                        } else {
                            let name =
                                host_key(&self.session.tabs()[idx].current.url).unwrap_or_default();
                            let color = self.session.next_group_color();
                            if self.session.create_group(&[idx], &name, color).is_some() {
                                self.status = self.tr("group_created");
                            }
                        }
                    }
                    "group-by-site" => {
                        let n = self.session.group_tabs_by_site();
                        self.status = if n > 0 {
                            format!("{} ({n})", self.tr("groups_by_site_done"))
                        } else {
                            self.tr("no_groups_by_site")
                        };
                    }
                    "edit-group" => match self.session.active().group_id {
                        Some(id) => self.open_group_editor(id),
                        None => {
                            self.status =
                                "This tab is not in a group; group it first, then edit the group"
                                    .into();
                        }
                    },
                    "group-selected" => {
                        let indices: Vec<usize> = self
                            .session
                            .tabs()
                            .iter()
                            .enumerate()
                            .filter(|(_, t)| self.selection.contains(t.id))
                            .map(|(i, _)| i)
                            .collect();
                        if indices.len() >= 2 {
                            let color = self.session.next_group_color();
                            if self.session.create_group(&indices, "", color).is_some() {
                                self.status =
                                    format!("{} {}", indices.len(), self.tr("tabs_grouped"));
                                self.selection.clear();
                            }
                        } else {
                            self.status = self.tr("select_tabs_hint");
                        }
                    }
                    "tear-off" => self.tear_off_current(),
                    "close-selected" => {
                        self.stash_scroll();
                        let mut ids = self.selection.ordered_ids(&self.session);
                        ids.sort_by_key(|id| {
                            std::cmp::Reverse(
                                self.session
                                    .tabs()
                                    .iter()
                                    .position(|t| t.id == *id)
                                    .unwrap_or(0),
                            )
                        });
                        let mut closed = 0;
                        for id in &ids {
                            if let Some(i) = self.session.tabs().iter().position(|t| t.id == *id) {
                                if self.session.close_tab(i).is_some() {
                                    closed += 1;
                                }
                            }
                        }
                        self.selection.clear();
                        self.restore_scroll();
                        self.status =
                            format!("Closed {closed} selected tab(s) - Ctrl+Shift+T restores");
                        self.sync_address();
                    }
                    "close-others" => {
                        self.stash_scroll();
                        let keep = self.session.active_index();
                        let n = self.session.close_others(keep);
                        self.restore_scroll();
                        self.status = format!("Closed {n} other tab(s) - pinned kept");
                        self.sync_address();
                    }
                    "clear" => self.clear_dialog = Some(ClearSelection::default()),
                    "restore" => {
                        if self.session.restore_closed().is_some() {
                            self.status = self.tr("restored_tab");
                            self.sync_address();
                        } else {
                            self.status = self.tr("no_closed_tabs");
                        }
                    }
                    _ => {}
                }
            }
            Action::Toggle(name) => {
                match name {
                    "cookies" => {
                        self.privacy.block_third_party_cookies =
                            !self.privacy.block_third_party_cookies;
                        set_block_third_party_cookies(self.privacy.block_third_party_cookies);
                    }
                    "dnt" => self.privacy.do_not_track = !self.privacy.do_not_track,
                    "https" => self.privacy.https_only = !self.privacy.https_only,
                    "exit" => self.privacy.clear_on_exit = !self.privacy.clear_on_exit,
                    _ => {}
                }
                self.status = "Privacy setting saved".into();
            }
            Action::Tracking(level) => {
                self.privacy.tracking_protection = level;
                self.status = format!("Tracking protection: {}", level.label());
            }
            Action::Engine(engine) => {
                self.privacy.search_engine = engine;
                self.status = format!("Search engine: {}", engine.label());
            }
            Action::ClearOpen => {
                self.sync_stores();
                self.clear_dialog = Some(ClearSelection::default());
            }
            Action::ClearToggle(name) => {
                if let Some(sel) = &mut self.clear_dialog {
                    match name {
                        "history" => sel.history = !sel.history,
                        "downloads" => sel.downloads = !sel.downloads,
                        "cookies" => sel.cookies = !sel.cookies,
                        "cache" => sel.cache = !sel.cache,
                        "storage" => sel.storage = !sel.storage,
                        "service_workers" => sel.service_workers = !sel.service_workers,
                        _ => {}
                    }
                }
            }
            Action::ClearConfirm => {
                if let Some(sel) = self.clear_dialog.take() {
                    self.sync_stores();
                    if sel.cookies {
                        clear_cookies();
                    }
                    if sel.cache {
                        clear_cache();
                    }
                    if sel.storage {
                        clear_web_storage();
                    }
                    if sel.service_workers {
                        clear_service_workers();
                        crabby_browser::sw_drop_all_worker_realms();
                    }
                    let report = apply_clear(
                        sel,
                        &mut self.history,
                        &mut self.downloads,
                        &mut self.stores,
                    );
                    self.status = format!(
                        "Cleared {} history, {} downloads, {} cookies, {} cache, {} storage entries, {} service workers",
                        report.history_removed,
                        report.downloads_removed,
                        report.cookies_removed,
                        human_bytes(report.cache_bytes_removed),
                        report.storage_entries_removed,
                        report.service_workers_removed
                    );
                    self.sync_stores();
                    self.refresh_find();
                }
            }
            Action::ClearCancel => self.clear_dialog = None,
            Action::FindNext => {
                self.find.next();
            }
            Action::FindPrev => {
                self.find.previous();
            }
            Action::FindClose => {
                self.find_open = false;
                self.find.clear();
            }
            Action::ReaderOpen => {
                self.snapshot_reader = None;
                self.reader_open = true;
                self.reader_scroll = 0.0;
            }
            Action::ReaderClose => {
                self.reader_open = false;
                self.snapshot_reader = None;
            }
            Action::AutofillClose => self.autofill_open = false,
            Action::PrintOpen => {
                self.print_open = true;
                self.menu_open = false;
            }
            Action::PrintClose => self.print_open = false,
            Action::PrintSavePdf => self.save_pdf(),
            Action::PrintCycle(what) => match what {
                "size" => self.print_settings.size = self.print_settings.size.next(),
                "orientation" => {
                    self.print_settings.orientation = self.print_settings.orientation.toggled()
                }
                "margins" => self.print_settings.margins = self.print_settings.margins.next(),
                "headers" => {
                    self.print_settings.headers_footers = !self.print_settings.headers_footers
                }
                _ => {}
            },
            Action::PrintScale(delta) => self.print_settings.adjust_scale(delta),
            Action::FindCase => {
                self.find.case_sensitive = !self.find.case_sensitive;
                self.refresh_find();
            }
            Action::FindWord => {
                self.find.whole_word = !self.find.whole_word;
                self.refresh_find();
            }
            Action::ReaderAdjust(what) => match what {
                "font-" => self.reader_prefs.adjust_font(-1.0),
                "font+" => self.reader_prefs.adjust_font(1.0),
                "width-" => self.reader_prefs.adjust_width(-40.0),
                "width+" => self.reader_prefs.adjust_width(40.0),
                "theme" => self.reader_prefs.theme = self.reader_prefs.theme.next(),
                _ => {}
            },
            Action::ManagerFocus => {
                self.manager_focused = true;
                self.address_focused = false;
            }
            Action::PickerOption(idx) => self.picker_choose_option(idx),
            Action::PickerColor(color) => {
                if let Some(Picker::Color { hex, .. }) = &mut self.picker {
                    *hex = color;
                }
            }
            Action::PickerFileRow(idx) => self.picker_file_row(idx),
            Action::PickerUp => self.picker_file_up(),
            Action::PickerConfirm => match &self.picker {
                Some(Picker::Color { hex, .. }) => {
                    let hex = hex.clone();
                    self.picker_apply_color(&hex);
                }
                Some(Picker::File { .. }) => self.picker_file_confirm(),
                _ => {}
            },
            Action::PickerCancel => {
                self.picker = None;
                self.status = "Ready".into();
            }
            Action::ScriptDialogOk => {
                self.script_dialogs.pop_front();
            }
            Action::LanguageCycle => {
                let next = crabby_browser::i18n::next_language(&self.locale.language);
                self.set_language(next);
                self.status = format!(
                    "{}: {}",
                    self.tr("language"),
                    crabby_browser::i18n::language_name(next)
                );
                self.save_profile();
            }
            Action::ZoomStep(delta) => self.apply_zoom_step(delta),
            Action::ZoomReset => self.apply_zoom_step(0),
            Action::HistoryRemove(url) => {
                self.history.remove(&url);
                self.status = "Removed from history".into();
            }
            Action::BookmarkRemove(id) => {
                self.bookmarks.remove(id);
                self.status = "Bookmark removed".into();
            }
            Action::ReadingOpen(id) => {
                let url = self
                    .reading_list
                    .items()
                    .iter()
                    .find(|i| i.id == id)
                    .map(|i| i.url.clone());
                if let Some(url) = url {
                    self.reading_list.mark_read(id, now_secs());
                    self.navigate_input(&url);
                }
            }
            Action::ReadingToggleRead(id) => {
                let unread = self
                    .reading_list
                    .items()
                    .iter()
                    .find(|i| i.id == id)
                    .map(|i| i.is_unread());
                match unread {
                    Some(true) => {
                        self.reading_list.mark_read(id, now_secs());
                        self.status = self.tr("mark_read");
                    }
                    Some(false) => {
                        self.reading_list.mark_unread(id);
                        self.status = self.tr("mark_unread");
                    }
                    None => {}
                }
            }
            Action::ReadingRemove(id) => {
                self.reading_list.remove(id);
                self.status = "Removed from reading list".into();
            }
            Action::ClearReadReading => {
                let n = self.reading_list.clear_read();
                self.status = format!("Cleared {n} read item(s) from the reading list");
            }
            Action::ReadingSnapshot(id) => {
                // Leap-18: reopen the captured article offline
                // in the reader overlay; no fetch happens.
                let opened = self
                    .reading_list
                    .items()
                    .iter()
                    .find(|i| i.id == id)
                    .and_then(|item| {
                        item.snapshot.as_ref().map(|snap| {
                            (
                                item.title.clone(),
                                format!("{} \u{b7} {}", self.tr("offline_snapshot"), item.host()),
                                snap.paragraphs.clone(),
                            )
                        })
                    });
                match opened {
                    Some(reader) => {
                        self.snapshot_reader = Some(reader);
                        self.reader_open = true;
                        self.reader_scroll = 0.0;
                        self.reading_list.mark_read(id, now_secs());
                        self.status = self.tr("offline_snapshot");
                    }
                    None => {
                        self.status = "No offline snapshot for this item".into();
                    }
                }
            }
            Action::ReadingSnapshotExport(id) => self.export_reading_snapshot(id),
            Action::ReadingSnapshotClear(id) => {
                if self.reading_list.clear_snapshot(id) {
                    self.status = self.tr("snapshot_deleted");
                    self.save_profile();
                } else {
                    self.status = "No offline snapshot for this item".into();
                }
            }
            Action::ReadingEdit(id) => self.open_reading_editor(id),
            Action::GroupEdit(id) => self.open_group_editor(id),
            Action::EditorField(index) => {
                if let Some(editor) = &mut self.editor {
                    editor.set_focus(index);
                }
            }
            Action::EditorColor(color) => {
                if let Some(editor) = &mut self.editor {
                    editor.set_color(color);
                }
            }
            Action::EditorSave => self.save_editor(),
            Action::EditorCancel => self.cancel_editor(),
            Action::ReadingSortCycle => {
                self.reading_sort = self.reading_sort.next();
                self.status = format!("{}: {}", self.tr("sort"), self.reading_sort.label());
            }
            Action::ReadingUnreadToggle => {
                self.reading_unread_only = !self.reading_unread_only;
                self.status = if self.reading_unread_only {
                    self.tr("unread_only")
                } else {
                    self.tr("reading_list")
                };
            }
            Action::ReadingTagFilter(tag) => {
                self.status = match &tag {
                    Some(tag) => format!("#{tag}"),
                    None => self.tr("all_tags"),
                };
                self.reading_tag = tag;
            }
            Action::ReadingImport => self.open_reading_import_picker(),
            Action::ReadingExport => self.export_reading_list(),
            Action::DownloadPauseResume(id) => self.pause_or_resume_download(id),
            Action::DownloadCancel(id) => {
                self.downloads.cancel(id);
            }
            Action::ClearFinishedDownloads => {
                let n = self.downloads.clear_finished();
                self.status = format!("Cleared {n} finished downloads from the list");
            }
            Action::PermissionsPage => self.navigate_input(InternalPage::Permissions.url()),
            Action::PermDefault(kind, decision) => {
                self.site_permissions.set_default(kind, decision);
                self.status = self.tr("perm_saved");
                self.save_profile();
            }
            Action::PermSite(origin, kind, decision) => {
                if self
                    .site_permissions
                    .set(&origin, kind, decision, now_secs(), None)
                {
                    self.status = self.tr("perm_saved");
                    self.save_profile();
                } else {
                    self.status = "That decision cannot be stored for this site".into();
                }
            }
            Action::PermResetSite(origin) => {
                self.site_permissions.reset_origin(&origin);
                self.status = self.tr("perm_reset_done");
                self.save_profile();
            }
            Action::PermResetAll => {
                self.site_permissions.clear_sites();
                self.status = self.tr("perm_reset_done");
                self.save_profile();
            }
            Action::SettingsPage => self.navigate_input(InternalPage::Settings.url()),
        }
    }
}

fn theme_for(kind: ThemeKind) -> Theme {
    let base = match kind {
        ThemeKind::Light => suite::theme_for(ThemeKind::Light),
        ThemeKind::Dark => suite::theme_for(ThemeKind::Dark),
        ThemeKind::Glass => suite::theme_for(ThemeKind::Glass),
    };
    base.with_accent(CRAB)
}

// ---------- drawing ----------
fn hit(app: &mut App, rect: Rect, action: Action) {
    app.hits.push((rect, action));
}

fn content_bg(app: &App) -> Color {
    match app.theme.kind {
        ThemeKind::Light => PAPER,
        ThemeKind::Dark => Color::rgb(0x1a, 0x1d, 0x24),
        ThemeKind::Glass => Color::rgb(0x16, 0x2c, 0x47),
    }
}
fn card_fill(app: &App) -> Color {
    match app.theme.kind {
        ThemeKind::Light => Color::WHITE,
        ThemeKind::Dark => Color::rgb(0x24, 0x28, 0x31),
        ThemeKind::Glass => Color::rgb(0x1d, 0x36, 0x58),
    }
}

fn card(p: &mut Painter, app: &App, rect: Rect) {
    p.shadow(
        rect,
        12.0,
        Point::new(0.0, 2.0),
        10.0,
        Color::rgba(10, 18, 32, 36),
    );
    p.rounded_rect(rect, 12.0, card_fill(app));
    p.border(rect, 12.0, 1.0, app.theme.border);
}

fn button(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    rect: Rect,
    label: &str,
    primary: bool,
    action: Action,
) {
    let t = app.theme;
    let hovered = rect.contains(app.hover);
    let pal = suite::palette(t.kind);
    let style = if primary {
        suite::Btn::Accent
    } else {
        suite::Btn::Normal
    };
    let (color, _) = suite::button_surface(
        p,
        rect,
        style,
        &pal,
        suite::BtnState {
            hover: hovered,
            ..Default::default()
        },
    );
    let label = text.fit(label, 13.5, rect.width() - 16.0);
    text.draw_center(
        p,
        &label,
        rect.center().x,
        rect.center().y + 5.0,
        13.5,
        color,
    );
    hit(app, rect, action);
}

fn draw(app: &mut App, text: &Text, fb: &mut Framebuffer, w: f32, h: f32, scale: f32) {
    app.hits.clear();
    app.control_rects.clear();
    app.page_scroll_boxes.clear();
    let t = app.theme;
    let mut p = Painter::new(fb);
    p.set_scale(scale);
    if t.is_glass() {
        p.rounded_rect_gradient(
            Rect::new(0.0, 0.0, w, h),
            0.0,
            Color::rgb(0x0d, 0x1b, 0x30),
            Color::rgb(0x24, 0x4a, 0x74),
        );
    } else {
        p.fill_rect(Rect::new(0.0, 0.0, w, h), t.background);
    }
    draw_tab_bar(app, text, &mut p, w);
    draw_toolbar(app, text, &mut p, w);
    draw_bookmarks_bar(app, text, &mut p, w);
    // Content.
    let content = Rect::new(0.0, chrome_h(), w, h - chrome_h() - status_h());
    p.fill_rect(content, content_bg(app));
    p.push_clip(content);
    match app.current_internal() {
        Some(InternalPage::Start) => draw_start(app, text, &mut p, content),
        Some(InternalPage::History) => draw_history(app, text, &mut p, content),
        Some(InternalPage::Bookmarks) => draw_bookmarks_page(app, text, &mut p, content),
        Some(InternalPage::ReadingList) => draw_reading_list(app, text, &mut p, content),
        Some(InternalPage::Downloads) => draw_downloads(app, text, &mut p, content),
        Some(InternalPage::Settings) => draw_settings(app, text, &mut p, content),
        Some(InternalPage::Permissions) => draw_permissions(app, text, &mut p, content),
        Some(InternalPage::About) => draw_about(app, text, &mut p, content),
        None => draw_external(app, text, &mut p, content),
    }
    if app.reader_open {
        draw_reader(app, text, &mut p, content);
    }
    p.pop_clip();
    if app.find_open {
        draw_find_bar(app, text, &mut p, w);
    }
    if app.menu_open {
        draw_menu(app, text, &mut p, w);
    }
    if app.autofill_open {
        draw_autofill_panel(app, text, &mut p, w, h);
    }
    if app.address_focused && app.omnibox.is_open() {
        draw_omnibox(app, text, &mut p, w);
    }
    draw_status(app, text, &mut p, w, h);
    draw_drag_ghost(app, text, &mut p);
    if app.clear_dialog.is_some() {
        draw_clear_dialog(app, text, &mut p, w, h);
    }
    if app.print_open {
        draw_print(app, text, &mut p, w, h);
    }
    if app.editor.is_some() {
        draw_editor(app, text, &mut p, w, h);
    }
    if app.picker.is_some() {
        draw_picker(app, text, &mut p, w, h);
    }
    if !app.script_dialogs.is_empty() {
        draw_script_dialog(app, text, &mut p, w, h);
    }
    sync_a11y(app, &mut p);
}

/// Accessible name + role for one chrome action. Labels come
/// from the i18n catalog where the chrome string exists.
fn action_a11y(app: &App, action: &Action) -> (String, ui::Role) {
    use ui::Role;
    match action {
        Action::Tab(i) => {
            let title = app
                .session
                .tabs()
                .get(*i)
                .map(|t| t.title().to_string())
                .unwrap_or_default();
            let mut label = match app.session.group_of_tab(*i) {
                Some(group) => format!("{title} ({}: {})", app.tr("tab_group"), group.label()),
                None => title,
            };
            if app.selection.len() > 1
                && app
                    .session
                    .tabs()
                    .get(*i)
                    .is_some_and(|t| app.selection.contains(t.id))
            {
                label = format!("{label} ({})", app.tr("tabs_selected"));
            }
            (label, Role::Tab)
        }
        Action::CloseTab(_) => (app.tr("close_tab"), Role::Button),
        Action::GroupChip(id) => {
            let label = app
                .session
                .group(*id)
                .map(|g| {
                    format!(
                        "{}: {} ({} {}, {}). {}",
                        app.tr("tab_group"),
                        g.label(),
                        app.session.group_members(*id).len(),
                        "tabs",
                        if g.collapsed { "collapsed" } else { "expanded" },
                        app.tr("drag_group_hint")
                    )
                })
                .unwrap_or_else(|| app.tr("tab_group"));
            (label, Role::ToggleButton)
        }
        Action::NewTab => (app.tr("new_tab"), Role::Button),
        Action::Back => (app.tr("back"), Role::Button),
        Action::Forward => (app.tr("forward"), Role::Button),
        Action::Reload => (app.tr("reload"), Role::Button),
        Action::Home => (app.tr("home"), Role::Button),
        Action::AddressFocus => (app.tr("address_placeholder"), Role::TextField),
        Action::Star => (app.tr("bookmark_this"), Role::ToggleButton),
        Action::FindToggle => (app.tr("find"), Role::Button),
        Action::DownloadsPage => (app.tr("downloads"), Role::Button),
        Action::MenuToggle => (app.tr("menu"), Role::Button),
        Action::Theme(kind) => (format!("{} {kind:?}", app.tr("theme")), Role::RadioButton),
        Action::Bookmark(url) | Action::Tile(url) | Action::HistoryOpen(url) => {
            (url.clone(), Role::Link)
        }
        Action::MenuItem(name) => (name.replace('-', " "), Role::MenuItem),
        Action::Toggle(name) => (name.replace('-', " "), Role::CheckBox),
        Action::Tracking(level) => (format!("Tracking protection {level:?}"), Role::RadioButton),
        Action::Engine(engine) => (
            format!("Search engine {}", engine.name()),
            Role::RadioButton,
        ),
        Action::ClearOpen => (app.tr("clear_data"), Role::Button),
        Action::ClearToggle(name) => (format!("Clear {name}"), Role::CheckBox),
        Action::ClearConfirm => (app.tr("clear_now"), Role::Button),
        Action::ClearCancel | Action::PickerCancel | Action::PrintClose => {
            (app.tr("cancel"), Role::Button)
        }
        Action::FindNext => (app.tr("next_match"), Role::Button),
        Action::FindPrev => (app.tr("prev_match"), Role::Button),
        Action::FindClose => (app.tr("close_find"), Role::Button),
        Action::ReaderOpen => (app.tr("reader_mode"), Role::Button),
        Action::ReaderClose => (app.tr("close_reader"), Role::Button),
        Action::AutofillClose => ("Close autofill".into(), Role::Button),
        Action::HistoryRemove(_) => (app.tr("remove_history"), Role::Button),
        Action::BookmarkRemove(_) => (app.tr("remove_bookmark"), Role::Button),
        Action::ReadingOpen(id) => {
            let title = app
                .reading_list
                .items()
                .iter()
                .find(|i| i.id == *id)
                .map(|i| i.title.clone())
                .unwrap_or_default();
            (title, Role::Link)
        }
        Action::ReadingToggleRead(_) => (app.tr("mark_read"), Role::ToggleButton),
        Action::ReadingRemove(_) => ("Remove from reading list".into(), Role::Button),
        Action::ClearReadReading => (app.tr("clear_read"), Role::Button),
        Action::ReadingEdit(id) => {
            let title = app
                .reading_list
                .items()
                .iter()
                .find(|i| i.id == *id)
                .map(|i| i.title.clone())
                .unwrap_or_default();
            (format!("{}: {title}", app.tr("edit")), Role::Button)
        }
        Action::GroupEdit(id) => {
            let label = app
                .session
                .group(*id)
                .map(|g| g.label())
                .unwrap_or_default();
            (
                format!("{}: {label}", app.tr("edit_tab_group")),
                Role::Button,
            )
        }
        Action::EditorField(index) => {
            let label = app
                .editor
                .as_ref()
                .and_then(|e| e.fields.get(*index))
                .map(|f| app.tr(f.key))
                .unwrap_or_else(|| app.tr("edit"));
            (label, Role::TextField)
        }
        Action::EditorColor(color) => (
            format!("{}: {}", app.tr("group_color"), color.name()),
            Role::RadioButton,
        ),
        Action::EditorSave => (app.tr("save"), Role::Button),
        Action::EditorCancel => (app.tr("cancel"), Role::Button),
        Action::ReadingSortCycle => (
            format!("{}: {}", app.tr("sort"), app.reading_sort.label()),
            Role::Button,
        ),
        Action::ReadingUnreadToggle => (app.tr("unread_only"), Role::ToggleButton),
        Action::ReadingTagFilter(tag) => (
            tag.as_ref()
                .map(|t| format!("#{t}"))
                .unwrap_or_else(|| app.tr("all_tags")),
            Role::ToggleButton,
        ),
        Action::ReadingSnapshot(_) => (app.tr("read_offline"), Role::Button),
        Action::ReadingSnapshotExport(_) => (app.tr("export_snapshot"), Role::Button),
        Action::ReadingSnapshotClear(_) => (app.tr("delete_snapshot"), Role::Button),
        Action::ReadingImport => (app.tr("import"), Role::Button),
        Action::ReadingExport => (app.tr("export"), Role::Button),
        Action::SuggestionRow(index) => (
            app.omnibox
                .rows()
                .get(*index)
                .map(|r| r.a11y_label())
                .unwrap_or_else(|| app.tr("suggestions")),
            Role::ListItem,
        ),
        Action::DownloadPauseResume(_) => (app.tr("pause_resume_download"), Role::Button),
        Action::DownloadCancel(_) => (app.tr("cancel_download"), Role::Button),
        Action::ClearFinishedDownloads => (app.tr("clear_finished_downloads"), Role::Button),
        Action::SettingsPage => (app.tr("settings"), Role::Button),
        Action::PermissionsPage => (app.tr("site_permissions"), Role::Button),
        Action::PermDefault(kind, decision) => (
            format!(
                "{} {}: {}",
                app.tr("perm_defaults"),
                app.tr(kind.i18n_key()),
                app.tr(decision.i18n_key())
            ),
            Role::RadioButton,
        ),
        Action::PermSite(origin, kind, decision) => (
            format!(
                "{origin} {}: {}",
                app.tr(kind.i18n_key()),
                app.tr(decision.i18n_key())
            ),
            Role::RadioButton,
        ),
        Action::PermResetSite(origin) => {
            (format!("{} {origin}", app.tr("perm_reset")), Role::Button)
        }
        Action::PermResetAll => (app.tr("perm_reset_all"), Role::Button),
        Action::Link { url, .. } => (url.clone(), Role::Link),
        Action::PrintOpen => (app.tr("print"), Role::Button),
        Action::PrintSavePdf => (app.tr("save_pdf"), Role::Button),
        Action::PrintCycle(name) => (name.replace('-', " "), Role::Button),
        Action::PrintScale(_) => ("Print scale".into(), Role::Button),
        Action::FindCase => (app.tr("match_case"), Role::CheckBox),
        Action::FindWord => (app.tr("whole_word"), Role::CheckBox),
        Action::ReaderAdjust(name) => (name.replace('-', " "), Role::Button),
        Action::ManagerFocus => (app.tr("search"), Role::TextField),
        Action::ZoomStep(_) | Action::ZoomReset => (app.tr("zoom"), Role::Button),
        Action::PickerOption(_) => ("Option".into(), Role::ListItem),
        Action::PickerColor(color) => (format!("Color {color}"), Role::Button),
        Action::PickerFileRow(_) => ("File".into(), Role::ListItem),
        Action::PickerUp => ("Up one folder".into(), Role::Button),
        Action::PickerConfirm => ("Choose".into(), Role::Button),
        Action::ScriptDialogOk => (app.tr("ok"), Role::Button),
        Action::LanguageCycle => (app.tr("language"), Role::Button),
    }
}

/// Sync this frame's hit registry (chrome actions + page form
/// controls) into SuiteA11y and paint the focus ring. One
/// registry for pointer, keyboard and AT.
fn sync_a11y(app: &mut App, p: &mut Painter) {
    use crabby_suite_ui::chrome::{HitMeta, Hits};
    let mut hits = Hits::default();
    let mut actions: Vec<Option<Action>> = Vec::new();
    for (rect, action) in app.hits.clone() {
        let (label, role) = action_a11y(app, &action);
        let id = format!("a{}", actions.len());
        hits.push_semantic(rect, id, HitMeta::button(label).role(role));
        actions.push(Some(action));
    }
    for (rect, control) in app.control_rects.clone() {
        let (label, role) = match &control.kind {
            ControlKind::Checkbox => (control.name.clone(), ui::Role::CheckBox),
            ControlKind::Radio => (control.name.clone(), ui::Role::RadioButton),
            ControlKind::Text { .. } | ControlKind::TextArea { .. } => {
                (control.name.clone(), ui::Role::TextField)
            }
            ControlKind::Select { .. } => (control.name.clone(), ui::Role::List),
            ControlKind::Progress { .. } | ControlKind::Meter { .. } => {
                (control.name.clone(), ui::Role::ProgressBar)
            }
            _ => (
                if control.value.is_empty() {
                    control.name.clone()
                } else {
                    control.value.clone()
                },
                ui::Role::Button,
            ),
        };
        let label = if label.is_empty() {
            "Form control".to_string()
        } else {
            label
        };
        let id = format!("a{}", actions.len());
        hits.push_semantic(
            rect,
            id,
            HitMeta::button(label)
                .role(role)
                .checked(control.checked)
                .disabled(control.disabled),
        );
        actions.push(None);
    }
    app.a11y_control_start = app.hits.len();
    app.a11y_actions = actions;
    app.a11y.set_rtl(app.locale.is_rtl());
    app.a11y.sync_hits(&hits);
    if app.a11y_focus_pending {
        app.a11y_focus_pending = false;
        for _ in 0..4 {
            app.a11y.handle_key(crabby_suite_ui::A11yKey::Tab);
        }
        app.a11y.sync_hits(&hits);
    }
    let pal = app.a11y.palette(app.theme.kind);
    app.a11y.draw_focus_ring(p, &pal);
}

/// Modal `alert()` dialog from a page script. Opaque dialog
/// surface in every theme, Glass included.
fn draw_script_dialog(app: &mut App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    let t = app.theme;
    let message = app.script_dialogs.front().cloned().unwrap_or_default();
    let queued = app.script_dialogs.len();
    let host = app
        .page
        .as_ref()
        .map(|page| page.url.clone())
        .unwrap_or_default();
    p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::rgba(8, 14, 26, 130));
    let rect = Rect::new((w - 460.0) / 2.0, (h - 240.0) / 2.0, 460.0, 240.0);
    p.shadow(
        rect,
        16.0,
        Point::new(0.0, 6.0),
        22.0,
        Color::rgba(5, 10, 20, 110),
    );
    p.rounded_rect(rect, 16.0, t.dialog_surface());
    p.border(rect, 16.0, 1.0, t.border);
    draw_anchor(
        text,
        p,
        text_start(mr(rect), 28.0, app.rtl()),
        &app.tr("page_dialog"),
        rect.y() + 40.0,
        17.0,
        t.text,
    );
    let host_label = text.fit(&host, 12.0, rect.width() - 56.0);
    draw_anchor(
        text,
        p,
        text_start(mr(rect), 28.0, app.rtl()),
        &host_label,
        rect.y() + 62.0,
        12.0,
        t.text_muted,
    );
    // Wrap the message by words, up to four lines.
    let mut lines: Vec<String> = Vec::new();
    let mut line = String::new();
    for word in message.split_whitespace() {
        let trial = if line.is_empty() {
            word.to_string()
        } else {
            format!("{line} {word}")
        };
        if text.fit(&trial, 14.0, rect.width() - 56.0) == trial || line.is_empty() {
            line = trial;
        } else {
            lines.push(line);
            line = word.to_string();
        }
        if lines.len() >= 4 {
            break;
        }
    }
    if !line.is_empty() && lines.len() < 4 {
        lines.push(line);
    }
    if lines.is_empty() {
        lines.push("(empty message)".into());
    }
    for (i, line) in lines.iter().enumerate() {
        let shown = text.fit(line, 14.0, rect.width() - 56.0);
        draw_anchor(
            text,
            p,
            text_start(mr(rect), 28.0, app.rtl()),
            &shown,
            rect.y() + 96.0 + i as f32 * 22.0,
            14.0,
            t.text,
        );
    }
    if queued > 1 {
        draw_anchor(
            text,
            p,
            text_start(mr(rect), 28.0, app.rtl()),
            &format!("{} more dialog(s) queued", queued - 1),
            rect.bottom() - 28.0,
            12.0,
            t.text_muted,
        );
    }
    let ok = rm(dialog_buttons(mr(rect), app.rtl()).primary);
    button(
        app,
        text,
        p,
        ok,
        &app.tr("ok"),
        true,
        Action::ScriptDialogOk,
    );
}

/// Print preview: sheet preview left, settings right (Edge-like).
/// Opaque dialog surface in every theme, Glass included.
fn draw_print(app: &mut App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    let t = app.theme;
    p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::rgba(8, 14, 26, 140));
    let rect = Rect::new((w - 920.0) / 2.0, (h - 600.0) / 2.0, 920.0, 600.0);
    p.shadow(
        rect,
        16.0,
        Point::new(0.0, 6.0),
        22.0,
        Color::rgba(5, 10, 20, 110),
    );
    p.rounded_rect(rect, 16.0, t.dialog_surface());
    p.border(rect, 16.0, 1.0, t.border);
    // Leap-19: preview leading, settings trailing (swap in
    // RTL); labels start-aligned. Page content unmirrored.
    let layout = print_layout(mr(rect), app.rtl());
    draw_anchor(
        text,
        p,
        layout.title,
        &app.tr("print"),
        rect.y() + 42.0,
        20.0,
        t.text,
    );
    draw_anchor(
        text,
        p,
        layout.note,
        &app.tr("print_note"),
        rect.y() + 66.0,
        12.5,
        t.text_muted,
    );
    let (title, paras) = app.print_document();
    let settings = app.print_settings.clone();
    let pages = paginate(&settings, &title, &paras);
    let selected = parse_page_range(&settings.range_text, pages.len());
    // Preview sheet.
    let sheet = rm(layout.sheet);
    p.fill_rect(sheet, Color::rgb(0x8a, 0x90, 0x9c));
    let (pw, ph) = settings.page_points();
    let scale = ((sheet.width() - 48.0) / pw).min((sheet.height() - 48.0) / ph);
    let page_rect = Rect::new(
        sheet.center().x - pw * scale / 2.0,
        sheet.center().y - ph * scale / 2.0,
        pw * scale,
        ph * scale,
    );
    p.shadow(
        page_rect,
        2.0,
        Point::new(0.0, 3.0),
        10.0,
        Color::rgba(0, 0, 0, 90),
    );
    p.fill_rect(page_rect, Color::WHITE);
    let margin = settings.margins.points() * scale;
    let first = selected
        .as_ref()
        .ok()
        .and_then(|sel| sel.first().copied())
        .unwrap_or(1);
    if let Some(page) = pages.get(first - 1) {
        p.push_clip(page_rect);
        // True page scale: preview lines fit the sheet exactly
        // as they will print (small, like a real scaled preview).
        let body_px = (settings.body_font_pt() * scale).clamp(4.5, 13.0);
        let mut ly = page_rect.y() + margin + body_px + 6.0;
        if settings.headers_footers {
            let head = text.fit(&title, 9.0, page_rect.width() - 2.0 * margin);
            text.draw(
                p,
                &head,
                page_rect.x() + margin,
                page_rect.y() + margin - 8.0,
                9.0,
                Color::rgb(0x77, 0x7d, 0x88),
            );
        }
        for line in &page.lines {
            if ly > page_rect.bottom() - margin {
                break;
            }
            if !line.text.is_empty() {
                let size = if line.heading {
                    body_px * 1.55
                } else {
                    body_px
                };
                text.draw(
                    p,
                    &line.text,
                    page_rect.x() + margin,
                    ly,
                    size,
                    Color::rgb(0x1a, 0x1d, 0x24),
                );
            }
            ly += if line.heading {
                body_px * 2.1
            } else {
                body_px * 1.45
            };
        }
        if settings.headers_footers {
            let foot = format!("Page {first} of {}", pages.len());
            text.draw(
                p,
                &foot,
                page_rect.x() + margin,
                page_rect.bottom() - margin + 14.0,
                9.0,
                Color::rgb(0x77, 0x7d, 0x88),
            );
        }
        p.pop_clip();
    }
    let page_note = match &selected {
        Ok(sel) => format!("{} page(s) total, {} selected", pages.len(), sel.len()),
        Err(e) => e.clone(),
    };
    draw_anchor(
        text,
        p,
        layout.page_note,
        &page_note,
        rect.bottom() - 24.0,
        12.5,
        t.text_muted,
    );
    // Settings column.
    let col = rm(layout.settings);
    let rows: [(String, String, &'static str); 4] = [
        (
            app.tr("paper_size"),
            settings.size.label().to_string(),
            "size",
        ),
        (
            app.tr("orientation"),
            settings.orientation.label().to_string(),
            "orientation",
        ),
        (
            app.tr("margins"),
            settings.margins.label().to_string(),
            "margins",
        ),
        (
            app.tr("headers_footers"),
            app.tr(if settings.headers_footers {
                "on"
            } else {
                "off"
            }),
            "headers",
        ),
    ];
    let mut y = col.y();
    for (label, value, key) in rows {
        draw_anchor(
            text,
            p,
            text_start(mr(col), 0.0, app.rtl()),
            &label,
            y + 16.0,
            13.0,
            t.text_muted,
        );
        let btn = Rect::new(col.x(), y + 24.0, col.width(), 40.0);
        button(app, text, p, btn, &value, false, Action::PrintCycle(key));
        y += 76.0;
    }
    draw_anchor(
        text,
        p,
        text_start(mr(col), 0.0, app.rtl()),
        &app.tr("scale"),
        y + 16.0,
        13.0,
        t.text_muted,
    );
    let (minus_m, plus_m) = print_scale_buttons(mr(col), y + 24.0, app.rtl());
    let minus = rm(minus_m);
    button(app, text, p, minus, "-", false, Action::PrintScale(-10));
    text.draw_center(
        p,
        &format!("{}%", settings.scale_pct),
        col.center().x,
        y + 50.0,
        15.0,
        t.text,
    );
    let plus = rm(plus_m);
    button(app, text, p, plus, "+", false, Action::PrintScale(10));
    y += 76.0;
    draw_anchor(
        text,
        p,
        text_start(mr(col), 0.0, app.rtl()),
        &app.tr("pages_range"),
        y + 16.0,
        13.0,
        t.text_muted,
    );
    let range_rect = Rect::new(col.x(), y + 24.0, col.width(), 40.0);
    p.rounded_rect(range_rect, 10.0, card_fill(app));
    p.border(range_rect, 10.0, 1.0, t.border);
    let (range_shown, range_color) = if settings.range_text.is_empty() {
        (app.tr("all_pages_hint"), t.text_faint)
    } else {
        (settings.range_text.clone(), t.text)
    };
    draw_anchor(
        text,
        p,
        text_start(mr(range_rect), 14.0, app.rtl()),
        &range_shown,
        range_rect.center().y + 5.0,
        14.0,
        range_color,
    );
    let save = rm(layout.save);
    button(
        app,
        text,
        p,
        save,
        &app.tr("save_pdf"),
        true,
        Action::PrintSavePdf,
    );
    let cancel = rm(layout.cancel);
    button(
        app,
        text,
        p,
        cancel,
        &app.tr("cancel"),
        false,
        Action::PrintClose,
    );
}

fn chrome_panel(app: &App, p: &mut Painter, rect: Rect) {
    if app.theme.is_glass() {
        p.glass_panel(rect, 0.0, app.theme.surface, 8.0);
    } else {
        p.fill_rect(rect, app.theme.surface);
    }
}

fn draw_tab_bar(app: &mut App, text: &Text, p: &mut Painter, w: f32) {
    let t = app.theme;
    let rtl = app.rtl();
    chrome_panel(app, p, Rect::new(0.0, 0.0, w, tab_bar_h()));
    // Logical geometry (leading edge = left in LTR, right in
    // RTL) mapped to physical pixels at paint time (Leap-16).
    let mx = |x: f32, width: f32| if rtl { mirror_x(x, width, w) } else { x };
    let mpt = |x: f32| if rtl { w - x } else { x };
    let mrect = |r: Rect| Rect::new(mx(r.x(), r.width()), r.y(), r.width(), r.height());
    // Crab mark at the leading edge of the tab strip.
    draw_crab(p, mpt(26.0), tab_bar_h() / 2.0 + 2.0, 11.0, CRAB);
    let count = app.session.tabs().len();
    // Strip cells (Leap-8): group chips plus visible tabs;
    // collapsed groups hide their members except the active tab.
    let items = app.session.strip_items();
    let active = app.session.active_index();
    // Clone summaries so hits can be registered mutably.
    enum Cell {
        Chip {
            id: u64,
            label: String,
            color: Color,
            collapsed: bool,
            members: usize,
            first_index: usize,
        },
        Tab {
            index: usize,
            id: u64,
            title: String,
            pinned: bool,
            internal: bool,
            group_id: Option<u64>,
            group_color: Option<Color>,
        },
    }
    let cells: Vec<Cell> = items
        .iter()
        .filter_map(|item| match item {
            StripItem::Group(id) => app.session.group(*id).map(|g| {
                let (r, gr, b) = g.color.rgb();
                Cell::Chip {
                    id: *id,
                    label: g.label(),
                    color: Color::rgb(r, gr, b),
                    collapsed: g.collapsed,
                    members: app.session.group_members(*id).len(),
                    first_index: app.session.group_members(*id).first().copied().unwrap_or(0),
                }
            }),
            StripItem::Tab(i) => app.session.tabs().get(*i).map(|tab| Cell::Tab {
                index: *i,
                id: tab.id,
                title: tab.title().to_string(),
                pinned: tab.pinned,
                internal: tab.current.url.starts_with("crabby://"),
                group_id: tab.group_id,
                group_color: tab.group_id.and_then(|id| app.session.group(id)).map(|g| {
                    let (r, gr, b) = g.color.rgb();
                    Color::rgb(r, gr, b)
                }),
            }),
        })
        .collect();
    // Leap-16 narrow planner: chips and tabs shrink in stages
    // so the strip and new-tab button always fit the window.
    let inputs: Vec<StripCellInput> = cells
        .iter()
        .map(|cell| match cell {
            Cell::Chip {
                label,
                collapsed,
                members,
                ..
            } => {
                let shown = if *collapsed {
                    format!("{label} ({members})")
                } else {
                    label.clone()
                };
                StripCellInput::Chip {
                    label_w: text.width(&shown, 12.5),
                    members: *members,
                }
            }
            Cell::Tab { pinned, .. } => {
                if *pinned {
                    StripCellInput::Pinned
                } else {
                    StripCellInput::Tab
                }
            }
        })
        .collect();
    let plan = plan_strip(w, &inputs);
    let drag_target = app
        .tab_drag
        .as_ref()
        .filter(|d| d.active && !d.is_cancelled())
        .map(|d| d.target);
    let dragged_id = app.tab_drag.as_ref().filter(|d| d.active).map(|d| d.tab_id);
    let dragged_payload: Vec<u64> = app
        .tab_drag
        .as_ref()
        .filter(|d| d.active)
        .map(|d| d.payload_ids.clone())
        .unwrap_or_default();
    let dragged_group = app
        .tab_drag
        .as_ref()
        .filter(|d| d.active)
        .and_then(|d| d.group_drag);
    let mut drop_cells: Vec<DropCell> = Vec::new();
    let mut x = LEADING_W;
    for (cell, cell_w) in cells.iter().zip(plan.widths.iter()) {
        let cell_w = *cell_w;
        match cell {
            Cell::Chip {
                id,
                label,
                color,
                collapsed,
                members,
                first_index,
            } => {
                let logical = Rect::new(x, 10.0, cell_w, tab_bar_h() - 13.0);
                let rect = mrect(logical);
                p.rounded_rect(rect, 9.0, *color);
                // Drag hover: a white ring + the drop hint in
                // the status line (set by the move handler).
                if dragged_group == Some(*id) {
                    // The chip being dragged as a whole group.
                    p.border(rect, 9.0, 2.5, Color::rgb(0xff, 0xff, 0xff));
                    p.border(
                        Rect::new(
                            rect.x() - 2.0,
                            rect.y() - 2.0,
                            rect.width() + 4.0,
                            rect.height() + 4.0,
                        ),
                        11.0,
                        1.5,
                        CRAB,
                    );
                }
                if drag_target == Some(DropTarget::Group(*id)) {
                    p.border(rect, 9.0, 2.5, Color::rgb(0xff, 0xff, 0xff));
                    p.border(
                        Rect::new(
                            rect.x() - 2.0,
                            rect.y() - 2.0,
                            rect.width() + 4.0,
                            rect.height() + 4.0,
                        ),
                        11.0,
                        1.5,
                        CRAB,
                    );
                }
                let shown = if plan.chip_mode == ChipMode::CountOnly {
                    format!("{members}")
                } else if *collapsed {
                    format!("{label} ({members})")
                } else {
                    label.clone()
                };
                let fitted = text.fit(&shown, 12.5, (cell_w - 48.0).max(12.0));
                let fitted_w = text.width(&fitted, 12.5);
                text.draw(
                    p,
                    &fitted,
                    mx(logical.x() + 12.0, fitted_w),
                    rect.center().y + 4.5,
                    12.5,
                    Color::rgb(0xff, 0xff, 0xff),
                );
                hit(app, rect, Action::GroupChip(*id));
                // Edit dots at the logical trailing edge;
                // registered after the chip hit so this zone
                // wins the click.
                let edit = mrect(Rect::new(
                    logical.right() - 24.0,
                    logical.y(),
                    24.0,
                    logical.height(),
                ));
                if edit.contains(app.hover) {
                    p.rounded_rect(
                        Rect::new(edit.x() + 2.0, edit.y() + 3.0, 20.0, edit.height() - 6.0),
                        6.0,
                        Color::rgba(255, 255, 255, 56),
                    );
                }
                for dy in [-6.0, 0.0, 6.0] {
                    p.circle(
                        Point::new(edit.center().x, edit.center().y + dy),
                        1.8,
                        Color::rgb(0xff, 0xff, 0xff),
                    );
                }
                hit(app, edit, Action::GroupEdit(*id));
                drop_cells.push(DropCell::Chip {
                    group_id: *id,
                    first_index: *first_index,
                    rect: StripRect::new(rect.x(), rect.y(), rect.width(), rect.height()),
                });
                x += cell_w + CELL_GAP;
            }
            Cell::Tab {
                index: i,
                id: tab_id,
                title,
                pinned,
                internal,
                group_id,
                group_color,
            } => {
                let logical = Rect::new(x, 7.0, cell_w, tab_bar_h() - 7.0);
                let rect = mrect(logical);
                let is_active = *i == active;
                let is_dragged =
                    dragged_payload.contains(tab_id) || dragged_id.is_some_and(|id| id == *tab_id);
                let is_selected = app.selection.len() > 1 && app.selection.contains(*tab_id);
                let fill = if is_active {
                    content_bg(app)
                } else if is_selected {
                    // Selected tabs read at a glance in every
                    // theme: crab-tinted fill plus the ring
                    // below, never color alone.
                    Color::rgba(0xf0, 0x64, 0x23, 52)
                } else if rect.contains(app.hover) {
                    t.surface_hover
                } else {
                    t.control
                };
                p.rounded_rect(rect, 9.0, fill);
                if is_dragged {
                    p.border(rect, 9.0, 2.0, CRAB);
                } else if is_selected {
                    p.border(rect, 9.0, 1.8, CRAB);
                }
                if is_active && !is_dragged {
                    p.fill_rect(
                        Rect::new(
                            rect.x() + 12.0,
                            rect.y(),
                            (rect.width() - 24.0).max(0.0),
                            3.0,
                        ),
                        CRAB,
                    );
                }
                // Group color bar along the tab's bottom edge.
                if let Some(color) = group_color {
                    p.fill_rect(
                        Rect::new(
                            rect.x() + 10.0,
                            rect.bottom() - 4.0,
                            (rect.width() - 20.0).max(0.0),
                            3.0,
                        ),
                        *color,
                    );
                }
                // Reorder insertion bar on the logical edge the
                // dragged tab would land against.
                if let Some(DropTarget::Reorder { target, before }) = drag_target {
                    if target == *i {
                        let bar_logical_x = if before {
                            logical.x() - 4.0
                        } else {
                            logical.right() + 1.0
                        };
                        p.fill_rect(
                            Rect::new(
                                mx(bar_logical_x, 3.0),
                                logical.y() + 2.0,
                                3.0,
                                logical.height() - 4.0,
                            ),
                            CRAB,
                        );
                    }
                }
                let cy = rect.center().y + 2.0;
                // Icon stays at the leading edge even icon-only,
                // so it never collides with the close X.
                let icon_cx = logical.x() + 17.0;
                if *internal {
                    draw_crab(p, mpt(icon_cx), cy + 1.0, 7.5, CRAB);
                } else {
                    icon_globe(p, Point::new(mpt(icon_cx), cy), 7.5, t.text_muted);
                }
                // Tab hit first, close hit after it, so the
                // close zone wins its own clicks (Leap-16 fix:
                // the close X was shadowed by the tab hit).
                hit(app, rect, Action::Tab(*i));
                if *pinned {
                    icon_pin(p, Point::new(mpt(logical.right() - 13.0), cy), t.text_faint);
                } else {
                    if cell_w >= 72.0 {
                        let label = text.fit(title, 13.0, cell_w - 62.0);
                        let label_w = text.width(&label, 13.0);
                        text.draw(
                            p,
                            &label,
                            mx(logical.x() + 30.0, label_w),
                            cy + 4.5,
                            13.0,
                            if is_active { t.text } else { t.text_muted },
                        );
                    }
                    if cell_w >= 48.0 {
                        let close = mrect(Rect::new(logical.right() - 28.0, cy - 10.0, 20.0, 20.0));
                        if close.contains(app.hover) {
                            p.rounded_rect(close, 5.0, t.surface_hover);
                        }
                        icon_x(p, close.center(), 4.5, t.text_muted);
                        hit(app, close, Action::CloseTab(*i));
                    }
                }
                drop_cells.push(DropCell::Tab {
                    index: *i,
                    id: *tab_id,
                    group_id: *group_id,
                    pinned: *pinned,
                    rect: StripRect::new(rect.x(), rect.y(), rect.width(), rect.height()),
                });
                x += cell_w + CELL_GAP;
            }
        }
    }
    let new_logical = Rect::new(x + 2.0, 9.0, 34.0, 30.0);
    let new_rect = mrect(new_logical);
    if drag_target == Some(DropTarget::UngroupToEnd) {
        p.rounded_rect(new_rect, 8.0, t.surface_hover);
        p.border(new_rect, 8.0, 2.0, CRAB);
    } else if new_rect.contains(app.hover) {
        p.rounded_rect(new_rect, 8.0, t.surface_hover);
    }
    icon_plus(p, new_rect.center(), 7.0, t.text);
    hit(app, new_rect, Action::NewTab);
    drop_cells.push(DropCell::NewTab {
        rect: StripRect::new(
            new_rect.x(),
            new_rect.y(),
            new_rect.width(),
            new_rect.height(),
        ),
    });
    app.strip_drop_cells = drop_cells;
    // Window caption hint (familiar Windows layout; the OS draws
    // the real caption buttons above this strip in a framed
    // window). Hidden when the planner says it cannot fit.
    if plan.caption_visible {
        let label = format!(
            "Crabby Browser  \u{b7}  {}",
            crabby_browser::i18n::tabs_label(&app.locale, count)
        );
        if rtl {
            text.draw(p, &label, 16.0, tab_bar_h() / 2.0 + 4.5, 12.5, t.text_faint);
        } else {
            text.draw_right(
                p,
                &label,
                w - 16.0,
                tab_bar_h() / 2.0 + 4.5,
                12.5,
                t.text_faint,
            );
        }
    }
}

fn draw_drag_ghost(app: &App, text: &Text, p: &mut Painter) {
    let t = app.theme;
    // Drag ghost: the payload follows the pointer so the drop
    // target reads clearly in every theme. Leap-17 payloads
    // label themselves: a group ghost carries the group name
    // and color, a multi-selection its count, and a tear-off
    // hover says releasing opens a new window.
    if let Some(drag) = app.tab_drag.as_ref().filter(|d| d.active) {
        if let Some(tab) = app.session.tabs().iter().find(|tab| tab.id == drag.tab_id) {
            let tear_off = drag.target == DropTarget::TearOff && !drag.is_cancelled();
            let ghost_w = if tear_off { 252.0 } else { 176.0 };
            // Ghost hangs below the pointer so the drop target
            // (chip ring / insertion bar) stays visible.
            let ghost = Rect::new(
                app.hover.x - ghost_w / 2.0,
                app.hover.y + 14.0,
                ghost_w,
                32.0,
            );
            p.shadow(
                ghost,
                9.0,
                Point::new(0.0, 3.0),
                8.0,
                Color::rgba(5, 10, 20, 90),
            );
            p.rounded_rect(ghost, 9.0, content_bg(app));
            p.border(ghost, 9.0, 1.5, CRAB);
            let group = drag
                .group_drag
                .or(tab.group_id)
                .and_then(|gid| app.session.group(gid));
            if let Some(group) = group {
                let (r, g, b) = group.color.rgb();
                p.fill_rect(
                    Rect::new(
                        ghost.x() + 10.0,
                        ghost.bottom() - 4.0,
                        ghost.width() - 20.0,
                        3.0,
                    ),
                    Color::rgb(r, g, b),
                );
            }
            let label = if tear_off {
                app.tr("tear_off_hint")
            } else if let Some(group) = drag.group_drag.and_then(|gid| app.session.group(gid)) {
                format!(
                    "{} ({})",
                    group.label(),
                    crabby_browser::i18n::tabs_label(&app.locale, drag.payload_ids.len())
                )
            } else if drag.payload_ids.len() > 1 {
                format!("{} {}", drag.payload_ids.len(), app.tr("tabs_selected"))
            } else {
                tab.title().to_string()
            };
            let label = text.fit(&label, 13.0, ghost_w - 48.0);
            text.draw(
                p,
                &label,
                ghost.x() + 14.0,
                ghost.center().y + 4.5,
                13.0,
                t.text,
            );
            // Count badge for block payloads.
            if drag.payload_ids.len() > 1 {
                let badge = Rect::new(ghost.right() - 30.0, ghost.y() + 6.0, 22.0, 20.0);
                p.rounded_rect(badge, 10.0, CRAB);
                text.draw_center(
                    p,
                    &drag.payload_ids.len().to_string(),
                    badge.center().x,
                    badge.center().y + 4.5,
                    12.0,
                    Color::rgb(0xff, 0xff, 0xff),
                );
            }
        }
    }
}

fn toolbar_button(
    app: &mut App,
    p: &mut Painter,
    logical_x: f32,
    w: f32,
    enabled: bool,
    action: Action,
    draw_icon: impl Fn(&mut Painter, Point, Color),
) {
    let t = app.theme;
    let x = if app.rtl() {
        mirror_x(logical_x, 36.0, w)
    } else {
        logical_x
    };
    let rect = Rect::new(x, tab_bar_h() + 8.0, 36.0, 36.0);
    if enabled && rect.contains(app.hover) {
        p.rounded_rect(rect, 9.0, t.surface_hover);
    }
    let color = if enabled { t.text } else { t.text_faint };
    draw_icon(p, rect.center(), color);
    if enabled {
        hit(app, rect, action);
    }
}

fn draw_toolbar(app: &mut App, text: &Text, p: &mut Painter, w: f32) {
    let t = app.theme;
    let rtl = app.rtl();
    let mx = |x: f32, width: f32| if rtl { mirror_x(x, width, w) } else { x };
    let mpt = |x: f32| if rtl { w - x } else { x };
    chrome_panel(app, p, Rect::new(0.0, tab_bar_h(), w, toolbar_h()));
    let (can_back, can_fwd) = {
        let tab = app.session.active();
        (tab.can_go_back(), tab.can_go_forward())
    };
    // Back/forward chevrons point toward the leading/trailing
    // edge, so they flip in RTL like every desktop browser.
    let back_dir = if rtl { -1.0 } else { 1.0 };
    toolbar_button(app, p, 10.0, w, can_back, Action::Back, |p, c, col| {
        icon_chevron(p, c, 8.0, back_dir, col)
    });
    toolbar_button(app, p, 50.0, w, can_fwd, Action::Forward, |p, c, col| {
        icon_chevron(p, c, 8.0, -back_dir, col)
    });
    toolbar_button(app, p, 90.0, w, true, Action::Reload, |p, c, col| {
        icon_reload(p, c, 8.0, col)
    });
    toolbar_button(app, p, 130.0, w, true, Action::Home, |p, c, col| {
        icon_home(p, c, 9.0, col)
    });

    // Address pill (logical rect, mirrored for RTL).
    let addr_logical = Rect::new(
        176.0,
        tab_bar_h() + 8.0,
        (w - 176.0 - 150.0).max(200.0),
        36.0,
    );
    let addr = Rect::new(
        mx(addr_logical.x(), addr_logical.width()),
        addr_logical.y(),
        addr_logical.width(),
        addr_logical.height(),
    );
    let addr_fill = if t.is_glass() {
        Color::rgb(0x10, 0x24, 0x40)
    } else {
        t.content
    };
    p.rounded_rect(addr, 18.0, addr_fill);
    p.border(
        addr,
        18.0,
        if app.address_focused { 2.0 } else { 1.0 },
        if app.address_focused { CRAB } else { t.border },
    );
    let cy = addr.center().y;
    let url = app.session.active().current.url.clone();
    let secure = url.starts_with("https://");
    let internal = url.starts_with("crabby://");
    let icon_cx = mpt(addr_logical.x() + 20.0);
    if internal {
        draw_crab(p, icon_cx, cy + 1.0, 7.5, CRAB);
    } else if secure {
        icon_lock(p, Point::new(icon_cx, cy), GREEN);
    } else {
        icon_globe(p, Point::new(icon_cx, cy), 8.0, t.text_muted);
    }
    let (shown, color) = if app.address.is_empty() && !app.address_focused {
        (app.tr("address_placeholder"), t.text_faint)
    } else {
        (app.address.clone(), t.text)
    };
    let shown = text.fit(&shown, 14.0, addr.width() - 84.0);
    let shown_w = text.width(&shown, 14.0);
    text.draw(
        p,
        &shown,
        mx(addr_logical.x() + 38.0, shown_w),
        cy + 5.0,
        14.0,
        color,
    );
    if app.address_focused {
        let cx = addr_logical.x() + 40.0 + shown_w;
        // Ghost-text host completion (Leap-7): faint suffix,
        // caret stays after the typed text; Enter still
        // navigates the typed text unless a row is highlighted.
        if let Some(suffix) = app.omnibox.inline_completion() {
            let suffix = text.fit(&suffix, 14.0, (addr_logical.right() - 44.0 - cx).max(0.0));
            let suffix_w = text.width(&suffix, 14.0);
            text.draw(
                p,
                &suffix,
                mx(cx + 2.0, suffix_w),
                cy + 5.0,
                14.0,
                t.text_faint,
            );
        }
        p.fill_rect(Rect::new(mpt(cx), cy - 9.0, 1.6, 18.0), CRAB);
    }
    hit(app, addr, Action::AddressFocus);
    // Star inside the pill's trailing end.
    let star_rect = Rect::new(mx(addr_logical.right() - 38.0, 28.0), cy - 14.0, 28.0, 28.0);
    let bookmarked = app.bookmarks.contains(&url);
    icon_star(
        p,
        star_rect.center(),
        9.0,
        if bookmarked { CRAB } else { t.text_muted },
        bookmarked,
    );
    hit(app, star_rect, Action::Star);

    // Trailing cluster: find, downloads, menu.
    let rx = w - 138.0;
    toolbar_button(app, p, rx, w, true, Action::FindToggle, |p, c, col| {
        icon_search(p, c, 9.0, col)
    });
    toolbar_button(
        app,
        p,
        rx + 42.0,
        w,
        true,
        Action::DownloadsPage,
        |p, c, col| icon_download(p, c, 9.0, col),
    );
    if app.downloads.active_count() > 0 {
        p.circle(
            Point::new(mpt(rx + 42.0 + 28.0), tab_bar_h() + 14.0),
            5.0,
            CRAB,
        );
    }
    toolbar_button(
        app,
        p,
        rx + 84.0,
        w,
        true,
        Action::MenuToggle,
        |p, c, col| icon_menu_dots(p, c, col),
    );
}

/// Address-bar suggestions dropdown (Leap-7): ranked local
/// rows (bookmark/reading/history merged) plus the search
/// fallback, highlighted row from keyboard or hover, source
/// badge per row. Registered after page content so rows win
/// hit-testing; Light/Dark/Glass via theme tokens only.
fn draw_omnibox(app: &mut App, text: &Text, p: &mut Painter, w: f32) {
    let t = app.theme;
    let rows: Vec<OmniboxRow> = app.omnibox.rows().to_vec();
    if rows.is_empty() {
        return;
    }
    let rtl = app.rtl();
    let mx = |x: f32, width: f32| if rtl { mirror_x(x, width, w) } else { x };
    let width = (w - 176.0 - 150.0).max(200.0);
    let x = mx(176.0, width);
    let y = tab_bar_h() + 48.0;
    let row_h = 46.0;
    let panel = Rect::new(x, y, width, row_h * rows.len() as f32 + 8.0);
    card(p, app, panel);
    let highlighted = app.omnibox.highlighted();
    for (i, row) in rows.iter().enumerate() {
        let rect = Rect::new(x + 4.0, y + 4.0 + i as f32 * row_h, width - 8.0, row_h);
        let hovered = rect.contains(app.hover);
        if highlighted == Some(i) || hovered {
            p.rounded_rect(rect, 8.0, t.surface_hover);
            if highlighted == Some(i) {
                p.border(rect, 8.0, 1.5, CRAB);
            }
        }
        let cy = rect.center().y;
        let icon_cx = if rtl {
            rect.right() - 18.0
        } else {
            rect.x() + 18.0
        };
        match row.source_key() {
            "bookmark" => icon_star(p, Point::new(icon_cx, cy), 8.0, CRAB, true),
            "unread" | "reading" => icon_book(p, Point::new(icon_cx, cy), 8.0, t.text_muted),
            "search" => icon_search(p, Point::new(icon_cx, cy), 8.0, t.text_muted),
            _ => icon_globe(p, Point::new(icon_cx, cy), 8.0, t.text_muted),
        }
        let badge = match row.source_key() {
            "bookmark" => app.tr("bookmark"),
            "unread" => app.tr("unread"),
            "reading" => app.tr("reading_list"),
            "search" => app.tr("search"),
            _ => app.tr("history"),
        };
        let badge_w = text.width(&badge, 11.0) + 16.0;
        let badge_rect = if rtl {
            Rect::new(rect.x() + 10.0, cy - 11.0, badge_w, 22.0)
        } else {
            Rect::new(rect.right() - badge_w - 10.0, cy - 11.0, badge_w, 22.0)
        };
        p.rounded_rect(badge_rect, 11.0, t.control);
        p.border(badge_rect, 11.0, 1.0, t.border);
        text.draw_center(
            p,
            &badge,
            badge_rect.center().x,
            cy + 4.0,
            11.0,
            t.text_muted,
        );
        let text_w = (rect.width() - badge_w - 58.0).max(60.0);
        let title = text.fit(&row.title(), 13.5, text_w);
        let title_x = if rtl {
            rect.right() - 36.0 - text.width(&title, 13.5)
        } else {
            rect.x() + 36.0
        };
        text.draw(p, &title, title_x, cy - 3.0, 13.5, t.text);
        let detail = match row {
            OmniboxRow::Search { engine, .. } => {
                format!("{} {}", app.tr("search_with"), engine.label())
            }
            OmniboxRow::Visit(s) => s.url.clone(),
        };
        let detail = text.fit(&detail, 11.5, text_w);
        let detail_x = if rtl {
            rect.right() - 36.0 - text.width(&detail, 11.5)
        } else {
            rect.x() + 36.0
        };
        text.draw(p, &detail, detail_x, cy + 14.0, 11.5, t.text_muted);
        hit(app, rect, Action::SuggestionRow(i));
    }
}

fn draw_bookmarks_bar(app: &mut App, text: &Text, p: &mut Painter, w: f32) {
    let t = app.theme;
    let y = tab_bar_h() + toolbar_h();
    chrome_panel(app, p, Rect::new(0.0, y, w, bookmarks_h()));
    p.fill_rect(Rect::new(0.0, y + bookmarks_h() - 1.0, w, 1.0), t.border);
    let items: Vec<(String, String)> = app
        .bookmarks
        .items()
        .iter()
        .map(|b| (b.title.clone(), b.url.clone()))
        .collect();
    let rtl = app.rtl();
    let mx = |x: f32, width: f32| if rtl { mirror_x(x, width, w) } else { x };
    let mut x = 12.0;
    for (title, url) in items {
        let label = text.fit(&title, 12.5, 150.0);
        let chip_w = text.width(&label, 12.5) + 34.0;
        if x + chip_w > w - 300.0 {
            break;
        }
        let rect = Rect::new(mx(x, chip_w), y + 5.0, chip_w, 24.0);
        if rect.contains(app.hover) {
            p.rounded_rect(rect, 7.0, t.surface_hover);
        }
        let icon_cx = if rtl {
            rect.right() - 13.0
        } else {
            rect.x() + 13.0
        };
        icon_globe(p, Point::new(icon_cx, rect.center().y), 6.5, t.text_muted);
        let label_w = text.width(&label, 12.5);
        text.draw(
            p,
            &label,
            mx(x + 24.0, label_w),
            rect.center().y + 4.5,
            12.5,
            t.text,
        );
        hit(app, rect, Action::Bookmark(url));
        x += chip_w + 4.0;
    }
    // Theme segmented control, trailing aligned.
    let seg_w = 64.0;
    let seg_x = w - 12.0 - seg_w * 3.0;
    let track = Rect::new(mx(seg_x, seg_w * 3.0), y + 5.0, seg_w * 3.0, 24.0);
    p.rounded_rect(track, 8.0, t.control);
    p.border(track, 8.0, 1.0, t.border);
    for (i, (kind, label)) in [
        (ThemeKind::Light, "theme_light"),
        (ThemeKind::Dark, "theme_dark"),
        (ThemeKind::Glass, "theme_glass"),
    ]
    .iter()
    .enumerate()
    {
        let rect = Rect::new(mx(seg_x + i as f32 * seg_w, seg_w), y + 5.0, seg_w, 24.0);
        if app.theme.kind == *kind {
            suite::button_surface(
                p,
                rect.inset(2.0, 2.0, 2.0, 2.0),
                suite::Btn::Accent,
                &suite::palette(t.kind),
                suite::BtnState::default(),
            );
            text.draw_center(
                p,
                &app.tr(label),
                rect.center().x,
                rect.center().y + 4.5,
                12.5,
                Color::WHITE,
            );
        } else {
            text.draw_center(
                p,
                &app.tr(label),
                rect.center().x,
                rect.center().y + 4.5,
                12.5,
                t.text_muted,
            );
        }
        hit(app, rect, Action::Theme(*kind));
    }
}

fn draw_status(app: &mut App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    let t = app.theme;
    let y = h - status_h();
    chrome_panel(app, p, Rect::new(0.0, y, w, status_h()));
    p.fill_rect(Rect::new(0.0, y, w, 1.0), t.border);
    let status = text.fit(&app.status, 12.0, (w - 460.0).max(120.0));
    if app.rtl() {
        text.draw_right(p, &status, w - 14.0, y + 18.0, 12.0, t.text_muted);
    } else {
        text.draw(p, &status, 14.0, y + 18.0, 12.0, t.text_muted);
    }
    let tab = app.session.active();
    let right = format!(
        "Zoom {:.0}%  ·  {} history  ·  {} bookmarks  ·  Tracking: {}",
        tab.zoom * 100.0,
        app.history.len(),
        app.bookmarks.len(),
        app.privacy.tracking_protection.label()
    );
    if app.rtl() {
        text.draw(p, &right, 14.0, y + 18.0, 12.0, t.text_faint);
    } else {
        text.draw_right(p, &right, w - 14.0, y + 18.0, 12.0, t.text_faint);
    }
}

fn column(content: Rect, max_w: f32) -> Rect {
    let w = (content.width() - 96.0).min(max_w).max(320.0);
    Rect::new(
        content.x() + (content.width() - w) / 2.0,
        content.y(),
        w,
        content.height(),
    )
}

// ----- Leap-18 RTL mirroring helpers (pure planner in
// `mirror.rs`; LTR resolution is the old coordinates) -----
fn mr(r: Rect) -> MRect {
    MRect::new(r.x(), r.y(), r.width(), r.height())
}
fn rm(m: MRect) -> Rect {
    Rect::new(m.x, m.y, m.w, m.h)
}
/// Rect anchored to the trailing edge (`inset` from it).
fn trailing_rect(container: Rect, inset: f32, y: f32, w: f32, h: f32, rtl: bool) -> Rect {
    rm(mirror_trailing(mr(container), inset, y, w, h, rtl))
}
/// Rect anchored to the leading edge (`inset` from it).
fn leading_rect(container: Rect, inset: f32, y: f32, w: f32, h: f32, rtl: bool) -> Rect {
    rm(mirror_leading(mr(container), inset, y, w, h, rtl))
}
/// Draw text at a logical anchor (start- or end-aligned).
fn draw_anchor(
    text: &Text,
    p: &mut Painter,
    anchor: TextAnchor,
    s: &str,
    baseline: f32,
    size: f32,
    color: Color,
) {
    if anchor.align_right {
        text.draw_right(p, s, anchor.x, baseline, size, color);
    } else {
        text.draw(p, s, anchor.x, baseline, size, color);
    }
}

/// Thumbnail tile color from a hue (Leap-18): muted HSL so
/// tiles read as site marks in Light/Dark/Glass alike.
fn hue_color(hue: u16) -> Color {
    let h = (hue % 360) as f32 / 60.0;
    let (s_, l) = (0.45f32, 0.42f32);
    let c = (1.0 - (2.0 * l - 1.0).abs()) * s_;
    let x = c * (1.0 - (h % 2.0 - 1.0).abs());
    let (r, g, b) = match h as i32 {
        0 => (c, x, 0.0),
        1 => (x, c, 0.0),
        2 => (0.0, c, x),
        3 => (0.0, x, c),
        4 => (x, 0.0, c),
        _ => (c, 0.0, x),
    };
    let m = l - c / 2.0;
    Color::rgb(
        ((r + m) * 255.0) as u8,
        ((g + m) * 255.0) as u8,
        ((b + m) * 255.0) as u8,
    )
}

fn page_title(app: &App, text: &Text, p: &mut Painter, col: Rect, title: &str, sub: &str) -> f32 {
    let t = app.theme;
    let anchor = text_start(mr(col), 0.0, app.rtl());
    draw_anchor(text, p, anchor, title, col.y() + 52.0, 28.0, t.text);
    draw_anchor(text, p, anchor, sub, col.y() + 78.0, 13.5, t.text_muted);
    col.y() + 98.0
}

fn draw_start(app: &mut App, text: &Text, p: &mut Painter, content: Rect) {
    let t = app.theme;
    let col = column(content, 980.0);
    // Hero band: navy in every theme, paper text, crab mark.
    // Leap-19: the whole body mirrors in RTL through the
    // mirror planner (hero leading, tiles flow, status
    // cards swap); LTR coordinates are unchanged.
    let hero = Rect::new(col.x(), content.y() + 28.0, col.width(), 168.0);
    let tiles_y = hero.bottom() + 26.0;
    let cards_y = tiles_y + 140.0;
    let layout = start_layout(mr(col), mr(hero), cards_y, app.rtl());
    p.rounded_rect_gradient(hero, 16.0, NAVY2, NAVY);
    draw_crab(p, layout.hero_mark_cx, hero.center().y + 6.0, 42.0, CRAB);
    draw_anchor(
        text,
        p,
        layout.hero_title,
        "Crabby Browser",
        hero.y() + 66.0,
        34.0,
        Color::WHITE,
    );
    draw_anchor(
        text,
        p,
        layout.hero_subtitle,
        &app.tr("start_subtitle"),
        hero.y() + 94.0,
        14.5,
        Color::rgb(0xc9, 0xd6, 0xe8),
    );
    // Search pill inside the hero (focuses the address bar).
    let pill = rm(layout.search_pill);
    p.rounded_rect(pill, 20.0, Color::WHITE);
    icon_search(
        p,
        Point::new(layout.search_icon_cx, pill.center().y),
        9.0,
        NAVY2,
    );
    let hint = format!(
        "Search with {} or enter a web address",
        app.privacy.search_engine.label()
    );
    let hint = text.fit(&hint, 14.0, pill.width() - 60.0);
    draw_anchor(
        text,
        p,
        layout.search_hint,
        &hint,
        pill.center().y + 5.0,
        14.0,
        Color::rgb(0x5d, 0x6b, 0x80),
    );
    hit(app, pill, Action::AddressFocus);

    // Shortcut tiles: bookmarks first, then top history sites.
    // Leap-19: a tile paints the real captured favicon when
    // the reading list holds one for that URL.
    let mut tiles: Vec<(String, String)> = app
        .bookmarks
        .items()
        .iter()
        .map(|b| (b.title.clone(), b.url.clone()))
        .collect();
    for e in app.history.top_sites(6) {
        if !tiles.iter().any(|(_, u)| u == &e.url) {
            tiles.push((e.title.clone(), e.url.clone()));
        }
    }
    tiles.truncate(6);
    draw_anchor(
        text,
        p,
        layout.shortcuts_title,
        &app.tr("shortcuts"),
        tiles_y + 4.0,
        15.0,
        t.text,
    );
    let tile_count = tiles.len().max(1);
    for (i, (title, url)) in tiles.iter().enumerate() {
        let rect = rm(start_tile(
            mr(col),
            i,
            tile_count,
            tiles_y + 16.0,
            app.rtl(),
        ));
        let tile_w = rect.width();
        card(p, app, rect);
        if rect.contains(app.hover) {
            p.border(rect, 12.0, 2.0, CRAB);
        }
        let favicon = app
            .reading_list
            .items()
            .iter()
            .find(|item| &item.url == url)
            .and_then(|item| item.favicon.as_ref())
            .and_then(|fav| fav.image());
        match favicon {
            Some(img) => {
                let box_rect = Rect::new(rect.center().x - 21.0, rect.y() + 15.0, 42.0, 42.0);
                p.rounded_rect(box_rect, 10.0, card_fill(app));
                p.border(box_rect, 10.0, 1.0, t.border);
                p.image_rect(&img, box_rect.inset(5.0, 5.0, 5.0, 5.0));
            }
            None => {
                let initial = title
                    .chars()
                    .next()
                    .unwrap_or('?')
                    .to_uppercase()
                    .to_string();
                p.circle(Point::new(rect.center().x, rect.y() + 36.0), 21.0, NAVY2);
                text.draw_center(
                    p,
                    &initial,
                    rect.center().x,
                    rect.y() + 43.0,
                    19.0,
                    Color::WHITE,
                );
            }
        }
        let label = text.fit(title, 12.5, tile_w - 16.0);
        text.draw_center(p, &label, rect.center().x, rect.y() + 78.0, 12.5, t.text);
        let host = parse_absolute(url)
            .map(|u| u.host_label().to_string())
            .unwrap_or_default();
        let host = text.fit(&host, 11.0, tile_w - 16.0);
        text.draw_center(
            p,
            &host,
            rect.center().x,
            rect.y() + 94.0,
            11.0,
            t.text_faint,
        );
        hit(app, rect, Action::Tile(url.clone()));
    }

    // Two honest-status cards (Engine leading, Privacy
    // trailing; they swap sides in RTL).
    let card_w = (col.width() - 14.0) / 2.0;
    let left = rm(layout.engine_card);
    let left_layout = status_card_layout(mr(left), app.rtl());
    card(p, app, left);
    icon_globe(
        p,
        Point::new(left_layout.icon_cx, left.y() + 28.0),
        10.0,
        CRAB,
    );
    draw_anchor(
        text,
        p,
        left_layout.heading,
        "Engine status",
        left.y() + 33.0,
        15.0,
        t.text,
    );
    let body = "Tabs, history, bookmarks, reading list, downloads, find and privacy are real. \
                Simple pages now render with Crabby's minimal pure-Rust HTML/CSS \
                engine slice (file, data, http, https; clickable links, \
                external CSS, gzip) with a JavaScript subset interpreter. \
                Limits are labeled in-page.";
    let mut ly = left.y() + 58.0;
    for line in text.wrap(body, 13.0, card_w - 36.0) {
        draw_anchor(text, p, left_layout.body, &line, ly, 13.0, t.text_muted);
        ly += 19.0;
    }

    let right = rm(layout.privacy_card);
    let right_layout = status_card_layout(mr(right), app.rtl());
    card(p, app, right);
    icon_shield(
        p,
        Point::new(right_layout.icon_cx, right.y() + 28.0),
        10.0,
        GREEN,
    );
    draw_anchor(
        text,
        p,
        right_layout.heading,
        &app.tr("privacy"),
        right.y() + 33.0,
        15.0,
        t.text,
    );
    let body = format!(
        "Tracking protection: {}. Third-party cookies {}. HTTPS-only {}. \
         No telemetry, ever: your history stays on this device.",
        app.privacy.tracking_protection.label(),
        if app.privacy.block_third_party_cookies {
            "blocked"
        } else {
            "allowed"
        },
        if app.privacy.https_only { "on" } else { "off" },
    );
    let mut ry = right.y() + 58.0;
    for line in text.wrap(&body, 13.0, card_w - 36.0) {
        draw_anchor(text, p, right_layout.body, &line, ry, 13.0, t.text_muted);
        ry += 19.0;
    }
    button(
        app,
        text,
        p,
        rm(right_layout.button),
        &app.tr("privacy_settings"),
        false,
        Action::SettingsPage,
    );
}

fn list_row(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    rect: Rect,
    title: &str,
    sub: &str,
    meta: &str,
    // Width kept clear at the right for row buttons/meta, so
    // long titles never paint under them.
    reserve_right: f32,
) {
    let t = app.theme;
    suite::list_row(
        p,
        rect,
        &suite::palette(t.kind),
        rect.contains(app.hover),
        false,
    );
    // Leap-18: icon/title/meta mirror as one logical row.
    let layout = mirror_row_layout(mr(rect), reserve_right, app.rtl());
    icon_globe(
        p,
        Point::new(layout.icon_cx, rect.center().y),
        9.0,
        t.text_muted,
    );
    let title = text.fit(title, 14.0, layout.text_w);
    draw_anchor(
        text,
        p,
        layout.title,
        &title,
        rect.center().y - 2.0,
        14.0,
        t.text,
    );
    let sub = text.fit(sub, 12.0, layout.text_w);
    draw_anchor(
        text,
        p,
        layout.title,
        &sub,
        rect.center().y + 16.0,
        12.0,
        t.text_faint,
    );
    draw_anchor(
        text,
        p,
        layout.meta,
        meta,
        rect.center().y + 4.5,
        12.0,
        t.text_muted,
    );
}

/// Search field shared by history/bookmarks/downloads managers.
/// Click to focus, type to filter live, Esc to leave.
fn manager_search(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    col: Rect,
    y: f32,
    placeholder: &str,
    shown: usize,
    total: usize,
) -> f32 {
    let t = app.theme;
    let rect = Rect::new(col.x(), y, col.width(), 42.0);
    p.rounded_rect(rect, 10.0, card_fill(app));
    p.border(
        rect,
        10.0,
        if app.manager_focused { 2.0 } else { 1.0 },
        if app.manager_focused { CRAB } else { t.border },
    );
    let rtl = app.rtl();
    icon_search(
        p,
        Point::new(leading_icon_cx(mr(rect), 22.0, rtl), rect.center().y),
        8.0,
        t.text_muted,
    );
    let (shown_text, color) = if app.manager_query.is_empty() {
        (placeholder.to_string(), t.text_faint)
    } else {
        (app.manager_query.clone(), t.text)
    };
    let fitted = text.fit(&shown_text, 14.0, rect.width() - 220.0);
    draw_anchor(
        text,
        p,
        text_start(mr(rect), 42.0, rtl),
        &fitted,
        rect.center().y + 5.0,
        14.0,
        color,
    );
    if !app.manager_query.is_empty() {
        draw_anchor(
            text,
            p,
            text_end(mr(rect), 16.0, rtl),
            &format!("{shown} of {total}"),
            rect.center().y + 5.0,
            12.5,
            t.text_muted,
        );
    }
    hit(app, rect, Action::ManagerFocus);
    y + 58.0
}

fn draw_history(app: &mut App, text: &Text, p: &mut Painter, content: Rect) {
    let t = app.theme;
    let col = column(content, 920.0);
    let title = app.tr("history");
    let mut y = page_title(app, text, p, col, &title, &app.tr("history_note"));
    let clear_btn = trailing_rect(col, 0.0, content.y() + 30.0, 170.0, 36.0, app.rtl());
    button(
        app,
        text,
        p,
        clear_btn,
        &app.tr("clear_data"),
        false,
        Action::ClearOpen,
    );
    let total = app.history.len();
    let filtered: Vec<(String, String, u32, u64)> = app
        .history
        .search(&app.manager_query.clone())
        .iter()
        .map(|e| {
            (
                e.title.clone(),
                e.url.clone(),
                e.visit_count,
                e.last_visited,
            )
        })
        .collect();
    y = manager_search(
        app,
        text,
        p,
        col,
        y,
        &app.tr("search_history_hint"),
        filtered.len(),
        total,
    );
    if filtered.is_empty() {
        let rect = Rect::new(col.x(), y, col.width(), 120.0);
        card(p, app, rect);
        icon_clock(
            p,
            Point::new(rect.center().x, rect.y() + 42.0),
            14.0,
            t.text_faint,
        );
        let no_matches = app.tr("no_matches");
        let (head, sub) = if total == 0 {
            (app.tr("no_history"), app.tr("no_history_sub"))
        } else {
            (no_matches.clone(), app.tr("try_other_search"))
        };
        let (head, sub) = (head.as_str(), sub.as_str());
        text.draw_center(p, head, rect.center().x, rect.y() + 82.0, 15.0, t.text);
        text.draw_center(
            p,
            sub,
            rect.center().x,
            rect.y() + 102.0,
            13.0,
            t.text_muted,
        );
        return;
    }
    let now = now_secs();
    let max_rows = (((content.bottom() - y - 24.0) / 56.0) as usize).clamp(1, 12);
    let rows: Vec<(String, String, u32, u64)> = filtered.into_iter().take(max_rows).collect();
    // Day-group headers (Today / Yesterday / Earlier, UTC days).
    let mut groups = 0usize;
    let mut last_label = "";
    for (_, _, _, visited) in &rows {
        let label = history_day_label(*visited, now);
        if label != last_label {
            groups += 1;
            last_label = label;
        }
    }
    let list = Rect::new(
        col.x(),
        y,
        col.width(),
        rows.len() as f32 * 56.0 + groups as f32 * 30.0 + 12.0,
    );
    card(p, app, list);
    y += 6.0;
    let mut last_label = "";
    for (title, url, visits, visited) in rows {
        let label = history_day_label(visited, now);
        if label != last_label {
            draw_anchor(
                text,
                p,
                text_start(mr(col), 18.0, app.rtl()),
                label,
                y + 20.0,
                12.5,
                t.text_muted,
            );
            y += 30.0;
            last_label = label;
        }
        let rect = Rect::new(col.x() + 6.0, y, col.width() - 12.0, 56.0);
        let meta = if visits == 1 {
            "1 visit".to_string()
        } else {
            format!("{visits} visits")
        };
        list_row(app, text, p, rect, &title, &url, &meta, 260.0);
        let remove = trailing_rect(rect, 14.0, rect.center().y - 13.0, 26.0, 26.0, app.rtl());
        icon_x(p, remove.center(), 5.0, t.text_faint);
        hit(app, rect, Action::HistoryOpen(url.clone()));
        hit(app, remove, Action::HistoryRemove(url));
        y += 56.0;
    }
}

fn draw_bookmarks_page(app: &mut App, text: &Text, p: &mut Painter, content: Rect) {
    let t = app.theme;
    let col = column(content, 920.0);
    let title = app.tr("bookmarks");
    let mut y = page_title(app, text, p, col, &title, &app.tr("bookmarks_note"));
    let total = app.bookmarks.len();
    let filtered: Vec<(u64, String, String, String)> = app
        .bookmarks
        .search(&app.manager_query.clone())
        .iter()
        .map(|b| (b.id, b.title.clone(), b.url.clone(), b.folder.clone()))
        .collect();
    y = manager_search(
        app,
        text,
        p,
        col,
        y,
        &app.tr("search_bookmarks_hint"),
        filtered.len(),
        total,
    );
    if filtered.is_empty() {
        let rect = Rect::new(col.x(), y, col.width(), 120.0);
        card(p, app, rect);
        icon_star(
            p,
            Point::new(rect.center().x, rect.y() + 42.0),
            15.0,
            t.text_faint,
            false,
        );
        text.draw_center(
            p,
            if total == 0 {
                app.tr("no_bookmarks")
            } else {
                app.tr("no_matches")
            }
            .as_str(),
            rect.center().x,
            rect.y() + 82.0,
            15.0,
            t.text,
        );
        return;
    }
    let max_rows = (((content.bottom() - y - 24.0) / 56.0) as usize).clamp(1, 12);
    let rows: Vec<(u64, String, String, String)> = filtered.into_iter().take(max_rows).collect();
    let list = Rect::new(col.x(), y, col.width(), rows.len() as f32 * 56.0 + 12.0);
    card(p, app, list);
    y += 6.0;
    for (id, title, url, folder) in rows {
        let rect = Rect::new(col.x() + 6.0, y, col.width() - 12.0, 56.0);
        let meta = if folder.is_empty() {
            app.tr("bookmarks_bar")
        } else {
            folder
        };
        list_row(app, text, p, rect, &title, &url, &meta, 260.0);
        let remove = trailing_rect(rect, 14.0, rect.center().y - 13.0, 26.0, 26.0, app.rtl());
        icon_x(p, remove.center(), 5.0, t.text_faint);
        hit(app, rect, Action::Bookmark(url));
        hit(app, remove, Action::BookmarkRemove(id));
        y += 56.0;
    }
}

/// One filter chip on the reading page: pill with a selected
/// state (accent fill), returning its width for row layout.
fn filter_chip(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    col: Rect,
    cursor: f32,
    y: f32,
    label: &str,
    selected: bool,
    action: Action,
) -> f32 {
    let t = app.theme;
    let width = text.width(label, 12.5) + 28.0;
    // Leap-18: chips flow from the leading edge.
    let rect = rm(mirror_flow(mr(col), cursor, y, width, 32.0, app.rtl()));
    if selected {
        p.rounded_rect(rect, 16.0, CRAB);
        text.draw_center(
            p,
            label,
            rect.center().x,
            rect.center().y + 4.5,
            12.5,
            Color::WHITE,
        );
    } else {
        p.rounded_rect(
            rect,
            16.0,
            if rect.contains(app.hover) {
                t.surface_hover
            } else {
                card_fill(app)
            },
        );
        p.border(rect, 16.0, 1.0, t.border);
        text.draw_center(
            p,
            label,
            rect.center().x,
            rect.center().y + 4.5,
            12.5,
            t.text,
        );
    }
    hit(app, rect, action);
    width
}

fn draw_reading_list(app: &mut App, text: &Text, p: &mut Painter, content: Rect) {
    let t = app.theme;
    let col = column(content, 920.0);
    let title = app.tr("reading_list");
    let mut y = page_title(app, text, p, col, &title, &app.tr("reading_note"));
    // Header actions: import/export (Netscape HTML) + clear read.
    let clear_btn = trailing_rect(col, 0.0, content.y() + 30.0, 150.0, 36.0, app.rtl());
    button(
        app,
        text,
        p,
        clear_btn,
        &app.tr("clear_read"),
        false,
        Action::ClearReadReading,
    );
    let export_btn = trailing_rect(col, 158.0, content.y() + 30.0, 88.0, 36.0, app.rtl());
    button(
        app,
        text,
        p,
        export_btn,
        &app.tr("export"),
        false,
        Action::ReadingExport,
    );
    let import_btn = trailing_rect(col, 254.0, content.y() + 30.0, 88.0, 36.0, app.rtl());
    button(
        app,
        text,
        p,
        import_btn,
        &app.tr("import"),
        false,
        Action::ReadingImport,
    );
    let total = app.reading_list.len();
    let unread = app.reading_list.unread_count();
    // One composed query: search + tag chip + unread toggle +
    // sort order (backend, Leap-15).
    let filtered: Vec<(
        u64,
        String,
        String,
        Vec<String>,
        bool,
        String,
        Thumbnail,
        Option<usize>,
        Option<render::Image>,
    )> = app
        .reading_list
        .search_filtered_sorted(
            &app.manager_query.clone(),
            app.reading_tag.as_deref(),
            app.reading_unread_only,
            app.reading_sort,
        )
        .iter()
        .map(|i| {
            (
                i.id,
                i.title.clone(),
                i.url.clone(),
                i.tags.clone(),
                i.is_unread(),
                i.note.clone(),
                thumbnail_for(i),
                i.snapshot.as_ref().map(|snap| snap.reading_minutes()),
                i.favicon.as_ref().and_then(|fav| fav.image()),
            )
        })
        .collect();
    y = manager_search(
        app,
        text,
        p,
        col,
        y,
        &app.tr("search_reading_hint"),
        filtered.len(),
        total,
    );
    // Filter bar: sort cycle, unread-only toggle, tag chips
    // (All + the most-used tags; the selected tag filters).
    {
        let mut x = 0.0f32; // logical cursor from the leading edge
        let sort_label = format!("{}: {}", app.tr("sort"), app.reading_sort.label());
        x += filter_chip(
            app,
            text,
            p,
            col,
            x,
            y,
            &sort_label,
            false,
            Action::ReadingSortCycle,
        ) + 8.0;
        x += filter_chip(
            app,
            text,
            p,
            col,
            x,
            y,
            &app.tr("unread_only"),
            app.reading_unread_only,
            Action::ReadingUnreadToggle,
        ) + 16.0;
        x += filter_chip(
            app,
            text,
            p,
            col,
            x,
            y,
            &app.tr("all_tags"),
            app.reading_tag.is_none(),
            Action::ReadingTagFilter(None),
        ) + 8.0;
        // Most-used tags first, capped so chips never overflow
        // the column; a selected tag beyond the cap still shows.
        let mut tags = app.reading_list.tag_counts();
        tags.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        if let Some(selected) = &app.reading_tag {
            if !tags.iter().take(6).any(|(tag, _)| tag == selected) {
                if let Some(pos) = tags.iter().position(|(tag, _)| tag == selected) {
                    let entry = tags.remove(pos);
                    tags.insert(0, entry);
                }
            }
        }
        for (tag, count) in tags.into_iter().take(6) {
            let label = format!("#{tag} ({count})");
            let width = text.width(&label, 12.5) + 28.0;
            if x + width > col.width() {
                break;
            }
            let selected = app.reading_tag.as_deref() == Some(tag.as_str());
            x += filter_chip(
                app,
                text,
                p,
                col,
                x,
                y,
                &label,
                selected,
                Action::ReadingTagFilter(Some(tag)),
            ) + 8.0;
        }
        y += 46.0;
    }
    if filtered.is_empty() {
        let rect = Rect::new(col.x(), y, col.width(), 120.0);
        card(p, app, rect);
        icon_book(
            p,
            Point::new(rect.center().x, rect.y() + 42.0),
            15.0,
            t.text_faint,
        );
        let (head, sub) = if total == 0 {
            (app.tr("no_reading"), app.tr("no_reading_sub"))
        } else {
            (app.tr("no_matches"), app.tr("try_other_search"))
        };
        text.draw_center(p, &head, rect.center().x, rect.y() + 82.0, 15.0, t.text);
        text.draw_center(
            p,
            &sub,
            rect.center().x,
            rect.y() + 102.0,
            13.0,
            t.text_muted,
        );
        return;
    }
    if unread > 0 {
        draw_anchor(
            text,
            p,
            text_start(mr(col), 4.0, app.rtl()),
            &format!("{unread} {}", app.tr("unread").to_lowercase()),
            y + 16.0,
            12.5,
            t.text_muted,
        );
        y += 26.0;
    }
    let max_rows = (((content.bottom() - y - 24.0) / 56.0) as usize).clamp(1, 12);
    let rows: Vec<_> = filtered.into_iter().take(max_rows).collect();
    let list = Rect::new(col.x(), y, col.width(), rows.len() as f32 * 56.0 + 12.0);
    card(p, app, list);
    y += 6.0;
    for (id, title, url, tags, is_unread, note, thumb, snap_minutes, favicon_img) in rows {
        let rect = Rect::new(col.x() + 6.0, y, col.width() - 12.0, 56.0);
        let mut sub = if tags.is_empty() {
            url.clone()
        } else {
            let tag_text = tags
                .iter()
                .map(|tag| format!("#{tag}"))
                .collect::<Vec<_>>()
                .join(" ");
            format!("{url}  \u{b7}  {tag_text}")
        };
        // Snapshot state before the note: it must survive
        // truncation on long-note rows.
        if let Some(minutes) = snap_minutes {
            sub = format!(
                "{sub}  \u{b7}  {} \u{b7} {minutes} {}",
                app.tr("offline_snapshot"),
                app.tr("min_read")
            );
        }
        if !note.is_empty() {
            sub = format!("{sub}  \u{b7}  {note}");
        }
        if is_unread {
            sub = format!("{sub}  \u{b7}  {}", app.tr("unread"));
        }
        // No meta column: the toggle button occupies that space
        // and already labels the read state. Row hit registers
        // first so the buttons painted over it win clicks.
        let reserve = if snap_minutes.is_some() { 600.0 } else { 340.0 };
        list_row(app, text, p, rect, &title, &sub, "", reserve);
        hit(app, rect, Action::ReadingOpen(id));
        // Leap-18/19 thumbnail tile over the row icon: the
        // real captured favicon when held, else the generated
        // site tile (initial + host hue); dot = snapshot held.
        let tile = leading_rect(rect, 7.0, rect.center().y - 17.0, 34.0, 34.0, app.rtl());
        match &favicon_img {
            Some(img) => {
                p.rounded_rect(tile, 9.0, card_fill(app));
                p.border(tile, 9.0, 1.0, t.border);
                p.image_rect(img, tile.inset(4.0, 4.0, 4.0, 4.0));
            }
            None => {
                p.rounded_rect(tile, 9.0, hue_color(thumb.hue));
                text.draw_center(
                    p,
                    &thumb.initial.to_string(),
                    tile.center().x,
                    tile.center().y + 6.0,
                    16.0,
                    Color::WHITE,
                );
            }
        }
        if thumb.has_snapshot {
            p.circle(Point::new(tile.right() - 4.0, tile.y() + 4.0), 4.0, GREEN);
            p.circle_border(
                Point::new(tile.right() - 4.0, tile.y() + 4.0),
                4.0,
                1.5,
                Color::WHITE,
            );
        }
        if snap_minutes.is_some() {
            let offline = trailing_rect(rect, 282.0, rect.center().y - 15.0, 96.0, 30.0, app.rtl());
            button(
                app,
                text,
                p,
                offline,
                &app.tr("read_offline"),
                false,
                Action::ReadingSnapshot(id),
            );
            // Leap-19: per-item snapshot export + delete.
            let export = trailing_rect(rect, 386.0, rect.center().y - 15.0, 76.0, 30.0, app.rtl());
            button(
                app,
                text,
                p,
                export,
                &app.tr("export"),
                false,
                Action::ReadingSnapshotExport(id),
            );
            let delete = trailing_rect(rect, 470.0, rect.center().y - 15.0, 76.0, 30.0, app.rtl());
            button(
                app,
                text,
                p,
                delete,
                &app.tr("delete_snapshot"),
                false,
                Action::ReadingSnapshotClear(id),
            );
        }
        let edit = trailing_rect(rect, 204.0, rect.center().y - 15.0, 70.0, 30.0, app.rtl());
        button(
            app,
            text,
            p,
            edit,
            &app.tr("edit"),
            false,
            Action::ReadingEdit(id),
        );
        let toggle = trailing_rect(rect, 56.0, rect.center().y - 15.0, 140.0, 30.0, app.rtl());
        let toggle_label = if is_unread {
            app.tr("mark_read")
        } else {
            app.tr("mark_unread")
        };
        button(
            app,
            text,
            p,
            toggle,
            &toggle_label,
            false,
            Action::ReadingToggleRead(id),
        );
        let remove = trailing_rect(rect, 14.0, rect.center().y - 13.0, 26.0, 26.0, app.rtl());
        icon_x(p, remove.center(), 5.0, t.text_faint);
        hit(app, remove, Action::ReadingRemove(id));
        y += 56.0;
    }
}

fn draw_downloads(app: &mut App, text: &Text, p: &mut Painter, content: Rect) {
    let t = app.theme;
    let col = column(content, 920.0);
    let title = app.tr("downloads");
    let mut y = page_title(app, text, p, col, &title, &app.tr("downloads_note"));
    let clear_btn = trailing_rect(col, 0.0, content.y() + 30.0, 190.0, 36.0, app.rtl());
    button(
        app,
        text,
        p,
        clear_btn,
        &app.tr("clear_finished"),
        false,
        Action::ClearFinishedDownloads,
    );
    let total = app.downloads.len();
    let filtered: Vec<(
        u64,
        String,
        String,
        DownloadState,
        Option<f32>,
        String,
        Option<String>,
    )> = app
        .downloads
        .search(&app.manager_query.clone())
        .iter()
        .map(|d| {
            (
                d.id,
                d.filename.clone(),
                d.source_url.clone(),
                d.state,
                d.progress(),
                d.size_label(),
                d.error.clone().or_else(|| d.saved_path.clone()),
            )
        })
        .collect();
    y = manager_search(
        app,
        text,
        p,
        col,
        y,
        &app.tr("search_downloads_hint"),
        filtered.len(),
        total,
    );
    if filtered.is_empty() {
        let rect = Rect::new(col.x(), y, col.width(), 120.0);
        card(p, app, rect);
        icon_download(
            p,
            Point::new(rect.center().x, rect.y() + 42.0),
            14.0,
            t.text_faint,
        );
        text.draw_center(
            p,
            if total == 0 {
                app.tr("no_downloads")
            } else {
                app.tr("no_matches")
            }
            .as_str(),
            rect.center().x,
            rect.y() + 82.0,
            15.0,
            t.text,
        );
        return;
    }
    let max_rows = (((content.bottom() - y - 24.0) / 72.0) as usize).clamp(1, 9);
    let rows: Vec<(
        u64,
        String,
        String,
        DownloadState,
        Option<f32>,
        String,
        Option<String>,
    )> = filtered.into_iter().take(max_rows).collect();
    let list = Rect::new(col.x(), y, col.width(), rows.len() as f32 * 72.0 + 12.0);
    card(p, app, list);
    y += 6.0;
    for (id, filename, source, state, progress, size, detail) in rows {
        let rect = Rect::new(col.x() + 6.0, y, col.width() - 12.0, 72.0);
        suite::list_row(
            p,
            rect,
            &suite::palette(t.kind),
            rect.contains(app.hover),
            false,
        );
        icon_download(
            p,
            Point::new(leading_icon_cx(mr(rect), 24.0, app.rtl()), rect.y() + 26.0),
            10.0,
            t.text_muted,
        );
        let name = text.fit(&filename, 14.0, rect.width() - 340.0);
        draw_anchor(
            text,
            p,
            text_start(mr(rect), 44.0, app.rtl()),
            &name,
            rect.y() + 24.0,
            14.0,
            t.text,
        );
        let warn = if is_executable_name(&filename) {
            "  ·  can run programs - only open if you trust the source"
        } else {
            ""
        };
        let sub_text = match &detail {
            Some(detail) => format!("{size}  ·  {detail}{warn}"),
            None => format!("{size}  ·  {source}{warn}"),
        };
        let sub = text.fit(&sub_text, 12.0, rect.width() - 340.0);
        draw_anchor(
            text,
            p,
            text_start(mr(rect), 44.0, app.rtl()),
            &sub,
            rect.y() + 43.0,
            12.0,
            t.text_faint,
        );
        // Progress bar (fills from the leading edge).
        let bar = leading_rect(
            rect,
            44.0,
            rect.y() + 54.0,
            (rect.width() - 380.0).max(120.0),
            6.0,
            app.rtl(),
        );
        p.rounded_rect(bar, 3.0, t.control_hover);
        if let Some(frac) = progress {
            let color = match state {
                DownloadState::Complete => GREEN,
                DownloadState::Failed | DownloadState::Cancelled => t.danger,
                DownloadState::Paused => t.text_faint,
                _ => CRAB,
            };
            let fill_w = (bar.width() * frac).max(6.0);
            let fill_x = if app.rtl() {
                bar.right() - fill_w
            } else {
                bar.x()
            };
            p.rounded_rect(Rect::new(fill_x, bar.y(), fill_w, 6.0), 3.0, color);
        }
        let state_color = match state {
            DownloadState::Complete => GREEN,
            DownloadState::Failed => t.danger,
            _ => t.text_muted,
        };
        draw_anchor(
            text,
            p,
            text_end(mr(rect), 176.0, app.rtl()),
            state.label(),
            rect.y() + 30.0,
            13.0,
            state_color,
        );
        if !matches!(state, DownloadState::Complete | DownloadState::Cancelled) {
            // Leap-19: Failed rows get Retry (ranged resume
            // when validators allow), Paused get Resume.
            let pause_label = app.tr(match state {
                DownloadState::Paused => "resume",
                DownloadState::Failed => "retry",
                _ => "pause",
            });
            let pause_btn = trailing_rect(rect, 88.0, rect.y() + 18.0, 72.0, 32.0, app.rtl());
            button(
                app,
                text,
                p,
                pause_btn,
                &pause_label,
                false,
                Action::DownloadPauseResume(id),
            );
            if !state.is_finished() {
                let cancel_btn = trailing_rect(rect, 12.0, rect.y() + 18.0, 68.0, 32.0, app.rtl());
                button(
                    app,
                    text,
                    p,
                    cancel_btn,
                    &app.tr("cancel"),
                    false,
                    Action::DownloadCancel(id),
                );
            }
        }
        y += 72.0;
    }
}

fn toggle_row(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    rect: Rect,
    label: &str,
    sub: &str,
    on: bool,
    action: Action,
) {
    let t = app.theme;
    let rtl = app.rtl();
    let anchor = text_start(mr(rect), 0.0, rtl);
    let label = text.fit(label, 14.0, rect.width() - 110.0);
    draw_anchor(text, p, anchor, &label, rect.y() + 20.0, 14.0, t.text);
    let sub = text.fit(sub, 12.0, rect.width() - 110.0);
    draw_anchor(text, p, anchor, &sub, rect.y() + 39.0, 12.0, t.text_muted);
    let track = trailing_rect(rect, 4.0, rect.center().y - 12.0, 48.0, 24.0, rtl);
    p.rounded_rect(track, 12.0, if on { CRAB } else { t.control_hover });
    p.border(track, 12.0, 1.0, t.border);
    let knob_x = toggle_knob_cx(mr(track), on, rtl);
    p.circle(Point::new(knob_x, track.center().y), 9.0, Color::WHITE);
    hit(app, rect, action);
}

fn segmented<T: Copy + PartialEq>(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    rect: Rect,
    options: &[(T, &str)],
    selected: T,
    action: impl Fn(T) -> Action,
) {
    let t = app.theme;
    p.rounded_rect(rect, 9.0, t.control);
    p.border(rect, 9.0, 1.0, t.border);
    for (i, (value, label)) in options.iter().enumerate() {
        let seg = rm(segment_rect(mr(rect), i, options.len(), app.rtl()));
        if *value == selected {
            suite::button_surface(
                p,
                seg.inset(2.0, 2.0, 2.0, 2.0),
                suite::Btn::Accent,
                &suite::palette(t.kind),
                suite::BtnState::default(),
            );
            text.draw_center(
                p,
                label,
                seg.center().x,
                seg.center().y + 4.5,
                13.0,
                Color::WHITE,
            );
        } else {
            text.draw_center(
                p,
                label,
                seg.center().x,
                seg.center().y + 4.5,
                13.0,
                t.text_muted,
            );
        }
        hit(app, seg, action(*value));
    }
}

fn draw_settings(app: &mut App, text: &Text, p: &mut Painter, content: Rect) {
    app.sync_stores();
    let t = app.theme;
    let col = column(content, 920.0);
    let settings_title = app.tr("settings");
    let mut y = page_title(app, text, p, col, &settings_title, &app.tr("privacy_note"));
    // Tracking protection card.
    let card1 = Rect::new(col.x(), y, col.width(), 118.0);
    card(p, app, card1);
    icon_shield(
        p,
        Point::new(
            leading_icon_cx(mr(card1), 28.0, app.rtl()),
            card1.y() + 30.0,
        ),
        11.0,
        GREEN,
    );
    draw_anchor(
        text,
        p,
        text_start(mr(card1), 50.0, app.rtl()),
        &app.tr("tracking_protection"),
        card1.y() + 35.0,
        15.5,
        t.text,
    );
    draw_anchor(
        text,
        p,
        text_start(mr(card1), 50.0, app.rtl()),
        app.privacy.tracking_protection.description(),
        card1.y() + 56.0,
        13.0,
        t.text_muted,
    );
    let seg = trailing_rect(card1, 24.0, card1.y() + 66.0, 332.0, 36.0, app.rtl());
    segmented(
        app,
        text,
        p,
        seg,
        &[
            (TrackingProtection::Off, app.tr("tracking_off").as_str()),
            (
                TrackingProtection::Standard,
                app.tr("tracking_standard").as_str(),
            ),
            (
                TrackingProtection::Strict,
                app.tr("tracking_strict").as_str(),
            ),
        ],
        app.privacy.tracking_protection,
        Action::Tracking,
    );
    y += 134.0;

    // Toggles card.
    let card2 = Rect::new(col.x(), y, col.width(), 4.0 * 52.0 + 16.0);
    card(p, app, card2);
    let rows: [(String, String, bool, &'static str); 4] = [
        (
            app.tr("block_cookies"),
            app.tr("block_cookies_desc"),
            app.privacy.block_third_party_cookies,
            "cookies",
        ),
        (
            app.tr("do_not_track"),
            app.tr("do_not_track_desc"),
            app.privacy.do_not_track,
            "dnt",
        ),
        (
            app.tr("https_only"),
            app.tr("https_only_desc"),
            app.privacy.https_only,
            "https",
        ),
        (
            app.tr("clear_on_exit"),
            app.tr("clear_on_exit_desc"),
            app.privacy.clear_on_exit,
            "exit",
        ),
    ];
    for (i, (label, sub, on, name)) in rows.iter().enumerate() {
        let rect = Rect::new(
            card2.x() + 24.0,
            card2.y() + 8.0 + i as f32 * 52.0,
            card2.width() - 48.0,
            52.0,
        );
        toggle_row(app, text, p, rect, label, sub, *on, Action::Toggle(name));
        if i < 3 {
            p.fill_rect(
                Rect::new(card2.x() + 24.0, rect.bottom(), card2.width() - 48.0, 1.0),
                t.border,
            );
        }
    }
    y += card2.height() + 16.0;

    // Search engine + clear data row.
    let card3 = Rect::new(col.x(), y, col.width(), 164.0);
    card(p, app, card3);
    draw_anchor(
        text,
        p,
        text_start(mr(card3), 24.0, app.rtl()),
        &app.tr("search_engine"),
        card3.y() + 32.0,
        15.5,
        t.text,
    );
    draw_anchor(
        text,
        p,
        text_start(mr(card3), 24.0, app.rtl()),
        &app.tr("search_engine_desc"),
        card3.y() + 53.0,
        13.0,
        t.text_muted,
    );
    let seg = trailing_rect(card3, 24.0, card3.y() + 28.0, 332.0, 36.0, app.rtl());
    segmented(
        app,
        text,
        p,
        seg,
        &[
            (SearchEngine::DuckDuckGo, "DuckDuckGo"),
            (SearchEngine::Google, "Google"),
            (SearchEngine::Bing, "Bing"),
        ],
        app.privacy.search_engine,
        Action::Engine,
    );
    // Language row: cycles en/es/fr/de/ar, persisted.
    draw_anchor(
        text,
        p,
        text_start(mr(card3), 24.0, app.rtl()),
        &app.tr("language"),
        card3.y() + 104.0,
        15.5,
        t.text,
    );
    let language_note = app.tr("language_note");
    let language_note = text.fit(&language_note, 13.0, card3.width() - 400.0);
    draw_anchor(
        text,
        p,
        text_start(mr(card3), 24.0, app.rtl()),
        &language_note,
        card3.y() + 125.0,
        13.0,
        t.text_muted,
    );
    let lang_btn = trailing_rect(card3, 24.0, card3.y() + 100.0, 332.0, 36.0, app.rtl());
    button(
        app,
        text,
        p,
        lang_btn,
        crabby_browser::i18n::language_name(&app.locale.language),
        false,
        Action::LanguageCycle,
    );
    y += 180.0;
    let clear_btn = leading_rect(col, 0.0, y, 220.0, 38.0, app.rtl());
    button(
        app,
        text,
        p,
        clear_btn,
        &app.tr("clear_data"),
        true,
        Action::ClearOpen,
    );
    let perm_btn = leading_rect(col, 236.0, y, 220.0, 38.0, app.rtl());
    button(
        app,
        text,
        p,
        perm_btn,
        &app.tr("site_permissions"),
        false,
        Action::PermissionsPage,
    );
    let stores = format!(
        "Engine stores: {} cookies, {} cache",
        app.stores.cookie_count,
        human_bytes(app.stores.cache_bytes)
    );
    draw_anchor(
        text,
        p,
        text_start(mr(col), 472.0, app.rtl()),
        &stores,
        y + 24.0,
        12.5,
        t.text_faint,
    );
}

/// Site permissions (Leap-9): per-kind defaults a new site
/// inherits, then every site with its own decision. The
/// note under the title is the honest part: the capture /
/// location / notification / clipboard APIs do not exist in
/// the engine yet, so these are stored decisions waiting
/// for their APIs, not live prompts.
fn draw_permissions(app: &mut App, text: &Text, p: &mut Painter, content: Rect) {
    let t = app.theme;
    let col = column(content, 920.0);
    let title = app.tr("site_permissions");
    let note = app.tr("permissions_note");
    let mut y = page_title(
        app,
        text,
        p,
        col,
        &title,
        &text.fit(&note, 13.5, col.width()),
    );
    let decision_labels: Vec<String> = Decision::all()
        .iter()
        .map(|d| app.tr(d.i18n_key()))
        .collect();
    let options: Vec<(Decision, &str)> = Decision::all()
        .iter()
        .zip(decision_labels.iter())
        .map(|(d, label)| (*d, label.as_str()))
        .collect();

    // Defaults card: one segmented row per kind.
    let defaults = app.site_permissions.default_rows();
    let card1 = Rect::new(col.x(), y, col.width(), 36.0 + defaults.len() as f32 * 37.0);
    card(p, app, card1);
    icon_shield(
        p,
        Point::new(
            leading_icon_cx(mr(card1), 28.0, app.rtl()),
            card1.y() + 24.0,
        ),
        10.0,
        GREEN,
    );
    draw_anchor(
        text,
        p,
        text_start(mr(card1), 48.0, app.rtl()),
        &app.tr("perm_defaults"),
        card1.y() + 29.0,
        15.0,
        t.text,
    );
    for (i, row) in defaults.iter().enumerate() {
        let ry = card1.y() + 36.0 + i as f32 * 37.0;
        draw_anchor(
            text,
            p,
            text_start(mr(card1), 24.0, app.rtl()),
            &app.tr(row.kind.i18n_key()),
            ry + 24.0,
            14.0,
            t.text,
        );
        let desc = text.fit(row.kind.description(), 12.0, card1.width() - 560.0);
        draw_anchor(
            text,
            p,
            text_start(mr(card1), 190.0, app.rtl()),
            &desc,
            ry + 24.0,
            12.0,
            t.text_muted,
        );
        let seg = trailing_rect(card1, 24.0, ry + 2.0, 332.0, 33.0, app.rtl());
        segmented(app, text, p, seg, &options, row.decision, |d| {
            Action::PermDefault(row.kind, d)
        });
    }
    y += card1.height() + 14.0;

    // Sites card header + reset-all.
    draw_anchor(
        text,
        p,
        text_start(mr(col), 0.0, app.rtl()),
        &app.tr("perm_sites"),
        y + 20.0,
        15.0,
        t.text,
    );
    if !app.site_permissions.is_empty() {
        let reset = trailing_rect(col, 0.0, y - 4.0, 190.0, 34.0, app.rtl());
        button(
            app,
            text,
            p,
            reset,
            &app.tr("perm_reset_all"),
            false,
            Action::PermResetAll,
        );
    }
    y += 34.0;
    let total = app.site_permissions.len();
    let rows = app
        .site_permissions
        .site_rows(&app.manager_query.clone(), now_secs());
    y = manager_search(
        app,
        text,
        p,
        col,
        y,
        &app.tr("search_permissions_hint"),
        rows.len(),
        total,
    );
    if rows.is_empty() {
        let rect = Rect::new(col.x(), y, col.width(), 104.0);
        card(p, app, rect);
        icon_shield(
            p,
            Point::new(rect.center().x, rect.y() + 36.0),
            13.0,
            t.text_faint,
        );
        text.draw_center(
            p,
            if total == 0 {
                app.tr("no_site_permissions")
            } else {
                app.tr("no_matches")
            }
            .as_str(),
            rect.center().x,
            rect.y() + 68.0,
            15.0,
            t.text,
        );
        if total == 0 {
            let sub = app.tr("no_site_permissions_sub");
            let sub = text.fit(&sub, 12.5, rect.width() - 80.0);
            text.draw_center(
                p,
                &sub,
                rect.center().x,
                rect.y() + 88.0,
                12.5,
                t.text_muted,
            );
        }
        return;
    }
    let max_rows = (((content.bottom() - y - 18.0) / 48.0) as usize).clamp(1, 8);
    let shown: Vec<SiteRow> = rows.into_iter().take(max_rows).collect();
    let list = Rect::new(col.x(), y, col.width(), shown.len() as f32 * 48.0 + 12.0);
    card(p, app, list);
    let mut ry = y + 6.0;
    for row in shown {
        let rect = Rect::new(col.x() + 6.0, ry, col.width() - 12.0, 48.0);
        suite::list_row(
            p,
            rect,
            &suite::palette(t.kind),
            rect.contains(app.hover),
            false,
        );
        icon_globe(
            p,
            Point::new(leading_icon_cx(mr(rect), 22.0, app.rtl()), rect.center().y),
            9.0,
            t.text_muted,
        );
        let origin = text.fit(&row.origin, 13.5, rect.width() - 640.0);
        draw_anchor(
            text,
            p,
            text_start(mr(rect), 40.0, app.rtl()),
            &origin,
            rect.y() + 21.0,
            13.5,
            t.text,
        );
        let entry = app.site_permissions.entry(&row.origin, row.kind).cloned();
        let sub = match &entry {
            Some(e) => format!(
                "{} - {}",
                app.tr(row.kind.i18n_key()),
                e.expiry_label(now_secs())
            ),
            None => app.tr(row.kind.i18n_key()),
        };
        let sub = text.fit(&sub, 12.0, rect.width() - 640.0);
        draw_anchor(
            text,
            p,
            text_start(mr(rect), 40.0, app.rtl()),
            &sub,
            rect.y() + 38.0,
            12.0,
            if row.expired { t.danger } else { t.text_faint },
        );
        let seg = trailing_rect(rect, 120.0, rect.y() + 7.0, 332.0, 34.0, app.rtl());
        let origin_key = row.origin.clone();
        let kind = row.kind;
        segmented(app, text, p, seg, &options, row.decision, |d| {
            Action::PermSite(origin_key.clone(), kind, d)
        });
        let reset = trailing_rect(rect, 12.0, rect.y() + 8.0, 96.0, 32.0, app.rtl());
        button(
            app,
            text,
            p,
            reset,
            &app.tr("perm_reset"),
            false,
            Action::PermResetSite(row.origin.clone()),
        );
        ry += 48.0;
    }
}

fn css_color(c: CssColor) -> Color {
    Color::rgba(c.r, c.g, c.b, c.a)
}

/// Rendered web page (engine slice) or the honest error card.
fn draw_external(app: &mut App, text: &Text, p: &mut Painter, content: Rect) {
    if app.page_for_current().is_some() {
        draw_page(app, text, p, content);
        return;
    }
    let t = app.theme;
    let col = column(content, 760.0);
    let rect = Rect::new(col.x(), content.y() + 56.0, col.width(), 420.0);
    card(p, app, rect);
    let url = app.session.active().current.url.clone();
    let parsed = parse_absolute(&url);
    let host = parsed
        .as_ref()
        .map(|u| u.host_label().to_string())
        .unwrap_or_else(|| "Data page".to_string());
    let secure = parsed.as_ref().map(|u| u.is_secure()).unwrap_or(false);
    p.circle(Point::new(rect.center().x, rect.y() + 74.0), 34.0, NAVY2);
    icon_globe(
        p,
        Point::new(rect.center().x, rect.y() + 74.0),
        20.0,
        Color::WHITE,
    );
    let title = text.fit(&host, 26.0, rect.width() - 80.0);
    text.draw_center(p, &title, rect.center().x, rect.y() + 146.0, 26.0, t.text);
    let shown_url = text.fit(&url, 13.0, rect.width() - 80.0);
    text.draw_center(
        p,
        &shown_url,
        rect.center().x,
        rect.y() + 170.0,
        13.0,
        t.text_faint,
    );
    if secure {
        icon_lock(
            p,
            Point::new(rect.center().x - 62.0, rect.y() + 192.0),
            GREEN,
        );
        text.draw(
            p,
            "HTTPS address",
            rect.center().x - 48.0,
            rect.y() + 197.0,
            12.5,
            t.text_muted,
        );
    }
    let body = match &app.page_error {
        Some(error) => format!(
            "This page could not be loaded by the minimal engine slice. {error}. \
             The address is saved in your tab and history; no fake page is shown."
        ),
        None => "This page is not loaded in the engine yet (restored session or \
                 tab switch; there is no page cache). Press Reload to fetch and \
                 render it with the minimal HTML/CSS engine slice."
            .to_string(),
    };
    let mut ly = rect.y() + 228.0;
    for line in text.wrap(&body, 14.0, rect.width() - 120.0) {
        text.draw_center(p, &line, rect.center().x, ly, 14.0, t.text_muted);
        ly += 21.0;
    }
    let btn_y = rect.bottom() - 64.0;
    let b1 = Rect::new(rect.center().x - 252.0, btn_y, 160.0, 38.0);
    button(app, text, p, b1, "Add bookmark", false, Action::Star);
    let b2 = Rect::new(rect.center().x - 80.0, btn_y, 150.0, 38.0);
    button(app, text, p, b2, "Reload page", true, Action::Reload);
    let b3 = Rect::new(rect.center().x + 82.0, btn_y, 110.0, 38.0);
    button(app, text, p, b3, "Go back", false, Action::Back);
}

/// Draw one form widget with Crabby chrome (navy/crab/paper,
/// vector marks only). Page background is light in the engine
/// slice, so controls use paper/white fills in every theme.
#[allow(clippy::too_many_arguments)]
fn draw_control(
    text: &Text,
    p: &mut Painter,
    rect: Rect,
    kind: &ControlKind,
    label: &str,
    value: &str,
    checked: bool,
    disabled: bool,
    focused: bool,
) {
    let ink = if disabled {
        Color::rgb(0x9a, 0x94, 0x88)
    } else {
        Color::rgb(0x22, 0x2a, 0x38)
    };
    let border = if focused {
        CRAB
    } else {
        Color::rgb(0xb9, 0xb2, 0xa4)
    };
    let field = if disabled {
        Color::rgb(0xee, 0xea, 0xe2)
    } else {
        Color::WHITE
    };
    match kind {
        ControlKind::Checkbox | ControlKind::Radio => {
            let radio = matches!(kind, ControlKind::Radio);
            let radius = if radio { rect.width() / 2.0 } else { 5.0 };
            p.rounded_rect(rect, radius, field);
            p.border(rect, radius, if focused { 2.0 } else { 1.2 }, border);
            if checked {
                if radio {
                    p.circle(rect.center(), rect.width() * 0.26, CRAB);
                } else {
                    let c = rect.center();
                    let s = rect.width() * 0.30;
                    p.line(
                        Point::new(c.x - s, c.y),
                        Point::new(c.x - s * 0.25, c.y + s * 0.8),
                        2.4,
                        CRAB,
                    );
                    p.line(
                        Point::new(c.x - s * 0.25, c.y + s * 0.8),
                        Point::new(c.x + s, c.y - s * 0.8),
                        2.4,
                        CRAB,
                    );
                }
            }
        }
        ControlKind::Button { submit, .. } => {
            let fill = if *submit && !disabled {
                CRAB
            } else if disabled {
                Color::rgb(0xe4, 0xdf, 0xd4)
            } else {
                Color::rgb(0xf3, 0xef, 0xe6)
            };
            p.rounded_rect(rect, 8.0, fill);
            p.border(rect, 8.0, 1.0, if *submit { CRAB } else { border });
            let shown = text.fit(label, 14.0, rect.width() - 16.0);
            text.draw_center(
                p,
                &shown,
                rect.center().x,
                rect.center().y + 5.0,
                14.0,
                if *submit && !disabled {
                    Color::WHITE
                } else {
                    ink
                },
            );
        }
        ControlKind::Select { .. } => {
            p.rounded_rect(rect, 8.0, field);
            p.border(rect, 8.0, if focused { 2.0 } else { 1.2 }, border);
            let shown = text.fit(label, 14.0, rect.width() - 44.0);
            text.draw(p, &shown, rect.x() + 12.0, rect.center().y + 5.0, 14.0, ink);
            // Chevron.
            let cx = rect.right() - 18.0;
            let cy = rect.center().y;
            p.line(
                Point::new(cx - 5.0, cy - 3.0),
                Point::new(cx, cy + 3.0),
                1.8,
                ink,
            );
            p.line(
                Point::new(cx, cy + 3.0),
                Point::new(cx + 5.0, cy - 3.0),
                1.8,
                ink,
            );
        }
        ControlKind::Range { min, max, .. } => {
            let frac = value
                .parse::<f32>()
                .map(|v| ((v - min) / (max - min)).clamp(0.0, 1.0))
                .unwrap_or(0.5);
            let track = Rect::new(
                rect.x() + 4.0,
                rect.center().y - 3.0,
                rect.width() - 8.0,
                6.0,
            );
            p.rounded_rect(track, 3.0, Color::rgb(0xdd, 0xd6, 0xc8));
            let filled = Rect::new(track.x(), track.y(), track.width() * frac, 6.0);
            p.rounded_rect(filled, 3.0, CRAB);
            let thumb = Point::new(track.x() + track.width() * frac, rect.center().y);
            p.circle(thumb, 9.0, Color::WHITE);
            p.circle_border(thumb, 9.0, 2.0, CRAB);
        }
        ControlKind::Progress { max } => {
            let frac = value
                .parse::<f32>()
                .map(|v| (v / max).clamp(0.0, 1.0))
                .unwrap_or(0.0);
            p.rounded_rect(rect, rect.height() / 2.0, Color::rgb(0xdd, 0xd6, 0xc8));
            if frac > 0.0 {
                p.rounded_rect(
                    Rect::new(rect.x(), rect.y(), rect.width() * frac, rect.height()),
                    rect.height() / 2.0,
                    GREEN,
                );
            }
        }
        ControlKind::Meter { min, max } => {
            let frac = value
                .parse::<f32>()
                .map(|v| ((v - min) / (max - min)).clamp(0.0, 1.0))
                .unwrap_or(0.0);
            p.rounded_rect(rect, rect.height() / 2.0, Color::rgb(0xdd, 0xd6, 0xc8));
            if frac > 0.0 {
                p.rounded_rect(
                    Rect::new(rect.x(), rect.y(), rect.width() * frac, rect.height()),
                    rect.height() / 2.0,
                    NAVY2,
                );
            }
        }
        ControlKind::Color => {
            let swatch = CssColor::parse(value)
                .map(css_color)
                .unwrap_or(Color::BLACK);
            p.rounded_rect(rect, 8.0, field);
            p.border(rect, 8.0, 1.2, border);
            let inner = Rect::new(
                rect.x() + 5.0,
                rect.y() + 5.0,
                rect.width() - 10.0,
                rect.height() - 10.0,
            );
            p.rounded_rect(inner, 5.0, swatch);
        }
        ControlKind::File { .. } => {
            p.rounded_rect(rect, 8.0, field);
            p.border(rect, 8.0, 1.2, border);
            let btn = Rect::new(rect.x() + 4.0, rect.y() + 4.0, 104.0, rect.height() - 8.0);
            p.rounded_rect(btn, 6.0, Color::rgb(0xf3, 0xef, 0xe6));
            p.border(btn, 6.0, 1.0, border);
            text.draw_center(p, label, btn.center().x, btn.center().y + 5.0, 13.0, ink);
            let shown = if value.is_empty() {
                "No file chosen".to_string()
            } else {
                value.to_string()
            };
            let shown = text.fit(&shown, 13.0, rect.width() - 124.0);
            text.draw(
                p,
                &shown,
                rect.x() + 118.0,
                rect.center().y + 5.0,
                13.0,
                Color::rgb(0x6b, 0x65, 0x59),
            );
        }
        ControlKind::Text {
            password,
            placeholder,
        } => {
            p.rounded_rect(rect, 8.0, field);
            p.border(rect, 8.0, if focused { 2.0 } else { 1.2 }, border);
            if value.is_empty() {
                let shown = text.fit(placeholder, 14.0, rect.width() - 24.0);
                text.draw(
                    p,
                    &shown,
                    rect.x() + 12.0,
                    rect.center().y + 5.0,
                    14.0,
                    Color::rgb(0x9a, 0x94, 0x88),
                );
            } else {
                let shown_raw = if *password {
                    "\u{2022}".repeat(value.chars().count().min(40))
                } else {
                    value.to_string()
                };
                let shown = text.fit(&shown_raw, 14.0, rect.width() - 24.0);
                text.draw(p, &shown, rect.x() + 12.0, rect.center().y + 5.0, 14.0, ink);
            }
            if focused {
                let shown_w = text.width(value, 14.0).min(rect.width() - 28.0);
                let cx = rect.x() + 13.0 + shown_w;
                p.fill_rect(
                    Rect::new(cx, rect.y() + 7.0, 1.6, rect.height() - 14.0),
                    CRAB,
                );
            }
        }
        ControlKind::TextArea { placeholder, .. } => {
            p.rounded_rect(rect, 8.0, field);
            p.border(rect, 8.0, if focused { 2.0 } else { 1.2 }, border);
            let shown: &str = if value.is_empty() { placeholder } else { value };
            let color = if value.is_empty() {
                Color::rgb(0x9a, 0x94, 0x88)
            } else {
                ink
            };
            let mut ly = rect.y() + 22.0;
            for line in shown.lines().take(12) {
                if ly > rect.bottom() - 6.0 {
                    break;
                }
                for wrapped in text.wrap(line, 14.0, rect.width() - 24.0) {
                    if ly > rect.bottom() - 6.0 {
                        break;
                    }
                    text.draw(p, &wrapped, rect.x() + 12.0, ly, 14.0, color);
                    ly += 20.0;
                }
            }
            if focused {
                p.fill_rect(
                    Rect::new(rect.x() + 13.0, rect.bottom() - 18.0, 1.6, 14.0),
                    CRAB,
                );
            }
        }
    }
}

/// Engine corner radii -> painter corner radii (same CSS
/// corner order, same px space).
fn render_radii(radii: CornerRadii) -> RenderRadii {
    RenderRadii {
        corners: radii.corners,
    }
}

/// Push an item's overflow clip: the bounding rect plus one
/// rounded shape per rounded ancestor (offset by the page
/// origin). Returns how many pops balance the pushes.
fn push_item_clip(p: &mut Painter, clip: ClipRect, ox: f32, oy: f32) -> usize {
    p.push_clip(Rect::new(ox + clip.x, oy + clip.y, clip.w, clip.h));
    let mut pushes = 1;
    for shape in clip.rounded_shapes() {
        p.push_rounded_clip_axes(
            Rect::new(ox + shape.x, oy + shape.y, shape.w, shape.h),
            render_radii(shape.radii),
            shape.clip_x,
            shape.clip_y,
        );
        pushes += 1;
    }
    pushes
}

fn draw_page(app: &mut App, text: &Text, p: &mut Painter, content: Rect) {
    let t = app.theme;
    // Opaque limits banner in every theme (dialog rule for Glass).
    let banner_h = 36.0;
    let banner = Rect::new(content.x(), content.y(), content.width(), banner_h);
    p.fill_rect(banner, t.dialog_surface());
    p.fill_rect(
        Rect::new(banner.x(), banner.bottom() - 1.0, banner.width(), 1.0),
        t.border,
    );
    icon_globe(
        p,
        Point::new(banner.x() + 20.0, banner.center().y),
        8.0,
        CRAB,
    );
    let (notes, truncated) = {
        let page = app.page_for_current().unwrap();
        (page.doc.notes.clone(), page.truncated)
    };
    let mut label =
        "Engine slice: HTML/CSS flex/grid/floats/positioning + JS subset, webfonts, images, forms"
            .to_string();
    if truncated {
        label.push_str("  ·  page truncated at 2 MiB");
    } else if let Some(first) = notes.first() {
        label.push_str("  ·  ");
        label.push_str(first);
    }
    let label = text.fit(&label, 12.5, banner.width() - 190.0);
    text.draw(
        p,
        &label,
        banner.x() + 36.0,
        banner.center().y + 4.5,
        12.5,
        t.text_muted,
    );
    let reader_btn = Rect::new(banner.right() - 132.0, banner.y() + 5.0, 120.0, 26.0);
    button(
        app,
        text,
        p,
        reader_btn,
        "Reader view",
        false,
        Action::ReaderOpen,
    );

    let canvas = Rect::new(
        content.x(),
        content.y() + banner_h,
        content.width(),
        content.height() - banner_h,
    );
    let zoom = app.session.active().zoom;
    // @media evaluates against the real canvas (CSS px) and the
    // shell theme (Glass counts as dark for color-scheme).
    app.viewport = (canvas.width() / zoom, canvas.height() / zoom);
    if let Some(page) = &mut app.page {
        let viewport = app.viewport;
        let dark = matches!(app.theme.kind, ThemeKind::Dark | ThemeKind::Glass);
        page.doc.set_media_env(viewport.0, viewport.1, dark);
        page.doc.set_media_resolution(zoom);
    }
    // Leap-21: advance the animation clock and dispatch due
    // events before layout, so this frame paints sampled
    // values and handler mutations together.
    let anim_now_ms = app.tick_animations();
    let (mut layout, webfonts) = {
        let page = app.page_for_current().unwrap();
        let layout = layout_document_animated(
            &page.doc,
            canvas.width(),
            canvas.height(),
            zoom,
            &|s, size, bold, webfont| match webfont {
                Some(font) => font.measure(s, size * crabby_suite_ui::current_density().text()),
                None => text.width(s, size) * if bold { 1.03 } else { 1.0 },
            },
            &app.form_state,
            &app.scroll_state,
            &page.anim,
            anim_now_ms,
        );
        (layout, page.doc.webfonts.clone())
    };
    // Programmatic element scrolls resolve against this layout
    // (path -> scroll box), then one relayout paints the content
    // at the new offset in the same frame and the sync below
    // reports the clamped position -- never a stale one.
    {
        let mut applied = false;
        let mut rest = Vec::new();
        for request in std::mem::take(&mut app.pending_scroll_requests) {
            match request {
                ScrollRequest::Element { path, x, y } => {
                    if let Some(b) = layout.scroll_box_for_path(&path) {
                        let key = b.key.clone();
                        let (max_x, max_y) = (b.max_x(), b.max_y());
                        app.scroll_state.set(
                            &key,
                            (x as f32 * zoom).clamp(0.0, max_x),
                            (y as f32 * zoom).clamp(0.0, max_y),
                        );
                        applied = true;
                    }
                    // No scroll box at that path (not a scroller
                    // or not laid out): no-op, as in browsers.
                }
                other => rest.push(other),
            }
        }
        app.pending_scroll_requests = rest;
        if applied {
            let page = app.page_for_current().unwrap();
            layout = layout_document_animated(
                &page.doc,
                canvas.width(),
                canvas.height(),
                zoom,
                &|s, size, bold, webfont| match webfont {
                    Some(font) => font.measure(s, size * crabby_suite_ui::current_density().text()),
                    None => text.width(s, size) * if bold { 1.03 } else { 1.0 },
                },
                &app.form_state,
                &app.scroll_state,
                &page.anim,
                anim_now_ms,
            );
        }
    }
    let bg = layout.background.map(css_color).unwrap_or(Color::WHITE);
    if layout.viewport_radii.is_zero() {
        p.fill_rect(canvas, bg);
    } else {
        // Root border-radius + propagated hidden overflow:
        // the canvas background itself rounds to the curve.
        p.rounded_rect_corners(canvas, render_radii(layout.viewport_radii), bg);
    }
    if let Some(fragment) = app.pending_anchor.take() {
        if fragment.is_empty() {
            app.page_scroll = 0.0;
            app.page_scroll_x = 0.0;
        } else if let Some(y) = layout.anchor_y(&fragment) {
            app.page_scroll = y;
            app.status = format!("Jumped to #{fragment}");
        } else {
            app.status = format!("Anchor #{fragment} not found on this page");
        }
    }
    // Programmatic scroll (window.scrollTo / scrollIntoView /
    // scrollTop=) applies against this layout, then the same
    // clamp below bounds it -- a propagated `hidden` axis
    // locks at 0, exactly as browsers refuse the scroll.
    for request in std::mem::take(&mut app.pending_scroll_requests) {
        match request {
            ScrollRequest::To { x, y } => {
                app.page_scroll_x = x as f32 * zoom;
                app.page_scroll = y as f32 * zoom;
            }
            ScrollRequest::Element { .. } => {
                // Element requests are applied (and relaid out)
                // above, before painting; none reach here.
            }
            ScrollRequest::IntoView { path, block } => {
                if let Some(y) = layout.element_y(&path) {
                    app.page_scroll = match block.as_str() {
                        "center" => y - canvas.height() / 2.0,
                        // Element height is not in the offset
                        // table; end aligns near the bottom.
                        "end" => y - canvas.height() + 40.0 * zoom,
                        "nearest"
                            if y >= app.page_scroll && y < app.page_scroll + canvas.height() =>
                        {
                            app.page_scroll
                        }
                        _ => y,
                    };
                }
            }
        }
    }
    // Root overflow propagation decides whether the page
    // itself may scroll on each axis: a propagated `hidden`
    // (or `clip`, interpreted as `hidden`) locks the axis at
    // 0 whatever wheel/keyboard asked for, `auto` scrolls
    // only past the content extent, `scroll` likewise (its
    // bar shows even when the content fits, below).
    let max_scroll = layout.max_scroll_y(canvas.height());
    app.page_scroll = app.page_scroll.clamp(0.0, max_scroll);
    let max_scroll_x = layout.max_scroll_x(canvas.width());
    app.page_scroll_x = app.page_scroll_x.clamp(0.0, max_scroll_x);
    let scroll = app.page_scroll;
    let scroll_x = app.page_scroll_x;
    // Keep the page realm's scrollX/scrollY in sync with the
    // clamped shell position (wheel/keyboard/programmatic).
    if let Some(page) = &mut app.page {
        if let Some(runtime) = &mut page.runtime {
            runtime.set_scroll((scroll_x / zoom) as f64, (scroll / zoom) as f64);
            // Element scroll boxes: sync metrics (client/scroll
            // sizes) and the applied (clamped) position so
            // `el.scrollTop`/`scrollHeight` read layout truth
            // and wheel/drag scrolls queue their scroll events.
            for b in &layout.scroll_boxes {
                if b.path.is_empty() {
                    continue;
                }
                runtime.set_element_scroll_metrics(
                    &b.path,
                    ElementScrollMetrics {
                        client_width: (b.w / zoom) as f64,
                        client_height: (b.h / zoom) as f64,
                        scroll_width: (b.content_w / zoom) as f64,
                        scroll_height: (b.content_h / zoom) as f64,
                    },
                );
                runtime.set_element_scroll(
                    &b.path,
                    (b.scroll_x / zoom) as f64,
                    (b.scroll_y / zoom) as f64,
                );
            }
        }
    }
    let ox = canvas.x() - scroll_x;
    let oy = canvas.y() - scroll;
    app.page_scroll_boxes = layout
        .scroll_boxes
        .iter()
        .map(|b| b.translated(ox, oy))
        .collect();
    p.push_clip(canvas);
    for item in &layout.items {
        // Viewport culling first (text baselines get slack),
        // then the item's overflow clip, if any: descendants of
        // an overflow:hidden/auto/scroll/clip box rasterize
        // only inside its padding box. push_clip intersects
        // with the canvas clip above.
        let culled = match item {
            Paint::Fill { x, y, w, h, .. }
            | Paint::Border { x, y, w, h, .. }
            | Paint::Image { x, y, w, h, .. }
            | Paint::Control { x, y, w, h, .. } => {
                *y + *h < scroll
                    || *y > scroll + canvas.height()
                    || *x + *w < scroll_x
                    || *x > scroll_x + canvas.width()
            }
            Paint::Text { x, y, .. } => {
                *y < scroll - 40.0
                    || *y > scroll + canvas.height() + 40.0
                    || *x < scroll_x - 400.0
                    || *x > scroll_x + canvas.width() + 40.0
            }
        };
        if culled {
            continue;
        }
        let clip_pushes = match item.clip() {
            Some(clip) => push_item_clip(p, clip, ox, oy),
            None => 0,
        };
        match item {
            Paint::Fill {
                x,
                y,
                w,
                h,
                color,
                radii,
                ..
            } => {
                let rect = Rect::new(ox + x, oy + y, *w, *h);
                if radii.is_zero() {
                    p.fill_rect(rect, css_color(*color));
                } else {
                    p.rounded_rect_corners(rect, render_radii(*radii), css_color(*color));
                }
            }
            Paint::Border {
                x,
                y,
                w,
                h,
                width,
                color,
                radii,
                ..
            } => {
                p.border_corners(
                    Rect::new(ox + x, oy + y, *w, *h),
                    render_radii(*radii),
                    *width,
                    css_color(*color),
                );
            }
            Paint::Text {
                x,
                y,
                text: run,
                size,
                color,
                bold,
                underline,
                webfont,
                ..
            } => {
                let c = css_color(*color);
                let loaded = webfont.and_then(|i| webfonts.get(i));
                let face = loaded.map(|l| l.font.as_ref());
                text.draw_font(p, run, ox + x, oy + y, *size, c, face);
                // Synthetic bold only when the serving face is
                // not already bold-weight.
                let synthetic_bold = *bold && loaded.is_none_or(|l| l.face.weight.1 < 600);
                if synthetic_bold {
                    text.draw_font(p, run, ox + x + 0.7, oy + y, *size, c, face);
                }
                if *underline {
                    let w = text.width_font(run, *size, face);
                    p.line(
                        Point::new(ox + x, oy + y + 2.5),
                        Point::new(ox + x + w, oy + y + 2.5),
                        1.0,
                        c,
                    );
                }
            }
            Paint::Image {
                x,
                y,
                w,
                h,
                alt,
                image,
                ..
            } => {
                let rect = Rect::new(ox + x, oy + y, *w, *h);
                match image {
                    Some(img) => p.image_rect(img, rect),
                    None => {
                        // Honest placeholder: alt text on paper.
                        p.rounded_rect(rect, 6.0, Color::rgb(0xee, 0xe9, 0xdd));
                        p.border(rect, 6.0, 1.0, Color::rgb(0xc9, 0xc2, 0xb2));
                        let label = if alt.is_empty() {
                            "Image".to_string()
                        } else {
                            format!("Image: {alt}")
                        };
                        let shown = text.fit(&label, 13.0, rect.width() - 20.0);
                        text.draw(
                            p,
                            &shown,
                            rect.x() + 10.0,
                            rect.center().y + 4.5,
                            13.0,
                            Color::rgb(0x5a, 0x54, 0x48),
                        );
                    }
                }
            }
            Paint::Control {
                x,
                y,
                w,
                h,
                kind,
                label,
                value,
                checked,
                disabled,
                focused,
                ..
            } => {
                let rect = Rect::new(ox + x, oy + y, *w, *h);
                draw_control(
                    text, p, rect, kind, label, value, *checked, *disabled, *focused,
                );
            }
        }
        for _ in 0..clip_pushes {
            p.pop_clip();
        }
    }
    // Overflow scrollbars (overlay bars over the padding-box
    // edge, like Windows 11 / macOS): track strip + rounded
    // thumb sized/positioned by the engine geometry, clipped
    // to any ancestor overflow box. Painted above page content
    // so the thumb is grabbable where it shows.
    for b in &app.page_scroll_boxes {
        if b.x + b.w < canvas.x()
            || b.x > canvas.right()
            || b.y + b.h < canvas.y()
            || b.y > canvas.bottom()
        {
            continue;
        }
        let mut clip_pushes = match b.clip {
            Some(clip) => push_item_clip(p, clip, 0.0, 0.0),
            None => 0,
        };
        if !b.radii.is_zero() {
            // Tracks/thumbs stay inside the box's own curve.
            p.push_rounded_clip(Rect::new(b.x, b.y, b.w, b.h), render_radii(b.radii));
            clip_pushes += 1;
        }
        let dark_page = matches!(app.theme.kind, ThemeKind::Dark | ThemeKind::Glass);
        let track_color = if dark_page {
            Color::rgba(148, 163, 184, 62)
        } else {
            Color::rgba(100, 116, 139, 58)
        };
        let edge_color = if dark_page {
            Color::rgba(148, 163, 184, 90)
        } else {
            Color::rgba(100, 116, 139, 84)
        };
        let dragging = app.scroll_drag.as_ref().is_some_and(|d| d.key == b.key);
        let hovered = b.scrollbar_hit(app.hover.x, app.hover.y).is_some();
        let thumb_color = if dragging {
            CRAB
        } else if hovered {
            if dark_page {
                Color::rgba(203, 213, 225, 242)
            } else {
                Color::rgba(51, 65, 85, 238)
            }
        } else if dark_page {
            Color::rgba(148, 163, 184, 205)
        } else {
            Color::rgba(71, 85, 105, 198)
        };
        if let (Some(track), Some(thumb)) = (b.vbar_track(), b.vbar_thumb()) {
            let track = Rect::new(track.x, track.y, track.w, track.h);
            p.fill_rect(track, track_color);
            p.fill_rect(
                Rect::new(track.x(), track.y(), 1.0, track.height()),
                edge_color,
            );
            let inset = 2.5;
            let thumb = Rect::new(
                thumb.x + inset,
                thumb.y + 2.0,
                (thumb.w - inset * 2.0).max(3.0),
                (thumb.h - 4.0).max(6.0),
            );
            p.rounded_rect(thumb, thumb.width() / 2.0, thumb_color);
        }
        if let (Some(track), Some(thumb)) = (b.hbar_track(), b.hbar_thumb()) {
            let track = Rect::new(track.x, track.y, track.w, track.h);
            p.fill_rect(track, track_color);
            p.fill_rect(
                Rect::new(track.x(), track.y(), track.width(), 1.0),
                edge_color,
            );
            let inset = 2.5;
            let thumb = Rect::new(
                thumb.x + 2.0,
                thumb.y + inset,
                (thumb.w - 4.0).max(6.0),
                (thumb.h - inset * 2.0).max(3.0),
            );
            p.rounded_rect(thumb, thumb.height() / 2.0, thumb_color);
        }
        for _ in 0..clip_pushes {
            p.pop_clip();
        }
    }
    // Link hits + hover URL tooltip (opaque).
    let mut hover_url: Option<String> = None;
    for link in &layout.links {
        let rect = Rect::new(ox + link.x, oy + link.y, link.w, link.h);
        if rect.bottom() < canvas.y() || rect.y() > canvas.bottom() {
            continue;
        }
        if rect.contains(app.hover) {
            hover_url = Some(link.url.clone());
        }
        hit(
            app,
            rect,
            Action::Link {
                url: link.url.clone(),
                download: link.download.clone(),
                referrer_policy: link.referrer_policy,
                path: link.path.clone(),
            },
        );
    }
    for control in &layout.controls {
        let rect = Rect::new(ox + control.x, oy + control.y, control.w, control.h);
        if rect.bottom() < canvas.y() || rect.y() > canvas.bottom() {
            continue;
        }
        app.control_rects.push((rect, control.clone()));
    }
    if let Some(url) = hover_url {
        let label = text.fit(&url, 12.0, canvas.width() - 40.0);
        let w = text.width(&label, 12.0) + 24.0;
        let tip = Rect::new(canvas.x() + 10.0, canvas.bottom() - 38.0, w, 28.0);
        p.rounded_rect(tip, 8.0, t.dialog_surface());
        p.border(tip, 8.0, 1.0, t.border);
        text.draw(
            p,
            &label,
            tip.x() + 12.0,
            tip.center().y + 4.5,
            12.0,
            t.text,
        );
    }
    // Viewport scrollbar thumbs. `scroll` shows its bar even
    // when the content fits (thumb fills the track); `auto`
    // only on overflow; propagated `hidden` shows none.
    if layout.shows_viewport_vbar(canvas.height()) {
        let track_h = canvas.height() - 8.0;
        let thumb_h = if layout.height > canvas.height() {
            (track_h * canvas.height() / layout.height).clamp(36.0, track_h)
        } else {
            track_h
        };
        let thumb_y = if max_scroll > 0.0 {
            canvas.y() + 4.0 + (track_h - thumb_h) * (scroll / max_scroll)
        } else {
            canvas.y() + 4.0
        };
        p.rounded_rect(
            Rect::new(canvas.right() - 10.0, thumb_y, 6.0, thumb_h),
            3.0,
            Color::rgba(90, 100, 115, 170),
        );
    }
    if layout.shows_viewport_hbar(canvas.width()) {
        let track_w = canvas.width() - 8.0;
        let thumb_w = if layout.width > canvas.width() {
            (track_w * canvas.width() / layout.width).clamp(36.0, track_w)
        } else {
            track_w
        };
        let thumb_x = if max_scroll_x > 0.0 {
            canvas.x() + 4.0 + (track_w - thumb_w) * (scroll_x / max_scroll_x)
        } else {
            canvas.x() + 4.0
        };
        p.rounded_rect(
            Rect::new(thumb_x, canvas.bottom() - 10.0, thumb_w, 6.0),
            3.0,
            Color::rgba(90, 100, 115, 170),
        );
    }
    p.pop_clip();
}

fn draw_about(app: &mut App, text: &Text, p: &mut Painter, content: Rect) {
    let t = app.theme;
    let col = column(content, 760.0);
    let rect = Rect::new(col.x(), content.y() + 48.0, col.width(), 440.0);
    // Leap-19: mark/title stay centered; version + body are
    // start-aligned (right in RTL) through the planner.
    let layout = about_layout(mr(rect), app.rtl());
    card(p, app, rect);
    draw_crab(p, layout.mark_cx, rect.y() + 84.0, 44.0, CRAB);
    text.draw_center(
        p,
        "Crabby Browser",
        layout.title_cx,
        rect.y() + 166.0,
        28.0,
        t.text,
    );
    let version = format!(
        "{} {}  ·  Pure Rust  ·  Own UI engine  ·  No webview",
        app.tr("about_version"),
        env!("CARGO_PKG_VERSION")
    );
    let version = text.fit(&version, 13.5, layout.body_w);
    draw_anchor(
        text,
        p,
        layout.version,
        &version,
        rect.y() + 192.0,
        13.5,
        t.text_muted,
    );
    let lines = [
        "Real today: tabs and session restore, address-bar parsing with search",
        "fallback, history, bookmarks with HTML import/export, downloads list,",
        "find-in-page, reader mode, privacy settings, three themes -- and a",
        "minimal pure-Rust HTML/CSS engine slice: file, data, http and https",
        "pages render with clickable links, external CSS, gzip decoding,",
        "images (incl. SVG) and a JS subset with classes/modules/regex/async;",
        "",
        "Not yet: a full JavaScript engine or transforms, and heavy",
        "JS sites may render partially. Limits are labeled in-page.",
    ];
    let mut ly = rect.y() + 232.0;
    for line in lines {
        if !line.is_empty() {
            let fitted = text.fit(line, 14.0, layout.body_w);
            draw_anchor(text, p, layout.body, &fitted, ly, 14.0, t.text_muted);
        }
        ly += 22.0;
    }
}

fn draw_reader(app: &mut App, text: &Text, p: &mut Painter, content: Rect) {
    let t = app.theme;
    // Opaque overlay card even in Glass (dialog rule).
    p.fill_rect(content, Color::rgba(8, 14, 26, 120));
    let prefs = app.reader_prefs;
    let col = column(content, (prefs.column_px + 160.0).min(980.0));
    let rect = Rect::new(
        col.x(),
        content.y() + 24.0,
        col.width(),
        content.height() - 48.0,
    );
    let (reader_bg, reader_fg, reader_muted) = match prefs.theme {
        ReaderTheme::Paper => (t.dialog_surface(), t.text, t.text_muted),
        ReaderTheme::Sepia => (
            Color::rgb(0xf4, 0xec, 0xd8),
            Color::rgb(0x43, 0x34, 0x22),
            Color::rgb(0x7a, 0x6a, 0x52),
        ),
        ReaderTheme::Dark => (
            Color::rgb(0x1c, 0x1f, 0x26),
            Color::rgb(0xe8, 0xe6, 0xe1),
            Color::rgb(0xa8, 0xad, 0xb8),
        ),
    };
    p.shadow(
        rect,
        16.0,
        Point::new(0.0, 4.0),
        18.0,
        Color::rgba(5, 10, 20, 90),
    );
    p.rounded_rect(rect, 16.0, reader_bg);
    p.border(rect, 16.0, 1.0, t.border);
    // Reader fallback: from the loaded page when there is one,
    // otherwise the labeled sample article.
    let (title, paragraphs, source_label) = match &app.snapshot_reader {
        // Leap-18 offline snapshot: captured paragraphs, no fetch.
        Some((title, source, paragraphs)) => (title.clone(), paragraphs.clone(), source.clone()),
        None => match app.page_for_current() {
            Some(page) => (
                page.doc.title.clone(),
                page.doc.reader_paragraphs(),
                "From loaded page".to_string(),
            ),
            None => {
                let doc = extract_reader(SAMPLE_ARTICLE);
                (
                    doc.title.clone(),
                    doc.paragraphs.clone(),
                    "Sample article".to_string(),
                )
            }
        },
    };
    let word_count: usize = paragraphs
        .iter()
        .map(|p| p.split_whitespace().count())
        .sum();
    icon_book(
        p,
        Point::new(leading_icon_cx(mr(rect), 34.0, app.rtl()), rect.y() + 36.0),
        11.0,
        CRAB,
    );
    draw_anchor(
        text,
        p,
        text_start(mr(rect), 54.0, app.rtl()),
        "Reader view",
        rect.y() + 41.0,
        15.0,
        reader_fg,
    );
    let meta = format!(
        "{}  ·  {} words  ·  {} min read  ·  extraction, not full layout",
        source_label,
        word_count,
        (word_count / 200).max(1)
    );
    draw_anchor(
        text,
        p,
        text_start(mr(rect), 54.0, app.rtl()),
        &meta,
        rect.y() + 62.0,
        12.0,
        reader_muted,
    );
    // Reader toolbar: text size, column width, paper theme.
    let tools: [(&str, &'static str, f32); 5] = [
        ("A-", "font-", 52.0),
        ("A+", "font+", 52.0),
        ("Narrower", "width-", 96.0),
        ("Wider", "width+", 76.0),
        (prefs.theme.label(), "theme", 84.0),
    ];
    let mut tx = 54.0f32;
    for (label, key, width) in tools {
        let btn = rm(mirror_flow(
            mr(rect),
            tx,
            rect.y() + 74.0,
            width,
            34.0,
            app.rtl(),
        ));
        button(app, text, p, btn, label, false, Action::ReaderAdjust(key));
        tx += width + 10.0;
    }
    let close = trailing_rect(rect, 16.0, rect.y() + 18.0, 32.0, 32.0, app.rtl());
    if close.contains(app.hover) {
        p.rounded_rect(close, 8.0, t.surface_hover);
    }
    icon_x(p, close.center(), 6.0, t.text_muted);
    hit(app, close, Action::ReaderClose);

    let inner_w = prefs.column_px.min(rect.width() - 96.0);
    let inner = Rect::new(
        rect.center().x - inner_w / 2.0,
        rect.y() + 122.0,
        inner_w,
        rect.height() - 150.0,
    );
    p.push_clip(inner);
    let mut y = inner.y() + 26.0 - app.reader_scroll;
    let reader_view = app.tr("reader_view");
    let heading = if title.is_empty() {
        reader_view.as_str()
    } else {
        &title
    };
    let head_size = prefs.font_px * 1.6;
    for line in text.wrap(heading, head_size, inner.width()) {
        draw_anchor(
            text,
            p,
            text_start(mr(inner), 0.0, app.rtl()),
            &line,
            y,
            head_size,
            reader_fg,
        );
        y += head_size * 1.3;
    }
    y += 10.0;
    for para in paragraphs.iter() {
        if para == &title {
            continue;
        }
        for line in text.wrap(para, prefs.font_px, inner.width()) {
            draw_anchor(
                text,
                p,
                text_start(mr(inner), 0.0, app.rtl()),
                &line,
                y,
                prefs.font_px,
                reader_fg,
            );
            y += prefs.font_px * 1.55;
        }
        y += 14.0;
    }
    p.pop_clip();
}

fn draw_find_bar(app: &mut App, text: &Text, p: &mut Painter, w: f32) {
    let t = app.theme;
    // Leap-18: the whole bar mirrors in RTL (planner in
    // mirror.rs) -- bar hugs the left, query at the right
    // end, chips/prev/next/close in logical order.
    let layout = find_bar_layout(w, chrome_h() + 12.0, app.rtl());
    let rect = rm(layout.bar);
    p.shadow(
        rect,
        12.0,
        Point::new(0.0, 3.0),
        14.0,
        Color::rgba(5, 10, 20, 70),
    );
    p.rounded_rect(rect, 12.0, t.dialog_surface());
    p.border(rect, 12.0, 1.0, t.border);
    icon_search(
        p,
        Point::new(layout.icon_cx, rect.center().y),
        8.0,
        t.text_muted,
    );
    let (shown, color) = if app.find.query.is_empty() {
        (app.tr("find_placeholder"), t.text_faint)
    } else {
        (app.find.query.clone(), t.text)
    };
    let shown = text.fit(&shown, 14.0, 190.0);
    draw_anchor(
        text,
        p,
        layout.query,
        &shown,
        rect.center().y + 5.0,
        14.0,
        color,
    );
    // tools::FindState label is English; localize its one
    // fixed string here ("n of m" is locale-neutral).
    let label = app.find.label();
    let label = if label == "No results" {
        app.tr("no_results")
    } else {
        label
    };
    if !label.is_empty() {
        draw_anchor(
            text,
            p,
            layout.count,
            &label,
            rect.center().y + 5.0,
            12.5,
            t.text_muted,
        );
    }
    // Match-case / whole-word toggle chips.
    for (i, (label, on, action)) in [
        ("Aa", app.find.case_sensitive, Action::FindCase),
        ("Word", app.find.whole_word, Action::FindWord),
    ]
    .into_iter()
    .enumerate()
    {
        let chip = rm(layout.chips[i]);
        if on {
            p.rounded_rect(chip, 8.0, CRAB);
        } else if chip.contains(app.hover) {
            p.rounded_rect(chip, 8.0, t.surface_hover);
        }
        p.border(chip, 8.0, 1.0, t.border);
        text.draw_center(
            p,
            label,
            chip.center().x,
            chip.center().y + 4.5,
            12.5,
            if on { Color::WHITE } else { t.text_muted },
        );
        hit(app, chip, action);
    }
    let prev = rm(layout.prev);
    let next = rm(layout.next);
    let close = rm(layout.close);
    for (r, action) in [
        (prev, Action::FindPrev),
        (next, Action::FindNext),
        (close, Action::FindClose),
    ] {
        if r.contains(app.hover) {
            p.rounded_rect(r, 8.0, t.surface_hover);
        }
        hit(app, r, action);
    }
    // Up/down chevrons (find direction is vertical in both
    // locales, so these do not mirror).
    p.line(
        Point::new(prev.center().x - 6.0, prev.center().y + 3.0),
        Point::new(prev.center().x, prev.center().y - 4.0),
        2.0,
        t.text,
    );
    p.line(
        Point::new(prev.center().x, prev.center().y - 4.0),
        Point::new(prev.center().x + 6.0, prev.center().y + 3.0),
        2.0,
        t.text,
    );
    p.line(
        Point::new(next.center().x - 6.0, next.center().y - 3.0),
        Point::new(next.center().x, next.center().y + 4.0),
        2.0,
        t.text,
    );
    p.line(
        Point::new(next.center().x, next.center().y + 4.0),
        Point::new(next.center().x + 6.0, next.center().y - 3.0),
        2.0,
        t.text,
    );
    icon_x(p, close.center(), 5.0, t.text_muted);
}

fn draw_menu(app: &mut App, text: &Text, p: &mut Painter, w: f32) {
    let t = app.theme;
    // (action key, i18n label key, shortcut). Leap-17 adds
    // selection actions only while a multi-selection exists,
    // so the menu never promises bulk actions on one tab.
    let mut items: Vec<(&str, &str, &str)> = vec![
        ("history", "history", "Ctrl+H"),
        ("bookmarks", "bookmarks", "Ctrl+D"),
        ("reading-list", "reading_list", "Ctrl+Shift+L"),
        ("save-reading", "save_for_later", ""),
        ("downloads", "downloads", "Ctrl+J"),
        ("find", "find", "Ctrl+F"),
        ("reader", "reader_view", ""),
        ("autofill", "autofill_profile", ""),
        ("print", "print_pdf", "Ctrl+P"),
        ("restore", "restore_tab", "Ctrl+Shift+T"),
        ("group-this-tab", "group_this_tab", ""),
        ("edit-group", "edit_tab_group", ""),
        ("group-by-site", "group_by_site", ""),
        ("close-others", "close_others", ""),
        ("clear", "clear_data", ""),
        ("site-permissions", "site_permissions", ""),
        ("settings", "settings", ""),
    ];
    if app.selection.len() > 1 {
        let at = items
            .iter()
            .position(|(key, _, _)| *key == "close-others")
            .unwrap_or(items.len());
        items.insert(at, ("group-selected", "group_selected", ""));
        items.insert(at + 1, ("tear-off", "move_to_new_window", "Ctrl+Shift+N"));
        items.insert(at + 2, ("close-selected", "close_selected", ""));
    } else if app.session.active().group_id.is_some() {
        let at = items
            .iter()
            .position(|(key, _, _)| *key == "close-others")
            .unwrap_or(items.len());
        items.insert(at, ("tear-off", "move_to_new_window", "Ctrl+Shift+N"));
    }
    let rtl = app.rtl();
    // Menu hangs from the trailing edge: right in LTR, left
    // in RTL (under the mirrored menu button).
    let rect = Rect::new(
        if rtl { 16.0 } else { w - 272.0 },
        tab_bar_h() + toolbar_h() - 4.0,
        256.0,
        items.len() as f32 * 36.0 + 16.0 + 46.0,
    );
    p.shadow(
        rect,
        12.0,
        Point::new(0.0, 4.0),
        16.0,
        Color::rgba(5, 10, 20, 80),
    );
    p.rounded_rect(rect, 12.0, t.dialog_surface());
    p.border(rect, 12.0, 1.0, t.border);
    for (i, (key, label, shortcut)) in items.iter().enumerate() {
        let row = Rect::new(
            rect.x() + 6.0,
            rect.y() + 8.0 + i as f32 * 36.0,
            rect.width() - 12.0,
            36.0,
        );
        if row.contains(app.hover) {
            p.rounded_rect(row, 8.0, t.surface_hover);
        }
        let c = Point::new(
            if rtl {
                row.right() - 20.0
            } else {
                row.x() + 20.0
            },
            row.center().y,
        );
        match *key {
            "history" => icon_clock(p, c, 8.0, t.text_muted),
            "bookmarks" => icon_star(p, c, 8.5, t.text_muted, false),
            "reading-list" | "save-reading" => icon_book(p, c, 8.0, t.text_muted),
            "downloads" => icon_download(p, c, 8.0, t.text_muted),
            "find" => icon_search(p, c, 8.0, t.text_muted),
            "reader" => icon_book(p, c, 8.0, t.text_muted),
            "autofill" | "site-permissions" => icon_shield(p, c, 8.0, t.text_muted),
            "restore" => icon_reload(p, c, 8.0, t.text_muted),
            "clear" => icon_shield(p, c, 8.0, t.text_muted),
            _ => icon_globe(p, c, 8.0, t.text_muted),
        }
        let menu_label = text.fit(&app.tr(label), 13.5, row.width() - 110.0);
        if rtl {
            text.draw_right(
                p,
                &menu_label,
                row.right() - 40.0,
                row.center().y + 4.5,
                13.5,
                t.text,
            );
        } else {
            text.draw(
                p,
                &menu_label,
                row.x() + 40.0,
                row.center().y + 4.5,
                13.5,
                t.text,
            );
        }
        if !shortcut.is_empty() {
            if rtl {
                text.draw(
                    p,
                    shortcut,
                    row.x() + 12.0,
                    row.center().y + 4.5,
                    11.5,
                    t.text_faint,
                );
            } else {
                text.draw_right(
                    p,
                    shortcut,
                    row.right() - 12.0,
                    row.center().y + 4.5,
                    11.5,
                    t.text_faint,
                );
            }
        }
        hit(app, row, Action::MenuItem(key));
    }
    // Zoom row: per-site memory, standard ladder.
    let zy = rect.y() + 8.0 + items.len() as f32 * 36.0 + 4.0;
    p.fill_rect(
        Rect::new(rect.x() + 12.0, zy - 2.0, rect.width() - 24.0, 1.0),
        t.border,
    );
    if rtl {
        text.draw_right(
            p,
            &app.tr("zoom"),
            rect.right() - 18.0,
            zy + 26.0,
            13.5,
            t.text,
        );
    } else {
        text.draw(p, &app.tr("zoom"), rect.x() + 18.0, zy + 26.0, 13.5, t.text);
    }
    // Zoom controls sit at the trailing side in both layouts.
    let (minus_x, label_cx, plus_x, reset_x) = if rtl {
        (
            rect.x() + 112.0,
            rect.x() + 88.0,
            rect.x() + 28.0,
            rect.x() + 66.0,
        )
    } else {
        (
            rect.right() - 148.0,
            rect.right() - 88.0,
            rect.right() - 64.0,
            rect.right() - 110.0,
        )
    };
    let minus = Rect::new(minus_x, zy + 4.0, 36.0, 32.0);
    button(app, text, p, minus, "-", false, Action::ZoomStep(-1));
    text.draw_center(
        p,
        &app.session.active().zoom_label(),
        label_cx,
        zy + 26.0,
        13.5,
        t.text,
    );
    let plus = Rect::new(plus_x, zy + 4.0, 36.0, 32.0);
    button(app, text, p, plus, "+", false, Action::ZoomStep(1));
    // Clicking the percentage resets to 100%.
    let reset = Rect::new(reset_x, zy + 4.0, 44.0, 32.0);
    hit(app, reset, Action::ZoomReset);
}

fn draw_autofill_panel(app: &mut App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    let t = app.theme;
    // Dim the page so the panel reads as a modal sheet; the card
    // itself is opaque in every theme, Glass included.
    p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::rgba(8, 14, 26, 110));
    // Leap-19: sheet hugs the trailing edge (left in RTL);
    // header/rows/chips mirror through the planner.
    let layout = autofill_layout(
        w,
        chrome_h() + 18.0,
        (h - chrome_h() - 64.0).min(584.0),
        app.rtl(),
    );
    let rect = rm(layout.panel);
    p.shadow(
        rect,
        16.0,
        Point::new(0.0, 6.0),
        22.0,
        Color::rgba(5, 10, 20, 110),
    );
    p.rounded_rect(rect, 16.0, t.dialog_surface());
    p.border(rect, 16.0, 1.0, t.border);
    // Navy identity band (suite chrome), clipped to the card top.
    p.push_clip(Rect::new(rect.x(), rect.y(), rect.width(), 84.0));
    p.rounded_rect(
        Rect::new(rect.x(), rect.y(), rect.width(), 100.0),
        16.0,
        NAVY,
    );
    p.pop_clip();
    p.fill_rect(
        Rect::new(rect.x(), rect.y() + 84.0, rect.width(), 3.0),
        CRAB,
    );
    draw_crab(p, layout.mark_cx, rect.y() + 40.0, 14.0, CRAB);
    draw_anchor(
        text,
        p,
        layout.title,
        &app.tr("autofill_profile"),
        rect.y() + 38.0,
        19.0,
        Color::rgb(0xe8, 0xef, 0xf7),
    );
    let preview = text.fit(&app.autofill.masked_preview(), 12.5, rect.width() - 96.0);
    draw_anchor(
        text,
        p,
        layout.preview,
        &preview,
        rect.y() + 60.0,
        12.5,
        Color::rgb(0xa8, 0xbd, 0xd6),
    );
    draw_anchor(
        text,
        p,
        layout.section,
        "FILLED ONLY WHEN YOU CONFIRM",
        rect.y() + 116.0,
        11.0,
        CRAB,
    );
    let a = &app.autofill;
    let rows: [(&str, &str); 6] = [
        (
            "Name",
            if a.full_name().is_empty() {
                "Not saved"
            } else {
                ""
            },
        ),
        ("Email", &a.email),
        ("Phone", &a.phone),
        ("Street", &a.street),
        ("City / postal", &a.city),
        ("Country", &a.country),
    ];
    let name = a.full_name();
    let city_postal = if a.city.is_empty() {
        String::new()
    } else {
        format!("{} {}", a.city, a.postal_code).trim().to_string()
    };
    let values: [&str; 6] = [
        &name,
        &a.email,
        &a.phone,
        &a.street,
        &city_postal,
        &a.country,
    ];
    for (i, (label, _)) in rows.iter().enumerate() {
        let row = Rect::new(
            rect.x() + 20.0,
            rect.y() + 128.0 + i as f32 * 44.0,
            rect.width() - 40.0,
            44.0,
        );
        if i % 2 == 0 {
            p.rounded_rect(row, 9.0, t.surface_hover);
        }
        // Status dot: green when a value is saved, faint otherwise.
        let saved = !values[i].trim().is_empty();
        let row_layout = autofill_row_layout(mr(row), app.rtl());
        p.circle(
            Point::new(row_layout.dot_cx, row.center().y),
            4.5,
            if saved { GREEN } else { t.text_faint },
        );
        draw_anchor(
            text,
            p,
            row_layout.label,
            label,
            row.center().y + 4.5,
            13.0,
            t.text_muted,
        );
        let shown = if saved { values[i] } else { "Not saved" };
        let shown = text.fit(shown, 13.5, 210.0);
        draw_anchor(
            text,
            p,
            row_layout.value,
            &shown,
            row.center().y + 4.5,
            13.5,
            if saved { t.text } else { t.text_faint },
        );
    }
    let never_y = rect.y() + 128.0 + 6.0 * 44.0 + 16.0;
    draw_anchor(
        text,
        p,
        layout.section,
        "NEVER STORED OR FILLED",
        never_y,
        11.0,
        CRAB,
    );
    let never = ["Passwords", "One-time codes", "Payment cards"];
    for (i, label) in never.iter().enumerate() {
        let chip = rm(mirror_flow(
            mr(rect),
            28.0 + i as f32 * 132.0,
            never_y + 12.0,
            124.0,
            34.0,
            app.rtl(),
        ));
        p.rounded_rect(chip, 17.0, t.control);
        p.border(chip, 17.0, 1.0, t.border);
        icon_shield(
            p,
            Point::new(leading_icon_cx(mr(chip), 18.0, app.rtl()), chip.center().y),
            7.0,
            CRAB,
        );
        let label = text.fit(label, 11.5, 88.0);
        draw_anchor(
            text,
            p,
            text_start(mr(chip), 30.0, app.rtl()),
            &label,
            chip.center().y + 4.0,
            11.5,
            t.text,
        );
    }
    let note_y = never_y + 64.0;
    draw_anchor(
        text,
        p,
        layout.section,
        "No credential vault yet, so Crabby cannot fill secrets.",
        note_y,
        12.5,
        t.text_muted,
    );
    draw_anchor(
        text,
        p,
        layout.section,
        "Nothing is filled on plaintext http pages or hidden fields.",
        note_y + 19.0,
        12.5,
        t.text_muted,
    );
    let done = rm(layout.done);
    button(
        app,
        text,
        p,
        done,
        &app.tr("done"),
        true,
        Action::AutofillClose,
    );
}

// ---------- form-control pickers (select / color / file) ----------

/// Open picker overlay for one form control. Models live in
/// `crabby_browser::pickers`; this is draw + hit-test + keys.
/// Opaque dialog surface in every theme, Glass included.
#[derive(Clone)]
enum Picker {
    Select {
        key: String,
        options: Vec<SelectOptionHit>,
        multiple: bool,
        highlight: usize,
        scroll: usize,
        anchor: Rect,
    },
    Color {
        key: String,
        current: String,
        hex: String,
    },
    File {
        key: String,
        accept: String,
        multiple: bool,
        dir: std::path::PathBuf,
        entries: Vec<PickerFileEntry>,
        highlight: usize,
        scroll: usize,
        chosen: Option<std::path::PathBuf>,
        purpose: FilePurpose,
    },
}

/// What confirming the file picker does with the chosen file:
/// stage it for a form submission, or import it into the
/// reading list (Leap-15 shell wiring for `import_html`).
#[derive(Clone, Copy, PartialEq, Eq)]
enum FilePurpose {
    FormUpload,
    ReadingImport,
}

const PICKER_ROW_H: f32 = 40.0;
const PICKER_VISIBLE: usize = 10;

impl App {
    fn open_select_picker(&mut self, control: &ControlHit, anchor: Rect) {
        let ControlKind::Select {
            options,
            selected,
            multiple,
        } = &control.kind
        else {
            return;
        };
        let disabled: Vec<bool> = options.iter().map(|o| o.disabled).collect();
        let highlight = if options.get(*selected).is_some_and(|o| !o.disabled) {
            *selected
        } else {
            first_enabled(&disabled).unwrap_or(0)
        };
        self.form_state.focused = Some(control.key.clone());
        self.picker = Some(Picker::Select {
            key: control.key.clone(),
            options: options.clone(),
            multiple: *multiple,
            highlight,
            scroll: dropdown_scroll(highlight, 0, PICKER_VISIBLE, options.len()),
            anchor,
        });
        self.status = if *multiple {
            "Choose options, then Done (Esc cancels)".into()
        } else {
            "Choose an option (arrow keys + Enter, Esc cancels)".into()
        };
    }

    fn open_color_picker(&mut self, control: &ControlHit) {
        let current = normalize_hex(&control.value).unwrap_or_else(|| "#000000".into());
        self.form_state.focused = Some(control.key.clone());
        self.picker = Some(Picker::Color {
            key: control.key.clone(),
            hex: current.clone(),
            current,
        });
        self.status = "Pick a color or type a hex value, then Apply".into();
    }

    fn open_file_picker(&mut self, control: &ControlHit) {
        let ControlKind::File { accept, multiple } = &control.kind else {
            return;
        };
        let dir = picker_start_dir();
        let entries = list_dir(&dir, accept);
        self.form_state.focused = Some(control.key.clone());
        self.picker = Some(Picker::File {
            key: control.key.clone(),
            accept: accept.clone(),
            multiple: *multiple,
            dir,
            entries,
            highlight: 0,
            scroll: 0,
            chosen: None,
            purpose: FilePurpose::FormUpload,
        });
        self.status =
            "Choose a file to upload (Esc cancels; nothing is sent until you submit)".into();
    }

    /// File picker for reading-list import: same dialog, HTML
    /// bookmark files only, confirm imports instead of staging
    /// an upload.
    fn open_reading_import_picker(&mut self) {
        let accept = ".html,.htm".to_string();
        let dir = picker_start_dir();
        let entries = list_dir(&dir, &accept);
        self.picker = Some(Picker::File {
            key: "reading-import".into(),
            accept,
            multiple: false,
            dir,
            entries,
            highlight: 0,
            scroll: 0,
            chosen: None,
            purpose: FilePurpose::ReadingImport,
        });
        self.status =
            "Choose a Netscape HTML file to import (Esc cancels; duplicates merge)".into();
    }

    /// Apply one select option (single: set + close; multiple:
    /// toggle and stay open). Disabled options never apply.
    fn picker_choose_option(&mut self, idx: usize) {
        let Some(Picker::Select {
            key,
            options,
            multiple,
            ..
        }) = &mut self.picker
        else {
            return;
        };
        let Some(option) = options.get_mut(idx) else {
            return;
        };
        if option.disabled {
            self.status = format!("{} is disabled", option.label);
            return;
        }
        let key = key.clone();
        if *multiple {
            option.selected = !option.selected;
            let chosen: Vec<String> = options
                .iter()
                .filter(|o| o.selected)
                .map(|o| o.value.clone())
                .collect();
            let labels: Vec<&str> = options
                .iter()
                .filter(|o| o.selected)
                .map(|o| o.label.as_str())
                .collect();
            self.form_state.set_value(&key, chosen.join("\n"));
            self.status = if labels.is_empty() {
                "Selected: (none)".into()
            } else {
                format!("Selected: {}", labels.join(", "))
            };
        } else {
            for o in options.iter_mut() {
                o.selected = false;
            }
            options[idx].selected = true;
            let (value, label) = (options[idx].value.clone(), options[idx].label.clone());
            self.form_state.set_value(&key, value);
            self.status = format!("Selected: {label}");
            self.picker = None;
        }
        self.dispatch_control_by_key(&key, "change");
    }

    fn picker_apply_color(&mut self, value: &str) {
        let Some(Picker::Color { key, .. }) = &self.picker else {
            return;
        };
        let Some(normalized) = normalize_hex(value) else {
            self.status = format!("{value} is not a hex color (try #f06423)");
            return;
        };
        let key = key.clone();
        self.form_state.set_value(&key, normalized.clone());
        self.status = format!("Color set to {normalized}");
        self.picker = None;
        self.dispatch_control_by_key(&key, "change");
    }

    fn picker_file_row(&mut self, idx: usize) {
        let Some(Picker::File {
            accept,
            dir,
            entries,
            highlight,
            scroll,
            chosen,
            purpose,
            ..
        }) = &mut self.picker
        else {
            return;
        };
        let Some(entry) = entries.get(idx).cloned() else {
            return;
        };
        *highlight = idx;
        if entry.is_dir {
            *dir = entry.path.clone();
            *entries = list_dir(dir, accept);
            *highlight = 0;
            *scroll = 0;
            *chosen = None;
            self.status = format!("Folder: {}", dir.display());
        } else {
            *chosen = Some(entry.path.clone());
            self.status = format!(
                "{} ({}) - {}",
                entry.name,
                human_bytes(entry.size),
                match purpose {
                    FilePurpose::FormUpload => "Choose sends it with the form",
                    FilePurpose::ReadingImport => "Choose imports it into the reading list",
                }
            );
        }
    }

    fn picker_file_up(&mut self) {
        let Some(Picker::File {
            accept,
            dir,
            entries,
            highlight,
            scroll,
            chosen,
            ..
        }) = &mut self.picker
        else {
            return;
        };
        if let Some(parent) = dir.parent().map(|p| p.to_path_buf()) {
            *dir = parent;
            *entries = list_dir(dir, accept);
            *highlight = 0;
            *scroll = 0;
            *chosen = None;
        }
    }

    /// Confirm the file picker: read the chosen file (capped)
    /// into memory for the next form submission. The page never
    /// sees a path, only the file name and bytes at submit.
    fn picker_file_confirm(&mut self) {
        let Some(Picker::File {
            key,
            chosen,
            purpose,
            ..
        }) = &self.picker
        else {
            return;
        };
        let Some(path) = chosen.clone() else {
            self.status = "Select a file first".into();
            return;
        };
        if *purpose == FilePurpose::ReadingImport {
            self.picker = None;
            self.import_reading_list(&path);
            return;
        }
        let key = key.clone();
        match std::fs::metadata(&path) {
            Ok(meta) if meta.len() > MAX_UPLOAD_BYTES => {
                self.status = format!(
                    "{} is {} - uploads are capped at {}",
                    path.file_name().unwrap_or_default().to_string_lossy(),
                    human_bytes(meta.len()),
                    human_bytes(MAX_UPLOAD_BYTES)
                );
            }
            Ok(_) => match std::fs::read(&path) {
                Ok(bytes) => {
                    let name = path
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    self.status = format!(
                        "{} ({}) ready to upload",
                        name,
                        human_bytes(bytes.len() as u64)
                    );
                    self.form_state.set_value(&key, name.clone());
                    self.file_choices.insert(key.clone(), (name, bytes));
                    self.picker = None;
                    self.dispatch_control_by_key(&key, "change");
                }
                Err(e) => self.status = format!("Could not read that file: {e}"),
            },
            Err(e) => self.status = format!("Could not read that file: {e}"),
        }
    }

    /// Keyboard for an open picker. True = consumed.
    fn picker_key(&mut self, key: Key) -> bool {
        if self.picker.is_none() {
            return false;
        }
        match key {
            Key::Escape => {
                self.picker = None;
                self.status = "Picker cancelled; nothing changed".into();
            }
            Key::Up | Key::Down => {
                let delta = if key == Key::Up { -1 } else { 1 };
                match &mut self.picker {
                    Some(Picker::Select {
                        options,
                        highlight,
                        scroll,
                        ..
                    }) => {
                        let disabled: Vec<bool> = options.iter().map(|o| o.disabled).collect();
                        if let Some(next) = next_enabled(&disabled, *highlight, delta) {
                            *highlight = next;
                            *scroll = dropdown_scroll(next, *scroll, PICKER_VISIBLE, options.len());
                        }
                    }
                    Some(Picker::File {
                        entries,
                        highlight,
                        scroll,
                        ..
                    }) => {
                        if !entries.is_empty() {
                            let next = (*highlight as isize + delta)
                                .rem_euclid(entries.len() as isize)
                                as usize;
                            *highlight = next;
                            *scroll = dropdown_scroll(next, *scroll, PICKER_VISIBLE, entries.len());
                        }
                    }
                    _ => {}
                }
            }
            Key::Enter => match &self.picker {
                Some(Picker::Select { highlight, .. }) => {
                    let idx = *highlight;
                    self.picker_choose_option(idx);
                }
                Some(Picker::Color { hex, .. }) => {
                    let hex = hex.clone();
                    self.picker_apply_color(&hex);
                }
                Some(Picker::File {
                    entries,
                    highlight,
                    chosen,
                    ..
                }) => {
                    if chosen.is_some() {
                        self.picker_file_confirm();
                    } else if entries.get(*highlight).is_some() {
                        let idx = *highlight;
                        self.picker_file_row(idx);
                    }
                }
                None => {}
            },
            Key::Backspace => match &mut self.picker {
                Some(Picker::Color { hex, .. }) => {
                    hex.pop();
                }
                Some(Picker::File { .. }) => self.picker_file_up(),
                _ => {}
            },
            _ => return false,
        }
        true
    }
}

fn picker_panel(app: &App, p: &mut Painter, rect: Rect) {
    let t = app.theme;
    p.shadow(
        rect,
        16.0,
        Point::new(0.0, 6.0),
        22.0,
        Color::rgba(5, 10, 20, 110),
    );
    p.rounded_rect(rect, 16.0, t.dialog_surface());
    p.border(rect, 16.0, 1.0, t.border);
}

fn draw_picker(app: &mut App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    let t = app.theme;
    // Clone the picker state so hit registration can borrow
    // `app` mutably while drawing.
    let picker = app.picker.clone();
    match &picker {
        None => {}
        Some(Picker::Select {
            options,
            multiple,
            highlight,
            scroll,
            anchor,
            ..
        }) => {
            let (options, multiple, highlight, scroll, anchor) =
                (options.clone(), *multiple, *highlight, *scroll, *anchor);
            p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::rgba(8, 14, 26, 90));
            let visible = options.len().min(PICKER_VISIBLE).max(1);
            let panel_w = anchor.width().clamp(300.0, 520.0).min(w - 32.0);
            let footer = if multiple { 60.0 } else { 12.0 };
            let panel_h = 52.0 + visible as f32 * PICKER_ROW_H + footer;
            let x = anchor.x().clamp(16.0, (w - panel_w - 16.0).max(16.0));
            let mut y = anchor.bottom() + 6.0;
            if y + panel_h > h - 16.0 {
                y = (anchor.y() - panel_h - 6.0).max(16.0);
            }
            let rect = Rect::new(x, y, panel_w, panel_h);
            picker_panel(app, p, rect);
            text.draw(
                p,
                if multiple {
                    "Choose options"
                } else {
                    "Choose an option"
                },
                rect.x() + 20.0,
                rect.y() + 34.0,
                15.0,
                t.text,
            );
            if options.len() > PICKER_VISIBLE {
                let note = format!("{} options - arrow keys scroll", options.len());
                text.draw_right(
                    p,
                    &note,
                    rect.right() - 20.0,
                    rect.y() + 34.0,
                    12.0,
                    t.text_muted,
                );
            }
            if options.is_empty() {
                text.draw(
                    p,
                    "No options",
                    rect.x() + 20.0,
                    rect.y() + 78.0,
                    13.5,
                    t.text_muted,
                );
            }
            for (row, idx) in (scroll..(scroll + visible).min(options.len())).enumerate() {
                let option = &options[idx];
                let r = Rect::new(
                    rect.x() + 10.0,
                    rect.y() + 46.0 + row as f32 * PICKER_ROW_H,
                    rect.width() - 20.0,
                    PICKER_ROW_H - 4.0,
                );
                if idx == highlight && !option.disabled {
                    p.rounded_rect(r, 9.0, t.surface_hover);
                    p.border(r, 9.0, 1.0, t.accent.with_alpha(160));
                } else if r.contains(app.hover) && !option.disabled {
                    p.rounded_rect(r, 9.0, t.surface_hover);
                }
                // Check mark for selected options (drawn lines).
                if option.selected {
                    let c = Point::new(r.x() + 20.0, r.center().y);
                    p.line(
                        Point::new(c.x - 6.0, c.y),
                        Point::new(c.x - 2.0, c.y + 5.0),
                        2.4,
                        CRAB,
                    );
                    p.line(
                        Point::new(c.x - 2.0, c.y + 5.0),
                        Point::new(c.x + 7.0, c.y - 6.0),
                        2.4,
                        CRAB,
                    );
                }
                let ink = if option.disabled {
                    t.text_faint
                } else {
                    t.text
                };
                let label = text.fit(&option.label, 14.0, r.width() - 96.0);
                text.draw(p, &label, r.x() + 40.0, r.center().y + 5.0, 14.0, ink);
                if option.disabled {
                    text.draw_right(
                        p,
                        "disabled",
                        r.right() - 14.0,
                        r.center().y + 4.0,
                        11.5,
                        t.text_faint,
                    );
                }
                hit(app, r, Action::PickerOption(idx));
            }
            if multiple {
                let done = trailing_rect(rect, 20.0, rect.bottom() - 52.0, 112.0, 38.0, app.rtl());
                button(
                    app,
                    text,
                    p,
                    done,
                    &app.tr("done"),
                    true,
                    Action::PickerCancel,
                );
            }
        }
        Some(Picker::Color { current, hex, .. }) => {
            let (current, hex) = (current.clone(), hex.clone());
            p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::rgba(8, 14, 26, 110));
            let rect = Rect::new((w - 520.0) / 2.0, (h - 500.0) / 2.0, 520.0, 500.0);
            picker_panel(app, p, rect);
            text.draw(
                p,
                "Pick a color",
                rect.x() + 28.0,
                rect.y() + 42.0,
                19.0,
                t.text,
            );
            text.draw(
                p,
                "Swatches or a hex value. The form receives #rrggbb.",
                rect.x() + 28.0,
                rect.y() + 66.0,
                12.5,
                t.text_muted,
            );
            // Current vs typed preview.
            for (i, (label, value)) in [("Current", &current), ("New", &hex)].iter().enumerate() {
                let x = rect.x() + 28.0 + i as f32 * 150.0;
                let sw = Rect::new(x, rect.y() + 84.0, 56.0, 40.0);
                let fill = normalize_hex(value)
                    .and_then(|v| CssColor::parse(&v))
                    .map(css_color)
                    .unwrap_or(t.control);
                p.rounded_rect(sw, 9.0, fill);
                p.border(sw, 9.0, 1.0, t.border);
                text.draw(p, label, x + 66.0, rect.y() + 102.0, 12.5, t.text_muted);
                text.draw(p, value, x + 66.0, rect.y() + 120.0, 13.5, t.text);
            }
            // Palette grid, 8 columns of padded swatches.
            let grid_x = rect.x() + 28.0;
            let grid_y = rect.y() + 146.0;
            let cell = 54.0;
            for (i, color) in COLOR_PALETTE.iter().enumerate() {
                let (col, row) = (i % 8, i / 8);
                let r = Rect::new(
                    grid_x + col as f32 * cell,
                    grid_y + row as f32 * cell,
                    cell - 8.0,
                    cell - 8.0,
                );
                let fill = CssColor::parse(color)
                    .map(css_color)
                    .unwrap_or(Color::BLACK);
                p.rounded_rect(r, 10.0, fill);
                let chosen = normalize_hex(&hex).as_deref() == Some(*color);
                p.border(
                    r,
                    10.0,
                    if chosen { 2.5 } else { 1.0 },
                    if chosen { CRAB } else { t.border },
                );
                hit(app, r, Action::PickerColor(color.to_string()));
            }
            // Hex entry.
            let field = Rect::new(rect.x() + 28.0, rect.bottom() - 118.0, 240.0, 42.0);
            p.rounded_rect(field, 10.0, card_fill(app));
            p.border(field, 10.0, 1.5, t.accent.with_alpha(170));
            text.draw(
                p,
                &hex,
                field.x() + 14.0,
                field.center().y + 5.0,
                15.0,
                t.text,
            );
            let caret_x = field.x() + 16.0 + text.width(&hex, 15.0);
            p.fill_rect(Rect::new(caret_x, field.y() + 9.0, 1.6, 24.0), CRAB);
            text.draw(
                p,
                "Hex (#rgb / #rrggbb), Enter applies",
                field.right() + 16.0,
                field.center().y + 4.0,
                12.0,
                t.text_muted,
            );
            let cancel = rm(dialog_buttons(mr(rect), app.rtl()).secondary);
            button(app, text, p, cancel, "Cancel", false, Action::PickerCancel);
            let apply = rm(dialog_buttons(mr(rect), app.rtl()).primary);
            button(app, text, p, apply, "Apply", true, Action::PickerConfirm);
        }
        Some(Picker::File {
            accept,
            multiple,
            dir,
            entries,
            highlight,
            scroll,
            chosen,
            purpose,
            ..
        }) => {
            let (accept, multiple, dir, entries, highlight, scroll, chosen, purpose) = (
                accept.clone(),
                *multiple,
                dir.clone(),
                entries.clone(),
                *highlight,
                *scroll,
                chosen.clone(),
                *purpose,
            );
            p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::rgba(8, 14, 26, 110));
            let rows = entries.len().clamp(3, PICKER_VISIBLE) as f32;
            let panel_h = 134.0 + rows * PICKER_ROW_H + 84.0;
            let rect = Rect::new((w - 680.0) / 2.0, (h - panel_h) / 2.0, 680.0, panel_h);
            picker_panel(app, p, rect);
            text.draw(
                p,
                match purpose {
                    FilePurpose::FormUpload => "Choose a file",
                    FilePurpose::ReadingImport => "Import reading list",
                },
                rect.x() + 28.0,
                rect.y() + 42.0,
                19.0,
                t.text,
            );
            let sub = if purpose == FilePurpose::ReadingImport {
                "Netscape HTML bookmark file - duplicates merge, read state is kept".to_string()
            } else if accept.is_empty() {
                format!(
                    "Uploads up to {}. Hidden files are not shown.",
                    human_bytes(MAX_UPLOAD_BYTES)
                )
            } else {
                format!(
                    "Accepts: {accept} - uploads up to {}",
                    human_bytes(MAX_UPLOAD_BYTES)
                )
            };
            text.draw(
                p,
                &text.fit(&sub, 12.5, rect.width() - 56.0),
                rect.x() + 28.0,
                rect.y() + 66.0,
                12.5,
                t.text_muted,
            );
            if multiple {
                text.draw_right(
                    p,
                    "One file per pick in this slice",
                    rect.right() - 28.0,
                    rect.y() + 42.0,
                    12.0,
                    t.text_muted,
                );
            }
            // Path bar + Up.
            let up = Rect::new(rect.x() + 28.0, rect.y() + 82.0, 76.0, 38.0);
            button(app, text, p, up, "Up", false, Action::PickerUp);
            let path_rect = Rect::new(
                rect.x() + 116.0,
                rect.y() + 82.0,
                rect.width() - 144.0,
                38.0,
            );
            p.rounded_rect(path_rect, 10.0, card_fill(app));
            p.border(path_rect, 10.0, 1.0, t.border);
            let shown = text.fit(&dir.display().to_string(), 13.0, path_rect.width() - 28.0);
            text.draw(
                p,
                &shown,
                path_rect.x() + 14.0,
                path_rect.center().y + 4.0,
                13.0,
                t.text,
            );
            // Entries.
            let list_y = rect.y() + 134.0;
            if entries.is_empty() {
                text.draw(
                    p,
                    "Nothing to choose here (empty folder, or no file matches the accept filter).",
                    rect.x() + 28.0,
                    list_y + 28.0,
                    13.5,
                    t.text_muted,
                );
            }
            for (row, idx) in (scroll..(scroll + PICKER_VISIBLE).min(entries.len())).enumerate() {
                let entry = &entries[idx];
                let r = Rect::new(
                    rect.x() + 18.0,
                    list_y + row as f32 * PICKER_ROW_H,
                    rect.width() - 36.0,
                    PICKER_ROW_H - 4.0,
                );
                let is_chosen = chosen.as_deref() == Some(entry.path.as_path());
                if idx == highlight || is_chosen {
                    p.rounded_rect(r, 9.0, t.surface_hover);
                    p.border(
                        r,
                        9.0,
                        1.0,
                        t.accent.with_alpha(if is_chosen { 220 } else { 130 }),
                    );
                } else if r.contains(app.hover) {
                    p.rounded_rect(r, 9.0, t.surface_hover);
                }
                // Folder / file glyph, drawn geometry.
                let gx = r.x() + 14.0;
                let gy = r.center().y - 9.0;
                if entry.is_dir {
                    p.rounded_rect(
                        Rect::new(gx, gy + 3.0, 24.0, 16.0),
                        3.0,
                        Color::rgb(0xf2, 0xb7, 0x05),
                    );
                    p.fill_rect(Rect::new(gx, gy, 11.0, 6.0), Color::rgb(0xf2, 0xb7, 0x05));
                } else {
                    p.rounded_rect(Rect::new(gx + 3.0, gy, 18.0, 22.0), 3.0, card_fill(app));
                    p.border(Rect::new(gx + 3.0, gy, 18.0, 22.0), 3.0, 1.0, t.border);
                    p.fill_rect(Rect::new(gx + 7.0, gy + 7.0, 10.0, 2.0), t.text_faint);
                    p.fill_rect(Rect::new(gx + 7.0, gy + 12.0, 10.0, 2.0), t.text_faint);
                }
                let name = text.fit(&entry.name, 14.0, r.width() - 180.0);
                text.draw(p, &name, r.x() + 52.0, r.center().y + 5.0, 14.0, t.text);
                let meta = if entry.is_dir {
                    "Folder".to_string()
                } else {
                    human_bytes(entry.size)
                };
                text.draw_right(
                    p,
                    &meta,
                    r.right() - 16.0,
                    r.center().y + 4.0,
                    12.0,
                    t.text_muted,
                );
                hit(app, r, Action::PickerFileRow(idx));
            }
            if entries.len() > PICKER_VISIBLE {
                let note = format!("{} items - arrow keys scroll", entries.len());
                text.draw(
                    p,
                    &note,
                    rect.x() + 28.0,
                    rect.bottom() - 78.0,
                    12.0,
                    t.text_muted,
                );
            }
            let cancel = rm(dialog_buttons(mr(rect), app.rtl()).secondary);
            button(app, text, p, cancel, "Cancel", false, Action::PickerCancel);
            let choose = rm(dialog_buttons(mr(rect), app.rtl()).primary);
            let choose_label = match purpose {
                FilePurpose::FormUpload => "Choose".to_string(),
                FilePurpose::ReadingImport => app.tr("import"),
            };
            button(
                app,
                text,
                p,
                choose,
                &choose_label,
                true,
                Action::PickerConfirm,
            );
        }
    }
}

/// Tail of `value` that fits `max_w`, for editor fields: typing
/// appends at the end, so the end (and the caret after it) is
/// what must stay visible. A leading ellipsis marks truncation.
fn fit_tail(text: &Text, value: &str, size: f32, max_w: f32) -> String {
    if text.width(value, size) <= max_w {
        return value.to_string();
    }
    let mut tail = String::new();
    let mut width = text.width("\u{2026}", size);
    for c in value.chars().rev() {
        let cw = text.width(&c.to_string(), size);
        if width + cw > max_w {
            break;
        }
        width += cw;
        tail.push(c);
    }
    let tail: String = tail.chars().rev().collect();
    format!("\u{2026}{tail}")
}

/// Modal chrome editor (Leap-15): reading item title/tags/note
/// or tab-group name/color, over the `ChromeEditor` state
/// machine in `editor.rs`. Opaque dialog surface in every
/// theme, Glass included, like the other dialogs.
fn draw_editor(app: &mut App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    let t = app.theme;
    let Some(editor) = app.editor.clone() else {
        return;
    };
    p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::rgba(8, 14, 26, 130));
    let panel_w = 580.0f32.min((w - 32.0).max(320.0));
    let color_row_h = if editor.color.is_some() { 78.0 } else { 0.0 };
    let panel_h = 92.0 + editor.fields.len() as f32 * 76.0 + color_row_h + 30.0 + 68.0;
    let rect = Rect::new(
        (w - panel_w) / 2.0,
        ((h - panel_h) / 2.0).max(16.0),
        panel_w,
        panel_h,
    );
    picker_panel(app, p, rect);
    if editor.is_group() {
        // Group color dot beside the heading, live as swatches
        // are picked.
        if let Some(color) = editor.color {
            let (r, g, b) = color.rgb();
            p.circle(
                Point::new(leading_icon_cx(mr(rect), 40.0, app.rtl()), rect.y() + 38.0),
                11.0,
                Color::rgb(r, g, b),
            );
        }
    } else {
        icon_book(
            p,
            Point::new(leading_icon_cx(mr(rect), 40.0, app.rtl()), rect.y() + 38.0),
            12.0,
            CRAB,
        );
    }
    let heading = if editor.is_group() {
        app.tr("edit_tab_group")
    } else {
        app.tr("edit_reading_item")
    };
    draw_anchor(
        text,
        p,
        text_start(mr(rect), 64.0, app.rtl()),
        &heading,
        rect.y() + 44.0,
        19.0,
        t.text,
    );
    let subtitle = text.fit(&editor.subtitle, 12.5, rect.width() - 92.0);
    draw_anchor(
        text,
        p,
        text_start(mr(rect), 64.0, app.rtl()),
        &subtitle,
        rect.y() + 66.0,
        12.5,
        t.text_muted,
    );
    let mut y = rect.y() + 92.0;
    for (index, field) in editor.fields.iter().enumerate() {
        draw_anchor(
            text,
            p,
            text_start(mr(rect), 28.0, app.rtl()),
            &app.tr(field.key),
            y + 14.0,
            12.5,
            t.text_muted,
        );
        let input = Rect::new(rect.x() + 28.0, y + 20.0, rect.width() - 56.0, 42.0);
        p.rounded_rect(input, 10.0, card_fill(app));
        let focused = index == editor.focus;
        p.border(
            input,
            10.0,
            if focused { 2.0 } else { 1.0 },
            if focused { CRAB } else { t.border },
        );
        let shown = fit_tail(text, &field.value, 14.5, input.width() - 36.0);
        draw_anchor(
            text,
            p,
            text_start(mr(input), 14.0, app.rtl()),
            &shown,
            input.center().y + 5.0,
            14.5,
            t.text,
        );
        if focused {
            let caret_x = if app.rtl() {
                (input.right() - 16.0 - text.width(&shown, 14.5)).max(input.x() + 8.0)
            } else {
                (input.x() + 16.0 + text.width(&shown, 14.5)).min(input.right() - 8.0)
            };
            p.fill_rect(Rect::new(caret_x, input.y() + 9.0, 1.6, 24.0), CRAB);
        }
        hit(app, input, Action::EditorField(index));
        y += 76.0;
    }
    if let Some(selected) = editor.color {
        draw_anchor(
            text,
            p,
            text_start(mr(rect), 28.0, app.rtl()),
            &app.tr("group_color"),
            y + 14.0,
            12.5,
            t.text_muted,
        );
        let mut x = 28.0f32;
        for color in GroupColor::ALL {
            let swatch = rm(mirror_flow(mr(rect), x, y + 22.0, 40.0, 40.0, app.rtl()));
            let (r, g, b) = color.rgb();
            p.rounded_rect(swatch, 10.0, Color::rgb(r, g, b));
            if color == selected {
                p.border(swatch, 10.0, 2.5, t.text);
                // Check mark, drawn geometry, on the selection.
                let c = swatch.center();
                p.line(
                    Point::new(c.x - 7.0, c.y),
                    Point::new(c.x - 2.0, c.y + 5.0),
                    2.4,
                    Color::WHITE,
                );
                p.line(
                    Point::new(c.x - 2.0, c.y + 5.0),
                    Point::new(c.x + 8.0, c.y - 6.0),
                    2.4,
                    Color::WHITE,
                );
            } else if swatch.contains(app.hover) {
                p.border(swatch, 10.0, 1.5, t.text_muted);
            }
            hit(app, swatch, Action::EditorColor(color));
            x += 52.0;
        }
        // Selected color name beside the swatches.
        draw_anchor(
            text,
            p,
            text_start(mr(rect), x + 6.0, app.rtl()),
            selected.name(),
            y + 47.0,
            13.0,
            t.text_muted,
        );
        y += color_row_h;
    }
    // Error (validation) or the keyboard hint.
    match &editor.error {
        Some(error) => {
            let shown = text.fit(error, 12.5, rect.width() - 56.0);
            draw_anchor(
                text,
                p,
                text_start(mr(rect), 28.0, app.rtl()),
                &shown,
                y + 18.0,
                12.5,
                CRAB,
            );
        }
        None => {
            draw_anchor(
                text,
                p,
                text_start(mr(rect), 28.0, app.rtl()),
                &app.tr("editor_hint"),
                y + 18.0,
                12.5,
                t.text_faint,
            );
        }
    }
    let cancel = rm(dialog_buttons(mr(rect), app.rtl()).secondary);
    button(
        app,
        text,
        p,
        cancel,
        &app.tr("cancel"),
        false,
        Action::EditorCancel,
    );
    let save = rm(dialog_buttons(mr(rect), app.rtl()).primary);
    button(
        app,
        text,
        p,
        save,
        &app.tr("save"),
        true,
        Action::EditorSave,
    );
}

fn draw_clear_dialog(app: &mut App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    let t = app.theme;
    let sel = app.clear_dialog.unwrap_or_default();
    p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::rgba(8, 14, 26, 130));
    let rect = Rect::new((w - 480.0) / 2.0, (h - 508.0) / 2.0, 480.0, 508.0);
    p.shadow(
        rect,
        16.0,
        Point::new(0.0, 6.0),
        22.0,
        Color::rgba(5, 10, 20, 110),
    );
    // Opaque dialog surface in every theme, Glass included.
    p.rounded_rect(rect, 16.0, t.dialog_surface());
    p.border(rect, 16.0, 1.0, t.border);
    icon_shield(
        p,
        Point::new(leading_icon_cx(mr(rect), 34.0, app.rtl()), rect.y() + 38.0),
        12.0,
        CRAB,
    );
    draw_anchor(
        text,
        p,
        text_start(mr(rect), 56.0, app.rtl()),
        &app.tr("clear_data"),
        rect.y() + 44.0,
        19.0,
        t.text,
    );
    draw_anchor(
        text,
        p,
        text_start(mr(rect), 56.0, app.rtl()),
        "Bookmarks and the reading list are never cleared here.",
        rect.y() + 66.0,
        13.0,
        t.text_muted,
    );
    let rows: [(&str, String, bool, &'static str); 6] = [
        (
            "History",
            format!("{} entries on this device", app.history.len()),
            sel.history,
            "history",
        ),
        (
            "Downloads list",
            format!("{} entries (files are kept)", app.downloads.len()),
            sel.downloads,
            "downloads",
        ),
        (
            "Cookies",
            format!("{} cookies in the jar", app.stores.cookie_count),
            sel.cookies,
            "cookies",
        ),
        (
            "Cached files",
            format!("{} in the HTTP cache", human_bytes(app.stores.cache_bytes)),
            sel.cache,
            "cache",
        ),
        (
            "Site storage",
            format!(
                "{} entries from {} site(s) (localStorage)",
                app.stores.storage_entries, app.stores.storage_origins
            ),
            sel.storage,
            "storage",
        ),
        (
            "Service workers",
            format!(
                "{} registration(s), {} cached response(s)",
                app.stores.service_worker_registrations, app.stores.cache_storage_entries
            ),
            sel.service_workers,
            "service_workers",
        ),
    ];
    for (i, (label, sub, on, name)) in rows.iter().enumerate() {
        let row = Rect::new(
            rect.x() + 28.0,
            rect.y() + 92.0 + i as f32 * 54.0,
            rect.width() - 56.0,
            54.0,
        );
        if row.contains(app.hover) {
            p.rounded_rect(row, 10.0, t.surface_hover);
        }
        // Checkbox at the leading edge.
        let box_rect = leading_rect(row, 4.0, row.center().y - 11.0, 22.0, 22.0, app.rtl());
        p.rounded_rect(box_rect, 6.0, if *on { CRAB } else { t.control });
        p.border(box_rect, 6.0, 1.0, t.border);
        if *on {
            p.line(
                Point::new(box_rect.x() + 5.0, box_rect.center().y),
                Point::new(box_rect.x() + 9.0, box_rect.center().y + 5.0),
                2.2,
                Color::WHITE,
            );
            p.line(
                Point::new(box_rect.x() + 9.0, box_rect.center().y + 5.0),
                Point::new(box_rect.right() - 5.0, box_rect.y() + 5.0),
                2.2,
                Color::WHITE,
            );
        }
        draw_anchor(
            text,
            p,
            text_start(mr(row), 42.0, app.rtl()),
            label,
            row.center().y - 2.0,
            14.5,
            t.text,
        );
        draw_anchor(
            text,
            p,
            text_start(mr(row), 42.0, app.rtl()),
            sub,
            row.center().y + 16.0,
            12.0,
            t.text_muted,
        );
        hit(app, row, Action::ClearToggle(name));
    }
    let cancel = rm(dialog_buttons(mr(rect), app.rtl()).secondary);
    button(
        app,
        text,
        p,
        cancel,
        &app.tr("cancel"),
        false,
        Action::ClearCancel,
    );
    let confirm = rm(dialog_buttons(mr(rect), app.rtl()).primary);
    button(
        app,
        text,
        p,
        confirm,
        &app.tr("clear_now"),
        true,
        Action::ClearConfirm,
    );
}

// ---------- entry ----------
struct Args {
    theme: Option<ThemeKind>,
    lang: Option<String>,
    render: Option<String>,
    page: Option<String>,
    width: Option<u32>,
    height: Option<u32>,
    demo: bool,
    once: bool,
    tearoff: Option<String>,
    help: bool,
    version: bool,
    url: Option<String>,
}

const HELP: &str = "Crabby Browser - browser on the Crabby UI engine (minimal HTML/CSS engine slice + JS subset)\n\
Usage: crabby-browser [--theme light|dark|glass] [--lang TAG] [URL]\n\
       crabby-browser --version | -V\n\
       crabby-browser --render out.png [--theme T] [--page start|history|bookmarks|reading|downloads|settings|web|engine|js|js2|layout|posfloat|cssmedia|mediaqueries|cssvars|csscalc|csscolors|overflow|rootoverflow|radius|contain|fetch|promise|mapset|about|menu|find|clear|reader|autofill|print|historysearch|omnibox|tabgroups|permissions|picker-select|picker-color|picker-file|dialog|cssgen|cssanim|webanim|a11y-focus|i18n|reading-edit|group-edit|tabdrag|tabgroups-narrow|rtl|reading-meta|sw|tabselect|groupdrag|tearoff|reading-snapshot|rtl-internal|rtl-find|rtl-dialog|rtl-start|rtl-about|rtl-print|rtl-autofill|favicon|download-retry] [--width PX] [--height PX]\n\
       crabby-browser --once\n\
Keys: Ctrl+T new tab, Ctrl+W close, Ctrl+L address, Ctrl+F find, Ctrl+D bookmark,\n\
      Ctrl+H history, Ctrl+J downloads, Ctrl+Tab cycle, Ctrl+Shift+T restore,\n\
      Ctrl+Shift+L reading list, Ctrl+Shift+Left/Right move tab/selection,\n\
      Ctrl+click select tabs, Shift+click range, drag below strip = new window,\n\
      Alt+Left/Right back/forward, Ctrl +/-/0 zoom (per-site), Ctrl+P print/PDF, F5 reload.\n";

fn parse_theme(s: &str) -> Option<ThemeKind> {
    match s.to_ascii_lowercase().as_str() {
        "light" => Some(ThemeKind::Light),
        "dark" => Some(ThemeKind::Dark),
        "glass" => Some(ThemeKind::Glass),
        _ => None,
    }
}

fn parse_args() -> Args {
    let mut args = Args {
        theme: None,
        lang: None,
        render: None,
        page: None,
        width: None,
        height: None,
        demo: false,
        once: false,
        tearoff: None,
        help: false,
        version: false,
        url: None,
    };
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--help" | "-h" => args.help = true,
            "--version" | "-V" => args.version = true,
            "--lang" => args.lang = it.next(),
            "--once" => args.once = true,
            "--tearoff" => args.tearoff = it.next(),
            "--demo" => args.demo = true,
            "--theme" => args.theme = it.next().and_then(|v| parse_theme(&v)),
            "--render" => args.render = it.next(),
            "--page" => args.page = it.next(),
            "--width" => args.width = it.next().and_then(|v| v.parse().ok()),
            "--height" => args.height = it.next().and_then(|v| v.parse().ok()),
            other if other.starts_with("--theme=") => {
                args.theme = parse_theme(&other["--theme=".len()..])
            }
            other if other.starts_with("--render=") => {
                args.render = Some(other["--render=".len()..].to_string())
            }
            other if other.starts_with("--tearoff=") => {
                args.tearoff = Some(other["--tearoff=".len()..].to_string())
            }
            other if other.starts_with("--page=") => {
                args.page = Some(other["--page=".len()..].to_string())
            }
            other if other.starts_with("--width=") => {
                args.width = other["--width=".len()..].parse().ok()
            }
            other if other.starts_with("--height=") => {
                args.height = other["--height=".len()..].parse().ok()
            }
            other if !other.starts_with('-') => args.url = Some(other.to_string()),
            _ => {}
        }
    }
    args
}

fn apply_page(app: &mut App, page: &str) {
    match page {
        "history" => app.navigate_input(InternalPage::History.url()),
        "bookmarks" => app.navigate_input(InternalPage::Bookmarks.url()),
        "reading" => app.navigate_input(InternalPage::ReadingList.url()),
        "downloads" => app.navigate_input(InternalPage::Downloads.url()),
        "settings" => app.navigate_input(InternalPage::Settings.url()),
        "about" => app.navigate_input(InternalPage::About.url()),
        "web" | "engine" => app.load_demo_page(),
        "js" => app.load_js_demo_page(),
        "js2" => app.load_js2_demo_page(),
        "layout" => app.load_layout_demo_page(),
        "posfloat" => app.load_posfloat_demo_page(),
        "cssmedia" => app.load_cssmedia_demo_page(),
        "overflow" => app.load_overflow_demo_page(),
        "rootoverflow" => app.load_root_overflow_demo_page(),
        "radius" => app.load_radius_demo_page(),
        "contain" => app.load_contain_demo_page(),
        "fetch" => app.load_fetch_demo_page(),
        "promise" => app.load_promise_demo_page(),
        "mapset" => app.load_map_set_demo_page(),
        "sw" => app.load_sw_demo_page(),
        "mediaqueries" => app.load_media_queries_demo_page(),
        "cssgen" => app.load_css_generated_demo_page(),
        "cssanim" => app.load_css_anim_demo_page(),
        "webanim" => app.load_web_anim_demo_page(),
        "a11y-focus" => {
            app.navigate_input(InternalPage::Start.url());
            app.a11y_focus_pending = true;
            app.status = "Keyboard focus: Tab / Shift+Tab moves, Enter or Space activates".into();
        }
        "i18n" => {
            app.set_language("es");
            app.navigate_input(InternalPage::Settings.url());
        }
        "cssvars" => app.load_css_variables_demo_page(),
        "csscalc" => app.load_css_calc_demo_page(),
        "csscolors" => app.load_css_colors_demo_page(),
        "menu" => app.menu_open = true,
        "find" => {
            app.find_open = true;
            let text = app.page_text();
            app.find.search(&text, "crab");
        }
        "clear" => {
            app.navigate_input(InternalPage::Settings.url());
            app.clear_dialog = Some(ClearSelection::default());
        }
        "dialog" => {
            app.load_js_demo_page();
            app.script_dialogs
                .push_back("Your changes were saved by the page script.".into());
            app.script_dialogs.push_back("Second queued dialog.".into());
        }
        "reader" => {
            app.load_demo_page();
            app.reader_open = true;
        }
        "autofill" => {
            app.load_demo_page();
            app.autofill_open = true;
        }
        "print" => {
            app.load_demo_page();
            app.print_open = true;
        }
        "picker-select" | "picker-color" | "picker-file" => {
            app.load_fixture_page(PICKER_DEMO_HTML, PICKER_DEMO_URL);
            // Open the picker exactly as apply_control would,
            // anchored where the control sits on the page.
            let anchor = Rect::new(40.0, 366.0, 320.0, 38.0);
            match page {
                "picker-select" => {
                    let control = ControlHit {
                        x: anchor.x(),
                        y: anchor.y(),
                        w: anchor.width(),
                        h: anchor.height(),
                        key: "demo-destination".into(),
                        name: "destination".into(),
                        kind: ControlKind::Select {
                            options: vec![
                                SelectOptionHit {
                                    value: "north".into(),
                                    label: "North pools".into(),
                                    disabled: false,
                                    selected: false,
                                },
                                SelectOptionHit {
                                    value: "south".into(),
                                    label: "South pools".into(),
                                    disabled: false,
                                    selected: true,
                                },
                                SelectOptionHit {
                                    value: "deep".into(),
                                    label: "Deep reef (sold out)".into(),
                                    disabled: true,
                                    selected: false,
                                },
                                SelectOptionHit {
                                    value: "night".into(),
                                    label: "Night walk".into(),
                                    disabled: false,
                                    selected: false,
                                },
                                SelectOptionHit {
                                    value: "dawn".into(),
                                    label: "Dawn walk".into(),
                                    disabled: false,
                                    selected: false,
                                },
                            ],
                            selected: 1,
                            multiple: false,
                        },
                        value: "south".into(),
                        checked: false,
                        disabled: false,
                        readonly: false,
                        maxlength: None,
                        form: None,
                        path: Vec::new(),
                        z: 0,
                    };
                    app.open_select_picker(&control, anchor);
                }
                "picker-color" => {
                    let control = ControlHit {
                        x: anchor.x(),
                        y: anchor.y(),
                        w: 64.0,
                        h: 34.0,
                        key: "demo-color".into(),
                        name: "tour_color".into(),
                        kind: ControlKind::Color,
                        value: "#f06423".into(),
                        checked: false,
                        disabled: false,
                        readonly: false,
                        maxlength: None,
                        form: None,
                        path: Vec::new(),
                        z: 0,
                    };
                    app.open_color_picker(&control);
                }
                _ => {
                    let control = ControlHit {
                        x: anchor.x(),
                        y: anchor.y(),
                        w: 280.0,
                        h: 36.0,
                        key: "demo-waiver".into(),
                        name: "waiver".into(),
                        kind: ControlKind::File {
                            accept: ".pdf,image/*".into(),
                            multiple: false,
                        },
                        value: String::new(),
                        checked: false,
                        disabled: false,
                        readonly: false,
                        maxlength: None,
                        form: None,
                        path: Vec::new(),
                        z: 0,
                    };
                    app.open_file_picker(&control);
                    // Deterministic listing for screenshot QA:
                    // seed entries instead of the real Downloads.
                    if let Some(Picker::File { dir, entries, .. }) = &mut app.picker {
                        *dir = std::path::PathBuf::from("/home/you/Downloads");
                        *entries = vec![
                            PickerFileEntry {
                                name: "Documents".into(),
                                path: "/home/you/Downloads/Documents".into(),
                                is_dir: true,
                                size: 0,
                            },
                            PickerFileEntry {
                                name: "Pictures".into(),
                                path: "/home/you/Downloads/Pictures".into(),
                                is_dir: true,
                                size: 0,
                            },
                            PickerFileEntry {
                                name: "waiver-signed.pdf".into(),
                                path: "/home/you/Downloads/waiver-signed.pdf".into(),
                                is_dir: false,
                                size: 184_320,
                            },
                            PickerFileEntry {
                                name: "tide-chart.png".into(),
                                path: "/home/you/Downloads/tide-chart.png".into(),
                                is_dir: false,
                                size: 96_204,
                            },
                            PickerFileEntry {
                                name: "receipt.pdf".into(),
                                path: "/home/you/Downloads/receipt.pdf".into(),
                                is_dir: false,
                                size: 41_008,
                            },
                        ];
                    }
                }
            }
        }
        "omnibox" => {
            app.address = "crab".into();
            app.address_focused = true;
            app.refresh_omnibox();
            app.omnibox.move_next();
            app.status = app.tr("suggestions");
        }
        "tabgroups" => {
            // Leap-8 screenshot seed: fresh session (profile
            // tabs would scramble indices), one expanded group,
            // one collapsed group, active tab ungrouped.
            app.session = Session::new();
            for (url, title) in [
                ("https://rust.example/book", "The Rust Book"),
                ("https://rust.example/std", "std - Rust"),
                ("https://news.example/today", "Today"),
                ("https://news.example/world", "World"),
                ("https://docs.example/guide", "Guide"),
            ] {
                let last = app.session.tabs().len() - 1;
                app.session.activate(last);
                app.session.open_tab(NavEntry::new(url, title), false);
            }
            app.session
                .create_group(&[1, 2], "Rust", GroupColor::Purple);
            if let Some(gid) = app.session.create_group(&[3, 4], "News", GroupColor::Blue) {
                app.session.set_group_collapsed(gid, true);
            }
            app.session.activate(5);
            app.sync_address();
            app.status = app.tr("tab_group");
        }
        "permissions" => {
            // Leap-9 screenshot seed: one customized default
            // plus site decisions in each state.
            let now = now_secs();
            app.site_permissions
                .set_default(PermissionKind::Notifications, Decision::Block);
            app.site_permissions.set(
                "https://meet.example",
                PermissionKind::Camera,
                Decision::Allow,
                now,
                Some(30 * 86_400),
            );
            app.site_permissions.set(
                "https://meet.example",
                PermissionKind::Microphone,
                Decision::Ask,
                now,
                None,
            );
            app.site_permissions.set(
                "https://news.example",
                PermissionKind::Autoplay,
                Decision::Block,
                now,
                None,
            );
            app.navigate_input(InternalPage::Permissions.url());
            app.status = app.tr("site_permissions");
        }
        "historysearch" => {
            app.navigate_input(InternalPage::History.url());
            app.manager_query = "crab".into();
            app.manager_focused = true;
        }
        "reading-edit" => {
            // Leap-15 screenshot seed: reading page with the
            // editor open on the first seeded item (tags/note
            // filled so every field shows real content).
            app.navigate_input(InternalPage::ReadingList.url());
            if let Some(item) = app.reading_list.items().first().cloned() {
                app.reading_list
                    .set_note(item.id, "Re-read the engine notes section");
                app.open_reading_editor(item.id);
            }
        }
        "group-edit" => {
            // Leap-15 screenshot seed: tab-groups strip with
            // the rename/recolor editor open on the Rust group.
            apply_page(app, "tabgroups");
            if let Some(group) = app
                .session
                .groups()
                .iter()
                .find(|g| g.name == "Rust")
                .cloned()
            {
                app.open_group_editor(group.id);
            }
        }
        "tabdrag" => {
            // Leap-16 screenshot seed: tab-groups strip with an
            // active drag of the Guide tab hovering the Rust
            // chip (ghost + chip ring + drop hint in status).
            apply_page(app, "tabgroups");
            if let Some(group) = app
                .session
                .groups()
                .iter()
                .find(|g| g.name == "Rust")
                .cloned()
            {
                let dragged = app.session.active_index();
                let tab_id = app.session.tabs()[dragged].id;
                if let Some(mut drag) = TabDrag::begin(dragged, tab_id, false, 1050.0, 24.0) {
                    drag.active = true;
                    drag.current = (338.0, 24.0);
                    drag.target = DropTarget::Group(group.id);
                    app.tab_drag = Some(drag);
                }
                app.hover = Point::new(338.0, 24.0);
                app.status = format!("{}: {}", app.tr("drop_to_group"), group.label());
            }
        }
        "tabgroups-narrow" => {
            // Leap-16 screenshot seed for --width 760: three
            // groups (one long-named) plus extra tabs, so the
            // planner's compact/count-only chips and compact
            // tabs are what the screenshot actually shows.
            apply_page(app, "tabgroups");
            for (url, title) in [
                ("https://docs.example/reference", "Reference"),
                ("https://docs.example/api", "API docs"),
                ("https://mail.example/inbox", "Inbox"),
            ] {
                let last = app.session.tabs().len() - 1;
                app.session.activate(last);
                app.session.open_tab(NavEntry::new(url, title), false);
            }
            let docs: Vec<usize> = app
                .session
                .tabs()
                .iter()
                .enumerate()
                .filter(|(_, t)| t.current.url.contains("docs.example"))
                .map(|(i, _)| i)
                .collect();
            app.session
                .create_group(&docs, "Documentation and reference", GroupColor::Green);
            let last = app.session.tabs().len() - 1;
            app.session.activate(last);
            app.sync_address();
            app.status = app.tr("drag_tab_hint");
        }
        "rtl" => {
            // Leap-16 screenshot seed: Arabic chrome over the
            // tab-groups strip -- mirrored strip, toolbar,
            // bookmarks bar and status bar.
            app.set_language("ar");
            apply_page(app, "tabgroups");
            app.status = app.tr("drag_tab_hint");
        }
        "tabselect" => {
            // Leap-17 screenshot seed: three tabs multi-selected
            // and being dragged as one block over the Rust chip
            // (selection rings, count badge, drop hint).
            apply_page(app, "tabgroups");
            let ids: Vec<u64> = [0usize, 2, 5]
                .iter()
                .filter_map(|i| app.session.tabs().get(*i).map(|t| t.id))
                .collect();
            for id in &ids {
                app.selection.toggle(&app.session, *id);
            }
            if let Some(group) = app
                .session
                .groups()
                .iter()
                .find(|g| g.name == "Rust")
                .cloned()
            {
                if let Some(mut drag) = TabDrag::begin_multi(5, ids[2], &ids, 1050.0, 24.0) {
                    drag.active = true;
                    drag.current = (338.0, 24.0);
                    drag.target = DropTarget::Group(group.id);
                    app.tab_drag = Some(drag);
                }
                app.hover = Point::new(338.0, 24.0);
                app.status = format!(
                    "{} {} - {}: {}",
                    ids.len(),
                    app.tr("tabs_selected"),
                    app.tr("drop_to_group"),
                    group.label()
                );
            }
        }
        "groupdrag" => {
            // Leap-17 screenshot seed: the whole Rust group
            // dragged by its chip toward the end of the strip
            // (chip ring, group ghost, insertion bar).
            apply_page(app, "tabgroups");
            if let Some(group) = app
                .session
                .groups()
                .iter()
                .find(|g| g.name == "Rust")
                .cloned()
            {
                let members: Vec<u64> = app
                    .session
                    .group_members(group.id)
                    .iter()
                    .map(|i| app.session.tabs()[*i].id)
                    .collect();
                let first = app.session.group_members(group.id)[0];
                if let Some(mut drag) = TabDrag::begin_group(group.id, first, &members, 338.0, 24.0)
                {
                    drag.active = true;
                    drag.current = (980.0, 24.0);
                    let last = app.session.tabs().len() - 1;
                    drag.target = DropTarget::Reorder {
                        target: last,
                        before: false,
                    };
                    app.tab_drag = Some(drag);
                }
                app.hover = Point::new(980.0, 24.0);
                app.status = app.tr("drag_group_hint");
            }
        }
        "tearoff" => {
            // Leap-17 screenshot seed: a multi-selection dragged
            // below the strip; releasing would open a new
            // window (tear-off ghost + status).
            apply_page(app, "tabgroups");
            let ids: Vec<u64> = [0usize, 5]
                .iter()
                .filter_map(|i| app.session.tabs().get(*i).map(|t| t.id))
                .collect();
            for id in &ids {
                app.selection.toggle(&app.session, *id);
            }
            if let Some(mut drag) = TabDrag::begin_multi(5, ids[1], &ids, 1050.0, 24.0) {
                drag.active = true;
                drag.current = (640.0, 210.0);
                drag.target = DropTarget::TearOff;
                app.tab_drag = Some(drag);
            }
            app.hover = Point::new(640.0, 210.0);
            app.status = app.tr("tear_off_hint");
        }
        "reading-meta" => {
            // Leap-16 screenshot seed: reading list whose front
            // item was saved with derived metadata (site/length
            // tags + excerpt note), exactly as Save for later
            // now stores it.
            let paragraphs = vec![
                "After a quiet winter, the tide pools below the lighthouse are busy again, and every rock pool now holds a small, determined tenant that keeps its neighbours honest.".to_string(),
                "Biologists credit the mild spring and the new no-take zone along the eastern shore for a recovery they call the best in a decade of counting.".to_string(),
                "Visitors are asked to look without lifting, because a turned rock is a roof removed and the tenants, however small, notice at once.".to_string(),
            ];
            app.reading_list.save_with_metadata(
                "https://www.rust-lang.org/learn",
                "Learn Rust - tide pool edition",
                &paragraphs,
                now_secs(),
            );
            app.navigate_input(InternalPage::ReadingList.url());
            app.status = app.tr("saved_with_tags");
        }
        "reading-snapshot" => {
            // Leap-18 screenshot seed: reading list with an
            // offline snapshot + thumbnail tile, opened in the
            // reader overlay exactly as Read offline does.
            apply_page(app, "reading-meta");
            if let Some(item) = app.reading_list.items().first().cloned() {
                app.apply(Action::ReadingSnapshot(item.id));
            }
        }
        "rtl-internal" => {
            // Leap-18 screenshot seed: Arabic reading list --
            // mirrored title, header buttons, search, filter
            // chips, rows, thumbnail and row buttons.
            apply_page(app, "reading-meta");
            app.set_language("ar");
            app.status = app.tr("offline_snapshot");
        }
        "rtl-find" => {
            // Leap-18 screenshot seed: Arabic find bar over the
            // history page (mirrored bar + internal rows).
            app.set_language("ar");
            app.navigate_input(InternalPage::History.url());
            app.find_open = true;
            let text = app.page_text();
            app.find.search(&text, "crab");
        }
        "rtl-dialog" => {
            // Leap-18 screenshot seed: Arabic chrome editor
            // dialog (mirrored heading, fields, buttons).
            apply_page(app, "reading-edit");
            app.set_language("ar");
        }

        "rtl-start" => {
            // Leap-19: Arabic start body (hero, tiles, cards).
            app.navigate_input(InternalPage::Start.url());
            app.set_language("ar");
        }
        "rtl-about" => {
            app.navigate_input(InternalPage::About.url());
            app.set_language("ar");
        }
        "rtl-print" => {
            apply_page(app, "print");
            app.set_language("ar");
        }
        "rtl-autofill" => {
            apply_page(app, "autofill");
            app.set_language("ar");
        }
        "favicon" => {
            // Leap-19: reading list with a real captured
            // favicon tile + snapshot export/delete buttons.
            apply_page(app, "reading-meta");
            let mut pixels = vec![0xff12_2238u32; 48 * 48];
            for y in 12..36 {
                for x in 12..36 {
                    pixels[y * 48 + x] = 0xfff0_6423;
                }
            }
            let png = encode_png_argb(&pixels, 48, 48);
            if let (Some(item), Some(fav)) = (
                app.reading_list.items().first().cloned(),
                capture_favicon("https://www.rust-lang.org/favicon.png", &png),
            ) {
                app.reading_list.set_favicon(item.id, Some(fav));
            }
            app.status = app.tr("offline_snapshot");
        }
        "download-retry" => {
            // Leap-19: downloads page with a failed row that
            // can ranged-retry (validators + held bytes) and
            // a paused row, exactly as Resume sees them.
            let id = app.downloads.start_named(
                "https://example.com/files/field-guide.pdf",
                "field-guide.pdf",
                Some(18_874_368),
                now_secs(),
            );
            app.downloads
                .note_response(id, Some(18_874_368), Some("\"guide-v3\""), None);
            app.downloads.hold_paused(id, 7_340_032);
            app.downloads.fail(
                id,
                "Download failed: connection reset; 7.0 MB held for retry",
            );
            app.navigate_input(InternalPage::Downloads.url());
            app.status = app.tr("retry");
        }
        _ => {}
    }
}

fn render_png(app: &mut App, text: &Text, path: &str, width: u32, height: u32) {
    // Leap-16: render size is selectable so narrow-window
    // strip QA (--width 760) is a real screenshot, not a claim.
    let (w, h) = (width.clamp(320, 3840), height.clamp(320, 2160));
    let mut fb = Framebuffer::new(w, h);
    draw(app, text, &mut fb, w as f32, h as f32, 1.0);
    let png = encode_png_argb(fb.pixels(), w, h);
    std::fs::write(path, png).expect("write screenshot png");
    println!("rendered {path} ({w}x{h})");
}

fn main() {
    let args = parse_args();
    if args.help {
        print!("{HELP}");
        return;
    }
    if args.version {
        println!("crabby-browser {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    let kind = args
        .theme
        .or_else(|| {
            std::env::var("CRABBY_BROWSER_THEME")
                .ok()
                .and_then(|v| parse_theme(&v))
        })
        .unwrap_or(ThemeKind::Light);
    let mut app = App::new(theme_for(kind));
    if let Some(lang) = &args.lang {
        app.set_language(lang);
    }
    let render_path = args
        .render
        .clone()
        .or_else(|| std::env::var("CRABBY_BROWSER_RENDER").ok());
    if args.demo || render_path.is_some() {
        // Screenshot QA is deterministic and never touches the
        // real profile.
        app.seed_demo();
    } else if let Some(dir) = profile_dir() {
        let note = app.load_profile(dir);
        if note != "Ready" {
            app.status = note;
        }
        // Explicit --theme wins over the saved theme.
        if args.theme.is_some() {
            app.theme = theme_for(kind);
        }
    }
    if let Some(path) = &args.tearoff {
        // Leap-17 tear-off child: read the bounded handoff
        // once, delete it, and open the torn tabs. A missing
        // or hostile file opens a normal window and says so.
        let plan = std::fs::read(path)
            .ok()
            .filter(|bytes| bytes.len() <= MAX_TEAROFF_BYTES)
            .and_then(|bytes| String::from_utf8(bytes).ok())
            .and_then(|text| TearOffPlan::decode(&text));
        let _ = std::fs::remove_file(path);
        match plan {
            Some(plan) => {
                let arrived = import_tear_off(&mut app.session, &plan);
                app.status = format!("{arrived} {}", app.tr("torn_off"));
                app.sync_address();
            }
            None => app.status = app.tr("tear_off_failed"),
        }
    }
    if let Some(url) = &args.url {
        app.navigate_input(url);
    }
    if args.once {
        println!(
            "Crabby Browser 0.1.3 - {} tab(s), {} history, {} bookmarks, {} downloads; \
             tracking {}; engine: minimal HTML/CSS slice + JS subset (file/data/http/https, gzip); \
             current: {} [{}] status: {}",
            app.session.tabs().len(),
            app.history.len(),
            app.bookmarks.len(),
            app.downloads.len(),
            app.privacy.tracking_protection.label(),
            app.session.active().title(),
            app.session.active().current.url,
            app.status
        );
        return;
    }
    let text = Text::load();
    if let Some(path) = render_path {
        let page = args
            .page
            .clone()
            .or_else(|| std::env::var("CRABBY_BROWSER_PAGE").ok())
            .unwrap_or_else(|| "start".into());
        apply_page(&mut app, &page);
        if let Ok(scroll) = std::env::var("CRABBY_BROWSER_SCROLL") {
            app.page_scroll = scroll.parse::<f32>().unwrap_or(0.0).max(0.0);
        }
        let width = args
            .width
            .or_else(|| {
                std::env::var("CRABBY_BROWSER_WIDTH")
                    .ok()
                    .and_then(|v| v.parse().ok())
            })
            .unwrap_or(1280);
        let height = args
            .height
            .or_else(|| {
                std::env::var("CRABBY_BROWSER_HEIGHT")
                    .ok()
                    .and_then(|v| v.parse().ok())
            })
            .unwrap_or(800);
        render_png(&mut app, &text, &path, width, height);
        return;
    }

    let config = WindowConfig {
        title: "Crabby Browser".into(),
        width: 1180,
        height: 760,
    };
    let mut window = match create_window(&config) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("crabby-browser: {e}");
            std::process::exit(1);
        }
    };
    let (mut w, mut h) = window.size();
    let mut dirty = true;
    loop {
        match window.next_event(app.animation_timeout()) {
            Some(Event::Close) => {
                app.save_profile_on_exit();
                break;
            }
            Some(Event::Resize { width, height }) => {
                w = width;
                h = height;
                dirty = true;
            }
            Some(Event::MouseMove { x, y, .. }) => {
                app.hover = Point::new(x as f32, y as f32);
                if app.scroll_drag.is_some() {
                    app.scrollbar_drag_to(app.hover);
                }
                if app.tab_drag.is_some() {
                    let cells = app.strip_drop_cells.clone();
                    let first_unpinned = app.session.tabs().iter().take_while(|t| t.pinned).count();
                    let rtl = app.rtl();
                    let (dragged_group, was_active) = {
                        let drag = app.tab_drag.as_ref().unwrap();
                        (
                            app.session
                                .tabs()
                                .iter()
                                .find(|t| t.id == drag.tab_id)
                                .and_then(|t| t.group_id),
                            drag.active,
                        )
                    };
                    let (active, target) = {
                        let drag = app.tab_drag.as_mut().unwrap();
                        let active = drag.move_to(
                            app.hover.x,
                            app.hover.y,
                            dragged_group,
                            first_unpinned,
                            rtl,
                            &cells,
                        );
                        (active, drag.target)
                    };
                    if active && !was_active {
                        let drag = app.tab_drag.as_ref().unwrap();
                        app.status = if drag.is_group_drag() {
                            app.tr("drag_group_hint")
                        } else if drag.is_multi() {
                            format!(
                                "{} {} - {}",
                                drag.payload_ids.len(),
                                app.tr("tabs_selected"),
                                app.tr("drag_tab_hint")
                            )
                        } else {
                            app.tr("drag_tab_hint")
                        };
                    }
                    if active {
                        match target {
                            DropTarget::Group(gid) => {
                                let label = app
                                    .session
                                    .group(gid)
                                    .map(|g| g.label())
                                    .unwrap_or_default();
                                app.status = format!("{}: {label}", app.tr("drop_to_group"));
                            }
                            DropTarget::TearOff => {
                                app.status = app.tr("tear_off_hint");
                            }
                            _ => {}
                        }
                    }
                }
                dirty = true;
            }
            Some(Event::MouseUp {
                button: MouseButton::Left,
                ..
            }) => {
                if app.scroll_drag.take().is_some() {
                    dirty = true;
                }
                if app.tab_drag.is_some() {
                    app.finish_tab_drag();
                    dirty = true;
                }
            }
            Some(Event::Wheel {
                x,
                y,
                delta_x,
                delta_y,
                modifiers,
            }) => {
                if app.editor.is_some() {
                    // Modal editor: the page behind does not scroll.
                } else if app.picker.is_some() {
                    let step = if delta_y > 0.0 { 1isize } else { -1 };
                    for _ in 0..3 {
                        app.picker_key(if step > 0 { Key::Down } else { Key::Up });
                    }
                    dirty = true;
                } else if app.reader_open {
                    app.reader_scroll = (app.reader_scroll + delta_y * 48.0).max(0.0);
                    dirty = true;
                } else if app.page_for_current().is_some() {
                    // Shift+wheel scrolls horizontally, as in
                    // desktop browsers without a tilt wheel.
                    let (dx, dy) = if modifiers.shift && delta_x == 0.0 {
                        (delta_y, 0.0)
                    } else {
                        (delta_x, delta_y)
                    };
                    let pt = Point::new(x as f32, y as f32);
                    if !app.wheel_over_page(pt, dx, dy) {
                        app.page_scroll = (app.page_scroll + dy * 48.0).max(0.0);
                        app.page_scroll_x = (app.page_scroll_x + dx * 48.0).max(0.0);
                    }
                    dirty = true;
                }
            }
            Some(Event::MouseDown {
                x,
                y,
                button: MouseButton::Left,
                modifiers,
            }) => {
                let pt = Point::new(x as f32, y as f32);
                if app.editor.is_some() {
                    // Modal editor: only its own hits count;
                    // clicking anywhere else cancels without
                    // activating what is underneath.
                    let action = app
                        .hits
                        .iter()
                        .rev()
                        .find(|(rect, _)| rect.contains(pt))
                        .map(|(_, a)| a.clone());
                    match action {
                        Some(
                            action @ (Action::EditorField(_)
                            | Action::EditorColor(_)
                            | Action::EditorSave
                            | Action::EditorCancel),
                        ) => app.apply(action),
                        _ => app.cancel_editor(),
                    }
                    dirty = true;
                } else if app.picker.is_some() {
                    // Modal picker: only its own hits count;
                    // clicking outside cancels.
                    let action = app
                        .hits
                        .iter()
                        .rev()
                        .find(|(rect, _)| rect.contains(pt))
                        .map(|(_, a)| a.clone());
                    match action {
                        Some(action) => app.apply(action),
                        None => {
                            app.picker = None;
                            app.status = "Picker cancelled; nothing changed".into();
                        }
                    }
                    dirty = true;
                } else if app.page_for_current().is_some() && app.scrollbar_mouse_down(pt) {
                    // Scrollbar thumb/track wins over page
                    // links and controls painted under the bar.
                    dirty = true;
                } else if let Some((rect, control)) = app
                    .control_rects
                    .iter()
                    .rev()
                    .find(|(rect, _)| rect.contains(pt))
                    .cloned()
                {
                    let fraction = if rect.width() > 0.0 {
                        (pt.x - rect.x()) / rect.width()
                    } else {
                        0.0
                    };
                    let fraction_y = if rect.height() > 0.0 {
                        (pt.y - rect.y()) / rect.height()
                    } else {
                        0.0
                    };
                    app.apply_control(&control, fraction, fraction_y, rect);
                    dirty = true;
                    // fall through to redraw below
                } else {
                    // Topmost hit wins (hits are registered back-to-front).
                    let action = app
                        .hits
                        .iter()
                        .rev()
                        .find(|(rect, _)| rect.contains(pt))
                        .map(|(_, a)| a.clone());
                    match action {
                        Some(action) => {
                            // Leap-16/17: a tab or chip press may
                            // become a drag; tab activation still
                            // happens now (Chrome behavior), the
                            // drop applies on pointer-up past the
                            // threshold. Ctrl/Cmd-click toggles
                            // multi-selection, Shift-click ranges
                            // from the anchor; pressing an already
                            // selected tab drags the whole block
                            // (a plain click collapses it on
                            // release, in finish_tab_drag). A chip
                            // press starts a whole-group drag and
                            // defers collapse-toggle to release.
                            let mut defer_apply = false;
                            match action {
                                Action::Tab(i) => {
                                    if let Some(tab) = app.session.tabs().get(i).cloned() {
                                        if modifiers.primary() && !tab.pinned {
                                            let now_selected =
                                                app.selection.toggle(&app.session, tab.id);
                                            app.status = if app.selection.len() > 1 {
                                                format!(
                                                    "{} {}",
                                                    app.selection.len(),
                                                    app.tr("tabs_selected")
                                                )
                                            } else if now_selected {
                                                app.tr("select_tabs_hint")
                                            } else {
                                                app.tr("drag_tab_hint")
                                            };
                                            defer_apply = !now_selected;
                                        } else if modifiers.shift && !tab.pinned {
                                            let n =
                                                app.selection.select_range(&app.session, tab.id);
                                            app.status = format!("{n} {}", app.tr("tabs_selected"));
                                        } else if !(app.selection.len() > 1
                                            && app.selection.contains(tab.id))
                                        {
                                            app.selection.select_single(&app.session, tab.id);
                                        }
                                        let payload = app.selection.ordered_ids(&app.session);
                                        app.tab_drag = if payload.len() > 1
                                            && payload.contains(&tab.id)
                                        {
                                            TabDrag::begin_multi(i, tab.id, &payload, pt.x, pt.y)
                                        } else {
                                            TabDrag::begin(i, tab.id, tab.pinned, pt.x, pt.y)
                                        };
                                        if let Some(drag) = &mut app.tab_drag {
                                            drag.strip_bottom = tab_bar_h();
                                        }
                                    }
                                }
                                Action::GroupChip(gid) => {
                                    let members: Vec<u64> = app
                                        .session
                                        .group_members(gid)
                                        .iter()
                                        .map(|i| app.session.tabs()[*i].id)
                                        .collect();
                                    let first = app.session.group_members(gid).first().copied();
                                    if let Some(first) = first {
                                        app.tab_drag =
                                            TabDrag::begin_group(gid, first, &members, pt.x, pt.y);
                                        if let Some(drag) = &mut app.tab_drag {
                                            drag.strip_bottom = tab_bar_h();
                                        }
                                        defer_apply = app.tab_drag.is_some();
                                    }
                                }
                                _ => {}
                            }
                            let was_menu = matches!(
                                action,
                                Action::MenuToggle | Action::ZoomStep(_) | Action::ZoomReset
                            );
                            if !defer_apply {
                                app.apply(action);
                            }
                            if !was_menu && app.menu_open {
                                // Clicking elsewhere closes the menu.
                                app.menu_open = false;
                            }
                        }
                        None => {
                            app.menu_open = false;
                            if app.address_focused {
                                app.address_focused = false;
                                app.omnibox.close();
                                app.sync_address();
                            }
                            app.form_state.focused = None;
                        }
                    }
                    dirty = true;
                }
            }
            Some(Event::Text(s)) => {
                if let Some(editor) = &mut app.editor {
                    editor.type_text(&s);
                } else if matches!(app.picker, Some(Picker::Color { .. })) {
                    if let Some(Picker::Color { hex, .. }) = &mut app.picker {
                        for c in s.chars() {
                            if c == '#' || c.is_ascii_hexdigit() {
                                if hex.len() < 7 {
                                    hex.push(c);
                                }
                            }
                        }
                    }
                } else if app.print_open {
                    for c in s.chars() {
                        if c.is_ascii_digit() || matches!(c, '-' | ',' | ' ') {
                            app.print_settings.range_text.push(c);
                        }
                    }
                } else if app.manager_focused {
                    app.manager_query.push_str(&s);
                } else if app.address_focused {
                    app.address.push_str(&s);
                    app.refresh_omnibox();
                } else if let Some(control) = app.focused_control() {
                    if control.kind.is_text_entry() && !control.disabled && !control.readonly {
                        let mut value = control.value.clone();
                        value.push_str(&s);
                        if let Some(max) = control.maxlength {
                            value = value.chars().take(max).collect();
                        }
                        app.form_state.set_value(&control.key, value.clone());
                        app.dispatch_page(Some(&control.path), "input", None, Some(&value));
                        app.follow_script_navigation();
                    }
                } else if app.find_open {
                    let mut query = app.find.query.clone();
                    query.push_str(&s);
                    let text_content = app.page_text();
                    app.find.search(&text_content, &query);
                }
                dirty = true;
            }
            Some(Event::Key {
                key,
                pressed: true,
                modifiers,
            }) => {
                dirty = true;
                let primary = modifiers.primary();
                if !app.script_dialogs.is_empty() && matches!(key, Key::Enter | Key::Escape) {
                    app.script_dialogs.pop_front();
                } else if app.editor_key(key, modifiers.shift) {
                    // consumed by the open editor (modal)
                } else if app.picker_key(key) {
                    // consumed by the open picker
                } else if key == Key::Tab
                    && !primary
                    && !app.address_focused
                    && !app.find_open
                    && !app.manager_focused
                {
                    use crabby_suite_ui::{A11yKey, A11yKeyOutcome};
                    let outcome = app.a11y.handle_key(if modifiers.shift {
                        A11yKey::ShiftTab
                    } else {
                        A11yKey::Tab
                    });
                    if let A11yKeyOutcome::Focused(_) = outcome {
                        app.status = "Keyboard focus moved (Enter or Space activates)".into();
                    }
                } else if matches!(key, Key::Enter | Key::Space)
                    && !app.address_focused
                    && !app.find_open
                    && !app.manager_focused
                    && app.focused_control().is_none()
                    && app.a11y.focused_id().is_some()
                {
                    use crabby_suite_ui::{A11yKey, A11yKeyOutcome};
                    let outcome = app.a11y.handle_key(if key == Key::Enter {
                        A11yKey::Enter
                    } else {
                        A11yKey::Space
                    });
                    if let A11yKeyOutcome::Activate(id) = outcome {
                        app.a11y_activate(&id);
                    }
                } else if !primary
                    && !app.address_focused
                    && app.focused_control().is_some_and(|control| {
                        let key_name = match key {
                            Key::Enter => "Enter".to_string(),
                            Key::Backspace => "Backspace".to_string(),
                            Key::Delete => "Delete".to_string(),
                            Key::Tab => "Tab".to_string(),
                            Key::Space => " ".to_string(),
                            Key::Left => "ArrowLeft".to_string(),
                            Key::Right => "ArrowRight".to_string(),
                            Key::Up => "ArrowUp".to_string(),
                            Key::Down => "ArrowDown".to_string(),
                            Key::Home => "Home".to_string(),
                            Key::End => "End".to_string(),
                            Key::Char(c) => c.to_string(),
                            _ => return false,
                        };
                        let value = control.value.clone();
                        app.dispatch_page(
                            Some(&control.path),
                            "keydown",
                            Some(&key_name),
                            Some(&value),
                        )
                        .default_prevented
                    })
                {
                    // Page keydown handler cancelled the default.
                    app.follow_script_navigation();
                } else {
                    match key {
                        Key::Escape => {
                            if app.tab_drag.as_ref().is_some_and(|d| d.active) {
                                if let Some(drag) = app.tab_drag.as_mut() {
                                    drag.cancel();
                                }
                                app.status = app.tr("drag_tab_hint");
                            } else if app.autofill_open {
                                app.autofill_open = false;
                            } else if app.print_open {
                                app.print_open = false;
                            } else if app.manager_focused {
                                app.manager_focused = false;
                            } else if app.clear_dialog.is_some() {
                                app.clear_dialog = None;
                            } else if app.menu_open {
                                app.menu_open = false;
                            } else if app.reader_open {
                                app.reader_open = false;
                                app.snapshot_reader = None;
                            } else if app.find_open {
                                app.apply(Action::FindClose);
                            } else if app.address_focused && app.omnibox.is_open() {
                                app.omnibox.dismiss();
                            } else if app.address_focused {
                                app.address_focused = false;
                                app.omnibox.close();
                                app.sync_address();
                            } else if app.selection.len() > 1 {
                                app.selection.clear();
                                app.status = app.tr("drag_tab_hint");
                            }
                        }
                        Key::Enter => {
                            if app.address_focused {
                                let input =
                                    app.omnibox.accept().unwrap_or_else(|| app.address.clone());
                                app.navigate_input(&input);
                            } else if let Some(control) = app.focused_control() {
                                if matches!(control.kind, ControlKind::Text { .. }) {
                                    app.submit_form(&control, None);
                                } else if matches!(control.kind, ControlKind::TextArea { .. }) {
                                    let mut value = control.value.clone();
                                    value.push('\n');
                                    app.form_state.set_value(&control.key, value);
                                }
                            } else if app.find_open {
                                app.find.next();
                            }
                        }
                        Key::Backspace => {
                            if app.print_open {
                                app.print_settings.range_text.pop();
                            } else if app.manager_focused {
                                app.manager_query.pop();
                            } else if app.address_focused {
                                app.address.pop();
                                app.refresh_omnibox();
                            } else if let Some(control) = app.focused_control() {
                                if control.kind.is_text_entry() && !control.readonly {
                                    let mut value = control.value.clone();
                                    value.pop();
                                    app.form_state.set_value(&control.key, value);
                                }
                            } else if app.find_open {
                                let mut query = app.find.query.clone();
                                query.pop();
                                let text_content = app.page_text();
                                app.find.search(&text_content, &query);
                            }
                        }
                        Key::Down if app.address_focused => {
                            app.omnibox.move_next();
                        }
                        Key::Up if app.address_focused => {
                            app.omnibox.move_previous();
                        }
                        Key::Left if primary && modifiers.shift => app.move_active_tab_visual(-1),
                        Key::Right if primary && modifiers.shift => app.move_active_tab_visual(1),
                        Key::PageDown => app.page_scroll += 520.0,
                        Key::PageUp => app.page_scroll = (app.page_scroll - 520.0).max(0.0),
                        Key::Home if !app.address_focused => {
                            app.page_scroll = 0.0;
                            app.page_scroll_x = 0.0;
                        }
                        Key::End if !app.address_focused => app.page_scroll = f32::MAX / 4.0,
                        Key::Down if !app.address_focused && !app.find_open => {
                            app.page_scroll += 56.0
                        }
                        Key::Up if !app.address_focused && !app.find_open => {
                            app.page_scroll = (app.page_scroll - 56.0).max(0.0)
                        }
                        Key::Right if !modifiers.alt && !app.address_focused && !app.find_open => {
                            app.page_scroll_x += 56.0
                        }
                        Key::Left if !modifiers.alt && !app.address_focused && !app.find_open => {
                            app.page_scroll_x = (app.page_scroll_x - 56.0).max(0.0)
                        }
                        Key::Tab if primary => {
                            app.stash_scroll();
                            app.session.cycle(if modifiers.shift { -1 } else { 1 });
                            app.restore_scroll();
                            app.sync_address();
                        }
                        Key::Left if modifiers.alt => app.go(-1),
                        Key::Right if modifiers.alt => app.go(1),
                        Key::F(5) => app.apply(Action::Reload),
                        Key::Char(c)
                            if primary && modifiers.shift && c.eq_ignore_ascii_case(&'t') =>
                        {
                            app.apply(Action::MenuItem("restore"));
                        }
                        Key::Char(c)
                            if primary && modifiers.shift && c.eq_ignore_ascii_case(&'l') =>
                        {
                            app.navigate_input(InternalPage::ReadingList.url());
                        }
                        Key::Char(c)
                            if primary && modifiers.shift && c.eq_ignore_ascii_case(&'n') =>
                        {
                            app.tear_off_current();
                        }
                        Key::Char(c) if primary => match c.to_ascii_lowercase() {
                            't' => app.apply(Action::NewTab),
                            'w' => {
                                let idx = app.session.active_index();
                                app.apply(Action::CloseTab(idx));
                            }
                            'l' => app.apply(Action::AddressFocus),
                            'f' => app.apply(Action::FindToggle),
                            'd' => app.apply(Action::Star),
                            'h' => app.navigate_input(InternalPage::History.url()),
                            'j' => app.navigate_input(InternalPage::Downloads.url()),
                            'r' => app.apply(Action::Reload),
                            'p' => app.apply(Action::PrintOpen),
                            '=' | '+' => app.apply_zoom_step(1),
                            '-' => app.apply_zoom_step(-1),
                            '0' => app.apply_zoom_step(0),
                            '1'..='9' => {
                                app.stash_scroll();
                                app.session.activate(c as usize - '1' as usize);
                                app.restore_scroll();
                                app.sync_address();
                            }
                            _ => dirty = false,
                        },
                        _ => dirty = false,
                    }
                }
            }
            None => {
                // Clock wake: an animation/transition frame is
                // due even though no input arrived.
                if app.animations_due() {
                    dirty = true;
                }
            }
            _ => {}
        }
        if dirty {
            // Persist session/history/bookmarks/settings after
            // interactions (atomic, throttled; no-op without
            // profile). Close always saves immediately.
            app.save_profile_throttled();
            let scale = window.scale_factor();
            let (pw, ph) = (
                ((w as f32 * scale) as u32).max(1),
                ((h as f32 * scale) as u32).max(1),
            );
            // Draw, then fire scroll events the draw's sync
            // queued (wheel/drag/keyboard/clamp); handlers that
            // scroll or navigate get a bounded redraw round.
            for _ in 0..4 {
                let mut fb = Framebuffer::new(pw, ph);
                draw(&mut app, &text, &mut fb, w as f32, h as f32, scale);
                window.present(fb.pixels(), pw, ph);
                app.dispatch_pending_scroll_events();
                if app.pending_scroll_requests.is_empty() {
                    break;
                }
            }
            dirty = false;
        }
    }
}
