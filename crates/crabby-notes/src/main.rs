//! Crabby Notes — three-pane markdown notes on the Crabby UI engine
//! (own platform/render/text/theme crates, no frameworks, no new
//! dependencies, no emojis: icons are drawn vector shapes).
//!
//! Layout is Windows-familiar (title bar, navigation pane, list,
//! content) with the Crabby navy / crab-orange / paper identity.
//! Light, Dark and Glass themes; in Glass only the chrome
//! (title bar, sidebar, list) is translucent — the editor paper
//! and any overlay stay opaque for readability.
//!
//!   crabby-notes [--theme light|dark|glass] [--store PATH]
//!   crabby-notes --demo                 (seeded demo notes)
//!   crabby-notes --render out.png       (headless screenshot)
//! Env equivalents: CRABBY_NOTES_THEME / _RENDER / _STORE.
//!
//! In the window: click a notebook/tag/view, click a note, tick
//! checkboxes in the editor, type in search to full-text search,
//! Ctrl+N new note, Ctrl+D duplicate, Ctrl+F search, Ctrl+S save,
//! Up/Down move in the list, Delete moves the selected note to
//! Trash (permanent delete asks for a second click). Clicking the
//! title or body edits it with a real cursor (arrows/Home/End,
//! Ctrl+Z/Ctrl+Y undo/redo, Ctrl+Backspace deletes a word); the
//! body shows markdown source while editing and the rendered
//! preview otherwise. Edits autosave to the store file. The
//! sidebar "+ Notebook" and editor "+ Tag" chips create notebooks
//! (type to rename, Enter to finish) and tags. The Organize
//! Reminders view lists pending per-note reminders due-first;
//! the Remind inspector (Ctrl+R) sets presets (1 hour /
//! tomorrow / next week), snoozes, marks done and clears them
//! (in-app only: no background alert while closed). The Organize
//! inspector (Ctrl+O) sets the list sort order, creates notes
//! from templates, moves the selected note between notebooks,
//! and renames/deletes tags and notebooks (two-click confirm;
//! deleting a notebook unfiles its notes, never deletes them).
//!
//! Keyboard / assistive tech: Tab and Shift+Tab move through
//! every control (theme radios, sidebar views, New Notebook,
//! New Note, search, the note list, title, editor actions,
//! Add Tag, inspector tabs, body, checklist boxes and any open
//! inspector panel) with a visible focus ring; arrow keys move
//! within the view / note / theme / panel-tab groups (selection
//! follows focus there) and between other controls; Enter or
//! Space activates the focused control through the same paths
//! as a click. Controls register accessible names/roles/states
//! via `push_semantic`, so one registry serves pointer,
//! keyboard and the semantics tree, which is published to the
//! AT-SPI bridge on Unix so AT can browse roles and invoke
//! actions. Not yet verified with a real screen reader.

use std::cell::RefCell;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crabby_notes::markdown::Block;
use crabby_notes::{
    apply_tag_merge, audit_attachments, backlinks, broken_links, checklist_rollup,
    cooccurring_tags, demo_store, encode_png_argb, export_all_markdown_with_attachments,
    export_enex, export_note_markdown_to_new_file, export_notebook_markdown_with_attachments,
    hub_notes, import_enex_to_dir, import_markdown_dir_with_attachments, link_summary,
    load_or_create_store, load_prefs, load_sync_state, note_health, now_unix, orphan_notes,
    outgoing_links, parse_markdown, related_notes, relative_date, rename_note,
    restore_revision_rewriting_links, rewrite_inbound_links, save_prefs, save_store,
    save_sync_state, slugify, sync_with_folder, tag_merge_suggestions, tr_chrome, ChromeKey,
    DatePicker, EditorBuffer, Id, Locale, NoteTemplate, NotesPrefs, PanelPref, ReminderFreq,
    ReminderRepeat, ReminderState, Resolution, SearchIndex, SortOrder, Span, Store, ThemePref,
    View, WindowSize, MAX_ENEX_BYTES, WEEKDAY_HEADERS,
};
use crabby_suite_ui::chrome as suite;
use crabby_suite_ui::{A11yKey, A11yKeyOutcome, HitMeta, SuiteA11y};
use crabby_text::{AlphaBitmap, Font};
use foundation::{Color, Point, Rect};
use platform::{create_window, Event, Key, Modifiers, MouseButton, WindowConfig};
use render::{Framebuffer, Painter};
use ui::{Theme, ThemeKind};

const CRAB: Color = Color::rgb(0xf0, 0x64, 0x23);
/// Density-scaled (was const 52.0 at 100%).
fn title_h() -> f32 {
    52.0 / 56.0 * crabby_suite_ui::density_metrics().title_h
}
/// Density-scaled (was const 30.0 at 100%).
fn status_h() -> f32 {
    30.0 / 32.0 * crabby_suite_ui::density_metrics().status_h
}
const SIDEBAR_W: f32 = 230.0;
const LIST_W: f32 = 338.0;
/// Density-scaled control height (36px at 100% density).
fn control_h() -> f32 {
    crabby_suite_ui::density_metrics().control_h
}
/// Density-scaled sidebar/nav row height (34px at 100%).
fn nav_row_h() -> f32 {
    34.0 / 40.0 * crabby_suite_ui::density_metrics().row_h
}
/// Density-scaled note-card height (104px at 100%): grows with
/// text scale so title/excerpt/meta never overlap.
fn card_h() -> f32 {
    104.0
        * crabby_suite_ui::current_density().text().max(0.85)
        * (crabby_suite_ui::density_metrics().row_h / 40.0).sqrt()
}

/// Effective text multiplier (UI scale x text slider). Layout
/// offsets that were tuned in base px must multiply by this,
/// exactly like glyph sizes do in `Text::draw_styled`.
fn text_scale() -> f32 {
    crabby_suite_ui::current_density().text()
}

/// `2026-12-16 09:30 UTC` for a reminder instant. The app has
/// no timezone database (dates elsewhere are UTC too), so the
/// label says UTC rather than pretending local time; presets
/// are relative to now, so they land when expected regardless.
fn due_label(at: i64) -> String {
    let secs = at.rem_euclid(86_400);
    format!(
        "{} {:02}:{:02} UTC",
        crabby_notes::civil_date(at),
        secs / 3600,
        (secs % 3600) / 60
    )
}

/// Parse a custom reminder instant typed in the Remind
/// panel: `YYYY-MM-DD HH:MM` (optional `:SS`), read as UTC
/// to match `due_label`. Strict: real calendar days only
/// (leap years honoured), no guessing at other formats.
fn parse_reminder_at(text: &str) -> Option<i64> {
    let text = text.trim();
    let (date, time) = text.split_once(' ')?;
    let mut d = date.split('-');
    let year: i64 = d.next()?.parse().ok()?;
    let month: u32 = d.next()?.parse().ok()?;
    let day: u32 = d.next()?.parse().ok()?;
    if d.next().is_some() || !(1970..=9999).contains(&year) || !(1..=12).contains(&month) {
        return None;
    }
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days_in_month = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if day == 0 || day > days_in_month[(month - 1) as usize] {
        return None;
    }
    let mut t = time.split(':');
    let hour: i64 = t.next()?.parse().ok()?;
    let minute: i64 = t.next()?.parse().ok()?;
    let second: i64 = match t.next() {
        Some(sec) => sec.parse().ok()?,
        None => 0,
    };
    if t.next().is_some()
        || !(0..24).contains(&hour)
        || !(0..60).contains(&minute)
        || !(0..60).contains(&second)
    {
        return None;
    }
    // Days from civil (Howard Hinnant's algorithm).
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = ((month + 9) % 12) as i64;
    let doy = (153 * mp + 2) / 5 + day as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + hour * 3600 + minute * 60 + second)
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
        self.draw_styled(p, s, x, baseline, size, color, false);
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
        // Scale here, once: width() already measures at the
        // scaled size, so drawing unscaled glyphs while
        // advancing the pen by scaled widths stretched word
        // spacing at 125%/150% (issue #11 scale QA).
        let size = size * text_scale();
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
            if bold {
                p.glyph_at(
                    bmp,
                    pen + bmp.left as f32 / k + 0.7,
                    baseline - bmp.top as f32 / k,
                    color,
                );
            }
            drop(cache);
            pen += adv;
        }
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
    /// Word-wrap plain text to at most `max_lines` lines.
    fn wrap_plain(&self, s: &str, size: f32, max_w: f32, max_lines: usize) -> Vec<String> {
        let mut lines: Vec<String> = Vec::new();
        let mut cur = String::new();
        for word in s.split_whitespace() {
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
                if lines.len() == max_lines {
                    break;
                }
            }
        }
        if lines.len() < max_lines && !cur.is_empty() {
            lines.push(cur);
        }
        if lines.len() == max_lines {
            if let Some(last) = lines.last_mut() {
                *last = self.fit(last, size, max_w);
            }
        }
        lines
    }
}

// ---------- palette: shared suite tokens (neutral OS chrome) ----------
#[derive(Clone, Copy)]
struct Pal {
    chrome: Color,
    sidebar: Color,
    list_bg: Color,
    card: Color,
    paper: Color,
    ink: Color,
    muted: Color,
    faint: Color,
    border: Color,
    chip: Color,
    code_bg: Color,
    field: Color,
    on_chrome: Color,
    on_chrome_muted: Color,
    divider: Color,
    hover: Color,
    accent: Color,
    accent_ink: Color,
    accent_soft: Color,
    border_strong: Color,
}
fn hex(v: u32) -> Color {
    Color::from_argb_u32(0xff00_0000 | v)
}
/// Local tokens from a suite palette, so the accessibility
/// surface's high-contrast / reduced-transparency palette is
/// what actually paints (see `SuiteA11y::palette`).
fn palette_from(pal: suite::Pal) -> Pal {
    Pal {
        chrome: pal.chrome,
        sidebar: pal.sidebar,
        list_bg: pal.bg,
        card: pal.card,
        paper: pal.paper,
        ink: pal.ink,
        muted: pal.muted,
        faint: pal.faint,
        border: pal.border,
        chip: pal.chip,
        code_bg: pal.surface1,
        field: pal.field,
        on_chrome: pal.on_chrome,
        on_chrome_muted: pal.on_chrome_muted,
        divider: pal.divider,
        hover: pal.hover,
        accent: pal.accent,
        accent_ink: pal.accent_ink,
        accent_soft: pal.accent_soft,
        border_strong: pal.border_strong,
    }
}

// ---------- vector icons (no emojis anywhere) ----------
#[derive(Clone, Copy, PartialEq)]
enum Icon {
    Note,
    Pin,
    Archive,
    Trash,
    Tag,
    Search,
    Plus,
    Book,
    Check,
    Restore,
    Export,
    Bell,
}
fn icon(p: &mut Painter, kind: Icon, c: Point, s: f32, color: Color) {
    // s = half-size of the icon box.
    let (x, y) = (c.x, c.y);
    match kind {
        Icon::Note => {
            p.border(
                Rect::new(x - s * 0.7, y - s, s * 1.4, s * 2.0),
                2.0,
                1.6,
                color,
            );
            for i in 0..3 {
                let ly = y - s * 0.45 + i as f32 * s * 0.45;
                p.line(
                    Point::new(x - s * 0.4, ly),
                    Point::new(x + s * 0.4, ly),
                    1.4,
                    color,
                );
            }
        }
        Icon::Book => {
            p.border(
                Rect::new(x - s * 0.85, y - s, s * 1.7, s * 2.0),
                2.0,
                1.6,
                color,
            );
            p.line(
                Point::new(x - s * 0.45, y - s),
                Point::new(x - s * 0.45, y + s),
                1.6,
                color,
            );
        }
        Icon::Pin => {
            p.circle(Point::new(x, y - s * 0.35), s * 0.62, color);
            p.polygon(
                &[
                    Point::new(x - s * 0.45, y + s * 0.1),
                    Point::new(x + s * 0.45, y + s * 0.1),
                    Point::new(x, y + s),
                ],
                color,
            );
        }
        Icon::Archive => {
            p.border(
                Rect::new(x - s, y - s * 0.85, s * 2.0, s * 0.55),
                2.0,
                1.6,
                color,
            );
            p.border(
                Rect::new(x - s * 0.8, y - s * 0.3, s * 1.6, s * 1.15),
                2.0,
                1.6,
                color,
            );
            p.line(
                Point::new(x - s * 0.35, y + s * 0.25),
                Point::new(x + s * 0.35, y + s * 0.25),
                1.6,
                color,
            );
        }
        Icon::Trash => {
            p.line(
                Point::new(x - s, y - s * 0.7),
                Point::new(x + s, y - s * 0.7),
                1.8,
                color,
            );
            p.line(
                Point::new(x - s * 0.35, y - s * 0.7),
                Point::new(x - s * 0.35, y - s),
                1.6,
                color,
            );
            p.line(
                Point::new(x + s * 0.35, y - s * 0.7),
                Point::new(x + s * 0.35, y - s),
                1.6,
                color,
            );
            p.line(
                Point::new(x - s * 0.35, y - s),
                Point::new(x + s * 0.35, y - s),
                1.6,
                color,
            );
            p.polygon(
                &[
                    Point::new(x - s * 0.75, y - s * 0.55),
                    Point::new(x + s * 0.75, y - s * 0.55),
                    Point::new(x + s * 0.55, y + s),
                    Point::new(x - s * 0.55, y + s),
                ],
                color.with_alpha(0),
            );
            p.line(
                Point::new(x - s * 0.75, y - s * 0.55),
                Point::new(x - s * 0.55, y + s),
                1.6,
                color,
            );
            p.line(
                Point::new(x + s * 0.75, y - s * 0.55),
                Point::new(x + s * 0.55, y + s),
                1.6,
                color,
            );
            p.line(
                Point::new(x - s * 0.55, y + s),
                Point::new(x + s * 0.55, y + s),
                1.6,
                color,
            );
            p.line(
                Point::new(x, y - s * 0.25),
                Point::new(x, y + s * 0.65),
                1.4,
                color,
            );
        }
        Icon::Tag => {
            p.polygon(
                &[
                    Point::new(x - s, y - s * 0.6),
                    Point::new(x + s * 0.2, y - s * 0.6),
                    Point::new(x + s, y + s * 0.2),
                    Point::new(x + s * 0.2, y + s),
                    Point::new(x - s, y + s * 0.2),
                ],
                color.with_alpha(0),
            );
            let pts = [
                Point::new(x - s, y - s * 0.6),
                Point::new(x + s * 0.2, y - s * 0.6),
                Point::new(x + s, y + s * 0.2),
                Point::new(x + s * 0.2, y + s),
                Point::new(x - s, y + s * 0.2),
                Point::new(x - s, y - s * 0.6),
            ];
            for w in pts.windows(2) {
                p.line(w[0], w[1], 1.6, color);
            }
            p.circle(Point::new(x - s * 0.55, y - s * 0.15), s * 0.22, color);
        }
        Icon::Search => {
            p.circle_border(Point::new(x - s * 0.25, y - s * 0.25), s * 0.72, 1.8, color);
            p.line(
                Point::new(x + s * 0.3, y + s * 0.3),
                Point::new(x + s * 0.95, y + s * 0.95),
                2.0,
                color,
            );
        }
        Icon::Plus => {
            p.line(Point::new(x - s, y), Point::new(x + s, y), 2.0, color);
            p.line(Point::new(x, y - s), Point::new(x, y + s), 2.0, color);
        }
        Icon::Bell => {
            // Dome + skirt + clapper.
            p.circle_border(Point::new(x, y - s * 0.25), s * 0.62, 1.7, color);
            p.line(
                Point::new(x - s * 0.85, y + s * 0.55),
                Point::new(x + s * 0.85, y + s * 0.55),
                1.8,
                color,
            );
            p.line(
                Point::new(x - s * 0.62, y - s * 0.1),
                Point::new(x - s * 0.85, y + s * 0.55),
                1.6,
                color,
            );
            p.line(
                Point::new(x + s * 0.62, y - s * 0.1),
                Point::new(x + s * 0.85, y + s * 0.55),
                1.6,
                color,
            );
            p.circle(Point::new(x, y + s * 0.85), s * 0.2, color);
            p.circle(Point::new(x, y - s * 0.95), s * 0.16, color);
        }
        Icon::Check => {
            p.line(
                Point::new(x - s, y),
                Point::new(x - s * 0.3, y + s * 0.7),
                2.0,
                color,
            );
            p.line(
                Point::new(x - s * 0.3, y + s * 0.7),
                Point::new(x + s, y - s * 0.8),
                2.0,
                color,
            );
        }
        Icon::Restore => {
            p.circle_border(c, s * 0.85, 1.7, color);
            p.polygon(
                &[
                    Point::new(x - s * 0.15, y - s * 1.15),
                    Point::new(x - s * 0.95, y - s * 0.55),
                    Point::new(x + s * 0.15, y - s * 0.45),
                ],
                color,
            );
        }
        Icon::Export => {
            p.line(Point::new(x, y + s * 0.5), Point::new(x, y - s), 1.8, color);
            p.line(
                Point::new(x - s * 0.55, y - s * 0.45),
                Point::new(x, y - s),
                1.8,
                color,
            );
            p.line(
                Point::new(x + s * 0.55, y - s * 0.45),
                Point::new(x, y - s),
                1.8,
                color,
            );
            p.line(
                Point::new(x - s, y + s * 0.35),
                Point::new(x - s, y + s),
                1.7,
                color,
            );
            p.line(
                Point::new(x + s, y + s * 0.35),
                Point::new(x + s, y + s),
                1.7,
                color,
            );
            p.line(
                Point::new(x - s, y + s),
                Point::new(x + s, y + s),
                1.7,
                color,
            );
        }
    }
}

/// Simple crab mark: shell, eye stalks, claws, legs. Vector only.
fn crab_mark(p: &mut Painter, c: Point, s: f32) {
    // Legs.
    for side in [-1.0f32, 1.0] {
        for i in 0..3 {
            let y = c.y + s * (0.15 + i as f32 * 0.32);
            p.line(
                Point::new(c.x + side * s * 0.85, y),
                Point::new(c.x + side * s * 1.45, y + s * 0.38),
                2.2,
                CRAB,
            );
        }
        // Claw.
        p.circle(
            Point::new(c.x + side * s * 1.25, c.y - s * 0.55),
            s * 0.42,
            CRAB,
        );
        p.circle(
            Point::new(c.x + side * s * 1.42, c.y - s * 0.78),
            s * 0.24,
            Color::rgb(0x10, 0x24, 0x3e),
        );
        // Eye stalk + eye.
        p.line(
            Point::new(c.x + side * s * 0.32, c.y - s * 0.55),
            Point::new(c.x + side * s * 0.38, c.y - s * 1.0),
            2.0,
            CRAB,
        );
        p.circle(
            Point::new(c.x + side * s * 0.38, c.y - s * 1.08),
            s * 0.2,
            Color::WHITE,
        );
        p.circle(
            Point::new(c.x + side * s * 0.38, c.y - s * 1.08),
            s * 0.1,
            hex(0x10243e),
        );
    }
    // Shell.
    p.rounded_rect(
        Rect::new(c.x - s, c.y - s * 0.62, s * 2.0, s * 1.35),
        s * 0.62,
        CRAB,
    );
    p.rounded_rect(
        Rect::new(c.x - s * 0.72, c.y - s * 0.42, s * 1.44, s * 0.5),
        s * 0.25,
        Color::WHITE.with_alpha(46),
    );
}

// ---------- app ----------
#[derive(Clone, Copy, Debug, PartialEq)]
enum Focus {
    None,
    Search,
    Title,
    Body,
    /// Typing a new tag for the selected note (Enter adds it).
    Tag,
    /// Renaming the notebook with this id (Enter/Esc finishes).
    Notebook(Id),
    /// Typing the import folder path (Library panel picker).
    ImportPath,
    /// Typing the sync folder path (Library panel).
    SyncPath,
    /// Typing a custom reminder instant (Remind panel):
    /// `YYYY-MM-DD HH:MM` UTC, Enter sets it.
    ReminderAt,
    /// Renaming a tag in the Organize panel (old name held in
    /// `App::tag_rename`, new name typed into `tag_input`).
    TagRename,
}

/// Inspector panels over the editor (History / Links / Library).
#[derive(Clone, Copy, Debug, PartialEq)]
enum Panel {
    History,
    Links,
    Library,
    Organize,
    Remind,
    /// Leap-34 library health / tag taxonomy / hubs.
    Health,
}

impl Panel {
    fn pref(self) -> PanelPref {
        match self {
            Panel::History => PanelPref::History,
            Panel::Links => PanelPref::Links,
            Panel::Library => PanelPref::Library,
            Panel::Organize => PanelPref::Organize,
            Panel::Remind => PanelPref::Remind,
            Panel::Health => PanelPref::Health,
        }
    }
    fn from_pref(pref: PanelPref) -> Self {
        match pref {
            PanelPref::History => Panel::History,
            PanelPref::Links => Panel::Links,
            PanelPref::Library => Panel::Library,
            PanelPref::Organize => Panel::Organize,
            PanelPref::Remind => Panel::Remind,
            PanelPref::Health => Panel::Health,
        }
    }
}

fn theme_pref(kind: ThemeKind) -> ThemePref {
    match kind {
        ThemeKind::Light => ThemePref::Light,
        ThemeKind::Dark => ThemePref::Dark,
        ThemeKind::Glass => ThemePref::Glass,
    }
}
fn theme_kind(pref: ThemePref) -> ThemeKind {
    match pref {
        ThemePref::Light => ThemeKind::Light,
        ThemePref::Dark => ThemeKind::Dark,
        ThemePref::Glass => ThemeKind::Glass,
    }
}

struct Layout {
    title: Rect,
    sidebar: Rect,
    list: Rect,
    editor: Rect,
    status: Rect,
}
fn layout(w: f32, h: f32) -> Layout {
    let body_h = (h - title_h() - status_h()).max(80.0);
    let sidebar_w = (SIDEBAR_W * crabby_suite_ui::density_metrics().sidebar_w / 232.0).min(w * 0.3);
    let list_w = LIST_W.min((w - sidebar_w) * 0.42);
    Layout {
        title: Rect::new(0.0, 0.0, w, title_h()),
        sidebar: Rect::new(0.0, title_h(), sidebar_w, body_h),
        list: Rect::new(sidebar_w, title_h(), list_w, body_h),
        editor: Rect::new(
            sidebar_w + list_w,
            title_h(),
            (w - sidebar_w - list_w).max(80.0),
            body_h,
        ),
        status: Rect::new(0.0, h - status_h(), w, status_h()),
    }
}
fn theme_seg_rect(i: usize, w: f32) -> Rect {
    Rect::new(w - 248.0 + i as f32 * 78.0, 11.0, 72.0, 30.0)
}
fn new_note_rect(list: Rect) -> Rect {
    // Width scales with the label or "New Note" clips at 150%.
    let w = 132.0 * text_scale(); // widest locale label (fr/de/es)
    Rect::new(
        list.right() - 14.0 - w,
        list.y() + 14.0,
        w,
        control_h() * 0.94,
    )
}
fn search_rect(list: Rect) -> Rect {
    Rect::new(
        list.x() + 14.0,
        list.y() + 14.0 + control_h() + 8.0,
        list.width() - 28.0,
        control_h(),
    )
}
/// "+ Notebook" chip at the right of the NOTEBOOKS section label.
/// `section_y` is the label baseline row top used by draw_sidebar.
fn new_notebook_rect(sidebar: Rect, section_y: f32) -> Rect {
    let w = 118.0 * text_scale();
    Rect::new(
        sidebar.right() - 12.0 - w,
        section_y - 4.0,
        w,
        24.0 * text_scale(),
    )
}
/// Editor header geometry. Below 640px of editor width the
/// title, actions, tags and inspector tabs cannot share rows
/// (at a 1024px window the editor is ~461px: the 408px action
/// row overlapped the title and the six inspector tabs
/// overlapped the tag chips), so compact tiers stack them:
/// full-width title, actions on their own row, tags, then
/// inspector tabs (wrapping to two rows under 500px). Offsets
/// are relative to `editor.y()`; draw, hit registration and
/// the inspector panel all read this one source so pointer,
/// keyboard and AT rects cannot drift from the paint.
#[derive(Clone, Copy)]
struct EditorHeader {
    compact: bool,
    title_w: f32,
    meta_y: f32,
    chip_y: f32,
    tab_y: f32,
    divider_y: f32,
    body_y: f32,
    panel_y: f32,
}
fn editor_header(editor: Rect) -> EditorHeader {
    let w = editor.width();
    if w >= 640.0 {
        EditorHeader {
            compact: false,
            title_w: (w - 470.0).max(120.0),
            meta_y: 66.0,
            chip_y: 76.0,
            tab_y: 76.0,
            divider_y: 110.0,
            body_y: 124.0,
            panel_y: 108.0,
        }
    } else if w >= 500.0 {
        EditorHeader {
            compact: true,
            title_w: (w - 56.0).max(120.0),
            meta_y: 104.0,
            chip_y: 112.0,
            tab_y: 140.0,
            divider_y: 170.0,
            body_y: 184.0,
            panel_y: 178.0,
        }
    } else {
        EditorHeader {
            compact: true,
            title_w: (w - 56.0).max(120.0),
            meta_y: 104.0,
            chip_y: 112.0,
            tab_y: 140.0,
            divider_y: 198.0,
            body_y: 212.0,
            panel_y: 206.0,
        }
    }
}
fn editor_action_rect(i: usize, editor: Rect) -> Rect {
    if editor_header(editor).compact {
        // Own row under the title, spread across the content
        // width so labels keep room down to the 720px minimum
        // window (icon-only paint under 360px editor width).
        let w = ((editor.width() - 56.0 - 24.0) / 4.0).max(36.0);
        Rect::new(
            editor.x() + 28.0 + i as f32 * (w + 8.0),
            editor.y() + 56.0,
            w,
            control_h() * 0.94,
        )
    } else {
        // Right-aligned Pin / Archive / Trash / Export buttons.
        Rect::new(
            editor.right() - 18.0 - (4 - i) as f32 * 102.0,
            editor.y() + 16.0,
            94.0,
            control_h() * 0.94,
        )
    }
}

/// Expand a leading `~/` (picker presets and typed paths use
/// it; without this it resolves as a literal `~` folder beside
/// the store). Bare `~` and `~/...` only — no `~user`.
/// Read an ENEX file with the parser's byte cap enforced
/// before allocation; non-UTF-8 is a named error.
fn read_enex_file(path: &Path) -> Result<String, String> {
    let meta = std::fs::metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if meta.len() > MAX_ENEX_BYTES as u64 {
        return Err(format!(
            "{} exceeds the {MAX_ENEX_BYTES}-byte ENEX cap",
            path.display()
        ));
    }
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    String::from_utf8(bytes).map_err(|_| format!("{} is not UTF-8 ENEX text", path.display()))
}

fn expand_home(path: &Path) -> PathBuf {
    let s = path.to_string_lossy();
    if s == "~" || s.starts_with("~/") {
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home).join(s[1..].trim_start_matches('/'));
        }
    }
    path.to_path_buf()
}

struct App {
    theme: Theme,
    locale: Locale,
    import_path: String,
    sync_path: String,
    reminder_input: String,
    /// Graphical date picker state (Remind panel); picking a
    /// day/time writes `reminder_input`, the typed field's value.
    picker: DatePicker,
    store: Store,
    index: SearchIndex,
    view: View,
    selected: Option<Id>,
    query: String,
    focus: Focus,
    hover: Point,
    status: String,
    store_path: Option<PathBuf>,
    demo: bool,
    list_scroll: usize,
    editor_scroll: f32,
    // Cursor editing buffers for the selected note.
    title_buf: EditorBuffer,
    body_buf: EditorBuffer,
    buf_note: Option<Id>,
    /// Title of `buf_note` when its buffers were loaded (or when
    /// the last rename was finished). Title keystrokes commit
    /// plainly for autosave; when title editing finishes, inbound
    /// `[[wiki links]]` are rewritten from this baseline to the
    /// final title in one step, so intermediate titles (including
    /// a momentarily empty one) never touch other notes.
    title_baseline: Option<(Id, String)>,
    /// When the last unsaved edit happened (autosave debounce).
    dirty_since: Option<Instant>,
    /// Permanent-delete confirmation armed for this note id.
    confirm_purge: Option<Id>,
    tag_input: String,
    /// List ordering (Organize panel; pinned stays first).
    sort: SortOrder,
    /// Tag being renamed in the Organize panel.
    tag_rename: Option<String>,
    /// Two-click confirmations armed in the Organize panel.
    confirm_delete_tag: Option<String>,
    /// Leap-34 armed tag merge (from, to); second click applies.
    health_merge_armed: Option<(String, String)>,
    confirm_delete_notebook: Option<Id>,
    // Hit rects recorded during draw.
    nav_rects: Vec<(Rect, View)>,
    card_rects: Vec<(Rect, Id)>,
    checkbox_rects: Vec<(Rect, usize)>,
    new_notebook_rect: Option<Rect>,
    add_tag_rect: Option<Rect>,
    panel: Option<Panel>,
    /// Organize panel paging: every notebook/tag is reachable,
    /// four move targets / three tag rows per page.
    move_page: usize,
    tag_page: usize,
    /// Last persisted UI prefs snapshot; a changed snapshot is
    /// written to the `<store>.prefs` sidecar on the autosave
    /// tick. `prefs_writable` is false for demo mode and when an
    /// existing sidecar was corrupt (never overwritten).
    prefs: NotesPrefs,
    prefs_writable: bool,
    /// Last known valid window size (restored, explicit, or from
    /// a resize event); `None` until one exists, so a default
    /// launch writes no window key it never chose.
    window_size: Option<WindowSize>,
    /// Geometry/scroll-only prefs change awaiting its debounce:
    /// a resize drag or wheel scroll must not rewrite the
    /// sidecar on every 80ms tick.
    prefs_pending: Option<(NotesPrefs, Instant)>,
    /// (rect, action id) for panel buttons and panel tab chips.
    panel_rects: Vec<(Rect, String)>,
    /// Semantic hit registry rebuilt each frame in Tab order:
    /// the single source for pointer, keyboard and AT.
    hits: suite::Hits,
    /// Keyboard focus / semantics / high-contrast wiring over
    /// the shared hit registry (see `crabby_suite_ui::a11y`).
    a11y: SuiteA11y,
    /// Bridge rendezvous: published tree snapshot + AT command
    /// queue (AT-SPI on Unix).
    a11y_shared: ui::A11yShared,
    /// Last drawn window size, for AT command resolution.
    win_w: f32,
    win_h: f32,
}

impl App {
    fn new(theme: Theme, store: Store, store_path: Option<PathBuf>, demo: bool) -> Self {
        let index = SearchIndex::build(&store);
        let selected = store.list(&View::All).first().map(|n| n.id);
        let mut app = Self {
            theme,
            locale: Locale::from_env(),
            import_path: String::new(),
            sync_path: String::new(),
            reminder_input: String::new(),
            picker: DatePicker::default_for(now_unix()),
            store,
            index,
            view: View::All,
            selected,
            query: String::new(),
            focus: Focus::None,
            hover: Point::new(-100.0, -100.0),
            status: if demo {
                "Demo data — edits are not saved. Use --store PATH for a real notebook.".into()
            } else {
                tr_chrome(Locale::from_env(), ChromeKey::Ready).into()
            },
            store_path,
            demo,
            list_scroll: 0,
            editor_scroll: 0.0,
            title_buf: EditorBuffer::new(""),
            body_buf: EditorBuffer::new(""),
            buf_note: None,
            title_baseline: None,
            dirty_since: None,
            confirm_purge: None,
            tag_input: String::new(),
            sort: SortOrder::UpdatedDesc,
            tag_rename: None,
            confirm_delete_tag: None,
            health_merge_armed: None,
            confirm_delete_notebook: None,
            nav_rects: Vec::new(),
            card_rects: Vec::new(),
            checkbox_rects: Vec::new(),
            new_notebook_rect: None,
            add_tag_rect: None,
            panel: None,
            move_page: 0,
            tag_page: 0,
            prefs: NotesPrefs::default(),
            prefs_writable: false,
            window_size: None,
            prefs_pending: None,
            panel_rects: Vec::new(),
            hits: suite::Hits::default(),
            a11y: SuiteA11y::load(),
            a11y_shared: ui::A11yShared::new(),
            win_w: 1440.0,
            win_h: 900.0,
        };
        app.sync_buffers();
        app
    }

    fn tr(&self, key: ChromeKey) -> &'static str {
        tr_chrome(self.locale, key)
    }

    /// Load the selected note into the editing buffers when the
    /// selection changed (never clobbers in-progress edits).
    fn sync_buffers(&mut self) {
        if self.buf_note == self.selected {
            return;
        }
        // Leaving a note finishes any title rename in progress.
        self.finish_title_rename();
        self.buf_note = self.selected;
        self.confirm_purge = None;
        match self.selected.and_then(|id| self.store.note(id)) {
            Some(note) => {
                let (id, title, body) = (note.id, note.title.clone(), note.body.clone());
                self.title_baseline = Some((id, title.clone()));
                self.title_buf.reset(title, true);
                self.body_buf.reset(body, true);
            }
            None => {
                self.title_baseline = None;
                self.title_buf.reset("", true);
                self.body_buf.reset("", true);
            }
        }
    }

    /// Finish a title rename: rewrite inbound `[[wiki links]]`
    /// from the baseline title to the note's current title and
    /// report what happened in the status line. No-op when the
    /// title is unchanged, the note is gone, or it is in Trash
    /// (its links do not resolve there). Called when title focus
    /// leaves, the selection changes, or the user saves.
    fn finish_title_rename(&mut self) {
        let Some((id, old_title)) = self.title_baseline.clone() else {
            return;
        };
        let Some(note) = self.store.note(id) else {
            self.title_baseline = None;
            return;
        };
        let new_title = note.title.clone();
        if note.trashed || new_title == old_title {
            self.title_baseline = Some((id, new_title));
            return;
        }
        let Some(report) =
            rewrite_inbound_links(&mut self.store, id, &old_title, &new_title, now_unix())
        else {
            return;
        };
        self.title_baseline = Some((id, new_title));
        self.index = SearchIndex::build(&self.store);
        if report.links_rewritten > 0 && !self.demo {
            self.dirty_since = Some(Instant::now());
        }
        self.status = report.summary();
    }

    /// Write buffers back to the store + search index and arm the
    /// autosave debounce. Called after every edit keystroke.
    fn commit_buffers(&mut self) {
        let Some(id) = self.selected else { return };
        let now = now_unix();
        self.store.set_title(id, self.title_buf.text(), now);
        self.store.set_body(id, self.body_buf.text(), now);
        self.index = SearchIndex::build(&self.store);
        if self.demo {
            self.status =
                "Demo data — edits are not saved. Use --store PATH for a real notebook.".into();
        } else {
            self.dirty_since = Some(Instant::now());
            self.status = "Editing — autosaves in a moment (Ctrl+S saves now).".into();
        }
    }

    /// Autosave when the debounce elapsed; called from the loop.
    /// Current UI state as a prefs snapshot (preserved unknown
    /// lines from the loaded sidecar ride along).
    fn prefs_snapshot(&self) -> NotesPrefs {
        let mut snapshot = NotesPrefs::snapshot(
            theme_pref(self.theme.kind),
            self.sort,
            self.panel.map(|p| p.pref()),
            self.view.clone(),
            self.locale,
            self.selected,
            self.window_size,
            self.list_scroll,
        );
        snapshot.carry_preserved(&self.prefs);
        snapshot
    }

    /// Apply loaded prefs at startup. Explicit CLI/env theme and
    /// locale win over the sidecar; view/selection resolve
    /// against the live store (deleted notebook/tag/note falls
    /// back). The snapshot is then re-baselined so startup itself
    /// does not rewrite the file.
    fn apply_prefs(
        &mut self,
        prefs: NotesPrefs,
        writable: bool,
        theme_explicit: bool,
        locale_explicit: bool,
        window_explicit: Option<WindowSize>,
    ) {
        if !theme_explicit {
            if let Some(theme) = prefs.theme {
                self.theme = theme_from(theme_kind(theme));
            }
        }
        if !locale_explicit {
            if let Some(locale) = prefs.locale {
                self.locale = locale;
                if !self.demo {
                    self.status = self.tr(ChromeKey::Ready).into();
                }
            }
        }
        if let Some(sort) = prefs.sort {
            self.sort = sort;
        }
        if let Some(panel) = prefs.panel {
            self.panel = panel.map(Panel::from_pref);
        }
        self.view = prefs.resolve_view(&self.store);
        self.selected = prefs.resolve_selected(&self.store, &self.view, self.sort);
        self.list_scroll =
            prefs.resolve_list_scroll(&self.store, &self.view, self.sort, self.selected);
        // Explicit --window/env wins over the sidecar, like
        // theme/locale; the re-baseline below keeps startup
        // itself from rewriting the file either way.
        self.window_size = window_explicit.or(prefs.window);
        self.buf_note = None;
        self.sync_buffers();
        self.prefs = prefs;
        self.prefs_writable = writable;
        self.prefs = self.prefs_snapshot();
    }

    /// Persist prefs when the snapshot changed. A save failure
    /// is reported once and stops further attempts this session
    /// rather than spamming the status line every tick.
    fn prefs_tick(&mut self) {
        self.prefs_save(false);
    }

    /// Save now regardless of the geometry/scroll debounce
    /// (close, Ctrl+S): the last resize/scroll is not lost.
    fn prefs_flush(&mut self) {
        self.prefs_save(true);
    }

    fn prefs_save(&mut self, force: bool) {
        if !self.prefs_writable {
            return;
        }
        let snapshot = self.prefs_snapshot();
        if snapshot == self.prefs {
            self.prefs_pending = None;
            return;
        }
        if !force {
            // A change confined to window size / list scroll
            // waits until it has been stable for 700ms; any
            // substantive change (theme, view, selection, ...)
            // still saves immediately, carrying geometry along.
            let mut geometry_only = snapshot.clone();
            geometry_only.window = self.prefs.window;
            geometry_only.list_scroll = self.prefs.list_scroll;
            if geometry_only == self.prefs {
                match &self.prefs_pending {
                    Some((pending, since))
                        if *pending == snapshot
                            && since.elapsed() >= Duration::from_millis(700) => {}
                    Some((pending, _)) if *pending == snapshot => return,
                    _ => {
                        self.prefs_pending = Some((snapshot, Instant::now()));
                        return;
                    }
                }
            }
        }
        self.prefs_pending = None;
        let Some(path) = &self.store_path else {
            return;
        };
        match save_prefs(&snapshot, path) {
            Ok(()) => self.prefs = snapshot,
            Err(e) => {
                self.prefs_writable = false;
                self.status = format!("Preferences not saved: {e}");
            }
        }
    }

    fn autosave_tick(&mut self) {
        self.prefs_tick();
        // Title focus leaving finishes a rename (link rewrite).
        if self.focus != Focus::Title {
            self.finish_title_rename();
        }
        if let Some(since) = self.dirty_since {
            if since.elapsed() >= Duration::from_millis(700) {
                self.dirty_since = None;
                if let Some(path) = &self.store_path {
                    match save_store(&self.store, path) {
                        Ok(()) => {
                            // Do not clobber a substantive status
                            // (rename report, export, ...) with the
                            // routine autosave note.
                            if self.status.starts_with("Editing")
                                || self.status.starts_with("Autosaved")
                            {
                                self.status = format!("Autosaved to {}", path.display());
                            }
                        }
                        Err(e) => self.status = format!("Autosave failed: {e}"),
                    }
                }
            }
        }
    }

    fn visible_ids(&self) -> Vec<Id> {
        if self.query.trim().is_empty() {
            self.store
                .list_sorted(&self.view, self.sort)
                .iter()
                .map(|n| n.id)
                .collect()
        } else {
            self.index
                .search(&self.query)
                .iter()
                .map(|h| h.note_id)
                .collect()
        }
    }

    fn after_change(&mut self, msg: impl Into<String>) {
        self.index = SearchIndex::build(&self.store);
        self.status = msg.into();
        if let Some(path) = &self.store_path {
            if let Err(e) = save_store(&self.store, path) {
                self.status = format!("Save failed: {e}");
            }
        }
        // Keep selection valid for the current view/query.
        let ids = self.visible_ids();
        if self.selected.map(|id| !ids.contains(&id)).unwrap_or(true) {
            self.selected = ids.first().copied();
        }
        self.sync_buffers();
    }

    fn select(&mut self, id: Id) {
        if self.selected != Some(id) {
            self.selected = Some(id);
            self.editor_scroll = 0.0;
            self.sync_buffers();
        }
    }

    fn duplicate_selected(&mut self) {
        let Some(id) = self.selected else { return };
        if let Some(new_id) = self.store.duplicate_note(id, now_unix()) {
            if matches!(self.view, View::Trash | View::Archived) {
                self.view = View::All;
            }
            self.query.clear();
            self.selected = Some(new_id);
            self.after_change("Duplicated note.");
            self.selected = Some(new_id);
            self.sync_buffers();
        }
    }

    fn new_notebook(&mut self) {
        let n = self.store.notebooks.len() + 1;
        let colors = [0xf06423u32, 0x1f9d6b, 0x2f6fed, 0x9333ea, 0xd97706];
        let id = self
            .store
            .create_notebook(&format!("Notebook {n}"), colors[(n - 1) % colors.len()]);
        self.view = View::Notebook(id);
        self.query.clear();
        self.focus = Focus::Notebook(id);
        self.after_change("Notebook created — type its name, Enter to finish.");
        self.view = View::Notebook(id);
        self.focus = Focus::Notebook(id);
    }

    fn new_note(&mut self) {
        let notebook = match &self.view {
            View::Notebook(id) => Some(*id),
            _ => None,
        };
        if matches!(self.view, View::Trash | View::Archived) {
            self.view = View::All;
        }
        self.query.clear();
        let id =
            self.store
                .create_note("Untitled note", "# Untitled note\n\n", notebook, now_unix());
        self.selected = Some(id);
        self.focus = Focus::Title;
        self.list_scroll = 0;
        self.editor_scroll = 0.0;
        self.after_change("New note created — type a title, then click the body to write.");
        self.selected = Some(id);
        self.buf_note = None;
        self.sync_buffers();
        self.title_buf.set_cursor(self.title_buf.text().len());
    }

    fn move_selection(&mut self, delta: i32) {
        let ids = self.visible_ids();
        if ids.is_empty() {
            return;
        }
        let cur = self
            .selected
            .and_then(|id| ids.iter().position(|x| *x == id))
            .unwrap_or(0) as i32;
        let next = (cur + delta).clamp(0, ids.len() as i32 - 1) as usize;
        self.select(ids[next]);
        if next < self.list_scroll {
            self.list_scroll = next;
        } else if next >= self.list_scroll + 6 {
            self.list_scroll = next - 5;
        }
    }

    /// Drive the app into a named headless-render state for
    /// screenshots (`CRABBY_NOTES_RENDER_STATE`). Every state
    /// goes through the same view/query/selection fields the
    /// window controls set; unknown names change nothing.
    fn apply_render_state(&mut self, state: Option<&str>) {
        match state {
            Some("edit") => {
                self.focus = Focus::Body;
                let mid = self.body_buf.text().len() / 2;
                self.body_buf.set_cursor(mid);
                self.status = if self.demo {
                    "Editing demo note — changes are not saved.".into()
                } else {
                    "Editing — autosaves in a moment (Ctrl+S saves now).".into()
                };
            }
            Some("history") => {
                self.panel = Some(Panel::History);
                self.status = "Revision history: restore, restore a copy, or pin a draft.".into();
            }
            Some("links") => {
                self.panel = Some(Panel::Links);
                self.status = "Outgoing, backlinks, related notes and link health.".into();
            }
            Some("rename") => {
                // Real rename on the demo store: the Welcome note
                // links to the groceries note, so the rewrite and
                // its status report are genuine, and the Links
                // panel shows the backlink resolving under the
                // new title.
                let groceries = self
                    .store
                    .notes
                    .iter()
                    .find(|n| n.title == "Weekend groceries (demo)")
                    .map(|n| n.id);
                if let Some(id) = groceries {
                    if let Some(report) = rename_note(
                        &mut self.store,
                        id,
                        "Weekend market list (demo)",
                        now_unix(),
                    ) {
                        self.status = report.summary();
                    }
                    self.selected = Some(id);
                    self.sync_buffers();
                    self.panel = Some(Panel::Links);
                }
            }
            Some("restore-links") => {
                // Real restore on the demo store: snapshot the
                // groceries note, rename it (the Welcome link
                // follows), then restore the snapshot through the
                // History panel action — the title and the inbound
                // link come back, and the status report is genuine.
                let groceries = self
                    .store
                    .notes
                    .iter()
                    .find(|n| n.title == "Weekend groceries (demo)")
                    .map(|n| n.id);
                if let Some(id) = groceries {
                    let now = now_unix();
                    if let Some(rev) = self.store.snapshot_labeled(id, "Before rename", now) {
                        let _ = rename_note(&mut self.store, id, "Weekend market list (demo)", now);
                        self.selected = Some(id);
                        self.buf_note = None;
                        self.sync_buffers();
                        self.panel = Some(Panel::History);
                        self.panel_action(&format!("rev-restore:{rev}"));
                        self.selected = Some(id);
                        self.buf_note = None;
                        self.sync_buffers();
                        self.panel = Some(Panel::History);
                    }
                }
            }
            Some("library") => {
                self.panel = Some(Panel::Library);
                self.status = "Library totals, attachment audit and markdown export.".into();
            }
            Some("date-picker") => {
                self.seed_picker();
                self.panel = Some(Panel::Remind);
                self.status =
                    "Remind panel: pick a day on the calendar, step the time, Set applies it (UTC)."
                        .into();
            }
            Some("health") => {
                self.panel = Some(Panel::Health);
                self.status =
                    "Library health score, tag taxonomy, hub notes and checklist rollup.".into();
            }
            Some("export-notebook") => {
                // Work notebook view + Library panel, so the
                // notebook-export button names its target. No
                // files are written for a screenshot state.
                let notebook = self
                    .store
                    .notebooks
                    .iter()
                    .find(|nb| nb.name == "Work")
                    .or_else(|| self.store.notebooks.first())
                    .map(|nb| (nb.id, nb.name.clone()));
                if let Some((id, name)) = notebook {
                    self.view = View::Notebook(id);
                    self.query.clear();
                    self.selected = self.visible_ids().first().copied();
                    self.sync_buffers();
                    self.panel = Some(Panel::Library);
                    self.status = format!(
                        "Export the {name} notebook's live notes as markdown from Library."
                    );
                }
            }
            Some("export") => {
                // Library panel with the attachment-bearing demo
                // note selected: export-all copies attachment
                // files alongside the markdown.
                self.panel = Some(Panel::Library);
                if let Some(id) = self
                    .store
                    .notes
                    .iter()
                    .find(|n| !n.attachments.is_empty() && !n.trashed)
                    .map(|n| n.id)
                {
                    self.selected = Some(id);
                    self.sync_buffers();
                }
                self.status =
                    "Export all writes markdown plus attachment files; import keeps timestamps."
                        .into();
            }
            Some("search") => {
                self.query = "markdown #demo".into();
                self.focus = Focus::Search;
                let ids = self.visible_ids();
                self.selected = ids.first().copied();
                self.sync_buffers();
                self.status = "Ranked search: snippet and score on each card.".into();
            }
            Some("import") => {
                self.panel = Some(Panel::Library);
                self.import_path = "~/Documents/notes-export".into();
                self.focus = Focus::ImportPath;
                self.status =
                    "Import picker: type any folder path, Enter imports .md + attachments.".into();
            }
            Some("sync") => {
                self.panel = Some(Panel::Library);
                self.sync_path = "~/Sync/crabby-notes".into();
                self.focus = Focus::SyncPath;
                self.status =
                    "Folder sync: manifest + hash-verified blobs, conflicts keep both copies."
                        .into();
            }
            Some("locale-fr") => {
                self.locale = Locale::Fr;
                self.panel = Some(Panel::Library);
                self.status = self.tr(ChromeKey::Ready).into();
            }
            Some("search-filters") => {
                self.query = "is:pinned has:attachment".into();
                self.focus = Focus::Search;
                let ids = self.visible_ids();
                self.selected = ids.first().copied();
                self.sync_buffers();
                self.status =
                    "Field filters: is:pinned, has:attachment, before:/after: dates.".into();
            }
            Some("tag") => {
                self.focus = Focus::Tag;
                self.tag_input = "release".into();
                self.status = "Type a tag, Enter adds it, Esc cancels.".into();
            }
            Some("a11y-focus") => {
                self.status =
                    "Keyboard focus on Search. Tab moves, Enter or Space activates.".into();
            }
            Some("pinned") => {
                self.view = View::Pinned;
                let ids = self.visible_ids();
                self.selected = ids.first().copied();
                self.sync_buffers();
                self.status = "Pinned notes stay at the top of the list.".into();
            }
            Some("trash") => {
                self.view = View::Trash;
                let ids = self.visible_ids();
                self.selected = ids.first().copied();
                self.sync_buffers();
                // Armed permanent-delete confirmation, as after the
                // first Delete click in the Trash view.
                self.confirm_purge = self.selected;
                self.status =
                    "In Trash: Restore brings it back, Delete again permanently deletes.".into();
            }
            Some("archived") => {
                self.view = View::Archived;
                self.query.clear();
                self.selected = self.visible_ids().first().copied();
                self.sync_buffers();
                self.status = "Archived notes stay out of All Notes until restored.".into();
            }
            Some("notebook") => {
                let notebook = self
                    .store
                    .notebooks
                    .iter()
                    .find(|nb| nb.name == "Work")
                    .or_else(|| self.store.notebooks.first())
                    .map(|nb| (nb.id, nb.name.clone()));
                if let Some((id, name)) = notebook {
                    self.view = View::Notebook(id);
                    self.query.clear();
                    self.selected = self.visible_ids().first().copied();
                    self.sync_buffers();
                    self.status = format!("{name} notebook: notes filed under {name}.");
                }
            }
            Some("phrase-search") => {
                // Phrase/exclusion syntax: plain `markdown` also
                // matches the reading-queue note; excluding the
                // adjacent phrase "storage format" drops it.
                self.query = "markdown -\"storage format\"".into();
                self.focus = Focus::Search;
                let ids = self.visible_ids();
                self.selected = ids.first().copied();
                self.sync_buffers();
                self.status = "Phrase search: markdown, excluding \"storage format\".".into();
            }
            Some("no-matches") => {
                self.query = "atlantis".into();
                self.focus = Focus::Search;
                self.selected = None;
                self.sync_buffers();
                self.status = "No notes match that search. Clear it to see every note.".into();
            }
            Some("tag-view") => {
                // The sidebar tag slice (distinct from the "+ Tag"
                // input state): every live demo note carries #demo,
                // archived/trashed ones stay out.
                self.view = View::Tag("demo".into());
                self.query.clear();
                self.selected = self.visible_ids().first().copied();
                self.sync_buffers();
                self.status = "#demo tag: every live note carrying that tag.".into();
            }
            Some("unfiled") => {
                // Real unfiled note on the demo store (the seeded
                // unfiled note is trashed, so Unfiled starts empty):
                // quick capture with no notebook and no tags.
                let id = self.store.create_note(
                    "Quick capture (demo)",
                    "# Quick capture\n\nJotted down before filing:\n\n- [ ] File this under a notebook\n- [x] Captured without choosing one first\n",
                    None,
                    now_unix(),
                );
                self.view = View::Unfiled;
                self.query.clear();
                self.selected = Some(id);
                self.after_change("Unfiled: notes not in any notebook yet.");
                self.selected = Some(id);
                self.sync_buffers();
            }
            Some("reminders") => {
                self.view = View::Reminders;
                self.query.clear();
                self.selected = self.visible_ids().first().copied();
                self.sync_buffers();
                self.seed_picker();
                self.panel = Some(Panel::Remind);
                let (overdue, soon, upcoming) = self.store.reminder_counts(now_unix());
                self.status = format!(
                    "Reminders: {overdue} overdue, {soon} due soon, {upcoming} upcoming (in-app only)."
                );
            }
            Some("organize") => {
                self.panel = Some(Panel::Organize);
                self.status =
                    "Organize: sort order, templates, move, tag and notebook management.".into();
            }
            Some("sort-title") => {
                self.sort = SortOrder::TitleAsc;
                self.view = View::All;
                self.query.clear();
                self.selected = self.visible_ids().first().copied();
                self.sync_buffers();
                self.panel = Some(Panel::Organize);
                self.status = "Sorted by title A-Z (pinned notes stay first).".into();
            }
            Some("template") => {
                // Real template creation on the demo store.
                let id = self.store.create_from_template(
                    NoteTemplate::Meeting,
                    None,
                    &crabby_notes::civil_date(now_unix()),
                    now_unix(),
                );
                self.view = View::All;
                self.query.clear();
                self.selected = Some(id);
                self.after_change("Created from the Meeting notes template.");
                self.selected = Some(id);
                self.buf_note = None;
                self.sync_buffers();
            }
            Some("new-note") => {
                // The real "+ Note" action: an Untitled note with
                // the title field focused for typing.
                self.new_note();
            }
            _ => {}
        }
    }

    fn editor_action(&mut self, i: usize) {
        let Some(id) = self.selected else { return };
        let Some(note) = self.store.note(id).cloned() else {
            return;
        };
        let now = now_unix();
        match i {
            0 => {
                self.store.set_pinned(id, !note.pinned);
                self.after_change(if note.pinned {
                    "Unpinned."
                } else {
                    "Pinned to the top of the list."
                });
                self.selected = Some(id);
            }
            1 => {
                if note.trashed || note.archived {
                    self.store.restore(id, now);
                    self.after_change("Restored to All Notes.");
                } else {
                    self.store.set_archived(id, true, now);
                    self.after_change("Archived. Find it under Archived in the sidebar.");
                }
            }
            2 => {
                if note.trashed {
                    if self.confirm_purge == Some(id) {
                        self.confirm_purge = None;
                        self.store.purge(id);
                        self.after_change("Deleted permanently.");
                    } else {
                        self.confirm_purge = Some(id);
                        self.status =
                            "Click Delete again to permanently delete this note. This cannot be undone."
                                .into();
                    }
                } else {
                    self.store.trash(id, now);
                    self.after_change("Moved to Trash. Restore it from the Trash view.");
                }
            }
            _ => {
                let dir = self
                    .store_path
                    .as_ref()
                    .and_then(|p| p.parent().map(|d| d.to_path_buf()))
                    .unwrap_or_else(|| PathBuf::from("."));
                // Never overwrite an earlier export or follow a
                // planted symlink: create_new private file with
                // slug suffixing inside the helper.
                match export_note_markdown_to_new_file(&self.store, &note, &dir) {
                    Ok(path) => self.status = format!("Exported markdown to {}", path.display()),
                    Err(e) => self.status = format!("Export failed: {e}"),
                }
            }
        }
    }

    /// A fresh export folder beside the store file (cwd in demo
    /// mode); earlier exports are never overwritten.
    fn unique_export_dir(&self, name: &str) -> PathBuf {
        let base = self
            .store_path
            .as_ref()
            .and_then(|p| p.parent().map(|d| d.to_path_buf()))
            .unwrap_or_else(|| PathBuf::from("."));
        let mut dir = base.join(name);
        let mut n = 2;
        while dir.exists() {
            dir = base.join(format!("{name}-{n}"));
            n += 1;
        }
        dir
    }

    /// Inspector-panel actions (also used by the GUI tests).
    /// Folder sync round (Library panel / Enter in sync path).
    /// Demo data never syncs; a real store is required so the
    /// sync-state sidecar has somewhere honest to live.
    fn sync_folder_action(&mut self, now: i64) {
        let Some(store_path) = self.store_path.clone() else {
            self.status =
                "Folder sync needs a real store: start with --store PATH (demo never syncs)."
                    .into();
            return;
        };
        let base = store_path
            .parent()
            .map(|d| d.to_path_buf())
            .unwrap_or_else(|| PathBuf::from("."));
        let picked = self.sync_path.trim();
        let dir = if picked.is_empty() {
            base.join("crabby-notes-sync")
        } else {
            let p = expand_home(&PathBuf::from(picked));
            if p.is_absolute() {
                p
            } else {
                base.join(p)
            }
        };
        let device = std::env::var("CRABBY_NOTES_DEVICE")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| "this-device".into());
        let mut state = match load_sync_state(&store_path, &device) {
            Ok(s) => s,
            Err(e) => {
                self.status = format!("Folder sync refused: {e}");
                return;
            }
        };
        match sync_with_folder(
            &mut self.store,
            &mut state,
            &dir,
            now,
            Some(&base),
            &crabby_notes::civil_date(now),
        ) {
            Ok(report) => {
                // Store first, sync state second (see CLI path):
                // never advance the base manifest past notes
                // that are not durable yet.
                if let Err(e) = save_store(&self.store, &store_path) {
                    self.status = format!(
                        "Synced in memory but store save failed: {e} (sync state not advanced; Ctrl+S to retry)"
                    );
                    return;
                }
                if let Err(e) = save_sync_state(&store_path, &state) {
                    self.status = format!("Synced but sync-state save failed: {e}");
                    return;
                }
                let msg = format!(
                    "Folder sync {}: pushed {}, pulled {}, deleted {}, conflicts {}, unchanged {}{}",
                    dir.display(),
                    report.pushed,
                    report.apply.pulled.len(),
                    report.apply.pull_deleted.len(),
                    report.apply.conflicts.len(),
                    report.unchanged,
                    if report.attachments_missing.is_empty() {
                        String::new()
                    } else {
                        format!(
                            " ({} attachment files missing)",
                            report.attachments_missing.len()
                        )
                    }
                );
                self.buf_note = None;
                self.after_change(msg);
                self.panel = Some(Panel::Library);
                self.sync_buffers();
            }
            Err(e) => self.status = format!("Folder sync failed: {e}"),
        }
    }

    /// (Re)seed the date picker from the selected note's
    /// reminder, or tomorrow 09:00 UTC when it has none, and
    /// mirror the value into the typed custom-time field.
    fn seed_picker(&mut self) {
        let existing = self
            .selected
            .and_then(|id| self.store.note(id))
            .and_then(|n| n.reminder)
            .map(|r| r.at);
        self.picker = match existing {
            Some(at) => DatePicker::from_unix(at),
            None => DatePicker::default_for(now_unix()),
        };
        self.reminder_input = self.picker.format_input();
    }

    fn panel_action(&mut self, id: &str) {
        let now = now_unix();
        match id {
            "panel:history" => self.panel = Some(Panel::History),
            "panel:links" => self.panel = Some(Panel::Links),
            "panel:library" => self.panel = Some(Panel::Library),
            "panel:organize" => self.panel = Some(Panel::Organize),
            "panel:remind" => {
                self.seed_picker();
                self.panel = Some(Panel::Remind);
            }
            "reminder-at" => {
                self.focus = Focus::ReminderAt;
                self.status =
                    "Type a reminder time as YYYY-MM-DD HH:MM (UTC), Enter sets it, Esc cancels."
                        .into();
            }
            "reminder:custom" => {
                match (self.selected, parse_reminder_at(&self.reminder_input)) {
                    (Some(note_id), Some(at)) => {
                        if self.store.set_reminder(note_id, at, now) {
                            self.after_change(format!("Reminder set for {}.", due_label(at)));
                            self.selected = Some(note_id);
                        } else {
                            self.status =
                                "No reminder change: the note is trashed or the time is out of range."
                                    .into();
                        }
                    }
                    (_, None) => {
                        self.status =
                            "Reminder time not understood: use YYYY-MM-DD HH:MM (UTC), a real calendar date."
                                .into();
                    }
                    (None, Some(_)) => {
                        self.status = "Select a note first.".into();
                    }
                }
                self.panel = Some(Panel::Remind);
            }
            "panel:health" => self.panel = Some(Panel::Health),
            _ if id.starts_with("tagmerge:") => {
                let rest = &id["tagmerge:".len()..];
                if let Some((from, to)) = rest.split_once('>') {
                    if self.health_merge_armed.as_ref() == Some(&(from.to_string(), to.to_string()))
                    {
                        self.health_merge_armed = None;
                        match apply_tag_merge(&mut self.store, from, to) {
                            Ok(changed) => {
                                let keep = self.selected;
                                self.after_change(format!(
                                    "Merged #{from} into #{to} on {changed} note(s); trashed notes untouched."
                                ));
                                self.selected = keep;
                                self.panel = Some(Panel::Health);
                            }
                            Err(e) => self.status = e,
                        }
                    } else {
                        self.health_merge_armed = Some((from.to_string(), to.to_string()));
                        self.status = format!(
                            "Merge #{from} into #{to}? Click the same suggestion again to confirm."
                        );
                        self.panel = Some(Panel::Health);
                    }
                }
            }
            _ if id.starts_with("picker:") => {
                let verb = &id["picker:".len()..];
                let changed = match verb {
                    "prev-month" => self.picker.shift_months(-1),
                    "next-month" => self.picker.shift_months(1),
                    "prev-year" => self.picker.shift_months(-12),
                    "next-year" => self.picker.shift_months(12),
                    "today" => self.picker.go_today(now),
                    "hour-down" => {
                        self.picker.step_hour(-1);
                        true
                    }
                    "hour-up" => {
                        self.picker.step_hour(1);
                        true
                    }
                    "minute-down" => {
                        self.picker.step_minute(-15);
                        true
                    }
                    "minute-up" => {
                        self.picker.step_minute(15);
                        true
                    }
                    _ => match verb.strip_prefix("day:") {
                        Some(date) => {
                            let mut parts = date.split('-');
                            let parsed = (
                                parts.next().and_then(|v| v.parse::<i64>().ok()),
                                parts.next().and_then(|v| v.parse::<u32>().ok()),
                                parts.next().and_then(|v| v.parse::<u32>().ok()),
                                parts.next(),
                            );
                            match parsed {
                                (Some(y), Some(m), Some(d), None) => self.picker.select(y, m, d),
                                _ => false,
                            }
                        }
                        None => false,
                    },
                };
                if changed {
                    // One source of truth: the typed field and
                    // the Set button consume this same value.
                    self.reminder_input = self.picker.format_input();
                    self.status = format!(
                        "Picked {} UTC. Set custom reminder applies it.",
                        self.reminder_input
                    );
                } else {
                    self.status = "That date is outside the reminder range (1970 to 2100).".into();
                }
                self.panel = Some(Panel::Remind);
            }
            _ if id.starts_with("reminder:") => {
                if let Some(note_id) = self.selected {
                    let verb = &id["reminder:".len()..];
                    let msg = match verb {
                        "hour" => self
                            .store
                            .set_reminder(note_id, now + 3_600, now)
                            .then(|| format!("Reminder set for {}.", due_label(now + 3_600))),
                        "tomorrow" => self
                            .store
                            .set_reminder(note_id, now + 86_400, now)
                            .then(|| format!("Reminder set for {}.", due_label(now + 86_400))),
                        "week" => self
                            .store
                            .set_reminder(note_id, now + 7 * 86_400, now)
                            .then(|| format!("Reminder set for {}.", due_label(now + 7 * 86_400))),
                        "snooze-day" => self
                            .store
                            .snooze_reminder(note_id, 86_400, now)
                            .map(|at| format!("Snoozed until {}.", due_label(at))),
                        "done" => self.store.set_reminder_done(note_id, true, now).then(|| {
                            // A repeating reminder advances instead
                            // of finishing; say which happened.
                            match self.store.note(note_id).and_then(|n| n.reminder) {
                                Some(r) if !r.done => {
                                    format!("Done. Next reminder {}.", due_label(r.at))
                                }
                                _ => "Reminder marked done.".to_string(),
                            }
                        }),
                        "repeat" => {
                            let current = self
                                .store
                                .note(note_id)
                                .and_then(|n| n.reminder)
                                .filter(|r| !r.done);
                            current.and_then(|r| {
                                let next = match r.repeat {
                                    None => Some(ReminderRepeat::new(ReminderFreq::Daily, 1, r.at)),
                                    Some(rep) => rep
                                        .freq
                                        .next()
                                        .map(|freq| ReminderRepeat::new(freq, 1, r.at)),
                                };
                                let label =
                                    next.map(|rep| rep.label()).unwrap_or_else(|| "off".into());
                                self.store
                                    .set_reminder_repeat(note_id, next, now)
                                    .then(|| format!("Reminder repeat: {label}."))
                            })
                        }
                        "undone" => self
                            .store
                            .set_reminder_done(note_id, false, now)
                            .then(|| "Reminder reopened.".to_string()),
                        "clear" => self
                            .store
                            .clear_reminder(note_id, now)
                            .then(|| "Reminder cleared.".to_string()),
                        _ => None,
                    };
                    match msg {
                        Some(msg) => {
                            self.after_change(msg);
                            self.selected = Some(note_id);
                            self.panel = Some(Panel::Remind);
                        }
                        None => {
                            self.status =
                                "No reminder change: the note is trashed or has no reminder."
                                    .into();
                            self.panel = Some(Panel::Remind);
                        }
                    }
                }
            }
            "panel:close" => self.panel = None,
            "move-page:prev" => {
                self.move_page = self.move_page.saturating_sub(1);
                self.panel = Some(Panel::Organize);
            }
            "move-page:next" => {
                self.move_page = self.move_page.saturating_add(1);
                self.panel = Some(Panel::Organize);
            }
            "tag-page:prev" => {
                self.tag_page = self.tag_page.saturating_sub(1);
                self.panel = Some(Panel::Organize);
            }
            "tag-page:next" => {
                self.tag_page = self.tag_page.saturating_add(1);
                self.panel = Some(Panel::Organize);
            }
            "rev:snapshot" => {
                if let Some(note_id) = self.selected {
                    match self.store.snapshot_labeled(note_id, "Manual snapshot", now) {
                        Some(_) => self.after_change("Snapshot saved to History."),
                        None => self.status = "Nothing new to snapshot.".into(),
                    }
                    self.selected = Some(note_id);
                }
            }
            _ if id.starts_with("sort:") => {
                if let Some(order) = SortOrder::parse(&id["sort:".len()..]) {
                    self.sort = order;
                    self.list_scroll = 0;
                    let keep = self.selected;
                    self.status = format!("Sorted: {} (pinned first).", order.label());
                    self.selected = keep.filter(|id| self.visible_ids().contains(id));
                    if self.selected.is_none() {
                        self.selected = self.visible_ids().first().copied();
                    }
                    self.sync_buffers();
                    self.panel = Some(Panel::Organize);
                }
            }
            _ if id.starts_with("template:") => {
                if let Some(template) = NoteTemplate::parse(&id["template:".len()..]) {
                    let notebook = match &self.view {
                        View::Notebook(nb) => Some(*nb),
                        _ => None,
                    };
                    if matches!(self.view, View::Trash | View::Archived) {
                        self.view = View::All;
                    }
                    self.query.clear();
                    let new_id = self.store.create_from_template(
                        template,
                        notebook,
                        &crabby_notes::civil_date(now),
                        now,
                    );
                    self.selected = Some(new_id);
                    self.panel = None;
                    self.after_change(format!("Created from the {} template.", template.label()));
                    self.selected = Some(new_id);
                    self.buf_note = None;
                    self.sync_buffers();
                    self.focus = Focus::Title;
                }
            }
            _ if id.starts_with("move:") => {
                if let Some(note_id) = self.selected {
                    let target = &id["move:".len()..];
                    let notebook_id = if target == "unfiled" {
                        Some(None)
                    } else {
                        target.parse::<Id>().ok().map(Some)
                    };
                    if let Some(notebook_id) = notebook_id {
                        if self.store.set_notebook(note_id, notebook_id, now) {
                            let name = notebook_id
                                .and_then(|nb| self.store.notebook(nb))
                                .map(|nb| nb.name.clone())
                                .unwrap_or_else(|| "Unfiled".into());
                            self.after_change(format!("Moved to {name}."));
                            self.selected = Some(note_id);
                            self.panel = Some(Panel::Organize);
                        }
                    }
                }
            }
            _ if id.starts_with("tag-rename:") => {
                let tag = id["tag-rename:".len()..].to_string();
                self.tag_input = tag.clone();
                self.tag_rename = Some(tag);
                self.confirm_delete_tag = None;
                self.focus = Focus::TagRename;
                self.status =
                    "Type the new tag name, Enter renames it everywhere, Esc cancels.".into();
            }
            _ if id.starts_with("tag-delete:") => {
                let tag = id["tag-delete:".len()..].to_string();
                if self.confirm_delete_tag.as_deref() == Some(tag.as_str()) {
                    self.confirm_delete_tag = None;
                    let report = self.store.delete_tag(&tag, now);
                    let keep = self.selected;
                    self.after_change(format!(
                        "Tag #{tag} removed from {} note(s).",
                        report.notes_changed
                    ));
                    self.selected = keep.filter(|id| self.store.note(*id).is_some());
                    self.panel = Some(Panel::Organize);
                } else {
                    self.confirm_delete_tag = Some(tag.clone());
                    self.status = format!("Click Delete again to remove #{tag} from every note.");
                }
            }
            _ if id.starts_with("notebook-delete:") => {
                if let Ok(nb_id) = id["notebook-delete:".len()..].parse::<Id>() {
                    if self.confirm_delete_notebook == Some(nb_id) {
                        self.confirm_delete_notebook = None;
                        let name = self
                            .store
                            .notebook(nb_id)
                            .map(|nb| nb.name.clone())
                            .unwrap_or_default();
                        if self.store.delete_notebook(nb_id) {
                            if self.view == View::Notebook(nb_id) {
                                self.view = View::All;
                            }
                            self.after_change(format!(
                                "Notebook {name} deleted; its notes are now Unfiled."
                            ));
                            self.panel = Some(Panel::Organize);
                        }
                    } else {
                        self.confirm_delete_notebook = Some(nb_id);
                        self.status =
                            "Click again to delete this notebook (notes become Unfiled, never deleted)."
                                .into();
                    }
                }
            }
            "export-all" => {
                let base = self
                    .store_path
                    .as_ref()
                    .and_then(|p| p.parent().map(|d| d.to_path_buf()))
                    .unwrap_or_else(|| PathBuf::from("."));
                // Never silently overwrite an earlier export folder.
                let dir = self.unique_export_dir("crabby-notes-export");
                // Attachment files copy alongside the notes from
                // the store folder, so embeds still resolve.
                match export_all_markdown_with_attachments(&self.store, &dir, Some(&base)) {
                    Ok(report) => {
                        self.status = format!(
                            "Exported {} notes and {} attachment files to {}{}",
                            report.notes.len(),
                            report.attachments_copied.len(),
                            dir.display(),
                            if report.attachments_missing.is_empty() {
                                String::new()
                            } else {
                                format!(
                                    " ({} attachment files missing on disk)",
                                    report.attachments_missing.len()
                                )
                            }
                        )
                    }
                    Err(e) => self.status = format!("Export all failed: {e}"),
                }
            }
            "export-notebook" => {
                // Target: the notebook being viewed, else the
                // selected note's notebook.
                let target = match self.view {
                    View::Notebook(id) => Some(id),
                    _ => self
                        .selected
                        .and_then(|id| self.store.note(id))
                        .and_then(|n| n.notebook_id),
                };
                match target.and_then(|id| self.store.notebook(id).map(|nb| (id, nb.name.clone())))
                {
                    Some((id, name)) => {
                        let base = self
                            .store_path
                            .as_ref()
                            .and_then(|p| p.parent().map(|d| d.to_path_buf()))
                            .unwrap_or_else(|| PathBuf::from("."));
                        let dir =
                            self.unique_export_dir(&format!("crabby-notes-{}", slugify(&name)));
                        // Attachment files copy alongside the
                        // notebook's notes, as in export-all.
                        match export_notebook_markdown_with_attachments(
                            &self.store,
                            id,
                            &dir,
                            Some(&base),
                        ) {
                            Ok(report) => {
                                self.status = format!(
                                    "Exported {} live {name} notes to {} ({} attachment files copied{})",
                                    report.notes.len(),
                                    dir.display(),
                                    report.attachments_copied.len(),
                                    if report.attachments_missing.is_empty() {
                                        String::new()
                                    } else {
                                        format!(
                                            ", {} missing on disk",
                                            report.attachments_missing.len()
                                        )
                                    }
                                )
                            }
                            Err(e) => self.status = format!("Export notebook failed: {e}"),
                        }
                    }
                    None => {
                        self.status =
                            "Open a notebook (or select a filed note) to export it.".into()
                    }
                }
            }
            "export-enex" => {
                let base = self
                    .store_path
                    .as_ref()
                    .and_then(|p| p.parent().map(|d| d.to_path_buf()))
                    .unwrap_or_else(|| PathBuf::from("."));
                let notes: Vec<&crabby_notes::Note> =
                    self.store.notes.iter().filter(|n| !n.trashed).collect();
                let (enex, warnings) = export_enex(&notes, now, &|att| {
                    // Attachment bytes beside the store; an
                    // oversized or unreadable file exports as a
                    // body reference only (named in warnings).
                    let path = base.join(&att.relative_path);
                    let meta = std::fs::metadata(&path).ok()?;
                    if !meta.is_file() || meta.len() > crabby_notes::MAX_ENEX_RESOURCE_BYTES as u64
                    {
                        return None;
                    }
                    std::fs::read(path).ok()
                });
                // Never overwrite an earlier export.
                let mut path = base.join("crabby-notes-export.enex");
                let mut n = 2;
                while path.exists() {
                    path = base.join(format!("crabby-notes-export ({n}).enex"));
                    n += 1;
                }
                match std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&path)
                    .and_then(|mut f| {
                        use std::io::Write;
                        f.write_all(enex.as_bytes())
                    }) {
                    Ok(()) => {
                        self.status = format!(
                            "Exported {} live notes as ENEX to {}{}",
                            notes.len(),
                            path.display(),
                            if warnings.is_empty() {
                                String::new()
                            } else {
                                format!(" ({} attachment files missing on disk)", warnings.len())
                            }
                        )
                    }
                    Err(e) => self.status = format!("ENEX export failed: {e}"),
                }
            }
            "import-dir" => {
                // Import folder beside the store file (cwd in
                // demo): drop an export folder's .md files (plus
                // attachments/) into crabby-notes-import/.
                let base = self
                    .store_path
                    .as_ref()
                    .and_then(|p| p.parent().map(|d| d.to_path_buf()))
                    .unwrap_or_else(|| PathBuf::from("."));
                // Picker field wins; empty keeps the historical
                // crabby-notes-import/ beside-the-store default.
                // Relative picker paths resolve beside the store.
                let picked = self.import_path.trim();
                let dir = if picked.is_empty() {
                    base.join("crabby-notes-import")
                } else {
                    let p = expand_home(&PathBuf::from(picked));
                    if p.is_absolute() {
                        p
                    } else {
                        base.join(p)
                    }
                };
                if dir.is_file()
                    && dir
                        .extension()
                        .is_some_and(|e| e.eq_ignore_ascii_case("enex"))
                {
                    // Evernote migration: an .enex file path in
                    // the import picker imports ENEX instead of a
                    // markdown folder.
                    match read_enex_file(&dir) {
                        Ok(text) => match import_enex_to_dir(
                            &mut self.store,
                            &text,
                            Some("Evernote"),
                            &base.join("attachments"),
                            now,
                        ) {
                            Ok(report) => {
                                let msg = format!(
                                    "Imported {} notes and {} attachment files from {}{}",
                                    report.note_ids.len(),
                                    report.resources_written,
                                    dir.display(),
                                    if report.warnings.is_empty() {
                                        String::new()
                                    } else {
                                        format!(" ({} warnings)", report.warnings.len())
                                    }
                                );
                                self.view = View::All;
                                self.query.clear();
                                self.after_change(msg);
                                self.selected = report.note_ids.first().copied();
                                self.buf_note = None;
                                self.sync_buffers();
                                self.panel = Some(Panel::Library);
                            }
                            Err(e) => self.status = format!("ENEX import failed: {e}"),
                        },
                        Err(e) => self.status = format!("ENEX import failed: {e}"),
                    }
                } else if !dir.is_dir() {
                    self.status = format!(
                        "No import folder yet: create {} and put .md files in it, or type an .enex file path, then Import again.",
                        dir.display());
                } else {
                    match import_markdown_dir_with_attachments(&mut self.store, &dir, &base, now) {
                        Ok(report) if report.note_ids.is_empty() => {
                            self.status = format!("No .md files found in {}.", dir.display());
                        }
                        Ok(report) => {
                            let msg = format!(
                                "Imported {} notes and {} attachment files from {}{}",
                                report.note_ids.len(),
                                report.attachments_copied.len(),
                                dir.display(),
                                if report.attachments_missing.is_empty() {
                                    String::new()
                                } else {
                                    format!(
                                        " ({} attachment files missing)",
                                        report.attachments_missing.len()
                                    )
                                }
                            );
                            self.view = View::All;
                            self.query.clear();
                            self.selected = report.note_ids.first().copied();
                            self.buf_note = None;
                            self.after_change(msg);
                            self.selected = report.note_ids.first().copied();
                            self.buf_note = None;
                            self.sync_buffers();
                            self.panel = Some(Panel::Library);
                        }
                        Err(e) => self.status = format!("Import failed: {e}"),
                    }
                }
            }
            "import-path" => {
                self.focus = Focus::ImportPath;
                self.status = "Type the import folder path, Enter imports, Esc cancels.".into();
            }
            "sync-path" => {
                self.focus = Focus::SyncPath;
                self.status = "Type the sync folder path, Enter syncs, Esc cancels.".into();
            }
            "sync-folder" => self.sync_folder_action(now),
            _ => {
                if let Some(rest) = id.strip_prefix("rev-") {
                    if let Some((action, n)) = rest.split_once(':') {
                        if let (Ok(rev_id), Some(note_id)) = (n.parse::<Id>(), self.selected) {
                            match action {
                                "restore" => {
                                    // Shared with the agent facade: a
                                    // restored title rewrites inbound
                                    // [[wiki links]] and the status
                                    // line reports what happened.
                                    if let Some(report) = restore_revision_rewriting_links(
                                        &mut self.store,
                                        note_id,
                                        rev_id,
                                        now,
                                    ) {
                                        // The restore already handled
                                        // the title change; reset the
                                        // rename baseline so the buffer
                                        // sync does not re-run the
                                        // rename rewrite or clobber the
                                        // restore report.
                                        self.title_baseline =
                                            Some((note_id, report.links.new_title.clone()));
                                        self.buf_note = None;
                                        self.after_change(report.summary());
                                        self.selected = Some(note_id);
                                        self.buf_note = None;
                                        self.sync_buffers();
                                    }
                                }
                                "copy" => {
                                    if let Some(new_id) = self
                                        .store
                                        .restore_revision_as_new_note(note_id, rev_id, now)
                                    {
                                        self.view = View::All;
                                        self.query.clear();
                                        self.after_change("Revision restored as a new note.");
                                        self.selected = Some(new_id);
                                        self.buf_note = None;
                                        self.sync_buffers();
                                    }
                                }
                                "pin" => {
                                    let pinned = self
                                        .store
                                        .revision(rev_id)
                                        .map(|r| r.pinned)
                                        .unwrap_or(false);
                                    if self.store.set_revision_pinned(rev_id, !pinned) {
                                        self.after_change(if pinned {
                                            "Revision unpinned."
                                        } else {
                                            "Revision pinned (exempt from pruning)."
                                        });
                                        self.selected = Some(note_id);
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                } else if let Some(n) = id.strip_prefix("goto:") {
                    if let Ok(note_id) = n.parse::<Id>() {
                        self.view = View::All;
                        self.query.clear();
                        self.selected = Some(note_id);
                        self.editor_scroll = 0.0;
                        self.buf_note = None;
                        self.sync_buffers();
                        self.status = "Opened linked note.".into();
                    }
                }
            }
        }
    }

    /// Stable semantic id for a sidebar view.
    fn view_id(view: &View) -> String {
        match view {
            View::All => "view:all".into(),
            View::Pinned => "view:pinned".into(),
            View::Reminders => "view:reminders".into(),
            View::Unfiled => "view:unfiled".into(),
            View::Notebook(id) => format!("view:notebook:{id}"),
            View::Tag(tag) => format!("view:tag:{tag}"),
            View::Archived => "view:archived".into(),
            View::Trash => "view:trash".into(),
        }
    }

    fn view_from_id(&self, id: &str) -> Option<View> {
        let rest = id.strip_prefix("view:")?;
        Some(match rest {
            "all" => View::All,
            "pinned" => View::Pinned,
            "reminders" => View::Reminders,
            "unfiled" => View::Unfiled,
            "archived" => View::Archived,
            "trash" => View::Trash,
            _ => {
                if let Some(n) = rest.strip_prefix("notebook:") {
                    View::Notebook(n.parse().ok()?)
                } else if let Some(tag) = rest.strip_prefix("tag:") {
                    View::Tag(tag.to_string())
                } else {
                    return None;
                }
            }
        })
    }

    /// Editing focus that follows keyboard/AT focus onto a
    /// text field, so typing lands where the ring is. Moving
    /// onto a non-field clears text editing (but never a
    /// notebook rename / tag entry in progress: those finish
    /// with Enter, Esc or Tab first).
    fn sync_edit_focus(&mut self, id: &str) {
        match id {
            "search" => self.focus = Focus::Search,
            "title" => self.focus = Focus::Title,
            "body" => self.focus = Focus::Body,
            "import-path" => self.focus = Focus::ImportPath,
            "sync-path" => self.focus = Focus::SyncPath,
            "reminder-at" => self.focus = Focus::ReminderAt,
            "add-tag" => {
                if self.focus != Focus::Tag {
                    self.tag_input.clear();
                    self.focus = Focus::Tag;
                    self.status = "Type a tag, Enter adds it, Esc cancels.".into();
                }
            }
            _ => {
                if matches!(self.focus, Focus::Search | Focus::Title | Focus::Body) {
                    self.focus = Focus::None;
                }
            }
        }
    }

    /// Move keyboard focus to a control by semantic id (used
    /// after Ctrl+F / Ctrl+N and by AT Focus commands).
    fn focus_control(&mut self, id: &str) -> bool {
        if self.a11y.focus(id) {
            self.sync_edit_focus(id);
            true
        } else {
            false
        }
    }

    /// After a keyboard focus move: selection follows focus in
    /// the roving groups (theme radios, sidebar views, note
    /// list, inspector tabs), matching the platform pattern;
    /// text fields take editing focus.
    fn after_focus_move(&mut self, outcome: A11yKeyOutcome) {
        if let A11yKeyOutcome::Focused(id) = outcome {
            self.sync_edit_focus(&id);
            if id.starts_with("theme:")
                || id.starts_with("view:")
                || id.starts_with("note:")
                || id.starts_with("panel:")
            {
                self.activate(&id);
            }
        }
    }

    /// Keyboard routing for traversal/activation. Returns true
    /// when consumed; text-editing keys (arrows/Home/End in
    /// the title/body, Enter in tag/notebook/body, Space as
    /// text) fall through to the editing handlers in `main`.
    fn handle_nav_key(&mut self, key: Key, modifiers: Modifiers) -> bool {
        if modifiers.alt {
            if let Key::Char(c) = key {
                let outcome = self.a11y.handle_key(A11yKey::AccessKey(c));
                let moved = matches!(outcome, A11yKeyOutcome::Focused(_));
                self.after_focus_move(outcome);
                return moved;
            }
            return false;
        }
        if modifiers.primary() {
            return false;
        }
        match key {
            Key::Tab => {
                // Tab out of a tag / notebook-name entry
                // confirms it first, like Enter.
                if matches!(
                    self.focus,
                    Focus::Tag
                        | Focus::TagRename
                        | Focus::Notebook(_)
                        | Focus::ImportPath
                        | Focus::SyncPath
                        | Focus::ReminderAt
                ) {
                    self.confirm_field();
                }
                let outcome = self.a11y.handle_key(if modifiers.shift {
                    A11yKey::ShiftTab
                } else {
                    A11yKey::Tab
                });
                // Tabbing onto a roving group lands on its
                // selected member without re-activating it;
                // only text fields take editing focus.
                if let A11yKeyOutcome::Focused(id) = outcome {
                    self.sync_edit_focus(&id);
                }
                true
            }
            Key::Left | Key::Right | Key::Up | Key::Down | Key::Home | Key::End
                if !matches!(
                    self.focus,
                    Focus::Title
                        | Focus::Body
                        | Focus::Tag
                        | Focus::TagRename
                        | Focus::Notebook(_)
                        | Focus::ImportPath
                        | Focus::SyncPath
                        | Focus::ReminderAt
                ) && !(self.focus == Focus::Search && matches!(key, Key::Up | Key::Down)) =>
            {
                // Up/Down in search keep moving the note
                // selection (legacy); other arrows traverse.
                let nav = match key {
                    Key::Left => A11yKey::Left,
                    Key::Right => A11yKey::Right,
                    Key::Up => A11yKey::Up,
                    Key::Down => A11yKey::Down,
                    Key::Home => A11yKey::Home,
                    _ => A11yKey::End,
                };
                let outcome = self.a11y.handle_key(nav);
                self.after_focus_move(outcome);
                true
            }
            Key::Enter | Key::Space if self.focus == Focus::None => {
                let outcome = self.a11y.handle_key(if key == Key::Enter {
                    A11yKey::Enter
                } else {
                    A11yKey::Space
                });
                match outcome {
                    A11yKeyOutcome::Activate(id) => {
                        self.activate(&id);
                        true
                    }
                    _ => false,
                }
            }
            _ => false,
        }
    }

    /// Drain AT commands queued by the bridge (AT-SPI Action /
    /// EditableText / Selection) and route them through the
    /// same activation paths as keyboard input, so AT
    /// operation cannot diverge from keyboard behaviour.
    /// Returns true when anything changed.
    fn poll_a11y_commands(&mut self) -> bool {
        let commands = self.a11y_shared.drain_commands();
        if commands.is_empty() {
            return false;
        }
        for command in commands {
            match command {
                ui::A11yCommand::Activate { action_id } => {
                    self.a11y.pointer_focus(&action_id);
                    self.activate(&action_id);
                }
                ui::A11yCommand::Focus { action_id } => {
                    if self.focus_control(&action_id)
                        && (action_id.starts_with("panel:") || action_id.starts_with("theme:"))
                    {
                        self.activate(&action_id);
                    }
                }
                ui::A11yCommand::SetText { action_id, text } => match action_id.as_str() {
                    "search" => {
                        self.query = text;
                        self.list_scroll = 0;
                        let ids = self.visible_ids();
                        self.selected = ids.first().copied();
                        self.sync_buffers();
                        self.focus = Focus::Search;
                    }
                    "title" => {
                        if self.selected.is_some() {
                            let clean: String =
                                text.chars().filter(|c| *c != '\n' && *c != '\r').collect();
                            self.title_buf.reset(clean, false);
                            self.commit_buffers();
                            self.focus = Focus::Title;
                        }
                    }
                    "body" => {
                        if self.selected.is_some() {
                            self.body_buf.reset(text, false);
                            self.commit_buffers();
                            self.focus = Focus::Body;
                        }
                    }
                    "import-path" => {
                        self.import_path = text;
                        self.focus = Focus::ImportPath;
                    }
                    "sync-path" => {
                        self.sync_path = text;
                        self.focus = Focus::SyncPath;
                    }
                    "reminder-at" => {
                        self.reminder_input = text;
                        self.focus = Focus::ReminderAt;
                    }
                    "add-tag" => {
                        self.tag_input = text
                            .chars()
                            .filter(|c| !c.is_control() && *c != ' ')
                            .collect();
                        self.focus = Focus::Tag;
                    }
                    _ => {}
                },
                ui::A11yCommand::SelectChild {
                    action_id, index, ..
                } => {
                    // Selection containers are the semantic
                    // groups (Theme, Library views, Notes,
                    // Inspector panels): resolve the child
                    // index through the published tree.
                    let tree = self
                        .a11y
                        .semantic_tree("Crabby Notes", Rect::new(0.0, 0.0, self.win_w, self.win_h));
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
                        self.activate(&id);
                    }
                }
                // No range values, multi-selection or caret
                // control in Notes: honestly unhandled rather
                // than faked (the bridge only advertises the
                // interfaces the tree supports).
                ui::A11yCommand::SetTextSelection { .. }
                | ui::A11yCommand::SetValue { .. }
                | ui::A11yCommand::SelectAll { .. }
                | ui::A11yCommand::ClearSelection { .. } => {}
            }
        }
        true
    }

    /// Activate a control by semantic id: the one path shared
    /// by pointer clicks, Enter/Space, roving-group arrows
    /// and AT commands.
    fn activate(&mut self, id: &str) {
        if let Some(name) = id.strip_prefix("theme:") {
            let kind = match name {
                "light" => ThemeKind::Light,
                "dark" => ThemeKind::Dark,
                "glass" => ThemeKind::Glass,
                _ => return,
            };
            self.theme = theme_from(kind);
            self.status = format!(
                "{} theme.",
                match kind {
                    ThemeKind::Light => "Light",
                    ThemeKind::Dark => "Dark",
                    ThemeKind::Glass => "Glass",
                }
            );
            return;
        }
        if id.starts_with("view:") {
            if let Some(view) = self.view_from_id(id) {
                self.view = view;
                self.query.clear();
                self.list_scroll = 0;
                self.focus = Focus::None;
                let ids = self.visible_ids();
                self.selected = ids.first().copied();
                self.editor_scroll = 0.0;
                self.sync_buffers();
            }
            return;
        }
        if let Some(n) = id.strip_prefix("note:") {
            if let Ok(note_id) = n.parse::<Id>() {
                self.select(note_id);
                self.focus = Focus::None;
            }
            return;
        }
        if let Some(n) = id.strip_prefix("editor:") {
            if let Ok(i) = n.parse::<usize>() {
                self.editor_action(i);
            }
            return;
        }
        if let Some(n) = id.strip_prefix("checkbox:") {
            if let (Ok(index), Some(note_id)) = (n.parse::<usize>(), self.selected) {
                if self.store.toggle_checkbox(note_id, index, now_unix()) {
                    // Body changed under the editing buffer.
                    self.buf_note = None;
                    self.after_change("Checklist updated.");
                    self.selected = Some(note_id);
                }
            }
            return;
        }
        match id {
            "new-note" => {
                self.new_note();
                self.focus_control("title");
            }
            "new-notebook" => self.new_notebook(),
            "search" => self.focus = Focus::Search,
            "title" => self.focus = Focus::Title,
            "body" => self.focus = Focus::Body,
            "add-tag" => {
                self.tag_input.clear();
                self.focus = Focus::Tag;
                self.status = "Type a tag, Enter adds it, Esc cancels.".into();
            }
            // Inspector tabs and panel buttons already speak
            // panel_action ids.
            _ => self.panel_action(id),
        }
    }

    fn click(&mut self, pt: Point, _w: f32, _h: f32) {
        // An open inspector panel swallows clicks on its
        // background instead of falling through to the editor.
        if self.panel.is_some() {
            if let Some((bg, _)) = self.panel_rects.iter().find(|(_, id)| id == "panel:bg") {
                let on_panel_control = self
                    .hits
                    .hit(pt)
                    .map(|id| {
                        id.starts_with("panel:")
                            || id.starts_with("rev")
                            || id.starts_with("goto:")
                            || id.starts_with("sort:")
                            || id.starts_with("template:")
                            || id.starts_with("move:")
                            || id.starts_with("tag-rename:")
                            || id.starts_with("tag-delete:")
                            || id.starts_with("notebook-delete:")
                            || id == "export-all"
                            || id == "export-notebook"
                            || id == "export-enex"
                            || id == "import-dir"
                            || id == "import-path"
                            || id == "sync-path"
                            || id == "sync-folder"
                    })
                    .unwrap_or(false);
                if bg.contains(pt) && !on_panel_control {
                    return;
                }
            }
        }
        let Some(id) = self.hits.hit(pt).map(str::to_string) else {
            self.focus = Focus::None;
            return;
        };
        // Focus follows the pointer so a following Tab
        // continues from the clicked control (ring stays
        // suppressed for pointer modality unless
        // always-visible is set).
        self.a11y.pointer_focus(&id);
        self.activate(&id);
    }

    fn type_text(&mut self, s: &str) {
        match self.focus {
            Focus::Search => {
                self.query.push_str(s);
                self.list_scroll = 0;
                let ids = self.visible_ids();
                self.selected = ids.first().copied();
                self.sync_buffers();
            }
            Focus::Title => {
                // Titles are single-line.
                let clean: String = s.chars().filter(|c| *c != '\n' && *c != '\r').collect();
                if !clean.is_empty() {
                    self.title_buf.insert(&clean);
                    self.commit_buffers();
                }
            }
            Focus::Body => {
                self.body_buf.insert(s);
                self.commit_buffers();
            }
            Focus::Tag => {
                for ch in s.chars() {
                    if !ch.is_control() && ch != ' ' {
                        self.tag_input.push(ch);
                    }
                }
            }
            Focus::TagRename => {
                for ch in s.chars() {
                    if !ch.is_control() && ch != ' ' {
                        self.tag_input.push(ch);
                    }
                }
            }
            Focus::ImportPath => {
                for ch in s.chars() {
                    if !ch.is_control() {
                        self.import_path.push(ch);
                    }
                }
            }
            Focus::SyncPath => {
                for ch in s.chars() {
                    if !ch.is_control() {
                        self.sync_path.push(ch);
                    }
                }
            }
            Focus::ReminderAt => {
                for ch in s.chars() {
                    if ch.is_ascii_digit() || matches!(ch, '-' | ':' | ' ') {
                        self.reminder_input.push(ch);
                    }
                }
            }
            Focus::Notebook(id) => {
                if let Some(nb) = self.store.notebooks.iter_mut().find(|n| n.id == id) {
                    // First typed character replaces the placeholder name.
                    if nb.name.starts_with("Notebook ") {
                        nb.name.clear();
                    }
                    for ch in s.chars() {
                        if !ch.is_control() {
                            nb.name.push(ch);
                        }
                    }
                }
                if !self.demo {
                    self.dirty_since = Some(Instant::now());
                }
            }
            Focus::None => {}
        }
    }

    fn backspace(&mut self) {
        match self.focus {
            Focus::Search => {
                self.query.pop();
                let ids = self.visible_ids();
                self.selected = ids.first().copied();
                self.sync_buffers();
            }
            Focus::Title => {
                if self.title_buf.backspace() {
                    self.commit_buffers();
                }
            }
            Focus::Body => {
                if self.body_buf.backspace() {
                    self.commit_buffers();
                }
            }
            Focus::Tag => {
                self.tag_input.pop();
            }
            Focus::TagRename => {
                self.tag_input.pop();
            }
            Focus::ImportPath => {
                self.import_path.pop();
            }
            Focus::SyncPath => {
                self.sync_path.pop();
            }
            Focus::ReminderAt => {
                self.reminder_input.pop();
            }
            Focus::Notebook(id) => {
                if let Some(nb) = self.store.notebooks.iter_mut().find(|n| n.id == id) {
                    nb.name.pop();
                }
                if !self.demo {
                    self.dirty_since = Some(Instant::now());
                }
            }
            Focus::None => {}
        }
    }

    /// Enter in the title / tag / notebook-name fields.
    fn confirm_field(&mut self) {
        match self.focus {
            Focus::Title => {
                // Enter finishes the rename: inbound wiki links
                // are rewritten and reported in the status line.
                self.focus = Focus::None;
                self.finish_title_rename();
            }
            Focus::Tag => {
                if let Some(id) = self.selected {
                    let tag = self.tag_input.trim().trim_start_matches('#').to_string();
                    if !tag.is_empty() && self.store.add_tag(id, &tag, now_unix()) {
                        self.after_change(format!("Tag #{tag} added."));
                        self.selected = Some(id);
                        self.sync_buffers();
                    } else {
                        self.status = "Tag not added (empty or already present).".into();
                    }
                }
                self.tag_input.clear();
                self.focus = Focus::None;
            }
            Focus::TagRename => {
                if let Some(old) = self.tag_rename.take() {
                    let new = self.tag_input.trim().trim_start_matches('#').to_string();
                    let report = self.store.rename_tag(&old, &new, now_unix());
                    if report.notes_changed > 0 {
                        if self.view == View::Tag(old.clone()) {
                            self.view = View::Tag(crabby_notes::model::normalize_tag(&new));
                        }
                        self.after_change(format!(
                            "Tag #{old} renamed to #{} on {} note(s){}.",
                            crabby_notes::model::normalize_tag(&new),
                            report.notes_changed,
                            if report.merged > 0 {
                                format!(" ({} merged)", report.merged)
                            } else {
                                String::new()
                            }
                        ));
                    } else {
                        self.status = "Tag not renamed (empty, unchanged, or not in use).".into();
                    }
                    self.panel = Some(Panel::Organize);
                }
                self.tag_input.clear();
                self.focus = Focus::None;
            }
            Focus::ImportPath => {
                self.focus = Focus::None;
                self.panel_action("import-dir");
            }
            Focus::SyncPath => {
                self.focus = Focus::None;
                self.panel_action("sync-folder");
            }
            Focus::ReminderAt => {
                self.focus = Focus::None;
                self.panel_action("reminder:custom");
            }
            Focus::Notebook(id) => {
                let empty = self
                    .store
                    .notebook(id)
                    .map(|nb| nb.name.trim().is_empty())
                    .unwrap_or(false);
                if empty {
                    self.store.rename_notebook(id, "Untitled notebook");
                }
                self.focus = Focus::None;
                self.after_change("Notebook saved.");
                self.view = View::Notebook(id);
            }
            _ => {}
        }
    }

    fn save_now(&mut self) {
        self.prefs_flush();
        // Saving finishes a title rename first, so the saved
        // store already carries the rewritten inbound links.
        self.finish_title_rename();
        match &self.store_path {
            Some(path) => match save_store(&self.store, path) {
                Ok(()) => {
                    self.dirty_since = None;
                    self.status = format!("Saved to {}", path.display());
                }
                Err(e) => self.status = format!("Save failed: {e}"),
            },
            None => {
                self.status =
                    "Demo data is not saved. Start with --store PATH for a real notebook.".into()
            }
        }
    }
}

fn theme_from(kind: ThemeKind) -> Theme {
    let base = match kind {
        ThemeKind::Light => suite::theme_for(ThemeKind::Light),
        ThemeKind::Dark => suite::theme_for(ThemeKind::Dark),
        ThemeKind::Glass => suite::theme_for(ThemeKind::Glass),
    };
    base.with_accent(CRAB)
}

// ---------- drawing ----------
fn chip(text: &Text, p: &mut Painter, label: &str, x: f32, y: f32, pal: &Pal) -> f32 {
    let w = text.width(label, 11.5) + 18.0;
    p.rounded_rect(Rect::new(x, y, w, 22.0), 11.0, pal.chip);
    text.draw(p, label, x + 9.0, y + 15.5, 11.5, pal.muted);
    w
}

/// Accessible name for an inspector-panel control id.
fn panel_label(app: &App, id: &str) -> String {
    match id {
        "panel:history" => "History inspector".into(),
        "panel:links" => "Links inspector".into(),
        "panel:library" => "Library inspector".into(),
        "panel:organize" => "Organize inspector".into(),
        "panel:remind" => "Reminders inspector".into(),
        "reminder:hour" => "Remind in 1 hour".into(),
        "reminder:tomorrow" => "Remind tomorrow".into(),
        "reminder:week" => "Remind next week".into(),
        "reminder:snooze-day" => "Snooze reminder 1 day".into(),
        "reminder:done" => "Mark reminder done".into(),
        "reminder:undone" => "Mark reminder not done".into(),
        "reminder:clear" => "Clear reminder".into(),
        "reminder:repeat" => "Cycle reminder repeat: off, daily, weekly, monthly, yearly".into(),
        "reminder-at" => format!(
            "Custom reminder time, YYYY-MM-DD HH:MM UTC, {}",
            app.reminder_input
        ),
        "reminder:custom" => "Set custom reminder time".into(),
        "picker:prev-month" => "Previous month".into(),
        "picker:next-month" => "Next month".into(),
        "picker:prev-year" => "Previous year".into(),
        "picker:next-year" => "Next year".into(),
        "picker:today" => "Pick today".into(),
        "picker:hour-down" => "One hour earlier".into(),
        "picker:hour-up" => "One hour later".into(),
        "picker:minute-down" => "15 minutes earlier".into(),
        "picker:minute-up" => "15 minutes later".into(),
        "panel:close" => "Close inspector panel".into(),
        "rev:snapshot" => "Snapshot now".into(),
        "export-all" => "Export all notes as markdown".into(),
        "export-notebook" => "Export notebook live notes as markdown".into(),
        "export-enex" => "Export all live notes as Evernote ENEX".into(),
        "import-dir" => "Import markdown folder or Evernote ENEX file".into(),
        "import-path" => format!("Import folder path, {}", app.import_path),
        "sync-path" => format!("Sync folder path, {}", app.sync_path),
        "sync-folder" => "Sync with folder".into(),
        _ => {
            if let Some(date) = id.strip_prefix("picker:day:") {
                return format!("Pick {date} for the reminder");
            }
            if let Some(rest) = id.strip_prefix("rev-") {
                if let Some((action, n)) = rest.split_once(':') {
                    let rev = n.parse::<Id>().ok().and_then(|rid| app.store.revision(rid));
                    let label = rev
                        .map(|r| r.display_label())
                        .unwrap_or_else(|| "revision".into());
                    return match action {
                        "restore" => format!("Restore revision {label}"),
                        "copy" => format!("Restore revision {label} as a copy"),
                        "pin" => {
                            if rev.map(|r| r.pinned).unwrap_or(false) {
                                format!("Unpin revision {label}")
                            } else {
                                format!("Pin revision {label}")
                            }
                        }
                        _ => format!("Revision {label}"),
                    };
                }
            }
            if let Some(rest) = id.strip_prefix("sort:") {
                if let Some(order) = SortOrder::parse(rest) {
                    return format!(
                        "Sort notes by {}{}",
                        order.label(),
                        if app.sort == order { ", active" } else { "" }
                    );
                }
            }
            if let Some(rest) = id.strip_prefix("template:") {
                if let Some(t) = NoteTemplate::parse(rest) {
                    return format!("New note from {} template", t.label());
                }
            }
            if let Some(rest) = id.strip_prefix("move:") {
                if rest == "unfiled" {
                    return "Move note to Unfiled".into();
                }
                if let Ok(nb) = rest.parse::<Id>() {
                    if let Some(nb) = app.store.notebook(nb) {
                        return format!("Move note to notebook {}", nb.name);
                    }
                }
            }
            if let Some(tag) = id.strip_prefix("tag-rename:") {
                return format!("Rename tag {tag} everywhere");
            }
            if let Some(tag) = id.strip_prefix("tag-delete:") {
                return if app.confirm_delete_tag.as_deref() == Some(tag) {
                    format!("Confirm removing tag {tag} from every note")
                } else {
                    format!("Remove tag {tag} from every note")
                };
            }
            if let Some(n) = id.strip_prefix("notebook-delete:") {
                if let Ok(nb) = n.parse::<Id>() {
                    let name = app
                        .store
                        .notebook(nb)
                        .map(|b| b.name.as_str())
                        .unwrap_or("notebook");
                    return if app.confirm_delete_notebook == Some(nb) {
                        format!("Confirm deleting notebook {name}; notes become Unfiled")
                    } else {
                        format!("Delete notebook {name}; notes become Unfiled")
                    };
                }
            }
            if let Some(n) = id.strip_prefix("goto:") {
                if let Ok(note_id) = n.parse::<Id>() {
                    if let Some(note) = app.store.note(note_id) {
                        return format!("Open note {}", note.display_title());
                    }
                }
            }
            id.to_string()
        }
    }
}

/// Rebuild the semantic hit registry from the rects recorded
/// while drawing, in logical Tab order (theme, views, create,
/// search, notes, editor, inspector). This is the one
/// registry pointer, keyboard and AT all read, so names,
/// roles and states cannot drift from what is on screen.
/// Registration order also decides pointer topmost-wins, so
/// checklist boxes and panel controls register after the body
/// they overlap.
fn register_hits(app: &mut App, w: f32, h: f32) {
    let l = layout(w, h);
    app.hits.clear();
    // Theme segmented control: radio group.
    for (i, (label, kind)) in [
        ("Light", ThemeKind::Light),
        ("Dark", ThemeKind::Dark),
        ("Glass", ThemeKind::Glass),
    ]
    .iter()
    .enumerate()
    {
        let active = app.theme.kind == *kind;
        app.hits.push_semantic(
            theme_seg_rect(i, w),
            format!("theme:{}", label.to_ascii_lowercase()),
            HitMeta::button(format!("{label} theme"))
                .role(ui::Role::RadioButton)
                .selected(active)
                .checked(active)
                .group("Theme"),
        );
    }
    // Sidebar views: one roving list.
    for (rect, view) in app.nav_rects.clone() {
        let active = app.view == view && app.query.trim().is_empty();
        let count = app.store.count(&view);
        let overdue = if view == View::Reminders {
            app.store.reminder_counts(now_unix()).0
        } else {
            0
        };
        app.hits.push_semantic(
            rect,
            App::view_id(&view),
            HitMeta::button(format!(
                "{}, {} {}{}",
                view.label(&app.store),
                count,
                if count == 1 { "note" } else { "notes" },
                if overdue > 0 {
                    format!(", {overdue} overdue")
                } else {
                    String::new()
                }
            ))
            .role(ui::Role::ListItem)
            .selected(active)
            .group("Library views"),
        );
    }
    if let Some(r) = app.new_notebook_rect {
        app.hits
            .push_semantic(r, "new-notebook", HitMeta::button("New notebook"));
    }
    app.hits.push_semantic(
        new_note_rect(l.list),
        "new-note",
        HitMeta::button("New note")
            .access_key('n')
            .shortcut("Ctrl+N"),
    );
    let search_label = if app.query.is_empty() {
        "Search notes".to_string()
    } else {
        format!("Search notes, {}", app.query)
    };
    app.hits.push_semantic(
        search_rect(l.list),
        "search",
        HitMeta::button(search_label)
            .role(ui::Role::TextField)
            .access_key('f')
            .shortcut("Ctrl+F"),
    );
    // Note cards: one roving list, selection follows focus.
    for (rect, id) in app.card_rects.clone() {
        let Some(note) = app.store.note(id) else {
            continue;
        };
        let mut label = note.display_title().to_string();
        if note.pinned {
            label.push_str(", pinned");
        }
        if note.archived {
            label.push_str(", archived");
        }
        if note.trashed {
            label.push_str(", in Trash");
        }
        if let Some(r) = note.reminder {
            if r.done {
                label.push_str(", reminder done");
            } else if note.reminder_overdue(now_unix()) {
                label.push_str(&format!(", reminder overdue, due {}", due_label(r.at)));
            } else {
                label.push_str(&format!(", reminder due {}", due_label(r.at)));
            }
        }
        let (done, total) = note.checklist_progress();
        if total > 0 {
            label.push_str(&format!(", checklist {done} of {total} done"));
        }
        app.hits.push_semantic(
            rect,
            format!("note:{id}"),
            HitMeta::button(label)
                .role(ui::Role::ListItem)
                .selected(app.selected == Some(id))
                .group("Notes"),
        );
    }
    if let Some(note) = app.selected.and_then(|id| app.store.note(id).cloned()) {
        let title_rect = Rect::new(
            l.editor.x() + 20.0,
            l.editor.y() + 10.0,
            editor_header(l.editor).title_w + 16.0,
            44.0,
        );
        app.hits.push_semantic(
            title_rect,
            "title",
            HitMeta::button(format!("Note title, {}", note.display_title()))
                .role(ui::Role::TextField),
        );
        let actions: [String; 4] = [
            if note.pinned {
                "Unpin note".into()
            } else {
                "Pin note".into()
            },
            if note.trashed || note.archived {
                "Restore note".into()
            } else {
                "Archive note".into()
            },
            if note.trashed && app.confirm_purge == Some(note.id) {
                "Confirm permanent delete".into()
            } else if note.trashed {
                "Delete note permanently".into()
            } else {
                "Move note to Trash".into()
            },
            "Export note as markdown".into(),
        ];
        for (i, label) in actions.iter().enumerate() {
            let mut meta = HitMeta::button(label.clone());
            if i == 0 {
                meta = meta.role(ui::Role::ToggleButton).checked(note.pinned);
            }
            app.hits
                .push_semantic(editor_action_rect(i, l.editor), format!("editor:{i}"), meta);
        }
        if let Some(r) = app.add_tag_rect {
            if app.focus == Focus::Tag {
                app.hits.push_semantic(
                    r,
                    "add-tag",
                    HitMeta::button(format!("New tag, {}", app.tag_input))
                        .role(ui::Role::TextField),
                );
            } else {
                app.hits
                    .push_semantic(r, "add-tag", HitMeta::button("Add tag").access_key('t'));
            }
        }
        // Inspector tabs: tab group, active tab selected.
        for (label, panel, id) in [
            (app.tr(ChromeKey::History), Panel::History, "panel:history"),
            (app.tr(ChromeKey::Links), Panel::Links, "panel:links"),
            (app.tr(ChromeKey::Library), Panel::Library, "panel:library"),
            (
                app.tr(ChromeKey::Organize),
                Panel::Organize,
                "panel:organize",
            ),
            (app.tr(ChromeKey::Remind), Panel::Remind, "panel:remind"),
        ] {
            if let Some((rect, _)) = app.panel_rects.iter().find(|(_, pid)| pid == id) {
                let rect = *rect;
                app.hits.push_semantic(
                    rect,
                    id,
                    HitMeta::button(format!("{label} inspector"))
                        .role(ui::Role::Tab)
                        .selected(app.panel == Some(panel))
                        .group("Inspector panels"),
                );
            }
        }
        // Body editor (below the meta/tag row). Checklist
        // boxes register after it so they win pointer hits.
        let header = editor_header(l.editor);
        let body_rect = Rect::new(
            l.editor.x() + 20.0,
            l.editor.y() + header.body_y - 12.0,
            (l.editor.width() - 40.0).max(80.0),
            (l.editor.height() - header.body_y + 12.0).max(40.0),
        );
        app.hits.push_semantic(
            body_rect,
            "body",
            HitMeta::button(format!("Note body, {}", note.display_title()))
                .role(ui::Role::TextField),
        );
        // Checklist boxes with their item text and state.
        let items: Vec<(bool, String)> = parse_markdown(&note.body)
            .iter()
            .filter_map(|b| match b {
                Block::Checkbox { checked, spans, .. } => Some((
                    *checked,
                    spans.iter().map(|sp| sp.text.as_str()).collect::<String>(),
                )),
                _ => None,
            })
            .collect();
        for (rect, index) in app.checkbox_rects.clone() {
            let (checked, text) = items.get(index).cloned().unwrap_or((false, String::new()));
            let label = if text.trim().is_empty() {
                format!("Checklist item {}", index + 1)
            } else {
                text.trim().to_string()
            };
            app.hits.push_semantic(
                rect,
                format!("checkbox:{index}"),
                HitMeta::button(label)
                    .role(ui::Role::CheckBox)
                    .checked(checked)
                    .group("Checklist"),
            );
        }
    }
    // Open inspector panel controls last (topmost). The
    // panel background is not a control; click() guards it.
    if app.panel.is_some() {
        for (rect, id) in app.panel_rects.clone() {
            if id == "panel:bg" || id.starts_with("panel:") && id != "panel:close" {
                continue;
            }
            let label = panel_label(app, &id);
            let mut meta = HitMeta::button(label);
            if id == "import-path" || id == "sync-path" {
                meta = meta.role(ui::Role::TextField);
            }
            app.hits.push_semantic(rect, id, meta);
        }
    }
}

fn draw(app: &mut App, text: &Text, fb: &mut Framebuffer, w: f32, h: f32, scale: f32) {
    let kind = app.theme.kind;
    // Accessibility settings (high contrast, reduced
    // transparency) resolve through the shared surface.
    let pal = palette_from(app.a11y.palette(kind));
    app.win_w = w;
    app.win_h = h;
    let glass = kind == ThemeKind::Glass;
    let l = layout(w, h);
    let mut p = Painter::new(fb);
    p.set_scale(scale);

    // Background.
    if glass {
        let spal = app.a11y.palette(kind);
        p.rounded_rect_gradient(Rect::new(0.0, 0.0, w, h), 0.0, spal.bg_top, spal.bg_bottom);
    } else {
        p.fill_rect(Rect::new(0.0, 0.0, w, h), pal.list_bg);
    }

    draw_titlebar(app, text, &mut p, &l, &pal, glass, w);
    draw_sidebar(app, text, &mut p, &l, &pal, glass);
    draw_list(app, text, &mut p, &l, &pal, glass);
    draw_editor(app, text, &mut p, &l, &pal, glass);
    draw_panel_tabs(app, text, &mut p, &l, &pal);
    if app.panel.is_some() {
        draw_panel(app, text, &mut p, &l, &pal);
    }

    // Status bar: flat chrome + hairline divider.
    p.fill_rect(l.status, pal.chrome);
    p.fill_rect(Rect::new(0.0, l.status.y(), w, 1.0), pal.divider);
    let status = text.fit(&app.status, 12.0, (w - 470.0).max(80.0));
    text.draw(&mut p, &status, 14.0, h - 10.0, 12.0, pal.on_chrome);
    let right = if app.demo {
        "Demo data  ·  Ctrl+N new  ·  Ctrl+F search"
    } else {
        "Autosaves locally  ·  Ctrl+N new  ·  Ctrl+D duplicate  ·  Ctrl+F search"
    };
    let rw = text.width(right, 12.0);
    if w - rw - 14.0 > 14.0 + text.width(&status, 12.0) + 16.0 {
        text.draw(
            &mut p,
            right,
            w - rw - 14.0,
            h - 10.0,
            12.0,
            pal.on_chrome_muted,
        );
    }
    // One registry for pointer, keyboard and AT: register
    // this frame's controls, sync focus, paint the ring on
    // top, and publish the audited snapshot for the bridge.
    register_hits(app, w, h);
    app.a11y.sync_hits(&app.hits);
    app.a11y.draw_focus_ring(&mut p, &app.a11y.palette(kind));
    if let (Some(node), _issues) = app.a11y.publish("Crabby Notes", Rect::new(0.0, 0.0, w, h)) {
        app.a11y_shared.set(node);
    }
}

fn chrome_panel(p: &mut Painter, r: Rect, fill: Color, glass: bool) {
    if glass {
        p.glass_panel(r, 0.0, fill, 7.0);
    } else {
        p.fill_rect(r, fill);
    }
}

fn draw_titlebar(
    app: &App,
    text: &Text,
    p: &mut Painter,
    l: &Layout,
    pal: &Pal,
    glass: bool,
    w: f32,
) {
    chrome_panel(p, l.title, pal.chrome, glass);
    p.fill_rect(Rect::new(0.0, title_h() - 1.0, w, 1.0), pal.divider);
    let cy = title_h() / 2.0;
    crab_mark(p, Point::new(38.0, cy), 11.0);
    text.draw_styled(p, "Crabby Notes", 66.0, cy + 6.0, 16.0, pal.on_chrome, true);
    let mut x = 66.0 + text.width("Crabby Notes", 16.0) + 14.0;
    if app.demo {
        let label = "DEMO DATA";
        let bw = text.width(label, 10.5) + 16.0;
        p.rounded_rect(Rect::new(x, cy - 10.0, bw, 20.0), 10.0, pal.accent);
        text.draw_styled(p, label, x + 8.0, cy + 3.5, 10.5, Color::WHITE, true);
        x += bw + 12.0;
    }
    let sub = text.fit(
        "Notebooks, tags and markdown — stored locally",
        12.5,
        (w - 560.0).max(0.0),
    );
    if !sub.is_empty() && x + text.width(&sub, 12.5) < w - 262.0 {
        text.draw(p, &sub, x, cy + 4.5, 12.5, pal.on_chrome_muted);
    }
    // Theme segmented control.
    let track = Rect::new(w - 254.0, cy - 17.0, 240.0, 34.0);
    p.rounded_rect(track, 8.0, pal.chip);
    p.border(track, 8.0, 1.0, pal.divider);
    for (i, (label, kind)) in [
        ("Light", ThemeKind::Light),
        ("Dark", ThemeKind::Dark),
        ("Glass", ThemeKind::Glass),
    ]
    .iter()
    .enumerate()
    {
        let r = theme_seg_rect(i, w);
        let active = app.theme.kind == *kind;
        if active {
            p.rounded_rect(r, 6.0, pal.paper);
            p.border(r, 6.0, 1.0, pal.border_strong);
        } else if r.contains(app.hover) {
            p.rounded_rect(r, 6.0, pal.hover);
        }
        let tw = text.width(label, 13.0);
        text.draw_styled(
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
            active,
        );
    }
}

fn nav_row(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    l: &Layout,
    pal: &Pal,
    y: f32,
    view: View,
    label: &str,
    count: usize,
    icon_kind: Option<Icon>,
    dot: Option<Color>,
) {
    let r = Rect::new(
        l.sidebar.x() + 10.0,
        y,
        l.sidebar.width() - 20.0,
        nav_row_h(),
    );
    let active = app.view == view && app.query.trim().is_empty();
    if active {
        // Explorer nav selection: soft tint + accent bar,
        // not a full saturated fill.
        p.rounded_rect(r, 6.0, pal.accent_soft);
        p.rounded_rect(
            Rect::new(r.x() + 3.0, r.y() + 7.0, 3.0, (r.height() - 14.0).max(4.0)),
            1.5,
            pal.accent_ink,
        );
    } else if r.contains(app.hover) {
        p.rounded_rect(r, 6.0, pal.hover);
    }
    if let Some(dot) = dot {
        p.circle(Point::new(r.x() + 20.0, r.center().y), 6.0, dot);
        p.circle_border(
            Point::new(r.x() + 20.0, r.center().y),
            6.0,
            1.2,
            pal.border_strong,
        );
    } else if let Some(kind) = icon_kind {
        icon(
            p,
            kind,
            Point::new(r.x() + 20.0, r.center().y),
            8.0,
            pal.on_chrome,
        );
    }
    let label = text.fit(label, 13.5, r.width() - 84.0);
    text.draw_styled(
        p,
        &label,
        r.x() + 38.0,
        r.center().y + 4.5,
        13.5,
        pal.on_chrome,
        active,
    );
    let count_s = count.to_string();
    let cw = text.width(&count_s, 12.0);
    text.draw(
        p,
        &count_s,
        r.right() - cw - 12.0,
        r.center().y + 4.0,
        12.0,
        pal.on_chrome_muted,
    );
    app.nav_rects.push((r, view));
}

fn section_label(text: &Text, p: &mut Painter, pal: &Pal, x: f32, y: f32, label: &str) {
    text.draw_styled(p, label, x, y, 10.5, pal.on_chrome_muted, true);
}

fn draw_sidebar(app: &mut App, text: &Text, p: &mut Painter, l: &Layout, pal: &Pal, glass: bool) {
    chrome_panel(p, l.sidebar, pal.sidebar, glass);
    p.fill_rect(
        Rect::new(
            l.sidebar.right() - 1.0,
            l.sidebar.y(),
            1.0,
            l.sidebar.height(),
        ),
        pal.divider,
    );
    app.nav_rects.clear();
    let x = l.sidebar.x() + 20.0;
    let mut y = l.sidebar.y() + 16.0;

    section_label(
        text,
        p,
        pal,
        x,
        y + 10.0,
        &app.tr(ChromeKey::Library).to_uppercase(),
    );
    y += 22.0;
    let rows: [(View, &str, Icon); 4] = [
        (View::All, app.tr(ChromeKey::AllNotes), Icon::Note),
        (View::Pinned, app.tr(ChromeKey::Pinned), Icon::Pin),
        (View::Reminders, app.tr(ChromeKey::Reminders), Icon::Bell),
        (View::Unfiled, app.tr(ChromeKey::Unfiled), Icon::Book),
    ];
    for (view, label, ic) in rows {
        let count = app.store.count(&view);
        nav_row(app, text, p, l, pal, y, view, label, count, Some(ic), None);
        y += nav_row_h() + 4.0;
    }

    y += 12.0;
    section_label(text, p, pal, x, y + 10.0, app.tr(ChromeKey::Notebooks));
    let nb_rect = new_notebook_rect(l.sidebar, y);
    app.new_notebook_rect = Some(nb_rect);
    p.rounded_rect(
        nb_rect,
        6.0,
        if nb_rect.contains(app.hover) {
            pal.hover
        } else {
            pal.chip
        },
    );
    p.border(nb_rect, 6.0, 1.0, pal.divider);
    text.draw_styled(
        p,
        app.tr(ChromeKey::NewNotebook),
        nb_rect.x() + 10.0,
        nb_rect.center().y + 4.0,
        11.5,
        pal.on_chrome,
        true,
    );
    y += 22.0;
    let notebooks = app.store.notebooks.clone();
    if notebooks.is_empty() {
        text.draw(
            p,
            app.tr(ChromeKey::NoNotebooks),
            x + 8.0,
            y + 18.0,
            12.5,
            pal.on_chrome_muted,
        );
        y += 30.0;
    }
    let bottom_limit = l.sidebar.bottom() - (nav_row_h() * 2.0 + 28.0);
    for nb in &notebooks {
        if y + nav_row_h() > bottom_limit {
            break;
        }
        let count = app.store.notebook_note_count(nb.id);
        nav_row(
            app,
            text,
            p,
            l,
            pal,
            y,
            View::Notebook(nb.id),
            &nb.name,
            count,
            None,
            Some(hex(nb.color_rgb)),
        );
        y += nav_row_h() + 4.0;
    }

    y += 12.0;
    // Short windows: skip the Tags section entirely rather
    // than painting it under Archived/Trash pinned below.
    let show_tags = y + 22.0 + nav_row_h() <= bottom_limit;
    if show_tags {
        section_label(text, p, pal, x, y + 10.0, app.tr(ChromeKey::Tags));
    }
    y += 22.0;
    let tags = if show_tags {
        app.store.tag_counts()
    } else {
        Vec::new()
    };
    if show_tags && tags.is_empty() {
        text.draw(
            p,
            app.tr(ChromeKey::NoTags),
            x + 8.0,
            y + 18.0,
            12.5,
            pal.on_chrome_muted,
        );
        y += 30.0;
    }
    for (tag, count) in tags.iter().take(6) {
        if y + nav_row_h() > bottom_limit {
            break;
        }
        nav_row(
            app,
            text,
            p,
            l,
            pal,
            y,
            View::Tag(tag.clone()),
            &format!("#{tag}"),
            *count,
            Some(Icon::Tag),
            None,
        );
        y += nav_row_h() + 4.0;
    }

    // Archived / Trash pinned to the bottom of the sidebar.
    let bottom = l.sidebar.bottom() - (nav_row_h() * 2.0 + 20.0);
    p.fill_rect(
        Rect::new(
            l.sidebar.x() + 16.0,
            bottom - 8.0,
            l.sidebar.width() - 32.0,
            1.0,
        ),
        pal.divider,
    );
    let archived = app.store.count(&View::Archived);
    nav_row(
        app,
        text,
        p,
        l,
        pal,
        bottom,
        View::Archived,
        app.tr(ChromeKey::Archived),
        archived,
        Some(Icon::Archive),
        None,
    );
    let trash = app.store.count(&View::Trash);
    nav_row(
        app,
        text,
        p,
        l,
        pal,
        bottom + nav_row_h() + 6.0,
        View::Trash,
        app.tr(ChromeKey::Trash),
        trash,
        Some(Icon::Trash),
        None,
    );
}

fn draw_list(app: &mut App, text: &Text, p: &mut Painter, l: &Layout, pal: &Pal, glass: bool) {
    chrome_panel(p, l.list, pal.list_bg, glass);
    p.fill_rect(
        Rect::new(l.list.right() - 1.0, l.list.y(), 1.0, l.list.height()),
        pal.border,
    );
    app.card_rects.clear();

    let searching = !app.query.trim().is_empty();
    let heading = if searching {
        app.tr(ChromeKey::SearchResults).to_string()
    } else {
        match &app.view {
            View::All => app.tr(ChromeKey::AllNotes).to_string(),
            View::Pinned => app.tr(ChromeKey::Pinned).to_string(),
            View::Reminders => app.tr(ChromeKey::Reminders).to_string(),
            View::Unfiled => app.tr(ChromeKey::Unfiled).to_string(),
            View::Archived => app.tr(ChromeKey::Archived).to_string(),
            View::Trash => app.tr(ChromeKey::Trash).to_string(),
            View::Notebook(_) | View::Tag(_) => app.view.label(&app.store),
        }
    };
    let ids = app.visible_ids();
    let heading = text.fit(
        &heading,
        19.0,
        (new_note_rect(l.list).x() - l.list.x() - 24.0).max(40.0),
    );
    text.draw_styled(
        p,
        &heading,
        l.list.x() + 16.0,
        l.list.y() + 14.0 + control_h() * 0.55,
        19.0,
        pal.ink,
        true,
    );
    let count_label = format!(
        "{} {}  ·  {}",
        ids.len(),
        if ids.len() == 1 {
            app.tr(ChromeKey::NoteSingular)
        } else {
            app.tr(ChromeKey::NotePlural)
        },
        if app.view == View::Reminders && !searching {
            // Due order + overdue count, not the Organize sort.
            let (overdue, soon, _) = app.store.reminder_counts(now_unix());
            if overdue > 0 {
                format!("{}: {overdue}", app.tr(ChromeKey::Overdue))
            } else if soon > 0 {
                format!("{}: {soon}", app.tr(ChromeKey::DueSoon))
            } else {
                app.tr(ChromeKey::Upcoming).to_string()
            }
        } else {
            match app.sort {
                SortOrder::UpdatedDesc => app.tr(ChromeKey::SortUpdated),
                SortOrder::CreatedDesc => app.tr(ChromeKey::SortCreated),
                SortOrder::TitleAsc => app.tr(ChromeKey::SortTitle),
                SortOrder::WordsDesc => app.tr(ChromeKey::SortWords),
            }
            .to_string()
        }
    );
    let count_label = text.fit(&count_label, 12.0, (l.list.width() - 32.0).max(40.0));
    text.draw(
        p,
        &count_label,
        l.list.x() + 16.0,
        l.list.y() + 18.0 + control_h(),
        12.0,
        pal.muted,
    );

    // New Note button.
    let nr = new_note_rect(l.list);
    p.rounded_rect(
        nr,
        8.0,
        if nr.contains(app.hover) {
            pal.accent_ink
        } else {
            pal.accent
        },
    );
    icon(
        p,
        Icon::Plus,
        Point::new(nr.x() + 18.0, nr.center().y),
        6.0,
        Color::WHITE,
    );
    text.draw_styled(
        p,
        app.tr(ChromeKey::NewNote),
        nr.x() + 32.0,
        nr.center().y + 4.5,
        13.5,
        Color::WHITE,
        true,
    );

    // Search field.
    let sr = search_rect(l.list);
    p.rounded_rect(sr, 9.0, pal.field);
    p.border(
        sr,
        9.0,
        if app.focus == Focus::Search { 2.0 } else { 1.0 },
        if app.focus == Focus::Search {
            CRAB
        } else {
            pal.border
        },
    );
    icon(
        p,
        Icon::Search,
        Point::new(sr.x() + 20.0, sr.center().y),
        7.5,
        pal.faint,
    );
    if app.query.is_empty() {
        let placeholder = text.fit(
            &format!("{}, #tags, is:pinned…", app.tr(ChromeKey::SearchNotes)),
            13.0,
            (sr.width() - 52.0).max(40.0),
        );
        text.draw(
            p,
            &placeholder,
            sr.x() + 38.0,
            sr.center().y + 4.5,
            13.0,
            pal.faint,
        );
    } else {
        let q = text.fit(&app.query, 13.5, sr.width() - 52.0);
        text.draw(p, &q, sr.x() + 38.0, sr.center().y + 4.5, 13.5, pal.ink);
    }

    // Cards.
    let top = search_rect(l.list).bottom() + 12.0;
    let card_h = card_h();
    let gap = crabby_suite_ui::density_metrics().card_gap;
    let visible = (((l.list.bottom() - top - 10.0) / (card_h + gap)).floor() as usize).max(1);
    app.list_scroll = app.list_scroll.min(ids.len().saturating_sub(1));
    if ids.is_empty() {
        let msg = if searching {
            app.tr(ChromeKey::NoSearchMatches)
        } else {
            app.tr(ChromeKey::NothingHere)
        };
        for (i, line) in text
            .wrap_plain(msg, 13.0, l.list.width() - 48.0, 3)
            .iter()
            .enumerate()
        {
            text.draw(
                p,
                line,
                l.list.x() + 24.0,
                top + 28.0 + i as f32 * 19.0,
                13.0,
                pal.muted,
            );
        }
        return;
    }
    let now = now_unix();
    for (slot, id) in ids.iter().skip(app.list_scroll).take(visible).enumerate() {
        let Some(note) = app.store.note(*id).cloned() else {
            continue;
        };
        let r = Rect::new(
            l.list.x() + 14.0,
            top + slot as f32 * (card_h + gap),
            l.list.width() - 28.0,
            card_h,
        );
        let selected = app.selected == Some(*id);
        let spal = app.a11y.palette(app.theme.kind);
        if selected {
            suite::card_selected(p, r, &spal, glass);
        } else {
            suite::card(p, r, &spal, glass);
        }
        if note.pinned {
            icon(
                p,
                Icon::Pin,
                Point::new(r.right() - 18.0, r.y() + 18.0),
                7.0,
                CRAB,
            );
        }
        let title = text.fit(
            note.display_title(),
            14.5,
            r.width() - (if note.pinned { 52.0 } else { 28.0 }),
        );
        text.draw_styled(
            p,
            &title,
            r.x() + 14.0,
            r.y() + 24.0 * text_scale(),
            14.5,
            pal.ink,
            true,
        );
        // Searching shows the ranked hit snippet (centred on the
        // match) instead of the generic excerpt, plus its score
        // in the meta row below.
        let hit = if searching {
            app.index
                .search(&app.query)
                .into_iter()
                .find(|h| h.note_id == note.id)
        } else {
            None
        };
        let excerpt = match &hit {
            Some(h) if !h.snippet.trim().is_empty() => h.snippet.clone(),
            _ => note.excerpt(150),
        };
        for (i, line) in text
            .wrap_plain(&excerpt, 12.5, r.width() - 28.0, 2)
            .iter()
            .enumerate()
        {
            text.draw(
                p,
                line,
                r.x() + 14.0,
                r.y() + (44.0 + i as f32 * 17.0) * text_scale(),
                12.5,
                pal.muted,
            );
        }
        // Meta row: date, notebook, first tag, checklist progress.
        let mut meta = relative_date(now, note.updated_at);
        if let Some(h) = &hit {
            // Search cards prioritise the score over notebook/tag
            // so it never truncates against the checklist bar.
            meta.push_str(&format!("  ·  score {:.0}", h.score));
            if note.archived {
                meta.push_str("  ·  Archived");
            }
        } else {
            if let Some(nb) = note.notebook_id.and_then(|nb| app.store.notebook(nb)) {
                meta.push_str(&format!("  ·  {}", nb.name));
            }
            if let Some(tag) = note.tags.first() {
                meta.push_str(&format!("  ·  #{tag}"));
            }
            if note.archived {
                meta.push_str("  ·  Archived");
            }
        }
        if let Some(r) = note.reminder {
            if !r.done {
                let state = if note.reminder_overdue(now) {
                    app.tr(ChromeKey::Overdue)
                } else {
                    app.tr(ChromeKey::Remind)
                };
                meta.push_str(&format!("  ·  {state} {}", crabby_notes::civil_date(r.at)));
            }
        }
        let (done, total) = note.checklist_progress();
        // Reserve exactly what the progress bar + label need at
        // the current scale; a fixed reserve overlapped the bar
        // at 150%.
        let reserve = if total > 0 {
            14.0 + 58.0 + text.width(&format!("{done}/{total}"), 11.5) + 18.0
        } else {
            28.0
        };
        let meta = text.fit(&meta, 11.5, (r.width() - reserve).max(0.0));
        let meta_color = if note.reminder_overdue(now) {
            hex(0xdc2626)
        } else {
            pal.faint
        };
        text.draw(p, &meta, r.x() + 14.0, r.bottom() - 12.0, 11.5, meta_color);
        if total > 0 {
            let label = format!("{done}/{total}");
            let lw = text.width(&label, 11.5);
            let bar = Rect::new(r.right() - 14.0 - lw - 58.0, r.bottom() - 19.0, 50.0, 6.0);
            p.rounded_rect(bar, 3.0, pal.chip);
            if done > 0 {
                p.rounded_rect(
                    Rect::new(
                        bar.x(),
                        bar.y(),
                        bar.width() * done as f32 / total as f32,
                        bar.height(),
                    ),
                    3.0,
                    Color::rgb(0x1f, 0x9d, 0x6b),
                );
            }
            text.draw(
                p,
                &label,
                r.right() - 14.0 - lw,
                r.bottom() - 12.0,
                11.5,
                pal.muted,
            );
        }
        app.card_rects.push((r, *id));
    }
    if ids.len() > visible {
        let label = format!(
            "{} of {} — scroll for more",
            visible.min(ids.len()),
            ids.len()
        );
        let lw = text.width(&label, 11.0);
        text.draw(
            p,
            &label,
            l.list.center().x - lw / 2.0,
            l.list.bottom() - 8.0,
            11.0,
            pal.faint,
        );
    }
}

fn draw_editor(app: &mut App, text: &Text, p: &mut Painter, l: &Layout, pal: &Pal, glass: bool) {
    // Editor paper is opaque in every theme, Glass included.
    p.fill_rect(l.editor, pal.paper);
    app.checkbox_rects.clear();
    app.add_tag_rect = None;
    let Some(note) = app.selected.and_then(|id| app.store.note(id).cloned()) else {
        crab_mark(
            p,
            Point::new(l.editor.center().x, l.editor.center().y - 60.0),
            26.0,
        );
        let msg = app.tr(ChromeKey::SelectNote);
        let mw = text.width(msg, 15.0);
        text.draw(
            p,
            msg,
            l.editor.center().x - mw / 2.0,
            l.editor.center().y + 24.0,
            15.0,
            pal.muted,
        );
        return;
    };
    let x = l.editor.x() + 28.0;
    let content_w = (l.editor.width() - 56.0).max(160.0);

    // Title (editable field).
    let header = editor_header(l.editor);
    let title_w = header.title_w;
    if app.focus == Focus::Title {
        p.border(
            Rect::new(x - 8.0, l.editor.y() + 10.0, title_w + 16.0, 44.0),
            8.0,
            2.0,
            CRAB,
        );
    }
    let title = text.fit(note.display_title(), 24.0, title_w);
    text.draw_styled(p, &title, x, l.editor.y() + 40.0, 24.0, pal.ink, true);
    if app.focus == Focus::Title {
        let before = &app.title_buf.text()[..app.title_buf.cursor()];
        let cx = x + text.width(before, 24.0).min(title_w);
        p.fill_rect(Rect::new(cx + 1.0, l.editor.y() + 18.0, 2.0, 26.0), CRAB);
    }

    // Action buttons.
    let actions: [(&str, Icon); 4] = [
        (
            if note.pinned {
                app.tr(ChromeKey::Unpin)
            } else {
                app.tr(ChromeKey::Pin)
            },
            Icon::Pin,
        ),
        (
            if note.trashed || note.archived {
                app.tr(ChromeKey::Restore)
            } else {
                app.tr(ChromeKey::Archive)
            },
            if note.trashed || note.archived {
                Icon::Restore
            } else {
                Icon::Archive
            },
        ),
        (
            if note.trashed && app.confirm_purge == Some(note.id) {
                app.tr(ChromeKey::ConfirmDelete)
            } else if note.trashed {
                app.tr(ChromeKey::Delete)
            } else {
                app.tr(ChromeKey::TrashAction)
            },
            Icon::Trash,
        ),
        (app.tr(ChromeKey::Export), Icon::Export),
    ];
    for (i, (label, ic)) in actions.iter().enumerate() {
        let r = editor_action_rect(i, l.editor);
        let danger = i == 2;
        p.rounded_rect(
            r,
            8.0,
            if r.contains(app.hover) {
                pal.chip
            } else {
                pal.card
            },
        );
        p.border(r, 8.0, 1.0, pal.border);
        let color = if danger { hex(0xdc2626) } else { pal.muted };
        if r.width() < 64.0 {
            // Icon-only at the narrowest widths; the semantic
            // hit label still names the action for AT/keyboard.
            icon(p, *ic, r.center(), 7.0, color);
        } else {
            icon(p, *ic, Point::new(r.x() + 17.0, r.center().y), 7.0, color);
            let label = text.fit(label, 12.5, r.width() - 36.0);
            text.draw(
                p,
                &label,
                r.x() + 30.0,
                r.center().y + 4.5,
                12.5,
                if danger { color } else { pal.ink },
            );
        }
    }

    // Meta line + tag chips.
    let now = now_unix();
    let mut meta = format!(
        "{} {}  ·  {} {}",
        app.tr(ChromeKey::Edited),
        relative_date(now, note.updated_at),
        note.word_count(),
        app.tr(ChromeKey::Words).to_lowercase()
    );
    if let Some(nb) = note.notebook_id.and_then(|id| app.store.notebook(id)) {
        meta = format!("{}  ·  {}", nb.name, meta);
    }
    if note.trashed {
        meta.push_str("  ·  In Trash");
    } else if note.archived {
        meta.push_str("  ·  Archived");
    }
    let meta = text.fit(&meta, 12.5, content_w);
    text.draw(p, &meta, x, l.editor.y() + header.meta_y, 12.5, pal.muted);
    let mut chip_x = x;
    let chip_y = l.editor.y() + header.chip_y;
    // Wide mode shares this row with the inspector tabs:
    // tags stop before them. Compact tabs sit below, so the
    // tag row keeps the full content width.
    let chip_limit = if header.compact {
        x + content_w
    } else {
        (l.editor.right() - 28.0 - panel_tabs_width(app, text) - 16.0).max(x)
    };
    let mut hidden_tags = 0usize;
    for tag in &note.tags {
        let label = format!("#{tag}");
        // Reserve room for the "+ Tag" chip (and an overflow
        // count) so narrow widths never silently drop either.
        if chip_x + text.width(&label, 11.5) + 18.0 + 76.0 > chip_limit {
            hidden_tags += 1;
            continue;
        }
        chip_x += chip(text, p, &label, chip_x, chip_y, pal) + 8.0;
    }
    if hidden_tags > 0 {
        let label = format!("+{hidden_tags}");
        if chip_x + text.width(&label, 11.5) + 18.0 <= chip_limit {
            chip_x += chip(text, p, &label, chip_x, chip_y, pal) + 8.0;
        }
    }
    if app.demo {
        let label = app.tr(ChromeKey::DemoNote);
        if chip_x + text.width(label, 11.5) + 18.0 <= chip_limit {
            chip_x += chip(text, p, label, chip_x, chip_y, pal) + 8.0;
        }
    }
    // "+ Tag" chip (or the tag being typed).
    {
        let label = if app.focus == Focus::Tag {
            format!("#{}|", app.tag_input)
        } else {
            app.tr(ChromeKey::AddTag).to_string()
        };
        let w = text.width(&label, 11.5) + 18.0;
        if chip_x + w <= chip_limit {
            let r = Rect::new(chip_x, chip_y, w, 22.0);
            app.add_tag_rect = Some(r);
            p.rounded_rect(
                r,
                11.0,
                if app.focus == Focus::Tag {
                    CRAB.with_alpha(36)
                } else if r.contains(app.hover) {
                    pal.border
                } else {
                    pal.chip
                },
            );
            if app.focus == Focus::Tag {
                p.border(r, 11.0, 1.5, CRAB);
            }
            text.draw(p, &label, chip_x + 9.0, chip_y + 15.5, 11.5, pal.ink);
        } else {
            app.add_tag_rect = None;
        }
    }
    p.fill_rect(
        Rect::new(x, l.editor.y() + header.divider_y, content_w, 1.0),
        pal.border,
    );

    // Body blocks, clipped and scrolled.
    let body_top = l.editor.y() + header.body_y;
    let attach_h = if note.attachments.is_empty() {
        0.0
    } else {
        44.0
    };
    // Link-graph strip (wiki links / backlinks / related) is
    // always reserved so the body never jumps when it appears.
    let link_h = 38.0;
    let body_rect = Rect::new(
        l.editor.x(),
        body_top,
        l.editor.width(),
        (l.editor.bottom() - body_top - attach_h - link_h).max(40.0),
    );
    p.push_clip(body_rect);
    if app.focus == Focus::Body {
        // Editing shows the markdown source with a real cursor;
        // Esc returns to the rendered preview below. Long lines
        // scroll horizontally to follow the cursor.
        let line_h = 21.0 * crabby_suite_ui::current_density().text().max(0.85);
        let cursor_line = app.body_buf.cursor_line();
        let visible_lines = ((body_rect.height() - 30.0) / line_h).floor().max(1.0) as usize;
        let first_line = cursor_line.saturating_sub(visible_lines.saturating_sub(2));
        let mut y = body_top + 22.0;
        for (i, line) in app.body_buf.text().split('\n').enumerate() {
            if i < first_line {
                continue;
            }
            if y > body_rect.bottom() - 24.0 {
                break;
            }
            if i == cursor_line {
                p.rounded_rect(
                    Rect::new(x - 8.0, y - line_h + 6.0, content_w + 16.0, line_h),
                    6.0,
                    CRAB.with_alpha(22),
                );
                let before = &app.body_buf.text()[app.body_buf.line_start()..app.body_buf.cursor()];
                let cursor_x = text.width(before, 14.0);
                let offset = (cursor_x - (content_w - 24.0)).max(0.0);
                text.draw(p, line, x - offset, y, 14.0, pal.ink);
                p.fill_rect(
                    Rect::new(x + cursor_x - offset + 1.0, y - 15.0, 2.0, 19.0),
                    CRAB,
                );
            } else {
                let shown = text.fit(line, 14.0, content_w);
                text.draw(p, &shown, x, y, 14.0, pal.muted);
            }
            y += line_h;
        }
        text.draw(
            p,
            "Editing markdown source — Esc for preview, Ctrl+Z undo",
            x,
            body_rect.bottom() - 8.0,
            12.0,
            pal.faint,
        );
    } else {
        let mut y = body_top + 8.0 - app.editor_scroll;
        for block in parse_markdown(&note.body) {
            y = draw_block(app, text, p, &block, x, y, content_w, pal, body_rect);
            if y > body_rect.bottom() + 80.0 {
                break;
            }
        }
    }
    p.pop_clip();

    // Link strip: outgoing/backlink counts + top related note.
    {
        let strip = Rect::new(
            x,
            l.editor.bottom() - attach_h - link_h + 4.0,
            content_w,
            30.0,
        );
        p.rounded_rect(strip, 8.0, pal.chip);
        p.fill_rect(Rect::new(strip.x(), strip.y() + 6.0, 3.0, 18.0), CRAB);
        let mut label = link_summary(&app.store, note.id);
        if let Some(rel) = related_notes(&app.store, note.id, 1).first() {
            label += &format!("  ·  Related: {}", rel.title);
        }
        let label = text.fit(&label, 12.0, strip.width() - 28.0);
        text.draw(
            p,
            &label,
            strip.x() + 14.0,
            strip.center().y + 4.0,
            12.0,
            pal.ink,
        );
    }

    // Attachments footer (metadata model; files live beside the store).
    if !note.attachments.is_empty() {
        let fy = l.editor.bottom() - 40.0;
        p.fill_rect(Rect::new(x, fy - 8.0, content_w, 1.0), pal.border);
        let mut ax = x;
        for att in &note.attachments {
            let label = format!("{}  ·  {}", att.file_name, att.size_label());
            let w = text.width(&label, 12.0) + 40.0;
            if ax + w > x + content_w {
                break;
            }
            let r = Rect::new(ax, fy, w, 28.0);
            p.rounded_rect(r, 8.0, pal.chip);
            icon(
                p,
                Icon::Note,
                Point::new(r.x() + 15.0, r.center().y),
                6.5,
                pal.muted,
            );
            text.draw(p, &label, r.x() + 28.0, r.center().y + 4.0, 12.0, pal.ink);
            ax += w + 10.0;
        }
    }
    let _ = glass;
}

// ---------- inspector panels (History / Links / Library) ----------

fn panel_tab_labels(app: &App) -> [(&str, Panel, &'static str); 6] {
    [
        (app.tr(ChromeKey::History), Panel::History, "panel:history"),
        (app.tr(ChromeKey::Links), Panel::Links, "panel:links"),
        (app.tr(ChromeKey::Library), Panel::Library, "panel:library"),
        (
            app.tr(ChromeKey::Organize),
            Panel::Organize,
            "panel:organize",
        ),
        (app.tr(ChromeKey::Remind), Panel::Remind, "panel:remind"),
        ("Health", Panel::Health, "panel:health"),
    ]
}
/// Painted width of all six inspector tabs incl. gaps, so the
/// tag row can reserve it in wide mode instead of sliding
/// under the tabs.
fn panel_tabs_width(app: &App, text: &Text) -> f32 {
    panel_tab_labels(app)
        .iter()
        .map(|(label, _, _)| text.width(label, 11.5) + 20.0)
        .sum::<f32>()
        + 8.0 * 5.0
}

/// History / Links / Library chips at the right of the tag row
/// (own wrapping row(s) under the tags when compact).
fn draw_panel_tabs(app: &mut App, text: &Text, p: &mut Painter, l: &Layout, pal: &Pal) {
    app.panel_rects.retain(|(_, id)| !id.starts_with("panel:"));
    if app.selected.is_none() {
        return;
    }
    let labels: Vec<(String, Panel, &str)> = panel_tab_labels(app)
        .into_iter()
        .map(|(label, panel, id)| (label.to_string(), panel, id))
        .collect();
    let header = editor_header(l.editor);
    // Compact: tabs get their own row(s) under the tags,
    // left-aligned and wrapping; wide: right-aligned on the
    // tag row as before.
    let mut x = if header.compact {
        l.editor.x() + 28.0
    } else {
        l.editor.right() - 28.0
    };
    let mut tab_y = l.editor.y() + header.tab_y;
    let ordered: Vec<_> = if header.compact {
        labels.iter().collect()
    } else {
        labels.iter().rev().collect()
    };
    for (label, panel, id) in ordered {
        let w = text.width(label, 11.5) + 20.0;
        if header.compact {
            if x + w > l.editor.right() - 28.0 && x > l.editor.x() + 28.0 {
                x = l.editor.x() + 28.0;
                tab_y += 28.0;
            }
        } else {
            x -= w;
        }
        let r = Rect::new(x, tab_y, w, 22.0);
        let active = app.panel == Some(*panel);
        p.rounded_rect(
            r,
            11.0,
            if active {
                CRAB
            } else if r.contains(app.hover) {
                pal.border
            } else {
                pal.chip
            },
        );
        text.draw_styled(
            p,
            label,
            r.x() + 10.0,
            r.y() + 15.5,
            11.5,
            if active { Color::WHITE } else { pal.ink },
            active,
        );
        app.panel_rects.push((r, id.to_string()));
        if header.compact {
            x += w + 8.0;
        } else {
            x -= 8.0;
        }
    }
}

fn panel_button(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    r: Rect,
    label: &str,
    id: String,
    pal: &Pal,
    accent: bool,
) {
    p.rounded_rect(
        r,
        8.0,
        if accent {
            CRAB
        } else if r.contains(app.hover) {
            pal.chip
        } else {
            pal.card
        },
    );
    p.border(r, 8.0, 1.0, pal.border);
    let shown = text.fit(label, 12.0, r.width() - 16.0);
    let tw = text.width(&shown, 12.0);
    text.draw_styled(
        p,
        &shown,
        r.center().x - tw / 2.0,
        r.center().y + 4.0,
        12.0,
        if accent { Color::WHITE } else { pal.ink },
        accent,
    );
    app.panel_rects.push((r, id));
}

fn panel_heading(text: &Text, p: &mut Painter, x: f32, y: f32, label: &str, pal: &Pal) {
    p.fill_rect(Rect::new(x, y - 11.0, 3.0, 14.0), CRAB);
    text.draw_styled(p, label, x + 10.0, y, 12.5, pal.ink, true);
}

fn panel_row(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    r: Rect,
    title: &str,
    sub: &str,
    goto: Option<Id>,
    pal: &Pal,
) {
    p.rounded_rect(
        r,
        9.0,
        if goto.is_some() && r.contains(app.hover) {
            pal.chip
        } else {
            pal.card
        },
    );
    p.border(r, 9.0, 1.0, pal.border);
    let title = text.fit(title, 13.0, r.width() - 24.0);
    text.draw_styled(p, &title, r.x() + 12.0, r.y() + 21.0, 13.0, pal.ink, true);
    let sub = text.fit(sub, 11.5, r.width() - 24.0);
    text.draw(p, &sub, r.x() + 12.0, r.y() + 39.0, 11.5, pal.muted);
    if let Some(id) = goto {
        app.panel_rects.push((r, format!("goto:{id}")));
    }
}

fn draw_panel(app: &mut App, text: &Text, p: &mut Painter, l: &Layout, pal: &Pal) {
    // Opaque inspector card over the editor's right side (Glass
    // included: panels stay readable, like the editor paper).
    app.panel_rects.retain(|(_, id)| id.starts_with("panel:"));
    let panel = app.panel.unwrap();
    let w = 392.0f32.min(l.editor.width() - 32.0);
    let header = editor_header(l.editor);
    let r = Rect::new(
        l.editor.right() - w - 16.0,
        l.editor.y() + header.panel_y,
        w,
        (l.editor.height() - header.panel_y - 16.0).max(80.0),
    );
    p.shadow(
        r,
        14.0,
        Point::new(0.0, 5.0),
        14.0,
        Color::BLACK.with_alpha(70),
    );
    p.rounded_rect(r, 14.0, pal.paper);
    p.border(r, 14.0, 1.2, pal.border);
    // Background hit first so panel clicks never fall through
    // to the editor underneath; buttons pushed later win.
    app.panel_rects.push((r, "panel:bg".into()));
    let title = match panel {
        Panel::History => app.tr(ChromeKey::RevisionHistory),
        Panel::Links => app.tr(ChromeKey::LinksAndRelated),
        Panel::Library => app.tr(ChromeKey::LibraryAndExport),
        Panel::Organize => app.tr(ChromeKey::Organize),
        Panel::Remind => app.tr(ChromeKey::Reminders),
        Panel::Health => app.tr(ChromeKey::LibraryHealth),
    };
    text.draw_styled(p, title, r.x() + 18.0, r.y() + 30.0, 16.0, pal.ink, true);
    let close = Rect::new(r.right() - 80.0, r.y() + 12.0, 62.0, 28.0);
    panel_button(
        app,
        text,
        p,
        close,
        app.tr(ChromeKey::Close),
        "panel:close".into(),
        pal,
        false,
    );
    // Widen the close hit label area visually via text already fit.
    let x = r.x() + 18.0;
    let inner_w = w - 36.0;
    let mut y = r.y() + 52.0;
    let note_id = app.selected;
    match panel {
        Panel::History => {
            let Some(note_id) = note_id else { return };
            let revs: Vec<_> = app
                .store
                .revisions_for(note_id)
                .into_iter()
                .cloned()
                .collect();
            text.draw(
                p,
                &text.fit(
                    "Auto-snapshots per edit session; restore is undoable.",
                    11.5,
                    inner_w,
                ),
                x,
                y,
                11.5,
                pal.muted,
            );
            y += 14.0;
            panel_button(
                app,
                text,
                p,
                Rect::new(x, y, inner_w, 34.0),
                app.tr(ChromeKey::SnapshotNow),
                "rev:snapshot".into(),
                pal,
                true,
            );
            y += 48.0;
            if revs.is_empty() {
                text.draw(
                    p,
                    "No revisions yet. Edit the note or snapshot it.",
                    x,
                    y + 16.0,
                    12.5,
                    pal.muted,
                );
                return;
            }
            for rev in revs.iter().take(4) {
                let diff = app
                    .store
                    .diff_revision(note_id, rev.id)
                    .map(|d| {
                        if d.is_empty() {
                            "identical to current".to_string()
                        } else {
                            format!("{} vs current", d.summary())
                        }
                    })
                    .unwrap_or_default();
                let row = Rect::new(x, y, inner_w, 92.0);
                p.rounded_rect(row, 10.0, pal.card);
                p.border(row, 10.0, 1.0, pal.border);
                let label = format!(
                    "{}{}",
                    rev.display_label(),
                    if rev.pinned { "  ·  pinned" } else { "" }
                );
                text.draw_styled(
                    p,
                    &text.fit(&label, 13.5, inner_w - 24.0),
                    x + 12.0,
                    y + 22.0,
                    13.5,
                    pal.ink,
                    true,
                );
                let sub = format!(
                    "{}  ·  {} words  ·  {}",
                    relative_date(now_unix(), rev.saved_at),
                    rev.word_count(),
                    diff
                );
                text.draw(
                    p,
                    &text.fit(&sub, 11.5, inner_w - 24.0),
                    x + 12.0,
                    y + 41.0,
                    11.5,
                    pal.muted,
                );
                let bw = (inner_w - 24.0 - 16.0) / 3.0;
                for (i, (label, action)) in [
                    (app.tr(ChromeKey::Restore), "restore"),
                    (app.tr(ChromeKey::RestoreCopy), "copy"),
                    (
                        if rev.pinned {
                            app.tr(ChromeKey::Unpin)
                        } else {
                            app.tr(ChromeKey::Pin)
                        },
                        "pin",
                    ),
                ]
                .iter()
                .enumerate()
                {
                    panel_button(
                        app,
                        text,
                        p,
                        Rect::new(x + 12.0 + i as f32 * (bw + 8.0), y + 50.0, bw, 30.0),
                        label,
                        format!("rev-{action}:{}", rev.id),
                        pal,
                        false,
                    );
                }
                y += 102.0;
                if y + 92.0 > r.bottom() - 12.0 {
                    break;
                }
            }
            if revs.len() > 4 {
                text.draw(
                    p,
                    &format!("{} revisions total (newest first)", revs.len()),
                    x,
                    y + 14.0,
                    11.5,
                    pal.faint,
                );
            }
        }
        Panel::Links => {
            let Some(note_id) = note_id else { return };
            panel_heading(text, p, x, y + 8.0, app.tr(ChromeKey::Outgoing), pal);
            y += 18.0;
            let outs = outgoing_links(&app.store, note_id);
            if outs.is_empty() {
                text.draw(
                    p,
                    "No [[wiki links]] in this note.",
                    x,
                    y + 14.0,
                    12.0,
                    pal.muted,
                );
                y += 28.0;
            }
            for link in outs.iter().take(3) {
                let (sub, goto) = match &link.resolution {
                    Resolution::Resolved(id) => ("resolved — click to open".to_string(), Some(*id)),
                    Resolution::Unresolved => ("broken: no note with this title".to_string(), None),
                    Resolution::Ambiguous(ids) => (
                        format!("ambiguous: {} notes share this title", ids.len()),
                        None,
                    ),
                };
                panel_row(
                    app,
                    text,
                    p,
                    Rect::new(x, y, inner_w, 48.0),
                    &link.link.target,
                    &sub,
                    goto,
                    pal,
                );
                y += 56.0;
            }
            panel_heading(text, p, x, y + 16.0, app.tr(ChromeKey::Backlinks), pal);
            y += 26.0;
            let backs = backlinks(&app.store, note_id);
            if backs.is_empty() {
                text.draw(p, "Nothing links here yet.", x, y + 14.0, 12.0, pal.muted);
                y += 28.0;
            }
            for back in backs.iter().take(2) {
                panel_row(
                    app,
                    text,
                    p,
                    Rect::new(x, y, inner_w, 48.0),
                    &back.from_title,
                    &format!(
                        "{} mention(s){}",
                        back.mentions,
                        if back.archived { " · archived" } else { "" }
                    ),
                    Some(back.from_id),
                    pal,
                );
                y += 56.0;
            }
            panel_heading(text, p, x, y + 16.0, app.tr(ChromeKey::Related), pal);
            y += 26.0;
            for rel in related_notes(&app.store, note_id, 2) {
                let why = if rel.shared_tags.is_empty() {
                    "linked".to_string()
                } else {
                    format!(
                        "shared {}",
                        rel.shared_tags
                            .iter()
                            .map(|t| format!("#{t}"))
                            .collect::<Vec<_>>()
                            .join(" ")
                    )
                };
                panel_row(
                    app,
                    text,
                    p,
                    Rect::new(x, y, inner_w, 48.0),
                    &rel.title,
                    &why,
                    Some(rel.id),
                    pal,
                );
                y += 56.0;
            }
            // Library-wide link health.
            let broken = broken_links(&app.store);
            let orphans = orphan_notes(&app.store);
            let first_tag = app
                .store
                .note(note_id)
                .and_then(|n| n.tags.first().cloned());
            let co = first_tag
                .as_deref()
                .map(|t| cooccurring_tags(&app.store, t))
                .unwrap_or_default();
            let health = format!(
                "{} broken target(s) · {} orphan note(s)",
                broken.len(),
                orphans.len()
            );
            text.draw(
                p,
                &health,
                x,
                (y + 18.0).min(r.bottom() - 34.0),
                12.0,
                if broken.is_empty() {
                    pal.muted
                } else {
                    hex(0xdc2626)
                },
            );
            if let (Some(tag), false) = (first_tag, co.is_empty()) {
                let line = format!(
                    "With #{tag}: {}",
                    co.iter()
                        .take(3)
                        .map(|(t, n)| format!("#{t} ({n})"))
                        .collect::<Vec<_>>()
                        .join("  ")
                );
                text.draw(
                    p,
                    &text.fit(&line, 11.5, inner_w),
                    x,
                    (y + 38.0).min(r.bottom() - 14.0),
                    11.5,
                    pal.faint,
                );
            }
        }
        Panel::Library => {
            let live: Vec<_> = app.store.notes.iter().filter(|n| !n.trashed).collect();
            let words: usize = live.iter().map(|n| n.word_count()).sum();
            let (done, total): (usize, usize) = live
                .iter()
                .map(|n| n.checklist_progress())
                .fold((0, 0), |(d, t), (nd, nt)| (d + nd, t + nt));
            let audit = audit_attachments(&app.store);
            let rows = [
                (app.tr(ChromeKey::AllNotes), format!("{}", live.len())),
                (
                    app.tr(ChromeKey::Notebooks),
                    format!("{}", app.store.notebooks.len()),
                ),
                (
                    app.tr(ChromeKey::Tags),
                    format!("{}", app.store.tag_counts().len()),
                ),
                (app.tr(ChromeKey::Words), format!("{words}")),
                (app.tr(ChromeKey::Checklist), format!("{done}/{total}")),
                (
                    app.tr(ChromeKey::Archived),
                    format!("{}", app.store.count(&View::Archived)),
                ),
                (
                    app.tr(ChromeKey::Trash),
                    format!("{}", app.store.count(&View::Trash)),
                ),
                (
                    app.tr(ChromeKey::RevisionsKept),
                    format!("{}", app.store.revisions.len()),
                ),
            ];
            for (label, value) in rows {
                text.draw(p, label, x, y + 14.0, 13.0, pal.muted);
                text.draw_styled(
                    p,
                    &value,
                    x + inner_w - text.width(&value, 13.5),
                    y + 14.0,
                    13.5,
                    pal.ink,
                    true,
                );
                y += 24.0;
            }
            y += 2.0;
            panel_heading(text, p, x, y + 8.0, app.tr(ChromeKey::Attachments), pal);
            y += 20.0;
            for line in text.wrap_plain(&audit.summary(), 12.0, inner_w, 3) {
                text.draw(p, &line, x, y + 14.0, 12.0, pal.muted);
                y += 18.0;
            }
            text.draw(
                p,
                "Orphans are listed for review, never auto-deleted.",
                x,
                y + 14.0,
                11.5,
                pal.faint,
            );
            y += 34.0;
            panel_heading(text, p, x, y + 8.0, app.tr(ChromeKey::Export), pal);
            y += 18.0;
            panel_button(
                app,
                text,
                p,
                Rect::new(x, y, inner_w, 34.0),
                app.tr(ChromeKey::ExportAll),
                "export-all".into(),
                pal,
                true,
            );
            y += 42.0;
            let notebook_label = match app.view {
                View::Notebook(id) => app
                    .store
                    .notebook(id)
                    .map(|nb| format!("Export {} notebook (.md)", nb.name))
                    .unwrap_or_else(|| app.tr(ChromeKey::ExportNotebook).into()),
                _ => app.tr(ChromeKey::ExportNotebook).into(),
            };
            panel_button(
                app,
                text,
                p,
                Rect::new(x, y, inner_w, 34.0),
                &notebook_label,
                "export-notebook".into(),
                pal,
                false,
            );
            y += 42.0;
            panel_button(
                app,
                text,
                p,
                Rect::new(x, y, inner_w, 34.0),
                "Export all (.enex)",
                "export-enex".into(),
                pal,
                false,
            );
            y += 44.0;
            // Import picker: editable folder path (empty = the
            // historical crabby-notes-import/ beside the store).
            for (label_key, value, id, focused) in [
                (
                    ChromeKey::ImportFolder,
                    app.import_path.clone(),
                    "import-path",
                    app.focus == Focus::ImportPath,
                ),
                (
                    ChromeKey::SyncFolder,
                    app.sync_path.clone(),
                    "sync-path",
                    app.focus == Focus::SyncPath,
                ),
            ] {
                text.draw(p, app.tr(label_key), x, y + 12.0, 11.5, pal.muted);
                y += 16.0;
                let field = Rect::new(x, y, inner_w, 32.0);
                p.rounded_rect(field, 8.0, pal.field);
                p.border(
                    field,
                    8.0,
                    if focused { 2.0 } else { 1.0 },
                    if focused { CRAB } else { pal.border },
                );
                let shown = if value.is_empty() {
                    if id == "import-path" {
                        "crabby-notes-import/ (default)".to_string()
                    } else {
                        "crabby-notes-sync/ (default)".to_string()
                    }
                } else {
                    format!("{value}{}", if focused { "|" } else { "" })
                };
                text.draw(
                    p,
                    &text.fit(&shown, 12.5, inner_w - 20.0),
                    x + 10.0,
                    y + 21.0,
                    12.5,
                    if value.is_empty() { pal.faint } else { pal.ink },
                );
                app.panel_rects.push((field, id.into()));
                y += 40.0;
                let (btn, action) = if id == "import-path" {
                    (app.tr(ChromeKey::ImportNotes), "import-dir")
                } else {
                    (app.tr(ChromeKey::SyncNow), "sync-folder")
                };
                panel_button(
                    app,
                    text,
                    p,
                    Rect::new(x, y, inner_w, 34.0),
                    btn,
                    action.into(),
                    pal,
                    false,
                );
                y += 42.0;
            }
        }
        Panel::Remind => {
            let now = now_unix();
            let half = (inner_w - 8.0) / 2.0;
            // Current state for the selected note.
            let current = note_id.and_then(|id| app.store.note(id)).cloned();
            match current.as_ref().and_then(|n| n.reminder.map(|r| (n, r))) {
                Some((note, r)) => {
                    let state = match note.reminder_state(now) {
                        ReminderState::Done => app.tr(ChromeKey::ReminderDone),
                        ReminderState::Overdue => app.tr(ChromeKey::Overdue),
                        ReminderState::DueSoon => {
                            if note.reminder_overdue(now) {
                                app.tr(ChromeKey::Overdue)
                            } else {
                                app.tr(ChromeKey::DueSoon)
                            }
                        }
                        _ => app.tr(ChromeKey::Upcoming),
                    };
                    panel_row(
                        app,
                        text,
                        p,
                        Rect::new(x, y, inner_w, 48.0),
                        &format!(
                            "{state} · {}{}",
                            due_label(r.at),
                            r.repeat
                                .map(|rep| format!(" · {}", rep.label()))
                                .unwrap_or_default()
                        ),
                        &note.display_title().to_string(),
                        None,
                        pal,
                    );
                    y += 58.0;
                }
                None => {
                    text.draw(
                        p,
                        app.tr(ChromeKey::NoReminder),
                        x,
                        y + 16.0,
                        12.5,
                        pal.muted,
                    );
                    y += 30.0;
                }
            }
            // Presets replace any existing reminder.
            panel_heading(text, p, x, y + 8.0, app.tr(ChromeKey::Remind), pal);
            y += 18.0;
            for (i, (key, id)) in [
                (ChromeKey::RemindInHour, "reminder:hour"),
                (ChromeKey::RemindTomorrow, "reminder:tomorrow"),
                (ChromeKey::RemindNextWeek, "reminder:week"),
            ]
            .into_iter()
            .enumerate()
            {
                panel_button(
                    app,
                    text,
                    p,
                    Rect::new(
                        x + (i % 2) as f32 * (half + 8.0),
                        y + (i / 2) as f32 * 40.0,
                        half,
                        34.0,
                    ),
                    app.tr(key),
                    id.into(),
                    pal,
                    false,
                );
            }
            y += 88.0;
            // Graphical date picker: month grid + time steppers.
            // Picking writes the typed field below (one value).
            {
                let nav_w = 34.0;
                let title_w = inner_w - nav_w * 4.0 - 24.0;
                for (i, (label, id)) in [("<<", "picker:prev-year"), ("<", "picker:prev-month")]
                    .into_iter()
                    .enumerate()
                {
                    panel_button(
                        app,
                        text,
                        p,
                        Rect::new(x + i as f32 * (nav_w + 4.0), y, nav_w, 28.0),
                        label,
                        id.into(),
                        pal,
                        false,
                    );
                }
                let title = app.picker.title();
                let tw = text.width(&title, 13.0);
                text.draw_styled(
                    p,
                    &title,
                    x + nav_w * 2.0 + 8.0 + (title_w - tw).max(0.0) / 2.0,
                    y + 19.0,
                    13.0,
                    pal.ink,
                    true,
                );
                for (i, (label, id)) in [(">", "picker:next-month"), (">>", "picker:next-year")]
                    .into_iter()
                    .enumerate()
                {
                    panel_button(
                        app,
                        text,
                        p,
                        Rect::new(
                            x + inner_w - nav_w * (2 - i) as f32 - (1 - i) as f32 * 4.0,
                            y,
                            nav_w,
                            28.0,
                        ),
                        label,
                        id.into(),
                        pal,
                        false,
                    );
                }
                y += 34.0;
                let cell_w = inner_w / 7.0;
                for (i, header) in WEEKDAY_HEADERS.into_iter().enumerate() {
                    let hw = text.width(header, 10.5);
                    text.draw(
                        p,
                        header,
                        x + i as f32 * cell_w + (cell_w - hw) / 2.0,
                        y + 11.0,
                        10.5,
                        pal.muted,
                    );
                }
                y += 16.0;
                for (i, cell) in app.picker.grid(now).into_iter().enumerate() {
                    let rect = Rect::new(
                        x + (i % 7) as f32 * cell_w + 1.5,
                        y + (i / 7) as f32 * 27.0,
                        cell_w - 3.0,
                        24.0,
                    );
                    if cell.is_selected {
                        p.rounded_rect(rect, 7.0, CRAB);
                    } else if cell.selectable && rect.contains(app.hover) {
                        p.rounded_rect(rect, 7.0, pal.chip);
                    }
                    if cell.is_today && !cell.is_selected {
                        p.border(rect, 7.0, 1.4, CRAB);
                    }
                    let label = cell.day.to_string();
                    let lw = text.width(&label, 12.0);
                    text.draw_styled(
                        p,
                        &label,
                        rect.x() + (rect.width() - lw) / 2.0,
                        rect.y() + 16.5,
                        12.0,
                        if cell.is_selected {
                            Color::WHITE
                        } else if !cell.selectable {
                            pal.faint
                        } else if cell.in_month {
                            pal.ink
                        } else {
                            pal.muted
                        },
                        cell.is_selected || cell.is_today,
                    );
                    if cell.selectable {
                        app.panel_rects.push((
                            rect,
                            format!(
                                "picker:day:{:04}-{:02}-{:02}",
                                cell.year, cell.month, cell.day
                            ),
                        ));
                    }
                }
                y += 6.0 * 27.0 + 4.0;
                // Time of day (UTC) + Today jump.
                let step_w = 30.0;
                panel_button(
                    app,
                    text,
                    p,
                    Rect::new(x, y, 58.0, 30.0),
                    "Today",
                    "picker:today".into(),
                    pal,
                    false,
                );
                let mut tx = x + 66.0;
                for (label, id) in [("-", "picker:hour-down"), ("+", "picker:hour-up")] {
                    if id == "picker:hour-up" {
                        let shown = format!("{:02}", app.picker.hour);
                        let sw = text.width(&shown, 13.0);
                        text.draw_styled(
                            p,
                            &shown,
                            tx + (34.0 - sw) / 2.0,
                            y + 20.0,
                            13.0,
                            pal.ink,
                            true,
                        );
                        tx += 34.0;
                    }
                    panel_button(
                        app,
                        text,
                        p,
                        Rect::new(tx, y, step_w, 30.0),
                        label,
                        id.into(),
                        pal,
                        false,
                    );
                    tx += step_w + 4.0;
                }
                text.draw_styled(p, ":", tx, y + 20.0, 13.0, pal.ink, true);
                tx += 12.0;
                for (label, id) in [("-", "picker:minute-down"), ("+", "picker:minute-up")] {
                    if id == "picker:minute-up" {
                        let shown = format!("{:02}", app.picker.minute);
                        let sw = text.width(&shown, 13.0);
                        text.draw_styled(
                            p,
                            &shown,
                            tx + (34.0 - sw) / 2.0,
                            y + 20.0,
                            13.0,
                            pal.ink,
                            true,
                        );
                        tx += 34.0;
                    }
                    panel_button(
                        app,
                        text,
                        p,
                        Rect::new(tx, y, step_w, 30.0),
                        label,
                        id.into(),
                        pal,
                        false,
                    );
                    tx += step_w + 4.0;
                }
                text.draw(p, "UTC", tx + 2.0, y + 19.0, 11.0, pal.muted);
                y += 38.0;
            }
            // Custom instant (Chunk 3): typed YYYY-MM-DD HH:MM
            // UTC, closing the presets-only gap.
            text.draw(p, "Custom time (UTC)", x, y + 12.0, 11.5, pal.muted);
            y += 16.0;
            let field = Rect::new(x, y, inner_w, 32.0);
            let focused = app.focus == Focus::ReminderAt;
            p.rounded_rect(field, 8.0, pal.field);
            p.border(
                field,
                8.0,
                if focused { 2.0 } else { 1.0 },
                if focused { CRAB } else { pal.border },
            );
            let shown = if app.reminder_input.is_empty() {
                "2026-12-20 09:30".to_string()
            } else {
                format!("{}{}", app.reminder_input, if focused { "|" } else { "" })
            };
            text.draw(
                p,
                &text.fit(&shown, 12.5, inner_w - 20.0),
                x + 10.0,
                y + 21.0,
                12.5,
                if app.reminder_input.is_empty() {
                    pal.faint
                } else {
                    pal.ink
                },
            );
            app.panel_rects.push((field, "reminder-at".into()));
            y += 40.0;
            panel_button(
                app,
                text,
                p,
                Rect::new(x, y, inner_w, 34.0),
                "Set custom reminder",
                "reminder:custom".into(),
                pal,
                false,
            );
            y += 44.0;
            if let Some(r) = current.as_ref().and_then(|n| n.reminder) {
                if !r.done {
                    panel_button(
                        app,
                        text,
                        p,
                        Rect::new(x, y, half, 34.0),
                        app.tr(ChromeKey::SnoozeDay),
                        "reminder:snooze-day".into(),
                        pal,
                        false,
                    );
                    panel_button(
                        app,
                        text,
                        p,
                        Rect::new(x + half + 8.0, y, half, 34.0),
                        app.tr(ChromeKey::MarkDone),
                        "reminder:done".into(),
                        pal,
                        true,
                    );
                    y += 40.0;
                } else {
                    panel_button(
                        app,
                        text,
                        p,
                        Rect::new(x, y, half, 34.0),
                        app.tr(ChromeKey::MarkNotDone),
                        "reminder:undone".into(),
                        pal,
                        false,
                    );
                    y += 40.0;
                }
                panel_button(
                    app,
                    text,
                    p,
                    Rect::new(x, y, half, 34.0),
                    app.tr(ChromeKey::ClearReminder),
                    "reminder:clear".into(),
                    pal,
                    false,
                );
                if !r.done {
                    let repeat_label = match r.repeat {
                        None => app.tr(ChromeKey::RepeatOff),
                        Some(rep) => app.tr(match rep.freq {
                            ReminderFreq::Daily => ChromeKey::RepeatDaily,
                            ReminderFreq::Weekly => ChromeKey::RepeatWeekly,
                            ReminderFreq::Monthly => ChromeKey::RepeatMonthly,
                            ReminderFreq::Yearly => ChromeKey::RepeatYearly,
                        }),
                    };
                    panel_button(
                        app,
                        text,
                        p,
                        Rect::new(x + half + 8.0, y, half, 34.0),
                        &format!("{}: {repeat_label}", app.tr(ChromeKey::Repeat)),
                        "reminder:repeat".into(),
                        pal,
                        false,
                    );
                }
                y += 48.0;
            }
            // Every pending reminder, soonest first; click to open.
            panel_heading(text, p, x, y + 8.0, app.tr(ChromeKey::Reminders), pal);
            y += 18.0;
            let pending: Vec<(Id, String, String)> = app
                .store
                .pending_reminders(now)
                .into_iter()
                .take(5)
                .map(|(n, state)| {
                    let label = match state {
                        ReminderState::Overdue => app.tr(ChromeKey::Overdue),
                        ReminderState::DueSoon => {
                            if n.reminder_overdue(now) {
                                app.tr(ChromeKey::Overdue)
                            } else {
                                app.tr(ChromeKey::DueSoon)
                            }
                        }
                        _ => app.tr(ChromeKey::Upcoming),
                    };
                    (
                        n.id,
                        n.display_title().to_string(),
                        format!(
                            "{label} · {}",
                            due_label(n.reminder.map(|r| r.at).unwrap_or(0))
                        ),
                    )
                })
                .collect();
            if pending.is_empty() {
                text.draw(
                    p,
                    app.tr(ChromeKey::NoReminder),
                    x,
                    y + 14.0,
                    12.0,
                    pal.muted,
                );
                y += 24.0;
            }
            for (id, title, sub) in pending {
                if y + 54.0 > r.bottom() - 34.0 {
                    break;
                }
                panel_row(
                    app,
                    text,
                    p,
                    Rect::new(x, y, inner_w, 48.0),
                    &title,
                    &sub,
                    Some(id),
                    pal,
                );
                y += 54.0;
            }
            // Honest limit, in the panel where it matters.
            let note = "In-app only: no background alert while Notes is closed; overdue reminders wait here and in the sidebar.";
            let lines = text.wrap_plain(note, 11.0, inner_w, 3);
            let start = (r.bottom() - 40.0).max(y + 12.0);
            // Only when every line fits inside the panel: with
            // the date picker above, a full pending list leaves
            // no room, and overlapping the last row (or spilling
            // past the panel) is worse than omitting the note
            // the sidebar/status already state.
            if start + lines.len() as f32 * 15.0 <= r.bottom() - 4.0 {
                for (i, line) in lines.iter().enumerate() {
                    text.draw(p, line, x, start + i as f32 * 15.0, 11.0, pal.faint);
                }
            }
        }
        Panel::Organize => {
            // Sort order (pinned always first).
            panel_heading(text, p, x, y + 8.0, app.tr(ChromeKey::SortBy), pal);
            y += 18.0;
            let half = (inner_w - 8.0) / 2.0;
            for (i, order) in SortOrder::all().into_iter().enumerate() {
                let label = match order {
                    SortOrder::UpdatedDesc => app.tr(ChromeKey::SortUpdated),
                    SortOrder::CreatedDesc => app.tr(ChromeKey::SortCreated),
                    SortOrder::TitleAsc => app.tr(ChromeKey::SortTitle),
                    SortOrder::WordsDesc => app.tr(ChromeKey::SortWords),
                };
                panel_button(
                    app,
                    text,
                    p,
                    Rect::new(
                        x + (i % 2) as f32 * (half + 8.0),
                        y + (i / 2) as f32 * 40.0,
                        half,
                        34.0,
                    ),
                    label,
                    format!("sort:{}", order.id()),
                    pal,
                    app.sort == order,
                );
            }
            y += 88.0;
            // Templates create ordinary notes in the viewed
            // notebook (or Unfiled).
            panel_heading(text, p, x, y + 8.0, app.tr(ChromeKey::NewFromTemplate), pal);
            y += 18.0;
            for (i, template) in NoteTemplate::all().into_iter().enumerate() {
                let label = match template {
                    NoteTemplate::Meeting => app.tr(ChromeKey::TemplateMeeting),
                    NoteTemplate::DailyJournal => app.tr(ChromeKey::TemplateJournal),
                    NoteTemplate::Project => app.tr(ChromeKey::TemplateProject),
                    NoteTemplate::Reading => app.tr(ChromeKey::TemplateReading),
                };
                panel_button(
                    app,
                    text,
                    p,
                    Rect::new(
                        x + (i % 2) as f32 * (half + 8.0),
                        y + (i / 2) as f32 * 40.0,
                        half,
                        34.0,
                    ),
                    label,
                    format!("template:{}", template.id()),
                    pal,
                    false,
                );
            }
            y += 88.0;
            // Move the selected note.
            panel_heading(text, p, x, y + 8.0, app.tr(ChromeKey::MoveToNotebook), pal);
            y += 18.0;
            // Every notebook is reachable: four targets per page
            // (Unfiled first), paged with prev/next below.
            let mut targets: Vec<(String, String)> = vec![(
                app.tr(ChromeKey::Unfiled).to_string(),
                "move:unfiled".into(),
            )];
            for nb in app.store.notebooks.iter() {
                targets.push((nb.name.clone(), format!("move:{}", nb.id)));
            }
            let move_pages = targets.len().div_ceil(4).max(1);
            app.move_page = app.move_page.min(move_pages - 1);
            let page_targets: Vec<(String, String)> = targets
                .iter()
                .skip(app.move_page * 4)
                .take(4)
                .cloned()
                .collect();
            for (i, (label, id)) in page_targets.iter().enumerate() {
                panel_button(
                    app,
                    text,
                    p,
                    Rect::new(
                        x + (i % 2) as f32 * (half + 8.0),
                        y + (i / 2) as f32 * 40.0,
                        half,
                        34.0,
                    ),
                    label,
                    id.clone(),
                    pal,
                    false,
                );
            }
            y += ((page_targets.len() + 1) / 2) as f32 * 40.0 + 8.0;
            if move_pages > 1 {
                let bw = (inner_w - 8.0) / 3.0;
                panel_button(
                    app,
                    text,
                    p,
                    Rect::new(x, y, bw, 30.0),
                    "Previous",
                    "move-page:prev".into(),
                    pal,
                    false,
                );
                text.draw(
                    p,
                    &format!(
                        "{} / {} ({} notebooks)",
                        app.move_page + 1,
                        move_pages,
                        app.store.notebooks.len()
                    ),
                    x + bw + 8.0,
                    y + 20.0,
                    11.5,
                    pal.muted,
                );
                panel_button(
                    app,
                    text,
                    p,
                    Rect::new(x + inner_w - bw, y, bw, 30.0),
                    "Next",
                    "move-page:next".into(),
                    pal,
                    false,
                );
                y += 38.0;
            }
            // Tag management: busiest tags first.
            panel_heading(text, p, x, y + 8.0, app.tr(ChromeKey::ManageTags), pal);
            y += 18.0;
            if app.focus == Focus::TagRename {
                let field = Rect::new(x, y, inner_w, 32.0);
                p.rounded_rect(field, 8.0, pal.field);
                p.border(field, 8.0, 2.0, CRAB);
                text.draw(
                    p,
                    &format!("#{}|", app.tag_input),
                    x + 10.0,
                    y + 21.0,
                    12.5,
                    pal.ink,
                );
                y += 40.0;
            }
            let mut tags = app.store.tag_counts();
            tags.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
            if tags.is_empty() {
                text.draw(p, app.tr(ChromeKey::NoTags), x, y + 14.0, 12.0, pal.muted);
                y += 24.0;
            }
            let tag_pages = tags.len().div_ceil(3).max(1);
            app.tag_page = app.tag_page.min(tag_pages - 1);
            for (tag, count) in tags.iter().skip(app.tag_page * 3).take(3) {
                text.draw_styled(
                    p,
                    &text.fit(&format!("#{tag} ({count})"), 12.5, half - 8.0),
                    x,
                    y + 21.0,
                    12.5,
                    pal.ink,
                    true,
                );
                let bw = (half - 8.0) / 2.0;
                panel_button(
                    app,
                    text,
                    p,
                    Rect::new(x + half, y, bw, 32.0),
                    app.tr(ChromeKey::Rename),
                    format!("tag-rename:{tag}"),
                    pal,
                    false,
                );
                panel_button(
                    app,
                    text,
                    p,
                    Rect::new(x + half + bw + 8.0, y, bw, 32.0),
                    if app.confirm_delete_tag.as_deref() == Some(tag.as_str()) {
                        app.tr(ChromeKey::ConfirmDelete)
                    } else {
                        app.tr(ChromeKey::Delete)
                    },
                    format!("tag-delete:{tag}"),
                    pal,
                    app.confirm_delete_tag.as_deref() == Some(tag.as_str()),
                );
                y += 40.0;
            }
            if tag_pages > 1 {
                let bw = (inner_w - 8.0) / 3.0;
                panel_button(
                    app,
                    text,
                    p,
                    Rect::new(x, y, bw, 30.0),
                    "Previous",
                    "tag-page:prev".into(),
                    pal,
                    false,
                );
                text.draw(
                    p,
                    &format!("{} / {} ({} tags)", app.tag_page + 1, tag_pages, tags.len()),
                    x + bw + 8.0,
                    y + 20.0,
                    11.5,
                    pal.muted,
                );
                panel_button(
                    app,
                    text,
                    p,
                    Rect::new(x + inner_w - bw, y, bw, 30.0),
                    "Next",
                    "tag-page:next".into(),
                    pal,
                    false,
                );
                y += 38.0;
            }
            // Delete the viewed / selected note's notebook.
            let delete_target = match app.view {
                View::Notebook(id) => Some(id),
                _ => app
                    .selected
                    .and_then(|id| app.store.note(id))
                    .and_then(|n| n.notebook_id),
            };
            if let Some(nb_id) = delete_target {
                y += 4.0;
                panel_button(
                    app,
                    text,
                    p,
                    Rect::new(x, y, inner_w, 34.0),
                    if app.confirm_delete_notebook == Some(nb_id) {
                        app.tr(ChromeKey::ConfirmDelete)
                    } else {
                        app.tr(ChromeKey::DeleteNotebook)
                    },
                    format!("notebook-delete:{nb_id}"),
                    pal,
                    app.confirm_delete_notebook == Some(nb_id),
                );
                y += 44.0;
            }
            // Health summary from the same stats the agent sees.
            let stats = app.store.stats();
            let broken = broken_links(&app.store).len();
            let orphans = orphan_notes(&app.store).len();
            panel_heading(text, p, x, y + 8.0, app.tr(ChromeKey::LibraryHealth), pal);
            y += 18.0;
            let health = format!(
                "{} live · {} {} · {} broken link(s) · {} orphan(s)",
                stats.live,
                stats.words,
                app.tr(ChromeKey::Words).to_lowercase(),
                broken,
                orphans
            );
            text.draw(
                p,
                &text.fit(&health, 12.0, inner_w),
                x,
                y + 14.0,
                12.0,
                if broken == 0 {
                    pal.muted
                } else {
                    hex(0xdc2626)
                },
            );
        }
        Panel::Health => {
            // Leap-34: health score, issue rows (click to go
            // to the note), tag merge suggestions (two-click
            // confirm), hub notes, checklist/reminder rollup.
            let now = now_unix();
            let health = note_health(&app.store, now);
            panel_heading(
                text,
                p,
                x,
                y,
                &format!("Health score {}/100", health.score()),
                pal,
            );
            y += 20.0;
            for line in [
                format!(
                    "{} live, {} orphan, {} broken target(s)",
                    health.live_notes, health.orphan_notes, health.broken_link_targets
                ),
                format!(
                    "{} duplicate group(s), {} stale, {} untagged",
                    health.duplicate_title_groups, health.stale_notes, health.untagged_notes
                ),
                format!(
                    "{} empty, {} unfiled",
                    health.empty_notes, health.unfiled_notes
                ),
            ] {
                text.draw(p, &text.fit(&line, 11.5, inner_w), x, y, 11.5, pal.muted);
                y += 16.0;
            }
            y += 6.0;
            for row in health.rows.iter().take(4) {
                panel_row(
                    app,
                    text,
                    p,
                    Rect::new(x, y, inner_w, 48.0),
                    &format!("[{}] {}", row.verdict, row.title),
                    &row.detail,
                    Some(row.note_id),
                    pal,
                );
                y += 56.0;
            }
            let suggestions = tag_merge_suggestions(&app.store);
            panel_heading(text, p, x, y + 6.0, "Tag taxonomy", pal);
            y += 26.0;
            if suggestions.is_empty() {
                text.draw(p, "No near-duplicate tags found.", x, y, 11.5, pal.muted);
                y += 18.0;
            }
            for suggestion in suggestions.iter().take(3) {
                let armed = app.health_merge_armed.as_ref()
                    == Some(&(suggestion.from_tag.clone(), suggestion.to_tag.clone()));
                panel_button(
                    app,
                    text,
                    p,
                    Rect::new(x, y, inner_w, 34.0),
                    &if armed {
                        format!(
                            "Confirm merge #{} into #{}",
                            suggestion.from_tag, suggestion.to_tag
                        )
                    } else {
                        suggestion.summary()
                    },
                    format!("tagmerge:{}>{}", suggestion.from_tag, suggestion.to_tag),
                    pal,
                    armed,
                );
                y += 42.0;
            }
            panel_heading(text, p, x, y + 6.0, "Hub notes", pal);
            y += 26.0;
            for hub in hub_notes(&app.store, 3) {
                panel_row(
                    app,
                    text,
                    p,
                    Rect::new(x, y, inner_w, 48.0),
                    &hub.title,
                    &format!("{} inbound, {} outbound link(s)", hub.inbound, hub.outbound),
                    Some(hub.note_id),
                    pal,
                );
                y += 56.0;
            }
            let rollup = checklist_rollup(&app.store, now);
            text.draw(
                p,
                &text.fit(&rollup.summary(), 11.5, inner_w),
                x,
                y + 8.0,
                11.5,
                pal.muted,
            );
        }
    }
}

/// Wrap styled spans into lines of (word, span-style) tokens.
fn wrap_spans(text: &Text, spans: &[Span], size: f32, max_w: f32) -> Vec<Vec<(String, Span)>> {
    let space_w = text.width(" ", size);
    let mut lines: Vec<Vec<(String, Span)>> = Vec::new();
    let mut cur: Vec<(String, Span)> = Vec::new();
    let mut cur_w = 0.0f32;
    for span in spans {
        for word in span.text.split_whitespace() {
            let ww = text.width(word, size);
            let extra = if cur.is_empty() { ww } else { space_w + ww };
            if cur_w + extra > max_w && !cur.is_empty() {
                lines.push(std::mem::take(&mut cur));
                cur_w = 0.0;
            }
            if !cur.is_empty() {
                cur_w += space_w;
            }
            cur.push((word.to_string(), span.clone()));
            cur_w += ww;
        }
    }
    if !cur.is_empty() || lines.is_empty() {
        lines.push(cur);
    }
    lines
}

fn draw_span_lines(
    text: &Text,
    p: &mut Painter,
    spans: &[Span],
    x: f32,
    mut y: f32,
    max_w: f32,
    size: f32,
    line_h: f32,
    pal: &Pal,
    base: Color,
    strike_all: bool,
) -> f32 {
    let space_w = text.width(" ", size);
    let eff = size * text_scale();
    for line in wrap_spans(text, spans, size, max_w) {
        let mut pen = x;
        for (word, span) in &line {
            let color = if span.link.is_some() {
                hex(0x2f6fed)
            } else if span.code {
                CRAB
            } else {
                base
            };
            if span.code {
                p.rounded_rect(
                    Rect::new(
                        pen - 3.0,
                        y - eff + 2.0,
                        text.width(word, size) + 6.0,
                        eff + 6.0,
                    ),
                    4.0,
                    pal.code_bg,
                );
            }
            text.draw_styled(p, word, pen, y, size, color, span.bold);
            let ww = text.width(word, size);
            if span.link.is_some() {
                p.fill_rect(Rect::new(pen, y + 3.0, ww, 1.2), hex(0x2f6fed));
            }
            if span.strike || strike_all {
                p.fill_rect(Rect::new(pen, y - eff * 0.32, ww, 1.4), pal.muted);
            }
            pen += ww + space_w;
        }
        y += line_h;
    }
    y
}

fn draw_block(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    block: &Block,
    x: f32,
    y: f32,
    w: f32,
    pal: &Pal,
    clip: Rect,
) -> f32 {
    // All block geometry below was tuned in base px; scale it
    // with the glyphs or lines overlap at 125%/150% (#11).
    let ts = text_scale();
    match block {
        Block::Heading { level, spans } => {
            let (size, before, after) = match level {
                1 => (25.0, 14.0, 12.0),
                2 => (19.0, 12.0, 10.0),
                _ => (16.0, 10.0, 8.0),
            };
            let mut spans = spans.clone();
            for s in &mut spans {
                s.bold = true;
            }
            let end = draw_span_lines(
                text,
                p,
                &spans,
                x,
                y + (before + size * 0.8) * ts,
                w,
                size,
                size * 1.3 * ts,
                pal,
                pal.ink,
                false,
            );
            end + (after - size * 0.3) * ts
        }
        Block::Paragraph { spans } => {
            draw_span_lines(
                text,
                p,
                spans,
                x,
                y + 15.0 * ts,
                w,
                14.5,
                22.0 * ts,
                pal,
                pal.ink,
                false,
            ) + 8.0 * ts
        }
        Block::Bullet { depth, spans } => {
            let indent = *depth as f32 * 22.0;
            p.circle(Point::new(x + indent + 5.0, y + 10.0 * ts), 3.2, CRAB);
            draw_span_lines(
                text,
                p,
                spans,
                x + indent + 20.0 * ts,
                y + 15.0 * ts,
                w - indent - 20.0 * ts,
                14.5,
                22.0 * ts,
                pal,
                pal.ink,
                false,
            ) + 3.0 * ts
        }
        Block::Ordered {
            depth,
            number,
            spans,
        } => {
            let indent = *depth as f32 * 22.0;
            let label = format!("{number}.");
            text.draw_styled(p, &label, x + indent, y + 15.0 * ts, 14.5, CRAB, true);
            draw_span_lines(
                text,
                p,
                spans,
                x + indent + 26.0 * ts,
                y + 15.0 * ts,
                w - indent - 26.0 * ts,
                14.5,
                22.0 * ts,
                pal,
                pal.ink,
                false,
            ) + 3.0 * ts
        }
        Block::Checkbox {
            depth,
            checked,
            index,
            spans,
        } => {
            let indent = *depth as f32 * 22.0;
            let box_rect = Rect::new(x + indent, y + 2.0 * ts, 19.0 * ts, 19.0 * ts);
            if *checked {
                p.rounded_rect(box_rect, 5.0, Color::rgb(0x1f, 0x9d, 0x6b));
                icon(p, Icon::Check, box_rect.center(), 5.5, Color::WHITE);
            } else {
                p.rounded_rect(box_rect, 5.0, pal.card);
                p.border(box_rect, 5.0, 1.6, pal.faint);
            }
            if box_rect.bottom() > clip.y() && box_rect.y() < clip.bottom() {
                // Generous hit area around the box.
                app.checkbox_rects.push((
                    Rect::new(box_rect.x() - 4.0, box_rect.y() - 4.0, 30.0, 28.0),
                    *index,
                ));
            }
            let base = if *checked { pal.muted } else { pal.ink };
            draw_span_lines(
                text,
                p,
                spans,
                x + indent + 30.0 * ts,
                y + 16.0 * ts,
                w - indent - 30.0 * ts,
                14.5,
                22.0 * ts,
                pal,
                base,
                *checked,
            ) + 4.0 * ts
        }
        Block::Code {
            language,
            text: code,
        } => {
            let lines: Vec<&str> = code.lines().collect();
            let box_h = (30.0 + lines.len().max(1) as f32 * 19.0 + 10.0) * ts;
            let r = Rect::new(x, y + 4.0, w, box_h);
            p.rounded_rect(r, 10.0, pal.code_bg);
            p.border(r, 10.0, 1.0, pal.border);
            let label = if language.is_empty() {
                "code"
            } else {
                language.as_str()
            };
            text.draw_styled(p, label, x + 14.0, y + 24.0 * ts, 11.0, pal.faint, true);
            for (i, line) in lines.iter().enumerate() {
                let line = text.fit(line, 13.0, w - 28.0);
                text.draw(
                    p,
                    &line,
                    x + 14.0,
                    y + (46.0 + i as f32 * 19.0) * ts,
                    13.0,
                    pal.ink,
                );
            }
            y + box_h + 14.0 * ts
        }
        Block::Quote { spans } => {
            let end = draw_span_lines(
                text,
                p,
                spans,
                x + 18.0,
                y + 15.0 * ts,
                w - 18.0,
                14.5,
                22.0 * ts,
                pal,
                pal.muted,
                false,
            );
            p.rounded_rect(
                Rect::new(x, y + 2.0 * ts, 4.0, (end - y - 6.0 * ts).max(18.0 * ts)),
                2.0,
                CRAB,
            );
            end + 8.0 * ts
        }
        Block::Table {
            header,
            aligns,
            rows,
        } => {
            let cols = header.len().max(1);
            let col_w = w / cols as f32;
            let row_h = 30.0 * ts;
            let cell_text =
                |spans: &[Span]| -> String { spans.iter().map(|s| s.text.as_str()).collect() };
            // Header band + bold header cells.
            p.rounded_rect(Rect::new(x, y + 4.0, w, row_h), 8.0, pal.code_bg);
            for (i, cell) in header.iter().enumerate() {
                let label = text.fit(&cell_text(cell), 13.5, col_w - 20.0);
                let tw = text.width(&label, 13.5);
                let cx = match aligns.get(i) {
                    Some(crabby_notes::Align::Center) => x + i as f32 * col_w + (col_w - tw) / 2.0,
                    Some(crabby_notes::Align::Right) => x + (i + 1) as f32 * col_w - tw - 10.0,
                    _ => x + i as f32 * col_w + 10.0,
                };
                text.draw_styled(p, &label, cx, y + 24.0 * ts, 13.5, pal.ink, true);
            }
            let mut cy = y + 4.0 + row_h;
            for row in rows {
                for (i, cell) in row.iter().enumerate() {
                    let label = text.fit(&cell_text(cell), 13.5, col_w - 20.0);
                    let tw = text.width(&label, 13.5);
                    let cx = match aligns.get(i) {
                        Some(crabby_notes::Align::Center) => {
                            x + i as f32 * col_w + (col_w - tw) / 2.0
                        }
                        Some(crabby_notes::Align::Right) => x + (i + 1) as f32 * col_w - tw - 10.0,
                        _ => x + i as f32 * col_w + 10.0,
                    };
                    text.draw(p, &label, cx, cy + 20.0 * ts, 13.5, pal.ink);
                }
                cy += row_h;
                p.fill_rect(Rect::new(x, cy - 4.0, w, 1.0), pal.border);
            }
            cy + 8.0 * ts
        }
        Block::Image { alt, src, title } => {
            // Attachment card: image bytes resolve through the
            // note's attachments; the preview card names the file
            // honestly instead of faking a render.
            let card_h = 64.0 * ts;
            let r = Rect::new(x, y + 4.0, w, card_h);
            p.rounded_rect(r, 10.0, pal.card);
            p.border(r, 10.0, 1.0, pal.border);
            let label = if alt.trim().is_empty() {
                "Image".to_string()
            } else {
                alt.clone()
            };
            let label = text.fit(&label, 14.5, w - 32.0);
            text.draw_styled(p, &label, x + 16.0, y + 30.0 * ts, 14.5, pal.ink, true);
            let sub = match title {
                Some(t) => format!("{src} - {t}"),
                None => src.clone(),
            };
            let sub = text.fit(&sub, 12.0, w - 32.0);
            text.draw(p, &sub, x + 16.0, y + 52.0 * ts, 12.0, pal.muted);
            y + card_h + 14.0 * ts
        }
        Block::Rule => {
            p.fill_rect(Rect::new(x, y + 10.0 * ts, w, 1.0), pal.border);
            y + 22.0 * ts
        }
    }
}

// ---------- entry ----------
struct Args {
    theme: Option<ThemeKind>,
    render: Option<String>,
    store: Option<PathBuf>,
    demo: bool,
    help: bool,
    locale: Option<Locale>,
    import_dir: Option<PathBuf>,
    sync_folder: Option<PathBuf>,
    import_enex: Option<PathBuf>,
    export_enex: Option<PathBuf>,
    window: Option<WindowSize>,
    reminders_once: bool,
    reminders_daemon: bool,
    notify_store: Option<PathBuf>,
    reminder_interval_secs: u64,
    catch_up_days: i64,
    include_excerpt: bool,
    generic_title: bool,
    dry_run: bool,
}
fn parse_args() -> Result<Args, String> {
    let mut a = Args {
        theme: None,
        render: None,
        store: None,
        demo: false,
        help: false,
        locale: None,
        import_dir: None,
        sync_folder: None,
        import_enex: None,
        export_enex: None,
        window: None,
        reminders_once: false,
        reminders_daemon: false,
        notify_store: None,
        reminder_interval_secs: 30,
        catch_up_days: 7,
        include_excerpt: false,
        generic_title: false,
        dry_run: false,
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
                a.theme = Some(match v.to_ascii_lowercase().as_str() {
                    "light" => ThemeKind::Light,
                    "dark" => ThemeKind::Dark,
                    "glass" => ThemeKind::Glass,
                    _ => return Err(format!("unknown theme {v:?} (light|dark|glass)")),
                });
            }
            "--render" => a.render = Some(value(&mut it, "--render")?),
            "--store" => a.store = Some(PathBuf::from(value(&mut it, "--store")?)),
            "--locale" => {
                let v = value(&mut it, "--locale")?;
                a.locale = Some(
                    Locale::parse(&v)
                        .ok_or_else(|| format!("unknown locale {v:?} (en|fr|de|es)"))?,
                );
            }
            "--window" => {
                let v = value(&mut it, "--window")?;
                a.window = Some(WindowSize::parse(&v).ok_or_else(|| {
                    format!(
                        "invalid --window {v:?} (WxH, {}x{} to {}x{})",
                        crabby_notes::MIN_WINDOW_WIDTH,
                        crabby_notes::MIN_WINDOW_HEIGHT,
                        crabby_notes::MAX_WINDOW_DIMENSION,
                        crabby_notes::MAX_WINDOW_DIMENSION
                    )
                })?);
            }
            "--import-dir" => a.import_dir = Some(PathBuf::from(value(&mut it, "--import-dir")?)),
            "--sync-folder" => {
                a.sync_folder = Some(PathBuf::from(value(&mut it, "--sync-folder")?))
            }
            "--import-enex" => {
                a.import_enex = Some(PathBuf::from(value(&mut it, "--import-enex")?))
            }
            "--export-enex" => {
                a.export_enex = Some(PathBuf::from(value(&mut it, "--export-enex")?))
            }
            "--reminders-once" => a.reminders_once = true,
            "--reminders-daemon" => a.reminders_daemon = true,
            "--notify-store" => {
                a.notify_store = Some(PathBuf::from(value(&mut it, "--notify-store")?))
            }
            "--reminder-interval-secs" => {
                let v = value(&mut it, "--reminder-interval-secs")?;
                a.reminder_interval_secs = v
                    .parse()
                    .map_err(|_| format!("invalid --reminder-interval-secs {v:?} (5 to 3600)"))?;
            }
            "--catch-up-days" => {
                let v = value(&mut it, "--catch-up-days")?;
                a.catch_up_days = v
                    .parse()
                    .map_err(|_| format!("invalid --catch-up-days {v:?} (0 to 365)"))?;
            }
            "--include-excerpt" => a.include_excerpt = true,
            "--generic-title" => a.generic_title = true,
            "--dry-run" => a.dry_run = true,
            other => return Err(format!("unknown argument {other:?} (try --help)")),
        }
    }
    Ok(a)
}

const HELP: &str = "\
Crabby Notes — notebooks, tags and markdown notes on the Crabby engine

Usage: crabby-notes [--theme light|dark|glass] [--store PATH] [--demo] [--locale en|fr|de|es]
                    [--window WxH]
                    [--import-dir DIR] [--sync-folder DIR]
                    [--import-enex FILE] [--export-enex FILE]
                    [--reminders-once|--reminders-daemon]
                    [--notify-store PATH] [--render out.png]

  --theme <name>   Start in Light, Dark or Glass (default: the
                   theme saved in <store>.prefs, else light;
                   env CRABBY_NOTES_THEME works too and wins)
  --store <path>   Local store file (created empty if missing;
                   env CRABBY_NOTES_STORE works too)
  --demo           Seeded demo notes, never saved (the default
                   when no --store is given)
  --locale <code>  Chrome language en|fr|de|es (env CRABBY_NOTES_LOCALE)
  --window <WxH>   Start at this window size (default: the size
                   saved in <store>.prefs, else 1280x820; env
                   CRABBY_NOTES_WINDOW works too and wins over
                   the sidecar; position is not persisted)
  --import-dir <d> Import .md notes (+attachments) from DIR into --store, exit
  --sync-folder <d> Folder-sync --store with DIR (manifest+blobs), exit
  --import-enex <f> Import an Evernote .enex export into --store, exit
  --export-enex <f> Export live notes as Evernote .enex (new file), exit
  --reminders-once Deliver due reminders into the Crabby
                   Notifications store once and exit (needs
                   --store; for cron/systemd timers). Each
                   occurrence fires once (ledger sidecar);
                   overdue past --catch-up-days is recorded
                   skipped, not delivered. --dry-run reports
                   without delivering or recording
  --reminders-daemon
                   Same, polling until stopped (single
                   instance per store; nothing installs or
                   supervises it)
  --notify-store <p> Notifications store path (default: the
                   shared Crabby Notifications store)
  --reminder-interval-secs <n>
                   Daemon poll interval, 5 to 3600 (default 30;
                   wakes earlier for the next due reminder)
  --catch-up-days <n>
                   Catch-up window for overdue reminders,
                   0 to 365 (default 7)
  --include-excerpt Include a short body excerpt in reminder
                   notifications (default: title only)
  --generic-title  Reminder notifications carry a generic
                   title, not the note title
  --render <path>  Render one frame headlessly to a PNG and exit
                   (env CRABBY_NOTES_RENDER works too)
  --help           This text

In the window: click views/notebooks/tags and notes, tick
checkboxes, type in search for full-text search (#tag, is:pinned,\nhas:attachment, has:reminder, due-before:/due-after:, before:/after:\ndates, \"phrases\", -exclusions),
Ctrl+N new note, Ctrl+D duplicate, Ctrl+F search, Ctrl+S save,
Up/Down move in the list, Delete trashes the selected note
(permanent delete needs a confirming second click). Click the
title or body to edit with a cursor (arrows/Home/End, Ctrl+Z /
Ctrl+Y undo/redo, Ctrl+Backspace deletes a word); the body shows
markdown source while editing, Esc returns to the preview.
Edits autosave. \"+ Notebook\" creates a notebook (type to rename),
\"+ Tag\" adds a tag. Renaming a note (finish with Enter or by
clicking away) rewrites inbound [[wiki links]] to the new title.
Env CRABBY_NOTES_RENDER_STATE=edit|tag|history|links|rename|restore-links|
 library|export|export-notebook|import|sync|locale-fr|search|search-filters|phrase-search|archived|notebook|no-matches|a11y-focus|pinned|trash|
tag-view|unfiled|new-note|organize|sort-title|template
renders those states for screenshots.
History / Links / Library / Organize chips open inspector panels
(revision restore/copy/pin, link health, export all, sort order,
templates, move/tag/notebook management; Ctrl+O opens Organize).
Keyboard: Tab/Shift+Tab move focus through every control,
arrows move within view/note/theme/panel-tab groups,
Enter/Space activates the focused control.
";

/// Headless reminder delivery (`--reminders-once` /
/// `--reminders-daemon`): due occurrences go into the shared
/// Crabby Notifications store; the notes store is only read
/// and never created here. Exit 0 clean, 1 delivery/tick
/// failure, 2 usage.
fn run_reminders_cli(args: &Args, store_path: Option<&Path>) -> i32 {
    use crabby_notes::{
        default_notify_store, run_reminder_daemon, run_reminder_tick, NotificationsStoreSink,
        ReminderDaemonConfig,
    };
    if args.reminders_once && args.reminders_daemon {
        eprintln!("crabby-notes: choose --reminders-once or --reminders-daemon, not both");
        return 2;
    }
    if args.dry_run && args.reminders_daemon {
        eprintln!("crabby-notes: --dry-run only applies to --reminders-once");
        return 2;
    }
    let Some(store_path) = store_path else {
        eprintln!("crabby-notes: --reminders-once/--reminders-daemon need --store PATH");
        return 2;
    };
    let Some(notify_path) = args.notify_store.clone().or_else(default_notify_store) else {
        eprintln!("crabby-notes: no default notifications store; pass --notify-store PATH");
        return 2;
    };
    let config = ReminderDaemonConfig {
        catch_up_secs: args.catch_up_days.saturating_mul(86_400),
        include_excerpt: args.include_excerpt,
        generic_title: args.generic_title,
        ..ReminderDaemonConfig::default()
    };
    if let Err(e) = config.validate() {
        eprintln!("crabby-notes: {e}");
        return 2;
    }
    let mut sink = NotificationsStoreSink { path: notify_path };
    if args.reminders_once {
        match run_reminder_tick(store_path, &mut sink, now_unix(), &config, args.dry_run) {
            Ok(report) => {
                println!("{}", report.summary_line());
                for record in report.fired.iter().chain(report.stale_skipped.iter()) {
                    println!(
                        "  note {} reminder at {}: {}",
                        record.note_id, record.at, record.detail
                    );
                }
                for (note_id, error) in &report.failures {
                    eprintln!("  note {note_id}: delivery failed: {error}");
                }
                if report.failures.is_empty() {
                    0
                } else {
                    1
                }
            }
            Err(e) => {
                eprintln!("crabby-notes: {e}");
                1
            }
        }
    } else {
        println!(
            "crabby-notes reminder daemon: store {}, polling every {}s (Ctrl+C to stop)",
            store_path.display(),
            args.reminder_interval_secs
        );
        let mut log = |line: &str| {
            println!("{line}");
            use std::io::Write;
            let _ = std::io::stdout().flush();
        };
        match run_reminder_daemon(
            store_path,
            &mut sink,
            &config,
            args.reminder_interval_secs,
            None,
            &mut log,
        ) {
            Ok(_) => 0,
            Err(e) => {
                eprintln!("crabby-notes: {e}");
                1
            }
        }
    }
}

fn main() {
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("crabby-notes: {e}");
            std::process::exit(2);
        }
    };
    if args.help {
        print!("{HELP}");
        return;
    }
    let explicit_theme = args.theme.or_else(|| {
        std::env::var("CRABBY_NOTES_THEME").ok().and_then(|v| {
            match v.to_ascii_lowercase().as_str() {
                "light" => Some(ThemeKind::Light),
                "dark" => Some(ThemeKind::Dark),
                "glass" => Some(ThemeKind::Glass),
                _ => None,
            }
        })
    });
    let kind = explicit_theme.unwrap_or(ThemeKind::Light);

    let store_path = if args.demo {
        None
    } else {
        args.store
            .clone()
            .or_else(|| std::env::var_os("CRABBY_NOTES_STORE").map(PathBuf::from))
    };
    if args.reminders_once || args.reminders_daemon {
        std::process::exit(run_reminders_cli(&args, store_path.as_deref()));
    }
    if args.dry_run {
        eprintln!("crabby-notes: --dry-run only applies to --reminders-once");
        std::process::exit(2);
    }
    let (store, demo) = match &store_path {
        None => (demo_store(now_unix()), true),
        // No-clobber open: an existing-but-corrupt/unreadable
        // store (or dangling symlink) is refused and left
        // untouched, never replaced with a fresh empty store.
        Some(path) => match load_or_create_store(path) {
            Ok((s, _created)) => (s, false),
            Err(e) => {
                eprintln!(
                    "crabby-notes: cannot open {}: {e} (existing file left untouched)",
                    path.display()
                );
                std::process::exit(1);
            }
        },
    };

    let mut store = store;
    if args.import_dir.is_some()
        || args.sync_folder.is_some()
        || args.import_enex.is_some()
        || args.export_enex.is_some()
    {
        let Some(path) = &store_path else {
            eprintln!(
                "crabby-notes: --import-dir/--sync-folder/--import-enex/--export-enex need --store PATH"
            );
            std::process::exit(2);
        };
        let base = path
            .parent()
            .map(|d| d.to_path_buf())
            .unwrap_or_else(|| PathBuf::from("."));
        if let Some(dir) = &args.import_dir {
            match import_markdown_dir_with_attachments(
                &mut store,
                &expand_home(dir),
                &base,
                now_unix(),
            ) {
                Ok(r) => println!(
                    "imported {} notes, {} attachment files from {}",
                    r.note_ids.len(),
                    r.attachments_copied.len(),
                    dir.display()
                ),
                Err(e) => {
                    eprintln!("crabby-notes: import failed: {e}");
                    std::process::exit(1);
                }
            }
        }
        if let Some(dir) = &args.sync_folder {
            let device = std::env::var("CRABBY_NOTES_DEVICE")
                .ok()
                .filter(|v| !v.trim().is_empty())
                .unwrap_or_else(|| "this-device".into());
            let mut state = match load_sync_state(path, &device) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("crabby-notes: folder sync refused: {e}");
                    std::process::exit(1);
                }
            };
            match sync_with_folder(
                &mut store,
                &mut state,
                &expand_home(dir),
                now_unix(),
                Some(&base),
                &crabby_notes::civil_date(now_unix()),
            ) {
                Ok(r) => {
                    // Store first, sync state second: advancing
                    // the base manifest before the merged notes
                    // are durable could pull-delete them on the
                    // next round if the store save then fails.
                    if let Err(e) = save_store(&store, path) {
                        eprintln!("crabby-notes: cannot save {}: {e}", path.display());
                        std::process::exit(1);
                    }
                    if let Err(e) = save_sync_state(path, &state) {
                        eprintln!("crabby-notes: sync-state save failed: {e}");
                        std::process::exit(1);
                    }
                    println!(
                        "folder sync {}: pushed {} pulled {} deleted {} conflicts {} unchanged {}",
                        dir.display(),
                        r.pushed,
                        r.apply.pulled.len(),
                        r.apply.pull_deleted.len(),
                        r.apply.conflicts.len(),
                        r.unchanged
                    );
                }
                Err(e) => {
                    eprintln!("crabby-notes: folder sync failed: {e}");
                    std::process::exit(1);
                }
            }
        }
        if let Some(file) = &args.import_enex {
            let file = expand_home(file);
            match read_enex_file(&file).and_then(|text| {
                import_enex_to_dir(
                    &mut store,
                    &text,
                    Some("Evernote"),
                    &base.join("attachments"),
                    now_unix(),
                )
                .map_err(|e| e.to_string())
            }) {
                Ok(r) => {
                    for w in &r.warnings {
                        eprintln!("crabby-notes: warning: {w}");
                    }
                    println!(
                        "imported {} notes, {} attachment files from {}",
                        r.note_ids.len(),
                        r.resources_written,
                        file.display()
                    );
                }
                Err(e) => {
                    eprintln!("crabby-notes: ENEX import failed: {e}");
                    std::process::exit(1);
                }
            }
        }
        if let Some(file) = &args.export_enex {
            let file = expand_home(file);
            let notes: Vec<&crabby_notes::Note> =
                store.notes.iter().filter(|n| !n.trashed).collect();
            let (enex, warnings) = export_enex(&notes, now_unix(), &|att| {
                let path = base.join(&att.relative_path);
                let meta = std::fs::metadata(&path).ok()?;
                if !meta.is_file() || meta.len() > crabby_notes::MAX_ENEX_RESOURCE_BYTES as u64 {
                    return None;
                }
                std::fs::read(path).ok()
            });
            for w in &warnings {
                eprintln!("crabby-notes: warning: {w}");
            }
            // create_new: an existing export is never clobbered.
            let written = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&file)
                .and_then(|mut f| {
                    use std::io::Write;
                    f.write_all(enex.as_bytes())
                });
            match written {
                Ok(()) => println!(
                    "exported {} live notes as ENEX to {}",
                    notes.len(),
                    file.display()
                ),
                Err(e) => {
                    eprintln!("crabby-notes: ENEX export failed: {e}");
                    std::process::exit(1);
                }
            }
        }
        if let Err(e) = save_store(&store, path) {
            eprintln!("crabby-notes: cannot save {}: {e}", path.display());
            std::process::exit(1);
        }
        return;
    }
    let mut app = App::new(theme_from(kind), store, store_path.clone(), demo);
    if let Some(locale) = args.locale {
        app.locale = locale;
        if !app.demo {
            app.status = app.tr(ChromeKey::Ready).into();
        }
    }
    // Persisted UI prefs (theme/sort/panel/view/locale/selection/
    // window/list scroll) from the `<store>.prefs` sidecar.
    // Explicit --theme/env, --locale/env and --window/env win; a
    // corrupt sidecar is reported and left untouched
    // (session-only prefs), never overwritten.
    let explicit_window = args.window.or_else(|| {
        std::env::var("CRABBY_NOTES_WINDOW")
            .ok()
            .and_then(|v| WindowSize::parse(&v))
    });
    if let Some(path) = &store_path {
        let locale_explicit =
            args.locale.is_some() || std::env::var_os("CRABBY_NOTES_LOCALE").is_some();
        match load_prefs(path) {
            Ok(prefs) => app.apply_prefs(
                prefs,
                true,
                explicit_theme.is_some(),
                locale_explicit,
                explicit_window,
            ),
            Err(e) => {
                app.apply_prefs(
                    NotesPrefs::default(),
                    false,
                    explicit_theme.is_some(),
                    locale_explicit,
                    explicit_window,
                );
                app.status = format!("{e}; preferences are session-only this run.");
            }
        }
    }
    if store_path.is_none() {
        // Demo saves nothing, but an explicit size still applies.
        app.window_size = explicit_window;
    }
    let text = Text::load();

    if let Some(path) = args
        .render
        .clone()
        .or_else(|| std::env::var("CRABBY_NOTES_RENDER").ok())
    {
        app.apply_render_state(std::env::var("CRABBY_NOTES_RENDER_STATE").ok().as_deref());
        let (w, h) = app
            .window_size
            .map(|s| (s.width, s.height))
            .unwrap_or((1440, 900));
        let mut fb = Framebuffer::new(w, h);
        if std::env::var("CRABBY_NOTES_RENDER_STATE").as_deref() == Ok("a11y-focus") {
            // Warm draw registers the controls; Tab through to
            // Search so the focus ring is visible.
            draw(&mut app, &text, &mut fb, w as f32, h as f32, 1.0);
            for _ in 0..24 {
                if app.a11y.focused_id() == Some("search") {
                    break;
                }
                app.handle_nav_key(Key::Tab, Modifiers::NONE);
            }
        }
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
        title: "Crabby Notes".into(),
        width: app.window_size.map(|s| s.width).unwrap_or(1280),
        height: app.window_size.map(|s| s.height).unwrap_or(820),
    };
    let mut window = match create_window(&config) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("crabby-notes: {e}");
            std::process::exit(1);
        }
    };
    let (mut w, mut h) = window.size();
    // AT-SPI bridge: serves the published tree and queues
    // Action/EditableText/Selection commands back to the app.
    // Graceful when no a11y bus is present;
    // CRABBY_A11Y_DISABLE=1 opts out, as in Explorer.
    #[cfg(unix)]
    let _a11y_server = if std::env::var_os("CRABBY_A11Y_DISABLE").is_none() {
        Some(ui::atspi_server::spawn(
            ui::atspi_server::AtspiConfig::from_env("Crabby Notes"),
            app.a11y_shared.clone(),
        ))
    } else {
        None
    };
    let mut dirty = true;
    loop {
        if app.dirty_since.is_some() {
            dirty = true;
        }
        app.autosave_tick();
        match window.next_event(Duration::from_millis(80)) {
            Some(Event::Close) => break,
            Some(Event::Resize { width, height }) => {
                w = width;
                h = height;
                // Below the layout minimum the last valid size
                // stays the persisted one; the live window is
                // never forced back.
                if let Some(size) = WindowSize::new(width, height) {
                    app.window_size = Some(size);
                }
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
                app.click(Point::new(x as f32, y as f32), w as f32, h as f32);
                dirty = true;
            }
            Some(Event::Wheel { x, y, delta_y, .. }) => {
                let l = layout(w as f32, h as f32);
                let pt = Point::new(x as f32, y as f32);
                if l.list.contains(pt) {
                    let ids = app.visible_ids().len();
                    if delta_y > 0.0 {
                        app.list_scroll = (app.list_scroll + 1).min(ids.saturating_sub(1));
                    } else if delta_y < 0.0 {
                        app.list_scroll = app.list_scroll.saturating_sub(1);
                    }
                } else if l.editor.contains(pt) {
                    app.editor_scroll = (app.editor_scroll + delta_y * 42.0).clamp(0.0, 4000.0);
                }
                dirty = true;
            }
            Some(Event::Text(s)) => {
                if app.focus != Focus::None {
                    app.type_text(&s);
                    dirty = true;
                }
            }
            Some(Event::Key {
                key,
                pressed: true,
                modifiers,
            }) => {
                let primary = modifiers.primary();
                if !app.handle_nav_key(key, modifiers) {
                    match key {
                        Key::Char(c) if primary && c.eq_ignore_ascii_case(&'n') => {
                            app.new_note();
                            app.focus_control("title");
                        }
                        Key::Char(c) if primary && c.eq_ignore_ascii_case(&'d') => {
                            app.duplicate_selected()
                        }
                        Key::Char(c) if primary && c.eq_ignore_ascii_case(&'h') => {
                            app.panel = Some(Panel::History)
                        }
                        Key::Char(c) if primary && c.eq_ignore_ascii_case(&'l') => {
                            app.panel = Some(Panel::Links)
                        }
                        Key::Char(c) if primary && c.eq_ignore_ascii_case(&'e') => {
                            app.panel = Some(Panel::Library)
                        }
                        Key::Char(c) if primary && c.eq_ignore_ascii_case(&'o') => {
                            app.panel = Some(Panel::Organize)
                        }
                        Key::Char(c) if primary && c.eq_ignore_ascii_case(&'r') => {
                            app.seed_picker();
                            app.panel = Some(Panel::Remind)
                        }
                        Key::Char(c) if primary && c.eq_ignore_ascii_case(&'f') => {
                            app.focus = Focus::Search;
                            app.focus_control("search");
                        }
                        Key::Char(c) if primary && c.eq_ignore_ascii_case(&'s') => app.save_now(),
                        Key::Char(c)
                            if primary && c.eq_ignore_ascii_case(&'z') && !modifiers.shift =>
                        {
                            let undone = match app.focus {
                                Focus::Title => app.title_buf.undo(),
                                Focus::Body => app.body_buf.undo(),
                                _ => false,
                            };
                            if undone {
                                app.commit_buffers();
                                app.status = "Undone.".into();
                            }
                        }
                        Key::Char(c)
                            if primary
                                && (c.eq_ignore_ascii_case(&'y')
                                    || (c.eq_ignore_ascii_case(&'z') && modifiers.shift)) =>
                        {
                            let redone = match app.focus {
                                Focus::Title => app.title_buf.redo(),
                                Focus::Body => app.body_buf.redo(),
                                _ => false,
                            };
                            if redone {
                                app.commit_buffers();
                                app.status = "Redone.".into();
                            }
                        }
                        Key::Escape => {
                            app.panel = None;
                            if app.focus == Focus::Search && !app.query.is_empty() {
                                app.query.clear();
                                let ids = app.visible_ids();
                                app.selected = ids.first().copied();
                                app.sync_buffers();
                            }
                            if matches!(app.focus, Focus::Notebook(_)) {
                                app.confirm_field();
                            }
                            app.tag_input.clear();
                            app.tag_rename = None;
                            app.confirm_delete_tag = None;
                            app.confirm_delete_notebook = None;
                            app.confirm_purge = None;
                            app.focus = Focus::None;
                        }
                        Key::Backspace if primary => {
                            let done = match app.focus {
                                Focus::Title => app.title_buf.delete_word_back(),
                                Focus::Body => app.body_buf.delete_word_back(),
                                _ => false,
                            };
                            if done {
                                app.commit_buffers();
                            }
                        }
                        Key::Backspace => app.backspace(),
                        Key::Enter => {
                            if matches!(
                                app.focus,
                                Focus::Tag
                                    | Focus::TagRename
                                    | Focus::Notebook(_)
                                    | Focus::ImportPath
                                    | Focus::SyncPath
                            ) {
                                app.confirm_field();
                            } else if app.focus == Focus::Body {
                                app.type_text("\n");
                            } else if app.focus == Focus::Title {
                                app.focus = Focus::Body;
                            }
                        }
                        Key::Left if matches!(app.focus, Focus::Title) => app.title_buf.move_left(),
                        Key::Right if matches!(app.focus, Focus::Title) => {
                            app.title_buf.move_right()
                        }
                        Key::Left if matches!(app.focus, Focus::Body) => app.body_buf.move_left(),
                        Key::Right if matches!(app.focus, Focus::Body) => app.body_buf.move_right(),
                        Key::Home if matches!(app.focus, Focus::Title) => app.title_buf.move_home(),
                        Key::End if matches!(app.focus, Focus::Title) => app.title_buf.move_end(),
                        Key::Home if matches!(app.focus, Focus::Body) => app.body_buf.move_home(),
                        Key::End if matches!(app.focus, Focus::Body) => app.body_buf.move_end(),
                        Key::Down if app.focus == Focus::Body => app.body_buf.move_vertical(1),
                        Key::Up if app.focus == Focus::Body => app.body_buf.move_vertical(-1),
                        Key::Down if app.focus == Focus::None || app.focus == Focus::Search => {
                            app.move_selection(1)
                        }
                        Key::Up if app.focus == Focus::None || app.focus == Focus::Search => {
                            app.move_selection(-1)
                        }
                        Key::Delete if app.focus == Focus::Title => {
                            if app.title_buf.delete_forward() {
                                app.commit_buffers();
                            }
                        }
                        Key::Delete if app.focus == Focus::Body => {
                            if app.body_buf.delete_forward() {
                                app.commit_buffers();
                            }
                        }
                        Key::Delete if app.focus == Focus::None => {
                            if let Some(id) = app.selected {
                                let trashed =
                                    app.store.note(id).map(|n| n.trashed).unwrap_or(false);
                                if trashed {
                                    app.editor_action(2);
                                } else {
                                    app.store.trash(id, now_unix());
                                    app.after_change(
                                        "Moved to Trash. Restore it from the Trash view.",
                                    );
                                }
                            }
                        }
                        _ => {}
                    }
                }
                dirty = true;
            }
            _ => {}
        }
        if app.poll_a11y_commands() {
            dirty = true;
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
    // Final save on close when backed by a real store.
    app.prefs_flush();
    if let Some(path) = &app.store_path {
        let _ = save_store(&app.store, path);
    }
}

#[cfg(test)]
mod gui_wiring_tests {
    use super::*;

    fn demo_app() -> App {
        App::new(
            theme_from(ThemeKind::Light),
            demo_store(now_unix()),
            None,
            true,
        )
    }

    #[test]
    fn title_rename_rewrites_inbound_links_on_finish_not_per_keystroke() {
        let mut app = demo_app();
        let groceries = app
            .store
            .notes
            .iter()
            .find(|n| n.title == "Weekend groceries (demo)")
            .map(|n| n.id)
            .unwrap();
        app.selected = Some(groceries);
        app.sync_buffers();
        // Type the new title keystroke by keystroke (through an
        // empty intermediate): other notes stay untouched while
        // title editing is in progress.
        app.focus = Focus::Title;
        app.title_buf.reset("", false);
        app.commit_buffers();
        app.title_buf.reset("Weekend market list (demo)", false);
        app.commit_buffers();
        assert!(app
            .store
            .notes
            .iter()
            .any(|n| n.body.contains("[[Weekend groceries (demo)]]")));
        // Enter finishes the rename: the Welcome note's link is
        // rewritten once, from the pre-edit title, and reported.
        app.confirm_field();
        assert_eq!(app.focus, Focus::None);
        assert!(app
            .store
            .notes
            .iter()
            .any(|n| n.body.contains("[[Weekend market list (demo)]]")));
        assert!(!app
            .store
            .notes
            .iter()
            .any(|n| n.body.contains("[[Weekend groceries (demo)]]")));
        assert!(
            app.status.contains("updated 1 link in 1 note"),
            "status: {}",
            app.status
        );
        // A second finish with no further rename is a no-op and
        // does not clobber the report.
        app.autosave_tick();
        assert!(app.status.contains("updated 1 link in 1 note"));
    }

    #[test]
    fn history_panel_restore_copy_and_pin() {
        let mut app = demo_app();
        let note_id = app.selected.unwrap();
        assert_eq!(app.store.revisions_for(note_id).len(), 2);
        app.panel_action("panel:history");
        assert_eq!(app.panel, Some(Panel::History));
        // Restore the scratch-line revision, then it is current.
        let scratch = app.store.revisions_for(note_id)[0].id;
        app.panel_action(&format!("rev-restore:{scratch}"));
        assert!(app
            .store
            .note(note_id)
            .unwrap()
            .body
            .contains("Scratch line"));
        // Restore-as-copy leaves the note alone and selects the copy.
        let pinned = app
            .store
            .revisions_for(note_id)
            .iter()
            .find(|r| r.pinned)
            .map(|r| r.id)
            .unwrap();
        app.panel_action(&format!("rev-copy:{pinned}"));
        assert_ne!(app.selected, Some(note_id));
        assert!(app
            .store
            .note(app.selected.unwrap())
            .unwrap()
            .title
            .contains("(restored)"));
        // Pin toggling goes through the panel action.
        app.selected = Some(note_id);
        app.panel_action(&format!("rev-pin:{pinned}"));
        assert!(!app.store.revision(pinned).unwrap().pinned);
    }

    #[test]
    fn history_panel_restore_rewrites_inbound_links() {
        let mut app = demo_app();
        let groceries = app
            .store
            .notes
            .iter()
            .find(|n| n.title == "Weekend groceries (demo)")
            .map(|n| n.id)
            .unwrap();
        // Snapshot under the original title, then rename through
        // the title-edit path so the Welcome link follows.
        let rev = app
            .store
            .snapshot_labeled(groceries, "Before rename", now_unix())
            .unwrap();
        app.selected = Some(groceries);
        app.sync_buffers();
        app.focus = Focus::Title;
        app.title_buf.reset("Weekend market list (demo)", false);
        app.commit_buffers();
        app.confirm_field();
        assert!(app
            .store
            .notes
            .iter()
            .any(|n| n.body.contains("[[Weekend market list (demo)]]")));

        // Restoring the snapshot from the History panel brings
        // the title back and rewrites the inbound link with it,
        // reported in the status line (not clobbered by the
        // rename-finish path during buffer sync).
        app.panel_action("panel:history");
        app.panel_action(&format!("rev-restore:{rev}"));
        assert_eq!(
            app.store.note(groceries).unwrap().title,
            "Weekend groceries (demo)"
        );
        assert!(app
            .store
            .notes
            .iter()
            .any(|n| n.body.contains("[[Weekend groceries (demo)]]")));
        assert!(!app
            .store
            .notes
            .iter()
            .any(|n| n.body.contains("[[Weekend market list (demo)]]")));
        assert!(
            app.status
                .contains("updated 1 link in 1 note to the restored title"),
            "status: {}",
            app.status
        );
        assert_eq!(app.title_buf.text(), "Weekend groceries (demo)");
        // A later autosave tick does not re-run a rename rewrite
        // or clobber the restore report.
        app.autosave_tick();
        assert!(
            app.status
                .contains("updated 1 link in 1 note to the restored title"),
            "status: {}",
            app.status
        );
        // The pre-restore (renamed) state is in History to undo.
        assert!(app
            .store
            .revisions_for(groceries)
            .iter()
            .any(|r| r.title == "Weekend market list (demo)"));
    }

    #[test]
    fn links_panel_goto_and_search_snippets() {
        let mut app = demo_app();
        app.panel_action("panel:links");
        assert_eq!(app.panel, Some(Panel::Links));
        assert_eq!(broken_links(&app.store).len(), 1);
        let groceries = app
            .store
            .notes
            .iter()
            .find(|n| n.title.contains("groceries"))
            .map(|n| n.id)
            .unwrap();
        app.panel_action(&format!("goto:{groceries}"));
        assert_eq!(app.selected, Some(groceries));
        // Ranked search carries a snippet for the card.
        app.query = "markdown #demo".into();
        let hits = app.index.search(&app.query);
        assert!(!hits.is_empty());
        assert!(hits[0].snippet.to_lowercase().contains("markdown"));
        assert_eq!(app.visible_ids()[0], hits[0].note_id);
    }

    fn drawn_app() -> App {
        let mut app = demo_app();
        let text = Text::load();
        let mut fb = Framebuffer::new(1440, 900);
        draw(&mut app, &text, &mut fb, 1440.0, 900.0, 1.0);
        app
    }

    #[test]
    fn narrow_editor_header_stacks_without_overlap() {
        fn overlaps(a: Rect, b: Rect) -> bool {
            a.x() < b.right() && b.x() < a.right() && a.y() < b.bottom() && b.y() < a.bottom()
        }
        // 720 = minimum window, 1024 = reported crowding,
        // 1152/1280 = previously clean widths (must stay so).
        for (w, h) in [
            (720.0, 480.0),
            (1024.0, 768.0),
            (1152.0, 800.0),
            (1280.0, 820.0),
        ] {
            let l = layout(w, h);
            let header = editor_header(l.editor);
            let title = Rect::new(
                l.editor.x() + 28.0,
                l.editor.y() + 10.0,
                header.title_w,
                44.0,
            );
            let actions: Vec<Rect> = (0..4).map(|i| editor_action_rect(i, l.editor)).collect();
            for (i, r) in actions.iter().enumerate() {
                assert!(!overlaps(title, *r), "{w}x{h} action {i} overlaps title");
                assert!(
                    r.x() >= l.editor.x() && r.right() <= l.editor.right() + 0.5,
                    "{w}x{h} action {i} escapes editor: {r:?} vs {:?}",
                    l.editor
                );
                for other in &actions[i + 1..] {
                    assert!(!overlaps(*r, *other), "{w}x{h} actions overlap");
                }
            }
            assert!(
                header.chip_y + 22.0 <= header.divider_y,
                "{w} chips cross divider"
            );
            assert!(header.body_y > header.divider_y, "{w} body above divider");
            if header.compact {
                assert!(
                    header.tab_y >= header.chip_y + 22.0,
                    "{w} tabs share tag row"
                );
            }
            // Painted inspector tabs + add-tag chip: inside the
            // editor, pairwise clear, tabs clear of the tag row.
            let mut app = demo_app();
            let text = Text::load();
            let mut fb = Framebuffer::new(w as u32, h as u32);
            draw(&mut app, &text, &mut fb, w, h, 1.0);
            let tabs: Vec<Rect> = app
                .panel_rects
                .iter()
                .filter(|(_, id)| id.starts_with("panel:") && id != "panel:bg")
                .map(|(r, _)| *r)
                .collect();
            assert_eq!(tabs.len(), 6, "{w}x{h} inspector tabs");
            for (i, r) in tabs.iter().enumerate() {
                assert!(
                    r.x() >= l.editor.x() && r.right() <= l.editor.right() + 0.5,
                    "{w}x{h} tab {i} escapes editor"
                );
                assert!(
                    r.bottom() <= l.editor.y() + header.divider_y + 0.5,
                    "{w}x{h} tab {i} crosses divider"
                );
                for other in &tabs[i + 1..] {
                    assert!(!overlaps(*r, *other), "{w}x{h} tabs overlap");
                }
                if let Some(tag) = app.add_tag_rect {
                    assert!(!overlaps(*r, tag), "{w}x{h} tab {i} overlaps add-tag chip");
                }
            }
        }
    }

    fn tab(app: &mut App) {
        assert!(app.handle_nav_key(Key::Tab, Modifiers::NONE));
    }

    #[test]
    fn a11y_tree_names_roles_states_publish_clean() {
        let mut app = drawn_app();
        // Panel open so its controls are in the tree too.
        app.panel = Some(Panel::History);
        let text = Text::load();
        let mut fb = Framebuffer::new(1440, 900);
        draw(&mut app, &text, &mut fb, 1440.0, 900.0, 1.0);
        let (node, issues) = app
            .a11y
            .publish("Crabby Notes", Rect::new(0.0, 0.0, 1440.0, 900.0));
        assert!(
            issues.iter().all(|i| i.severity != ui::Severity::Error),
            "{issues:?}"
        );
        let node = node.expect("audited tree");
        let theme = node.find_by_action_id("theme:light").unwrap();
        assert_eq!(theme.role, ui::Role::RadioButton);
        assert!(theme.state.selected && theme.state.checked);
        assert_eq!(theme.name, "Light theme");
        let view = node.find_by_action_id("view:all").unwrap();
        assert_eq!(view.role, ui::Role::ListItem);
        assert!(view.state.selected);
        assert!(view.name.starts_with("All Notes,"), "{}", view.name);
        let search = node.find_by_action_id("search").unwrap();
        assert_eq!(search.role, ui::Role::TextField);
        let selected = app.selected.unwrap();
        let card = node.find_by_action_id(&format!("note:{selected}")).unwrap();
        assert!(card.state.selected);
        assert!(
            card.name.contains("Welcome to Crabby Notes"),
            "{}",
            card.name
        );
        assert!(card.name.contains("pinned"), "{}", card.name);
        let title = node.find_by_action_id("title").unwrap();
        assert_eq!(title.role, ui::Role::TextField);
        let pin = node.find_by_action_id("editor:0").unwrap();
        assert_eq!(pin.role, ui::Role::ToggleButton);
        assert!(pin.state.checked, "welcome note is pinned");
        let body = node.find_by_action_id("body").unwrap();
        assert_eq!(body.role, ui::Role::TextField);
        let first_box = node.find_by_action_id("checkbox:0").unwrap();
        assert_eq!(first_box.role, ui::Role::CheckBox);
        assert!(first_box.state.checked);
        assert!(first_box.name.contains("Open a note"), "{}", first_box.name);
        let second_box = node.find_by_action_id("checkbox:1").unwrap();
        assert!(!second_box.state.checked);
        let tab_node = node.find_by_action_id("panel:history").unwrap();
        assert_eq!(tab_node.role, ui::Role::Tab);
        assert!(tab_node.state.selected);
        assert!(node.find_by_action_id("rev:snapshot").is_some());
        assert!(node.find_by_action_id("panel:close").is_some());
        // The shared snapshot the bridge serves was published.
        let (snapshot, _gen) = app.a11y_shared.snapshot();
        assert!(snapshot.is_some());
    }

    #[test]
    fn keyboard_tab_order_and_activation_share_click_paths() {
        let mut app = drawn_app();
        // Theme group (selected member), views group (selected
        // member), New Notebook, New Note, search...
        tab(&mut app);
        assert_eq!(app.a11y.focused_id(), Some("theme:light"));
        tab(&mut app);
        assert_eq!(app.a11y.focused_id(), Some("view:all"));
        tab(&mut app);
        assert_eq!(app.a11y.focused_id(), Some("new-notebook"));
        tab(&mut app);
        assert_eq!(app.a11y.focused_id(), Some("new-note"));
        tab(&mut app);
        assert_eq!(app.a11y.focused_id(), Some("search"));
        assert_eq!(app.focus, Focus::Search, "typing lands in search");
        app.type_text("groceries");
        assert_eq!(app.query, "groceries");
        // Shift+Tab back to New Note; Enter creates a note and
        // lands editing its title, exactly like a click.
        let shift = Modifiers {
            shift: true,
            ..Modifiers::NONE
        };
        assert!(app.handle_nav_key(Key::Tab, shift));
        assert_eq!(app.a11y.focused_id(), Some("new-note"));
        let before = app.store.notes.len();
        assert!(app.handle_nav_key(Key::Enter, Modifiers::NONE));
        assert_eq!(app.store.notes.len(), before + 1);
        assert_eq!(app.focus, Focus::Title);
        assert_eq!(app.a11y.focused_id(), Some("title"));
        // Alt+F jumps to search from anywhere.
        let alt = Modifiers {
            alt: true,
            ..Modifiers::NONE
        };
        assert!(app.handle_nav_key(Key::Char('f'), alt));
        assert_eq!(app.a11y.focused_id(), Some("search"));
        assert_eq!(app.focus, Focus::Search);
    }

    #[test]
    fn arrows_move_within_groups_and_select() {
        let mut app = drawn_app();
        assert!(app.focus_control("view:all"));
        assert!(app.handle_nav_key(Key::Down, Modifiers::NONE));
        assert_eq!(app.a11y.focused_id(), Some("view:pinned"));
        assert_eq!(app.view, View::Pinned, "selection follows focus");
        // Note list: arrowing selects the next card.
        assert!(app.focus_control("view:all"));
        app.activate("view:all");
        let first = app.selected.unwrap();
        assert!(app.focus_control(&format!("note:{first}")));
        assert!(app.handle_nav_key(Key::Down, Modifiers::NONE));
        assert_ne!(app.selected, Some(first));
        assert_eq!(
            app.a11y.focused_id(),
            Some(format!("note:{}", app.selected.unwrap()).as_str())
        );
        // Theme radios: Right switches theme.
        assert!(app.focus_control("theme:light"));
        assert!(app.handle_nav_key(Key::Right, Modifiers::NONE));
        assert_eq!(app.theme.kind, ThemeKind::Dark);
        // Inspector tabs: Right opens the next panel.
        assert!(app.focus_control("panel:history"));
        assert!(app.handle_nav_key(Key::Right, Modifiers::NONE));
        assert_eq!(app.panel, Some(Panel::Links));
    }

    #[test]
    fn at_commands_route_through_activation() {
        let mut app = drawn_app();
        let selected = app.selected.unwrap();
        assert!(app.store.note(selected).unwrap().pinned);
        // Activate unpins via the editor action path.
        app.a11y_shared.push_command(ui::A11yCommand::Activate {
            action_id: "editor:0".into(),
        });
        assert!(app.poll_a11y_commands());
        assert!(!app.store.note(selected).unwrap().pinned);
        // Checkbox toggle via AT.
        app.a11y_shared.push_command(ui::A11yCommand::Activate {
            action_id: "checkbox:1".into(),
        });
        assert!(app.poll_a11y_commands());
        assert!(app
            .store
            .note(selected)
            .unwrap()
            .body
            .contains("[x] Tick a checkbox"));
        // EditableText on search and title.
        app.a11y_shared.push_command(ui::A11yCommand::SetText {
            action_id: "search".into(),
            text: "groceries".into(),
        });
        assert!(app.poll_a11y_commands());
        assert_eq!(app.query, "groceries");
        assert_eq!(app.focus, Focus::Search);
        app.a11y_shared.push_command(ui::A11yCommand::SetText {
            action_id: "title".into(),
            text: "Renamed by AT".into(),
        });
        assert!(app.poll_a11y_commands());
        assert_eq!(
            app.store.note(app.selected.unwrap()).unwrap().title,
            "Renamed by AT"
        );
        // Selection container: second child of Notes group.
        app.query.clear();
        let text = Text::load();
        let mut fb = Framebuffer::new(1440, 900);
        draw(&mut app, &text, &mut fb, 1440.0, 900.0, 1.0);
        let ids = app.visible_ids();
        app.a11y_shared.push_command(ui::A11yCommand::SelectChild {
            action_id: "group:Notes".into(),
            index: 1,
            mode: ui::SelectMode::Replace,
        });
        assert!(app.poll_a11y_commands());
        assert_eq!(app.selected, Some(ids[1]));
        // Focus command lands editing focus on the body.
        app.a11y_shared.push_command(ui::A11yCommand::Focus {
            action_id: "body".into(),
        });
        assert!(app.poll_a11y_commands());
        assert_eq!(app.focus, Focus::Body);
        assert!(!app.poll_a11y_commands(), "queue drained");
    }

    #[test]
    fn pointer_click_uses_semantic_registry() {
        let mut app = drawn_app();
        // Click the search field centre: focus follows pointer.
        let sr = search_rect(layout(1440.0, 900.0).list);
        app.click(sr.center(), 1440.0, 900.0);
        assert_eq!(app.focus, Focus::Search);
        assert_eq!(app.a11y.focused_id(), Some("search"));
        // Click a checklist box: toggles instead of entering
        // body editing (boxes register after the body).
        let (box_rect, _) = app.checkbox_rects[1];
        app.click(box_rect.center(), 1440.0, 900.0);
        let selected = app.selected.unwrap();
        assert!(app
            .store
            .note(selected)
            .unwrap()
            .body
            .contains("[x] Tick a checkbox"));
        assert_eq!(app.a11y.focused_id(), Some("checkbox:1"));
        // Panel background swallows clicks.
        app.panel = Some(Panel::Library);
        let text = Text::load();
        let mut fb = Framebuffer::new(1440, 900);
        draw(&mut app, &text, &mut fb, 1440.0, 900.0, 1.0);
        let (bg, _) = app
            .panel_rects
            .iter()
            .find(|(_, id)| id == "panel:bg")
            .unwrap();
        let bg = *bg;
        app.focus = Focus::None;
        app.click(Point::new(bg.x() + 6.0, bg.y() + 6.0), 1440.0, 900.0);
        assert_eq!(app.focus, Focus::None, "no fall-through to body");
        assert_eq!(app.panel, Some(Panel::Library));
    }
    #[test]
    fn export_notebook_action_writes_live_notes_beside_store() {
        let dir =
            std::env::temp_dir().join(format!("crabby-notes-gui-export-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut app = demo_app();
        app.store_path = Some(dir.join("store.txt"));
        app.apply_render_state(Some("export-notebook"));
        app.panel_action("export-notebook");
        assert!(
            app.status.starts_with("Exported 1 live Work notes to "),
            "{}",
            app.status
        );
        let exported = dir.join("crabby-notes-work/release-checklist-demo.md");
        let text = std::fs::read_to_string(&exported).unwrap();
        assert!(text.contains("notebook: \"Work\""), "{text}");
        // Second export never overwrites the first folder.
        app.panel_action("export-notebook");
        assert!(dir.join("crabby-notes-work-2").is_dir(), "{}", app.status);
        // No notebook context: honest prompt, no folder.
        app.view = View::All;
        app.selected = None;
        app.panel_action("export-notebook");
        assert!(app.status.contains("Open a notebook"), "{}", app.status);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn import_action_reads_import_folder_with_attachments() {
        let dir =
            std::env::temp_dir().join(format!("crabby-notes-gui-import-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut app = demo_app();
        app.store_path = Some(dir.join("store.txt"));
        // No folder yet: honest instructions, nothing imported.
        let before = app.store.notes.len();
        app.panel_action("import-dir");
        assert!(
            app.status.contains("No import folder yet"),
            "{}",
            app.status
        );
        assert_eq!(app.store.notes.len(), before);
        let imp = dir.join("crabby-notes-import");
        std::fs::create_dir_all(imp.join("attachments")).unwrap();
        std::fs::write(imp.join("attachments/chart.png"), b"png-bytes").unwrap();
        std::fs::write(imp.join("imported.md"),
            "---\ntitle: \"Imported note\"\nattachment: \"attachments/chart.png\" (9 bytes, image/png)\n---\n\nhello\n").unwrap();
        app.panel_action("import-dir");
        assert!(
            app.status
                .starts_with("Imported 1 notes and 1 attachment files"),
            "{}",
            app.status
        );
        assert_eq!(app.store.notes.len(), before + 1);
        assert!(dir.join("attachments/chart.png").is_file());
        let selected = app.store.note(app.selected.unwrap()).unwrap();
        assert_eq!(selected.title, "Imported note");
        assert_eq!(selected.attachments.len(), 1);
        assert!(selected.attachments[0].sha256_hex.is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn enex_import_and_export_actions_round_trip() {
        let dir =
            std::env::temp_dir().join(format!("crabby-notes-gui-enex-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut app = demo_app();
        app.store_path = Some(dir.join("store.txt"));
        // Import: an .enex path in the import picker.
        let enex_path = dir.join("evernote.enex");
        std::fs::write(
            &enex_path,
            "<en-export><note><title>From Evernote</title><content><![CDATA[\
             <en-note><div>migrated&nbsp;body</div></en-note>]]></content>\
             <tag>imported</tag></note></en-export>",
        )
        .unwrap();
        app.import_path = enex_path.to_string_lossy().into_owned();
        let before = app.store.notes.len();
        app.panel_action("import-dir");
        assert!(
            app.status
                .starts_with("Imported 1 notes and 0 attachment files"),
            "{}",
            app.status
        );
        assert_eq!(app.store.notes.len(), before + 1);
        let selected = app.store.note(app.selected.unwrap()).unwrap();
        assert_eq!(selected.title, "From Evernote");
        assert!(selected.body.contains("migrated"), "{}", selected.body);
        assert!(app.store.notebooks.iter().any(|n| n.name == "Evernote"));
        // Hostile ENEX: named failure, nothing imported.
        std::fs::write(
            &enex_path,
            "<!DOCTYPE en-export [<!ENTITY a \"x\">]><en-export></en-export>",
        )
        .unwrap();
        app.panel_action("import-dir");
        assert!(
            app.status.starts_with("ENEX import failed"),
            "{}",
            app.status
        );
        assert_eq!(app.store.notes.len(), before + 1);
        // Export: new file beside the store, never overwritten.
        app.panel_action("export-enex");
        let exported = dir.join("crabby-notes-export.enex");
        assert!(exported.is_file(), "{}", app.status);
        let text = std::fs::read_to_string(&exported).unwrap();
        assert!(text.contains("<en-export"), "{text}");
        assert!(text.contains("From Evernote"), "{text}");
        app.panel_action("export-enex");
        assert!(dir.join("crabby-notes-export (2).enex").is_file());
        assert_eq!(std::fs::read_to_string(&exported).unwrap(), text);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn date_picker_picks_into_typed_field_and_sets_reminder() {
        let mut app = demo_app();
        let note_id = app.selected.unwrap();
        app.panel_action("panel:remind");
        assert_eq!(app.panel, Some(Panel::Remind));
        // Seeded value is mirrored into the typed field.
        assert_eq!(app.reminder_input, app.picker.format_input());
        assert!(parse_reminder_at(&app.reminder_input).is_some());
        // Drawn grid exposes day/nav/time actions.
        let text = Text::load();
        let mut fb = Framebuffer::new(1440, 900);
        draw(&mut app, &text, &mut fb, 1440.0, 900.0, 1.0);
        let ids: Vec<&str> = app.panel_rects.iter().map(|(_, id)| id.as_str()).collect();
        for want in [
            "picker:prev-month",
            "picker:next-year",
            "picker:today",
            "picker:hour-up",
            "picker:minute-down",
        ] {
            assert!(ids.contains(&want), "{want} missing from {ids:?}");
        }
        assert_eq!(
            ids.iter()
                .filter(|id| id.starts_with("picker:day:"))
                .count(),
            42
        );
        // Pick a fixed future date + time, then Set applies it.
        app.panel_action("picker:day:2027-03-15");
        app.panel_action("picker:hour-up");
        app.panel_action("picker:minute-up");
        assert_eq!(app.picker.selected, (2027, 3, 15));
        assert_eq!(app.reminder_input, app.picker.format_input());
        assert!(app.reminder_input.starts_with("2027-03-15 "));
        app.panel_action("reminder:custom");
        let at = app.store.note(note_id).unwrap().reminder.unwrap().at;
        assert_eq!(Some(at), parse_reminder_at(&app.reminder_input));
        // Navigation moves the viewed month, not the selection.
        app.panel_action("picker:next-month");
        assert_eq!(app.picker.title(), "April 2027");
        assert_eq!(app.picker.selected, (2027, 3, 15));
        // Impossible / out-of-range picks are refused by name.
        app.panel_action("picker:day:2027-02-30");
        assert!(
            app.status.contains("outside the reminder range"),
            "{}",
            app.status
        );
        assert_eq!(app.picker.selected, (2027, 3, 15));
        app.panel_action("picker:day:not-a-date");
        assert_eq!(app.picker.selected, (2027, 3, 15));
        // Reopening reseeds from the note's reminder.
        app.panel_action("panel:close");
        app.panel_action("panel:remind");
        assert_eq!(app.picker.selected, (2027, 3, 15));
        assert_eq!(
            panel_label(&app, "picker:day:2027-03-15"),
            "Pick 2027-03-15 for the reminder"
        );
    }

    #[test]
    fn render_states_drive_real_views() {
        // Archived: the demo packing list, out of All Notes.
        let mut app = demo_app();
        app.apply_render_state(Some("archived"));
        assert_eq!(app.view, View::Archived);
        assert!(app.query.is_empty());
        assert_eq!(app.visible_ids().len(), 1);
        let selected = app.store.note(app.selected.unwrap()).unwrap();
        assert!(selected.archived);
        assert_eq!(selected.title, "Old packing list (demo)");

        // Notebook: the demo Work notebook and its one note.
        let mut app = demo_app();
        app.apply_render_state(Some("notebook"));
        let work = app
            .store
            .notebooks
            .iter()
            .find(|nb| nb.name == "Work")
            .unwrap()
            .id;
        assert_eq!(app.view, View::Notebook(work));
        assert_eq!(app.visible_ids().len(), 1);
        assert_eq!(
            app.store.note(app.selected.unwrap()).unwrap().title,
            "Release checklist (demo)"
        );

        // Export-notebook: Work view + Library panel, no files
        // written by the render state itself.
        let mut app = demo_app();
        app.apply_render_state(Some("export-notebook"));
        assert_eq!(app.view, View::Notebook(work));
        assert_eq!(app.panel, Some(Panel::Library));
        assert!(app.status.contains("Work"), "{}", app.status);

        // No-matches: honest empty search, nothing selected.
        let mut app = demo_app();
        app.apply_render_state(Some("no-matches"));
        assert_eq!(app.query, "atlantis");
        assert_eq!(app.focus, Focus::Search);
        assert!(app.visible_ids().is_empty());
        assert_eq!(app.selected, None);

        // Phrase search: markdown minus the "storage format"
        // phrase leaves only the welcome note.
        let mut app = demo_app();
        app.apply_render_state(Some("phrase-search"));
        assert_eq!(app.query, "markdown -\"storage format\"");
        assert_eq!(app.focus, Focus::Search);
        let ids = app.visible_ids();
        assert_eq!(ids.len(), 1);
        assert_eq!(
            app.store.note(ids[0]).unwrap().title,
            "Welcome to Crabby Notes (demo)"
        );

        // Tag view: the #demo slice holds the four live demo
        // notes; the archived and trashed #demo notes stay out.
        let mut app = demo_app();
        app.apply_render_state(Some("tag-view"));
        assert_eq!(app.view, View::Tag("demo".into()));
        assert!(app.query.is_empty());
        assert_eq!(app.visible_ids().len(), 4);
        assert!(app.visible_ids().iter().all(|id| app
            .store
            .note(*id)
            .unwrap()
            .tags
            .contains(&"demo".to_string())));
        assert_eq!(
            app.store.note(app.selected.unwrap()).unwrap().title,
            "Welcome to Crabby Notes (demo)"
        );

        // Unfiled: a real quick-capture note with no notebook is
        // the only live unfiled note (the seeded one is trashed).
        let mut app = demo_app();
        assert_eq!(app.store.count(&View::Unfiled), 0);
        app.apply_render_state(Some("unfiled"));
        assert_eq!(app.view, View::Unfiled);
        assert_eq!(app.visible_ids().len(), 1);
        let selected = app.store.note(app.selected.unwrap()).unwrap();
        assert_eq!(selected.title, "Quick capture (demo)");
        assert_eq!(selected.notebook_id, None);
        assert!(selected.tags.is_empty());

        // New note: the real "+ Note" action leaves an Untitled
        // note selected with the title field focused.
        let mut app = demo_app();
        let notes_before = app.store.notes.len();
        app.apply_render_state(Some("new-note"));
        assert_eq!(app.store.notes.len(), notes_before + 1);
        assert_eq!(app.focus, Focus::Title);
        assert_eq!(
            app.store.note(app.selected.unwrap()).unwrap().title,
            "Untitled note"
        );
        assert!(app.status.contains("New note created"));
        // Export: Library panel, attachment-bearing note selected.
        let mut app = demo_app();
        app.apply_render_state(Some("export"));
        assert_eq!(app.panel, Some(Panel::Library));
        let selected = app.store.note(app.selected.unwrap()).unwrap();
        assert!(!selected.attachments.is_empty());
        assert!(app.status.contains("attachment files"));

        // Unknown / absent states change nothing.
        let mut app = demo_app();
        let before = app.selected;
        let status_before = app.status.clone();
        let notes_before = app.store.notes.len();
        app.apply_render_state(Some("bogus"));
        app.apply_render_state(None);
        assert_eq!(app.view, View::All);
        assert!(app.query.is_empty());
        assert_eq!(app.selected, before);
        assert_eq!(app.status, status_before);
        assert_eq!(app.store.notes.len(), notes_before);
    }

    #[test]
    fn custom_reminder_time_parses_strictly_and_sets() {
        // 2026-12-20 09:30 UTC round-trips through due_label.
        let at = parse_reminder_at("2026-12-20 09:30").unwrap();
        assert_eq!(due_label(at), "2026-12-20 09:30 UTC");
        assert_eq!(
            parse_reminder_at("2024-02-29 23:59:58")
                .map(due_label)
                .as_deref(),
            Some("2024-02-29 23:59 UTC")
        );
        for bad in [
            "2026-02-29 09:30",
            "2026-13-01 09:30",
            "2026-12-20 24:00",
            "tomorrow",
            "2026/12/20 09:30",
            "",
        ] {
            assert_eq!(parse_reminder_at(bad), None, "{bad}");
        }
        let mut app = demo_app();
        let note_id = app.selected.unwrap();
        app.panel_action("panel:remind");
        app.panel_action("reminder-at");
        assert_eq!(app.focus, Focus::ReminderAt);
        app.reminder_input = "2027-01-15 08:00".into();
        app.confirm_field();
        let note = app.store.note(note_id).unwrap();
        assert_eq!(
            note.reminder.map(|r| due_label(r.at)).as_deref(),
            Some("2027-01-15 08:00 UTC")
        );
        // Invalid input changes nothing and says so.
        app.reminder_input = "2027-02-30 08:00".into();
        app.panel_action("reminder:custom");
        assert!(app.status.contains("not understood"), "{}", app.status);
        assert_eq!(
            app.store
                .note(note_id)
                .unwrap()
                .reminder
                .map(|r| due_label(r.at))
                .as_deref(),
            Some("2027-01-15 08:00 UTC")
        );
    }

    #[test]
    fn organize_panel_sort_template_move_and_tag_flows() {
        let mut app = demo_app();
        app.panel_action("panel:organize");
        assert_eq!(app.panel, Some(Panel::Organize));
        // Sort by title: pinned Welcome first, rest alphabetical.
        app.panel_action("sort:title");
        assert_eq!(app.sort, SortOrder::TitleAsc);
        let titles: Vec<String> = app
            .visible_ids()
            .iter()
            .map(|id| app.store.note(*id).unwrap().title.clone())
            .collect();
        assert!(titles[0].contains("Welcome"), "pinned first: {titles:?}");
        let mut rest = titles[1..].to_vec();
        rest.sort_by_key(|t| t.to_lowercase());
        assert_eq!(titles[1..], rest[..]);
        // Template creates a real tagged note and selects it.
        let before = app.store.notes.len();
        app.panel_action("template:meeting");
        assert_eq!(app.store.notes.len(), before + 1);
        let created = app.store.note(app.selected.unwrap()).unwrap();
        assert!(created.title.starts_with("Meeting "));
        assert!(created.tags.contains(&"meeting".to_string()));
        assert_eq!(app.panel, None);
        // Move it to a notebook, then Unfiled.
        let work = app
            .store
            .notebooks
            .iter()
            .find(|nb| nb.name == "Work")
            .unwrap()
            .id;
        let created_id = created.id;
        app.panel_action(&format!("move:{work}"));
        assert_eq!(app.store.note(created_id).unwrap().notebook_id, Some(work));
        app.panel_action("move:unfiled");
        assert_eq!(app.store.note(created_id).unwrap().notebook_id, None);
        // Tag rename through the typing flow.
        app.panel_action("tag-rename:meeting");
        assert_eq!(app.focus, Focus::TagRename);
        app.tag_input = "standup".into();
        app.confirm_field();
        assert!(app
            .store
            .note(created_id)
            .unwrap()
            .tags
            .contains(&"standup".to_string()));
        assert_eq!(app.panel, Some(Panel::Organize));
        // Tag delete needs the confirming second click.
        app.panel_action("tag-delete:standup");
        assert!(app
            .store
            .note(created_id)
            .unwrap()
            .tags
            .contains(&"standup".to_string()));
        app.panel_action("tag-delete:standup");
        assert!(!app
            .store
            .note(created_id)
            .unwrap()
            .tags
            .contains(&"standup".to_string()));
        // Notebook delete unfiles, two-click.
        app.view = View::Notebook(work);
        let work_notes = app.store.notebook_note_count(work);
        assert!(work_notes > 0);
        app.panel_action(&format!("notebook-delete:{work}"));
        assert!(app.store.notebook(work).is_some(), "first click only arms");
        app.panel_action(&format!("notebook-delete:{work}"));
        assert!(app.store.notebook(work).is_none());
        assert_eq!(app.view, View::All);
    }

    #[test]
    fn organize_panel_controls_publish_in_a11y_tree() {
        let mut app = demo_app();
        app.panel = Some(Panel::Organize);
        let text = Text::load();
        let mut fb = Framebuffer::new(1440, 900);
        draw(&mut app, &text, &mut fb, 1440.0, 900.0, 1.0);
        let (node, issues) = app
            .a11y
            .publish("Crabby Notes", Rect::new(0.0, 0.0, 1440.0, 900.0));
        assert!(
            issues.iter().all(|i| i.severity != ui::Severity::Error),
            "{issues:?}"
        );
        let node = node.expect("audited tree");
        for id in [
            "panel:organize",
            "sort:title",
            "template:meeting",
            "move:unfiled",
        ] {
            let found = node
                .find_by_action_id(id)
                .unwrap_or_else(|| panic!("{id} in tree"));
            assert!(!found.name.is_empty(), "{id} has an accessible name");
        }
        assert!(node
            .find_by_action_id("sort:updated")
            .unwrap()
            .name
            .contains("active"));
    }

    #[test]
    fn organize_move_and_tag_paging_reach_everything() {
        let mut app = demo_app();
        // Nine extra notebooks: 13 targets, four move pages.
        let mut last = 0;
        for i in 0..9 {
            last = app.store.create_notebook(&format!("Shelf {i}"), 0);
        }
        let note_id = app.selected.unwrap();
        app.panel = Some(Panel::Organize);
        let text = Text::load();
        let mut fb = Framebuffer::new(1440, 900);
        draw(&mut app, &text, &mut fb, 1440.0, 900.0, 1.0);
        let ids: Vec<&str> = app.panel_rects.iter().map(|(_, id)| id.as_str()).collect();
        assert!(ids.contains(&"move-page:next"), "{ids:?}");
        assert!(
            !ids.contains(&format!("move:{last}").as_str()),
            "last notebook is on a later page"
        );
        for _ in 0..3 {
            app.panel_action("move-page:next");
        }
        draw(&mut app, &text, &mut fb, 1440.0, 900.0, 1.0);
        let ids: Vec<&str> = app.panel_rects.iter().map(|(_, id)| id.as_str()).collect();
        assert!(ids.contains(&format!("move:{last}").as_str()), "{ids:?}");
        app.panel_action(&format!("move:{last}"));
        assert_eq!(app.store.note(note_id).unwrap().notebook_id, Some(last));
        // Paging past the end clamps in draw, never wraps.
        app.panel_action("move-page:next");
        app.panel_action("move-page:next");
        draw(&mut app, &text, &mut fb, 1440.0, 900.0, 1.0);
        let pages = (app.store.notebooks.len() + 1).div_ceil(4);
        assert_eq!(app.move_page, pages - 1);
        app.panel_action("move-page:prev");
        assert_eq!(app.move_page, pages - 2);
        // Tag paging likewise (demo tags + seven more).
        for i in 0..7 {
            app.store.add_tag(note_id, &format!("tag-{i}"), now_unix());
        }
        draw(&mut app, &text, &mut fb, 1440.0, 900.0, 1.0);
        let ids: Vec<&str> = app.panel_rects.iter().map(|(_, id)| id.as_str()).collect();
        assert!(ids.contains(&"tag-page:next"), "{ids:?}");
        app.panel_action("tag-page:next");
        assert_eq!(app.tag_page, 1);
        assert_eq!(app.panel, Some(Panel::Organize));
    }

    #[test]
    fn prefs_apply_tick_and_corrupt_sidecar_session_only() {
        let dir =
            std::env::temp_dir().join(format!("crabby-notes-gui-prefs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store_path = dir.join("store.txt");

        let mut app = demo_app();
        app.demo = false;
        app.store_path = Some(store_path.clone());
        let work = app
            .store
            .notebooks
            .iter()
            .find(|nb| nb.name == "Work")
            .unwrap()
            .id;
        let saved = NotesPrefs::snapshot(
            ThemePref::Dark,
            SortOrder::TitleAsc,
            Some(PanelPref::Organize),
            View::Notebook(work),
            Locale::De,
            app.store.list(&View::Notebook(work)).first().map(|n| n.id),
            WindowSize::new(1600, 1000),
            0,
        );
        app.apply_prefs(saved.clone(), true, false, false, None);
        assert_eq!(app.theme.kind, ThemeKind::Dark);
        assert_eq!(app.sort, SortOrder::TitleAsc);
        assert_eq!(app.panel, Some(Panel::Organize));
        assert_eq!(app.view, View::Notebook(work));
        assert_eq!(app.locale, Locale::De);
        // Startup re-baselines: tick writes nothing until a change.
        app.prefs_tick();
        assert!(!crabby_notes::prefs_path_for(&store_path).exists());
        // Explicit theme/locale beat the sidecar.
        app.apply_prefs(saved, true, true, true, None);
        assert_eq!(app.theme.kind, ThemeKind::Dark, "already dark, kept");
        app.theme = theme_from(ThemeKind::Light);
        let mut again = NotesPrefs::default();
        again.theme = Some(ThemePref::Glass);
        again.locale = Some(Locale::Fr);
        app.apply_prefs(again, true, true, true, None);
        assert_eq!(app.theme.kind, ThemeKind::Light);
        assert_ne!(app.locale, Locale::Fr);
        // A change persists through the tick and reloads.
        app.panel_action("sort:words");
        app.view = View::Pinned;
        app.prefs_tick();
        let loaded = load_prefs(&store_path).unwrap();
        assert_eq!(loaded.sort, Some(SortOrder::WordsDesc));
        assert_eq!(loaded.view, Some(View::Pinned));
        assert_eq!(loaded.panel, Some(Some(PanelPref::Organize)));
        // Corrupt sidecar: session-only, bytes untouched by tick.
        std::fs::write(crabby_notes::prefs_path_for(&store_path), "junk\n").unwrap();
        assert!(load_prefs(&store_path).is_err());
        app.apply_prefs(NotesPrefs::default(), false, false, false, None);
        app.panel_action("sort:title");
        app.prefs_tick();
        assert_eq!(
            std::fs::read_to_string(crabby_notes::prefs_path_for(&store_path)).unwrap(),
            "junk\n"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn prefs_window_scroll_restore_debounce_and_flush() {
        let dir =
            std::env::temp_dir().join(format!("crabby-notes-gui-geom-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store_path = dir.join("store.txt");

        let mut app = demo_app();
        app.demo = false;
        app.store_path = Some(store_path.clone());
        // Seed enough notes that scroll 4 with the selection in
        // its page is a real restore, not a clamp.
        for i in 0..12 {
            app.store
                .create_note(&format!("Geom {i:02}"), "b", None, 5_000 + i);
        }
        let ids = app.visible_ids();
        let mut saved = NotesPrefs::default();
        saved.window = WindowSize::new(1600, 1000);
        saved.list_scroll = Some(4);
        saved.selected = Some(Some(ids[6]));
        app.apply_prefs(saved.clone(), true, false, false, None);
        assert_eq!(app.window_size, WindowSize::new(1600, 1000));
        assert_eq!(app.list_scroll, 4);
        assert_eq!(app.selected, Some(ids[6]));
        // Explicit --window wins over the sidecar.
        app.apply_prefs(saved, true, false, false, WindowSize::new(1024, 768));
        assert_eq!(app.window_size, WindowSize::new(1024, 768));
        // Startup re-baselines: no file until a real change.
        app.prefs_tick();
        assert!(!crabby_notes::prefs_path_for(&store_path).exists());
        // A resize/scroll-only change is debounced: the tick
        // right after it writes nothing...
        app.window_size = WindowSize::new(1440, 900);
        app.list_scroll = 2;
        app.prefs_tick();
        assert!(!crabby_notes::prefs_path_for(&store_path).exists());
        // ...but once stable past the debounce it saves.
        if let Some((_, since)) = &mut app.prefs_pending {
            *since = Instant::now() - Duration::from_millis(701);
        } else {
            panic!("geometry change should be pending");
        }
        app.prefs_tick();
        let loaded = load_prefs(&store_path).unwrap();
        assert_eq!(loaded.window, WindowSize::new(1440, 900));
        assert_eq!(loaded.list_scroll, Some(2));
        // Flush (close/Ctrl+S) saves geometry immediately.
        app.window_size = WindowSize::new(1280, 820);
        app.list_scroll = 0;
        app.prefs_flush();
        let loaded = load_prefs(&store_path).unwrap();
        assert_eq!(loaded.window, WindowSize::new(1280, 820));
        assert_eq!(loaded.list_scroll, Some(0));
        // A substantive change saves at once, geometry included.
        app.window_size = WindowSize::new(1920, 1080);
        app.view = View::Pinned;
        app.prefs_tick();
        let loaded = load_prefs(&store_path).unwrap();
        assert_eq!(loaded.window, WindowSize::new(1920, 1080));
        assert_eq!(loaded.view, Some(View::Pinned));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reminder_panel_actions_and_render_state() {
        // Render state: Reminders view (due order, overdue first)
        // with the Remind inspector open on the overdue note.
        let mut app = demo_app();
        app.apply_render_state(Some("reminders"));
        assert_eq!(app.view, View::Reminders);
        assert_eq!(app.panel, Some(Panel::Remind));
        let ids = app.visible_ids();
        assert_eq!(ids.len(), 3, "demo seeds three pending reminders");
        let first = app.store.note(ids[0]).unwrap();
        assert!(first.reminder_overdue(now_unix()));
        assert_eq!(app.selected, Some(ids[0]));
        assert!(app.status.contains("1 overdue"), "{}", app.status);
        // Snooze pushes it a day past now; it leaves the front.
        app.panel_action("reminder:snooze-day");
        let snoozed = app.store.note(ids[0]).unwrap().reminder.unwrap();
        assert!(!snoozed.done && snoozed.at >= now_unix() + 86_400 - 5);
        assert_eq!(app.panel, Some(Panel::Remind));
        // Mark done removes it from the view; undone restores it.
        app.selected = Some(ids[0]);
        app.panel_action("reminder:done");
        assert!(!app.visible_ids().contains(&ids[0]));
        app.selected = Some(ids[0]);
        app.panel_action("reminder:undone");
        assert!(app.visible_ids().contains(&ids[0]));
        // Preset + clear on a note without a reminder.
        let welcome = app
            .store
            .notes
            .iter()
            .find(|n| n.reminder.is_none() && !n.trashed && !n.archived)
            .map(|n| n.id)
            .unwrap();
        app.selected = Some(welcome);
        app.panel_action("reminder:tomorrow");
        let at = app.store.note(welcome).unwrap().reminder.unwrap().at;
        assert!((at - (now_unix() + 86_400)).abs() <= 5);
        app.selected = Some(welcome);
        app.panel_action("reminder:clear");
        assert_eq!(app.store.note(welcome).unwrap().reminder, None);
        // Semantic ids round-trip for the sidebar view.
        assert_eq!(App::view_id(&View::Reminders), "view:reminders");
        assert_eq!(app.view_from_id("view:reminders"), Some(View::Reminders));
    }
}
