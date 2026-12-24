//! CrabbyFiles application shell.
//!
//! Our platform window, CPU renderer, text engine, UI widgets (context
//! menu, tab bar, text fields), theme, and explorer core composed into a
//! working file manager: tabs, history, address/search editing, multi-
//! selection, context menus, clipboard copy/cut/paste, trash, inline
//! rename, grid/list views, hidden toggle, sortable columns.
//! No dependencies above the OS.

// GUI subsystem on Windows: no console window flashes up when
// launched from Explorer. CLI use (--help etc.) still works:
// `attach_parent_console_if_cli` below reattaches to the
// launching terminal's console when arguments are present.
#![cfg_attr(windows, windows_subsystem = "windows")]

/// With the GUI subsystem, a launch from a terminal starts with
/// no console and invalid std handles, so `--help` would print
/// nowhere. When CLI arguments are present, attach to the parent
/// process's console and point the std handles at it. Existing
/// valid handles (redirection to a file/pipe) are left alone, and
/// with no parent console (launched from Explorer) this is a
/// no-op. Must run before anything prints.
#[cfg(windows)]
fn attach_parent_console_if_cli() {
    use std::ffi::c_void;
    if std::env::args_os().len() <= 1 {
        return;
    }
    const ATTACH_PARENT_PROCESS: u32 = u32::MAX; // -1 as DWORD
    const STD_INPUT_HANDLE: i32 = -10;
    const STD_OUTPUT_HANDLE: i32 = -11;
    const STD_ERROR_HANDLE: i32 = -12;
    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const FILE_SHARE_READ: u32 = 0x0000_0001;
    const FILE_SHARE_WRITE: u32 = 0x0000_0002;
    const OPEN_EXISTING: u32 = 3;
    #[link(name = "kernel32")]
    extern "system" {
        fn AttachConsole(process_id: u32) -> i32;
        fn GetStdHandle(std_handle: i32) -> *mut c_void;
        fn SetStdHandle(std_handle: i32, handle: *mut c_void) -> i32;
        fn GetFileType(file: *mut c_void) -> u32;
        fn CreateFileW(
            file_name: *const u16,
            desired_access: u32,
            share_mode: u32,
            security_attributes: *mut c_void,
            creation_disposition: u32,
            flags_and_attributes: u32,
            template_file: *mut c_void,
        ) -> *mut c_void;
    }
    unsafe fn handle_valid(handle: *mut c_void) -> bool {
        // Null / INVALID_HANDLE_VALUE, or a handle GetFileType
        // can't classify (FILE_TYPE_UNKNOWN with an error), means
        // there is nowhere for output to go.
        !handle.is_null() && handle != usize::MAX as *mut c_void && GetFileType(handle) != 0
    }
    unsafe {
        if handle_valid(GetStdHandle(STD_OUTPUT_HANDLE)) {
            return; // already have somewhere to print (incl. redirection)
        }
        if AttachConsole(ATTACH_PARENT_PROCESS) == 0 {
            return; // no parent console (e.g. Explorer launch)
        }
        // AttachConsole only fills in std handles that were null;
        // set any still-invalid ones explicitly via CONIN$/CONOUT$
        // so Rust's stdio (which reads GetStdHandle) sees them.
        for (std_handle, device, access) in [
            (STD_INPUT_HANDLE, "CONIN$", GENERIC_READ),
            (STD_OUTPUT_HANDLE, "CONOUT$", GENERIC_WRITE),
            (STD_ERROR_HANDLE, "CONOUT$", GENERIC_WRITE),
        ] {
            if handle_valid(GetStdHandle(std_handle)) {
                continue;
            }
            let name: Vec<u16> = device.encode_utf16().chain(std::iter::once(0)).collect();
            let handle = CreateFileW(
                name.as_ptr(),
                access,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                std::ptr::null_mut(),
                OPEN_EXISTING,
                0,
                std::ptr::null_mut(),
            );
            if handle_valid(handle) {
                SetStdHandle(std_handle, handle);
            }
        }
    }
}

#[cfg(not(windows))]
fn attach_parent_console_if_cli() {}

use crabby_core::ops;
use crabby_core::thumb_cache::{PendingThumbs, ThumbCache, ThumbKey};
use crabby_core::viewport::Viewport;
use crabby_core::{
    format_size, grouped_content_height, grouped_grid_cell_top, grouped_grid_cell_top_with_tops,
    grouped_grid_col, grouped_grid_content_height, grouped_grid_header_tops, grouped_grid_hit,
    grouped_header_top, grouped_hit, grouped_row_top, grouped_visible_order, list_directory,
    places, sort_entries_spec, spawn_loader, CollapsedGroups, Entry, FolderViewState,
    FolderViewStore, GroupHeader, GroupKey, GroupedHit, LoadEvent, Loader, Place, SortKey,
    SortSpec,
};
use crabby_text::{AlphaBitmap, Font};
use foundation::{Color, Point, Rect, ScaleFactor};
use platform::{
    create_window, Candidates, Composition, Event, Key, Modifiers, MouseButton, Window,
    WindowConfig,
};
use render::{Framebuffer, Painter, Scene};
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};
use ui::{
    ContextMenu, HoverMap, MenuEntry, MenuIcon, MenuItem, MenuKey, MenuOutcome, TabBar, TextDraw,
    TextField, Theme, MAX_TABS,
};

mod a11y;
mod archive_ui;
mod cleanup_ui;
mod compare_depth;
mod crash;
mod depth_ui;
mod explorer_depth;
mod features;
mod folder_tools;
mod gpu_present;
mod i18n;
mod i18n_dialogs;
mod i18n_extra;
mod icons;
mod index_ui;
mod journal_depth;
mod migration;
mod nearby_net;
mod network;
mod open_with_ui;
mod ops_ui;
mod organize;
mod plugins;
mod properties;
mod saved_search_ui;
mod settings;
mod shell_integration;
mod speedtest;
mod terminal;
mod tools_depth;
mod trash_ui;
mod update_ui;
mod views;
mod volumes_ui;
mod watch_ui;
use a11y::FocusTarget;
use archive_ui::ArchiveState;
use cleanup_ui::CleanupDlg;
use compare_depth::{CompareDlg, NameAuditDlg};
use depth_ui::{ClipDlg, KbDragDlg};
use explorer_depth::CrumbOverflow;
use features::{BatchDlg, GlobalSearch, IndexMsg, NearbyDlg, Palette, PreviewData};
use folder_tools::OrganizeDlg;
use index_ui::IndexDlg;
use journal_depth::{JournalDlg, JournalService};
use migration::WizardDlg;
use nearby_net::NearbyNet;
use network::NetworkState;
use open_with_ui::OpenWithDlg;
use ops_ui::OpsUi;
use organize::{DragState, GitBadge, TagDlg};
use properties::PropertiesDlg;
use saved_search_ui::SavedSearchDlg;
use settings::{AppSettings, SettingsDlg};
use speedtest::SpeedDlg;
use terminal::TerminalPane;
use tools_depth::{LinksDlg, StorageDlg};
use trash_ui::TrashDlg;
use views::Column;
use volumes_ui::VolumesDlg;

/// Case-insensitive substring match for folder search. `query` is
/// already lowercased. ASCII names/queries avoid allocation entirely.
fn name_matches(name: &str, query: &str) -> bool {
    if name.is_ascii() && query.is_ascii() {
        let (n, q) = (name.as_bytes(), query.as_bytes());
        if q.len() > n.len() {
            return false;
        }
        return n.windows(q.len()).any(|w| w.eq_ignore_ascii_case(q));
    }
    name.to_lowercase().contains(query)
}

const TABS_H: f32 = 38.0;
const TOOLBAR_H: f32 = 58.0;
const HEADER_H: f32 = 38.0;
/// Height of a group-by header band in list view.
pub(crate) const GROUP_BAND_H: f32 = 26.0;

/// Apply the current group-by key to a tab's filtered indices:
/// display order, header bands, and collapse accounting land on
/// the tab together so draw/click/status can never disagree.
/// Group direction follows the primary sort direction; relative
/// date buckets use the local day (settings::local_utc_offset_minutes).
fn apply_grouping(
    tab: &mut TabState,
    base: Vec<usize>,
    group_key: GroupKey,
    ascending: bool,
    collapsed: &CollapsedGroups,
) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let grouped = grouped_visible_order(
        &tab.entries,
        &base,
        group_key,
        ascending,
        now,
        settings::local_utc_offset_minutes(now),
        collapsed,
    );
    tab.visible = grouped.order;
    tab.group_headers = grouped.headers;
    tab.group_count = grouped.group_count;
    tab.group_hidden = grouped.hidden_by_collapse;
}
const STATUS_H: f32 = 34.0;
const SIDEBAR_W: f32 = 232.0;
const CELL_W: f32 = 118.0;

fn load_font() -> Option<Font> {
    // Recursive scored discovery over the system font dirs
    // (fontconfig + XDG included), embedded subset as last resort.
    // Fixed Debian paths rendered blank text on Arch, whose layout
    // is /usr/share/fonts/{noto,TTF,cantarell,...} (issue #1).
    crabby_text::load_ui_font()
}

struct TextRenderer {
    font: Option<Font>,
    mono: Option<Font>,
    /// Rasterized glyph + advance (px) per (char, size).
    cache: RefCell<HashMap<(char, u32), (AlphaBitmap, f32)>>,
    mono_cache: RefCell<HashMap<(char, u32), AlphaBitmap>>,
    /// Measured string widths per size: size -> text -> width.
    /// Bounded; cleared wholesale when full.
    width_cache: RefCell<HashMap<u32, HashMap<String, f32>>>,
    /// Whether the primary font covers printable ASCII (checked once).
    ascii_ok: RefCell<Option<bool>>,
    /// Lazily-built fallback database for scripts the primary font
    /// cannot render (Arabic, CJK, ...): shaped runs + bidi reorder.
    fallback: RefCell<Option<crabby_text::FontDatabase>>,
    glyph_cache: RefCell<HashMap<(usize, u16, u32), AlphaBitmap>>,
}

fn load_mono_font() -> Option<Font> {
    crabby_text::load_mono_font()
}

impl TextRenderer {
    /// True when the primary font cannot render this text faithfully:
    /// RTL script (needs shaping + bidi reorder) or missing glyphs
    /// (CJK, Arabic, ...). Such text goes through the fallback
    /// database; everything else keeps the fast per-char path.
    fn needs_shaping(&self, text: &str) -> bool {
        // Fast path: pure ASCII with a font that covers it (the
        // overwhelmingly common case in file listings).
        if text.is_ascii() {
            let mut slot = self.ascii_ok.borrow_mut();
            let ok = *slot.get_or_insert_with(|| match &self.font {
                Some(font) => (33u8..127).all(|b| font.glyph_id(b as char) != 0),
                None => true,
            });
            if ok {
                return false;
            }
        }
        if crabby_text::contains_rtl(text) {
            return true;
        }
        match &self.font {
            Some(font) => text
                .chars()
                .any(|c| c != ' ' && !c.is_control() && font.glyph_id(c) == 0),
            None => false,
        }
    }

    fn fallback_db(&self) -> std::cell::RefMut<'_, Option<crabby_text::FontDatabase>> {
        let mut slot = self.fallback.borrow_mut();
        if slot.is_none() {
            // Curated candidate files, not a full directory scan
            // (a Noto install has ~1800 faces; probing all of them
            // would stall first paint). Missing files are skipped.
            let mut db = crabby_text::FontDatabase::new();
            for path in [
                "/usr/share/fonts/truetype/noto/NotoSansArabic-Regular.ttf",
                "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf",
                "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
                "/usr/share/fonts/truetype/droid/DroidSansFallbackFull.ttf",
                "/usr/share/fonts/truetype/noto/NotoSansJP-Regular.ttf",
                "/usr/share/fonts/truetype/noto/NotoSansKR-Regular.ttf",
                "/usr/share/fonts/truetype/noto/NotoSansSC-Regular.ttf",
                "C:\\Windows\\Fonts\\segoeui.ttf",
                "C:\\Windows\\Fonts\\arial.ttf",
                "C:\\Windows\\Fonts\\malgun.ttf",
                // CJK fonts ship as glyf .ttc collections on
                // Windows/macOS; every face registers separately.
                "C:\\Windows\\Fonts\\msyh.ttc",
                "C:\\Windows\\Fonts\\msjh.ttc",
                "C:\\Windows\\Fonts\\YuGothM.ttc",
                "C:\\Windows\\Fonts\\msgothic.ttc",
                "C:\\Windows\\Fonts\\mingliu.ttc",
                "C:\\Windows\\Fonts\\simsun.ttc",
                "/System/Library/Fonts/SFNS.ttf",
                "/System/Library/Fonts/Helvetica.ttc",
                "/System/Library/Fonts/PingFang.ttc",
                "/System/Library/Fonts/AppleSDGothicNeo.ttc",
                "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
            ] {
                db.add_file(std::path::Path::new(path));
            }
            // Curated paths are Debian-shaped; also pick up
            // script fonts by name anywhere in the system dirs
            // (Arch: noto-cjk/, noto/ subdirs).
            db.add_system_script_fonts();
            db.set_preferences(&[
                "Noto Sans Arabic",
                "Noto Sans",
                "DejaVu Sans",
                "Droid Sans Fallback",
                "Segoe UI",
                "Microsoft YaHei",
                "Microsoft JhengHei",
                "Yu Gothic",
                "PingFang SC",
                "PingFang",
                "Malgun Gothic",
                "Apple SD Gothic Neo",
                "MS Gothic",
                "MingLiU",
                "SimSun",
            ]);
            *slot = Some(db);
        }
        slot
    }

    /// Shaped glyphs in visual order: (face, glyph, advance_px).
    /// Shaping runs on logical order (Arabic joining forms need
    /// logical neighbours); glyphs are then reordered by the bidi
    /// visual order of their clusters.
    fn shaped_glyphs(&self, text: &str, size: f32) -> Vec<(usize, u16, f32)> {
        let mut slot = self.fallback_db();
        let Some(db) = slot.as_mut() else {
            return Vec::new();
        };
        let runs = db.shape(text);
        let mut glyphs: Vec<(usize, u16, usize, f32)> = Vec::new();
        for run in runs {
            let upem = db
                .face_mut(run.face)
                .and_then(|f| f.load())
                .map(|(font, _)| font.units_per_em() as f32)
                .unwrap_or(1000.0);
            for g in run.glyphs {
                glyphs.push((run.face, g.glyph, g.cluster, g.x_advance * size / upem));
            }
        }
        if crabby_text::contains_rtl(text) {
            let base = if i18n::is_rtl() {
                crabby_text::BaseDirection::Rtl
            } else {
                crabby_text::BaseDirection::Ltr
            };
            let order = crabby_text::visual_order(text, base);
            // rank[char_index] = visual position; cluster is a byte index.
            let mut rank = vec![usize::MAX; text.chars().count()];
            for (pos, char_idx) in order.into_iter().enumerate() {
                if char_idx < rank.len() {
                    rank[char_idx] = pos;
                }
            }
            let byte_to_char: HashMap<usize, usize> = text
                .char_indices()
                .enumerate()
                .map(|(i, (b, _))| (b, i))
                .collect();
            glyphs.sort_by_key(|g| {
                byte_to_char
                    .get(&g.2)
                    .and_then(|ci| rank.get(*ci).copied())
                    .unwrap_or(usize::MAX)
            });
        }
        glyphs
            .into_iter()
            .map(|(face, glyph, _, adv)| (face, glyph, adv))
            .collect()
    }

    fn draw_shaped(
        &self,
        p: &mut Painter,
        text: &str,
        x: f32,
        baseline: f32,
        size: f32,
        color: Color,
    ) {
        // Layout/advances in logical pixels; glyphs rasterized at
        // device size so HiDPI text is crisp, not upscaled.
        let k = p.scale();
        let device_size = size * k;
        let glyphs = self.shaped_glyphs(text, size);
        let mut pen = x;
        for (face, glyph, adv) in glyphs {
            let key = (face, glyph, (device_size * 16.0).round() as u32);
            {
                let mut cache = self.glyph_cache.borrow_mut();
                if !cache.contains_key(&key) {
                    let bmp = {
                        let mut slot = self.fallback_db();
                        slot.as_mut()
                            .and_then(|db| db.face_mut(face))
                            .and_then(|f| f.load())
                            .map(|(font, _)| font.rasterize(glyph, device_size))
                            .unwrap_or(AlphaBitmap {
                                width: 0,
                                height: 0,
                                left: 0,
                                top: 0,
                                data: Vec::new(),
                            })
                    };
                    cache.insert(key, bmp);
                }
            }
            let cache = self.glyph_cache.borrow();
            let bmp = &cache[&key];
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

    fn draw(&self, p: &mut Painter, text: &str, x: f32, baseline: f32, size: f32, color: Color) {
        if self.needs_shaping(text) {
            self.draw_shaped(p, text, x, baseline, size, color);
            return;
        }
        let Some(font) = &self.font else { return };
        let k = p.scale();
        let device_size = size * k;
        let mut pen = x;
        for ch in text.chars() {
            let key = (ch, (device_size * 16.0).round() as u32);
            let mut cache = self.cache.borrow_mut();
            if !cache.contains_key(&key) {
                let gid = font.glyph_id(ch);
                let adv = font.advance(gid) * size / font.units_per_em() as f32;
                cache.insert(key, (font.rasterize(gid, device_size), adv));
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
    fn mono_cell_w(&self, size: f32) -> f32 {
        self.mono
            .as_ref()
            .or(self.font.as_ref())
            .map(|f| f.advance(f.glyph_id('M')) * size / f.units_per_em() as f32)
            .unwrap_or(size * 0.6)
    }
    fn draw_mono(
        &self,
        p: &mut Painter,
        text: &str,
        x: f32,
        baseline: f32,
        size: f32,
        color: Color,
    ) {
        let Some(font) = self.mono.as_ref().or(self.font.as_ref()) else {
            return;
        };
        let cell = self.mono_cell_w(size);
        let k = p.scale();
        let device_size = size * k;
        let mut pen = x;
        for ch in text.chars() {
            let key = (ch, (device_size * 16.0).round() as u32);
            let mut cache = self.mono_cache.borrow_mut();
            if !cache.contains_key(&key) {
                cache.insert(key, font.rasterize(font.glyph_id(ch), device_size));
            }
            let bmp = &cache[&key];
            p.glyph_at(
                bmp,
                pen + bmp.left as f32 / k,
                baseline - bmp.top as f32 / k,
                color,
            );
            drop(cache);
            pen += cell;
        }
    }
    fn width(&self, text: &str, size: f32) -> f32 {
        let size_key = size.to_bits();
        {
            let cache = self.width_cache.borrow();
            if let Some(w) = cache.get(&size_key).and_then(|m| m.get(text)) {
                return *w;
            }
        }
        let w = if self.needs_shaping(text) {
            self.shaped_glyphs(text, size).iter().map(|g| g.2).sum()
        } else {
            self.font
                .as_ref()
                .map(|f| f.measure(text, size))
                .unwrap_or(0.0)
        };
        let mut cache = self.width_cache.borrow_mut();
        let total: usize = cache.values().map(|m| m.len()).sum();
        if total > 8192 {
            cache.clear();
        }
        cache
            .entry(size_key)
            .or_default()
            .insert(text.to_string(), w);
        w
    }

    fn char_width(&self, ch: char, size: f32) -> f32 {
        let mut buf = [0u8; 4];
        self.width(ch.encode_utf8(&mut buf), size)
    }

    /// Ellipsize to fit `max_w`. Single pass with accumulated widths
    /// (the old version re-measured the prefix per character: O(n²)).
    fn fit(&self, text: &str, size: f32, max_w: f32) -> String {
        if self.width(text, size) <= max_w {
            return text.to_string();
        }
        let ellipsis = self.width("…", size);
        let mut out = String::new();
        let mut acc = 0.0f32;
        for ch in text.chars() {
            let cw = self.char_width(ch, size);
            if acc + cw + ellipsis > max_w {
                break;
            }
            acc += cw;
            out.push(ch);
        }
        out.push('…');
        out
    }
}

impl TextDraw for TextRenderer {
    fn measure(&self, text: &str, size: f32) -> f32 {
        self.width(text, size)
    }
    fn draw(
        &self,
        painter: &mut Painter,
        text: &str,
        x: f32,
        y_baseline: f32,
        size: f32,
        color: Color,
    ) {
        TextRenderer::draw(self, painter, text, x, y_baseline, size, color);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Focus {
    None,
    Address,
    Search,
    Rename,
}

/// Persisted scroll offset: finite, non-negative pixels.
pub(crate) fn scroll_px_of(scroll: f32) -> u32 {
    if scroll.is_finite() && scroll > 0.0 {
        scroll.min((1 << 30) as f32) as u32
    } else {
        0
    }
}

struct TabState {
    current: PathBuf,
    history: Vec<PathBuf>,
    hist_idx: usize,
    entries: Vec<Entry>,
    visible: Vec<usize>,
    /// Group-by header bands for `visible` (empty when grouping is
    /// off), recomputed by refilter alongside the visible order.
    group_headers: Vec<GroupHeader>,
    group_count: usize,
    group_hidden: usize,
    selected: HashSet<PathBuf>,
    anchor: Option<usize>, // index into visible
    scroll: f32,
    status: String,
    /// Last listing error for this tab (permission denied,
    /// vanished folder, ...), shown as an in-content error
    /// card, not only truncated in the status bar.
    load_error: Option<String>,
}

impl TabState {
    fn new(path: PathBuf) -> Self {
        Self {
            current: path.clone(),
            history: vec![path],
            hist_idx: 0,
            entries: Vec::new(),
            visible: Vec::new(),
            group_headers: Vec::new(),
            group_count: 0,
            group_hidden: 0,
            selected: HashSet::new(),
            anchor: None,
            scroll: 0.0,
            status: String::new(),
            load_error: None,
        }
    }
    fn title(&self) -> String {
        self.current
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| self.current.display().to_string())
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum ViewMode {
    List,
    Grid,
    Columns,
    Gallery,
}

impl ViewMode {
    fn label(self) -> String {
        i18n::t(match self {
            ViewMode::List => "view.list",
            ViewMode::Grid => "view.grid",
            ViewMode::Columns => "view.columns",
            ViewMode::Gallery => "view.gallery",
        })
    }
    fn id(self) -> &'static str {
        match self {
            ViewMode::List => "list",
            ViewMode::Grid => "grid",
            ViewMode::Columns => "columns",
            ViewMode::Gallery => "gallery",
        }
    }
    fn from_id(id: &str) -> Option<ViewMode> {
        match id {
            "list" => Some(ViewMode::List),
            "grid" => Some(ViewMode::Grid),
            "columns" | "column" | "miller" => Some(ViewMode::Columns),
            "gallery" => Some(ViewMode::Gallery),
            _ => None,
        }
    }
    const ALL: [ViewMode; 4] = [
        ViewMode::List,
        ViewMode::Grid,
        ViewMode::Columns,
        ViewMode::Gallery,
    ];
}

/// Background thumbnail/preview decoding. Decoding images (and
/// walking folders for preview sizes) used to happen synchronously
/// inside draw, stalling first paint and selection movement.
pub(crate) enum ThumbJob {
    Film(Entry),
    Gallery(Entry),
    Preview(Entry),
    /// Decode a folder's custom icon (desktop.ini / .directory)
    /// off the UI thread; the core loader enforces the
    /// relative-inside-folder trust rule.
    FolderIcon(PathBuf, crabby_core::folder_custom::IconRef),
}

pub(crate) enum ThumbResult {
    Film(ThumbKey, Option<render::Image>),
    Gallery(PathBuf, Option<render::Image>),
    Preview(Box<PreviewData>),
    FolderIcon(PathBuf, Option<render::Image>),
}

/// Decode one folder custom icon to a draw-ready image (at most
/// 96x96). `None` for every refusal (leaving-folder reference,
/// missing/corrupt/oversize file, PE resource, theme name): the
/// listing keeps the kind icon plus badge, never a fake image.
pub(crate) fn decode_folder_icon_image(
    folder: &Path,
    icon: &crabby_core::folder_custom::IconRef,
) -> Option<render::Image> {
    use crabby_core::folder_icon::{load_folder_icon, FolderIconData};
    let loaded = load_folder_icon(folder, icon, 64).ok()?;
    let img = match loaded.data {
        FolderIconData::Pixels { argb } => render::Image::new(loaded.width, loaded.height, argb),
        FolderIconData::Encoded { bytes, .. } => render::image::decode_image(&bytes).ok()?,
    };
    if img.width == 0 || img.height == 0 {
        return None;
    }
    Some(img.thumbnail(96, 96))
}

fn spawn_thumb_workers() -> (
    std::sync::mpsc::Sender<ThumbJob>,
    std::sync::mpsc::Receiver<ThumbResult>,
) {
    let (job_tx, job_rx) = std::sync::mpsc::channel::<ThumbJob>();
    let (res_tx, res_rx) = std::sync::mpsc::channel::<ThumbResult>();
    let job_rx = std::sync::Arc::new(std::sync::Mutex::new(job_rx));
    for _ in 0..2 {
        let job_rx = job_rx.clone();
        let res_tx = res_tx.clone();
        std::thread::spawn(move || loop {
            let job = {
                let rx = job_rx.lock().unwrap();
                rx.recv()
            };
            let Ok(job) = job else { return };
            let result = match job {
                ThumbJob::Film(entry) => {
                    // Key captures size+mtime at request time: if the
                    // file is edited mid-decode the result is cached
                    // under the stale key and never served as current.
                    let key = ThumbKey::for_entry(&entry, 180, 140);
                    let img = views::load_image_thumb(&entry, 180, 140);
                    ThumbResult::Film(key, img)
                }
                ThumbJob::Gallery(entry) => {
                    let img = views::load_image_thumb(&entry, 1600, 1100);
                    ThumbResult::Gallery(entry.path, img)
                }
                ThumbJob::Preview(entry) => {
                    ThumbResult::Preview(Box::new(App::build_preview(&entry)))
                }
                ThumbJob::FolderIcon(folder, icon) => {
                    let img = decode_folder_icon_image(&folder, &icon);
                    ThumbResult::FolderIcon(folder, img)
                }
            };
            if res_tx.send(result).is_err() {
                return;
            }
        });
    }
    (job_tx, res_rx)
}

struct App {
    theme: Theme,
    places: Vec<Place>,
    tabs: TabBar,
    states: HashMap<u64, TabState>,
    focus: Focus,
    address: TextField,
    search: TextField,
    rename: Option<(PathBuf, TextField)>,
    menu: Option<ContextMenu>,
    show_hidden: bool,
    view: ViewMode,
    columns: Vec<Column>,
    /// Byte-bounded LRU thumbnail cache (core thumb_cache), keyed by
    /// path+size+mtime+target box. Replaces the old path-only map
    /// that cleared every thumbnail past 256 entries (grid flicker,
    /// stale thumbs after edits).
    film_thumbs: RefCell<ThumbCache<render::Image>>,
    gallery_image: RefCell<Option<(PathBuf, Option<render::Image>)>>,
    thumb_tx: std::sync::mpsc::Sender<ThumbJob>,
    thumb_rx: std::sync::mpsc::Receiver<ThumbResult>,
    /// Thumbnail keys with a decode in flight, bounded so fast
    /// scrolling a huge folder cannot enqueue unbounded jobs.
    thumb_pending: RefCell<PendingThumbs>,
    gallery_pending: RefCell<Option<PathBuf>>,
    preview_pending: RefCell<Option<PathBuf>>,
    terminal: TerminalPane,
    /// Multi-key sort (core SortSpec): header clicks promote a key
    /// and demote the old primary to tie-breaker, up to 3 levels.
    sort_spec: SortSpec,
    /// Details columns for list view (core detail_columns):
    /// visibility + widths, remembered per folder with the
    /// sort/group arrangement. `column_drag` is an in-flight
    /// header-separator resize (column, start x, start width).
    detail_columns: crabby_core::detail_columns::ColumnLayout,
    column_drag: Option<(crabby_core::detail_columns::DetailColumn, f32, u16)>,
    /// Group-by key for the listing (None = ungrouped) plus the
    /// collapsed-group set, toggled from header bands / menu.
    group_key: GroupKey,
    collapsed_groups: CollapsedGroups,
    /// Per-folder remembered sort/group/collapse (folder-views
    /// sidecar) plus whether the current folder's arrangement was
    /// customized (stored or changed here) vs inherited globally.
    /// Only customized folders are recorded, so browsing through a
    /// folder never stamps the previous folder's grouping onto it.
    folder_views: FolderViewStore,
    folder_views_path: PathBuf,
    folder_view_customized: bool,
    /// Address-bar history (core `AddressHistory`, frecency
    /// ranked) persisted to its sidecar on every navigation;
    /// feeds Tab completion when no filesystem candidate
    /// matches. `completion_cycle` is the in-progress
    /// Tab/Shift+Tab walk, reset by any manual edit.
    address_history: crabby_core::AddressHistory,
    address_history_path: PathBuf,
    completion_cycle: Option<crabby_core::CompletionCycle>,
    properties: Option<PropertiesDlg>,
    /// Folder customization (desktop.ini / .directory) for
    /// child folders of recently loaded listings, keyed by
    /// folder path: listing display names + custom-icon
    /// badge. Bounded core scan on load completion; the real
    /// folder name stays authoritative for operations, sort,
    /// search, and rename.
    folder_custom_cache:
        std::collections::HashMap<PathBuf, crabby_core::folder_custom::FolderCustomization>,
    /// Parents already scanned into `folder_custom_cache`
    /// (listing loads + column ancestors), so column syncs do
    /// not re-stat customization files every frame. Reloading
    /// a folder as the current listing rescans it.
    folder_custom_scanned: std::collections::HashSet<PathBuf>,
    /// Decoded folder custom icons keyed by folder path (`None`
    /// = refused/undecodable, cached so a hostile or broken icon
    /// is not re-read every frame). Bounded; invalidated with
    /// `folder_custom_cache` when a listing rescans.
    folder_icon_cache: RefCell<std::collections::HashMap<PathBuf, Option<render::Image>>>,
    /// Folder icons with a decode in flight.
    folder_icon_pending: RefCell<std::collections::HashSet<PathBuf>>,
    last_click: Option<(PathBuf, Instant)>,
    hover: Point,
    /// Eased hover highlights keyed by surface (rows, buttons,
    /// sidebar). Interior mutability: draw() registers hover state
    /// through &self; the main loop ticks it and keeps redrawing
    /// while any fade is moving. Reduced motion snaps instantly.
    hover_anim: RefCell<HoverMap<String>>,
    hover_last_tick: RefCell<Instant>,
    speed: Option<SpeedDlg>,
    preview_open: bool,
    preview_cache: RefCell<Option<PreviewData>>,
    quicklook: bool,
    dual: bool,
    pane_b: Option<TabState>,
    active_pane: usize,
    /// Dual-pane splitter ratio (0.25..=0.75), persisted in session.
    dual_split: f32,
    dual_dragging: bool,
    /// Recently closed tabs for Ctrl+Shift+T, persisted in session.
    closed_tabs: Vec<crabby_core::TabState>,
    /// Breadcrumb ellipsis dropdown, when open.
    crumb_overflow: Option<CrumbOverflow>,
    /// Type-ahead select buffer (typing in the file list jumps to
    /// the first name with that prefix, Explorer-style).
    typeahead: Option<explorer_depth::TypeAhead>,
    palette: Option<Palette>,
    batch: Option<BatchDlg>,
    nearby: Option<NearbyDlg>,
    nearby_rx: Option<std::sync::mpsc::Receiver<String>>,
    nearby_send_control: Option<std::sync::Arc<crabby_core::TransferControl>>,
    nearby_send_label: String,
    nearby_net: NearbyNet,
    kb_focus: Option<FocusTarget>,
    /// Shared accessibility controller (focus registry, settings
    /// resolution, announcements): see `a11y.rs` wiring.
    a11y_surface: ui::A11ySurface,
    a11y_started: Instant,
    /// Companion-text gate for the keyboard aids: text buffered
    /// while a slow key is pending, dropped after a sticky
    /// shortcut / bounce suppression, uppercased after sticky
    /// Shift (the OS never saw the modifier, so it still emits
    /// plain text). See `a11y.rs`.
    a11y_buffered_text: Option<Vec<String>>,
    a11y_drop_text: bool,
    a11y_upper_text: bool,
    index: Option<crabby_core::FileIndex>,
    index_status: String,
    index_rx: Option<std::sync::mpsc::Receiver<IndexMsg>>,
    /// Cooperative cancel for the running index build (startup,
    /// watch-triggered, or dialog update/rebuild alike).
    index_cancel: Option<std::sync::Arc<AtomicBool>>,
    index_dlg: Option<IndexDlg>,
    saved_dlg: Option<SavedSearchDlg>,
    /// Clipboard inspector + keyboard-drag dialogs (depth_ui),
    /// and the session's last file clipboard they inspect.
    clip_dlg: Option<ClipDlg>,
    kb_drag: Option<KbDragDlg>,
    last_clipboard: Option<(Vec<PathBuf>, crabby_core::ClipboardEffect)>,
    global: Option<GlobalSearch>,
    dup_view: Option<Vec<crabby_core::DuplicateGroup>>,
    /// Cleanup plan preview for `dup_view` (Leap-9): keep rule,
    /// keep/trash decision per group. Rebuilt on rule change;
    /// execution needs the two-step Enter confirmation below.
    dup_rule: crabby_core::KeepRule,
    dup_plan: Option<crabby_core::DuplicatePlan>,
    /// True after the first Enter in the duplicate view: the
    /// plan is shown as a confirmation prompt and a second Enter
    /// executes it. Any rule change or Esc disarms it.
    dup_confirm: bool,
    /// Worker duplicate scan (cancel/progress) and the core
    /// detection plan over the confirmed groups (keeper policy,
    /// name grouping, safety gates, confirmed reclaim).
    dup_job: Option<crate::features::DupJob>,
    dup_detect: Option<crabby_core::dup_detect::DuplicateDetectPlan>,
    dup_name_grouping: crabby_core::dup_detect::NameGrouping,
    treemap: Option<Vec<(String, u64, PathBuf, bool)>>,
    overlay_scroll: f32,
    settings: AppSettings,
    settings_dlg: Option<SettingsDlg>,
    confirm_delete: Option<Vec<PathBuf>>,
    network: NetworkState,
    archive: ArchiveState,
    library: crabby_core::library::LibraryStore,
    library_path: PathBuf,
    tag_filter: Option<String>,
    /// Structured-filter parse error for the status bar, set by
    /// refilter() when the search box holds a malformed
    /// ext:/kind:/size:/modified:/hidden: query.
    filter_error: Option<String>,
    tag_dlg: Option<TagDlg>,
    /// Open-with chooser (core association service) plus the
    /// user's association store sidecar.
    open_with_dlg: Option<OpenWithDlg>,
    trash_dlg: Option<TrashDlg>,
    volumes_dlg: Option<VolumesDlg>,
    cleanup_dlg: Option<CleanupDlg>,
    associations: crabby_core::AssociationStore,
    associations_path: PathBuf,
    file_tools: Option<explorer_depth::FileToolsDlg>,
    git_badges: HashMap<PathBuf, GitBadge>,
    shelf: Vec<PathBuf>,
    shelf_open: bool,
    shelf_sel: HashSet<PathBuf>,
    drag: Option<DragState>,
    pending_external_drag: Option<Vec<PathBuf>>,
    /// Folder highlighted under an external drag (DragOver), so a
    /// drop from another app shows its destination before release.
    external_drop_dest: Option<PathBuf>,
    /// Negotiated action of the external drag currently over the
    /// window (DragOver), for the destination highlight/status.
    external_drop_action: Option<crabby_core::DropEffect>,
    paste_as_file_pending: bool,
    paste_text_as_file_pending: bool,
    ops: OpsUi,
    /// Async directory loader: reload() streams entries in batches
    /// instead of blocking the UI thread on enumeration.
    loader: Loader,
    load_gen: u64,
    load_tab_id: u64,
    load_pane_b: bool,
    load_started: bool,
    load_done: bool,
    undo_stack: ops::UndoStack,
    update: update_ui::UpdateUi,
    plugins: Vec<ui::WasmPlugin>,
    plugin_errors: Vec<String>,
    /// Plugins awaiting a first-run capability consent decision
    /// (deny-by-default; see ui::plugin_wasm).
    plugin_consent: Vec<ui::PendingPluginConsent>,
    crash_prompt: Option<crash::CrashPrompt>,
    wizard: Option<WizardDlg>,
    compare: Option<CompareDlg>,
    name_audit: Option<NameAuditDlg>,
    organize: Option<OrganizeDlg>,
    storage_dlg: Option<StorageDlg>,
    links_dlg: Option<LinksDlg>,
    /// Persistent operation journal (core opjournal): loaded at
    /// startup, written on every journaled mutation.
    journal: JournalService,
    journal_dlg: Option<JournalDlg>,
    /// Last known window width (for RTL sidebar geometry in
    /// helpers that don't receive `w`).
    win_w: f32,
    /// IME composition (preedit) shown underlined in the focused
    /// field, and the candidate list when the backend supplies one.
    composition: Option<Composition>,
    candidates: Option<Candidates>,
    /// Focused text field rect from the last draw, reported to the
    /// IME for candidate-window placement (`set_text_input_rect`).
    ime_anchor: RefCell<Option<Rect>>,
    /// Last title pushed to the OS window; dedupes `set_title`
    /// so the main loop can sync it every iteration cheaply.
    last_window_title: Option<String>,
    /// Per-window filesystem watch session (native watcher per
    /// platform, bounded background polling fallback): open
    /// folders auto-refresh on external changes and index roots
    /// are watched recursively, via the coalescer + refresh
    /// plan. See `watch_ui.rs`.
    watch: crabby_core::WatchSession,
    /// Monotonic clock origin for watch debounce/poll timing.
    watch_started: Instant,
    /// Open folders whose listing is stale from watch batches
    /// but not yet reloaded (inactive tab/pane, or an edit in
    /// progress); reloaded when visible/editable again.
    watch_stale_folders: HashSet<PathBuf>,
    /// Coalesced index work scheduled by watch batches:
    /// `Some(true)` = full refresh, `Some(false)` = incremental.
    watch_index_pending: Option<bool>,
    watch_index_due_ms: u64,
    watch_index_deadline_ms: u64,
    watch_index_last_run_ms: Option<u64>,
    /// Last known index roots, remembered while the index is
    /// taken out for a background refresh so watch batches
    /// arriving mid-refresh still schedule follow-up work.
    watch_index_roots: Vec<PathBuf>,
}

impl App {
    fn new() -> Self {
        let start = std::env::var_os("EXPLORER_START_DIR")
            .map(PathBuf::from)
            .or_else(crabby_core::home_dir)
            .unwrap_or_else(|| PathBuf::from("/"));
        let settings = AppSettings::load();
        i18n::init(&settings.language);
        let (thumb_tx, thumb_rx) = spawn_thumb_workers();
        let mut tabs = TabBar::new();
        let id = tabs.open(&i18n::t("place.home"));
        let mut states = HashMap::new();
        states.insert(id, TabState::new(start));
        let mut app = Self {
            theme: settings.theme(),
            places: places(),
            tabs,
            states,
            focus: Focus::None,
            address: TextField::new(ui::WidgetId(1), i18n::t("field.path")),
            search: TextField::new(ui::WidgetId(2), i18n::t("field.search_folder")),
            rename: None,
            menu: None,
            show_hidden: settings.show_hidden,
            view: settings.view,
            columns: Vec::new(),
            film_thumbs: RefCell::new(ThumbCache::new(
                (settings.thumb_budget_mb.clamp(1, 256) as usize) * 1024 * 1024,
                crabby_core::thumb_cache::DEFAULT_THUMB_MAX_ENTRIES,
            )),
            gallery_image: RefCell::new(None),
            thumb_tx,
            thumb_rx,
            thumb_pending: RefCell::new(PendingThumbs::with_defaults()),
            gallery_pending: RefCell::new(None),
            preview_pending: RefCell::new(None),
            terminal: TerminalPane::new(),
            sort_spec: SortSpec::default(),
            detail_columns: crabby_core::detail_columns::ColumnLayout::default(),
            column_drag: None,
            group_key: GroupKey::None,
            collapsed_groups: CollapsedGroups::new(),
            folder_views: {
                let path = settings::folder_views_path();
                match FolderViewStore::load(&path) {
                    Ok(store) => store,
                    Err(_) => {
                        crabby_core::library::preserve_unreadable(&path);
                        FolderViewStore::new()
                    }
                }
            },
            folder_views_path: settings::folder_views_path(),
            folder_view_customized: false,
            address_history: crabby_core::AddressHistory::load_from(
                &settings::address_history_path(),
                crabby_core::DEFAULT_HISTORY_CAP,
            ),
            address_history_path: settings::address_history_path(),
            completion_cycle: None,
            properties: None,
            folder_custom_cache: std::collections::HashMap::new(),
            folder_custom_scanned: std::collections::HashSet::new(),
            folder_icon_cache: RefCell::new(std::collections::HashMap::new()),
            folder_icon_pending: RefCell::new(std::collections::HashSet::new()),
            last_click: None,
            hover: Point::ZERO,
            hover_anim: RefCell::new(HoverMap::new(settings.reduce_motion)),
            hover_last_tick: RefCell::new(Instant::now()),
            speed: None,
            preview_open: settings.preview,
            preview_cache: RefCell::new(None),
            quicklook: false,
            dual: false,
            pane_b: None,
            active_pane: 0,
            dual_split: 0.5,
            dual_dragging: false,
            closed_tabs: Vec::new(),
            crumb_overflow: None,
            typeahead: None,
            palette: None,
            batch: None,
            nearby: None,
            nearby_rx: None,
            nearby_send_control: None,
            nearby_send_label: String::new(),
            nearby_net: NearbyNet::new(&settings.device_name, settings.visibility.announces()),
            kb_focus: None,
            a11y_surface: ui::A11ySurface::new(
                settings.a11y_settings(),
                ui::SystemPreferences {
                    reduced_motion: settings::system_reduce_motion(),
                    ..Default::default()
                },
            ),
            a11y_started: Instant::now(),
            a11y_buffered_text: None,
            a11y_drop_text: false,
            a11y_upper_text: false,
            index: None,
            index_status: String::new(),
            index_rx: None,
            index_cancel: None,
            index_dlg: None,
            saved_dlg: None,
            clip_dlg: None,
            kb_drag: None,
            last_clipboard: None,
            global: None,
            dup_view: None,
            dup_rule: crabby_core::KeepRule::default(),
            dup_plan: None,
            dup_confirm: false,
            dup_job: None,
            dup_detect: None,
            dup_name_grouping: crabby_core::dup_detect::NameGrouping::default(),
            treemap: None,
            overlay_scroll: 0.0,
            settings,
            settings_dlg: None,
            confirm_delete: None,
            network: NetworkState::load(),
            archive: ArchiveState::default(),
            library: {
                let path = settings::library_path();
                let mut store = crabby_core::library::LibraryStore::load(&path).unwrap_or_default();
                if !path.exists() && store.collections.is_empty() {
                    // First run: seed a few smart folders so saved
                    // searches are discoverable in the sidebar.
                    for (name, query) in [
                        ("main.preset_documents", "ext:pdf;docx;xlsx;pptx;md"),
                        ("main.preset_large", "size:>100mb file:"),
                        ("main.preset_images", "ext:jpg;jpeg;png;gif;webp"),
                    ] {
                        store.upsert_collection(crabby_core::Collection::new(
                            &i18n::t(name),
                            query,
                            Vec::new(),
                        ));
                    }
                }
                store
            },
            library_path: settings::library_path(),
            tag_filter: None,
            filter_error: None,
            tag_dlg: None,
            open_with_dlg: None,
            trash_dlg: None,
            volumes_dlg: None,
            cleanup_dlg: None,
            associations: crabby_core::AssociationStore::load_from(&settings::associations_path()),
            associations_path: settings::associations_path(),
            file_tools: None,
            git_badges: HashMap::new(),
            shelf: Vec::new(),
            shelf_open: false,
            shelf_sel: HashSet::new(),
            drag: None,
            pending_external_drag: None,
            external_drop_dest: None,
            external_drop_action: None,
            paste_as_file_pending: false,
            paste_text_as_file_pending: false,
            ops: OpsUi::new(),
            loader: spawn_loader(),
            load_gen: 0,
            load_tab_id: 0,
            load_pane_b: false,
            load_started: false,
            load_done: true,
            undo_stack: ops::UndoStack::new(),
            update: update_ui::UpdateUi::new(),
            plugins: Vec::new(),
            plugin_errors: Vec::new(),
            plugin_consent: Vec::new(),
            crash_prompt: None,
            wizard: None,
            compare: None,
            name_audit: None,
            organize: None,
            storage_dlg: None,
            links_dlg: None,
            journal: JournalService::load(),
            journal_dlg: None,
            win_w: 1180.0,
            composition: None,
            candidates: None,
            ime_anchor: RefCell::new(None),
            last_window_title: None,
            watch: watch_ui::watch_session_from_env(),
            watch_started: Instant::now(),
            watch_stale_folders: HashSet::new(),
            watch_index_pending: None,
            watch_index_due_ms: 0,
            watch_index_deadline_ms: 0,
            watch_index_last_run_ms: None,
            watch_index_roots: Vec::new(),
        };
        let start_folder = app.tab_ref().current.clone();
        app.apply_folder_view(&start_folder);
        app.reload();
        let plugin_status = app.reload_plugins();
        if !app.plugins.is_empty()
            || !app.plugin_errors.is_empty()
            || !app.plugin_consent.is_empty()
        {
            app.tab().status = plugin_status;
        }
        app.start_indexing();
        if app.settings.dual {
            app.toggle_dual();
        }
        app.sync_address();
        // Migration wizard: once on true first run (no settings file
        // yet), unless suppressed; CRABBY_WIZARD=1 forces it open for
        // screenshots/testing, =0 suppresses.
        let wizard_env = std::env::var("CRABBY_WIZARD").ok();
        let force = wizard_env
            .as_deref()
            .is_some_and(|v| !matches!(v, "0" | "false" | "no" | "off"));
        let suppress = wizard_env
            .as_deref()
            .is_some_and(|v| matches!(v, "0" | "false" | "no" | "off"));
        if force || (!suppress && app.settings.first_run && !app.settings.wizard_done) {
            app.open_wizard();
        }
        // Interrupted journal transactions (crash mid-batch)
        // surface immediately; recovery itself is explicit in
        // the journal dialog, never automatic.
        let recovery = app.journal.needs_recovery();
        if recovery > 0 {
            app.tab().status = i18n::tf(
                "jrnl.recovery_notice",
                &[("count", &i18n::fmt_int(recovery as i64))],
            );
        } else if let Some(error) = &app.journal.load_error {
            let error = error.clone();
            app.tab().status = i18n::tf("jrnl.load_failed", &[("error", &error)]);
        }
        app
    }

    fn tab(&mut self) -> &mut TabState {
        if self.dual && self.active_pane == 1 {
            if let Some(state) = &mut self.pane_b {
                return state;
            }
        }
        let id = self.tabs.active_id().expect("a tab is always open");
        self.states.get_mut(&id).expect("tab state")
    }
    fn tab_ref(&self) -> &TabState {
        if self.dual && self.active_pane == 1 {
            if let Some(state) = &self.pane_b {
                return state;
            }
        }
        let id = self.tabs.active_id().expect("a tab is always open");
        &self.states[&id]
    }

    pub(crate) fn row_h(&self) -> f32 {
        self.theme.row_height
    }
    pub(crate) fn cell_h(&self) -> f32 {
        self.settings.density_settings().metrics().grid_cell_height
    }
    /// Push the reduce-motion preference into the hover animator
    /// and any open menu (Settings toggle / palette command).
    pub(crate) fn apply_reduce_motion(&mut self) {
        let reduced = self.settings.reduce_motion;
        self.hover_anim.borrow_mut().set_reduced_motion(reduced);
        if let Some(menu) = &mut self.menu {
            menu.set_reduced_motion(reduced);
        }
    }
    /// Register `key`'s hover state for this frame; returns the
    /// eased opacity factor for its highlight (0..=1).
    pub(crate) fn hover_alpha(&self, key: String, hovered: bool) -> f32 {
        self.hover_anim.borrow_mut().set(key, hovered)
    }
    /// Paint a fading hover highlight over `rect` if visible.
    pub(crate) fn draw_hover(
        &self,
        p: &mut Painter,
        rect: Rect,
        radius: f32,
        key: String,
        hovered: bool,
    ) {
        let alpha = self.hover_alpha(key, hovered);
        if alpha > 0.01 {
            p.rounded_rect(rect, radius, self.theme.surface_hover.scale_alpha(alpha));
        }
    }
    /// Advance hover/menu fades by real elapsed time. True while
    /// anything is still animating (main loop keeps redrawing at
    /// ~60 fps instead of idling).
    pub(crate) fn tick_hover_animation(&mut self) -> bool {
        let now = Instant::now();
        let dt = {
            let mut last = self.hover_last_tick.borrow_mut();
            let dt = now.duration_since(*last).as_secs_f32().min(0.1);
            *last = now;
            dt
        };
        let mut animating = self.hover_anim.borrow_mut().tick(dt);
        if let Some(menu) = &mut self.menu {
            animating |= menu.tick(dt);
        }
        animating
    }
    pub(crate) fn hover_animating(&self) -> bool {
        self.hover_anim.borrow().animating() || self.menu.as_ref().is_some_and(|m| m.animating())
    }
    fn sync_address(&mut self) {
        let p = self.tab_ref().current.display().to_string();
        self.address.set_text(p);
        self.completion_cycle = None;
    }

    /// Tab completion in the address field (core path_input):
    /// first Tab extends to the common prefix or a lone
    /// candidate; when the prefix cannot extend, Tab walks
    /// every candidate and back to the typed text
    /// (Shift+Tab reverse). With no filesystem candidate,
    /// frecency-ranked address-history suggestions cycle
    /// instead. Any manual edit resets the walk.
    fn complete_address(&mut self, reverse: bool) {
        if let Some(cycle) = &mut self.completion_cycle {
            let showing = self.address.text().to_string();
            if cycle.current() == Some(showing.as_str()) {
                let next = if reverse { cycle.prev() } else { cycle.next() };
                if let Some(text) = next.map(|t| t.to_string()) {
                    let position = cycle.position();
                    self.address.set_text(text);
                    if let Some((at, of)) = position {
                        self.tab().status = i18n::tf(
                            "main.completion_position",
                            &[("at", &at.to_string()), ("of", &of.to_string())],
                        );
                    }
                    return;
                }
            }
            self.completion_cycle = None;
        }
        let typed = self.address.text().to_string();
        let base = self.tab_ref().current.clone();
        let resolve_options =
            crabby_core::ResolveOptions::new(Some(base.to_string_lossy().into_owned()));
        let completion_options = crabby_core::CompletionOptions {
            include_hidden: self.show_hidden,
            ..Default::default()
        };
        let result =
            crabby_core::complete_path_input(&typed, &resolve_options, &completion_options);
        if let Ok(result) = result {
            if !result.candidates.is_empty() {
                if let Some(replacement) = &result.replacement {
                    if replacement != &typed {
                        let count = result.candidates.len();
                        self.address.set_text(replacement.clone());
                        self.tab().status = if count == 1 {
                            String::new()
                        } else {
                            i18n::tf("main.completions", &[("count", &count.to_string())])
                        };
                        return;
                    }
                }
                // Prefix cannot extend: walk the candidates.
                let mut cycle =
                    crabby_core::CompletionCycle::new(typed.clone(), result.replacements());
                let first = if reverse { cycle.prev() } else { cycle.next() };
                if let Some(text) = first.map(|t| t.to_string()) {
                    let position = cycle.position();
                    self.address.set_text(text);
                    self.completion_cycle = Some(cycle);
                    if let Some((at, of)) = position {
                        self.tab().status = i18n::tf(
                            "main.completion_position",
                            &[("at", &at.to_string()), ("of", &of.to_string())],
                        );
                    }
                    return;
                }
            }
        }
        // No filesystem candidate: frecency history suggestions.
        let home = crabby_core::home_dir().map(|h| h.to_string_lossy().into_owned());
        let suggestions = self.address_history.suggestions(
            crabby_core::PathFlavor::host(),
            typed.trim(),
            home.as_deref(),
            20,
        );
        let mut cycle = crabby_core::CompletionCycle::new(typed, suggestions);
        let first = if reverse { cycle.prev() } else { cycle.next() };
        match first.map(|t| t.to_string()) {
            Some(text) => {
                let position = cycle.position();
                self.address.set_text(text);
                self.completion_cycle = Some(cycle);
                if let Some((at, of)) = position {
                    self.tab().status = i18n::tf(
                        "main.completion_position",
                        &[("at", &at.to_string()), ("of", &of.to_string())],
                    );
                }
            }
            None => {
                self.tab().status = i18n::t("main.no_completions");
            }
        }
    }
    fn sync_title(&mut self) {
        if self.active_pane == 1 {
            return;
        }
        let title = self.tab_ref().title();
        if let Some(id) = self.tabs.active_id() {
            self.tabs.rename(id, title);
        }
    }

    /// Push "<folder> — CrabbyFiles" to the OS window when it
    /// changed. Called once before the event loop and after each
    /// event drain, which covers startup, navigation, history,
    /// and tab/pane switches without threading the window through
    /// every navigate path; the dedupe keeps it off the per-frame
    /// path (no platform call when the folder did not change).
    fn sync_window_title(&mut self, window: &mut dyn Window) {
        let title = window_title_for(&self.tab_ref().current);
        if self.last_window_title.as_deref() != Some(title.as_str()) {
            window.set_title(&title);
            self.last_window_title = Some(title);
        }
    }

    /// Thumbnail for `entry` at the grid/filmstrip target box,
    /// enqueueing a bounded background decode on a cache miss.
    /// The closure runs with the decoded image (or `None` for
    /// non-images, undecodable files, and decodes still in
    /// flight) while the cache borrow is held, so no pixel copy
    /// is made on the paint path. A hit refreshes LRU order.
    pub(crate) fn with_thumb<R>(
        &self,
        entry: &Entry,
        f: impl FnOnce(Option<&render::Image>) -> R,
    ) -> R {
        if entry.is_dir || !views::is_image_ext(&entry.extension) {
            return f(None);
        }
        let key = ThumbKey::for_entry(entry, 180, 140);
        {
            let mut thumbs = self.film_thumbs.borrow_mut();
            if let Some(hit) = thumbs.get(&key) {
                return f(hit.as_ref());
            }
        }
        if self.thumb_pending.borrow_mut().try_begin(key) {
            let _ = self.thumb_tx.send(ThumbJob::Film(entry.clone()));
        }
        f(None)
    }

    /// Drain finished thumbnail/preview decodes. Returns true when
    /// anything landed (caller redraws). Stale preview/gallery
    /// results for a selection that has moved on are dropped.
    fn poll_thumbs(&mut self) -> bool {
        let mut changed = false;
        while let Ok(result) = self.thumb_rx.try_recv() {
            match result {
                ThumbResult::Film(key, img) => {
                    self.thumb_pending.borrow_mut().finish(&key);
                    let mut thumbs = self.film_thumbs.borrow_mut();
                    match img {
                        Some(img) => {
                            let bytes = img.pixels.len().saturating_mul(4);
                            thumbs.insert(key, img, bytes);
                        }
                        // Negative entry: undecodable files are not
                        // re-decoded on every frame while scrolling.
                        None => {
                            thumbs.insert_negative(key);
                        }
                    }
                    changed = true;
                }
                ThumbResult::Gallery(path, img) => {
                    if self.gallery_pending.borrow().as_ref() == Some(&path) {
                        *self.gallery_pending.borrow_mut() = None;
                        *self.gallery_image.borrow_mut() = Some((path, img));
                        changed = true;
                    }
                }
                ThumbResult::Preview(data) => {
                    if self.preview_pending.borrow().as_ref() == Some(&data.path) {
                        *self.preview_pending.borrow_mut() = None;
                        *self.preview_cache.borrow_mut() = Some(*data);
                        changed = true;
                    }
                }
                ThumbResult::FolderIcon(folder, img) => {
                    self.folder_icon_pending.borrow_mut().remove(&folder);
                    let mut cache = self.folder_icon_cache.borrow_mut();
                    if cache.len() >= 512 {
                        cache.clear();
                    }
                    cache.insert(folder, img);
                    changed = true;
                }
            }
        }
        changed
    }

    /// Refresh the folder-customization cache for one loaded
    /// listing: drop stale children of `parent`, insert the
    /// bounded core scan of its child folders.
    pub(crate) fn refresh_folder_custom_cache(&mut self, parent: &Path, child_dirs: &[PathBuf]) {
        self.folder_custom_scanned.insert(parent.to_path_buf());
        self.folder_custom_cache
            .retain(|path, _| path.parent() != Some(parent));
        self.folder_icon_cache
            .borrow_mut()
            .retain(|path, _| path.parent() != Some(parent));
        for (path, custom) in crabby_core::folder_custom::scan_listing_customizations(child_dirs) {
            self.folder_custom_cache.insert(path, custom);
        }
    }

    /// Listing label for an entry: the folder's customized
    /// display name (localized for the UI locale) when it has
    /// a usable literal one, else the real name. Resource
    /// references are never faked into a label.
    pub(crate) fn entry_display_name(&self, entry: &Entry) -> String {
        if entry.is_dir {
            if let Some(custom) = self.folder_custom_cache.get(&entry.path) {
                if let Some(name) = custom.resolved_display_name(&i18n::locale().tag()) {
                    return name.to_string();
                }
            }
        }
        entry.name.clone()
    }

    /// Whether the folder carries a custom icon reference.
    pub(crate) fn entry_has_custom_icon(&self, entry: &Entry) -> bool {
        entry.is_dir
            && self
                .folder_custom_cache
                .get(&entry.path)
                .is_some_and(|custom| custom.icon.is_some())
    }

    /// Small accent dot marking a custom icon reference whose
    /// image could not be loaded (leaving-folder reference, PE
    /// resource, theme name, missing/corrupt file), drawn at the
    /// icon's lower-right corner. A loaded custom icon replaces
    /// the kind icon outright and needs no badge.
    pub(crate) fn draw_custom_icon_badge(&self, p: &mut Painter, entry: &Entry, cx: f32, cy: f32) {
        if self.entry_has_custom_icon(entry) && !self.folder_icon_loaded(entry) {
            p.circle(Point::new(cx, cy), 4.0, self.theme.accent);
            p.circle(Point::new(cx, cy), 1.8, self.theme.accent_text);
        }
    }

    fn folder_icon_loaded(&self, entry: &Entry) -> bool {
        self.folder_icon_cache
            .borrow()
            .get(&entry.path)
            .is_some_and(|img| img.is_some())
    }

    /// Decoded custom icon for `folder`, enqueueing a worker
    /// decode on first sight. `None` while decoding and for
    /// every refusal (cached, so it is not retried per frame).
    pub(crate) fn folder_icon_image(
        &self,
        folder: &Path,
        icon: &crabby_core::folder_custom::IconRef,
    ) -> Option<render::Image> {
        {
            let cache = self.folder_icon_cache.borrow();
            if let Some(hit) = cache.get(folder) {
                return hit.clone();
            }
        }
        let mut pending = self.folder_icon_pending.borrow_mut();
        if pending.len() < 256 && pending.insert(folder.to_path_buf()) {
            let _ = self
                .thumb_tx
                .send(ThumbJob::FolderIcon(folder.to_path_buf(), icon.clone()));
        }
        None
    }

    /// Draw `entry`'s icon into `rect`: the folder's decoded
    /// custom icon when it has a loadable one (enqueued on the
    /// thumbnail workers on first sight, kind icon until it
    /// lands), else the kind icon. Aspect is preserved and the
    /// image is centered, so rows do not jump when it arrives.
    pub(crate) fn draw_entry_icon(&self, p: &mut Painter, rect: Rect, entry: &Entry) {
        if entry.is_dir {
            if let Some(icon) = self
                .folder_custom_cache
                .get(&entry.path)
                .and_then(|custom| custom.icon.clone())
            {
                if let Some(img) = self.folder_icon_image(&entry.path, &icon) {
                    let scale =
                        (rect.width() / img.width as f32).min(rect.height() / img.height as f32);
                    let dw = img.width as f32 * scale;
                    let dh = img.height as f32 * scale;
                    Self::blit(
                        p,
                        &img,
                        rect.center().x - dw / 2.0,
                        rect.center().y - dh / 2.0,
                        dw,
                        dh,
                    );
                    return;
                }
            }
        }
        icons::entry(p, rect, entry.kind, entry.is_dir, &self.theme);
    }

    /// Queue an async streaming load of the active tab/pane folder.
    /// Entries arrive in batches via poll_loader(); the UI thread
    /// never enumerates. A newer reload supersedes any in-flight one
    /// (stale generations are dropped in core and here).
    fn reload(&mut self) {
        // Watch-before-enumerate: establish/refresh the watch
        // folder set before the loader enumerates, so a change
        // landing during the load is coalesced and applied
        // instead of missed. No-op when the set is unchanged.
        self.sync_watch_folders();
        let path = self.tab_ref().current.clone();
        self.load_pane_b = self.dual && self.active_pane == 1 && self.pane_b.is_some();
        self.load_tab_id = self.tabs.active_id().unwrap_or(0);
        self.load_started = false;
        self.load_done = false;
        self.load_gen = self.loader.load_streaming(path);
        self.tab().load_error = None;
        self.tab().status = i18n::t("main.loading");
        self.sync_title();
    }

    /// Drain streamed listing batches. Returns true on any change.
    fn poll_loader(&mut self) -> bool {
        let events = self.loader.poll_events();
        if events.is_empty() {
            return false;
        }
        let mut changed = false;
        for event in events {
            if event.generation() != self.load_gen {
                continue;
            }
            let path = event.path().clone();
            // Resolve the state this load was started for; it may no
            // longer be the active tab/pane.
            let is_active = if self.load_pane_b {
                self.dual && self.active_pane == 1
            } else {
                self.tabs.active_id() == Some(self.load_tab_id)
                    && !(self.dual && self.active_pane == 1)
            };
            let state = if self.load_pane_b {
                self.pane_b.as_mut()
            } else {
                self.states.get_mut(&self.load_tab_id)
            };
            let Some(state) = state else { continue };
            if state.current != path {
                continue;
            }
            match event {
                LoadEvent::Batch {
                    entries,
                    total_so_far,
                    ..
                } => {
                    if !self.load_started {
                        state.entries.clear();
                        self.load_started = true;
                    }
                    state.entries.extend(entries);
                    state.status = i18n::tf(
                        "main.loading_items",
                        &[("count", &i18n::fmt_int(total_so_far as i64))],
                    );
                    changed = true;
                }
                LoadEvent::Done { total, .. } => {
                    if !self.load_started {
                        state.entries.clear();
                        self.load_started = true;
                    }
                    let spec = self.sort_spec.clone();
                    sort_entries_spec(&mut state.entries, &spec);
                    if !state.selected.is_empty() {
                        let live: HashSet<&Path> =
                            state.entries.iter().map(|e| e.path.as_path()).collect();
                        state.selected.retain(|p| live.contains(p.as_path()));
                    }
                    // The status bar already shows "N items shown";
                    // a count-only status would duplicate it.
                    let _ = total;
                    state.load_error = None;
                    state.status = String::new();
                    let child_dirs: Vec<PathBuf> = state
                        .entries
                        .iter()
                        .filter(|e| e.is_dir)
                        .map(|e| e.path.clone())
                        .collect();
                    self.refresh_folder_custom_cache(&path, &child_dirs);
                    self.load_done = true;
                    changed = true;
                    if is_active {
                        self.refresh_git();
                    }
                }
                LoadEvent::Error { message, .. } => {
                    state.entries.clear();
                    state.status = i18n::tf(
                        "common.cannot_open",
                        &[("name", &path.display().to_string()), ("error", &message)],
                    );
                    state.load_error = Some(state.status.clone());
                    if is_active {
                        let msg = state.status.clone();
                        self.announce(msg, true);
                    }
                    self.load_done = true;
                    changed = true;
                }
            }
            if is_active {
                self.refilter();
                self.sync_columns();
            } else {
                // Inactive pane/tab: keep its visible indices valid
                // (dual pane draws pane B while A is active). Search
                // and tag filters belong to the active pane, so only
                // the hidden filter applies here.
                let show_hidden = self.show_hidden;
                let (group_key, collapsed, ascending) = (
                    self.group_key,
                    self.collapsed_groups.clone(),
                    self.primary_sort().1,
                );
                let state = if self.load_pane_b {
                    self.pane_b.as_mut()
                } else {
                    self.states.get_mut(&self.load_tab_id)
                };
                if let Some(state) = state {
                    let base: Vec<usize> = state
                        .entries
                        .iter()
                        .enumerate()
                        .filter(|(_, e)| show_hidden || !e.is_hidden)
                        .map(|(i, _)| i)
                        .collect();
                    apply_grouping(state, base, group_key, ascending, &collapsed);
                }
            }
        }
        changed
    }

    /// Block until the in-flight listing finishes (debug/screenshot
    /// hooks that need entries populated at startup only; normal
    /// navigation never waits).
    fn wait_for_load(&mut self, timeout: Duration) {
        let started = Instant::now();
        while !self.load_done && started.elapsed() < timeout {
            if !self.poll_loader() {
                std::thread::sleep(Duration::from_millis(2));
            }
        }
    }

    /// Primary sort level (key, ascending) for headers/session.
    pub(crate) fn primary_sort(&self) -> (SortKey, bool) {
        self.sort_spec
            .levels
            .first()
            .map(|l| (l.key, l.ascending))
            .unwrap_or((SortKey::Name, true))
    }

    pub(crate) fn set_group_key(&mut self, key: GroupKey) {
        self.group_key = key;
        self.tab().scroll = 0.0;
        self.note_folder_view_changed();
        self.refilter();
        self.announce(
            if key == GroupKey::None {
                i18n::t("group.off")
            } else {
                i18n::tf("group.grouped_by", &[("key", &i18n::group_key_label(key))])
            },
            false,
        );
    }

    pub(crate) fn toggle_group_collapsed(&mut self, id: &str) {
        self.collapsed_groups.toggle(id);
        self.note_folder_view_changed();
        self.refilter();
    }

    /// Current sort/group/collapse as a per-folder view state.
    pub(crate) fn current_folder_view(&self) -> FolderViewState {
        FolderViewState {
            sort_spec: self.sort_spec.clone(),
            group_key: self.group_key,
            collapsed_groups: self.collapsed_groups.clone(),
            columns: self.detail_columns.clone(),
        }
    }

    /// Record the current folder's arrangement if it was customized
    /// here (or restored from the store); inherited global state is
    /// never stamped onto folders merely browsed through.
    pub(crate) fn remember_current_folder_view(&mut self) {
        if !self.folder_view_customized {
            return;
        }
        let current = self.tab_ref().current.clone();
        let state = self.current_folder_view();
        self.folder_views.remember(current, state);
        let _ = self.folder_views.save(&self.folder_views_path);
    }

    /// A sort/group/collapse change in the current folder: mark it
    /// customized and persist immediately (crash-safe per folder).
    pub(crate) fn note_folder_view_changed(&mut self) {
        self.folder_view_customized = true;
        self.remember_current_folder_view();
    }

    /// Apply the remembered arrangement for `path`, if any. An
    /// unremembered folder keeps the current global arrangement
    /// (not customized, so leaving it records nothing).
    pub(crate) fn apply_folder_view(&mut self, path: &Path) {
        match self.folder_views.get(path).cloned() {
            Some(state) => {
                self.sort_spec = state.sort_spec;
                self.group_key = state.group_key;
                self.collapsed_groups = state.collapsed_groups;
                self.detail_columns = state.columns;
                self.folder_view_customized = true;
            }
            None => self.folder_view_customized = false,
        }
    }

    /// Leave the current folder's view behind and adopt `path`'s:
    /// remember outgoing (when customized), apply incoming, and
    /// re-sort/re-filter already-loaded entries so tab/pane
    /// switches show the right order without waiting for a reload.
    pub(crate) fn switch_folder_view(&mut self, path: &Path) {
        if self.tab_ref().current != path {
            self.remember_current_folder_view();
        }
        self.apply_folder_view(path);
        let spec = self.sort_spec.clone();
        sort_entries_spec(&mut self.tab().entries, &spec);
        self.refilter();
        self.sync_columns();
    }

    /// Header sort click: promote/flip the key, remember the
    /// folder's new spec (secondary levels included), reload.
    pub(crate) fn click_sort_column(&mut self, key: SortKey) {
        self.sort_spec.click_column(key);
        self.note_folder_view_changed();
        self.reload();
    }

    /// Replace the whole sort spec (palette presets), remembering
    /// it for the current folder.
    pub(crate) fn set_sort_spec(&mut self, spec: SortSpec) {
        self.sort_spec = spec;
        self.note_folder_view_changed();
        self.reload();
    }

    fn refilter(&mut self) {
        let raw_query = self.search.text().to_string();
        let query = raw_query.to_lowercase();
        // Structured filter (ext:/kind:/size:/modified:/hidden:)
        // when the query uses a known key; plain substring search
        // otherwise, unchanged. Relative modified: forms use the
        // local day.
        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let offset_minutes = settings::local_utc_offset_minutes(now_unix);
        let structured = if crabby_core::is_structured_filter_query(&raw_query) {
            let today = crabby_core::local_day(now_unix, offset_minutes);
            Some(crabby_core::parse_filter_query(&raw_query, today))
        } else {
            None
        };
        self.filter_error = match &structured {
            Some(Err(e)) => Some(format!("Filter: {} ({})", e.token, e.reason)),
            _ => None,
        };
        let show_hidden = self.show_hidden;
        let tagged: Option<HashSet<PathBuf>> = self
            .tag_filter
            .as_ref()
            .map(|tag| self.library.query_by_tag(tag).into_iter().collect());
        let (group_key, collapsed, ascending) = (
            self.group_key,
            self.collapsed_groups.clone(),
            self.primary_sort().1,
        );
        let tab = self.tab();
        // Reuse the visible buffer; search matches case-insensitively
        // without lowercasing every name (ASCII fast path).
        let mut visible = std::mem::take(&mut tab.visible);
        visible.clear();
        visible.extend(
            tab.entries
                .iter()
                .enumerate()
                .filter(|(_, e)| match &structured {
                    // hidden:yes overrides the listing policy;
                    // hidden:no and the default keep it.
                    Some(Ok(f)) if f.include_hidden == Some(true) => true,
                    _ => show_hidden || !e.is_hidden,
                })
                .filter(|(_, e)| match &structured {
                    Some(Ok(f)) => f.matches(e, offset_minutes),
                    // Malformed structured query: show nothing and
                    // surface the error in the status bar rather
                    // than silently filtering by a wrong guess.
                    Some(Err(_)) => false,
                    None => query.is_empty() || name_matches(&e.name, &query),
                })
                .filter(|(_, e)| match &tagged {
                    None => true,
                    Some(set) => set.contains(&e.path),
                })
                .map(|(i, _)| i),
        );
        apply_grouping(tab, visible, group_key, ascending, &collapsed);
        // Selection pruning happens in reload(), where entries
        // actually change; doing it here cloned every path in the
        // folder into a HashSet on each search keystroke.
    }

    pub(crate) fn navigate(&mut self, path: PathBuf) {
        // A locked tab keeps its folder: navigating away opens
        // the target in a new tab instead (the locked tab's
        // history/selection/scroll are untouched).
        if self
            .tabs
            .active_id()
            .is_some_and(|id| self.tabs.is_locked(id))
            && self.tab_ref().current != path
        {
            self.new_tab_at(path);
            return;
        }
        self.remember_current_folder_view();
        self.network.session = None;
        self.network.confirm_delete = None;
        if let Some(dlg) = &mut self.network.job {
            // Navigating away abandons the running job's
            // session: its outcome disconnects instead of
            // reappearing over the new folder.
            dlg.abandoned = true;
        }
        self.archive.session = None;
        self.tag_filter = None;
        self.drag = None;
        {
            let tab = self.tab();
            // Shared core history model: branch truncation,
            // same-folder dedupe, and the SESSION_HISTORY_CAP
            // bound live in one place (the live history used to
            // grow without bound in a long session).
            crabby_core::history_navigate(&mut tab.history, &mut tab.hist_idx, path.clone());
            tab.current = path;
            tab.selected.clear();
            tab.anchor = None;
            tab.scroll = 0.0;
        }
        let here = self.tab_ref().current.clone();
        self.apply_folder_view(&here);
        self.search.set_text("");
        self.reload();
        self.sync_address();
        self.focus = Focus::None;
        // Live-region announcement: screen readers speak the new
        // folder instead of leaving the user to guess where
        // navigation landed.
        let here = self.tab_ref().current.display().to_string();
        self.announce(here.clone(), false);
        // Frecency address history for Tab completion;
        // best-effort persistence, never blocks navigation.
        self.address_history.push(here);
        let _ = self.address_history.save_to(&self.address_history_path);
    }

    fn go_history(&mut self, delta: isize) {
        self.remember_current_folder_view();
        let target = {
            let tab = self.tab();
            let Some(landed) = crabby_core::history_step(&tab.history, &mut tab.hist_idx, delta)
            else {
                return;
            };
            tab.current = landed;
            tab.selected.clear();
            tab.anchor = None;
            tab.scroll = 0.0;
            tab.current.clone()
        };
        self.apply_folder_view(&target);
        self.search.set_text("");
        self.reload();
        self.sync_address();
    }

    fn visible_entry(&self, vi: usize) -> Option<&Entry> {
        let tab = self.tab_ref();
        tab.visible.get(vi).and_then(|&i| tab.entries.get(i))
    }
    fn selected_entries(&self) -> Vec<Entry> {
        let tab = self.tab_ref();
        if tab.selected.is_empty() {
            return Vec::new();
        }
        if tab.selected.len() <= 8 {
            // Small selection (the common case): compare by file name
            // first instead of hashing every visible path. Hashing
            // 100k PathBufs per call made selection movement in huge
            // folders cost tens of ms per frame.
            let wanted: Vec<(&Path, Option<&str>)> = tab
                .selected
                .iter()
                .map(|p| (p.as_path(), p.file_name().and_then(|n| n.to_str())))
                .collect();
            return tab
                .visible
                .iter()
                .filter_map(|&i| tab.entries.get(i))
                .filter(|e| {
                    wanted.iter().any(|(p, name)| {
                        name.map(|n| n == e.name).unwrap_or(true) && *p == e.path.as_path()
                    })
                })
                .cloned()
                .collect();
        }
        tab.visible
            .iter()
            .filter_map(|&i| tab.entries.get(i))
            .filter(|e| tab.selected.contains(&e.path))
            .cloned()
            .collect()
    }

    /// Number of selected entries, without scanning the listing.
    fn selected_count(&self) -> usize {
        self.tab_ref().selected.len()
    }

    /// The single selected entry when exactly one is selected
    /// (preview/status hot path). Uses the anchor when possible.
    fn single_selected_entry(&self) -> Option<Entry> {
        let tab = self.tab_ref();
        if tab.selected.len() != 1 {
            return None;
        }
        if let Some(vi) = tab.anchor {
            if let Some(e) = self.visible_entry(vi) {
                if tab.selected.contains(&e.path) {
                    return Some(e.clone());
                }
            }
        }
        self.selected_entries().into_iter().next()
    }

    fn open_entry(&mut self, entry: &Entry) {
        if entry.is_dir {
            let path = entry.path.clone();
            self.navigate(path);
        } else if self.try_open_saved_search(&entry.path.clone()) {
            // Imported as a collection view (or an error was reported).
        } else if self.try_open_archive(&entry.path.clone()) {
            // Browsing as a virtual folder (or an error was reported).
        } else if self.open_file_with_policy(entry) {
            // Chosen handler launched, or the open-with chooser
            // is showing (dangerous/unknown/masquerade/always-ask).
        } else {
            let _ = platform::shell::open_path(&entry.path);
            self.tab().status = i18n::tf("main.opening", &[("name", &entry.name)]);
        }
    }
    fn open_selected(&mut self) {
        if let Some(e) = self.selected_entries().into_iter().next() {
            self.open_entry(&e);
        }
    }

    // ---- file operations -------------------------------------------------
    fn set_clipboard_files(&mut self, window: &mut dyn Window, cut: bool) {
        let paths: Vec<PathBuf> = self
            .selected_entries()
            .iter()
            .map(|e| e.path.clone())
            .collect();
        if paths.is_empty() {
            return;
        }
        // Multi-target ownership: the core offer validates and
        // dedupes the selection; the platform backend owns every
        // file target (GNOME copied-files with cut, uri-list,
        // CF_HDROP + Preferred DropEffect, NSFilenames) plus
        // plain paths as text, so other file managers paste
        // files instead of marker prose.
        let offer = crabby_core::clipboard_formats::FileClipboardOffer::new(
            &paths,
            if cut {
                crabby_core::ClipboardEffect::Move
            } else {
                crabby_core::ClipboardEffect::Copy
            },
        );
        if offer.is_empty() {
            return;
        }
        let plain: Vec<String> = offer
            .paths
            .iter()
            .map(|p| p.display().to_string())
            .collect();
        window.set_primary_text(plain.join("\n"));
        window.set_clipboard_files(&offer.paths, cut);
        self.last_clipboard = Some((offer.paths.clone(), offer.effect));
        self.tab().status = i18n::tf(
            if cut {
                "main.cut_items"
            } else {
                "main.copied_items"
            },
            &[("count", &i18n::fmt_int(paths.len() as i64))],
        );
    }

    fn paste_text(&mut self, text: &str) {
        // A pasted password goes into the masked prompt buffer,
        // never into a file-copy operation under the modal.
        if self.archive_job_text() {
            return;
        }
        if self.archive_prompt_text(text) {
            return;
        }
        if self.archive_search_text(text) {
            return;
        }
        if self.network_paste(text) {
            return;
        }
        // Every file-clipboard format other file managers produce:
        // our marker, text/uri-list, GNOME copied-files (cut
        // honored), quoted/plain absolute paths. Prose is not a
        // file list and pastes as nothing here.
        let Some(clip) = crabby_core::parse_clipboard_text(text) else {
            return;
        };
        self.last_clipboard = Some((clip.paths.clone(), clip.effect));
        let sources: Vec<PathBuf> = clip
            .paths
            .into_iter()
            .filter(|src| src.file_name().is_some())
            .collect();
        if sources.is_empty() {
            return;
        }
        let dest_dir = self.tab_ref().current.clone();
        if clip.effect == crabby_core::ClipboardEffect::Link {
            // Preferred DropEffect LINK: paste creates links,
            // validated like a link drop.
            let plan = crabby_core::drag_drop::plan_drop_with_effect(
                &sources,
                &dest_dir,
                crabby_core::DropEffect::Link,
            );
            let status = self.execute_drop_plan(plan);
            self.tab().status = status;
            return;
        }
        let kind = if clip.effect.is_cut() {
            crabby_core::JobKind::Move
        } else {
            crabby_core::JobKind::Copy
        };
        self.submit_op(crabby_core::OpJob::new(kind, sources, dest_dir));
    }

    fn trash_selected(&mut self) {
        let paths: Vec<PathBuf> = self
            .selected_entries()
            .iter()
            .map(|e| e.path.clone())
            .collect();
        if paths.is_empty() {
            return;
        }
        if self.settings.confirm_delete {
            self.confirm_delete = Some(paths);
            return;
        }
        self.do_trash(&paths);
    }
    pub(crate) fn do_trash(&mut self, paths: &[PathBuf]) {
        self.tab().selected.clear();
        #[cfg(any(windows, target_os = "macos"))]
        {
            // Real Recycle Bin / Trash via the OS (undoable from
            // there itself; not in our undo stack).
            match platform::shell::recycle_paths(paths) {
                Ok(()) => {
                    self.reload();
                    self.tab().status = i18n::tf(
                        "main.recycle_moved",
                        &[("count", &i18n::fmt_int(paths.len() as i64))],
                    );
                }
                Err(err) => {
                    self.tab().status =
                        i18n::tf("main.recycle_failed", &[("error", &err.to_string())]);
                }
            }
            return;
        }
        #[cfg(not(any(windows, target_os = "macos")))]
        self.submit_op(crabby_core::OpJob::new(
            crabby_core::JobKind::Trash,
            paths.to_vec(),
            PathBuf::new(),
        ));
    }

    fn undo_op(&mut self) {
        match self.undo_stack.undo() {
            Ok(Some(action)) => {
                self.journal_mark_undone(&action);
                self.reload();
                self.tab().status = i18n::tf("main.undid", &[("action", &describe_undo(&action))]);
            }
            // In-memory stack empty (e.g. after restart): the
            // persistent journal still knows the last action.
            Ok(None) => match self.journal_undo() {
                Some(Ok(what)) => {
                    self.reload();
                    self.tab().status = i18n::tf("main.undid", &[("action", &what)]);
                }
                Some(Err(e)) => self.tab().status = i18n::tf("main.undo_failed", &[("error", &e)]),
                None => self.tab().status = i18n::t("main.nothing_undo"),
            },
            Err(e) => {
                self.tab().status = i18n::tf("main.undo_failed", &[("error", &e.to_string())])
            }
        }
    }
    fn redo_op(&mut self) {
        match self.undo_stack.redo() {
            Ok(Some(action)) => {
                self.journal_mark_redone(&action);
                self.reload();
                self.tab().status = i18n::tf("main.redid", &[("action", &describe_undo(&action))]);
            }
            Ok(None) => match self.journal_redo() {
                Some(Ok(what)) => {
                    self.reload();
                    self.tab().status = i18n::tf("main.redid", &[("action", &what)]);
                }
                Some(Err(e)) => self.tab().status = i18n::tf("main.redo_failed", &[("error", &e)]),
                None => self.tab().status = i18n::t("main.nothing_redo"),
            },
            Err(e) => {
                self.tab().status = i18n::tf("main.redo_failed", &[("error", &e.to_string())])
            }
        }
    }

    fn new_folder(&mut self) {
        let dir = self.tab_ref().current.clone();
        let mut candidate = dir.join(i18n::t("common.new_folder"));
        let mut n = 2;
        while candidate.exists() {
            candidate = dir.join(i18n::tf(
                "common.new_folder_n",
                &[("count", &i18n::fmt_int(n))],
            ));
            n += 1;
        }
        match std::fs::create_dir(&candidate) {
            Ok(()) => {
                self.journal_record(
                    &format!("Create folder {}", candidate.display()),
                    vec![crabby_core::opjournal::JournalStep::done(
                        crabby_core::opjournal::JournalStepKind::CreateDir {
                            path: candidate.clone(),
                        },
                    )],
                );
                self.reload();
                self.tab().selected = HashSet::from([candidate.clone()]);
                self.start_rename(candidate);
            }
            Err(e) => {
                self.tab().status = i18n::tf("main.new_folder_failed", &[("error", &e.to_string())])
            }
        }
    }

    fn start_rename(&mut self, path: PathBuf) {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let mut field = TextField::new(ui::WidgetId(3), &i18n::t("common.name"));
        field.set_text(name);
        field.select_all();
        self.rename = Some((path, field));
        self.focus = Focus::Rename;
    }
    fn commit_rename(&mut self) {
        if let Some((path, field)) = self.rename.take() {
            let new_name = field.text().trim().to_string();
            match ops::rename_path(&path, &new_name) {
                Ok(new_path) => {
                    self.library.rename_path(&path, &new_path);
                    self.save_library();
                    self.push_undo(ops::UndoAction::Rename {
                        from: path,
                        to: new_path.clone(),
                    });
                    self.reload();
                    self.tab().selected = HashSet::from([new_path]);
                    self.tab().status = i18n::tf("main.renamed_to", &[("name", &new_name)]);
                }
                Err(e) => {
                    self.reload();
                    self.tab().status =
                        i18n::tf("main.rename_failed", &[("error", &format!("{e:?}"))]);
                }
            }
        }
        self.focus = Focus::None;
    }
}

// ---- layout --------------------------------------------------------------
fn toolbar_y() -> f32 {
    TABS_H
}
fn content_top() -> f32 {
    TABS_H + TOOLBAR_H + HEADER_H
}
/// Sidebar left edge: left in LTR, right in RTL (mirrored chrome).
fn sidebar_x(w: f32) -> f32 {
    if i18n::is_rtl() {
        w - SIDEBAR_W
    } else {
        0.0
    }
}
/// Draw `label` aligned to the sidebar's leading edge (left in LTR,
/// right in RTL) at inset `pad` from that edge.
fn sidebar_text_x(text: &TextRenderer, label: &str, size: f32, w: f32, pad: f32) -> f32 {
    sidebar_text_x_for(text.width(label, size), w, pad, i18n::is_rtl())
}
/// Pure form of `sidebar_text_x` (`rtl` passed in so geometry is
/// unit-testable without the global locale).
fn sidebar_text_x_for(label_w: f32, w: f32, pad: f32, rtl: bool) -> f32 {
    if rtl {
        w - pad - label_w
    } else {
        pad
    }
}
fn nav_rect(i: usize, w: f32) -> Rect {
    // Back/forward/up/refresh cluster: leading edge (mirrored in RTL).
    // In RTL the visual order flips so Back sits at the far right.
    let x = if i18n::is_rtl() {
        w - 14.0 - 32.0 - i as f32 * 40.0
    } else {
        14.0 + i as f32 * 40.0
    };
    Rect::new(x, toolbar_y() + 13.0, 32.0, 32.0)
}
fn address_rect(w: f32) -> Rect {
    let x = if i18n::is_rtl() { 268.0 } else { 182.0 };
    Rect::new(x, toolbar_y() + 11.0, (w - 182.0 - 268.0).max(120.0), 36.0)
}
fn search_rect(w: f32) -> Rect {
    let x = if i18n::is_rtl() { 16.0 } else { w - 252.0 };
    Rect::new(x, toolbar_y() + 11.0, 236.0, 36.0)
}
/// Width of the top-bar button cluster opposite the tabs
/// (sum of the label widths in `features::top_buttons`, plus its
/// 10px edge margin and a 6px gap). Tabs must shrink to leave
/// room for it *and* the "+" button: with the old fixed reserve
/// the "+" slid under the cluster from the third tab on at the
/// default window width, and clicks there hit cluster buttons
/// (they were hit-tested first).
const TOP_BUTTONS_RESERVE: f32 = 664.0 + 16.0;
/// "+" (new tab) button size: wider than the old 32px and the
/// full tab-bar height, so it is an easy target. This one rect
/// is both the rendered rect and the hit rect (`new_tab_rect`
/// feeds draw, hit-test, hover, and a11y alike) — they cannot
/// drift apart.
const NEW_TAB_W: f32 = 40.0;
/// Gap between the last tab and the "+" button.
const NEW_TAB_GAP: f32 = 4.0;

/// Tab strip rects for `count` tabs (pure; `rtl` passed in so
/// geometry is unit-testable without the global locale).
fn tab_strip_rects(count: usize, w: f32, rtl: bool) -> Vec<Rect> {
    let n = count.max(1) as f32;
    // Strip + gaps + "+" button fit between the 10px edge margin
    // and the top-button cluster. There is deliberately no
    // minimum tab width: the old 48px floor made the strip (and
    // the "+" after it) overflow under the cluster once
    // `avail / n` dropped below it (12 tabs at the default
    // width, fewer in a narrow window). Tabs shrink to fit
    // exactly instead, so strip + "+" always end clear of the
    // cluster; narrow tabs just lose their close button (see
    // `tab_close_rect`).
    let avail = w - TOP_BUTTONS_RESERVE - 10.0 - (NEW_TAB_GAP + NEW_TAB_W) - (n - 1.0) * 4.0;
    let tw = (avail / n).clamp(0.0, 200.0);
    (0..count.max(1))
        .map(|i| {
            if rtl {
                Rect::new(w - 10.0 - tw - i as f32 * (tw + 4.0), 6.0, tw, TABS_H - 8.0)
            } else {
                Rect::new(10.0 + i as f32 * (tw + 4.0), 6.0, tw, TABS_H - 8.0)
            }
        })
        .collect()
}

fn new_tab_rect_for(count: usize, w: f32, rtl: bool) -> Rect {
    let rects = tab_strip_rects(count, w, rtl);
    let x = if rtl {
        rects
            .last()
            .map(|r| r.left() - NEW_TAB_GAP - NEW_TAB_W)
            .unwrap_or(w - 10.0 - NEW_TAB_W)
    } else {
        rects
            .last()
            .map(|r| r.right() + NEW_TAB_GAP)
            .unwrap_or(10.0)
    };
    // Full tab-bar height (y 0..TABS_H), not just the tab height.
    Rect::new(x, 0.0, NEW_TAB_W, TABS_H)
}

/// Close-button rect inside a tab, or `Rect::ZERO` (no close
/// button) when the tab is too narrow to hold one without it
/// spilling onto the neighbouring tab / "+" button. Ctrl+W
/// still closes such tabs.
fn tab_close_rect(tab: Rect, rtl: bool) -> Rect {
    if tab.width() < 48.0 {
        return Rect::ZERO;
    }
    if rtl {
        Rect::new(tab.left() + 6.0, tab.top() + 5.0, 20.0, 20.0)
    } else {
        Rect::new(tab.right() - 26.0, tab.top() + 5.0, 20.0, 20.0)
    }
}

/// Tab title x: 12px from the leading edge (left in LTR, right
/// in RTL), so in RTL the title sits opposite the close button
/// (which mirrors to the tab's left) instead of under it. The
/// label is fit to `tab.width() - 44.0` by the caller, which
/// keeps a 6px gap to the close rect in both directions.
fn tab_title_x(tab: Rect, label_w: f32, rtl: bool) -> f32 {
    if rtl {
        tab.right() - 12.0 - label_w
    } else {
        tab.left() + 12.0
    }
}

fn tab_rects(app: &App, w: f32) -> Vec<(u64, Rect, Rect)> {
    // (id, tab rect, close rect)
    let rtl = i18n::is_rtl();
    let rects = tab_strip_rects(app.tabs.tabs().len(), w, rtl);
    app.tabs
        .tabs()
        .iter()
        .zip(rects)
        .map(|(t, r)| (t.id, r, tab_close_rect(r, rtl)))
        .collect()
}
fn new_tab_rect(app: &App, w: f32) -> Rect {
    new_tab_rect_for(app.tabs.tabs().len(), w, i18n::is_rtl())
}

/// What a left click in the tab bar lands on (pure, so hit
/// priority is unit-testable across widths/counts/directions).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TabBarHit {
    NewTab,
    TopButton(&'static str),
    /// Index into the tab list.
    TabClose(usize),
    /// Index into the tab list.
    Tab(usize),
}

fn tab_bar_hit(count: usize, w: f32, rtl: bool, p: Point) -> Option<TabBarHit> {
    // "+" first: it is drawn last (on top of tabs and cluster),
    // so it must also win the hit test wherever geometry ever
    // overlaps (e.g. a window narrower than the cluster itself).
    // Hit-testing the cluster first is what made "+" unclickable
    // when it slid underneath it.
    if new_tab_rect_for(count, w, rtl).contains(p) {
        return Some(TabBarHit::NewTab);
    }
    for (id, r) in App::top_buttons_for(w, rtl) {
        if r.contains(p) {
            return Some(TabBarHit::TopButton(id));
        }
    }
    for (i, r) in tab_strip_rects(count, w, rtl).into_iter().enumerate() {
        if tab_close_rect(r, rtl).contains(p) {
            return Some(TabBarHit::TabClose(i));
        }
        if r.contains(p) {
            return Some(TabBarHit::Tab(i));
        }
    }
    None
}

/// OS window title for a folder: "<folder> — CrabbyFiles"
/// (full path for roots, plain app name when there is neither).
fn window_title_for(path: &Path) -> String {
    let folder = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.display().to_string());
    if folder.is_empty() {
        "CrabbyFiles".to_string()
    } else {
        format!("{folder} — CrabbyFiles")
    }
}

/// Ctrl/Cmd+T/W/L, split out of `on_key` so the mapping is
/// unit-testable without constructing the whole `App`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TabShortcut {
    NewTab,
    CloseTab,
    FocusAddress,
    ReopenTab,
}

fn tab_shortcut(key: Key, mods: Modifiers) -> Option<TabShortcut> {
    if !mods.primary() {
        return None;
    }
    match key {
        Key::Char(c) => match c.to_ascii_lowercase() {
            't' if mods.shift => Some(TabShortcut::ReopenTab),
            't' => Some(TabShortcut::NewTab),
            'w' => Some(TabShortcut::CloseTab),
            'l' => Some(TabShortcut::FocusAddress),
            _ => None,
        },
        _ => None,
    }
}
fn grid_cols(avail_w: f32) -> usize {
    (((avail_w - 24.0) / CELL_W).floor() as usize).max(1)
}

impl App {
    fn draw_field(
        &self,
        p: &mut Painter,
        text: &TextRenderer,
        rect: Rect,
        field: &TextField,
        focused: bool,
    ) {
        let t = &self.theme;
        if focused {
            // Report the focused field to the IME (candidate
            // window anchor) after this frame.
            *self.ime_anchor.borrow_mut() = Some(rect);
        }
        p.rounded_rect(rect, 6.0, t.control);
        p.border(
            rect,
            6.0,
            if focused { 2.0 } else { 1.0 },
            if focused { t.accent } else { t.border },
        );
        let size = t.font_size;
        let inner_x = rect.left() + 12.0;
        let inner_w = rect.width() - 24.0;
        let baseline = rect.center().y + 5.0;
        // IME composition spliced in at the cursor, underlined;
        // the committed text itself is untouched until commit.
        let comp = if focused {
            self.composition.as_ref().filter(|c| !c.is_empty())
        } else {
            None
        };
        if field.text().is_empty() && comp.is_none() {
            text.draw(p, &field.placeholder, inner_x, baseline, size, t.text_muted);
        } else {
            let cursor = field.cursor().min(field.text().len());
            let (display, comp_range, caret_byte) = match comp {
                Some(comp) => {
                    let mut display = String::with_capacity(field.text().len() + comp.text.len());
                    display.push_str(&field.text()[..cursor]);
                    display.push_str(&comp.text);
                    display.push_str(&field.text()[cursor..]);
                    (
                        display,
                        Some((cursor, cursor + comp.text.len())),
                        cursor + comp.cursor.min(comp.text.len()),
                    )
                }
                None => (field.text().to_string(), None, cursor),
            };
            // horizontal scroll so the caret stays visible
            let caret_w = text.width(&display[..caret_byte], size);
            let shift = (caret_w - inner_w + 8.0).max(0.0);
            p.push_clip(Rect::new(
                rect.left() + 6.0,
                rect.top(),
                rect.width() - 12.0,
                rect.height(),
            ));
            if comp.is_none() {
                if let Some((s, e)) = field.selection() {
                    if e > s {
                        let sx = inner_x + text.width(&field.text()[..s], size) - shift;
                        let sw = text.width(&field.text()[s..e], size);
                        p.fill_rect(
                            Rect::new(sx, rect.top() + 6.0, sw, rect.height() - 12.0),
                            t.surface_selected,
                        );
                    }
                }
            }
            if let (Some(comp), Some((cs, ce))) = (comp, comp_range) {
                // Highlight the clause being converted.
                if let Some((ss, se)) = comp.selection {
                    let sx = inner_x + text.width(&display[..cs + ss], size) - shift;
                    let sw = text.width(&display[cs + ss..cs + se], size);
                    p.fill_rect(
                        Rect::new(sx, rect.top() + 6.0, sw, rect.height() - 12.0),
                        t.surface_selected,
                    );
                }
                let _ = ce;
            }
            text.draw(p, &display, inner_x - shift, baseline, size, t.text);
            if let Some((cs, ce)) = comp_range {
                // Composition underline (thicker under the
                // selected clause is drawn by the highlight above).
                let ux = inner_x + text.width(&display[..cs], size) - shift;
                let uw = text.width(&display[cs..ce], size);
                p.fill_rect(Rect::new(ux, baseline + 3.0, uw, 1.6), t.accent);
            }
            if focused {
                let cx = inner_x + caret_w - shift;
                p.fill_rect(
                    Rect::new(cx, rect.top() + 8.0, 1.6, rect.height() - 16.0),
                    t.accent,
                );
            }
            p.pop_clip();
        }
        if focused && field.text().is_empty() && comp.is_none() {
            p.fill_rect(
                Rect::new(inner_x, rect.top() + 8.0, 1.6, rect.height() - 16.0),
                t.accent,
            );
        }
    }

    /// Candidate popup geometry: (popup rect, row height). Shared
    /// by drawing and mouse hit-testing.
    fn candidate_popup(&self, text: &TextRenderer, w: f32, h: f32) -> Option<(Rect, f32)> {
        let candidates = self.candidates.as_ref().filter(|c| !c.is_empty())?;
        let anchor = (*self.ime_anchor.borrow())?;
        let page = candidates.page();
        if page.is_empty() {
            return None;
        }
        let row_h = 28.0;
        let content_w = page
            .iter()
            .map(|(_, item, _)| text.width(item, 14.0))
            .fold(0.0f32, f32::max);
        let popup_w = (content_w + 52.0).clamp(160.0, 420.0);
        let popup_h = page.len() as f32 * row_h + 8.0;
        let x = anchor.left().min((w - popup_w - 8.0).max(8.0));
        let mut y = anchor.bottom() + 4.0;
        if y + popup_h > h - 8.0 {
            y = (anchor.top() - popup_h - 4.0).max(8.0);
        }
        Some((Rect::new(x, y, popup_w, popup_h), row_h))
    }

    fn draw_candidates(&self, p: &mut Painter, text: &TextRenderer, w: f32, h: f32) {
        let Some((rect, row_h)) = self.candidate_popup(text, w, h) else {
            return;
        };
        let Some(candidates) = &self.candidates else {
            return;
        };
        let t = &self.theme;
        p.shadow(
            rect,
            8.0,
            Point::new(0.0, 4.0),
            16.0,
            Color::rgba(0, 0, 0, 90),
        );
        p.rounded_rect(rect, 8.0, t.dialog_surface());
        p.border(rect, 8.0, 1.0, t.border);
        for (row, (index, item, selected)) in candidates.page().into_iter().enumerate() {
            let y = rect.top() + 4.0 + row as f32 * row_h;
            if selected {
                p.rounded_rect(
                    Rect::new(rect.left() + 4.0, y, rect.width() - 8.0, row_h),
                    6.0,
                    t.surface_selected,
                );
            }
            text.draw(
                p,
                &(row + 1).to_string(),
                rect.left() + 12.0,
                y + row_h / 2.0 + 5.0,
                12.0,
                t.text_muted,
            );
            let _ = index;
            text.draw(
                p,
                item,
                rect.left() + 34.0,
                y + row_h / 2.0 + 5.0,
                14.0,
                t.text,
            );
        }
    }

    /// Content region left edge for window width `w`: sidebar width
    /// in LTR; in RTL the sidebar is on the right and the preview
    /// pane (when shown) on the left.
    pub(crate) fn content_left(&self, w: f32) -> f32 {
        if i18n::is_rtl() {
            if self.preview_open
                && w > 920.0
                && !(matches!(self.view, ViewMode::Columns | ViewMode::Gallery) && !self.dual)
            {
                features::PREVIEW_W
            } else {
                0.0
            }
        } else {
            SIDEBAR_W
        }
    }
    pub(crate) fn sidebar_x(&self) -> f32 {
        sidebar_x(self.win_w)
    }

    /// Paint one frame through `p` — CPU rasterizer or scene
    /// recorder; draw code is identical either way.
    fn draw(&self, painter: &mut Painter, w: f32, h: f32, text: &TextRenderer) {
        *self.ime_anchor.borrow_mut() = None;
        let t = &self.theme;
        let tab = self.tab_ref();
        let mut p = painter;
        p.clear(t.background);
        if t.is_glass() {
            // Deep-sea backdrop the glass chrome refracts/blurs.
            p.rounded_rect_gradient(
                Rect::new(0.0, 0.0, w, h),
                0.0,
                Color::rgb(0x1e, 0x3a, 0x5f),
                Color::rgb(0x0d, 0x1a, 0x2e),
            );
            // Cool glows only: a warm orange disc over the blue
            // gradient read as a brown stain through the preview
            // pane's translucent surface.
            p.circle(
                Point::new(w * 0.82, h * 0.12),
                180.0,
                Color::rgb(0x2e, 0x7f, 0xb8).with_alpha(46),
            );
            p.circle(
                Point::new(w * 0.15, h * 0.9),
                220.0,
                Color::rgb(0x1f, 0x6f, 0x8b).with_alpha(42),
            );
        }

        // Tabs bar
        if t.is_glass() {
            p.glass_panel(
                Rect::new(6.0, 4.0, w - 12.0, TABS_H - 4.0),
                14.0,
                t.surface,
                14.0,
            );
        } else {
            p.fill_rect(Rect::new(0.0, 0.0, w, TABS_H), t.surface_hover);
        }
        for (id, r, close) in tab_rects(self, w) {
            let active = self.tabs.active_id() == Some(id);
            p.rounded_rect(r, 8.0, if active { t.surface } else { t.background });
            if !active {
                self.draw_hover(&mut p, r, 8.0, format!("tab:{id}"), r.contains(self.hover));
            }
            if active {
                p.border(r, 8.0, 1.0, t.border);
                // Crab accent underline, the same active-tab
                // language as the suite apps' tab strips.
                if r.width() > 32.0 {
                    p.fill_rect(
                        Rect::new(r.left() + 12.0, r.bottom() - 3.0, r.width() - 24.0, 3.0),
                        t.accent,
                    );
                }
            }
            let title = self
                .tabs
                .tabs()
                .iter()
                .find(|x| x.id == id)
                .map(|x| x.title.clone())
                .unwrap_or_default();
            let label = text.fit(&title, 13.0, r.width() - 44.0);
            text.draw(
                p,
                &label,
                tab_title_x(r, text.width(&label, 13.0), i18n::is_rtl()),
                r.center().y + 5.0,
                13.0,
                t.text,
            );
            // Zero-size close rect = tab too narrow for a close
            // button (see tab_close_rect); draw no glyph.
            if close.width() > 0.0 {
                icons::glyph(
                    &mut p,
                    Rect::new(close.left() + 4.0, close.top() + 4.0, 12.0, 12.0),
                    icons::Glyph::Close,
                    t.text_muted,
                );
            }
        }
        self.draw_top_buttons(&mut p, text, w);
        // Drawn last (on top) and hit-tested first (tab_bar_hit);
        // `nt` is the same rect for both.
        let nt = new_tab_rect(self, w);
        p.rounded_rect(nt, 8.0, t.background);
        self.draw_hover(&mut p, nt, 8.0, "new-tab".into(), nt.contains(self.hover));
        icons::glyph(
            &mut p,
            Rect::new(nt.center().x - 8.0, nt.center().y - 8.0, 16.0, 16.0),
            icons::Glyph::Plus,
            t.text_muted,
        );

        // Toolbar
        let ty = toolbar_y();
        if t.is_glass() {
            p.glass_panel(
                Rect::new(6.0, ty + 2.0, w - 12.0, TOOLBAR_H - 4.0),
                14.0,
                t.surface,
                14.0,
            );
        } else {
            p.fill_rect(Rect::new(0.0, ty, w, TOOLBAR_H), t.surface);
        }
        p.fill_rect(Rect::new(0.0, ty + TOOLBAR_H - 1.0, w, 1.0), t.border);
        let can_back = tab.hist_idx > 0;
        let can_fwd = tab.hist_idx + 1 < tab.history.len();
        for (i, glyph) in [
            icons::Glyph::Back,
            icons::Glyph::Forward,
            icons::Glyph::Up,
            icons::Glyph::Refresh,
        ]
        .iter()
        .enumerate()
        {
            let r = nav_rect(i, w);
            let enabled = match i {
                0 => can_back,
                1 => can_fwd,
                2 => tab.current.parent().is_some(),
                _ => true,
            };
            self.draw_hover(
                &mut p,
                r,
                6.0,
                format!("nav:{i}"),
                enabled && r.contains(self.hover),
            );
            icons::glyph(
                &mut p,
                Rect::new(r.left() + 7.0, r.top() + 7.0, 18.0, 18.0),
                *glyph,
                if enabled {
                    t.text
                } else {
                    t.text_faint.with_alpha(120)
                },
            );
        }
        if self.focus == Focus::Address {
            self.draw_field(&mut p, text, address_rect(w), &self.address, true);
        } else {
            self.draw_breadcrumbs(&mut p, text, w);
        }
        self.draw_field(
            &mut p,
            text,
            search_rect(w),
            &self.search,
            self.focus == Focus::Search,
        );

        // Sidebar (right side in RTL)
        let side_top = ty + TOOLBAR_H;
        let sx = sidebar_x(w);
        let rtl = i18n::is_rtl();
        if t.is_glass() {
            p.glass_panel(
                Rect::new(
                    sx + 6.0,
                    side_top + 6.0,
                    SIDEBAR_W - 12.0,
                    h - side_top - STATUS_H - self.terminal.height() - 12.0,
                ),
                16.0,
                t.surface,
                16.0,
            );
        } else {
            p.fill_rect(
                Rect::new(
                    sx,
                    side_top,
                    SIDEBAR_W,
                    h - side_top - STATUS_H - self.terminal.height(),
                ),
                t.surface,
            );
        }
        p.fill_rect(
            Rect::new(
                if rtl { sx } else { sx + SIDEBAR_W - 1.0 },
                side_top,
                1.0,
                h - side_top - STATUS_H - self.terminal.height(),
            ),
            t.border,
        );
        let qa = text.fit(&i18n::t("sidebar.quick_access"), 11.0, SIDEBAR_W - 36.0);
        text.draw(
            p,
            &qa,
            sidebar_text_x(text, &qa, 11.0, w, 18.0),
            side_top + 30.0,
            11.0,
            t.text_muted,
        );
        for (i, place) in self.places.iter().enumerate() {
            let y = side_top + 48.0 + i as f32 * 42.0;
            let row = Rect::new(sx + 10.0, y, SIDEBAR_W - 20.0, 36.0);
            if place.path == tab.current {
                p.rounded_rect(row, 6.0, t.surface_selected);
                p.rounded_rect(Rect::new(sx + 10.0, y + 10.0, 3.0, 16.0), 1.5, t.accent);
            }
            if self.drop_highlight_dest().as_ref() == Some(&place.path) {
                p.rounded_rect(row, 6.0, t.accent.with_alpha(40));
                p.border(row, 6.0, 2.0, t.accent);
            } else if place.path != tab.current {
                self.draw_hover(
                    &mut p,
                    row,
                    6.0,
                    format!("place:{}", place.path.display()),
                    row.contains(self.hover),
                );
            }
            let icon_x = if rtl {
                sx + SIDEBAR_W - 40.0
            } else {
                sx + 20.0
            };
            let place_glyph = match place.icon {
                "home" => Some(icons::Glyph::Home),
                "drive" => Some(icons::Glyph::Drive),
                _ => None,
            };
            match place_glyph {
                Some(g) => {
                    icons::glyph(&mut p, Rect::new(icon_x, y + 8.0, 20.0, 20.0), g, t.accent)
                }
                None => icons::folder(&mut p, Rect::new(icon_x, y + 8.0, 20.0, 20.0), t),
            }
            let label = text.fit(
                &i18n::place_label(&place.icon, &place.label),
                t.font_size,
                SIDEBAR_W - 64.0,
            );
            let lx = if rtl {
                sx + SIDEBAR_W - 52.0 - text.width(&label, t.font_size)
            } else {
                sx + 52.0
            };
            text.draw(p, &label, lx, y + 24.0, t.font_size, t.text);
        }
        self.draw_pinned_sidebar(&mut p, text, h);
        self.draw_network_sidebar(&mut p, text, h);
        self.draw_collections_sidebar(&mut p, text, h);
        self.draw_tags_sidebar(&mut p, text, h);
        // Header / view toggles
        let list_x = self.content_left(w);
        let right = self.content_right(w);
        let list_w = right - list_x;
        let header_y = ty + TOOLBAR_H;
        p.fill_rect(Rect::new(list_x, header_y, list_w, HEADER_H), t.content);
        p.fill_rect(
            Rect::new(list_x, header_y + HEADER_H - 1.0, list_w, 1.0),
            t.border,
        );
        if let Some(label) = self.archive_header_label() {
            text.draw(
                p,
                &text.fit(&label, 13.0, list_w - 140.0),
                list_x + 18.0,
                header_y + 25.0,
                13.0,
                t.text_muted,
            );
        } else if let Some(s) = self.network_view() {
            let label = i18n::tf(
                "net.header",
                &[
                    ("url", s.url),
                    (
                        "dir",
                        &if s.dir.is_empty() {
                            "/".to_string()
                        } else {
                            format!("/{}", s.dir)
                        },
                    ),
                ],
            );
            text.draw(
                p,
                &text.fit(&label, 13.0, list_w - 140.0),
                list_x + 18.0,
                header_y + 25.0,
                13.0,
                t.text_muted,
            );
        } else if self.view == ViewMode::List {
            // Details columns from the shared core geometry:
            // labels, separators, sort zones, and row cells all
            // read the same spans. Right-click chooses columns;
            // dragging a separator resizes.
            let spans = self.column_spans(list_x, right, rtl);
            for (i, span) in spans.iter().enumerate() {
                let label = Self::column_label(span.column);
                // Multi-key sort: every level shows its direction;
                // secondary levels carry their level number so the
                // tie-break order is visible, not hidden state.
                let level = span
                    .column
                    .sort_key()
                    .and_then(|key| self.sort_spec.levels.iter().position(|l| l.key == key));
                let s = match level {
                    Some(0) => format!(
                        "{label} {}",
                        if self.sort_spec.levels[0].ascending {
                            "↑"
                        } else {
                            "↓"
                        }
                    ),
                    Some(n) => format!(
                        "{label} {}{}",
                        if self.sort_spec.levels[n].ascending {
                            "↑"
                        } else {
                            "↓"
                        },
                        n + 1
                    ),
                    None => label,
                };
                let fitted = text.fit(&s, 13.0, (span.width - 16.0).max(8.0));
                let x = if span.column == crabby_core::detail_columns::DetailColumn::Name {
                    if rtl {
                        span.right() - 58.0 - text.width(&fitted, 13.0)
                    } else {
                        span.x + 58.0
                    }
                } else if rtl || span.column.right_aligned() {
                    span.right() - 12.0 - text.width(&fitted, 13.0)
                } else {
                    span.x + 8.0
                };
                // The primary sorted column reads in the accent,
                // like the active tab/sidebar row; secondary levels
                // read in plain text, unsorted columns muted.
                text.draw(
                    p,
                    &fitted,
                    x,
                    header_y + 25.0,
                    13.0,
                    match level {
                        Some(0) => t.accent,
                        Some(_) => t.text,
                        None => t.text_muted,
                    },
                );
                // Separator at the trailing edge (leading in
                // RTL); the last column's edge is the pill reserve.
                if i + 1 < spans.len() {
                    let edge = if rtl { span.x } else { span.right() };
                    let active = self
                        .column_drag
                        .map(|(c, _, _)| c == span.column)
                        .unwrap_or(false);
                    p.fill_rect(
                        Rect::new(edge - 0.5, header_y + 8.0, 1.0, HEADER_H - 16.0),
                        if active { t.accent } else { t.border },
                    );
                }
            }
        } else {
            let label = match self.view {
                ViewMode::Grid => i18n::t("view.grid_hint"),
                ViewMode::Columns => i18n::t("view.columns_hint"),
                ViewMode::Gallery => i18n::t("view.gallery_hint"),
                ViewMode::List => String::new(),
            };
            let lx = if rtl {
                right - 18.0 - text.width(&label, 13.0)
            } else {
                list_x + 18.0
            };
            text.draw(p, &label, lx, header_y + 25.0, 13.0, t.text_muted);
        }
        // Hidden-files toggle at header right (view switcher is in the
        // top bar: List / Grid / Columns / Gallery).
        let hidden_btn = if self.network_listing_active() || self.archive.session.is_some() {
            Rect::new(right - 116.0, header_y + 6.0, 104.0, 26.0)
        } else {
            hidden_rect(right, list_x)
        };
        let (hdr_label, hdr_on) = if self.archive.session.is_some() {
            (i18n::t("header.close"), false)
        } else if self.network_listing_active() {
            (i18n::t("header.disconnect"), false)
        } else {
            (i18n::t("header.hidden"), self.show_hidden)
        };
        for (r, label, on) in [(hidden_btn, hdr_label, hdr_on)] {
            p.rounded_rect(
                r,
                7.0,
                if on {
                    t.surface_selected
                } else {
                    t.surface_hover
                },
            );
            let tw = text.width(&label, 12.0);
            if self.archive.session.is_none() && !self.network_listing_active() {
                icons::glyph(
                    &mut p,
                    Rect::new(r.left() + 7.0, r.center().y - 7.0, 14.0, 14.0),
                    icons::Glyph::Eye,
                    if on { t.accent } else { t.text_muted },
                );
                text.draw(p, &label, r.left() + 24.0, r.center().y + 4.0, 12.0, t.text);
            } else {
                text.draw(
                    p,
                    &label,
                    r.left() + (r.width() - tw) / 2.0,
                    r.center().y + 4.0,
                    12.0,
                    t.text,
                );
            }
        }

        // Content
        let top = content_top();
        p.fill_rect(
            Rect::new(
                list_x,
                top,
                list_w,
                h - top - STATUS_H - self.terminal.height(),
            ),
            t.content,
        );
        let content_h = h - top - STATUS_H - self.terminal.height();
        if self.archive.session.is_some() {
            p.push_clip(Rect::new(list_x, top, list_w, content_h));
            self.draw_archive_listing(&mut p, text, right, top, content_h);
            p.pop_clip();
        } else if self.network_listing_active() {
            p.push_clip(Rect::new(list_x, top, list_w, content_h));
            self.draw_network_listing(&mut p, text, right, top, content_h);
            p.pop_clip();
        } else if self.dual {
            self.draw_dual(&mut p, text, w, h);
        } else {
            p.push_clip(Rect::new(list_x, top, list_w, content_h));
            match self.view {
                ViewMode::Grid => self.draw_grid(&mut p, text, right, top, content_h),
                ViewMode::Columns => self.draw_columns(&mut p, text, w, h),
                ViewMode::Gallery => self.draw_gallery(&mut p, text, w, h),
                ViewMode::List => self.draw_list(&mut p, text, right, top, content_h),
            }
            p.pop_clip();
        }
        self.draw_preview_pane(&mut p, text, w, h);
        self.draw_terminal(&mut p, text, w, h);
        self.draw_shelf(&mut p, text, w, h);

        // Status bar
        let sy = h - STATUS_H;
        p.fill_rect(Rect::new(0.0, sy, w, STATUS_H), t.surface);
        // Accent hairline over the status bar, matching the suite
        // apps' status bars (drawn, never a hit target).
        p.fill_rect(Rect::new(0.0, sy, w, 2.0), t.accent.with_alpha(190));
        let sel_count = self.selected_count();
        let sel_one = if sel_count == 1 {
            self.single_selected_entry()
        } else {
            None
        };
        let shown = |n: usize| i18n::tn("status.shown", n);
        let left = if let Some(err) = &self.filter_error {
            err.clone()
        } else if let Some(s) = &self.archive.session {
            if s.status.is_empty() {
                format!(
                    "{}    {}",
                    shown(s.rows.len()),
                    i18n::tn("status.selected", s.selected.len())
                )
            } else {
                format!(
                    "{}    {}    {}",
                    shown(s.rows.len()),
                    i18n::tn("status.selected", s.selected.len()),
                    s.status
                )
            }
        } else if let Some(s) = self.network_view() {
            if s.status.is_empty() {
                shown(s.entries.len())
            } else {
                format!("{}    {}", shown(s.entries.len()), s.status)
            }
        } else if sel_count == 0 {
            if tab.status.is_empty() {
                shown(tab.visible.len())
            } else {
                format!("{}    {}", shown(tab.visible.len()), tab.status)
            }
        } else if let Some(sel) = &sel_one {
            format!(
                "{}    {} · {}",
                shown(tab.visible.len()),
                sel.name,
                if sel.is_dir {
                    i18n::t("kind.folder")
                } else {
                    i18n::fmt_size(sel.size)
                }
            )
        } else {
            // Multi-selection: count plus total file size (folders
            // excluded, their sizes are not computed here). Scan
            // stops once every selected entry has been found.
            let mut found = 0usize;
            let mut total_size = 0u64;
            let mut file_count = 0usize;
            for e in &tab.entries {
                if found >= sel_count {
                    break;
                }
                if tab.selected.contains(&e.path) {
                    found += 1;
                    if !e.is_dir {
                        file_count += 1;
                        total_size = total_size.saturating_add(e.size);
                    }
                }
            }
            if file_count > 0 {
                format!(
                    "{}    {} \u{00b7} {}",
                    shown(tab.visible.len()),
                    i18n::tn("status.selected", sel_count),
                    i18n::fmt_size(total_size)
                )
            } else {
                format!(
                    "{}    {}",
                    shown(tab.visible.len()),
                    i18n::tn("status.selected", sel_count)
                )
            }
        };
        let left = if self.group_key != GroupKey::None
            && self.archive.session.is_none()
            && self.network.session.is_none()
        {
            let mut s = format!(
                "{left}    {}",
                i18n::tf(
                    "group.status",
                    &[
                        ("key", &i18n::group_key_label(self.group_key)),
                        ("count", &i18n::fmt_int(tab.group_count as i64)),
                    ],
                )
            );
            if tab.group_hidden > 0 {
                s.push_str(&format!(
                    " · {}",
                    i18n::tf(
                        "group.hidden",
                        &[("count", &i18n::fmt_int(tab.group_hidden as i64))],
                    )
                ));
            }
            s
        } else {
            left
        };
        let left_fit = text.fit(&left, 12.5, w * 0.62);
        let left_x = if rtl {
            w - 16.0 - text.width(&left_fit, 12.5)
        } else {
            16.0
        };
        text.draw(p, &left_fit, left_x, sy + 22.0, 12.5, t.text_muted);
        let right = if let Some(s) = &self.archive.session {
            format!("{} ({})", s.display, s.format)
        } else if let Some(s) = self.network_view() {
            format!("{} ({})", s.name, s.protocol.label())
        } else if self.index_status.is_empty() {
            tab.current.display().to_string()
        } else {
            format!("{}    {}", self.index_status, tab.current.display())
        };
        if self.a11y_surface.sticky_any() {
            // Latched/locked modifiers must be visible, not just
            // announced: pills take the right end of the bar.
            self.draw_sticky_indicator(p, text, w, sy, rtl);
        } else {
            let rw = text.width(&right, 12.5);
            text.draw(
                p,
                &right,
                if rtl { 16.0 } else { w - rw - 16.0 },
                sy + 22.0,
                12.5,
                t.text_muted,
            );
        }

        self.draw_focus_ring(&mut p, w, h);
        self.draw_overlays(&mut p, text, w, h);
        self.draw_file_tools(&mut p, text, w, h);
        self.draw_crumb_overflow(&mut p, text, w);
        self.draw_typeahead(&mut p, text, w, h);
        self.draw_candidates(&mut p, text, w, h);
        // Context menu on top
        if let Some(menu) = &self.menu {
            menu.render(&mut p, t, text);
        }
        self.draw_drag_ghost(&mut p, text);
    }

    fn draw_list(&self, p: &mut Painter, text: &TextRenderer, w: f32, top: f32, content_h: f32) {
        // `w` is the content right edge (preview pane may occupy the rest).
        let t = &self.theme;
        let tab = self.tab_ref();
        if let Some(state) = self.content_state(tab, true) {
            let rect = Rect::new(
                self.content_left(self.win_w),
                top,
                w - self.content_left(self.win_w),
                content_h,
            );
            self.draw_content_state(p, text, rect, &state);
            return;
        }
        let rtl = i18n::is_rtl();
        let list_x = self.content_left(self.win_w);
        let list_w = w - list_x;
        // Huge-folder virtualization: paint only intersecting rows
        // plus overscan. Grouped lists add header bands between
        // rows (core grouped geometry), so row tops come from
        // grouped_row_top and the scroll clamps against the
        // band-inclusive content height; ungrouped lists keep the
        // plain viewport window.
        let headers: &[GroupHeader] = if self.dual { &[] } else { &tab.group_headers };
        let scroll = if headers.is_empty() {
            Viewport::new(tab.visible.len(), 1, self.row_h(), content_h)
                .visible_window(tab.scroll)
                .scroll
        } else {
            let max_scroll = (grouped_content_height(
                tab.visible.len(),
                headers.len(),
                self.row_h(),
                GROUP_BAND_H,
            ) - content_h)
                .max(0.0);
            tab.scroll.clamp(0.0, max_scroll)
        };
        // Group header bands: label, count, total size, collapse
        // chevron. Clicking a band toggles collapse (entry_at /
        // grouped_hit share this geometry).
        let first_band = {
            let (mut lo, mut hi) = (0usize, headers.len());
            while lo < hi {
                let mid = (lo + hi) / 2;
                if top + grouped_header_top(mid, headers, self.row_h(), GROUP_BAND_H) + GROUP_BAND_H
                    < top + scroll
                {
                    lo = mid + 1;
                } else {
                    hi = mid;
                }
            }
            lo
        };
        for (hi, header) in headers.iter().enumerate().skip(first_band) {
            let y = top + grouped_header_top(hi, headers, self.row_h(), GROUP_BAND_H) - scroll;
            if y > top + content_h {
                break;
            }
            let band = Rect::new(list_x + 6.0, y + 2.0, list_w - 12.0, GROUP_BAND_H - 4.0);
            p.rounded_rect(band, 6.0, t.surface_hover);
            let mut label = format!(
                "{} {}  ({})",
                if header.collapsed { "▸" } else { "▾" },
                i18n::group_bucket_label(&header.id, &header.label),
                i18n::fmt_int(header.count as i64)
            );
            if header.total_size > 0 {
                label.push_str(&format!("  ·  {}", i18n::fmt_size(header.total_size)));
            }
            let lx = if rtl {
                w - 18.0 - text.width(&label, 12.5)
            } else {
                list_x + 16.0
            };
            text.draw(p, &label, lx, y + GROUP_BAND_H / 2.0 + 4.5, 12.5, t.text);
        }
        let start_vi = ((scroll / self.row_h()) as usize)
            .saturating_sub(headers.len() + 1)
            .min(tab.visible.len());
        for vi in start_vi..tab.visible.len() {
            let y = top + grouped_row_top(vi, headers, self.row_h(), GROUP_BAND_H) - scroll;
            if y > top + content_h {
                break;
            }
            if y + self.row_h() < top {
                continue;
            }
            let Some(entry) = self.visible_entry(vi) else {
                continue;
            };
            let row = Rect::new(list_x + 6.0, y + 2.0, list_w - 12.0, self.row_h() - 4.0);
            if self.drop_highlight_dest().as_ref() == Some(&entry.path) {
                p.rounded_rect(row, 6.0, t.accent.with_alpha(40));
                p.border(row, 6.0, 2.0, t.accent);
            } else if tab.selected.contains(&entry.path) {
                p.rounded_rect(row, 6.0, t.surface_selected);
            } else {
                self.draw_hover(
                    p,
                    row,
                    6.0,
                    format!("row:{}", entry.path.display()),
                    row.contains(self.hover),
                );
            }
            let icon_x = if rtl { w - 40.0 } else { list_x + 16.0 };
            self.draw_entry_icon(
                p,
                Rect::new(icon_x, y + (self.row_h() - 24.0) / 2.0, 24.0, 24.0),
                entry,
            );
            self.draw_custom_icon_badge(
                p,
                entry,
                icon_x + 22.0,
                y + (self.row_h() - 24.0) / 2.0 + 22.0,
            );
            let spans = self.column_spans(list_x, w, rtl);
            let name_span = spans[0];
            // Keep the name clear of the next column.
            let name_avail = (name_span.width - 64.0).max(40.0);
            let fitted_name = text.fit(&self.entry_display_name(entry), t.font_size, name_avail);
            if self.rename.as_ref().map(|(p, _)| p) == Some(&entry.path) {
                let field = &self.rename.as_ref().unwrap().1;
                let fx = if rtl { w - 48.0 - 340.0 } else { list_x + 48.0 };
                self.draw_field(p, text, Rect::new(fx, y + 3.0, 340.0, 30.0), field, true);
            } else {
                let nx = if rtl {
                    w - 52.0 - text.width(&fitted_name, t.font_size)
                } else {
                    list_x + 52.0
                };
                text.draw(
                    p,
                    &fitted_name,
                    nx,
                    y + self.row_h() / 2.0 + t.font_size * 0.36,
                    t.font_size,
                    t.text,
                );
            }
            {
                let name_w = text.width(&fitted_name, t.font_size);
                let marks_x = if rtl {
                    w - 58.0 - name_w - 60.0
                } else {
                    list_x + 58.0 + name_w
                };
                let used = self.draw_entry_marks(p, text, entry, marks_x, y + self.row_h() / 2.0);
                self.draw_git_badge(p, text, entry, marks_x + used + 4.0, y + self.row_h() / 2.0);
            }
            // Remaining details columns, each fitted to its span.
            for span in spans.iter().skip(1) {
                use crabby_core::detail_columns::DetailColumn as C;
                let value = match span.column {
                    C::Name => String::new(),
                    C::Type => i18n::kind_label(entry.kind),
                    C::Size => {
                        if entry.is_dir {
                            "—".into()
                        } else {
                            i18n::fmt_size(entry.size)
                        }
                    }
                    C::Modified => i18n::fmt_date(entry.modified_unix),
                    C::Extension => {
                        if entry.extension.is_empty() {
                            "—".into()
                        } else {
                            entry.extension.clone()
                        }
                    }
                    C::Rating => {
                        let rating = self
                            .library
                            .meta(&entry.path)
                            .map(|m| m.rating)
                            .unwrap_or(0);
                        if rating == 0 {
                            "—".into()
                        } else {
                            "★".repeat(rating as usize)
                        }
                    }
                    C::Tags => self
                        .library
                        .meta(&entry.path)
                        .map(|m| m.tags.join(", "))
                        .unwrap_or_default(),
                };
                if value.is_empty() {
                    continue;
                }
                let fitted = text.fit(&value, 13.0, (span.width - 16.0).max(8.0));
                let x = if rtl || span.column.right_aligned() {
                    span.right() - 12.0 - text.width(&fitted, 13.0)
                } else {
                    span.x + 8.0
                };
                text.draw(p, &fitted, x, y + 24.0, 13.0, t.text_muted);
            }
            p.fill_rect(
                Rect::new(list_x, y + self.row_h() - 1.0, list_w, 1.0),
                t.border.with_alpha(90),
            );
        }
    }

    fn draw_grid(&self, p: &mut Painter, text: &TextRenderer, w: f32, top: f32, content_h: f32) {
        let t = &self.theme;
        let tab = self.tab_ref();
        if let Some(state) = self.content_state(tab, true) {
            let rect = Rect::new(
                self.content_left(self.win_w),
                top,
                w - self.content_left(self.win_w),
                content_h,
            );
            self.draw_content_state(p, text, rect, &state);
            return;
        }
        let list_x = self.content_left(self.win_w);
        let cols = grid_cols(w - list_x);
        // Grouped grid: full-width header bands, each group starts
        // a fresh cell row (core grouped-grid geometry shared with
        // hit-testing/wheel/keyboard). Ungrouped keeps the plain
        // virtualized viewport window.
        let headers: &[GroupHeader] = if self.dual { &[] } else { &tab.group_headers };
        // Header tops in one O(groups) pass; per-band/per-cell
        // formula calls were O(groups) each (O(groups^2) a frame on
        // extension-grouped huge folders).
        let header_tops = grouped_grid_header_tops(
            tab.visible.len(),
            headers,
            cols,
            self.cell_h(),
            GROUP_BAND_H,
        );
        let (scroll, range) = if headers.is_empty() {
            // Grid content starts 10px below the top edge; fold that
            // into the viewport height so the window covers every
            // intersecting cell plus overscan, bounded at 100k items.
            let window = Viewport::new(
                tab.visible.len(),
                cols,
                self.cell_h(),
                (content_h - 10.0).max(0.0),
            )
            .visible_window(tab.scroll);
            (window.scroll, window.items)
        } else {
            let max_scroll = (10.0
                + grouped_grid_content_height(
                    tab.visible.len(),
                    headers,
                    cols,
                    self.cell_h(),
                    GROUP_BAND_H,
                )
                - content_h)
                .max(0.0);
            let scroll = tab.scroll.clamp(0.0, max_scroll);
            // First cell whose row intersects the viewport (cell
            // tops are monotonic in vi, so binary search).
            let mut lo = 0usize;
            let mut hi = tab.visible.len();
            while lo < hi {
                let mid = (lo + hi) / 2;
                let cell_top = grouped_grid_cell_top_with_tops(
                    mid,
                    headers,
                    &header_tops,
                    cols,
                    self.cell_h(),
                    GROUP_BAND_H,
                );
                if cell_top + self.cell_h() + 10.0 <= scroll {
                    lo = mid + 1;
                } else {
                    hi = mid;
                }
            }
            (scroll, lo..tab.visible.len())
        };
        // Only bands intersecting the viewport (tops are monotonic).
        let first_band =
            header_tops.partition_point(|&t| top + 10.0 + t + GROUP_BAND_H < top + scroll);
        for (hi, header) in headers.iter().enumerate().skip(first_band) {
            let y = top + 10.0 + header_tops[hi] - scroll;
            if y > top + content_h {
                break;
            }
            let band = Rect::new(list_x + 6.0, y + 2.0, w - list_x - 12.0, GROUP_BAND_H - 4.0);
            p.rounded_rect(band, 6.0, t.surface_hover);
            let mut label = format!(
                "{} {}  ({})",
                if header.collapsed { "▸" } else { "▾" },
                i18n::group_bucket_label(&header.id, &header.label),
                i18n::fmt_int(header.count as i64)
            );
            if header.total_size > 0 {
                label.push_str(&format!("  ·  {}", i18n::fmt_size(header.total_size)));
            }
            let lx = if i18n::is_rtl() {
                w - 18.0 - text.width(&label, 12.5)
            } else {
                list_x + 16.0
            };
            text.draw(p, &label, lx, y + GROUP_BAND_H / 2.0 + 4.5, 12.5, t.text);
        }
        for vi in range {
            {
                let col = grouped_grid_col(vi, headers, cols);
                let Some(entry) = self.visible_entry(vi) else {
                    continue;
                };
                let vis_col = if i18n::is_rtl() { cols - 1 - col } else { col };
                let x = list_x + 12.0 + vis_col as f32 * CELL_W;
                let y = top
                    + 10.0
                    + grouped_grid_cell_top_with_tops(
                        vi,
                        headers,
                        &header_tops,
                        cols,
                        self.cell_h(),
                        GROUP_BAND_H,
                    )
                    - scroll;
                if y > top + content_h {
                    break;
                }
                let cell = Rect::new(x, y, CELL_W - 10.0, self.cell_h() - 10.0);
                if self.drop_highlight_dest().as_ref() == Some(&entry.path) {
                    p.rounded_rect(cell, 10.0, t.accent.with_alpha(40));
                    p.border(cell, 10.0, 2.0, t.accent);
                } else if tab.selected.contains(&entry.path) {
                    p.rounded_rect(cell, 10.0, t.surface_selected);
                } else {
                    self.draw_hover(
                        p,
                        cell,
                        10.0,
                        format!("cell:{}", entry.path.display()),
                        cell.contains(self.hover),
                    );
                }
                // Real thumbnails in grid view (images; PDF first-page
                // thumbnails are not decoded here),
                // decoded on the same worker pool + cache as the
                // gallery filmstrip; only visible cells enqueue work
                // and undecodable files keep the negative cache entry
                // so they are not re-decoded every frame. Everything
                // else keeps the kind icon, centered in the same area
                // so rows do not jump as thumbnails land.
                let thumb_rect = views::grid_thumb_rect(cell, self.cell_h());
                let drew_thumb = {
                    self.with_thumb(entry, |img| {
                        let Some(img) = img else { return false };
                        p.rounded_rect(thumb_rect, 6.0, t.surface_hover);
                        let scale = (thumb_rect.width() / img.width as f32)
                            .min(thumb_rect.height() / img.height as f32)
                            .min(1.0);
                        let dw = img.width as f32 * scale;
                        let dh = img.height as f32 * scale;
                        Self::blit(
                            p,
                            img,
                            thumb_rect.center().x - dw / 2.0,
                            thumb_rect.top() + (thumb_rect.height() - dh) / 2.0,
                            dw,
                            dh,
                        );
                        p.border(thumb_rect, 6.0, 1.0, t.border);
                        true
                    })
                };
                if !drew_thumb {
                    let icon = thumb_rect.height().min(52.0);
                    self.draw_entry_icon(
                        p,
                        Rect::new(
                            cell.center().x - icon / 2.0,
                            thumb_rect.top() + (thumb_rect.height() - icon) / 2.0,
                            icon,
                            icon,
                        ),
                        entry,
                    );
                }
                self.draw_custom_icon_badge(
                    p,
                    entry,
                    thumb_rect.right() - 6.0,
                    thumb_rect.bottom() - 6.0,
                );
                let name_y = thumb_rect.bottom() + 16.0;
                if self.rename.as_ref().map(|(p, _)| p) == Some(&entry.path) {
                    let field = &self.rename.as_ref().unwrap().1;
                    self.draw_field(
                        p,
                        text,
                        Rect::new(x, thumb_rect.bottom() + 4.0, CELL_W - 10.0, 28.0),
                        field,
                        true,
                    );
                } else {
                    let name = text.fit(
                        &self.entry_display_name(entry),
                        t.font_size - 1.5,
                        CELL_W - 18.0,
                    );
                    let tw = text.width(&name, t.font_size - 1.5);
                    text.draw(p, &name, cell.center().x - tw / 2.0, name_y, 12.5, t.text);
                    if name_y + 12.0 <= cell.bottom() + 4.0 {
                        self.draw_entry_marks(
                            p,
                            text,
                            entry,
                            cell.center().x - 24.0,
                            name_y + 12.0,
                        );
                    }
                    self.draw_git_badge(p, text, entry, cell.right() - 22.0, y + 14.0);
                }
            }
        }
    }
}

fn hidden_rect(right: f32, list_x: f32) -> Rect {
    let header_y = TABS_H + TOOLBAR_H;
    if i18n::is_rtl() {
        Rect::new(list_x + 12.0, header_y + 6.0, 84.0, 26.0)
    } else {
        Rect::new(right - 96.0, header_y + 6.0, 84.0, 26.0)
    }
}

/// Icon for a menu/command id, shared by the entry, background,
/// and archive context menus.
/// Background-menu label for a per-algorithm checksum-create
/// item: names the manifest file and labels weak algorithms.
pub(crate) fn checksum_menu_label(alg: crabby_core::ChecksumAlg) -> String {
    let mut text = i18n::tf(
        "menu.checksum_create_alg",
        &[("name", alg.manifest_name()), ("algorithm", alg.label())],
    );
    if alg.is_weak() {
        text.push(' ');
        text.push_str(&i18n::t("checksum.weak_note"));
    }
    text
}

pub(crate) fn menu_icon_for(id: &str) -> Option<MenuIcon> {
    Some(match id {
        "open" | "arc-open" | "open-with" => MenuIcon::Open,
        "quick-look" => MenuIcon::QuickLook,
        "copy" => MenuIcon::Copy,
        "cut" => MenuIcon::Cut,
        "paste" | "paste-file" => MenuIcon::Paste,
        "copy-path" | "copy-name" | "copy-current-path" => MenuIcon::CopyPath,
        "rename" => MenuIcon::Rename,
        "batch-rename" => MenuIcon::BatchRename,
        "trash" => MenuIcon::Trash,
        "nearby" => MenuIcon::Share,
        "tags" => MenuIcon::Tag,
        "file-tools" => MenuIcon::Organize,
        "pin" => MenuIcon::Pin,
        "compare" => MenuIcon::Compare,
        "organize" => MenuIcon::Organize,
        "add-shelf" | "toggle-shelf" => MenuIcon::Shelf,
        "compress-zip" | "compress-targz" | "open-archive" => MenuIcon::Archive,
        "extract-here"
        | "extract-folder"
        | "arc-extract"
        | "arc-extract-folder"
        | "arc-extract-all"
        | "arc-extract-all-folder" => MenuIcon::Extract,
        "properties" => MenuIcon::Properties,
        "refresh" => MenuIcon::Refresh,
        "settings" => MenuIcon::Settings,
        "new-folder" => MenuIcon::NewFolder,
        "toggle-hidden" => MenuIcon::Eye,
        "view-list" => MenuIcon::List,
        "view-grid" => MenuIcon::Grid,
        "view-columns" => MenuIcon::Columns,
        "view-gallery" => MenuIcon::Gallery,
        "toggle-terminal" => MenuIcon::Terminal,
        "speed-test" => MenuIcon::Speed,
        "duplicates" => MenuIcon::Duplicates,
        "treemap" => MenuIcon::Treemap,
        "migration" => MenuIcon::Migration,
        "arc-up" => MenuIcon::Up,
        "arc-close" => MenuIcon::Close,
        "journal" => MenuIcon::List,
        _ => return None,
    })
}

// ---- input ---------------------------------------------------------------
impl App {
    fn entry_at(&self, x: f32, y: f32, w: f32, h: f32) -> Option<usize> {
        let top = content_top();
        if x < self.content_left(w)
            || x >= self.content_right(w)
            || y < top
            || y >= h - STATUS_H - self.terminal.height()
        {
            return None;
        }
        if self.view == ViewMode::Gallery && !self.dual {
            return self.gallery_tile_at(x, y, w, h);
        }
        let tab = self.tab_ref();
        let vi = if self.is_grid() && !self.dual && !tab.group_headers.is_empty() {
            // Grouped grid: bands + fresh row per group (core
            // grouped_grid_hit); a band hit is not a cell.
            let cols = grid_cols(self.content_right(w) - self.content_left(w));
            let raw_col = ((x - self.content_left(w) - 12.0) / CELL_W).floor();
            let col = if i18n::is_rtl() && raw_col >= 0.0 && (raw_col as usize) < cols {
                cols - 1 - raw_col as usize
            } else if raw_col >= 0.0 {
                raw_col as usize
            } else {
                return None;
            };
            if col >= cols {
                return None;
            }
            match grouped_grid_hit(
                y - top - 10.0 + tab.scroll,
                tab.visible.len(),
                &tab.group_headers,
                cols,
                self.cell_h(),
                GROUP_BAND_H,
            ) {
                GroupedHit::Row(first) => {
                    let vi = first + col;
                    // Reject spill past a group's last partial row.
                    if vi >= tab.visible.len()
                        || grouped_grid_col(vi, &tab.group_headers, cols) != col
                        || grouped_grid_cell_top(
                            vi,
                            tab.visible.len(),
                            &tab.group_headers,
                            cols,
                            self.cell_h(),
                            GROUP_BAND_H,
                        ) != grouped_grid_cell_top(
                            first,
                            tab.visible.len(),
                            &tab.group_headers,
                            cols,
                            self.cell_h(),
                            GROUP_BAND_H,
                        )
                    {
                        return None;
                    }
                    vi
                }
                _ => return None,
            }
        } else if self.is_grid() {
            let cols = grid_cols(self.content_right(w) - self.content_left(w));
            let raw_col = ((x - self.content_left(w) - 12.0) / CELL_W).floor();
            let col = if i18n::is_rtl() && raw_col >= 0.0 && (raw_col as usize) < cols {
                (cols - 1 - raw_col as usize) as f32
            } else {
                raw_col
            };
            let row = ((y - top - 10.0 + tab.scroll) / self.cell_h()).floor();
            if col < 0.0 || row < 0.0 || col as usize >= cols {
                return None;
            }
            row as usize * cols + col as usize
        } else if !self.dual && !tab.group_headers.is_empty() {
            // Grouped list: header bands occupy real height, so the
            // inverse mapping goes through core grouped_hit; a band
            // hit is not a row (collapse toggle handles it).
            match grouped_hit(
                y - top + tab.scroll,
                tab.visible.len(),
                &tab.group_headers,
                self.row_h(),
                GROUP_BAND_H,
            ) {
                GroupedHit::Row(vi) => vi,
                _ => return None,
            }
        } else {
            ((y - top + tab.scroll) / self.row_h()).floor() as usize
        };
        (vi < tab.visible.len()).then_some(vi)
    }

    /// Group header band under a content click, if any (list/grid,
    /// single pane). Returns the stable group id for collapse
    /// toggling; geometry matches draw via core grouped geometry.
    fn group_header_at(&self, x: f32, y: f32, w: f32, h: f32) -> Option<String> {
        if self.dual || !matches!(self.view, ViewMode::List | ViewMode::Grid) {
            return None;
        }
        let tab = self.tab_ref();
        if tab.group_headers.is_empty() || x < self.content_left(w) || x >= self.content_right(w) {
            return None;
        }
        let _ = h;
        let hit = if self.view == ViewMode::Grid {
            grouped_grid_hit(
                y - content_top() - 10.0 + tab.scroll,
                tab.visible.len(),
                &tab.group_headers,
                grid_cols(self.content_right(w) - self.content_left(w)),
                self.cell_h(),
                GROUP_BAND_H,
            )
        } else {
            grouped_hit(
                y - content_top() + tab.scroll,
                tab.visible.len(),
                &tab.group_headers,
                self.row_h(),
                GROUP_BAND_H,
            )
        };
        match hit {
            GroupedHit::Header(hi) => tab.group_headers.get(hi).map(|g| g.id.clone()),
            _ => None,
        }
    }

    fn select_click(&mut self, vi: usize, mods: Modifiers) {
        let Some(entry) = self.visible_entry(vi).cloned() else {
            return;
        };
        let tab = self.tab();
        if mods.shift {
            let anchor = tab.anchor.unwrap_or(vi);
            let (lo, hi) = (anchor.min(vi), anchor.max(vi));
            if !mods.primary() {
                tab.selected.clear();
            }
            let paths: Vec<PathBuf> = (lo..=hi)
                .filter_map(|i| tab.visible.get(i).and_then(|&ei| tab.entries.get(ei)))
                .map(|e| e.path.clone())
                .collect();
            tab.selected.extend(paths);
        } else if mods.primary() {
            if !tab.selected.remove(&entry.path) {
                tab.selected.insert(entry.path.clone());
            }
            tab.anchor = Some(vi);
        } else {
            tab.selected = HashSet::from([entry.path.clone()]);
            tab.anchor = Some(vi);
        }
    }

    fn open_menu(&mut self, x: f32, y: f32, w: f32, h: f32, text: &TextRenderer, on_entry: bool) {
        // Grouped entries with icons; ContextMenu normalizes stray
        // separators/headers and scrolls when taller than the window.
        let item = |id: &'static str, label: String, shortcut: &str| {
            let mut it = MenuItem::new(id, label).shortcut(shortcut);
            if let Some(icon) = menu_icon_for(id) {
                it = it.icon(icon);
            }
            if id == "trash" {
                it = it.danger();
            }
            MenuEntry::Item(it)
        };
        let header = MenuEntry::header;
        let entries = if on_entry {
            let mut v = vec![
                item("open", i18n::t("menu.open"), "Enter"),
                item("open-with", i18n::t("menu.open_with"), ""),
                item("quick-look", i18n::t("menu.quick_look"), "Space"),
                header(i18n::t("main.menu_clipboard")),
                item("copy", i18n::t("menu.copy"), "Ctrl+C"),
                item("cut", i18n::t("menu.cut"), "Ctrl+X"),
                item("copy-path", i18n::t("menu.copy_path"), "Ctrl+Shift+C"),
                item("copy-name", i18n::t("menu.copy_name"), ""),
                header(i18n::t("main.menu_organize")),
                item("rename", i18n::t("menu.rename"), "F2"),
                item("batch-rename", i18n::t("menu.batch_rename"), ""),
                item("tags", i18n::t("menu.tags"), ""),
                item("pin", i18n::t("main.menu_pin_sidebar"), ""),
                item("add-shelf", i18n::t("menu.add_shelf"), ""),
                header(i18n::t("main.menu_share_tools")),
                item("nearby", i18n::t("menu.nearby"), ""),
                item("compare", i18n::t("main.menu_compare"), ""),
                item("organize", i18n::t("main.menu_auto_organize"), ""),
                item("file-tools", i18n::t("tools.menu"), ""),
            ];
            // Archive actions: extract for a single archive file,
            // compress for any selection (same group).
            let selected = self.selected_entries();
            if selected.len() == 1
                && !selected[0].is_dir
                && archive_ui::is_archive_name(&selected[0].name)
            {
                v.push(item("open-archive", i18n::t("menu.open_archive"), ""));
                v.push(item("extract-here", i18n::t("menu.extract_here"), ""));
                v.push(MenuEntry::Item(
                    MenuItem::new(
                        "extract-folder",
                        i18n::tf(
                            "menu.extract_to",
                            &[("name", &archive_ui::archive_stem(&selected[0].name))],
                        ),
                    )
                    .icon(MenuIcon::Extract),
                ));
            }
            v.push(item("compress-zip", i18n::t("menu.compress_zip"), ""));
            v.push(item("compress-targz", i18n::t("menu.compress_targz"), ""));
            v.push(item("compress-7z", i18n::t("menu.compress_7z"), ""));
            v.push(MenuEntry::Separator);
            v.push(item("trash", i18n::t("menu.trash"), "Del"));
            v.push(MenuEntry::Separator);
            // Refresh/Settings live in the background menu, toolbar,
            // and top bar; omitting them here keeps the entry menu
            // inside a 760px window without scrolling.
            v.push(item("links", i18n::t("menu.links"), ""));
            v.push(item("properties", i18n::t("menu.properties"), "Alt+Enter"));
            v
        } else {
            let checked = |id: &'static str, label: String, on: bool| {
                let mut it = MenuItem::new(id, label).checked(on);
                if let Some(icon) = menu_icon_for(id) {
                    it = it.icon(icon);
                }
                MenuEntry::Item(it)
            };
            vec![
                header(i18n::t("main.menu_create")),
                item("new-folder", i18n::t("menu.new_folder"), "Ctrl+Shift+N"),
                item("paste", i18n::t("menu.paste"), "Ctrl+V"),
                item("paste-file", i18n::t("menu.paste_file"), "Ctrl+Alt+V"),
                header(i18n::t("main.menu_tools")),
                item("speed-test", i18n::t("main.menu_speed"), ""),
                item("duplicates", i18n::t("menu.duplicates"), ""),
                item("treemap", i18n::t("menu.treemap"), ""),
                item("name-audit", i18n::t("menu.name_audit"), ""),
                item("checksum-create", i18n::t("menu.checksum_create"), ""),
                item(
                    "checksum-create-sha512",
                    checksum_menu_label(crabby_core::ChecksumAlg::Sha512),
                    "",
                ),
                item(
                    "checksum-create-sha384",
                    checksum_menu_label(crabby_core::ChecksumAlg::Sha384),
                    "",
                ),
                item(
                    "checksum-create-blake2b512",
                    checksum_menu_label(crabby_core::ChecksumAlg::Blake2b512),
                    "",
                ),
                item(
                    "checksum-create-blake2s256",
                    checksum_menu_label(crabby_core::ChecksumAlg::Blake2s256),
                    "",
                ),
                item(
                    "checksum-create-sha224",
                    checksum_menu_label(crabby_core::ChecksumAlg::Sha224),
                    "",
                ),
                item(
                    "checksum-create-sha1",
                    checksum_menu_label(crabby_core::ChecksumAlg::Sha1),
                    "",
                ),
                item(
                    "checksum-create-md5",
                    checksum_menu_label(crabby_core::ChecksumAlg::Md5),
                    "",
                ),
                item(
                    "checksum-create-crc32",
                    checksum_menu_label(crabby_core::ChecksumAlg::Crc32),
                    "",
                ),
                item("checksum-verify", i18n::t("menu.checksum_verify"), ""),
                item("compare", i18n::t("main.menu_compare"), ""),
                item("organize", i18n::t("main.menu_auto_organize_this"), ""),
                item("storage", i18n::t("menu.storage"), ""),
                item("links", i18n::t("menu.links"), ""),
                item("journal", i18n::t("menu.journal"), ""),
                item("pin", i18n::t("main.menu_pin_this"), ""),
                item("toggle-shelf", i18n::t("menu.shelf"), "Ctrl+Shift+D"),
                item("nearby", i18n::t("menu.nearby"), ""),
                item("migration", i18n::t("main.menu_migration"), ""),
                header(i18n::t("main.menu_view")),
                checked(
                    "toggle-hidden",
                    i18n::t("menu.show_hidden"),
                    self.show_hidden,
                ),
                checked(
                    "view-list",
                    i18n::t("menu.list_view"),
                    self.view == ViewMode::List,
                ),
                checked(
                    "view-grid",
                    i18n::t("menu.grid_view"),
                    self.view == ViewMode::Grid,
                ),
                checked(
                    "view-columns",
                    i18n::t("menu.column_view"),
                    self.view == ViewMode::Columns,
                ),
                checked(
                    "view-gallery",
                    i18n::t("menu.gallery_view"),
                    self.view == ViewMode::Gallery,
                ),
                header(i18n::t("group.by")),
                checked(
                    "group-none",
                    i18n::t("group.none"),
                    self.group_key == GroupKey::None,
                ),
                checked(
                    "group-name",
                    i18n::t("group.name"),
                    self.group_key == GroupKey::Name,
                ),
                checked(
                    "group-type",
                    i18n::t("group.type"),
                    self.group_key == GroupKey::Type,
                ),
                checked(
                    "group-size",
                    i18n::t("group.size"),
                    self.group_key == GroupKey::Size,
                ),
                checked(
                    "group-modified",
                    i18n::t("group.modified"),
                    self.group_key == GroupKey::Modified,
                ),
                checked(
                    "group-extension",
                    i18n::t("group.extension"),
                    self.group_key == GroupKey::Extension,
                ),
                item("group-collapse-all", i18n::t("group.collapse_all"), ""),
                item("group-expand-all", i18n::t("group.expand_all"), ""),
                item("toggle-terminal", i18n::t("menu.terminal"), "Ctrl+`"),
                MenuEntry::Separator,
                item("refresh", i18n::t("menu.refresh"), "F5"),
                item("copy-current-path", i18n::t("menu.copy_current_path"), ""),
                item("settings", i18n::t("menu.settings"), "Ctrl+,"),
            ]
        };
        let mut menu = ContextMenu::new(entries);
        menu.set_reduced_motion(self.settings.reduce_motion);
        menu.open_at(
            Point::new(x, y),
            Rect::new(0.0, 0.0, w, h),
            text,
            self.theme.font_size,
        );
        self.menu = Some(menu);
    }

    fn menu_action(&mut self, id: &str, window: &mut dyn Window) {
        match id {
            "open" => self.open_selected(),
            "open-with" => self.open_with_selected(),
            "copy" => self.set_clipboard_files(window, false),
            "cut" => self.set_clipboard_files(window, true),
            "copy-path" => {
                let paths: Vec<String> = self
                    .selected_entries()
                    .iter()
                    .map(|e| e.path.display().to_string())
                    .collect();
                window.set_primary_text(paths.join("\n"));
                window.set_clipboard_text(paths.join("\n"));
                self.tab().status = i18n::t("status.path_copied");
            }
            "copy-name" => {
                let names: Vec<String> = self
                    .selected_entries()
                    .iter()
                    .map(|e| e.name.clone())
                    .collect();
                window.set_primary_text(names.join("\n"));
                window.set_clipboard_text(names.join("\n"));
                self.tab().status = i18n::t("status.name_copied");
            }
            "copy-current-path" => {
                window.set_primary_text(self.tab_ref().current.display().to_string());
                window.set_clipboard_text(self.tab_ref().current.display().to_string());
                self.tab().status = i18n::t("main.current_path_copied");
            }
            "rename" => {
                if let Some(e) = self.selected_entries().into_iter().next() {
                    self.start_rename(e.path);
                }
            }
            "trash" => self.trash_selected(),
            "settings" => self.open_settings(0),
            "properties" => self.show_properties(),
            "refresh" => {
                self.reload();
                self.tab().status = i18n::t("status.refreshed");
            }
            "new-folder" => self.new_folder(),
            "paste" => window.request_clipboard_files(),
            "tags" => self.open_tag_dialog(),
            "file-tools" => self.open_file_tools(),
            "pin" => self.toggle_pin_selected(),
            "compare" => self.open_compare(),
            "organize" => self.open_organize(),
            "storage" => self.open_storage(),
            "links" => self.open_links(),
            "journal" => self.open_journal(),
            "migration" => self.open_wizard(),
            "add-shelf" => self.add_selected_to_shelf(),
            "toggle-shelf" => self.toggle_shelf(),
            "paste-file" => self.paste_as_file(window),
            "toggle-hidden" => {
                self.toggle_show_hidden();
            }
            id if id.starts_with("col-") => {
                self.columns_menu_action(id);
            }
            "view-list" => self.set_view(ViewMode::List),
            "view-grid" => self.set_view(ViewMode::Grid),
            "view-columns" => self.set_view(ViewMode::Columns),
            "view-gallery" => self.set_view(ViewMode::Gallery),
            "group-none" => self.set_group_key(GroupKey::None),
            "group-name" => self.set_group_key(GroupKey::Name),
            "group-type" => self.set_group_key(GroupKey::Type),
            "group-size" => self.set_group_key(GroupKey::Size),
            "group-modified" => self.set_group_key(GroupKey::Modified),
            "group-extension" => self.set_group_key(GroupKey::Extension),
            "group-collapse-all" => {
                let groups: Vec<crabby_core::EntryGroup> = self
                    .tab_ref()
                    .group_headers
                    .iter()
                    .map(|h| crabby_core::EntryGroup {
                        id: h.id.clone(),
                        label: h.label.clone(),
                        indices: Vec::new(),
                        total_size: h.total_size,
                        folder_count: h.folder_count,
                    })
                    .collect();
                self.collapsed_groups.collapse_all(&groups);
                self.note_folder_view_changed();
                self.refilter();
            }
            "group-expand-all" => {
                self.collapsed_groups.expand_all();
                self.note_folder_view_changed();
                self.refilter();
            }
            "toggle-terminal" => self.toggle_terminal(),
            "compress-zip" => self.compress_selected(archive_ui::CompressFormat::Zip),
            "compress-targz" => self.compress_selected(archive_ui::CompressFormat::TarGz),
            "compress-7z" => self.compress_selected(archive_ui::CompressFormat::SevenZip),
            "open-archive" => {
                if let Some(e) = self.selected_entries().into_iter().next() {
                    self.try_open_archive(&e.path.clone());
                }
            }
            "extract-here" | "extract-folder" => {
                if let Some(e) = self.selected_entries().into_iter().next() {
                    self.extract_archive_file(&e.path.clone(), id == "extract-folder");
                }
            }
            "arc-open" => {
                let idx = self.archive.session.as_ref().and_then(|s| {
                    s.anchor
                        .or_else(|| s.rows.iter().position(|r| s.selected.contains(&r.full)))
                });
                if let Some(idx) = idx {
                    self.archive_key(Key::Enter, Modifiers::NONE);
                    let _ = idx;
                }
            }
            "arc-extract" => self.archive_extract(false, false),
            "arc-extract-folder" => self.archive_extract(false, true),
            "arc-extract-all" => self.archive_extract(true, false),
            "arc-extract-all-folder" => self.archive_extract(true, true),
            "arc-search" => self.archive_search_start(),
            "arc-search-clear" => self.archive_search_clear(),
            "arc-go-parent" => {
                let idx = self.archive.session.as_ref().and_then(|s| {
                    s.anchor
                        .or_else(|| s.rows.iter().position(|r| s.selected.contains(&r.full)))
                });
                if let Some(idx) = idx {
                    self.archive_go_parent(idx);
                }
            }
            "arc-up" => {
                self.archive_key(Key::Backspace, Modifiers::NONE);
            }
            "arc-close" => self.archive_close(),
            "quick-look"
            | "batch-rename"
            | "nearby"
            | "duplicates"
            | "treemap"
            | "name-audit"
            | "checksum-create"
            | "checksum-create-sha512"
            | "checksum-create-sha384"
            | "checksum-create-blake2b512"
            | "checksum-create-blake2s256"
            | "checksum-create-sha224"
            | "checksum-create-sha1"
            | "checksum-create-md5"
            | "checksum-create-crc32"
            | "checksum-verify"
            | "speed-test" => self.run_command(id, window),
            _ => {}
        }
    }

    fn field_click(field: &mut TextField, rect: Rect, x: f32, text: &TextRenderer) {
        // Place cursor at nearest character boundary.
        let rel = x - rect.left() - 12.0;
        let mut best = 0usize;
        let mut best_dist = f32::MAX;
        for (i, _) in field
            .text()
            .char_indices()
            .chain([(field.text().len(), ' ')])
        {
            let d = (text.width(&field.text()[..i], 14.0) - rel).abs();
            if d < best_dist {
                best_dist = d;
                best = i;
            }
        }
        field.set_cursor(best, false);
    }

    fn on_mouse_down(
        &mut self,
        x: i32,
        y: i32,
        button: MouseButton,
        mods: Modifiers,
        w: f32,
        h: f32,
        text: &TextRenderer,
        window: &mut dyn Window,
    ) {
        let (x, y) = (x as f32, y as f32);
        let p = Point::new(x, y);
        // The archive password prompt is modal for every
        // button: right/middle clicks must not open menus or
        // paste under it (left clicks route via overlay_click).
        if (self.archive.prompt.is_some() || self.archive.job.is_some())
            && button != MouseButton::Left
        {
            return;
        }
        if button == MouseButton::Middle {
            // X11/Wayland convention: middle-click pastes the primary
            // selection.
            window.request_primary_text();
            return;
        }
        if button == MouseButton::Left {
            // IME candidate popup: click commits that candidate.
            if let Some((rect, row_h)) = self.candidate_popup(text, w, h) {
                if rect.contains(p) {
                    let row = ((y - rect.top() - 4.0) / row_h).floor() as usize;
                    if let Some((_, item, _)) = self
                        .candidates
                        .as_ref()
                        .and_then(|c| c.page().get(row).copied())
                    {
                        let item = item.to_string();
                        self.composition = None;
                        self.candidates = None;
                        self.on_text(&item);
                    }
                    return;
                }
            }
        }
        if button == MouseButton::Left && self.archive_job_click(x, y, w, h) {
            return;
        }
        if button == MouseButton::Left && self.file_tools_click(x, y, w, h) {
            return;
        }
        if button == MouseButton::Left && self.crumb_overflow_click(x, y, w) {
            return;
        }
        if button == MouseButton::Left && self.overlay_click(x, y, w, h, window) {
            return;
        }
        if let Some(menu) = &mut self.menu {
            match menu.mouse_click(p) {
                MenuOutcome::Activated(id) => {
                    self.menu = None;
                    self.menu_action(id, window);
                }
                MenuOutcome::Dismissed => self.menu = None,
                MenuOutcome::None => {}
            }
            return;
        }
        // Terminal pane claims its clicks (focus / close / restart).
        if button == MouseButton::Left && self.terminal_click(x, y, w, h) {
            return;
        }
        if self.shelf_click(x, y, button, w, h) {
            return;
        }
        if y < TABS_H {
            if button == MouseButton::Left {
                // Pure hit test, "+" before the top-button
                // cluster (see tab_bar_hit).
                match tab_bar_hit(self.tabs.tabs().len(), w, i18n::is_rtl(), p) {
                    Some(TabBarHit::NewTab) => {
                        self.kb_focus = Some(FocusTarget::NewTab);
                        self.new_tab();
                    }
                    Some(TabBarHit::TopButton(id)) => {
                        self.kb_focus = Some(FocusTarget::TopButton(id));
                        match id {
                            "theme" => self.toggle_theme(),
                            "settings" => self.open_settings(0),
                            "preview" => self.toggle_preview(),
                            "dual" => self.toggle_dual(),
                            "terminal" => self.toggle_terminal(),
                            "view-list" => self.set_view(ViewMode::List),
                            "view-grid" => self.set_view(ViewMode::Grid),
                            "view-columns" => self.set_view(ViewMode::Columns),
                            "view-gallery" => self.set_view(ViewMode::Gallery),
                            _ => {}
                        }
                    }
                    Some(TabBarHit::TabClose(i)) => {
                        if let Some(id) = self.tabs.tabs().get(i).map(|t| t.id) {
                            self.close_tab(id);
                        }
                    }
                    Some(TabBarHit::Tab(i)) => {
                        if let Some(id) = self.tabs.tabs().get(i).map(|t| t.id) {
                            self.kb_focus = Some(FocusTarget::Tab(id));
                            self.activate_tab(id);
                        }
                    }
                    None => {}
                }
            }
            return;
        }
        // Toolbar
        if y < TABS_H + TOOLBAR_H {
            if button == MouseButton::Left {
                for i in 0..4 {
                    if nav_rect(i, w).contains(p) {
                        self.kb_focus = Some(FocusTarget::Nav(i));
                        match i {
                            0 => self.go_history(-1),
                            1 => self.go_history(1),
                            2 => {
                                if let Some(parent) =
                                    self.tab_ref().current.parent().map(|p| p.to_path_buf())
                                {
                                    self.navigate(parent);
                                }
                            }
                            _ => self.reload(),
                        }
                        return;
                    }
                }
                if address_rect(w).contains(p) {
                    if self.focus != Focus::Address {
                        for (r, path, label) in self.breadcrumb_rects(text, w) {
                            if r.contains(p) {
                                if label == "…" {
                                    let items = self.breadcrumb_elided(text, w);
                                    self.crumb_overflow = Some(CrumbOverflow::new(items, r));
                                } else {
                                    self.crumb_overflow = None;
                                    self.navigate(path);
                                }
                                return;
                            }
                        }
                    }
                    self.kb_focus = Some(FocusTarget::Address);
                    self.focus = Focus::Address;
                    self.sync_address();
                    Self::field_click(&mut self.address, address_rect(w), x, text);
                    return;
                }
                if search_rect(w).contains(p) {
                    self.kb_focus = Some(FocusTarget::Search);
                    self.focus = Focus::Search;
                    Self::field_click(&mut self.search, search_rect(w), x, text);
                    return;
                }
            }
            return;
        }
        // Sidebar
        if x >= sidebar_x(w) && x < sidebar_x(w) + SIDEBAR_W {
            if button == MouseButton::Left && self.pinned_sidebar_click(x, y, h) {
                return;
            }
            if button == MouseButton::Left && self.network_sidebar_click(x, y, h) {
                return;
            }
            if button == MouseButton::Left && self.collections_sidebar_click(x, y, h) {
                return;
            }
            if button == MouseButton::Left && self.tags_sidebar_click(x, y, h) {
                return;
            }
            if button == MouseButton::Left {
                let idx = ((y - TABS_H - TOOLBAR_H - 48.0) / 42.0).floor();
                if idx >= 0.0 {
                    if let Some(place) = self.places.get(idx as usize) {
                        self.kb_focus = Some(FocusTarget::Place(idx as usize));
                        let path = place.path.clone();
                        self.navigate(path);
                    }
                }
            }
            return;
        }
        // Header: sort + toggles + choose/resize columns
        if y < content_top() {
            let right = self.content_right(w);
            let list_x = self.content_left(w);
            let local_list = self.view == ViewMode::List
                && self.archive.session.is_none()
                && self.network.session.is_none();
            if button == MouseButton::Right && local_list && x >= list_x && x < right {
                self.open_columns_menu(x, y, w, h, text);
                return;
            }
            if button == MouseButton::Left {
                let hidden_btn = if self.network.session.is_some() || self.archive.session.is_some()
                {
                    Rect::new(right - 116.0, TABS_H + TOOLBAR_H + 6.0, 104.0, 26.0)
                } else {
                    hidden_rect(right, list_x)
                };
                if hidden_btn.contains(p) && self.archive.session.is_some() {
                    self.archive_close();
                    return;
                }
                if hidden_btn.contains(p) && self.network.session.is_some() {
                    self.network_disconnect();
                    return;
                }
                if hidden_btn.contains(p) {
                    self.kb_focus = Some(FocusTarget::ToggleHidden);
                    self.toggle_show_hidden();
                    return;
                }
                if local_list {
                    let rtl = i18n::is_rtl();
                    // Separator drag wins over sort.
                    if let Some(column) = self.detail_columns.separator_at(
                        x,
                        list_x,
                        right,
                        explorer_depth::COLUMN_PILL_RESERVE,
                        rtl,
                        4.0,
                    ) {
                        let width = self.detail_columns.width(column).unwrap_or(100);
                        // Name flexes, so its stored width is only a
                        // minimum: seed the drag from the live span
                        // so the separator tracks the pointer.
                        let width = if column == crabby_core::detail_columns::DetailColumn::Name {
                            self.column_spans(list_x, right, rtl)[0].width.round() as u16
                        } else {
                            width
                        };
                        self.column_drag = Some((column, x, width));
                        return;
                    }
                    if let Some(column) = self.detail_columns.column_at(
                        x,
                        list_x,
                        right,
                        explorer_depth::COLUMN_PILL_RESERVE,
                        rtl,
                    ) {
                        if let Some(key) = column.sort_key() {
                            self.kb_focus = Some(FocusTarget::Sort(key));
                            self.click_sort_column(key);
                        }
                    }
                }
            }
            return;
        }
        // Content
        self.focus = Focus::None;
        self.terminal.focused = false;
        if self.archive.session.is_some()
            && matches!(button, MouseButton::Left | MouseButton::Right)
            && self.archive_click(x, y, button, mods, w, h, text)
        {
            return;
        }
        if button == MouseButton::Left && self.network.session.is_some() {
            self.network_click(x, y, w, h);
            return;
        }
        if button == MouseButton::Left && self.dual {
            let (a, _) = self.pane_rects(w, h);
            if (x - a.right()).abs() <= 5.0 && y >= content_top() - HEADER_H {
                self.dual_dragging = true;
                return;
            }
        }
        if self.column_click(x, y, button, mods, w, h, text) {
            return;
        }
        if self.gallery_click(x, y, button, w, h) {
            return;
        }
        if self.dual_click(x, y, button, mods, w, h, text) {
            return;
        }
        match button {
            MouseButton::Right => {
                if let Some(vi) = self.entry_at(x, y, w, h) {
                    let already = self
                        .visible_entry(vi)
                        .map(|e| self.tab_ref().selected.contains(&e.path))
                        .unwrap_or(false);
                    if !already {
                        self.select_click(vi, Modifiers::NONE);
                    }
                    self.open_menu(x, y, w, h, text, true);
                } else {
                    self.open_menu(x, y, w, h, text, false);
                }
            }
            MouseButton::Left => {
                if let Some(id) = self.group_header_at(x, y, w, h) {
                    self.toggle_group_collapsed(&id);
                } else if let Some(vi) = self.entry_at(x, y, w, h) {
                    self.kb_focus = Some(FocusTarget::Row(vi));
                    let entry = self.visible_entry(vi).cloned();
                    self.select_click(vi, mods);
                    self.drag = Some(DragState::new(
                        self.selected_entries()
                            .iter()
                            .map(|e| e.path.clone())
                            .collect(),
                        Point::new(x, y),
                        false,
                    ));
                    if let Some(entry) = entry {
                        let now = Instant::now();
                        let double = register_click(&mut self.last_click, entry.path.clone(), now);
                        if (double || self.settings.single_click) && !mods.primary() && !mods.shift
                        {
                            self.open_entry(&entry);
                        }
                    }
                } else if !mods.primary() && !mods.shift {
                    self.kb_focus = None;
                    self.tab().selected.clear();
                    self.tab().anchor = None;
                }
            }
            _ => {}
        }
    }

    fn activate_tab(&mut self, id: u64) {
        self.remember_current_folder_view();
        self.active_pane = 0;
        if self.tabs.activate(id) {
            self.menu = None;
            self.rename = None;
            self.focus = Focus::None;
            self.search.set_text("");
            let here = self.tab_ref().current.clone();
            self.switch_folder_view(&here);
            self.reload();
            self.sync_address();
        }
    }
    fn new_tab(&mut self) {
        self.remember_current_folder_view();
        let current = self.tab_ref().current.clone();
        let id = self.tabs.open(&i18n::t("main.tab"));
        self.states.insert(id, TabState::new(current));
        self.search.set_text("");
        self.reload();
        self.sync_address();
        self.focus = Focus::None;
    }
    /// Open `path` in a fresh tab (locked-tab navigation).
    fn new_tab_at(&mut self, path: PathBuf) {
        if self.tabs.tabs().len() >= MAX_TABS {
            self.tab().status = "Tab limit reached — close a tab first".to_string();
            return;
        }
        self.remember_current_folder_view();
        // Same session cleanup as navigate(): leaving the
        // locked folder's context abandons its network/archive
        // sessions and drag state.
        self.network.session = None;
        self.network.confirm_delete = None;
        if let Some(dlg) = &mut self.network.job {
            dlg.abandoned = true;
        }
        self.archive.session = None;
        self.tag_filter = None;
        self.drag = None;
        let title = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| path.display().to_string());
        let id = self.tabs.open(title);
        self.states.insert(id, TabState::new(path.clone()));
        self.apply_folder_view(&path);
        self.search.set_text("");
        self.reload();
        self.sync_address();
        self.focus = Focus::None;
        let here = path.display().to_string();
        self.announce(here.clone(), false);
        self.address_history.push(here);
        let _ = self.address_history.save_to(&self.address_history_path);
    }
    fn close_tab(&mut self, id: u64) {
        if self.tabs.is_locked(id) {
            self.tab().status = "Tab is locked — unlock it to close it".to_string();
            return;
        }
        if self.tabs.tabs().len() <= 1 {
            return;
        }
        // Remember the tab (folder, history, pin, title) so
        // Ctrl+Shift+T and the next session can reopen it.
        if let Some(state) = self.states.get(&id) {
            let tab = self.tabs.tabs().iter().find(|t| t.id == id);
            let mut closed = crabby_core::TabState::new(state.current.clone());
            closed.history = state.history.clone();
            closed.hist_idx = state.hist_idx;
            closed.pinned = tab.map(|t| t.pinned).unwrap_or(false);
            closed.locked = tab.map(|t| t.locked).unwrap_or(false);
            closed.title = tab.map(|t| t.title.clone());
            closed.view_state.scroll_px = scroll_px_of(state.scroll);
            let mut selected: Vec<PathBuf> = state.selected.iter().cloned().collect();
            selected.sort();
            closed.view_state.selected = selected;
            closed.normalize();
            self.closed_tabs.push(closed);
            if self.closed_tabs.len() > crabby_core::SESSION_CLOSED_CAP {
                let drop = self.closed_tabs.len() - crabby_core::SESSION_CLOSED_CAP;
                self.closed_tabs.drain(..drop);
            }
        }
        self.tabs.close(id);
        self.states.remove(&id);
        self.search.set_text("");
        let here = self.tab_ref().current.clone();
        self.switch_folder_view(&here);
        self.reload();
        self.sync_address();
    }

    fn move_selection(&mut self, delta: isize, extend: bool, w: f32) {
        let tab = self.tab_ref();
        if tab.visible.is_empty() {
            return;
        }
        let step = if self.is_grid() {
            delta * grid_cols(self.content_right(w) - self.content_left(w)) as isize
        } else {
            delta
        };
        let cur = tab
            .anchor
            .or_else(|| {
                tab.visible.iter().position(|&i| {
                    tab.entries
                        .get(i)
                        .map(|e| tab.selected.contains(&e.path))
                        .unwrap_or(false)
                })
            })
            .unwrap_or(0) as isize;
        let next = (cur + step).clamp(0, tab.visible.len() as isize - 1) as usize;
        if extend {
            self.select_click(
                next,
                Modifiers {
                    shift: true,
                    ..Default::default()
                },
            );
        } else {
            self.select_click(next, Modifiers::NONE);
        }
        self.sync_kb_focus_row(next);
        // keep visible
        let (row_h, top) = if self.is_grid() {
            (self.cell_h(), content_top())
        } else {
            (self.row_h(), content_top())
        };
        let _ = top;
        let row = if self.is_grid() {
            next / grid_cols(self.content_right(w) - self.content_left(w))
        } else {
            next
        };
        let y = row as f32 * row_h;
        let tab = self.tab();
        if y < tab.scroll {
            tab.scroll = y;
        }
        self.ensure_view_selection_visible(w, 760.0);
    }

    /// Home/End: select first/last row, syncing focus ring + scroll.
    fn jump_selection(&mut self, vi: usize, extend: bool, w: f32, h: f32) {
        if self.tab_ref().visible.is_empty() {
            return;
        }
        let vi = vi.min(self.tab_ref().visible.len() - 1);
        self.select_click(
            vi,
            if extend {
                Modifiers {
                    shift: true,
                    ..Default::default()
                }
            } else {
                Modifiers::NONE
            },
        );
        self.sync_kb_focus_row(vi);
        self.scroll_row_into_view(vi, w, h);
    }

    fn on_key(
        &mut self,
        key: Key,
        mods: Modifiers,
        w: f32,
        h: f32,
        window: &mut dyn Window,
    ) -> bool {
        // returns true to quit
        if key == Key::Escape && (self.composition.is_some() || self.candidates.is_some()) {
            // Escape cancels the IME composition, not the dialog.
            self.composition = None;
            self.candidates = None;
            return false;
        }
        if let Some(quit) = self.overlay_key(key, mods, window) {
            return quit;
        }
        if let Some(menu) = &mut self.menu {
            let mk = match key {
                Key::Up => Some(MenuKey::Up),
                Key::Down => Some(MenuKey::Down),
                Key::Home => Some(MenuKey::Home),
                Key::End => Some(MenuKey::End),
                Key::PageUp => Some(MenuKey::PageUp),
                Key::PageDown => Some(MenuKey::PageDown),
                Key::Enter => Some(MenuKey::Enter),
                Key::Space => Some(MenuKey::Space),
                Key::Escape => Some(MenuKey::Escape),
                // Tab moves through the menu instead of falling
                // through to focus traversal behind it.
                Key::Tab if mods.shift => Some(MenuKey::Up),
                Key::Tab => Some(MenuKey::Down),
                _ => None,
            };
            if let Some(mk) = mk {
                match menu.handle_key(mk) {
                    MenuOutcome::Activated(id) => {
                        self.menu = None;
                        self.menu_action(id, window);
                    }
                    MenuOutcome::Dismissed => self.menu = None,
                    MenuOutcome::None => {}
                }
                return false;
            }
            self.menu = None;
            return false;
        }
        // Explorer navigation keys: Alt+Up parent folder,
        // Alt+Left/Right back/forward through tab history.
        if mods.alt && !mods.primary() && self.focus == Focus::None && !self.terminal.focused {
            match key {
                Key::Up => {
                    if let Some(parent) = self.tab_ref().current.parent().map(|p| p.to_path_buf()) {
                        self.navigate(parent);
                    }
                    return false;
                }
                Key::Left => {
                    self.go_history(-1);
                    return false;
                }
                Key::Right => {
                    self.go_history(1);
                    return false;
                }
                _ => {}
            }
        }
        if mods.alt && key == Key::Enter {
            self.show_properties();
            return false;
        }
        // Terminal pane owns the keyboard while focused (Ctrl+` exits).
        if self.terminal.open && self.terminal.focused {
            if mods.primary() && matches!(key, Key::Char('`') | Key::Char('~')) {
                self.toggle_terminal();
                return false;
            }
            if self.terminal.send_key(key, mods) {
                return false;
            }
            if matches!(key, Key::Char(_) | Key::Space) {
                return false; // printable text arrives via on_text
            }
        }
        // Tab in the address field completes the path
        // (Shift+Tab walks candidates in reverse once a
        // cycle is running; otherwise it still traverses
        // focus backwards for keyboard users).
        if key == Key::Tab && !mods.primary() && self.focus == Focus::Address {
            if !mods.shift || self.completion_cycle.is_some() {
                self.complete_address(mods.shift);
                return false;
            }
        }
        // Keyboard focus traversal across tabs/toolbar/sidebar/list.
        if key == Key::Tab && !mods.primary() {
            if self.focus == Focus::Rename {
                self.commit_rename();
            }
            self.cycle_focus(!mods.shift, w, h);
            return false;
        }
        // Alt+letter access keys (Alt+D address, Alt+E search,
        // Alt+B back, ...): focus the mnemonic control. Text
        // fields keep Alt for the IME/OS, so only when no field
        // is being edited.
        if mods.alt && !mods.primary() && self.focus == Focus::None {
            if let Key::Char(c) = key {
                if self.handle_access_key(c, w, h) {
                    return false;
                }
            }
        }
        // Arrows on a non-list control move keyboard focus
        // (roving tabs/places, spatial toolbar/sidebar) instead
        // of moving the file selection underneath it.
        if self.focus == Focus::None
            && matches!(self.kb_focus, Some(t) if !matches!(t, FocusTarget::Row(_)))
        {
            let dir = match key {
                Key::Left => Some(ui::NavDirection::Left),
                Key::Right => Some(ui::NavDirection::Right),
                Key::Up => Some(ui::NavDirection::Up),
                Key::Down => Some(ui::NavDirection::Down),
                _ => None,
            };
            if let Some(dir) = dir {
                if self.handle_focus_arrow(dir, w, h) {
                    return false;
                }
            }
        }
        // Global shortcuts
        if let Some(shortcut) = tab_shortcut(key, mods) {
            match shortcut {
                TabShortcut::NewTab => self.new_tab(),
                TabShortcut::CloseTab => {
                    if let Some(id) = self.tabs.active_id() {
                        self.close_tab(id);
                    }
                }
                TabShortcut::FocusAddress => {
                    self.focus = Focus::Address;
                    self.sync_address();
                    self.address.select_all();
                }
                TabShortcut::ReopenTab => self.reopen_closed_tab(),
            }
            return false;
        }
        if mods.primary() {
            if let Key::Char(c) = key {
                match c.to_ascii_lowercase() {
                    '`' | '~' => {
                        self.toggle_terminal();
                        return false;
                    }
                    ',' => {
                        self.open_settings(0);
                        return false;
                    }
                    '1' | '2' | '3' | '4' if self.focus == Focus::None => {
                        let mode = ViewMode::ALL[(c as u8 - b'1') as usize];
                        self.set_view(mode);
                        return false;
                    }
                    'f' if mods.shift => {
                        self.open_global_search(None);
                        return false;
                    }
                    'f' => {
                        self.focus = Focus::Search;
                        self.search.select_all();
                        return false;
                    }
                    'a' if self.focus == Focus::None => {
                        let paths: Vec<PathBuf> = self
                            .tab_ref()
                            .visible
                            .iter()
                            .filter_map(|&i| self.tab_ref().entries.get(i))
                            .map(|e| e.path.clone())
                            .collect();
                        self.tab().selected = paths.into_iter().collect();
                        return false;
                    }
                    'c' if self.focus == Focus::None => {
                        if mods.shift {
                            self.menu_action("copy-path", window);
                        } else {
                            self.set_clipboard_files(window, false);
                        }
                        return false;
                    }
                    'x' if self.focus == Focus::None => {
                        self.set_clipboard_files(window, true);
                        return false;
                    }
                    'v' if mods.alt => {
                        self.paste_as_file(window);
                        return false;
                    }
                    'v' if self.focus == Focus::None => {
                        window.request_clipboard_files();
                        return false;
                    }
                    'n' if mods.shift => {
                        self.new_folder();
                        return false;
                    }
                    'h' => {
                        self.toggle_show_hidden();
                        return false;
                    }
                    'd' if mods.shift => {
                        self.toggle_shelf();
                        return false;
                    }
                    'p' if mods.shift => {
                        self.open_palette();
                        return false;
                    }
                    'v' if mods.shift => {
                        self.toggle_preview();
                        return false;
                    }
                    'z' if self.focus == Focus::None && mods.shift => {
                        self.redo_op();
                        return false;
                    }
                    'z' if self.focus == Focus::None && !mods.shift => {
                        self.undo_op();
                        return false;
                    }
                    'y' if self.focus == Focus::None => {
                        self.redo_op();
                        return false;
                    }
                    _ => {}
                }
            }
            if key == Key::Tab {
                if mods.shift {
                    self.tabs.prev();
                } else {
                    self.tabs.next();
                }
                if let Some(id) = self.tabs.active_id() {
                    self.activate_tab(id);
                }
                return false;
            }
        }
        // Focused text fields
        match self.focus {
            Focus::Address | Focus::Search | Focus::Rename => {
                let field = match self.focus {
                    Focus::Address => &mut self.address,
                    Focus::Search => &mut self.search,
                    _ => &mut self.rename.as_mut().unwrap().1,
                };
                match key {
                    Key::Enter => match self.focus {
                        Focus::Address => {
                            // Full address-bar grammar (core
                            // path_input): ~, %VAR%/$VAR, file://
                            // URLs, quotes, and relative paths all
                            // resolve against the current folder.
                            let base = self.tab_ref().current.clone();
                            let options = crabby_core::ResolveOptions::new(Some(
                                base.to_string_lossy().into_owned(),
                            ));
                            let typed = self.address.text().to_string();
                            match crabby_core::resolve_path_input(&typed, &options) {
                                Ok(resolved) => {
                                    let path = resolved.to_path_buf();
                                    if path.is_dir() {
                                        self.navigate(path);
                                    } else if path.is_file() {
                                        // A file path opens its folder
                                        // with the file selected.
                                        if let Some(parent) = path.parent().map(|p| p.to_path_buf())
                                        {
                                            self.navigate(parent);
                                            self.tab().selected = HashSet::from([path]);
                                        }
                                    } else {
                                        let probe = crabby_core::probe_resolved(&resolved);
                                        self.tab().status = match probe.suggestions.first() {
                                            Some(suggestion) => i18n::tf(
                                                "main.did_you_mean",
                                                &[
                                                    ("path", &resolved.text),
                                                    ("suggestion", suggestion),
                                                ],
                                            ),
                                            None => i18n::tf(
                                                "main.not_folder",
                                                &[("path", &resolved.text)],
                                            ),
                                        };
                                    }
                                }
                                Err(_) => {
                                    self.tab().status =
                                        i18n::tf("main.not_folder", &[("path", typed.trim())]);
                                }
                            }
                        }
                        Focus::Search => self.focus = Focus::None,
                        Focus::Rename => self.commit_rename(),
                        Focus::None => {}
                    },
                    Key::Escape => match self.focus {
                        Focus::Address => {
                            self.sync_address();
                            self.focus = Focus::None;
                        }
                        Focus::Search => {
                            self.search.set_text("");
                            self.refilter();
                            self.focus = Focus::None;
                        }
                        Focus::Rename => {
                            self.rename = None;
                            self.focus = Focus::None;
                        }
                        Focus::None => {}
                    },
                    Key::Backspace => {
                        self.completion_cycle = None;
                        field.backspace();
                        if self.focus == Focus::Search {
                            self.refilter();
                        }
                    }
                    Key::Delete => {
                        self.completion_cycle = None;
                        field.delete();
                        if self.focus == Focus::Search {
                            self.refilter();
                        }
                    }
                    Key::Left => field.move_left(mods.shift),
                    Key::Right => field.move_right(mods.shift),
                    Key::Home => field.home(mods.shift),
                    Key::End => field.end(mods.shift),
                    Key::Char('a') if mods.primary() => field.select_all(),
                    Key::Char('z') if mods.primary() => {
                        field.undo();
                        if self.focus == Focus::Search {
                            self.refilter();
                        }
                    }
                    Key::Char('y') if mods.primary() => {
                        field.redo();
                        if self.focus == Focus::Search {
                            self.refilter();
                        }
                    }
                    _ => {}
                }
                return false;
            }
            Focus::None => {}
        }
        match key {
            Key::F(6) => self.switch_pane(),
            Key::Space => {
                if !self.activate_kb_focus(window) && !self.selected_entries().is_empty() {
                    self.quicklook = true;
                }
            }
            Key::Down => self.move_selection(1, mods.shift, w),
            Key::Up => self.move_selection(-1, mods.shift, w),
            Key::PageDown => self.move_selection(10, mods.shift, w),
            Key::PageUp => self.move_selection(-10, mods.shift, w),
            Key::Home => self.jump_selection(0, mods.shift, w, h),
            Key::End => {
                let last = self.tab_ref().visible.len().saturating_sub(1);
                self.jump_selection(last, mods.shift, w, h);
            }
            Key::Right => match self.view {
                ViewMode::Grid => {
                    let cur = self.tab_ref().anchor.unwrap_or(0);
                    let next = (cur + 1).min(self.tab_ref().visible.len().saturating_sub(1));
                    self.select_click(next, Modifiers::NONE);
                    self.sync_kb_focus_row(next);
                }
                ViewMode::Gallery => self.gallery_step(1),
                ViewMode::Columns => {
                    if let Some(e) = self.selected_entries().into_iter().next() {
                        if e.is_dir {
                            self.navigate(e.path);
                            self.sync_columns();
                        }
                    }
                }
                ViewMode::List => {}
            },
            Key::Left => match self.view {
                ViewMode::Grid => {
                    let cur = self.tab_ref().anchor.unwrap_or(0);
                    let next = cur.saturating_sub(1);
                    self.select_click(next, Modifiers::NONE);
                    self.sync_kb_focus_row(next);
                }
                ViewMode::Gallery => self.gallery_step(-1),
                ViewMode::Columns => {
                    if let Some(parent) = self.tab_ref().current.parent().map(|p| p.to_path_buf()) {
                        let child = self.tab_ref().current.clone();
                        self.navigate(parent);
                        self.tab().selected = HashSet::from([child]);
                        self.sync_columns();
                    }
                }
                ViewMode::List => {}
            },
            Key::Enter => {
                if !self.activate_kb_focus(window) {
                    self.open_selected();
                }
            }
            Key::Backspace => {
                if let Some(parent) = self.tab_ref().current.parent().map(|p| p.to_path_buf()) {
                    self.navigate(parent);
                }
            }
            Key::Delete => self.trash_selected(),
            Key::F(2) => {
                if let Some(e) = self.selected_entries().into_iter().next() {
                    self.start_rename(e.path);
                }
            }
            Key::F(5) => self.reload(),
            Key::Escape => {
                if self.typeahead.take().is_some() {
                    // Escape dismisses the type-ahead chip only.
                } else if self.kb_focus.is_some() {
                    self.kb_focus = None;
                } else if !self.search.text().is_empty() {
                    self.search.set_text("");
                    self.refilter();
                } else {
                    return true;
                }
            }
            _ => {}
        }
        false
    }

    /// Wayland `delete_surrounding_text`: delete bytes around the
    /// cursor of the focused main field (dialog fields are not
    /// reachable from here; their IMEs delete via key events).
    fn delete_surrounding(&mut self, before: u32, after: u32) {
        let field = match self.focus {
            Focus::Address => Some(&mut self.address),
            Focus::Search => Some(&mut self.search),
            Focus::Rename => self.rename.as_mut().map(|(_, f)| f),
            Focus::None => None,
        };
        if let Some(field) = field {
            field.delete_surrounding(before as usize, after as usize);
            if self.focus == Focus::Search {
                self.refilter();
            }
        }
    }

    fn on_text(&mut self, s: &str) {
        if self.overlay_text(s) {
            return;
        }
        if self.terminal.open && self.terminal.focused {
            self.terminal.send_text(s);
            return;
        }
        match self.focus {
            Focus::Address => {
                self.completion_cycle = None;
                self.address.insert(s);
            }
            Focus::Search => {
                self.search.insert(s);
                self.refilter();
                self.tab().scroll = 0.0;
            }
            Focus::Rename => {
                if let Some((_, field)) = &mut self.rename {
                    field.insert(s);
                }
            }
            Focus::None => {
                // Typing in the file list is type-ahead select
                // (never while a menu/archive/network listing owns
                // the surface; overlays already returned above).
                if self.menu.is_none()
                    && self.archive.session.is_none()
                    && self.network.session.is_none()
                    && !self.quicklook
                {
                    self.typeahead_input(s);
                }
            }
        }
    }
}

/// Bounding box `(x, y, w, h)` of pixels that differ between the
/// previous presented frame and the new one. `None` when identical
/// (skip present); full frame when sizes differ / no previous frame.
fn damage_region(
    prev: &Framebuffer,
    pixels: &[u32],
    width: u32,
    height: u32,
) -> Option<(u32, u32, u32, u32)> {
    if prev.width() != width || prev.height() != height {
        return Some((0, 0, width, height));
    }
    let old = prev.pixels();
    let w = width as usize;
    let (mut x0, mut y0) = (width, height);
    let (mut x1, mut y1) = (0u32, 0u32);
    for y in 0..height as usize {
        let row = y * w;
        let (old_row, new_row) = (&old[row..row + w], &pixels[row..row + w]);
        if old_row == new_row {
            continue;
        }
        let first = old_row
            .iter()
            .zip(new_row)
            .position(|(a, b)| a != b)
            .unwrap_or(0) as u32;
        let last = w - old_row
            .iter()
            .rev()
            .zip(new_row.iter().rev())
            .position(|(a, b)| a != b)
            .unwrap_or(0);
        x0 = x0.min(first);
        x1 = x1.max(last as u32);
        y0 = y0.min(y as u32);
        y1 = y1.max(y as u32 + 1);
    }
    if y1 == 0 {
        None
    } else {
        Some((x0, y0, x1 - x0, y1 - y0))
    }
}

/// Localized undo/redo action description (core `describe` is
/// English-only).
fn describe_undo(action: &ops::UndoAction) -> String {
    match action {
        ops::UndoAction::Rename { from, to } => i18n::tf(
            "ops.undo_rename",
            &[
                (
                    "from",
                    &from.file_name().unwrap_or_default().to_string_lossy(),
                ),
                ("to", &to.file_name().unwrap_or_default().to_string_lossy()),
            ],
        ),
        ops::UndoAction::Move { from, to, .. } => i18n::tf(
            "ops.undo_move",
            &[
                ("from", &from.display().to_string()),
                ("to", &to.display().to_string()),
            ],
        ),
        ops::UndoAction::Copy { from, to, .. } | ops::UndoAction::CopyMerge { from, to, .. } => {
            i18n::tf(
                "ops.undo_copy",
                &[
                    ("from", &from.display().to_string()),
                    ("to", &to.display().to_string()),
                ],
            )
        }
        ops::UndoAction::Trash { original, .. } => i18n::tf(
            "ops.undo_delete",
            &[("path", &original.display().to_string())],
        ),
        ops::UndoAction::Chmod { path, from, to } => i18n::tf(
            "ops.undo_chmod",
            &[
                ("path", &path.display().to_string()),
                ("from", &format!("{from:04o}")),
                ("to", &format!("{to:04o}")),
            ],
        ),
        ops::UndoAction::ChmodBatch { changes } => i18n::tf(
            "ops.undo_chmod_batch",
            &[("count", &i18n::fmt_int(changes.len() as i64))],
        ),
        ops::UndoAction::RenameBatch { renames } => i18n::tf(
            "ops.undo_rename_batch",
            &[("count", &i18n::fmt_int(renames.len() as i64))],
        ),
    }
}

fn main() {
    // Before anything else: reattach to the terminal for CLI use
    // (GUI subsystem starts console-less), then opt into
    // Per-Monitor-V2 DPI awareness before any window can exist.
    attach_parent_console_if_cli();
    platform::enable_dpi_awareness();
    // Pre-rename environment hooks: UNIFY_* still works, mapped to
    // the CRABBY_* names (explicit CRABBY_* values win).
    for (key, value) in std::env::vars_os() {
        if let Some(rest) = key.to_str().and_then(|k| k.strip_prefix("UNIFY_")) {
            let crabby = format!("CRABBY_{rest}");
            if std::env::var_os(&crabby).is_none() {
                std::env::set_var(crabby, value);
            }
        }
    }
    // Headless screenshot render: one seeded frame to a PPM, then
    // exit before single-instance/session/window work.
    if let Ok(out) = std::env::var("CRABBY_RENDER") {
        let scene =
            std::env::var("CRABBY_RENDER_SCENE").unwrap_or_else(|_| "search-filters".into());
        let theme = std::env::var("CRABBY_THEME").unwrap_or_else(|_| "light".into());
        let ok = explorer_depth::render_scene(Path::new(&out), &scene, &theme);
        std::process::exit(if ok { 0 } else { 1 });
    }
    // Locale first so CLI text and the staged-update status are
    // localized too (settings load is a plain read).
    i18n::init(&settings::AppSettings::load().language);
    // Shell entry points first: --help / --register-shell etc.
    // exit before any window or update work.
    let launch = shell_integration::handle_cli();
    // Crash log first, so even startup panics are captured locally.
    crash::install_panic_hook(settings::crash_dir());
    // A verified staged update replaces the exe and re-execs before
    // any window opens; only returns when there is nothing staged
    // (or the replace failed, reported in the status bar).
    let startup_status = update_ui::apply_staged_at_startup();
    // Single instance: if this install is already running,
    // forward the launch request (folders open as new tabs,
    // window focused) and exit instead of spawning a second
    // full process with its own indexer. Deliberately after
    // the staged-update re-exec above (the re-exec'd child
    // must be able to become the primary) and before session
    // marking below (a forwarded launch must not disturb the
    // running instance's crash/session state). `--new-window`,
    // `CRABBY_ALLOW_MULTIPLE=1`, and debug hooks bypass; a
    // guard that cannot be set up fails open.
    let instance_key = shell_integration::instance_key(&settings::settings_path());
    let mut single_instance = None;
    if shell_integration::single_instance_bypass(&launch, &std::env::vars().collect::<Vec<_>>())
        .is_none()
    {
        match platform::single_instance::acquire(&instance_key) {
            platform::single_instance::Acquire::Primary(instance) => {
                single_instance = Some(instance);
            }
            platform::single_instance::Acquire::Secondary => {
                let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
                let payload = shell_integration::encode_launch(&launch, &cwd);
                if platform::single_instance::forward(&instance_key, &payload) {
                    eprintln!("crabbyfiles: already running; opened in the existing window");
                } else {
                    eprintln!("crabbyfiles: already running; could not forward the launch request");
                }
                std::process::exit(0);
            }
            platform::single_instance::Acquire::Unavailable => {}
        }
    }
    // Unclean previous exit? Offer the previous session back.
    let session_path = settings::session_path();
    let unclean = crash::previous_exit_unclean(&session_path)
        || std::env::var_os("CRABBY_CRASH_PROMPT").is_some();
    crash::mark_running(&session_path);
    let mut window = match create_window(&WindowConfig::default()) {
        Ok(w) => w,
        Err(err) => {
            eprintln!("crabbyfiles: {err}");
            std::process::exit(1);
        }
    };
    let mut app = App::new();
    app.refresh_places_from_known_folders();
    // Folders/files the shell asked us to open (double-click,
    // context menu, launcher action).
    app.open_launch(&launch);
    // Screenshot/debug hooks below read the initial listing; give
    // the async loader a bounded moment to deliver it. Normal
    // launches skip this and paint immediately.
    if [
        "CRABBY_WAIT_LOAD",
        "CRABBY_SHELF",
        "CRABBY_TAGS",
        "CRABBY_TAG_FILTER",
        "CRABBY_PROPERTIES",
    ]
    .iter()
    .any(|name| std::env::var_os(name).is_some())
    {
        app.wait_for_load(Duration::from_secs(5));
    }
    if let Some(status) = startup_status {
        app.tab().status = status;
    }
    // Previous session: after an unclean exit the user chooses
    // (crash prompt); on a normal relaunch just reopen where
    // they left off — unless the shell asked for specific
    // folders/a new window, or a CRABBY_* debug/screenshot hook
    // (or EXPLORER_START_DIR) wants a deterministic start.
    let has_launch_paths = !launch.paths.is_empty() || launch.select.is_some() || launch.new_window;
    let env_hook = std::env::vars_os().any(|(key, _)| {
        key.to_str()
            .is_some_and(|k| k.starts_with("CRABBY_") || k == "EXPLORER_START_DIR")
    });
    if app.wizard.is_none() && (unclean || crash::restore_on_startup(has_launch_paths, env_hook)) {
        if let Ok(session) = crabby_core::Session::load(&session_path) {
            if !session.tabs.is_empty() || !session.panes.is_empty() {
                if unclean {
                    app.crash_prompt = Some(crash::CrashPrompt {
                        session,
                        crash_log: crash::latest_crash_log(&settings::crash_dir()),
                    });
                } else {
                    app.restore_session(session);
                }
            }
        }
    }
    if app.settings.update_check_on_startup {
        app.check_for_updates(false);
    }
    if std::env::var_os("CRABBY_UPDATE_CHECK").is_some() {
        // Debug hook: run a manual update check at startup.
        app.check_for_updates(true);
    }
    if std::env::var_os("CRABBY_NEARBY_RECEIVE").is_some() {
        let status = app.nearby_net.toggle_receiver();
        app.tab().status = status;
    }
    if std::env::var_os("CRABBY_NEARBY_OPEN").is_some() {
        app.open_nearby();
    }
    if let Some(view) = std::env::var_os("CRABBY_VIEW") {
        if let Some(mode) = ViewMode::from_id(&view.to_string_lossy()) {
            app.apply_view(mode, false);
        }
    }
    if let Some(path) = std::env::var_os("CRABBY_ARCHIVE") {
        // Debug hook: open an archive as a virtual folder (screenshots).
        let path = PathBuf::from(path);
        if let Some(parent) = path.parent().map(|p| p.to_path_buf()) {
            app.navigate(parent);
        }
        app.try_open_archive(&path);
        app.wait_archive_job();
        if let Ok(dir) = std::env::var("CRABBY_ARCHIVE_DIR") {
            if let Some(s) = &mut app.archive.session {
                s.dir = dir;
                s.rows = archive_ui::rows_for(&s.entries, &s.dir.clone());
                s.status = String::new(); // status bar shows the count
            }
        }
    }
    if std::env::var_os("CRABBY_NETWORK").is_some() {
        app.open_network_dialog(None);
    }
    if let Some(url) = std::env::var_os("CRABBY_NETWORK_CONNECT") {
        app.network_connect_url(&url.to_string_lossy());
    }
    if std::env::var_os("CRABBY_SHELF").is_some() {
        app.shelf_open = true;
        let paths: Vec<PathBuf> = app
            .tab_ref()
            .visible
            .iter()
            .filter_map(|&i| app.tab_ref().entries.get(i))
            .take(4)
            .map(|e| e.path.clone())
            .collect();
        organize::shelf_add(&mut app.shelf, &paths);
    }
    if let Some(tag) = std::env::var_os("CRABBY_TAG_FILTER") {
        app.tag_filter = Some(tag.to_string_lossy().into_owned());
        app.refilter();
    }
    if std::env::var_os("CRABBY_TAGS").is_some() {
        if let Some(first) = app.visible_entry(0).cloned() {
            app.tab().selected = HashSet::from([first.path]);
        }
        app.open_tag_dialog();
    }
    if std::env::var_os("CRABBY_TERMINAL").is_some() {
        app.toggle_terminal();
    }
    if std::env::var_os("CRABBY_SETTINGS").is_some() {
        let section = std::env::var("CRABBY_SETTINGS_SECTION")
            .ok()
            .and_then(|v| {
                settings::SECTIONS
                    .iter()
                    .position(|s| s.eq_ignore_ascii_case(&v))
                    .or_else(|| v.parse::<usize>().ok())
            })
            .unwrap_or(0);
        app.open_settings(section);
    }
    if let Ok(tab_name) = std::env::var("CRABBY_PROPERTIES") {
        // Debug hook: CRABBY_PROPERTIES=<general|permissions|hashes|details>
        // opens Properties for the first visible entry (or the entry
        // named by CRABBY_PROPERTIES_FILE) on that tab (screenshots).
        let wanted = std::env::var("CRABBY_PROPERTIES_FILE").ok();
        let entry = app
            .tab_ref()
            .visible
            .iter()
            .filter_map(|&i| app.tab_ref().entries.get(i))
            .find(|e| wanted.as_deref().is_none_or(|name| e.name == name))
            .cloned();
        if let Some(entry) = entry {
            app.tab().selected = HashSet::from([entry.path]);
            let tab = properties::PROP_TABS
                .iter()
                .position(|t| {
                    t.rsplit('_')
                        .next()
                        .unwrap_or(t)
                        .eq_ignore_ascii_case(&tab_name)
                })
                .unwrap_or(0);
            app.show_properties();
            if let Some(dlg) = &mut app.properties {
                dlg.tab = tab;
            }
        }
    }
    if let Ok(demo) = std::env::var("CRABBY_OPS_DEMO") {
        // Debug hook: CRABBY_OPS_DEMO=<src>:<dest-dir> queues a copy job
        // (used for progress/conflict screenshots).
        if let Some((src, dest)) = demo.split_once(':') {
            app.submit_op(crabby_core::OpJob::new(
                crabby_core::JobKind::Copy,
                vec![PathBuf::from(src)],
                PathBuf::from(dest),
            ));
        }
    }
    if std::env::var_os("CRABBY_COMPARE").is_some() {
        app.open_compare();
    }
    if std::env::var_os("CRABBY_ORGANIZE").is_some() {
        app.open_organize();
    }
    if std::env::var_os("CRABBY_STORAGE").is_some() {
        app.open_storage();
    }
    if std::env::var_os("CRABBY_LINKS").is_some() {
        app.open_links();
    }
    if std::env::var_os("CRABBY_JOURNAL").is_some() {
        app.open_journal();
    }
    if std::env::var_os("CRABBY_DUPLICATES").is_some() {
        app.open_duplicates();
    }
    if let Some(query) = std::env::var_os("CRABBY_GLOBAL_SEARCH") {
        app.open_global_search(Some(query.to_string_lossy().into_owned()));
    }
    if let Ok(name) = std::env::var("CRABBY_COLLECTION") {
        // Debug hook: open a saved search by name (screenshots).
        if let Some(c) = app
            .library
            .collections
            .iter()
            .find(|c| c.name.eq_ignore_ascii_case(&name))
            .cloned()
        {
            app.open_collection(&c.name, &c.query);
        }
    }
    if let Ok(v) = std::env::var("CRABBY_SPEEDTEST") {
        // Debug hook: CRABBY_SPEEDTEST=1 opens the speed test dialog,
        // =run also starts it (screenshots).
        app.open_speed_test(v == "run");
    }
    if std::env::var_os("CRABBY_IME_DEMO").is_some() {
        // Debug hook: focused search field with a Japanese
        // composition + candidate list (IME screenshots).
        app.focus = Focus::Search;
        app.search.set_text("report ");
        app.composition = Some(Composition {
            text: "にほんご".into(),
            cursor: 12,
            selection: Some((0, 6)),
        });
        app.candidates = Some(Candidates {
            items: vec![
                "日本語".into(),
                "二本語".into(),
                "にほんご".into(),
                "日本".into(),
                "二本".into(),
            ],
            selected: 0,
            page_start: 0,
            page_size: 5,
        });
    }
    let text = TextRenderer {
        font: load_font(),
        mono: load_mono_font(),
        cache: RefCell::new(HashMap::new()),
        mono_cache: RefCell::new(HashMap::new()),
        width_cache: RefCell::new(HashMap::new()),
        ascii_ok: RefCell::new(None),
        fallback: RefCell::new(None),
        glyph_cache: RefCell::new(HashMap::new()),
    };
    if let Ok(v) = std::env::var("CRABBY_MENU") {
        // Debug hook: CRABBY_MENU=entry|background opens that
        // context menu (screenshots).
        let (w, h) = window.size();
        if v == "entry" {
            app.wait_for_load(Duration::from_secs(5));
            if let Some(first) = app.visible_entry(0).cloned() {
                app.tab().selected = HashSet::from([first.path]);
            }
            app.open_menu(420.0, 180.0, w as f32, h as f32, &text, true);
        } else {
            app.open_menu(420.0, 120.0, w as f32, h as f32, &text, false);
        }
        // Settle the highlight fade for a stable screenshot.
        if let Some(menu) = &mut app.menu {
            menu.tick(1.0);
        }
    }
    let (mut width, mut height) = window.size();
    // Logical size above; framebuffer/scene are device pixels.
    let mut scale = ScaleFactor::new(window.scale_factor());
    let mut phys = scale.physical_size(width, height);
    // Accessibility bridges over one shared tree + command queue:
    // AT-SPI (Unix, background thread), UIA (Windows, WM_GETOBJECT
    // handler), NSAccessibility (macOS, element tree on the
    // content view). Graceful when no AT is present;
    // CRABBY_A11Y_DISABLE=1 opts out entirely.
    let a11y_enabled = std::env::var_os("CRABBY_A11Y_DISABLE").is_none();
    let a11y_shared = ui::A11yShared::new();
    #[cfg(unix)]
    let _a11y_server = if a11y_enabled {
        Some(ui::atspi_server::spawn(
            ui::atspi_server::AtspiConfig::from_env("CrabbyFiles"),
            a11y_shared.clone(),
        ))
    } else {
        None
    };
    if a11y_enabled {
        // Publish an initial tree so bridges answer before the
        // first redraw, then register the platform bridge.
        a11y_shared.set(app.build_a11y_tree(width as f32, height as f32));
        #[cfg(windows)]
        {
            let shared = a11y_shared.clone();
            window.set_get_object_handler(Some(std::sync::Arc::new(
                move |hwnd, w_param, l_param| {
                    ui::uia::handle_get_object(&shared, hwnd, w_param, l_param)
                },
            )));
        }
    }
    #[cfg(target_os = "macos")]
    let mut a11y_ns_bridge = if a11y_enabled {
        let view = match window.native_handle() {
            Some(platform::NativeHandle::Cocoa { ns_view, .. }) => ns_view as usize,
            _ => 0,
        };
        Some(ui::ns_accessibility::NsA11yBridge::install(
            view,
            a11y_shared.clone(),
        ))
    } else {
        None
    };
    #[cfg(windows)]
    let mut a11y_last_focused: Option<String> = None;
    if std::env::var_os("CRABBY_A11Y_DUMP").is_some() {
        print!(
            "{}",
            a11y::format_a11y_dump(&app.build_a11y_tree(width as f32, height as f32))
        );
        for issue in app.audit_a11y_tree(width as f32, height as f32) {
            println!(
                "a11y-audit {:?} {} {}: {}",
                issue.severity, issue.code, issue.path, issue.message
            );
        }
    }
    let mut fb = Framebuffer::new(phys.0, phys.1);
    let mut gpu_present = gpu_present::GpuPresent::new();
    let mut dirty = true;
    // Previous presented frame, for damage-region computation.
    // Swapped with `fb` after each present (draw repaints fully),
    // so keeping it costs no copy.
    let mut prev_fb = Framebuffer::new(0, 0);
    // Hash of the last GPU-presented scene: identical scenes skip
    // the present entirely (the swapchain already shows them).
    // Reset on resize/expose and whenever a CPU frame is presented.
    let mut prev_scene_hash: Option<u64> = None;
    let perf_log = std::env::var_os("CRABBY_PERF_LOG").is_some();
    let gpu_stats_log = std::env::var_os("CRABBY_GPU_STATS").is_some();
    let (mut perf_frames, mut perf_draw, mut perf_present, mut perf_damage) =
        (0u64, Duration::ZERO, Duration::ZERO, 0f64);
    let (mut perf_quads, mut perf_upload) = (0u64, 0u64);
    let mut last_session_save = Instant::now() - Duration::from_secs(2);
    app.sync_window_title(&mut *window);
    'outer: loop {
        // Coalesce queued events (key repeat / wheel floods) so one
        // redraw serves the whole burst instead of one per event.
        // ~60 fps while hover/menu fades run; idle otherwise.
        let wait = if app.a11y_surface.input_pending() {
            // A slow key is maturing: poll promptly so delivery
            // lands near the accept delay, not up to 50 ms late.
            Duration::from_millis(10)
        } else if app.hover_animating() {
            Duration::from_millis(16)
        } else {
            Duration::from_millis(50)
        };
        let mut event = window.next_event(wait);
        let mut drained = 0usize;
        loop {
            match event {
                Some(Event::Close) => break 'outer,
                Some(Event::Resize {
                    width: w,
                    height: h,
                }) => {
                    width = w;
                    height = h;
                    phys = scale.physical_size(width, height);
                    fb.resize(phys.0, phys.1);
                    // Also fires on Expose: force a full present.
                    prev_fb = Framebuffer::new(0, 0);
                    prev_scene_hash = None;
                    dirty = true;
                }
                Some(Event::MouseDown {
                    x,
                    y,
                    button,
                    modifiers,
                }) => {
                    let kb_before = app.kb_focus;
                    app.on_mouse_down(
                        x,
                        y,
                        button,
                        modifiers,
                        width as f32,
                        height as f32,
                        &text,
                        &mut *window,
                    );
                    // Focus followed the pointer: record the
                    // modality so the ring stays hidden until
                    // keyboard/AT focus (focus-visible), unless
                    // the user enabled the persistent highlight.
                    if button == MouseButton::Left && app.kb_focus != kb_before {
                        if let Some(target) = app.kb_focus {
                            app.note_pointer_focus(target, width as f32, height as f32);
                        }
                    }
                    dirty = true;
                }
                Some(Event::MouseMove { x, y, modifiers }) => {
                    app.hover = Point::new(x as f32, y as f32);
                    if app.dual_dragging {
                        let left = app.content_left(width as f32);
                        let right = app.content_right(width as f32);
                        app.dual_split = explorer_depth::dual_split_from_x(x as f32, left, right);
                    }
                    app.column_drag_move(x as f32);
                    dirty = true; // hover states repaint (damage-present keeps it cheap)
                    app.drag_move(x as f32, y as f32, width as f32, height as f32, modifiers);
                    if app.drag.as_ref().map(|d| d.active).unwrap_or(false) {
                        dirty = true;
                    }
                    if let Some(menu) = &mut app.menu {
                        if menu.mouse_move(app.hover) {
                            dirty = true;
                        }
                    }
                }
                Some(Event::MouseUp {
                    x, y, modifiers, ..
                }) => {
                    app.dual_dragging = false;
                    app.column_drag_up();
                    app.drag_up(x as f32, y as f32, width as f32, height as f32, modifiers);
                    dirty = true;
                }
                Some(Event::PointerLeave) => {
                    app.hover = Point::new(-100.0, -100.0);
                    app.drag_pointer_leave();
                    dirty = true;
                }
                Some(Event::DragFinished { accepted }) => {
                    app.tab().status = if accepted {
                        i18n::t("main.dropped_other")
                    } else {
                        i18n::t("main.drag_cancelled")
                    };
                    dirty = true;
                }
                Some(Event::Wheel { delta_y, .. }) => {
                    app.on_wheel(delta_y, width as f32, height as f32);
                    dirty = true;
                }
                Some(Event::Key {
                    key,
                    pressed: true,
                    modifiers,
                }) => {
                    // Through the keyboard aids (sticky/slow/
                    // bounce) first; delivery calls on_key.
                    if app.on_key_input(key, modifiers, width as f32, height as f32, &mut *window) {
                        break 'outer;
                    }
                    dirty = true;
                }
                Some(Event::Key {
                    key,
                    pressed: false,
                    ..
                }) => {
                    // Releases complete sticky taps and cancel
                    // pending slow keys.
                    if app.on_key_release(key) {
                        dirty = true;
                    }
                }
                Some(Event::Text(s)) => {
                    if let Some(s) = app.gate_text(s) {
                        app.on_text(&s);
                    }
                    dirty = true;
                }
                Some(Event::Preedit(comp)) => {
                    app.composition = comp;
                    dirty = true;
                }
                Some(Event::Candidates(candidates)) => {
                    app.candidates = candidates;
                    dirty = true;
                }
                Some(Event::DeleteSurrounding { before, after }) => {
                    app.delete_surrounding(before, after);
                    dirty = true;
                }
                Some(Event::ScaleChanged { scale: new_scale }) => {
                    scale = ScaleFactor::new(new_scale);
                    phys = scale.physical_size(width, height);
                    fb.resize(phys.0, phys.1);
                    prev_fb = Framebuffer::new(0, 0);
                    prev_scene_hash = None;
                    dirty = true;
                }
                Some(Event::PasteText(s)) => {
                    if app.terminal.open && app.terminal.focused {
                        // Bracketed when the shell enabled DECSET
                        // 2004, else sanitized plain paste.
                        app.terminal.send_paste(&s);
                    } else if app.paste_as_file_pending {
                        app.paste_as_file_pending = false;
                        if !app.paste_text_as_file(&s) {
                            app.paste_text(&s);
                        }
                    } else if app.paste_text_as_file_pending {
                        app.paste_text_as_file_pending = false;
                        if !app.paste_text_as_file(&s) {
                            app.paste_text(&s);
                        }
                    } else if app.focus == Focus::None {
                        app.paste_text(&s);
                    } else {
                        app.on_text(&s);
                    }
                    dirty = true;
                }
                Some(Event::PasteImage { mime, bytes }) => {
                    app.paste_image(&mime, &bytes, &mut *window);
                    dirty = true;
                }
                Some(Event::DragOver { x, y, action }) => {
                    app.hover = Point::new(x as f32, y as f32);
                    app.external_drop_dest =
                        app.drop_dest_at(x as f32, y as f32, width as f32, height as f32);
                    app.external_drop_action = action.map(|a| match a {
                        platform::dnd::DropAction::Move => crabby_core::DropEffect::Move,
                        platform::dnd::DropAction::Link => crabby_core::DropEffect::Link,
                        _ => crabby_core::DropEffect::Copy,
                    });
                    dirty = true;
                }
                Some(Event::DragLeave) => {
                    app.external_drop_dest = None;
                    app.external_drop_action = None;
                    dirty = true;
                }
                Some(Event::DropFiles {
                    paths,
                    x,
                    y,
                    action,
                    source_deletes,
                }) => {
                    if app.archive.prompt.is_some() {
                        // Modal password prompt: drops are ignored,
                        // and the source is told so (a Move source
                        // must keep its originals).
                        app.external_drop_dest = None;
                        app.external_drop_action = None;
                        window.confirm_external_drop(false);
                    } else {
                        let accepted = app.drop_external_files(
                            paths,
                            x as f32,
                            y as f32,
                            width as f32,
                            height as f32,
                            action,
                            source_deletes,
                        );
                        window.confirm_external_drop(accepted);
                    }
                    dirty = true;
                }
                Some(_) => {}
                None => {}
            }
            drained += 1;
            if drained >= 64 {
                break;
            }
            event = window.next_event(Duration::ZERO);
            if event.is_none() {
                break;
            }
        }
        if let Some(paths) = app.pending_external_drag.take() {
            app.drag = None;
            // Only a missing protocol is "unsupported"; a rejected
            // attempt (button released, grab refused...) is not.
            match window.start_file_drag(&paths) {
                platform::dnd::DragStartOutcome::Started { .. } => {}
                platform::dnd::DragStartOutcome::Unsupported { .. } => {
                    app.tab().status = i18n::t("main.drag_unsupported");
                }
                platform::dnd::DragStartOutcome::Rejected { .. } => {
                    app.tab().status = i18n::t("main.drag_rejected");
                }
            }
            dirty = true;
        }
        if app.poll_nearby() {
            dirty = true;
        }
        if app.poll_index() {
            dirty = true;
        }
        if app.poll_ops() {
            dirty = true;
        }
        if app.poll_compare() || app.poll_tools() || app.poll_organize() || app.poll_duplicates() {
            dirty = true;
        }
        if app.poll_properties() {
            dirty = true;
        }
        if app.poll_file_tools() {
            dirty = true;
        }
        if app.poll_archive_job() {
            dirty = true;
        }
        if app.poll_network_job() {
            dirty = true;
        }
        if app.poll_cleanup() {
            dirty = true;
        }
        if app.poll_update() {
            dirty = true;
        }
        if app.poll_thumbs() {
            dirty = true;
        }
        if app.poll_loader() {
            dirty = true;
        }
        // External filesystem changes in open folders: drain the
        // watch coalescer and apply the refresh plan (reload /
        // row update / selection follow / index scheduling).
        if app.poll_watch() {
            dirty = true;
        }
        // Launches forwarded from a second process: open the
        // requested folders as new tabs and raise the window.
        // An empty/undecodable payload still means "user
        // relaunched us", so focus either way.
        if let Some(instance) = &mut single_instance {
            for payload in instance.poll() {
                if let Some(forwarded) = shell_integration::decode_launch(&payload) {
                    app.open_launch_as_tabs(&forwarded);
                }
                window.focus();
                dirty = true;
            }
        }
        if app.poll_speed_test() {
            dirty = true;
        }
        if app.tick_hover_animation() {
            dirty = true;
        }
        match app.poll_a11y_input(width as f32, height as f32, &mut *window) {
            Some(true) => break 'outer,
            Some(false) => dirty = true,
            None => {}
        }
        if dirty && last_session_save.elapsed() >= Duration::from_secs(1) {
            // Keep the crash-restore snapshot current, throttled:
            // writing it on every frame cost real time during
            // scroll/selection floods. Clean exit saves again below.
            app.save_session_snapshot(width, height);
            last_session_save = Instant::now();
        }
        if app.poll_terminal(width as f32, height as f32, &text) {
            dirty = true;
        }
        // Folder/tab may have changed above; deduped inside.
        app.sync_window_title(&mut *window);
        // Assistive-technology commands (AT-SPI Action/Text/Value/
        // Selection, UIA patterns, NSAccessibility press) apply on
        // the UI thread through the keyboard paths.
        if a11y_enabled {
            for command in a11y_shared.drain_commands() {
                if app.apply_a11y_command(&command, width as f32, height as f32, &mut *window) {
                    dirty = true;
                }
            }
        }
        if dirty {
            if a11y_enabled {
                let tree = app.build_a11y_tree(width as f32, height as f32);
                #[cfg(windows)]
                {
                    fn deepest_focused_id(node: &ui::A11yNode) -> Option<String> {
                        for child in &node.children {
                            if let Some(found) = deepest_focused_id(child) {
                                return Some(found);
                            }
                        }
                        if node.state.focused {
                            node.action_id.clone()
                        } else {
                            None
                        }
                    }
                    let focused = deepest_focused_id(&tree);
                    if focused != a11y_last_focused {
                        a11y_last_focused = focused;
                        let hwnd = match window.native_handle() {
                            Some(platform::NativeHandle::Win32 { hwnd, .. }) => hwnd as isize,
                            _ => 0,
                        };
                        a11y_shared.set(tree);
                        ui::uia::notify_focus_changed(&a11y_shared, hwnd);
                    } else {
                        a11y_shared.set(tree);
                    }
                }
                #[cfg(not(windows))]
                a11y_shared.set(tree);
                #[cfg(target_os = "macos")]
                if let Some(bridge) = &mut a11y_ns_bridge {
                    bridge.update();
                }
            }
            app.win_w = width as f32;
            let draw_start = Instant::now();
            let gpu_mode = gpu_present::GpuMode::effective(app.settings.gpu_mode);
            let mut presented_gpu = false;
            let present_start;
            if gpu_mode != gpu_present::GpuMode::Off {
                // GPU path: record the frame as a scene of quads
                // (SDF backgrounds/rows/borders/icon strokes, glyph
                // atlas text, image atlas thumbnails/polygon icons)
                // and present it through the Vulkan swapchain.
                let mut scene = Scene::new(phys.0, phys.1);
                {
                    let mut p = Painter::recording(&mut scene);
                    p.set_scale(scale.get());
                    app.draw(&mut p, width as f32, height as f32, &text);
                }
                scene.finish();
                present_start = Instant::now();
                if scene.overflow() {
                    // Atlas capacity exceeded (huge preview image):
                    // redraw directly on the CPU this frame.
                    eprintln!(
                        "crabbyfiles: scene atlas overflow; CPU frame ({} quads)",
                        scene.stats().quads
                    );
                    let mut p = Painter::new(&mut fb);
                    p.set_scale(scale.get());
                    app.draw(&mut p, width as f32, height as f32, &text);
                } else {
                    let hash = scene.content_hash();
                    if prev_scene_hash == Some(hash) {
                        presented_gpu = true; // identical: already on screen
                    } else if gpu_present.present_scene(&*window, gpu_mode, &scene) {
                        presented_gpu = true;
                        prev_scene_hash = Some(hash);
                        let stats = scene.stats();
                        perf_quads += stats.quads as u64;
                        perf_upload += gpu_present.last_upload_bytes();
                        if gpu_stats_log {
                            eprintln!(
                                "gpu scene: quads={} sdf={} glyph={} image={} batches={} unique_glyphs={} polygon_tiles={} glyph_atlas={}B image_atlas={}B upload={}B",
                                stats.quads,
                                stats.sdf_quads,
                                stats.glyph_quads,
                                stats.image_quads,
                                stats.batches,
                                stats.unique_glyphs,
                                stats.polygon_tiles,
                                stats.glyph_atlas_bytes,
                                stats.image_atlas_bytes,
                                gpu_present.last_upload_bytes(),
                            );
                        }
                    } else {
                        // GPU unavailable/failed: replay the identical
                        // scene on the CPU and damage-present it.
                        scene.render_cpu(&mut fb);
                    }
                }
            } else {
                let mut p = Painter::new(&mut fb);
                p.set_scale(scale.get());
                app.draw(&mut p, width as f32, height as f32, &text);
                present_start = Instant::now();
            }
            if !presented_gpu {
                prev_scene_hash = None;
                // Damage region vs the previous presented frame:
                // present only what changed (selection moves, status
                // updates), skip identical frames entirely.
                let damage = damage_region(&prev_fb, fb.pixels(), phys.0, phys.1);
                if let Some(region) = damage {
                    window.present_region(fb.pixels(), phys.0, phys.1, region);
                    if perf_log {
                        perf_damage +=
                            (region.2 as f64 * region.3 as f64) / (phys.0 as f64 * phys.1 as f64);
                    }
                }
                std::mem::swap(&mut fb, &mut prev_fb);
                if fb.width() != phys.0 || fb.height() != phys.1 {
                    fb.resize(phys.0, phys.1);
                }
            }
            if perf_log {
                perf_frames += 1;
                perf_draw += present_start - draw_start;
                perf_present += present_start.elapsed();
                if perf_frames % 60 == 0 {
                    eprintln!(
                        "perf: frames={} draw_avg_ms={:.2} present_avg_ms={:.2} quads_avg={:.0} upload_avg_kib={:.1}",
                        perf_frames,
                        perf_draw.as_secs_f64() * 1000.0 / perf_frames as f64,
                        perf_present.as_secs_f64() * 1000.0 / perf_frames as f64,
                        perf_quads as f64 / perf_frames as f64,
                        perf_upload as f64 / perf_frames as f64 / 1024.0,
                    );
                }
            }
            dirty = false;
        }
        // Tell the IME where the focused field is (or that none is).
        let anchor = *app.ime_anchor.borrow();
        window.set_text_input_rect(anchor.map(|r| (r.left(), r.top(), r.width(), r.height())));
    }
    if perf_log && perf_frames > 0 {
        eprintln!(
            "perf: frames={} draw_avg_ms={:.2} present_avg_ms={:.2} damage_avg_pct={:.1} quads_avg={:.0} upload_avg_kib={:.1}",
            perf_frames,
            perf_draw.as_secs_f64() * 1000.0 / perf_frames as f64,
            perf_present.as_secs_f64() * 1000.0 / perf_frames as f64,
            perf_damage * 100.0 / perf_frames as f64,
            perf_quads as f64 / perf_frames as f64,
            perf_upload as f64 / perf_frames as f64 / 1024.0,
        );
    }
    app.save_session_snapshot(width, height);
    crash::mark_clean_exit(&settings::session_path());
    let _ = Path::new("");
}

/// Double-click window. Windows' own default is 500 ms
/// (GetDoubleClickTime) and users may set it slower; our old
/// 450 ms, measured when the click is *processed* (a busy frame
/// can delay that), made real double-clicks need a third click.
/// 650 ms matches a relaxed system setting without making two
/// deliberate single clicks feel like a double.
pub(crate) const DOUBLE_CLICK_MS: u64 = 650;

/// Register a click on `key`; true when it completes a
/// double-click. A completed double-click resets the tracker so
/// a third click starts a fresh pair instead of re-opening.
pub(crate) fn register_click(
    last: &mut Option<(PathBuf, Instant)>,
    key: PathBuf,
    now: Instant,
) -> bool {
    let double = matches!(last, Some((p, t)) if *p == key
        && now.duration_since(*t) < Duration::from_millis(DOUBLE_CLICK_MS));
    *last = if double { None } else { Some((key, now)) };
    double
}

#[cfg(test)]
mod perf_tests {
    use super::*;

    #[test]
    fn tab_title_and_sidebar_hint_mirror_in_rtl_seeded() {
        // Seeded LCG: deterministic tab/sidebar geometry sweep.
        let mut seed = 0x775_u64;
        let mut next = move || {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (seed >> 33) as u32
        };
        for _ in 0..512 {
            let tab_w = 48.0 + (next() % 400) as f32;
            let tab_x = (next() % 900) as f32;
            let tab = Rect::new(tab_x, 6.0, tab_w, TABS_H - 8.0);
            // Label is fit to tab width - 44 in draw().
            let label_w = ((next() % 1000) as f32 / 1000.0) * (tab_w - 44.0);
            for rtl in [false, true] {
                let x = tab_title_x(tab, label_w, rtl);
                let close = tab_close_rect(tab, rtl);
                assert!(close.width() > 0.0);
                // Title never overlaps the close button and keeps
                // its 12px inset from the leading edge.
                if rtl {
                    assert_eq!(x + label_w, tab.right() - 12.0);
                    assert!(x >= close.right(), "rtl title {x} under close {close:?}");
                } else {
                    assert_eq!(x, tab.left() + 12.0);
                    assert!(x + label_w <= close.left());
                }
            }
            // Exact mirror symmetry about the tab center.
            assert_eq!(
                tab_title_x(tab, label_w, true),
                tab.left() + tab.right() - tab_title_x(tab, label_w, false) - label_w
            );
            // Sidebar hint/header text: 18px from the leading
            // edge of the (mirrored) sidebar, never fixed at x=18
            // when the sidebar sits on the right.
            let w = 800.0 + (next() % 1200) as f32;
            let hint_w = ((next() % 1000) as f32 / 1000.0) * (SIDEBAR_W - 36.0);
            assert_eq!(sidebar_text_x_for(hint_w, w, 18.0, false), 18.0);
            let rtl_x = sidebar_text_x_for(hint_w, w, 18.0, true);
            assert_eq!(rtl_x + hint_w, w - 18.0);
            assert!(rtl_x >= w - SIDEBAR_W, "rtl hint outside sidebar");
        }
    }

    #[test]
    fn damage_region_bounds() {
        let mut prev = Framebuffer::new(10, 8);
        prev.fill(Color::BLACK);
        // Identical frame: no present.
        assert_eq!(damage_region(&prev, prev.pixels(), 10, 8), None);
        // Two changed pixels define the bounding box.
        let mut next = prev.pixels().to_vec();
        next[2 * 10 + 3] = 0xffff_ffff;
        next[5 * 10 + 7] = 0xffff_ffff;
        assert_eq!(damage_region(&prev, &next, 10, 8), Some((3, 2, 5, 4)));
        // Size mismatch: full frame.
        let empty = Framebuffer::new(0, 0);
        assert_eq!(damage_region(&empty, &next, 10, 8), Some((0, 0, 10, 8)));
    }

    #[test]
    fn detail_columns_clear_hidden_pill() {
        use crabby_core::detail_columns::{ColumnLayout, DetailColumn};
        // Default window: sidebar 232, content right edge 1180.
        let layout = ColumnLayout::default();
        let (list_x, right) = (SIDEBAR_W, 1180.0);
        let spans = layout.spans(list_x, right, explorer_depth::COLUMN_PILL_RESERVE, false);
        let pill = Rect::new(right - 96.0, 0.0, 84.0, 26.0); // hidden_rect LTR
        assert!(
            spans.last().unwrap().right() < pill.left(),
            "last column under pill"
        );
        // Name keeps a usable width even with the preview pane open
        // (content right edge 876 at the default 1180 window).
        let narrow = layout.spans(SIDEBAR_W, 876.0, explorer_depth::COLUMN_PILL_RESERVE, false);
        assert!(
            narrow[0].width - 52.0 > 210.0,
            "name column too narrow with preview open: {}",
            narrow[0].width
        );
        // Sort zones follow the columns.
        for span in &spans {
            assert_eq!(
                layout.column_at(
                    span.x + 4.0,
                    list_x,
                    right,
                    explorer_depth::COLUMN_PILL_RESERVE,
                    false
                ),
                Some(span.column)
            );
        }
        assert_eq!(spans[0].column, DetailColumn::Name);
        // RTL mirror: pill at the left, spans clear of it, Name right.
        let (list_x, right) = (0.0, 1180.0 - SIDEBAR_W);
        let spans = layout.spans(list_x, right, explorer_depth::COLUMN_PILL_RESERVE, true);
        let pill = Rect::new(list_x + 12.0, 0.0, 84.0, 26.0); // hidden_rect RTL
        assert!(
            spans.iter().all(|s| s.x >= pill.right()),
            "rtl column under pill"
        );
        assert_eq!(
            layout.column_at(
                right - 60.0,
                list_x,
                right,
                explorer_depth::COLUMN_PILL_RESERVE,
                true
            ),
            Some(DetailColumn::Name)
        );
    }

    #[test]
    fn new_tab_button_hit_geometry() {
        // Across the supported range the "+" rect (the same rect
        // that is drawn, hovered, and exposed to a11y) never
        // overlaps a tab or a top-button-cluster button, is the
        // full tab-bar height, and wins its own hit test —
        // including its top/bottom edges. Cluster buttons and
        // tabs remain hit-testable at their own centers/edges.
        for rtl in [false, true] {
            for w in (800..=1920).step_by(40).map(|w| w as f32) {
                for count in 1..=12 {
                    let nt = new_tab_rect_for(count, w, rtl);
                    assert_eq!(nt.width(), NEW_TAB_W, "rtl={rtl} w={w} count={count}");
                    assert_eq!((nt.top(), nt.bottom()), (0.0, TABS_H));
                    assert!(nt.left() >= 0.0 && nt.right() <= w, "off-window: {nt:?}");
                    for tab in tab_strip_rects(count, w, rtl) {
                        assert!(
                            !nt.intersects(tab),
                            "+ overlaps tab: rtl={rtl} w={w} count={count}"
                        );
                    }
                    for (id, r) in App::top_buttons_for(w, rtl) {
                        assert!(
                            !nt.intersects(r),
                            "+ overlaps cluster {id}: rtl={rtl} w={w} count={count}"
                        );
                        assert_eq!(
                            tab_bar_hit(count, w, rtl, r.center()),
                            Some(TabBarHit::TopButton(id)),
                            "cluster {id} shadowed: rtl={rtl} w={w} count={count}"
                        );
                    }
                    for p in [
                        nt.center(),
                        Point::new(nt.left() + 0.5, 0.5),
                        Point::new(nt.right() - 0.5, TABS_H - 0.5),
                    ] {
                        assert_eq!(
                            tab_bar_hit(count, w, rtl, p),
                            Some(TabBarHit::NewTab),
                            "+ not hit at {p:?}: rtl={rtl} w={w} count={count}"
                        );
                    }
                    for (i, tab) in tab_strip_rects(count, w, rtl).into_iter().enumerate() {
                        if tab.width() <= 0.0 {
                            continue;
                        }
                        // Leading edge (away from the close button).
                        let inset = (tab.width() / 4.0).min(2.0);
                        let x = if rtl {
                            tab.right() - inset
                        } else {
                            tab.left() + inset
                        };
                        assert_eq!(
                            tab_bar_hit(count, w, rtl, Point::new(x, tab.center().y)),
                            Some(TabBarHit::Tab(i)),
                            "tab {i} not hit: rtl={rtl} w={w} count={count}"
                        );
                    }
                }
            }
        }
        // First tab keeps the full 200px width at default size.
        assert_eq!(tab_strip_rects(1, 1180.0, false)[0].width(), 200.0);
    }

    #[test]
    fn new_tab_wins_hit_test_even_when_geometry_overlaps() {
        // Below the supported width the cluster alone is wider
        // than the space opposite the tabs, so "+" geometrically
        // overlaps it. "+" is drawn on top, so it must also be
        // hit-tested first — the old cluster-first order is what
        // made it unclickable.
        for rtl in [false, true] {
            let (count, w) = (12, 660.0);
            let nt = new_tab_rect_for(count, w, rtl);
            assert!(
                App::top_buttons_for(w, rtl)
                    .iter()
                    .any(|(_, r)| r.contains(nt.center())),
                "precondition: + under cluster rtl={rtl}"
            );
            assert_eq!(
                tab_bar_hit(count, w, rtl, nt.center()),
                Some(TabBarHit::NewTab),
                "rtl={rtl}"
            );
        }
    }

    #[test]
    fn windows_dblclk_sequence_opens_on_second_click() {
        // End to end: the messages Windows posts for a physical
        // double-click on a CS_DBLCLKS window (second press is
        // WM_LBUTTONDBLCLK, not WM_LBUTTONDOWN), decoded by the
        // platform mapping and fed to register_click, must open
        // on the second click — the old dropped-DBLCLK behaviour
        // needed a third.
        use platform::windows_mouse::{
            mouse_button_message, WM_LBUTTONDBLCLK, WM_LBUTTONDOWN, WM_LBUTTONUP,
        };
        let folder = PathBuf::from("/home/user/Documents");
        let t0 = Instant::now();
        let mut last = None;
        let mut downs = 0;
        let mut opens = 0;
        for (msg, ms) in [
            (WM_LBUTTONDOWN, 0),
            (WM_LBUTTONUP, 50),
            (WM_LBUTTONDBLCLK, 300),
            (WM_LBUTTONUP, 350),
        ] {
            if let Some((MouseButton::Left, true)) = mouse_button_message(msg, 0) {
                downs += 1;
                if register_click(&mut last, folder.clone(), t0 + Duration::from_millis(ms)) {
                    opens += 1;
                }
            }
        }
        assert_eq!(downs, 2, "both physical presses delivered");
        assert_eq!(opens, 1, "opened on the second click");
        // A third click starts a fresh pair, does not re-open.
        assert!(!register_click(
            &mut last,
            folder,
            t0 + Duration::from_millis(500)
        ));
    }

    #[test]
    fn ctrl_tab_shortcuts() {
        let ctrl = Modifiers {
            ctrl: true,
            ..Modifiers::NONE
        };
        assert_eq!(
            tab_shortcut(Key::Char('t'), ctrl),
            Some(TabShortcut::NewTab)
        );
        assert_eq!(
            tab_shortcut(Key::Char('T'), ctrl),
            Some(TabShortcut::NewTab)
        );
        assert_eq!(
            tab_shortcut(Key::Char('w'), ctrl),
            Some(TabShortcut::CloseTab)
        );
        // Ctrl+Shift+T reopens the last closed tab.
        let ctrl_shift = Modifiers {
            ctrl: true,
            shift: true,
            ..Modifiers::NONE
        };
        assert_eq!(
            tab_shortcut(Key::Char('T'), ctrl_shift),
            Some(TabShortcut::ReopenTab)
        );
        assert_eq!(
            tab_shortcut(Key::Char('l'), ctrl),
            Some(TabShortcut::FocusAddress)
        );
        // No modifier / unrelated keys do nothing.
        assert_eq!(tab_shortcut(Key::Char('t'), Modifiers::NONE), None);
        assert_eq!(tab_shortcut(Key::Char('x'), ctrl), None);
        assert_eq!(tab_shortcut(Key::Enter, ctrl), None);
    }

    #[test]
    fn window_title_names_folder() {
        assert_eq!(
            window_title_for(Path::new("/home/roshan/Documents")),
            "Documents — CrabbyFiles"
        );
        assert_eq!(window_title_for(Path::new("/")), "/ — CrabbyFiles");
        assert_eq!(window_title_for(Path::new("")), "CrabbyFiles");
    }

    #[test]
    fn name_matches_ascii_and_unicode() {
        assert!(name_matches("Report.PDF", "report"));
        assert!(name_matches("file-000123.txt", "000123"));
        assert!(!name_matches("file.txt", "xyz"));
        assert!(!name_matches("a.txt", "longer-query"));
        assert!(name_matches("Über.txt", "über"));
    }
    #[test]
    fn double_click_timing() {
        let t0 = Instant::now();
        let folder = PathBuf::from("/home/user/Documents");
        let other = PathBuf::from("/home/user/Pictures");
        let mut last = None;
        // Single click: select only.
        assert!(!register_click(&mut last, folder.clone(), t0));
        // Second click at a relaxed human pace (past the old
        // 450 ms and Windows' 500 ms default) still opens.
        assert!(register_click(
            &mut last,
            folder.clone(),
            t0 + Duration::from_millis(600)
        ));
        // Third click starts a fresh pair, does not re-open.
        assert!(!register_click(
            &mut last,
            folder.clone(),
            t0 + Duration::from_millis(700)
        ));
        // Too slow: two singles.
        assert!(!register_click(
            &mut last,
            folder.clone(),
            t0 + Duration::from_millis(700 + DOUBLE_CLICK_MS + 50)
        ));
        // Different folder within the window: not a double.
        let t1 = t0 + Duration::from_secs(5);
        assert!(!register_click(&mut last, folder, t1));
        assert!(!register_click(
            &mut last,
            other,
            t1 + Duration::from_millis(200)
        ));
    }
}
